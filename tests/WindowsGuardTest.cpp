// SPDX-License-Identifier: GPL-2.0-or-later
// The Windows guard itself, on a filtering platform in memory (FakeWfp.h):
// what is loaded, in which order, what survives, and what a failing call
// leaves behind. The behaviour of the filters is tested with the real Windows
// in windows_smoke.py.
#include "NetworkGuard.h"
#include "OfficeFirewall.h"
#include "WindowsOfficeFilters.h"

#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkInterface>
#include <QSemaphore>
#include <QTemporaryDir>
#include <QTest>
#include <QUdpSocket>

#include <atomic>
#include <future>

#include "FakeWfp.h"

namespace {
bool storageFails = false; // written, but not safe
bool folderFails = false;  // not even written
}

// The temporary folder of the test stands for the protected one of the service.
namespace WindowsSystemService {
bool trustedFile(const QString& path) { return !folderFails || !QFileInfo(path).isDir(); }
bool protectFile(const QString&, QString& error)
{
    if (storageFails) error = "the disk is full";
    return !storageFails;
}
}

namespace {

constexpr quint64 cable = 0x6008001000000, wifi = 0x47008001000000;
const QUrl gateway("https://vpn.example.com"), otherGateway("https://other.example.com:8443");
const QStringList known{"203.0.113.5", "2001:db8::5"};

// What 1.4.2 loads and every version before it: 21 filters, and two for a
// gateway with an IPv4 and an IPv6 address.
QStringList block()
{
    QStringList result;
    for (const auto layer : {"connect4", "connect6", "accept4", "accept6"}) {
        const bool six = QString(layer).endsWith('6');
        result << QStringLiteral("%1 block 1 persistent []").arg(layer) << QStringLiteral("%1 permit 100 persistent [flags=1]").arg(layer)
               << QStringLiteral("%1 permit 100 persistent [app=svchost.exe protocol=17 localport=%2 port=%3]").arg(layer).arg(six ? 546 : 68).arg(six ? 547 : 67);
    }
    for (const auto type : {133, 135, 136})
        for (const auto scope : {"fe80::/10", "ff02::/16"})
            result << QStringLiteral("connect6 permit 100 persistent [remote=%1 protocol=58 localport=%2]").arg(scope).arg(type);
    for (const auto type : {134, 135, 136}) result << QStringLiteral("accept6 permit 100 persistent [remote=fe80::/10 protocol=58 localport=%1]").arg(type);
    return result;
}
QString toGateway(const QString& address, int port = 443, bool tcp = true)
{
    return QStringLiteral("%1 permit 200 dynamic [remote=%2 app=service user=system protocol=%3 port=%4]")
        .arg(address.contains(':') ? "connect6" : "connect4", address).arg(tcp ? 6 : 17).arg(port);
}
QStringList pinned(const QStringList& addresses, int port = 443)
{
    QStringList result;
    for (const auto& address : addresses) result << toGateway(address, port) << toGateway(address, port, false);
    return result;
}
QStringList sorted(QStringList list) { list.sort(); return list; }

Office::Access office(const QString& network = "10.20.0.0/16", quint64 adapter = cable, bool lasting = true)
{
    Office::Opening opening;
    opening.id = adapter;
    opening.networks << network;
    opening.subnets << "10.20.30.0/23";
    opening.lasting = lasting;
    Office::Access access;
    access.links << opening;
    return access;
}
QStringList exceptions(const QString& network = "10.20.0.0/16", quint64 adapter = cable, bool lasting = true)
{
    const auto own = QStringLiteral(" permit 140 %1 [interface=%2 local=%3]").arg(lasting ? "persistent" : "dynamic").arg(adapter).arg(network);
    const auto linkLocal = QStringLiteral(" permit 140 dynamic [interface=%1 local=fe80::/10]").arg(adapter);
    const auto arrival = QStringLiteral(" permit 140 dynamic [arrival=%1 local=").arg(adapter);
    return {"connect4" + own, "accept4" + own, "connect6" + linkLocal, "accept6" + linkLocal,
        "accept4" + arrival + "10.20.31.255/32 local=224.0.0.0/4 local=255.255.255.255/32]", "accept6" + arrival + "ff00::/8]"};
}

// A name server that answers when the test says so.
struct NameServer {
    QStringList addresses = known;
    std::atomic<int> questions{0};
    std::atomic<bool> answered{false};
    bool waits = false;
    QSemaphore asked, answer;
    QStringList servers;
    std::function<void()> meanwhile;

    NetworkGuard::DnsLookup function()
    {
        return [this](const QString&, const QStringList& from, QString& error) {
            ++questions;
            servers = from;
            asked.release();
            if (meanwhile) meanwhile();
            if (waits) answer.tryAcquire(1, 3000);
            answered = true;
            if (addresses.isEmpty()) error = "nobody answered";
            return addresses;
        };
    }
};

FakeWfp& windows() { return FakeWfp::instance(); }

} // namespace

class WindowsGuardTest : public QObject {
    Q_OBJECT

    std::unique_ptr<QTemporaryDir> m_folder;
    NameServer m_names;
    QString m_error;

    QString stateFile() const { return m_folder->filePath("state.json"); }
    std::unique_ptr<NetworkGuard> service()
    {
        return std::make_unique<NetworkGuard>(NetworkGuard::Runner(), stateFile(), QString(), NetworkGuard::StatePruner(), m_names.function(), QStringList{"192.0.2.53"});
    }
    QJsonObject saved() const
    {
        QFile file(stateFile());
        return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
    }
    QStringList savedAddresses() const
    {
        QStringList result;
        for (const auto& address : saved().value("addresses").toArray()) result << address.toString();
        return result;
    }
    // A guard whose block is loaded for the gateway, as after "always".
    std::unique_ptr<NetworkGuard> armed()
    {
        auto guard = service();
        guard->requestEnabled(true);
        if (!guard->arm(gateway, m_error)) qWarning() << "not armed:" << m_error;
        return guard;
    }
    // The adapter of a VPN: this computer's loopback has a name and an address.
    static QString adapterName()
    {
        for (const auto& adapter : QNetworkInterface::allInterfaces())
            if (adapter.flags() & QNetworkInterface::IsLoopBack) return adapter.humanReadableName();
        return {};
    }
    static QStringList changes() { return {"FilterAdd", "FilterDelete", "TransactionBegin", "ProviderAdd", "SubLayerAdd"}; }
    static int touched()
    {
        int result = 0;
        for (const auto& name : changes()) result += windows().calls.value(name);
        return result;
    }
    static QSet<quint64> ids(const std::function<bool(const FakeWfp::Filter&)>& which)
    {
        QSet<quint64> result;
        for (const auto& filter : std::as_const(windows().filters)) if (which(filter)) result << filter.id;
        return result;
    }

private slots:
    void initTestCase() { QVERIFY(QUdpSocket().bind(QHostAddress::LocalHost)); } // starts Winsock for getaddrinfo()
    void init()
    {
        windows().reset();
        storageFails = folderFails = false;
        m_folder = std::make_unique<QTemporaryDir>();
        m_names.addresses = known;
        m_names.questions = 0;
        m_names.answered = false;
        m_names.waits = false;
        m_names.meanwhile = {};
        while (m_names.asked.tryAcquire()) { }
        while (m_names.answer.tryAcquire()) { }
        m_error.clear();
    }
    void cleanup() { QCOMPARE(windows().leftovers(), QStringList()); }

    void withoutAnOfficeNothingChanges();
    void exceptionsAreAddedAndTakenAway();
    void theSameExceptionsTouchNothing();
    void devicesAtHomeEndWithTheService();
    void neitherClosedLessNorOpenMoreOnTheWay();
    void mistakesAreRefusedAsAWhole();
    void aFailingCallLeavesTheBlock_data();
    void aFailingCallLeavesTheBlock();
    void whatIsTakenAwayGoesEvenIfTheNewOneFails();
    void aHiccupIsNoErrorIfAllIsThere();
    void staysOpenWhileItsKindChanges();
    void exceptionsFollowEveryPolicy();
    void anInnerAddressDoesNotCostTheOneThatIsNeededOutside();
    void lastingOnesSurviveTheService();
    void theNextServiceAdoptsThem();
    void theNextServiceReplacesThem_data();
    void theNextServiceReplacesThem();
    void leftoversOfNobodyAreFoundAndRepaired();
    void anAddressIsGivenOutAlsoWhenTheSystemVolumeHasAnotherNumber();
    void aDamagedFileKeepsNoOldException();
    void offRemovesEverything();

    void closesWithoutAnyAddress();
    void closesWithTheRememberedAddresses();
    void closesRightAfterOff();
    void theLastCommandWins();
    void aCommandIsNewerThanTheFile();
    void closesForTheSavedGateway();
    void closesForAnotherGateway();
    void closesDuringASession();
    void ikeIsOpenForItsSessionAndNoLonger();
    void closedIsClosed();
    void closesAgainAfterAFailure_data();
    void closesAgainAfterAFailure();
    void closesWithAFullDisk();
    void closesEvenIfAnExceptionFails();
    void onlyWhatIsRefusedStaysClosed();
    void doesNotWaitForANameServer_data();
    void doesNotWaitForANameServer();
    void anotherNameIsLookedUpThroughTheBlock();
    void anotherNameSaysNothingAboutTheGateway();
    void enablingNeverUndoesTheFuse();
    void offDoesNotWaitForANameServer();

    void remembersTheGatewayWhileOpen();
    void remembersTheGatewayUnderAnOpenBlock();
    void remembersNothingWhileClosed();
    void remembersNoInnerAddress();
    void anotherServerDoesNotCostTheKnownOne();
    void theRecoveryKeepsTheGateway();
    void theRecoveryOpensBesideAServiceThatHangs();
    void whatIsReported();
};

// --- IKEv2 ----------------------------------------------------------------------

void WindowsGuardTest::ikeIsOpenForItsSessionAndNoLonger()
{
    const auto guard = armed();
    const auto closed = windows().texts();
    const auto ike = [&] {
        return windows().texts([](const auto& filter) { return filter.name == QLatin1String("OpenConnect IKEv2 gateway"); });
    };
    QCOMPARE(ike(), QStringList());
    QVERIFY2(guard->allowIke(m_error), qPrintable(m_error));
    QVERIFY(windows().texts() != closed);
    QVERIFY(guard->allowIke(m_error, false)); // it goes on over OpenConnect
    QCOMPARE(windows().texts(), closed);
    QVERIFY2(guard->allowIke(m_error), qPrintable(m_error));
    // Both ports of every pinned IPv4 address, and only for the engine.
    QStringList expected;
    for (const auto& address : known)
        for (const int port : {500, 4500})
            if (!address.contains(':'))
                expected << QStringLiteral("connect4 permit 200 dynamic [remote=%1 app=%2ocgui-ikev2.exe user=system protocol=17 port=%3]")
                                .arg(address, windows().volume).arg(port);
    const auto addresses = expected.size() / 2;
    QCOMPARE(ike(), sorted(expected));
    QCOMPARE(windows().texts().size(), closed.size() + 2 * addresses);
    QVERIFY(guard->verify(m_error));
    QVERIFY(guard->lockTunnel(m_error));
    QCOMPARE(windows().texts(), closed);
    // A block that is loaded while the session runs has it from the start.
    QVERIFY(guard->disable(m_error));
    QVERIFY(guard->allowIke(m_error));
    QCOMPARE(ike(), QStringList());
    guard->requestEnabled(true);
    QVERIFY2(guard->arm(gateway, m_error), qPrintable(m_error));
    QCOMPARE(ike(), sorted(expected));
    QVERIFY(guard->lockTunnel(m_error));
    QCOMPARE(ike(), QStringList());
}

// --- exceptions ---------------------------------------------------------------

void WindowsGuardTest::withoutAnOfficeNothingChanges()
{
    QCOMPARE(block().size(), 21);
    const auto guard = armed();
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    QVERIFY(guard->setAccess({}, m_error));
    QVERIFY(guard->allowDtlsPort(4443, m_error));
    QVERIFY2(guard->attachTunnel(adapterName(), "127.0.0.1/8", {}, m_error), qPrintable(m_error));
    auto expected = block() + pinned(known);
    for (const auto& address : known) expected << toGateway(address, 4443, false);
    const auto tunnel = windows().texts([](const auto& filter) { return filter.weight == 150; });
    QCOMPARE(tunnel.size(), 2);
    QVERIFY(tunnel.first().startsWith("accept4 permit 150 dynamic [interface=") && tunnel.first().endsWith(" local=127.0.0.1]"));
    QVERIFY(tunnel.last().startsWith("connect4 permit 150 dynamic [interface=") && tunnel.last().endsWith(" local=127.0.0.1]"));
    QCOMPARE(windows().texts(), sorted(expected + tunnel));
    QVERIFY(guard->lockTunnel(m_error));
    QCOMPARE(windows().texts([](const auto& filter) { return filter.weight == 150; }), QStringList());
    QVERIFY2(guard->verify(m_error), qPrintable(m_error));
    QCOMPARE(saved(), (QJsonObject{{"schema", 2}, {"enabled", true}, {"host", "vpn.example.com"}, {"port", 443}, {"addresses", QJsonArray::fromStringList(known)}}));
}

void WindowsGuardTest::exceptionsAreAddedAndTakenAway()
{
    const auto guard = armed();
    const auto before = ids([](const auto&) { return true; });
    windows().calls.clear();
    // The window asks while Windows is still at work.
    std::future<Office::Access> asked;
    bool answered = false;
    windows().committed = [&](const QStringList&) {
        if (asked.valid()) return;
        asked = std::async(std::launch::async, [&] { return guard->access(); });
        answered = asked.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    };
    QVERIFY2(guard->setAccess(office(), m_error), qPrintable(m_error));
    windows().committed = {};
    QVERIFY(answered);
    QCOMPARE(asked.get(), office());
    QCOMPARE(guard->access(), office());
    QCOMPARE(windows().texts(), sorted(block() + pinned(known) + exceptions()));
    QVERIFY2(guard->verify(m_error), qPrintable(m_error));
    // Nothing that was there has been touched: deleting makes Windows look at
    // every running connection again.
    QCOMPARE(windows().calls.value("FilterDelete"), 0);
    QCOMPARE(windows().calls.value("TransactionBegin"), 2); // the lasting ones, the others
    windows().calls.clear();
    QVERIFY(guard->setAccess({}, m_error));
    QCOMPARE(ids([](const auto&) { return true; }), before);
    QCOMPARE(windows().calls.value("FilterAdd"), 0);
    QVERIFY(guard->verify(m_error));
}

void WindowsGuardTest::theSameExceptionsTouchNothing()
{
    const auto guard = armed();
    auto access = office();
    access.checks << Office::CheckServer{"10.20.0.5", 8443};
    QVERIFY(guard->setAccess(access, m_error));
    windows().calls.clear();
    access.links.first().name = "Another name";
    access.links << access.links.first();
    QVERIFY(guard->setAccess(access, m_error));
    QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(touched(), 0);
}

void WindowsGuardTest::devicesAtHomeEndWithTheService()
{
    Office::Access home;
    home.locals << Office::LocalNetwork{"Wi-Fi", wifi, "192.168.1.20", "192.168.1.0/24", "192.168.1.1"};
    const auto own = QStringLiteral(" dynamic [interface=%1 local=192.168.1.20/32").arg(wifi);
    const QString devices = " remote=192.168.1.0/32 remote=192.168.1.128/25 remote=192.168.1.16/28 remote=192.168.1.2/31"
                            " remote=192.168.1.32/27 remote=192.168.1.4/30 remote=192.168.1.64/26 remote=192.168.1.8/29";
    const QStringList filters{
        "connect4 block 145" + own + " port=53 port=853]",
        "connect4 permit 140" + own + devices + "]",
        "connect4 permit 140" + own + " remote=224.0.0.251/32 protocol=17 port=5353]",
        "connect4 permit 140" + own + " remote=239.255.255.250/32 protocol=17 port=1900]",
        "connect4 permit 140" + own + " remote=239.255.255.250/32 protocol=17 port=3702]",
        // 3: this port or a higher one
        "accept4 permit 140" + own + devices + " protocol=17 port=5353 port=1900 port=3702 localport=49152 match 3]",
        "accept4 permit 140" + own + devices + " protocol=17 port=5353 localport=5353]",
        "accept4 permit 140 dynamic [arrival=" + QString::number(wifi) + " local=224.0.0.251/32" + devices + " protocol=17 port=5353 localport=5353]"};
    auto guard = armed();
    const auto before = ids([](const auto&) { return true; });
    QVERIFY2(guard->setAccess(home, m_error), qPrintable(m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known) + filters));
    QVERIFY2(guard->verify(m_error), qPrintable(m_error));
    // The login page of a network may be its router. That is closed for
    // everybody there; the way of the service weighs more than what closes it.
    auto asking = home;
    asking.checks << Office::CheckServer{"192.168.1.1", 80};
    QVERIFY2(guard->setAccess(asking, m_error), qPrintable(m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known) + filters + QStringList{toGateway("192.168.1.1", 80)}));
    QVERIFY(guard->setAccess(home, m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known) + filters));
    // Lost by accident it is noticed, also the one that closes.
    for (const quint64 weight : {140, 145}) {
        const auto kept = windows().filters;
        windows().filters.removeIf([&](const auto& filter) { return filter.value().weight == weight; });
        QVERIFY(!guard->verify(m_error));
        windows().filters = kept;
    }
    QVERIFY(guard->setAccess({}, m_error));
    QCOMPARE(ids([](const auto&) { return true; }), before);
    QVERIFY(guard->setAccess(home, m_error));
    guard.reset();
    QCOMPARE(windows().texts(), sorted(block()));
}

void WindowsGuardTest::neitherClosedLessNorOpenMoreOnTheWay()
{
    const auto guard = armed();
    auto first = office(), second = office("10.20.30.7", cable, false);
    first.links << office("2001:db8:1:2::/64", wifi).links;
    first.checks << Office::CheckServer{"10.20.0.5", 8443};
    second.links << office("2001:db8:1:2::/64", wifi).links; // stays
    second.checks << Office::CheckServer{"10.20.0.6", 8443};
    QVERIFY(guard->setAccess(first, m_error));
    const auto before = windows().texts();
    QVERIFY(guard->setAccess(second, m_error));
    const auto after = windows().texts();
    QVERIFY(guard->setAccess(first, m_error));
    QCOMPARE(windows().texts(), before);

    // Every state that is visible between two transactions.
    int states = 0;
    windows().committed = [&](const QStringList& now) {
        ++states;
        for (const auto& line : now) QVERIFY2(before.contains(line) || after.contains(line), qPrintable(line));
        for (const auto& line : before) if (after.contains(line)) QVERIFY2(now.contains(line), qPrintable(line));
    };
    QVERIFY(guard->setAccess(second, m_error));
    windows().committed = {};
    QCOMPARE(windows().texts(), after);
    QCOMPARE(states, 2);
}

void WindowsGuardTest::mistakesAreRefusedAsAWhole()
{
    const auto guard = armed();
    QVERIFY(guard->setAccess(office(), m_error));
    const auto before = windows().texts();
    auto access = office("10.30.0.0/16");
    access.links << office("0.0.0.0/0").links;
    QVERIFY(!guard->setAccess(access, m_error));
    QCOMPARE(m_error, QString("An office exception is not valid: 0.0.0.0/0"));
    QCOMPARE(windows().texts(), before);
    QCOMPARE(guard->access(), office());
    QVERIFY(guard->verify(m_error));
}

void WindowsGuardTest::aFailingCallLeavesTheBlock_data()
{
    QTest::addColumn<QString>("function");
    QTest::addColumn<int>("call");
    for (const auto name : {"FilterAdd", "TransactionBegin", "TransactionCommit", "FilterEnumCreate", "FilterEnum", "ProviderGet"})
        for (int call = 1; call <= 6; ++call) QTest::addRow("%s %d", name, call) << name << call;
}

void WindowsGuardTest::aFailingCallLeavesTheBlock()
{
    QFETCH(QString, function);
    QFETCH(int, call);
    const auto guard = armed();
    auto access = office();
    access.checks << Office::CheckServer{"10.20.0.5", 8443};
    const auto before = windows().texts();
    int left = call;
    windows().fail = [&](const QString& name) { return name == function && !--left ? DWORD(0x80320012) : DWORD(0); };
    const bool applied = guard->setAccess(access, m_error);
    windows().fail = {};
    const bool failed = left <= 0;
    QCOMPARE(applied, !failed);
    if (failed) QVERIFY2(m_error.startsWith("The office exceptions could not be applied: WFP "), qPrintable(m_error));
    // Of each transaction everything or nothing, and never less of the block.
    auto rest = windows().texts();
    for (const auto& line : before) QVERIFY2(rest.removeOne(line), qPrintable(line));
    const auto lasting = std::count_if(rest.cbegin(), rest.cend(), [](const QString& line) { return line.contains(" persistent "); });
    QVERIFY(lasting == 0 || lasting == 2);
    QVERIFY(rest.size() - lasting == 0 || rest.size() - lasting == 5);
    QCOMPARE(guard->verify(m_error), applied); // half of it is not reported as fine
    QCOMPARE(guard->access(), access); // it is still wanted
    QVERIFY(guard->setAccess(access, m_error));
    QCOMPARE(windows().texts(), sorted(before + exceptions() + QStringList{toGateway("10.20.0.5", 8443)}));
    QVERIFY2(guard->verify(m_error), qPrintable(m_error));
}

void WindowsGuardTest::whatIsTakenAwayGoesEvenIfTheNewOneFails()
{
    const auto guard = armed();
    QVERIFY(guard->setAccess(office(), m_error));
    windows().fail = [](const QString& name) { return name == "FilterAdd" ? DWORD(0x80320012) : DWORD(0); };
    QVERIFY(!guard->setAccess(office("10.30.0.0/16", wifi), m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    windows().fail = {};
    QVERIFY(guard->blockNow(gateway, m_error)); // tries again what is still wanted
    QCOMPARE(windows().texts(), sorted(block() + pinned(known) + exceptions("10.30.0.0/16", wifi)));
}

// Windows does not answer when it is asked for exceptions of an earlier run.
void WindowsGuardTest::aHiccupIsNoErrorIfAllIsThere()
{
    int calls = 0;
    windows().fail = [&](const QString& name) { return name == "ProviderGet" && ++calls == 1 ? DWORD(0x80320012) : DWORD(0); };
    const auto guard = service();
    guard->requestEnabled(true);
    QVERIFY2(guard->arm(gateway, m_error), qPrintable(m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    // With an office something is missing now, and that is said.
    QVERIFY(guard->disable(m_error) && guard->setAccess(office(), m_error));
    calls = 0;
    QVERIFY(!guard->blockNow(gateway, m_error));
    QCOMPARE(m_error, QString("The office exceptions could not be applied: WFP read provider failed (0x80320012)"));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    windows().fail = {};
    QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known) + exceptions()));
}

// Opened by a person, then confirmed by the company's server, and the other way
// round: the same traffic, held by another kind of filter.
void WindowsGuardTest::staysOpenWhileItsKindChanges()
{
    const auto guard = armed();
    QVERIFY(guard->setAccess(office(), m_error));
    const auto own = QStringLiteral("[interface=%1 local=10.20.0.0/16]").arg(cable);
    int states = 0;
    windows().committed = [&](const QStringList& now) {
        ++states;
        for (const auto layer : {"connect4", "accept4"})
            QVERIFY(std::any_of(now.cbegin(), now.cend(), [&](const QString& line) { return line.startsWith(layer) && line.endsWith(own); }));
    };
    for (const bool lasting : {false, true, false}) {
        QVERIFY(guard->setAccess(office("10.20.0.0/16", cable, lasting), m_error));
        QCOMPARE(windows().texts(), sorted(block() + pinned(known) + exceptions("10.20.0.0/16", cable, lasting)));
    }
    QCOMPARE(states, 6);
}

void WindowsGuardTest::exceptionsFollowEveryPolicy()
{
    const auto guard = service();
    QVERIFY(guard->setAccess(office(), m_error));
    QCOMPARE(windows().texts(), QStringList()); // remembered; nothing is blocked
    const auto open = [&] { return ids([](const auto& filter) { return filter.weight == 140; }); };
    // The block comes last: it does not cut what runs in the office.
    windows().committed = [&](const QStringList& now) {
        if (!now.contains(block().first())) return;
        for (const auto& line : exceptions()) QVERIFY2(now.contains(line), qPrintable(line));
    };
    guard->requestEnabled(true);
    QVERIFY(guard->arm(gateway, m_error));
    windows().committed = {};
    const auto loaded = open();
    QCOMPARE(loaded.size(), 6);
    QVERIFY(guard->allowDtlsPort(4443, m_error));
    QVERIFY(guard->attachTunnel(adapterName(), "127.0.0.1", {}, m_error));
    QVERIFY(guard->lockTunnel(m_error));
    m_names.addresses << "203.0.113.6";
    QVERIFY(guard->refreshGatewayAddresses(gateway, m_error));
    QVERIFY(guard->prepareConnection(otherGateway, m_error));
    QCOMPARE(open(), loaded); // the very same filters all the time
    QVERIFY(guard->verify(m_error));
}

// Connect in the office: the name servers there give the gateway an inner
// address. Outside it leads nowhere, and perhaps no name server answers.
void WindowsGuardTest::anInnerAddressDoesNotCostTheOneThatIsNeededOutside()
{
    auto guard = armed();
    const auto outer = guard->gatewayCandidate(gateway).addresses;
    QVERIFY(!outer.isEmpty());
    QVERIFY(guard->setAccess(office(), m_error));
    m_names.addresses = {"10.20.0.9"};
    QVERIFY(guard->refreshGatewayAddresses(gateway, m_error));
    QCOMPARE(guard->gatewayCandidate(gateway).addresses, QStringList{"10.20.0.9"} + outer);
    // Outside a gateway that has moved replaces them all, as it always did.
    QVERIFY(guard->setAccess({}, m_error));
    m_names.addresses = {"203.0.113.91"};
    QVERIFY(guard->refreshGatewayAddresses(gateway, m_error));
    QCOMPARE(guard->gatewayCandidate(gateway).addresses, QStringList{"203.0.113.91"});
    QVERIFY(guard->verify(m_error));
}

// The process dies: Windows ends its dynamic session, and nobody else acts.
void WindowsGuardTest::lastingOnesSurviveTheService()
{
    auto guard = armed();
    auto access = office();
    access.links << office("192.168.0.5", wifi, false).links;
    Office::Link machine;
    machine.id = 77;
    machine.kind = Office::Link::Kind::Neighbour;
    machine.addresses << "172.20.0.1/20";
    access.neighbours << machine;
    access.checks << Office::CheckServer{"10.20.0.5", 8443};
    QVERIFY(guard->setAccess(access, m_error));
    guard.reset();
    const auto own = QStringLiteral(" permit 140 persistent [interface=%1 local=10.20.0.0/16]").arg(cable);
    QCOMPARE(windows().texts(), sorted(block() + QStringList{"connect4" + own, "accept4" + own}));
}

void WindowsGuardTest::theNextServiceAdoptsThem()
{
    armed()->setAccess(office(), m_error);
    const auto left = ids([](const auto&) { return true; });
    QCOMPARE(left.size(), 23);
    const auto guard = service();
    QVERIFY(guard->setAccess(office(), m_error)); // before the block is restored, as the service does
    QCOMPARE(ids([](const auto&) { return true; }), left);
    QVERIFY2(guard->restoreBootProtection(m_error) && guard->lockTunnel(m_error) && guard->verify(m_error), qPrintable(m_error));
    QCOMPARE(ids([](const auto& filter) { return !filter.session; }), left);
    QCOMPARE(windows().texts(), sorted(block() + pinned(known) + exceptions()));
}

void WindowsGuardTest::theNextServiceReplacesThem_data()
{
    QTest::addColumn<Office::Access>("access");
    QTest::addColumn<QStringList>("expected");
    QTest::newRow("no office any more") << Office::Access{} << QStringList();
    QTest::newRow("another range") << office("10.30.0.0/16") << exceptions("10.30.0.0/16");
    QTest::newRow("another adapter") << office("10.20.0.0/16", wifi) << exceptions("10.20.0.0/16", wifi);
    QTest::newRow("only by hand") << office("10.20.0.0/16", cable, false) << exceptions("10.20.0.0/16", cable, false);
}

void WindowsGuardTest::theNextServiceReplacesThem()
{
    QFETCH(Office::Access, access);
    QFETCH(QStringList, expected);
    armed()->setAccess(office(), m_error);
    const auto guard = service();
    QVERIFY(guard->setAccess(access, m_error));
    QVERIFY2(guard->restoreBootProtection(m_error), qPrintable(m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known) + expected));
    QVERIFY(guard->verify(m_error));
}

void WindowsGuardTest::leftoversOfNobodyAreFoundAndRepaired()
{
    armed()->setAccess(office(), m_error);
    const auto guard = service();
    QVERIFY(guard->restoreBootProtection(m_error));
    // An office permit appears that nobody expects, and one that is expected is gone.
    auto foreign = service();
    QVERIFY(foreign->setAccess(office("10.40.0.0/16"), m_error));
    foreign->requestEnabled(true);
    QVERIFY(!foreign->arm(gateway, m_error)); // it sees what "guard" has loaded
    foreign.reset();
    QCOMPARE(windows().texts([](const auto& filter) { return filter.weight == 140; }).size(), 2);
    QVERIFY(!guard->verify(m_error));
    QCOMPARE(m_error, QString("The complete IPv4/IPv6 policy could not be verified"));
    QVERIFY(guard->setAccess({}, m_error));
    QVERIFY(guard->verify(m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));

    // Each filter that is not part of the block itself comes back.
    QVERIFY(guard->setAccess(office(), m_error));
    const auto expected = sorted(block() + pinned(known) + exceptions());
    QCOMPARE(windows().texts(), expected);
    for (const auto& lost : expected) {
        if (block().contains(lost)) continue;
        auto stranger = windows().filters.take(*ids([&](const auto& filter) { return FakeWfp::text(filter) == lost; }).cbegin());
        QVERIFY2(!guard->verify(m_error), qPrintable(lost));
        // The right number is not enough: another one of ours is in its place.
        stranger.id = 1;
        stranger.key.data4[7] ^= 1;
        windows().filters.insert(stranger.id, stranger);
        QVERIFY2(!guard->verify(m_error), qPrintable(lost));
        // One that does not last ends with the process it belongs to.
        if (stranger.session) windows().filters.remove(stranger.id);
        QVERIFY2(guard->blockNow(gateway, m_error), qPrintable(m_error + ": " + lost));
        QCOMPARE(windows().texts(), expected);
        QVERIFY(!windows().filters.contains(stranger.id));
    }
}

// The block outlives a restart, and the number of a volume does not have to.
// Without its own permit svchost.exe gets no address: no VPN, and nothing that
// a person could open by hand.
void WindowsGuardTest::anAddressIsGivenOutAlsoWhenTheSystemVolumeHasAnotherNumber()
{
    armed()->setAccess(office(), m_error);
    windows().volume = "volume4/";
    auto expected = block();
    QCOMPARE(expected.replaceInStrings("[app=svchost.exe", "[app=volume4/svchost.exe").size(), 21);
    // Never a moment without the block, or without a permit of this kind.
    windows().committed = [](const QStringList& now) {
        QCOMPARE(now.filter(" block 1 persistent").size(), 4);
        QCOMPARE(now.filter("svchost.exe").size(), 4);
    };
    const auto guard = service();
    QVERIFY(guard->setAccess(office(), m_error));
    QVERIFY2(guard->restoreBootProtection(m_error) && guard->lockTunnel(m_error) && guard->verify(m_error), qPrintable(m_error));
    QCOMPARE(windows().texts(), sorted(expected + pinned(known) + exceptions()));
    // Once is enough.
    const auto left = ids([](const auto& filter) { return !filter.session; });
    QVERIFY(guard->lockTunnel(m_error));
    QCOMPARE(ids([](const auto& filter) { return !filter.session; }), left);
    // Not known: what is there stays, and closed is closed.
    windows().volume = "volume5/";
    windows().fail = [calls = 0](const QString& name) mutable { return name == "AppId" && ++calls == 1 ? DWORD(0x80320012) : DWORD(0); };
    QVERIFY2(guard->lockTunnel(m_error), qPrintable(m_error));
    windows().fail = {};
    QCOMPARE(ids([](const auto& filter) { return !filter.session; }), left);
    windows().committed = {};
}

// The start of the service ends early when it cannot read its file. The block
// stays as it is, but not with the exceptions of another time.
void WindowsGuardTest::aDamagedFileKeepsNoOldException()
{
    for (const bool gone : {false, true}) {
        armed()->setAccess(office(), m_error);
        QFile file(stateFile());
        QVERIFY(gone ? file.remove() : file.open(QIODevice::WriteOnly) && file.write("{") == 1);
        file.close();
        const auto guard = service();
        QVERIFY(guard->setAccess(office("10.30.0.0/16"), m_error));
        QVERIFY(!guard->restoreBootProtection(m_error));
        QVERIFY(guard->isArmed() && guard->isRequested());
        QCOMPARE(windows().texts(), sorted(block() + exceptions("10.30.0.0/16")));
        QVERIFY2(guard->verify(m_error), qPrintable(m_error));
        QVERIFY2(guard->disable(m_error), qPrintable(m_error)); // nobody is locked in
        QVERIFY(windows().filters.isEmpty());
    }
}

void WindowsGuardTest::offRemovesEverything()
{
    const auto guard = armed();
    auto access = office();
    access.checks << Office::CheckServer{"10.20.0.5", 8443};
    QVERIFY(guard->setAccess(access, m_error));
    QVERIFY2(guard->disable(m_error), qPrintable(m_error));
    QVERIFY(windows().filters.isEmpty() && !windows().provider && !windows().sublayer);
    QCOMPARE(guard->access(), access); // for the next block
    QCOMPARE(saved().value("enabled").toBool(true), false);
    QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known) + exceptions() + QStringList{toGateway("10.20.0.5", 8443)}));
}

// --- the fuse -------------------------------------------------------------------

void WindowsGuardTest::closesWithoutAnyAddress()
{
    const auto guard = service();
    QVERIFY2(guard->blockNow(gateway, m_error), qPrintable(m_error));
    QCOMPARE(windows().texts(), sorted(block()));
    QVERIFY(guard->isArmed() && guard->isRequested() && guard->verify(m_error));
    QCOMPARE(m_names.questions.load(), 0);
    QCOMPARE(guard->gatewayStatus().notice, QString("gateway-unresolved"));
    QCOMPARE(guard->gatewayStatus().host, QString("vpn.example.com"));
    QCOMPARE(guard->gatewayStatus().noticeDetail, QString("the name has not been looked up yet"));
    QCOMPARE(saved(), (QJsonObject{{"schema", 2}, {"enabled", true}, {"host", "vpn.example.com"}, {"port", 443}, {"addresses", QJsonArray()}}));
    // The next Connect asks under the block, through its temporary permits.
    QStringList during;
    m_names.meanwhile = [&] { during = windows().texts([](const auto& filter) { return filter.weight == 200; }); };
    QVERIFY2(guard->prepareConnection(gateway, m_error), qPrintable(m_error));
    QCOMPARE(during, sorted({toGateway("192.0.2.53", 53), toGateway("192.0.2.53", 53, false)}));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
}

void WindowsGuardTest::closesWithTheRememberedAddresses()
{
    QVERIFY(armed()->disable(m_error));
    // Another process, as after a restart of the computer.
    const auto guard = service();
    QVERIFY(guard->restoreBootProtection(m_error));
    QVERIFY(windows().filters.isEmpty());
    QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    QCOMPARE(m_names.questions.load(), 1); // the one of armed()
    QCOMPARE(guard->gatewayStatus().notice, QString());
    // A server without a name needs nobody.
    QVERIFY(guard->disable(m_error) && guard->blockNow(QUrl("https://198.51.100.7:8443"), m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned({"198.51.100.7"}, 8443)));
}

void WindowsGuardTest::closesRightAfterOff()
{
    const auto guard = armed();
    // The service calls OFF again and again while the computer is in the office.
    for (int turn = 0; turn < 3; ++turn) QVERIFY(guard->disable(m_error));
    QCOMPARE(savedAddresses(), known);
    QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    QCOMPARE(saved().value("enabled").toBool(), true);

}

// Whoever gets the lock first: what was asked for last is what remains.
void WindowsGuardTest::theLastCommandWins()
{
    QSemaphore working, go;
    std::atomic<bool> hold{false}; // the next transaction waits for "go"
    std::atomic<bool> closed{false}, opened{false};
    const auto guard = armed();
    windows().committed = [&, first = block().first()](const QStringList& now) {
        (now.contains(first) ? closed : opened) = true;
        if (!hold.exchange(false)) return;
        working.release();
        go.tryAcquire(1, 3000);
    };
    const auto on = [&] { QString error; return guard->blockNow(gateway, error); };
    const auto off = [&] { QString error; return guard->disable(error); };

    for (int turn = 0; turn < 20; ++turn) {
        // Something else is at work while OFF comes, and then the fuse.
        hold = true;
        auto other = std::async(std::launch::async, [&] { QString error; return guard->setAccess(turn % 2 ? Office::Access{} : office(), error); });
        QVERIFY(working.tryAcquire(1, 3000));
        auto first = std::async(std::launch::async, off);
        QTRY_VERIFY(!guard->isRequested());
        auto second = std::async(std::launch::async, on);
        QTRY_VERIFY(guard->isRequested());
        go.release();
        QVERIFY(other.get() && first.get() && second.get());
        QVERIFY(guard->isArmed() && guard->isRequested() && guard->verify(m_error));
        QCOMPARE(saved().value("enabled").toBool(), true);
        QCOMPARE(savedAddresses(), known);
        QVERIFY(!opened); // not for a moment
    }
    // The other way round, while an earlier OFF is at work.
    hold = true;
    auto other = std::async(std::launch::async, off);
    QVERIFY(working.tryAcquire(1, 3000));
    auto first = std::async(std::launch::async, on);
    QTRY_VERIFY(guard->isRequested());
    auto second = std::async(std::launch::async, off);
    QTRY_VERIFY(!guard->isRequested());
    closed = false;
    go.release();
    QVERIFY(other.get() && first.get() && second.get());
    QVERIFY(!guard->isArmed() && !guard->isRequested() && windows().filters.isEmpty());
    QCOMPARE(saved().value("enabled").toBool(true), false);
    QVERIFY(!closed);
}

// The service repeats a start that failed. What is asked for meanwhile is newer
// than the saved intent, which the restore reads after that.
void WindowsGuardTest::aCommandIsNewerThanTheFile()
{
    const auto restoreDuring = [&](NetworkGuard& guard, bool command) {
        bool asked = false;
        windows().fail = [&](const QString& name) {
            if (name == "ProviderGet" && !asked) guard.requestEnabled(command), asked = true;
            return DWORD(0);
        };
        const bool restored = guard.restoreBootProtection(m_error);
        windows().fail = {};
        return restored && asked;
    };
    armed(); // ON is saved
    const auto off = service();
    QVERIFY(restoreDuring(*off, false));
    QVERIFY(!off->isRequested() && !off->isArmed() && windows().filters.isEmpty());
    QCOMPARE(saved().value("enabled").toBool(true), false);
    QCOMPARE(savedAddresses(), known);

    const auto on = service(); // now OFF is saved
    QVERIFY(restoreDuring(*on, true));
    QVERIFY(on->isRequested() && !on->isArmed()); // the call that waits loads it, with its own gateway
    QVERIFY(on->arm(gateway, m_error) && on->isArmed());
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
}

void WindowsGuardTest::closesForTheSavedGateway()
{
    const auto guard = service();
    QVERIFY(guard->blockNow({}, m_error));
    QCOMPARE(guard->gatewayStatus().notice, QString("no-gateway"));
    QCOMPARE(windows().texts(), sorted(block()));
    QVERIFY(guard->disable(m_error));
    guard->requestEnabled(true);
    QVERIFY(guard->arm(gateway, m_error) && guard->disable(m_error));
    for (const auto& nobody : {QUrl(), QUrl("http://vpn.example.net"), QUrl("vpn.example.net"), QUrl("https://vpn.example.net:0")}) {
        QVERIFY(guard->blockNow(nobody, m_error));
        QCOMPARE(guard->gatewayStatus().host, QString("vpn.example.com"));
        QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    }
}

void WindowsGuardTest::closesForAnotherGateway()
{
    const auto guard = armed();
    // Nothing is known about the other one: the block that is there stays.
    QVERIFY(guard->blockNow(otherGateway, m_error));
    QCOMPARE(guard->gatewayStatus().host, QString("vpn.example.com"));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    QCOMPARE(savedAddresses(), known);
    // Known since the session that runs now.
    guard->noteSessionPeer("other.example.com", 8443, "203.0.113.77");
    windows().fail = [](const QString& name) { return name == "FilterAdd" ? DWORD(0x80320012) : DWORD(0); };
    QVERIFY(!guard->blockNow(otherGateway, m_error));
    windows().fail = {};
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    QVERIFY(guard->blockNow(otherGateway, m_error));
    QCOMPARE(guard->gatewayStatus().host, QString("other.example.com"));
    QCOMPARE(windows().texts(), sorted(block() + pinned({"203.0.113.77"}, 8443)));
    QCOMPARE(m_names.questions.load(), 1);

    // A block for a gateway without an address has nothing to lose.
    const auto second = service();
    QVERIFY(guard->disable(m_error) && second->blockNow(QUrl("https://unknown.example.com"), m_error));
    QCOMPARE(second->gatewayStatus().host, QString("unknown.example.com"));
    QVERIFY(second->blockNow(gateway, m_error));
    QCOMPARE(second->gatewayStatus().host, QString("vpn.example.com"));
    QVERIFY(second->disable(m_error));
}

void WindowsGuardTest::closesDuringASession()
{
    QVERIFY(armed()->disable(m_error));
    const auto guard = service();
    QVERIFY(guard->restoreBootProtection(m_error));
    // A session made while the computer was open.
    guard->noteSessionPeer("vpn.example.com", 443, "203.0.113.9");
    QVERIFY(guard->allowDtlsPort(4443, m_error));
    QVERIFY(guard->attachTunnel(adapterName(), "127.0.0.1", {}, m_error));
    QVERIFY(windows().filters.isEmpty());
    QVERIFY2(guard->blockNow(gateway, m_error), qPrintable(m_error));
    QVERIFY(guard->hasTunnel() && guard->verify(m_error));
    QCOMPARE(guard->gatewayCandidate(gateway).addresses, QStringList("203.0.113.9") + known); // the one in use comes first
    auto expected = block() + pinned(QStringList("203.0.113.9") + known);
    for (const auto& address : QStringList("203.0.113.9") + known) expected << toGateway(address, 4443, false);
    QCOMPARE(windows().texts([](const auto& filter) { return filter.weight != 150; }), sorted(expected));
    QCOMPARE(windows().texts([](const auto& filter) { return filter.weight == 150; }).size(), 2);

    // The gateway has sent the session to another server: that one stays as well.
    QVERIFY(guard->disable(m_error));
    guard->noteSessionPeer("node3.example.com", 443, "203.0.113.33");
    QVERIFY(guard->blockNow(gateway, m_error));
    const auto node = windows().texts([](const auto& filter) { return filter.conditions.contains("remote=203.0.113.33"); });
    QCOMPARE(node, sorted({toGateway("203.0.113.33"), toGateway("203.0.113.33", 443, false), toGateway("203.0.113.33", 4443, false)}));
    windows().calls.clear();
    QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(touched(), 0);
    // The session is over, and so is its adapter.
    QVERIFY(guard->lockTunnel(m_error));
    QVERIFY(guard->disable(m_error) && guard->blockNow(gateway, m_error));
    QVERIFY(!guard->hasTunnel());
    QVERIFY(windows().texts([](const auto& filter) { return filter.weight == 150 || filter.conditions.contains("remote=203.0.113.33"); }).isEmpty());
}

void WindowsGuardTest::closedIsClosed()
{
    const auto guard = service();
    QVERIFY(guard->blockNow(gateway, m_error));
    const auto written = QFileInfo(stateFile()).lastModified();
    windows().calls.clear();
    for (int turn = 0; turn < 3; ++turn) QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(touched(), 0);
    QCOMPARE(QFileInfo(stateFile()).lastModified(), written);
}

void WindowsGuardTest::closesAgainAfterAFailure_data()
{
    QTest::addColumn<QString>("function");
    QTest::addColumn<int>("call");
    QTest::newRow("no engine") << "EngineOpen" << 1;
    QTest::newRow("no dynamic session") << "EngineOpen" << 2;
    QTest::newRow("provider") << "ProviderAdd" << 1;
    QTest::newRow("sublayer") << "SubLayerAdd" << 1;
    QTest::newRow("no transaction") << "TransactionBegin" << 1;
    QTest::newRow("first filter") << "FilterAdd" << 1;
    QTest::newRow("last filter of the block") << "FilterAdd" << 21;
    QTest::newRow("commit of the block") << "TransactionCommit" << 1;
    QTest::newRow("gateway") << "FilterAdd" << 23;
    QTest::newRow("commit of the gateway") << "TransactionCommit" << 2;
}

void WindowsGuardTest::closesAgainAfterAFailure()
{
    QFETCH(QString, function);
    QFETCH(int, call);
    QVERIFY(armed()->disable(m_error));
    const auto guard = service();
    if (function != "EngineOpen") QVERIFY(guard->restoreBootProtection(m_error));
    int left = call;
    windows().fail = [&](const QString& name) { return name == function && !--left ? DWORD(0x80320012) : DWORD(0); };
    QVERIFY(!guard->blockNow(gateway, m_error));
    QVERIFY2(m_error.startsWith("WFP "), qPrintable(m_error));
    windows().fail = {};
    QCOMPARE(left, 0);
    // Wanted, in memory and on the disk, whatever Windows said.
    QVERIFY(guard->isRequested());
    QCOMPARE(saved().value("enabled").toBool(), true);
    // The block is there as a whole or not at all, and the next try completes it.
    const auto blocks = windows().texts([](const auto& filter) { return !filter.permit; }).size();
    QVERIFY(blocks == 0 || blocks == 4);
    QCOMPARE(guard->isArmed(), blocks == 4);
    QVERIFY2(guard->blockNow(gateway, m_error), qPrintable(m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    QVERIFY(guard->verify(m_error));
}

void WindowsGuardTest::closesWithAFullDisk()
{
    const auto guard = service();
    folderFails = true;
    QVERIFY(!guard->blockNow(gateway, m_error));
    QCOMPARE(m_error, QString("Unsafe WFP state directory"));
    QVERIFY(guard->isArmed() && guard->isRequested());
    QCOMPARE(windows().texts(), sorted(block()));
    folderFails = false;
    QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(saved().value("enabled").toBool(), true);
    // From now on an ON is saved. It closes at the next start as well, so a new
    // address that cannot be written down is no failure.
    folderFails = true;
    guard->noteSessionPeer("vpn.example.com", 443, "203.0.113.9");
    QVERIFY2(guard->blockNow(gateway, m_error), qPrintable(m_error));
    QCOMPARE(m_error, QString());
    QCOMPARE(windows().texts(), sorted(block() + pinned({"203.0.113.9"})));
    QCOMPARE(savedAddresses(), QStringList());
    // A saved OFF does not: the next start would open the network.
    folderFails = false;
    QVERIFY(guard->disable(m_error));
    folderFails = true;
    QVERIFY(!guard->blockNow(gateway, m_error));
    QCOMPARE(m_error, QString("Unsafe WFP state directory"));
    QVERIFY(guard->isArmed() && guard->isRequested());
    folderFails = false;
    storageFails = true;
    QVERIFY(!guard->disable(m_error)); // said, but open
    QCOMPARE(m_error, QString("Protection removed, but the OFF state could not be saved: the disk is full"));
    QVERIFY(windows().filters.isEmpty());
}

void WindowsGuardTest::closesEvenIfAnExceptionFails()
{
    const auto guard = service();
    QVERIFY(guard->setAccess(office(), m_error));
    windows().refuse = [](const FakeWfp::Filter& filter) { return filter.weight == 140; };
    QVERIFY(!guard->blockNow(gateway, m_error));
    QVERIFY2(m_error.startsWith("The office exceptions could not be applied: WFP add filter failed"), qPrintable(m_error));
    QCOMPARE(windows().texts(), sorted(block()));
    windows().refuse = {};
    QVERIFY(guard->isArmed() && guard->isRequested());
    QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(windows().texts(), sorted(block() + exceptions()));
}

// What NetworkService does with the decision, see OfficeFirewall.h.
void WindowsGuardTest::onlyWhatIsRefusedStaysClosed()
{
    auto wanted = office();
    Office::Link machines;
    machines.kind = Office::Link::Kind::Neighbour;
    machines.id = wifi;
    machines.addresses << "172.28.0.1/20";
    wanted.neighbours << machines;
    const auto beside = [](const FakeWfp::Filter& filter) { return filter.conditions.filter(QString::number(wifi)).size() > 0; };

    // The office is open, the machines are not, and somebody has to try again.
    const auto guard = service();
    windows().refuse = beside;
    auto loaded = Office::load(*guard, wanted, gateway);
    QCOMPARE(loaded.error, QString());
    QVERIFY2(loaded.neighbours.startsWith("The office exceptions could not be applied: "), qPrintable(loaded.neighbours));
    QCOMPARE(windows().texts(), sorted(block() + exceptions()));

    // Windows loads the block also without the exceptions it refuses. That is
    // a closed office and no success.
    windows().refuse = [](const FakeWfp::Filter& filter) { return filter.weight == 140; };
    loaded = Office::load(*guard, office("10.30.0.0/16"), gateway);
    QVERIFY2(loaded.error.startsWith("The office exceptions could not be applied: "), qPrintable(loaded.error));
    QCOMPARE(windows().texts(), sorted(block()));

    windows().refuse = {};
    loaded = Office::load(*guard, wanted, gateway);
    QCOMPARE(loaded.error + loaded.neighbours, QString());
    QVERIFY(windows().texts([&](const auto& filter) { return beside(filter); }).size() > 0);
    QCOMPARE(windows().texts([&](const auto& filter) { return !beside(filter); }), sorted(block() + exceptions()));
}

void WindowsGuardTest::doesNotWaitForANameServer_data()
{
    QTest::addColumn<QString>("asker");
    for (const auto who : {"enable", "connect", "refresh", "redirect"}) QTest::newRow(who) << who;
}

void WindowsGuardTest::doesNotWaitForANameServer()
{
    QFETCH(QString, asker);
    const auto guard = asker == "enable" ? service() : armed();
    if (asker == "connect") QVERIFY(guard->disable(m_error) && guard->blockNow(QUrl("https://new.example.com"), m_error));
    if (asker == "redirect") QVERIFY(guard->setAccess(office(), m_error));
    while (m_names.asked.tryAcquire()) { }
    m_names.waits = true;
    m_names.answered = false;
    m_names.addresses = QStringList{"203.0.113.40"};
    guard->requestEnabled(true);
    auto asking = std::async(std::launch::async, [&]() -> bool {
        QString error;
        if (asker == "enable") return guard->arm(gateway, error);
        if (asker == "connect") return guard->prepareConnection(QUrl("https://new.example.com"), error);
        if (asker == "refresh") return guard->refreshGatewayAddresses(gateway, error);
        struct addrinfo* found = nullptr;
        const bool ok = !guard->resolve("node3.example.com", "443", nullptr, &found);
        if (found) ::freeaddrinfo(found);
        return ok;
    });
    QVERIFY(m_names.asked.tryAcquire(1, 3000));
    // Everything that closes comes through while the name server is silent.
    QVERIFY(guard->setAccess({}, m_error));
    QVERIFY2(guard->blockNow(asker == "connect" ? QUrl("https://new.example.com") : gateway, m_error), qPrintable(m_error));
    QVERIFY(guard->verify(m_error));
    QVERIFY(guard->isArmed());
    QVERIFY(!m_names.answered);
    // The question goes on through its temporary permits, also when the block
    // came after it.
    QCOMPARE(windows().texts([](const auto& filter) { return filter.conditions.contains("port=53"); }),
        sorted({toGateway("192.0.2.53", 53), toGateway("192.0.2.53", 53, false)}));
    m_names.answer.release();
    QVERIFY(asking.get());
    QVERIFY(guard->isArmed() && guard->isRequested() && guard->verify(m_error));
    QVERIFY(windows().texts([](const auto& filter) { return filter.weight == 140 || filter.conditions.contains("port=53"); }).isEmpty());
    QVERIFY(!windows().texts([](const auto& filter) { return filter.conditions.contains("remote=203.0.113.40"); }).isEmpty());
    QCOMPARE(saved().value("enabled").toBool(), true);
}

// The host of the page that shows a login page (PortalWatch), and the way to
// its address for the service alone.
void WindowsGuardTest::anotherNameIsLookedUpThroughTheBlock()
{
    QStringList found{"left over"};
    const auto open = service();
    QVERIFY(open->lookUp("page.example.net", found, m_error));
    QVERIFY(found.isEmpty() && !m_names.questions); // no block, no exception to make
    const auto guard = armed();
    const auto everything = [](const auto&) { return true; };
    const auto closed = windows().texts(everything);
    const auto before = saved();
    m_names.addresses = QStringList{"203.0.113.40"};
    QStringList meanwhile;
    m_names.meanwhile = [&] { meanwhile = windows().texts(everything); };
    QVERIFY2(guard->lookUp("page.example.net", found, m_error), qPrintable(m_error));
    QCOMPARE(found, QStringList{"203.0.113.40"});
    QCOMPARE(sorted(meanwhile), sorted(closed + QStringList{toGateway("192.0.2.53", 53), toGateway("192.0.2.53", 53, false)}));
    QCOMPARE(windows().texts(everything), closed);
    QCOMPARE(saved(), before);
    QVERIFY(guard->gatewayStatus().notice.isEmpty());
    // The address: one filter more, and it goes again.
    Office::Access access;
    access.checks << Office::CheckServer{"203.0.113.40", 80};
    QVERIFY2(guard->setAccess(access, m_error), qPrintable(m_error));
    QCOMPARE(sorted(windows().texts(everything)), sorted(closed + QStringList{toGateway("203.0.113.40", 80)}));
    QVERIFY(guard->verify(m_error));
    QVERIFY2(guard->setAccess({}, m_error), qPrintable(m_error));
    QCOMPARE(windows().texts(everything), closed);
    // No answer is no failure.
    m_names.addresses.clear();
    QVERIFY(guard->lookUp("page.example.net", found, m_error));
    QVERIFY(found.isEmpty() && m_error.isEmpty());
    QCOMPARE(windows().texts(everything), closed);
    // Windows takes no filter: nobody is asked, and it is said.
    const int questions = m_names.questions;
    windows().fail = [](const QString& name) { return name == "FilterAdd" ? DWORD(0x80320012) : DWORD(0); };
    QVERIFY(!guard->lookUp("page.example.net", found, m_error));
    QVERIFY(!m_error.isEmpty());
    QCOMPARE(m_names.questions.load(), questions);
    windows().fail = {};
    QVERIFY2(guard->blockNow(gateway, m_error), qPrintable(m_error));
    QCOMPARE(sorted(windows().texts(everything)), sorted(closed));
}

// What the status says about the gateway is not about that other name.
void WindowsGuardTest::anotherNameSaysNothingAboutTheGateway()
{
    const auto guard = service();
    m_names.addresses.clear();
    QVERIFY2(guard->blockNow(gateway, m_error), qPrintable(m_error));
    const QString nobodyAsked("the name has not been looked up yet");
    QCOMPARE(guard->gatewayStatus().noticeDetail, nobodyAsked);
    QStringList found;
    QVERIFY(guard->lookUp("page.example.net", found, m_error) && m_names.questions == 1);
    QVERIFY2(guard->blockNow(otherGateway, m_error), qPrintable(m_error));
    QCOMPARE(guard->gatewayStatus().host, QString("other.example.com"));
    QCOMPARE(guard->gatewayStatus().noticeDetail, nobodyAsked);
}

// "Always" is being switched on and its name server is silent. Meanwhile the
// computer comes into a foreign network and Windows refuses the block: when
// enabling gives up, it must not write down OFF.
void WindowsGuardTest::enablingNeverUndoesTheFuse()
{
    const auto guard = service();
    m_names.waits = true;
    m_names.addresses.clear();
    guard->requestEnabled(true);
    auto enabling = std::async(std::launch::async, [&] { QString error; return guard->arm(gateway, error); });
    QVERIFY(m_names.asked.tryAcquire(1, 3000));
    windows().fail = [](const QString& name) { return name == "FilterAdd" ? DWORD(0x80320012) : DWORD(0); };
    QVERIFY(!guard->blockNow(gateway, m_error));
    m_names.answer.release();
    QVERIFY(!enabling.get());
    windows().fail = {};
    QVERIFY(guard->isRequested());
    QCOMPARE(saved().value("enabled").toBool(), true);
    // The same without a fuse: nothing is installed, so OFF is right.
    m_names.waits = false;
    QVERIFY(guard->disable(m_error));
    guard->requestEnabled(true);
    QVERIFY(!guard->arm(gateway, m_error));
    QCOMPARE(saved().value("enabled").toBool(true), false);
}

void WindowsGuardTest::offDoesNotWaitForANameServer()
{
    const auto guard = service();
    m_names.waits = true;
    guard->requestEnabled(true);
    auto enabling = std::async(std::launch::async, [&] { QString error; return guard->arm(gateway, error); });
    QVERIFY(m_names.asked.tryAcquire(1, 3000));
    QVERIFY(guard->disable(m_error));
    QVERIFY(!m_names.answered);
    m_names.answer.release();
    QVERIFY(enabling.get()); // nothing is wanted any more
    QVERIFY(!guard->isArmed() && !guard->isRequested());
    QVERIFY(windows().filters.isEmpty());
    QCOMPARE(saved().value("enabled").toBool(true), false);
}

// --- the gateway of tomorrow ------------------------------------------------------

void WindowsGuardTest::remembersTheGatewayWhileOpen()
{
    const auto guard = service();
    QVERIFY(guard->restoreBootProtection(m_error));
    QVERIFY(guard->rememberGateway(gateway, m_error));
    QVERIFY(windows().filters.isEmpty());
    QCOMPARE(saved(), (QJsonObject{{"schema", 2}, {"enabled", false}, {"host", "vpn.example.com"}, {"port", 443}, {"addresses", QJsonArray::fromStringList(known)}}));
    // Without an answer, or with a shorter one, nothing changes.
    m_names.addresses.clear();
    QVERIFY(guard->rememberGateway(gateway, m_error) && m_error.isEmpty());
    m_names.addresses = QStringList(known.first());
    QVERIFY(guard->rememberGateway(gateway, m_error));
    QCOMPARE(savedAddresses(), known);
    // A new address: what is still published keeps its place.
    m_names.addresses = QStringList{"203.0.113.6", "203.0.113.5"};
    QVERIFY(guard->rememberGateway(gateway, m_error));
    QCOMPARE(savedAddresses(), QStringList({"203.0.113.5", "203.0.113.6"}));
    storageFails = true;
    m_names.addresses << "203.0.113.7";
    QVERIFY(!guard->rememberGateway(gateway, m_error));
    QCOMPARE(m_error, QString("the disk is full"));
    storageFails = false;
    const int asked = m_names.questions;
    for (const auto& nobody : {QUrl(), QUrl("https://198.51.100.7")}) QVERIFY(guard->rememberGateway(nobody, m_error));
    QCOMPARE(m_names.questions.load(), asked);
    QVERIFY(guard->blockNow(gateway, m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned({"203.0.113.5", "203.0.113.6", "203.0.113.7"})));
    // Another one, asked with the resolver of the system where there is one.
    QVERIFY(guard->disable(m_error));
    guard->setSystemLookup([](const QString& host, QString&) { return host == "other.example.com" ? QStringList("203.0.113.88") : QStringList(); });
    QVERIFY(guard->rememberGateway(otherGateway, m_error));
    QCOMPARE(m_names.questions.load(), asked);
    QCOMPARE(saved().value("host").toString(), QString("other.example.com"));
    QCOMPARE(saved().value("port").toInt(), 8443);
    QCOMPARE(savedAddresses(), QStringList("203.0.113.88"));
}

void WindowsGuardTest::remembersTheGatewayUnderAnOpenBlock()
{
    const auto guard = armed();
    QVERIFY(guard->setAccess(office(), m_error));
    guard->noteSessionPeer("vpn.example.com", 443, "2001:db8::5");
    const auto open = ids([](const auto& filter) { return filter.weight != 200; });
    m_names.addresses = QStringList{"203.0.113.6", "203.0.113.5"};
    bool blocked = true;
    m_names.meanwhile = [&] { QString error; blocked = !guard->verify(error); }; // no lock is held
    QVERIFY(guard->rememberGateway(gateway, m_error));
    m_names.meanwhile = {};
    QVERIFY(!blocked);
    // The address a session uses stays first, although nobody publishes it now.
    QCOMPARE(savedAddresses(), QStringList({"2001:db8::5", "203.0.113.5", "203.0.113.6"}));
    QCOMPARE(windows().texts(), sorted(block() + pinned({"2001:db8::5", "203.0.113.5", "203.0.113.6"}) + exceptions()));
    QCOMPARE(ids([](const auto& filter) { return filter.weight != 200; }), open);
    QCOMPARE(saved().value("enabled").toBool(), true);
    // Another gateway only when no session runs.
    QVERIFY(guard->rememberGateway(otherGateway, m_error));
    QCOMPARE(guard->gatewayStatus().host, QString("vpn.example.com"));
    QVERIFY(guard->lockTunnel(m_error));
    QVERIFY(guard->rememberGateway(otherGateway, m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned({"203.0.113.6", "203.0.113.5"}, 8443) + exceptions()));
}

void WindowsGuardTest::remembersNothingWhileClosed()
{
    const auto guard = armed();
    m_names.addresses = QStringList("198.51.100.66");
    const int asked = m_names.questions;
    QVERIFY(guard->rememberGateway(gateway, m_error));
    QCOMPARE(m_names.questions.load(), asked);
    // Closed while the name server was thinking: the answer may come from there.
    QVERIFY(guard->setAccess(office(), m_error));
    m_names.meanwhile = [&] { QString error; guard->setAccess({}, error); };
    QVERIFY(guard->rememberGateway(gateway, m_error));
    QCOMPARE(m_names.questions.load(), asked + 1);
    QCOMPARE(savedAddresses(), known);
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    m_names.meanwhile = [&] { QString error; guard->blockNow(gateway, error); };
    QVERIFY(guard->disable(m_error) && guard->rememberGateway(gateway, m_error));
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    // Wanted, but Windows refused it: the network is open by accident.
    m_names.meanwhile = {};
    QVERIFY(guard->disable(m_error));
    windows().fail = [](const QString& name) { return name == "FilterAdd" ? DWORD(0x80320012) : DWORD(0); };
    QVERIFY(!guard->blockNow(gateway, m_error));
    windows().fail = {};
    QVERIFY(guard->rememberGateway(gateway, m_error));
    QCOMPARE(savedAddresses(), known);
}

void WindowsGuardTest::remembersNoInnerAddress()
{
    const auto guard = service();
    m_names.addresses = QStringList{"10.20.0.80", "fd00::80", "203.0.113.6"};
    QVERIFY(guard->rememberGateway(gateway, m_error));
    QCOMPARE(savedAddresses(), QStringList("203.0.113.6"));
    m_names.addresses = QStringList("10.20.0.80");
    QVERIFY(guard->rememberGateway(gateway, m_error));
    QCOMPARE(savedAddresses(), QStringList("203.0.113.6"));
}

// In a hotel that answers no name the person tries another server of the list,
// in vain, and goes back to the one that was looked up in the office.
void WindowsGuardTest::anotherServerDoesNotCostTheKnownOne()
{
    const auto guard = service();
    QVERIFY(guard->rememberGateway(gateway, m_error));
    QVERIFY(guard->blockNow(gateway, m_error));
    m_names.addresses.clear();
    QString code;
    QVERIFY(!guard->prepareConnection(otherGateway, m_error, &code));
    QCOMPARE(code, QString("gateway-unresolved-blocked"));
    const int asked = m_names.questions;
    QVERIFY2(guard->prepareConnection(gateway, m_error), qPrintable(m_error));
    QCOMPARE(m_names.questions.load(), asked);
    QCOMPARE(guard->gatewayCandidate(gateway).addresses, known);
    QCOMPARE(windows().texts(), sorted(block() + pinned(known)));
    QCOMPARE(savedAddresses(), known);
}

// It runs in a process of its own and knows nothing but the file.
void WindowsGuardTest::theRecoveryKeepsTheGateway()
{
    armed()->setAccess(office(), m_error);
    QCOMPARE(windows().filters.size(), 23);
    QVERIFY(service()->disable(m_error));
    QVERIFY(windows().filters.isEmpty());
    QCOMPARE(savedAddresses(), known);
    QCOMPARE(saved().value("enabled").toBool(true), false);
    // A file that nobody can read does not keep the computer closed.
    QFile file(stateFile());
    QVERIFY(file.open(QIODevice::WriteOnly) && file.write("{") == 1);
    file.close();
    armed();
    QVERIFY(file.open(QIODevice::WriteOnly) && file.write("{") == 1);
    file.close();
    QVERIFY(service()->disable(m_error));
    QVERIFY(windows().filters.isEmpty());
    QCOMPARE(saved().value("enabled").toBool(true), false);
}

// It cannot be ended and keeps the permits of its own session.
void WindowsGuardTest::theRecoveryOpensBesideAServiceThatHangs()
{
    auto hanging = armed();
    const auto permits = ids([](const FakeWfp::Filter& filter) { return filter.session != 0; });
    QVERIFY(!permits.isEmpty());
    QVERIFY(!service()->disable(m_error)); // not all of it is gone, and it says so
    QCOMPARE(ids([](const FakeWfp::Filter&) { return true; }), permits);
    QCOMPARE(saved().value("enabled").toBool(true), false);
    // When it is gone after all, nothing is left.
    hanging.reset();
    QVERIFY2(service()->disable(m_error), qPrintable(m_error));
    QVERIFY(windows().filters.isEmpty());
}

void WindowsGuardTest::whatIsReported()
{
    auto guard = armed();
    const auto count = [&](const char* name) { return guard->diagnostics().value(QLatin1String(name)).toInt(-1); };
    QCOMPARE(count("officeFilterCount"), 0);
    QCOMPARE(count("ownedFilterCount"), 25);
    auto access = office();
    access.links << office("192.168.0.5", wifi, false).links;
    access.checks << Office::CheckServer{"10.20.0.5", 8443};
    QVERIFY(guard->setAccess(access, m_error));
    QCOMPARE(count("officeFilterCount"), 12);
    QCOMPARE(count("officeLastingCount"), 2);
    QCOMPARE(count("persistentBlockLayers"), 4);
    QCOMPARE(count("dynamicPermitCount"), 4);
    QCOMPARE(count("ownedFilterCount"), 21 + 4 + 12 + 1);
    // Another process sees what lasts.
    guard.reset();
    guard = service();
    QCOMPARE(count("officeFilterCount"), 2);
}

QTEST_GUILESS_MAIN(WindowsGuardTest)
#include "WindowsGuardTest.moc"
