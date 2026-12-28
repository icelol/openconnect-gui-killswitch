// SPDX-License-Identifier: GPL-2.0-or-later
// Blocking outside the office, the macOS side: what the block lets through
// besides the VPN, and the fuse that closes without asking anybody. The
// firewall is a fake one; only the parser of the real pfctl is used (-n).
#include "NetworkGuard.h"
#include "FakePf.h"
#include "MacPfStates.h"
#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QSemaphore>
#include <QTemporaryDir>
#include <QtEndian>
#include <QtTest>
#include <chrono>
#include <cstring>
#include <future>
#include <netdb.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace {
const QUrl gateway("https://vpn.example.com");

// A laptop on the office Wi-Fi, with a virtual machine and one check server.
Office::Access office(const QString& name = "en0", const QString& own = "10.20.30.40", const QString& subnet = "10.20.30.0/24")
{
    Office::Opening link;
    link.name = name; link.id = 5; link.networks = QStringList{own}; link.subnets = QStringList{subnet};
    Office::Link machines;
    machines.kind = Office::Link::Kind::Neighbour; machines.name = "bridge100"; machines.id = 21;
    machines.addresses = QStringList{"192.168.64.1/24"};
    Office::Access access;
    access.links << link; access.neighbours << machines;
    access.checks << Office::CheckServer{"10.20.0.5", 8443};
    return access;
}

// The laptop at home, where a person has allowed the printers.
Office::LocalNetwork home(const QString& name = "en0", const QString& own = "192.168.1.20", const QString& subnet = "192.168.1.0/24", const QString& router = "192.168.1.1")
{
    return {name, 5, own, subnet, router};
}
Office::Access devices()
{
    Office::Access access;
    access.locals << home();
    return access;
}

// What is left of it in any other network: the check servers are asked everywhere.
Office::Access outside()
{
    auto access = office();
    access.links.clear(); access.neighbours.clear();
    return access;
}

// One computer: its firewall, its files and the service that runs on it.
struct Computer {
    QTemporaryDir directory;
    FakePf pf;
    QStringList loaded; // every text that was loaded into the anchor, in order
    QStringList answer{"203.0.113.80"}, blockedAnswer{"203.0.113.90"};
    std::atomic<int> lookups{0}, blockedLookups{0};
    std::function<void()> whileAsking;
    std::function<bool(const QStringList&)> fault; // true: this call of pfctl fails
    struct Cleanup { NetworkGuard::Policy policy; bool trusted; };
    QList<Cleanup> cleanups;
    QStringList log;
    QString error;
    std::unique_ptr<NetworkGuard> service;

    Computer() { start(); }
    QString state() const { return directory.filePath("state.json"); }
    QString boot() const { return directory.filePath("boot.json"); }

    // Also what a restart of the service is: the firewall and the files stay.
    void start()
    {
        service = std::make_unique<NetworkGuard>([this](const QStringList& args, const QByteArray& input) {
                if (fault && fault(args)) return NetworkGuard::Result{1, {}, "injected fault"};
                if (args.contains("-f") && !args.contains("-n")) loaded << QString::fromUtf8(input);
                return pf(args, input);
            }, state(), boot(), [this](const NetworkGuard::Policy& policy, bool trusted, QString& problem) {
                cleanups << Cleanup{policy, trusted};
                if (pf.flushFails) problem = "injected cleanup failure";
                return !pf.flushFails;
            }, [this](const QString&, const QStringList&, QString&) { ++blockedLookups; return blockedAnswer; }, QStringList{"192.0.2.53"});
        service->setSystemLookup([this](const QString&, QString& detail) {
            ++lookups;
            if (whileAsking) whileAsking();
            detail = "a fake resolver";
            return answer;
        });
        service->setLog([this](const QString& line) { log << line; });
    }
    void restartComputer()
    {
        QFile::remove(state());
        pf.installed.clear(); pf.enabled = false;
        start();
    }
    // The service in its two ordinary states inside the office.
    bool openWithoutBlock() { return service->disable(error); }
    bool openInTheBlock() { return service->setAccess(office(), error) && service->blockNow(gateway, error); }

    NetworkGuard::Policy saved(bool* on = nullptr) const
    {
        NetworkGuard::Policy policy; bool enabled = false; QString problem;
        if (!NetworkGuard::readBootPolicy(boot(), policy, enabled, problem)) policy.host = "unreadable: " + problem;
        if (on) *on = enabled;
        return policy;
    }
    bool savedOn() const { bool on = false; saved(&on); return on; }
    int loads() const { return int(loaded.size()); }
    bool closed() const { return service->isArmed() && pf.enabled && pf.installed.contains("block drop quick all label \"ocgui_ks_block\""); }
    bool asked() const { return lookups || blockedLookups || loaded.join('\n').contains("ocgui_ks_dns"); }
};

QStringList lines(const QString& text) { return text.trimmed().split('\n'); }

QJsonObject json(const QString& path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
}

void write(const QString& path, const QByteArray& bytes)
{
    QFile file(path);
    if (file.open(QIODevice::WriteOnly)) file.write(bytes);
    file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
}

// Changes with every replacement of the file.
ino_t inode(const QString& path)
{
    struct stat info{};
    return ::stat(QFile::encodeName(path).constData(), &info) ? 0 : info.st_ino;
}

NetworkGuard::Policy pinned()
{
    NetworkGuard::Policy policy;
    policy.host = "vpn.example.com"; policy.addresses = QStringList{"203.0.113.10"};
    policy.udpPorts << policy.port;
    return policy;
}

MacPfStates::State nat(const QString& own, const QString& interfaceName = "all")
{
    // A virtual machine talks to a server; the packets leave from "own".
    MacPfStates::State state;
    state.interfaceName = interfaceName; state.family = 2; state.direction = 2; state.protocol = 6;
    state.local = QHostAddress("192.168.64.7"); state.localPort = 50000;
    state.own = QHostAddress(own);
    state.remote = QHostAddress("198.51.100.20"); state.remotePort = 443;
    return state;
}
}

class MacOfficeGuardTest : public QObject {
    Q_OBJECT

    // The lock of another process that is not released: the call waits five
    // seconds for it. That runs next to the other tests.
    struct Busy { bool closed = true, on = false; QString error; int loads = 0; qint64 elapsed = 0; };
    std::future<Busy> m_busy;

    static QString normal(const QString& text) { return NetworkGuard::filterRules(parse(text.toUtf8()).output); }
    static QString officePart(const Office::Access& access, bool tagged = true) { return NetworkGuard::officeRules(access, tagged); }

private slots:
    void initTestCase()
    {
        m_busy = std::async(std::launch::async, [] {
            Computer computer;
            QLockFile other(computer.state() + ".lock");
            other.lock();
            Busy result;
            QElapsedTimer timer; timer.start();
            result.closed = computer.service->blockNow(gateway, result.error);
            result.elapsed = timer.elapsed();
            result.on = computer.savedOn() && computer.service->isRequested();
            result.loads = computer.loads();
            return result;
        });
    }

    // --- The rules ----------------------------------------------------------

    void withoutExceptionsTheRulesAreWhatTheyWere()
    {
        NetworkGuard::Policy policy;
        policy.host = "vpn.example.com"; policy.addresses = QStringList{"203.0.113.10", "2001:db8::10", "198.51.100.7"};
        policy.port = 8443; policy.udpPorts = {8443, 443};
        policy.interfaceName = "utun42"; policy.ipv4 = "10.23.0.2"; policy.ipv6 = "2001:db8:1::2";
        NetworkGuard::Endpoint endpoint;
        endpoint.host = "other.example.com"; endpoint.addresses = QStringList{"192.0.2.20"}; endpoint.port = 444; endpoint.udpPorts = {444};
        policy.sessionEndpoints << endpoint;
        // Printed by version 1.4.2.
        const QString text = R"(pass quick on lo0 all no state label "ocgui_ks_loop"
pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 no state label "ocgui_ks_dhcp4"
pass in quick inet proto udp from any port 67 to any port 68 no state label "ocgui_ks_dhcp4"
pass out quick inet6 proto udp from fe80::/10 port 546 to { fe80::/10, ff02::1:2 } port 547 no state label "ocgui_ks_dhcp6"
pass in quick inet6 proto udp from fe80::/10 port 547 to any port 546 no state label "ocgui_ks_dhcp6"
pass out quick inet6 proto icmp6 from any to { fe80::/10, ff02::/16 } icmp6-type { 133, 135, 136 } no state label "ocgui_ks_ndp"
pass in quick inet6 proto icmp6 from fe80::/10 to any icmp6-type { 134, 135, 136 } no state label "ocgui_ks_ndp"
pass out quick inet proto tcp from any to 198.51.100.7 port 8443 user 0 flags S/SA keep state (if-bound) label "ocgui_ks_gateway"
pass out quick inet proto udp from any to 198.51.100.7 port 8443 user 0 keep state (if-bound) label "ocgui_ks_gateway"
pass out quick inet proto udp from any to 198.51.100.7 port 443 user 0 keep state (if-bound) label "ocgui_ks_gateway"
pass out quick inet6 proto tcp from any to 2001:db8::10 port 8443 user 0 flags S/SA keep state (if-bound) label "ocgui_ks_gateway"
pass out quick inet6 proto udp from any to 2001:db8::10 port 8443 user 0 keep state (if-bound) label "ocgui_ks_gateway"
pass out quick inet6 proto udp from any to 2001:db8::10 port 443 user 0 keep state (if-bound) label "ocgui_ks_gateway"
pass out quick inet proto tcp from any to 203.0.113.10 port 8443 user 0 flags S/SA keep state (if-bound) label "ocgui_ks_gateway"
pass out quick inet proto udp from any to 203.0.113.10 port 8443 user 0 keep state (if-bound) label "ocgui_ks_gateway"
pass out quick inet proto udp from any to 203.0.113.10 port 443 user 0 keep state (if-bound) label "ocgui_ks_gateway"
pass out quick inet proto tcp from any to 192.0.2.20 port 444 user 0 flags S/SA keep state (if-bound) label "ocgui_ks_endpoint"
pass out quick inet proto udp from any to 192.0.2.20 port 444 user 0 keep state (if-bound) label "ocgui_ks_endpoint"
pass out quick on utun42 inet from 10.23.0.2 to any no state label "ocgui_ks_tunnel_out"
pass in quick on utun42 inet from any to 10.23.0.2 no state label "ocgui_ks_tunnel_in"
pass out quick on utun42 inet6 from 2001:db8:1::2 to any no state label "ocgui_ks_tunnel_out"
pass in quick on utun42 inet6 from any to 2001:db8:1::2 no state label "ocgui_ks_tunnel_in"
block drop quick all label "ocgui_ks_block"
)";
        QString error;
        QCOMPARE(NetworkGuard::rules(policy, error), text);
        // Outside only the check servers are added, and the end stays the same.
        policy.access = outside();
        policy.access.checks << Office::CheckServer{"2001:db8::5", 8443} << Office::CheckServer{"10.20.0.4", 443};
        const auto block = text.indexOf("block drop quick all");
        QCOMPARE(NetworkGuard::rules(policy, error), text.left(block)
            + "pass out quick inet proto tcp from any to 10.20.0.4 port 443 user 0 flags S/SA keep state (if-bound) label \"ocgui_ks_check\"\n"
              "pass out quick inet proto tcp from any to 10.20.0.5 port 8443 user 0 flags S/SA keep state (if-bound) label \"ocgui_ks_check\"\n"
              "pass out quick inet6 proto tcp from any to 2001:db8::5 port 8443 user 0 flags S/SA keep state (if-bound) label \"ocgui_ks_check\"\n"
            + text.mid(block));
        // Local networks alone open nothing.
        policy.access = {}; policy.access.neighbours = office().neighbours;
        QCOMPARE(NetworkGuard::rules(policy, error), text);
    }

    void oneOfficeConnectionMakesExactlyTheseRules()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        auto without = pinned(); without.addresses.clear();
        QString error;
        auto expected = lines(normal(NetworkGuard::rules(without, error)));
        QCOMPARE(expected.takeLast(), QString("block drop quick all label \"ocgui_ks_block\""));
        expected << "pass out quick inet proto tcp from any to 10.20.0.5 port = 8443 user = 0 flags S/SA keep state (if-bound) label \"ocgui_ks_check\"";
        const QString mark = " no state allow-opts label \"ocgui_ks_office\" tag OCGUI_OFFICE";
        const QString piece = " no state fragment allow-opts label \"ocgui_ks_office\"";
        expected << "pass all no state label \"ocgui_ks_office\" tag OCGUI_NONE";
        expected << "pass out on en0 inet from 10.20.30.40 to any" + mark;
        for (const QString to : {"10.20.30.255", "10.20.30.40", "224.0.0.0/4", "255.255.255.255"})
            expected << "pass in on en0 inet from any to " + to + mark << "pass in quick on en0 inet from any to " + to + piece;
        expected << "pass on bridge100 all" + mark << "pass quick on bridge100 all" + piece;
        expected << "block drop quick all label \"ocgui_ks_block\" ! tagged OCGUI_OFFICE";
        QCOMPARE(lines(NetworkGuard::filterRules(computer.pf.installed)), expected);
        // What was loaded and what the firewall prints are the same to the service.
        QVERIFY2(computer.service->verify(error), qPrintable(error));
    }

    // --- Printers and other devices at home -----------------------------------

    void oneAllowedNetworkMakesExactlyTheseRules()
    {
        Computer computer;
        QVERIFY2(computer.service->setAccess(devices(), computer.error) && computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        auto without = pinned(); without.addresses.clear();
        QString error;
        auto expected = lines(normal(NetworkGuard::rules(without, error)));
        const auto block = expected.takeLast();
        const QString label = " label \"ocgui_ks_local\"";
        for (const QString rule : {"block drop out quick on en0 inet from any to 192.168.1.1", "block drop in quick on en0 inet from 192.168.1.1 to any",
                 "block drop out quick on en0 inet proto tcp from any to 192.168.1.0/24 port = 53", "block drop out quick on en0 inet proto udp from any to 192.168.1.0/24 port = 53",
                 "block drop out quick on en0 inet proto tcp from any to 192.168.1.0/24 port = 853", "block drop out quick on en0 inet proto udp from any to 192.168.1.0/24 port = 853",
                 "pass out quick on en0 inet proto tcp from 192.168.1.20 to 192.168.1.0/24 flags S/SA keep state (if-bound)",
                 "pass out quick on en0 inet proto udp from 192.168.1.20 to 192.168.1.0/24 keep state (if-bound)",
                 "pass out quick on en0 inet proto icmp from 192.168.1.20 to 192.168.1.0/24 icmp-type echoreq keep state (if-bound)",
                 "pass out quick on en0 inet proto udp from 192.168.1.20 to 224.0.0.251 port = 5353 no state",
                 "pass in quick on en0 inet proto udp from 192.168.1.0/24 port = 5353 to 192.168.1.20 port 49152:65535 no state",
                 "pass in quick on en0 inet proto udp from 192.168.1.0/24 port = 5353 to 192.168.1.20 port = 5353 no state",
                 "pass in quick on en0 inet proto udp from 192.168.1.0/24 port = 5353 to 224.0.0.251 port = 5353 no state",
                 "pass out quick on en0 inet proto udp from 192.168.1.20 to 239.255.255.250 port = 1900 no state",
                 "pass in quick on en0 inet proto udp from 192.168.1.0/24 port = 1900 to 192.168.1.20 port 49152:65535 no state",
                 "pass out quick on en0 inet proto udp from 192.168.1.20 to 239.255.255.250 port = 3702 no state",
                 "pass in quick on en0 inet proto udp from 192.168.1.0/24 port = 3702 to 192.168.1.20 port 49152:65535 no state"})
            expected << rule + label;
        expected << block;
        QCOMPARE(lines(NetworkGuard::filterRules(computer.pf.installed)), expected);
        QVERIFY(computer.closed());
        QVERIFY2(computer.service->verify(error), qPrintable(error));
        // Taken away it is the block from before, to the byte.
        QVERIFY2(computer.service->setAccess({}, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.loaded.last(), NetworkGuard::rules(without, error));
        QVERIFY(!computer.pf.installed.contains("ocgui_ks_local"));
        QVERIFY(computer.cleanups.last().policy.access.locals.isEmpty());
    }

    void devicesAndAnOfficeDoNotDisturbEachOther()
    {
        // At home, and the office is known on another connection.
        auto access = office("en7");
        const auto alone = officePart(access);
        access.locals << home();
        const auto both = officePart(access);
        QVERIFY(both.indexOf("block drop out quick on \"en0\"") < both.indexOf("tag OCGUI_NONE"));
        QCOMPARE(QString(both).remove(QRegularExpression("[^\n]*ocgui_ks_local\"\n")), alone);
        // The person has opened the internet on this very connection, or it is
        // an office: open is open, the router as well.
        access.links[0].name = "en0";
        QCOMPARE(officePart(access), officePart(office("en0")));
        // Windows may name it in another way, the number is the same.
        access.links[0].name = "en7"; access.links[0].id = 5;
        QCOMPARE(officePart(access), alone);
        QCOMPARE(parse(both.toUtf8()).exitCode, 0);
        // The login page of a network may be its router: closed for everybody
        // there, and the service itself still gets to it while it asks.
        Office::Access alike;
        alike.locals << home();
        alike.checks << Office::CheckServer{"192.168.1.1", 80};
        const auto asking = officePart(alike);
        const auto way = asking.indexOf("to 192.168.1.1 port 80 user 0 "), closed = asking.indexOf("block drop out quick on \"en0\" inet from any to 192.168.1.1 ");
        QVERIFY2(way >= 0 && closed > way, qPrintable(asking));
    }

    void theOrderOfTheNetworksDoesNotMatter()
    {
        Office::Access first, second;
        first.locals << home() << home("en7", "192.168.1.21");
        second.locals << home("en7", "192.168.1.21") << home() << home();
        QCOMPARE(officePart(first), officePart(second));
        QVERIFY(officePart(first).contains("on \"en7\""));
    }

    void aNetworkThatIsNoHomeIsRefused_data()
    {
        QTest::addColumn<Office::LocalNetwork>("network"); QTest::addColumn<QString>("named");
        QTest::newRow("no name") << home("") << "\"\"";
        QTest::newRow("a rule in the name") << home("en0\" all\npass") << "\"en0\" all pass\"";
        QTest::newRow("addresses of the internet") << home("en0", "203.0.113.20", "203.0.113.0/24", "203.0.113.1") << "\"203.0.113.0/24\", not-private";
        QTest::newRow("everything") << home("en0", "192.168.1.20", "0.0.0.0/0", "192.168.1.1") << "\"0.0.0.0/0\", too-wide";
        QTest::newRow("a company") << home("en0", "10.1.2.3", "10.0.0.0/8", "10.0.0.1") << "\"10.0.0.0/8\", too-wide";
        QTest::newRow("a router from elsewhere") << home("en0", "192.168.1.20", "192.168.1.0/24", "192.168.2.1") << "\"192.168.1.0/24\", no-router";
        QTest::newRow("no router") << home("en0", "192.168.1.20", "192.168.1.0/24", "") << "\"192.168.1.0/24\", no-router";
        QTest::newRow("this computer is the router") << home("en0", "192.168.1.1") << "\"192.168.1.0/24\", no-router";
        QTest::newRow("an address from elsewhere") << home("en0", "192.168.2.20") << "\"192.168.1.0/24\", no-router";
        QTest::newRow("IPv6") << home("en0", "fd00::20", "fd00::/64", "fd00::1") << "\"fd00::/64\", no-router";
        QTest::newRow("a rule in the subnet") << home("en0", "192.168.1.20", "192.168.1.0/24 port 1", "192.168.1.1") << "\"192.168.1.0/24 port 1\", no-router";
    }
    void aNetworkThatIsNoHomeIsRefused()
    {
        QFETCH(Office::LocalNetwork, network); QFETCH(QString, named);
        Computer computer;
        Office::Access access; access.locals << home("en7") << network;
        QVERIFY(!computer.service->setAccess(access, computer.error));
        QCOMPARE(computer.error, "An office exception is not valid: " + named);
        QCOMPARE(computer.service->access(), Office::Access());
        access.locals = QList<Office::LocalNetwork>(17, home());
        QVERIFY(!computer.service->setAccess(access, computer.error));
        QCOMPARE(computer.error, QString("An office exception is not valid: more than 16 networks with devices"));
    }

    void onlyConnectionsToDevicesKeepTheirState()
    {
        auto policy = pinned(); policy.access = devices();
        const auto state = [](const QString& remote, int port, int protocol = 6) {
            auto state = nat("192.168.1.20", "en0");
            state.local = QHostAddress("192.168.1.20"); state.remote = QHostAddress(remote);
            state.remotePort = quint16(port); state.protocol = protocol;
            return state;
        };
        const auto stays = [&](const MacPfStates::State& state) { return MacPfStates::permitted(state, policy, true, {}); };
        QVERIFY(stays(state("192.168.1.50", 631)) && stays(state("192.168.1.50", 161, 17)) && stays(state("192.168.1.50", 0, 1)));
        QVERIFY(!stays(state("192.168.1.1", 443)));        // the router
        QVERIFY(!stays(state("192.168.1.53", 53, 17)));    // a name server next to the printer
        QVERIFY(!stays(state("192.168.1.53", 853)));
        QVERIFY(!stays(state("192.168.2.50", 631)) && !stays(state("198.51.100.20", 443)));
        QVERIFY(!stays(state("192.168.1.50", 0, 47)));     // a tunnel is no printer
        auto other = state("192.168.1.50", 631); other.direction = 1;
        QVERIFY(!stays(other));                            // somebody else has opened it
        other = state("192.168.1.50", 631); other.interfaceName = "en7"; QVERIFY(!stays(other));
        other.interfaceName = "all"; QVERIFY(!stays(other)); // from before the block
        other = state("192.168.1.50", 631); other.local = QHostAddress("192.168.1.21"); QVERIFY(!stays(other));
        // Without the permission none of them.
        policy.access = {};
        QVERIFY(!stays(state("192.168.1.50", 631)));
    }

    // The installer cannot see the network: what is loaded stays until the
    // service runs again, and that one starts without any device.
    void anUpdateKeepsTheDevicesAndTheNextServiceClosesThem()
    {
        Computer computer;
        QVERIFY2(computer.service->setAccess(devices(), computer.error) && computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        const auto loaded = computer.pf.installed;
        const int before = computer.loads();
        computer.start(); // the step of the installer
        bool leftOff = false;
        QVERIFY2(computer.service->restoreBootProtectionForInstaller(computer.error, leftOff), qPrintable(computer.error));
        QVERIFY(!leftOff);
        QCOMPARE(computer.loads(), before); QCOMPARE(computer.pf.installed, loaded);
        QCOMPARE(computer.service->access(), devices());
        computer.start(); // the service
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed() && !computer.pf.installed.contains("ocgui_ks_local"));
        // A file without them is the one it always was.
        QVERIFY(!json(computer.state()).contains("access"));
    }

    void everyRuleTextPassesTheRealParser_data()
    {
        QTest::addColumn<Office::Access>("access");
        QTest::newRow("one address") << office();
        auto access = office();
        access.links[0].networks = QStringList{"10.20.0.0/16"};
        QTest::newRow("a range of the company") << access;
        access.links[0].networks = QStringList{"2001:db8:1:2::/64"}; access.links[0].subnets = QStringList{"2001:db8:1:2::/64"};
        access.checks[0].address = "2001:db8::5";
        QTest::newRow("only IPv6") << access;
        access.links[0].networks << "10.20.30.40" << "2001:db8:1:2:3:4:5:6"; access.links[0].subnets << "10.20.30.40/31" << "10.20.31.0/32";
        QTest::newRow("both, no broadcast address") << access;
        access.links[0].networks.clear();
        QTest::newRow("a connection that has no address") << access;
        // Words of the rule language, digits and signs are names as well.
        for (const auto name : {"any", "all", "in", "out", "to", "from", "log", "quick", "on", "0", "123", ".x", "-x", "a_b-c.d", "abcdefghijklmno"}) {
            access = office(name); access.neighbours[0].name = name;
            QTest::newRow(name) << access;
        }
        access = office(); access.links << office("en7", "192.0.2.7", "192.0.2.0/24").links;
        access.neighbours << access.neighbours[0]; access.neighbours[1].name = "awdl0"; access.neighbours[1].addresses.clear();
        QTest::newRow("two connections") << access;
        access.links[0].name = "en9"; access.links[0].id = 9; access.locals << home();
        QTest::newRow("an office and a home") << access;
    }
    void everyRuleTextPassesTheRealParser()
    {
        QFETCH(Office::Access, access);
        for (const bool tagged : {true, false}) {
            const auto text = officePart(access, tagged);
            const auto result = parse(text.toUtf8());
            QVERIFY2(!result.exitCode, qPrintable(result.error + text));
            const auto written = lines(text), read = lines(NetworkGuard::filterRules(result.output));
            // One rule for each line, in the order they were written: nothing
            // is merged, expanded or moved by pfctl.
            QCOMPARE(read.size(), written.size());
            for (int i = 0; i < read.size(); ++i) {
                if (!written[i].contains("ocgui_ks_office")) continue;
                const auto match = written[i].section(QRegularExpression(" (fragment )?no state "), 0, 0).remove('"');
                QVERIFY2(read[i].startsWith(match + " no state "), qPrintable(written[i] + "\n" + read[i]));
            }
            QCOMPARE(read.last(), QString("block drop quick all label \"ocgui_ks_block\"") + (tagged ? " ! tagged OCGUI_OFFICE" : ""));
            QCOMPARE(text.contains("OCGUI_"), tagged);
        }
    }

    void theSimplerRulesAreQuickAndOpenTheSame()
    {
        // For a trial that finds the marks not working: officeRules(…, false).
        const auto marked = lines(officePart(office())), quick = lines(officePart(office(), false));
        QStringList opened;
        for (auto rule : marked) {
            if (rule.contains(" fragment ") || rule.endsWith("tag OCGUI_NONE")) continue;
            if (rule.contains("ocgui_ks_office"))
                rule = rule.remove(" tag OCGUI_OFFICE").replace(QRegularExpression("^pass( out| in|)"), "pass\\1 quick");
            opened << rule.remove(" ! tagged OCGUI_OFFICE");
        }
        QCOMPARE(quick, opened);
    }

    void theOrderOfTheExceptionsDoesNotMatter()
    {
        auto first = office();
        first.links << office("en7", "10.20.31.8", "10.20.31.0/24").links;
        first.links[0].networks << "2001:db8:1:2::/64"; first.checks << Office::CheckServer{"10.20.0.6", 8443};
        Office::Access second;
        second.links << first.links[1] << first.links[0] << first.links[0]; // named twice: a second adapter had this name before
        std::reverse(second.links[1].networks.begin(), second.links[1].networks.end());
        second.links[2].networks = QStringList{"10.20.30.40"};
        second.neighbours << first.neighbours << first.neighbours;
        second.checks << first.checks[1] << first.checks[0] << first.checks[1];
        QCOMPARE(officePart(second), officePart(first));
        // Written in another way it is still the same address.
        first.links[0].networks[1] = "2001:DB8:1:2:0:0:0:9/64";
        QCOMPARE(officePart(second), officePart(first));
    }

    void theLargestSetStaysWithinTheTimeLimits()
    {
        Office::Access most;
        for (int i = 0; i < 16; ++i) {
            Office::Opening link; link.name = QString("en%1").arg(i);
            for (int k = 0; k < 8; ++k) {
                link.networks << QString("10.%1.%2.40").arg(i).arg(k) << QString("2001:db8:%1:%2::/64").arg(i).arg(k);
                link.subnets << QString("10.%1.%2.0/24").arg(i).arg(k) << QString("2001:db8:%1:%2::/64").arg(i).arg(k);
            }
            most.links << link;
            most.checks << Office::CheckServer{QString("10.20.0.%1").arg(i + 1), 8443};
        }
        for (int i = 0; i < 32; ++i) { auto machines = office().neighbours[0]; machines.name = QString("bridge%1").arg(100 + i); most.neighbours << machines; }
        QElapsedTimer timer; timer.start();
        const auto result = parse(officePart(most).toUtf8());
        QVERIFY2(!result.exitCode, qPrintable(result.error));
        QVERIFY2(timer.elapsed() < 1000, qPrintable(QString("%1 ms").arg(timer.elapsed()))); // pfctl has five seconds
        // The journal takes it too, and the next service finds its own rules in it.
        Computer computer;
        QVERIFY2(computer.service->setAccess(most, computer.error) && computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        computer.start();
        const int before = computer.loads();
        QVERIFY(computer.service->setAccess(most, computer.error));
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QCOMPARE(computer.loads(), before);
    }

    void aBadEntryRefusesTheWholeSet_data()
    {
        QTest::addColumn<Office::Access>("access"); QTest::addColumn<QString>("named");
        const auto link = [](const QString& name, const QString& network, const QString& subnet = "10.20.30.0/24") { return office(name, network, subnet); };
        QTest::newRow("no name") << link("", "10.20.30.40") << "\"\"";
        QTest::newRow("a long name") << link("abcdefghijklmnop", "10.20.30.40") << "\"abcdefghijklmnop\"";
        QTest::newRow("a rule in the name") << link("en0\npass all", "10.20.30.40") << "\"en0 pass all\"";
        QTest::newRow("a quote in the name") << link("en0\"", "10.20.30.40") << "\"en0\"\"";
        QTest::newRow("a line end after the name") << link("en0\n", "10.20.30.40") << "\"en0\"";
        QTest::newRow("a name for an address") << link("en0", "vpn.example.com") << "\"vpn.example.com\"";
        QTest::newRow("nothing for an address") << link("en0", "") << "\"\"";
        QTest::newRow("every address") << link("en0", "0.0.0.0/0") << "\"0.0.0.0/0\"";
        QTest::newRow("no address") << link("en0", "::") << "\"::\"";
        QTest::newRow("half an address") << link("en0", "10.20") << "\"10.20\"";
        QTest::newRow("this computer") << link("en0", "127.0.0.1") << "\"127.0.0.1\"";
        QTest::newRow("with a scope") << link("en0", "fe80::1%en0") << "\"fe80::1%en0\"";
        QTest::newRow("no length") << link("en0", "10.20.0.0/") << "\"10.20.0.0/\"";
        QTest::newRow("length 0") << link("en0", "10.20.0.0/0") << "\"10.20.0.0/0\"";
        QTest::newRow("length 33") << link("en0", "10.20.0.0/33") << "\"10.20.0.0/33\"";
        QTest::newRow("a mask") << link("en0", "10.20.0.0/255.255.0.0") << "\"10.20.0.0/255.255.0.0\"";
        QTest::newRow("two lengths") << link("en0", "10.20.0.0/16/24") << "\"10.20.0.0/16/24\"";
        QTest::newRow("a subnet") << link("en0", "10.20.30.40", "10.20.30.0/x") << "\"10.20.30.0/x\"";
        auto access = office(); access.neighbours[0].name = "bridge 100";
        QTest::newRow("a neighbour's name") << access << "\"bridge 100\"";
        access = office(); access.neighbours[0].addresses << "nonsense";
        QTest::newRow("a neighbour's address") << access << "\"nonsense\"";
        access = office(); access.checks[0].port = 0;
        QTest::newRow("a check server without a port") << access << "\"10.20.0.5\"";
        access = office(); access.checks[0].address = "check.example.com";
        QTest::newRow("a check server by name") << access << "\"check.example.com\"";
        access = office(); while (access.links.size() < 17) access.links << access.links[0];
        QTest::newRow("17 connections") << access << "more than 16 connections";
        access = office(); while (access.links[0].networks.size() < 17) access.links[0].networks << "10.20.30.40";
        QTest::newRow("17 addresses") << access << "more than 16 addresses on en0";
        access = office(); while (access.neighbours.size() < 33) access.neighbours << access.neighbours[0];
        QTest::newRow("33 local networks") << access << "more than 32 local networks";
        access = office(); while (access.checks.size() < 33) access.checks << access.checks[0];
        QTest::newRow("33 check servers") << access << "more than 32 check servers";
    }
    void aBadEntryRefusesTheWholeSet()
    {
        QFETCH(Office::Access, access); QFETCH(QString, named);
        Computer computer;
        const auto before = outside();
        QVERIFY(computer.service->setAccess(before, computer.error));
        QVERIFY(!computer.service->setAccess(access, computer.error));
        QCOMPARE(computer.error, "An office exception is not valid: " + named);
        QCOMPARE(computer.service->access(), before);
        QVERIFY(computer.pf.calls.isEmpty());
        // Not from a file either.
        auto policy = pinned(); policy.access = access;
        QVERIFY(NetworkGuard::rules(policy, computer.error).isEmpty());
        QCOMPARE(computer.error, "An office exception is not valid: " + named);
    }

    // --- setAccess ----------------------------------------------------------

    void theSameExceptionsRunNoPfctl()
    {
        Computer computer;
        QVERIFY(computer.service->setAccess(office(), computer.error)); // before the block: only remembered
        QVERIFY(computer.pf.calls.isEmpty());
        QVERIFY2(computer.service->armPinned(pinned(), computer.error), qPrintable(computer.error));
        computer.pf.calls.clear();
        const auto journal = inode(computer.state());
        auto same = office();
        QVERIFY(computer.service->setAccess(same, computer.error));
        // Neither do details that no rule depends on. They are remembered.
        same.links[0].id = 9; same.links[0].lasting = false; same.links << same.links[0];
        same.neighbours[0].index = 21; same.neighbours[0].addresses = QStringList{"192.168.65.1/24"};
        QVERIFY(computer.service->setAccess(same, computer.error));
        QVERIFY(computer.pf.calls.isEmpty()); QCOMPARE(inode(computer.state()), journal);
        QCOMPARE(computer.service->access(), same);
        // The next cleanup judges the connections by them, here the one after
        // a question to the name server that brings nothing new.
        computer.blockedAnswer = pinned().addresses;
        QVERIFY(!computer.service->refreshGatewayAddresses(gateway, computer.error)); QVERIFY(computer.error.isEmpty());
        QCOMPARE(computer.blockedLookups.load(), 1); QCOMPARE(computer.cleanups.last().policy.access, same);
    }

    void aChangeIsOneLoadAndNeverWithoutTheBlock()
    {
        Computer computer;
        QVERIFY(computer.service->setAccess(outside(), computer.error));
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        const auto closed = computer.pf.installed;
        const int first = computer.loads();
        QVERIFY2(computer.service->setAccess(office(), computer.error), qPrintable(computer.error));
        QCOMPARE(computer.loads(), first + 1);
        QVERIFY(computer.pf.installed.contains("pass out on en0 inet from 10.20.30.40 to any"));
        // A second office connection joins, then the first one goes.
        auto both = office(); both.links << office("en7", "10.20.31.8", "10.20.31.0/24").links;
        QVERIFY(computer.service->setAccess(both, computer.error));
        QVERIFY(computer.pf.installed.contains("on en0 ")); QVERIFY(computer.pf.installed.contains("on en7 "));
        both.links.removeFirst();
        QVERIFY(computer.service->setAccess(both, computer.error));
        QVERIFY(!computer.pf.installed.contains("on en0 ")); QVERIFY(computer.pf.installed.contains("on en7 "));
        // Outside: exactly the rules from before, and the states are cleaned
        // by them, with the session of this service left alone.
        QVERIFY(computer.service->setAccess(outside(), computer.error));
        QCOMPARE(computer.pf.installed, closed);
        QCOMPARE(computer.loads(), first + 4);
        QVERIFY(computer.cleanups.last().policy.access.links.isEmpty()); QVERIFY(computer.cleanups.last().trusted);
        QCOMPARE(computer.pf.calls.count("-E"), 1); QVERIFY(!computer.pf.calls.contains("-X 123456"));
        for (const auto& text : computer.loaded) QVERIFY(text.contains("block drop quick all "));
        QVERIFY(!computer.asked());
    }

    void exceptionsStayThroughEveryOtherChange()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        const auto kept = [&](const char* after) {
            const bool there = computer.pf.installed.contains("pass out on en0 inet from 10.20.30.40 to any")
                && computer.pf.installed.contains("pass on bridge100 all") && computer.pf.installed.endsWith("! tagged OCGUI_OFFICE")
                && computer.service->access() == office();
            if (!there) qWarning() << "missing after" << after;
            return there;
        };
        auto& guard = *computer.service; auto& error = computer.error;
        QVERIFY2(guard.prepareConnection(gateway, error), qPrintable(error));
        QCOMPARE(computer.blockedLookups.load(), 1); QVERIFY(kept("a lookup under the block"));
        // Also while the name server is let through for that lookup.
        QVERIFY(computer.loaded.filter("ocgui_ks_dns").first().contains("tag OCGUI_OFFICE"));
        QVERIFY(guard.allowDtlsPort(4443, error)); QVERIFY(kept("allowDtlsPort"));
        struct addrinfo hints{}; hints.ai_socktype = SOCK_STREAM; struct addrinfo* found = nullptr;
        QCOMPARE(guard.resolve("other.example.com", "443", &hints, &found), 0); freeaddrinfo(found);
        QVERIFY(kept("a redirect")); QVERIFY(computer.pf.installed.contains("ocgui_ks_endpoint"));
        computer.blockedAnswer = QStringList{"203.0.113.91"};
        QVERIFY2(guard.refreshGatewayAddresses(gateway, error), qPrintable(error)); QVERIFY(kept("refreshGatewayAddresses"));
        QVERIFY2(guard.lockTunnel(error), qPrintable(error)); QVERIFY(kept("lockTunnel"));
        computer.blockedAnswer = QStringList{"203.0.113.77"};
        QVERIFY2(guard.arm(QUrl("https://second.example.com"), error), qPrintable(error)); QVERIFY(kept("another gateway"));
        QVERIFY(guard.disable(error)); QVERIFY(computer.pf.installed.isEmpty());
        QCOMPARE(guard.access(), office());
        guard.requestEnabled(true);
        QVERIFY2(guard.armPinned(pinned(), error), qPrintable(error)); QVERIFY(kept("armPinned"));
        computer.start(); // the window without the service, as in 1.3
        QVERIFY(computer.service->setAccess(office(), error));
        QVERIFY2(computer.service->restore(error), qPrintable(error)); QVERIFY(kept("restore"));
    }

    void aFailureKeepsTheBlockAndTheNextCallTriesAgain()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        const auto before = computer.pf.installed;
        // pfctl refuses: the old rules stay.
        computer.pf.loadFails = true;
        QVERIFY(!computer.service->setAccess(outside(), computer.error));
        QCOMPARE(computer.error, QString("The office exceptions could not be applied: Cannot install kill switch rules: injected load failure"));
        QCOMPARE(computer.pf.installed, before); QVERIFY(computer.service->isArmed()); QVERIFY(computer.savedOn());
        QString error;
        QVERIFY(!computer.service->verify(error)); // and nobody calls that protected
        computer.pf.loadFails = false;
        QVERIFY2(computer.service->setAccess(outside(), computer.error), qPrintable(computer.error));
        QVERIFY(!computer.pf.installed.contains("ocgui_ks_office")); QVERIFY(computer.closed());
        QVERIFY2(computer.service->verify(error), qPrintable(error));
        // The states cannot be cleaned: the exceptions are not gone yet.
        QVERIFY(computer.service->setAccess(office(), computer.error));
        computer.pf.flushFails = true;
        QVERIFY(!computer.service->setAccess(outside(), computer.error));
        QVERIFY(computer.error.startsWith("The office exceptions could not be applied: Cannot remove disallowed PF states"));
        QVERIFY(!computer.service->setAccess(outside(), computer.error));
        computer.pf.flushFails = false;
        QVERIFY(computer.service->setAccess(outside(), computer.error));
        QVERIFY(computer.closed());
        // Nobody can tell what the firewall holds now.
        computer.pf.anchorUnreadable = true;
        QVERIFY(!computer.service->setAccess(office(), computer.error));
        QVERIFY(computer.error.startsWith("The office exceptions could not be applied: "));
    }

    // After a failure the exceptions that are loaded are not the ones that are
    // wanted. Whatever comes next, it must not take the first for the second.
    void whateverComesNextMakesUpForAFailure()
    {
        const QList<std::function<bool(Computer&)>> next{
            [](Computer& computer) { return computer.service->arm(gateway, computer.error); },
            [](Computer& computer) { return computer.service->prepareConnection(gateway, computer.error); },
            [](Computer& computer) { return computer.service->armPinned(pinned(), computer.error); },
            [](Computer& computer) { return computer.service->lockTunnel(computer.error); },
            [](Computer& computer) { return computer.service->blockNow(gateway, computer.error); },
            [](Computer& computer) { return computer.service->setAccess(outside(), computer.error); }};
        for (const auto& call : next) {
            Computer computer;
            QVERIFY(computer.service->setAccess(office(), computer.error));
            QVERIFY2(computer.service->armPinned(pinned(), computer.error), qPrintable(computer.error));
            computer.fault = [](const QStringList& args) { return args.first() == "-n"; };
            QVERIFY(!computer.service->setAccess(outside(), computer.error));
            QVERIFY(computer.pf.installed.contains("ocgui_ks_office")); // withdrawn, but still there
            computer.fault = {};
            QVERIFY2(call(computer), qPrintable(computer.error));
            QVERIFY(computer.closed()); QVERIFY(!computer.pf.installed.contains("ocgui_ks_office"));
        }
    }

    // The service closes the office when one of the two calls fails. So neither
    // may fail for what the office has nothing to do with: verify() tells it.
    void foreignRulesDoNotCloseTheOffice()
    {
        Computer computer;
        QVERIFY(computer.service->setAccess(outside(), computer.error));
        computer.pf.root = "anchor \"cisco.anyconnect.vpn\" all\nanchor \"com.apple/*\" all\n";
        computer.pf.ciscoRules = "pass out quick on utun4 all flags any keep state\n";
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(computer.savedOn()); // half a block is better than none
        QVERIFY2(computer.service->setAccess(office(), computer.error), qPrintable(computer.error));
        const int loads = computer.loads();
        for (int attempt = 0; attempt < 2; ++attempt) {
            QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
            QVERIFY(computer.error.isEmpty()); QVERIFY(computer.pf.installed.contains("pass out on en0 "));
            QVERIFY(!computer.service->verify(computer.error)); // but it is not called whole
            QVERIFY2(computer.error.startsWith("Cisco Secure Client has active PF bypass rules"), qPrintable(computer.error));
        }
        QCOMPARE(computer.loads(), loads); // trying again changes nothing in PF
        QVERIFY2(computer.service->setAccess(outside(), computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed());
        computer.pf.ciscoRules.clear();
        QVERIFY2(computer.service->verify(computer.error), qPrintable(computer.error));
        // The older switch refuses to be turned on next to such rules, as before.
        computer.pf.ciscoRules = "pass out quick on utun4 all flags any keep state\n";
        Computer older; older.pf.root = computer.pf.root; older.pf.ciscoRules = computer.pf.ciscoRules;
        QVERIFY(!older.service->arm(gateway, older.error)); QVERIFY(!older.service->isArmed()); QVERIFY(older.loaded.isEmpty());
    }

    // --- lookUp -------------------------------------------------------------

    // The host of the page that shows a login page (PortalWatch).
    void anotherNameIsLookedUpThroughTheBlock()
    {
        Computer computer; QStringList found{"left over"};
        QVERIFY(computer.service->lookUp("page.example.net", found, computer.error));
        QVERIFY(found.isEmpty() && !computer.asked() && computer.loaded.isEmpty()); // no block, no exception to make
        QVERIFY2(computer.service->setAccess(outside(), computer.error) && computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        const auto closed = computer.pf.installed, base = computer.loaded.last();
        const auto journal = json(computer.state()), boot = json(computer.boot());
        const int loads = computer.loads();
        QVERIFY2(computer.service->lookUp("page.example.net", found, computer.error), qPrintable(computer.error));
        QCOMPARE(found, QStringList{"203.0.113.90"});
        // Two loads: with the way to the name servers, and without it again.
        QCOMPARE(computer.loads(), loads + 2);
        const auto temporary = computer.loaded.at(loads);
        QVERIFY(temporary.endsWith(base) && computer.loaded.last() == base);
        for (const auto& line : lines(temporary.chopped(base.size())))
            QVERIFY2(line.startsWith("pass out quick inet proto ") && line.contains(" to 192.0.2.53 port 53 user 0 "), qPrintable(line));
        QCOMPARE(computer.pf.installed, closed);
        QVERIFY(computer.service->verify(computer.error));
        // Nothing of it is kept, and nothing of it is said about the gateway.
        QCOMPARE(json(computer.state()), journal); QCOMPARE(json(computer.boot()), boot);
        QCOMPARE(computer.service->gatewayStatus().noticeDetail, QString("the name has not been looked up yet"));
        QVERIFY(computer.service->gatewayCandidate(gateway).addresses.isEmpty());
        // No answer is no failure.
        computer.blockedAnswer.clear();
        QVERIFY(computer.service->lookUp("page.example.net", found, computer.error));
        QVERIFY(found.isEmpty() && computer.error.isEmpty());
        QCOMPARE(computer.pf.installed, closed);
        QVERIFY2(computer.service->setAccess(office(), computer.error), qPrintable(computer.error)); // publishes the status anew
        QCOMPARE(computer.service->gatewayStatus().noticeDetail, QString("the name has not been looked up yet"));
        // The way cannot be taken away: that is said, and the block is loaded again by the caller.
        int calls = 0;
        computer.fault = [&](const QStringList& args) { return args.contains("-f") && !args.contains("-n") && ++calls > 1; };
        QVERIFY(!computer.service->lookUp("page.example.net", found, computer.error));
        QVERIFY(!computer.error.isEmpty());
        computer.fault = {};
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(!computer.pf.installed.contains("ocgui_ks_dns"));
    }

    // --- blockNow, the fuse -------------------------------------------------

    void closesWithoutAnyAddress()
    {
        Computer computer;
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(!computer.asked()); QVERIFY(computer.savedOn());
        QCOMPARE(computer.saved().host, QString("vpn.example.com")); QVERIFY(computer.saved().addresses.isEmpty());
        QCOMPARE(computer.service->gatewayStatus().notice, QString("gateway-unresolved"));
        QCOMPARE(computer.service->gatewayStatus().noticeDetail, QString("the name has not been looked up yet"));
        // The next Connect asks for the name under the block.
        QVERIFY2(computer.service->prepareConnection(gateway, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.service->gatewayCandidate(gateway).address, QString("203.0.113.90"));
        // A computer that knows no gateway at all is closed as well.
        for (const auto& nothing : {QUrl(), QUrl("https://"), QUrl("http://vpn.example.com"), QUrl("nonsense")}) {
            Computer fresh;
            QVERIFY2(fresh.service->blockNow(nothing, fresh.error), qPrintable(fresh.error));
            QVERIFY(fresh.closed()); QVERIFY(!fresh.asked()); QVERIFY(fresh.savedOn());
            QCOMPARE(fresh.service->gatewayStatus().notice, QString("no-gateway"));
        }
    }

    void closesWithTheRememberedAddressesRightAfterOff()
    {
        Computer computer;
        QVERIFY2(computer.service->arm(gateway, computer.error), qPrintable(computer.error));
        QVERIFY2(computer.service->disable(computer.error), qPrintable(computer.error));
        QVERIFY(!computer.savedOn()); QCOMPARE(computer.saved().addresses, QStringList{"203.0.113.80"});
        const int lookups = computer.lookups;
        for (const auto& wanted : {gateway, QUrl()}) { // no gateway means the saved one
            QVERIFY2(computer.service->blockNow(wanted, computer.error), qPrintable(computer.error));
            QVERIFY(computer.closed()); QVERIFY(computer.savedOn());
            QCOMPARE(computer.service->gatewayCandidate(gateway).address, QString("203.0.113.80"));
            QVERIFY(computer.service->gatewayStatus().notice.isEmpty());
            QVERIFY(computer.service->disable(computer.error));
        }
        // A service that was started again knows them from the file.
        computer.start();
        QVERIFY(computer.service->restoreBootProtection(computer.error)); QVERIFY(!computer.service->isArmed());
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.service->gatewayCandidate(gateway).address, QString("203.0.113.80"));
        // An address instead of a name needs no memory.
        QVERIFY(computer.service->disable(computer.error));
        QVERIFY2(computer.service->blockNow(QUrl("https://203.0.113.5:8443"), computer.error), qPrintable(computer.error));
        QVERIFY(computer.pf.installed.contains("to 203.0.113.5 port = 8443"));
        QCOMPARE(computer.lookups.load(), lookups); QCOMPARE(computer.blockedLookups.load(), 0);
    }

    void keepsARunningSession()
    {
        Computer computer;
        QVERIFY(computer.openWithoutBlock());
        QVERIFY(NetworkGuard::writeBootPolicy(computer.boot(), pinned(), false, computer.error));
        QVERIFY(computer.service->prepareConnection(gateway, computer.error));
        computer.service->noteSessionPeer("vpn.example.com", 443, "203.0.113.50");
        computer.service->noteSessionPeer("node.example.com", 8443, "203.0.113.51"); // where the gateway sent it
        QVERIFY(computer.service->allowDtlsPort(4443, computer.error));
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(!computer.asked());
        QCOMPARE(computer.service->gatewayCandidate(gateway).addresses, (QStringList{"203.0.113.50", "203.0.113.10"}));
        QVERIFY(computer.pf.installed.contains("to 203.0.113.51 port = 8443"));
        QVERIFY(computer.pf.installed.contains("to 203.0.113.51 port = 4443"));
        QVERIFY(!computer.cleanups.last().trusted); // made on an open network: the session connects again
        // Asked once more, nothing is loaded and nothing of the session is lost.
        const auto installed = computer.pf.installed; const int loads = computer.loads();
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.loads(), loads);
        // The office is left with an exception loaded: the same, as one load.
        QVERIFY(computer.service->setAccess(office(), computer.error));
        QVERIFY(computer.service->setAccess({}, computer.error));
        QVERIFY(computer.service->blockNow(gateway, computer.error));
        QCOMPARE(computer.loads(), loads + 2); QCOMPARE(computer.pf.installed, installed);
        QVERIFY(computer.cleanups.last().trusted);
    }

    void keepsTheTunnelOfARunningSession()
    {
        Computer computer;
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        // A tunnel that is up, as the journal of the running service has it.
        auto policy = pinned(); policy.interfaceName = "utun42"; policy.ipv4 = "10.23.0.2";
        computer.pf.installed = normal(NetworkGuard::rules(policy, computer.error));
        auto journal = json(computer.state());
        journal["addresses"] = QJsonArray{"203.0.113.10"}; journal["interface"] = "utun42"; journal["ipv4"] = "10.23.0.2";
        journal["rules"] = computer.pf.installed;
        write(computer.state(), QJsonDocument(journal).toJson());
        computer.start();
        QVERIFY2(computer.service->verifySavedState(computer.error), qPrintable(computer.error));
        const auto tunnel = [&] { return computer.service->hasTunnel() && computer.pf.installed.contains("pass out quick on utun42 inet from 10.23.0.2 to any"); };
        const int loads = computer.loads();
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.loads(), loads); QVERIFY(tunnel());
        QVERIFY2(computer.service->setAccess(office(), computer.error), qPrintable(computer.error)); QVERIFY(tunnel());
        QVERIFY2(computer.service->setAccess(outside(), computer.error), qPrintable(computer.error)); QVERIFY(tunnel());
        QVERIFY(computer.closed()); QCOMPARE(computer.loads(), loads + 2);
    }

    void anotherGatewayReplacesAPinOnlyWithAnAddress()
    {
        Computer computer;
        const QUrl second("https://second.example.com");
        QVERIFY2(computer.service->arm(gateway, computer.error), qPrintable(computer.error));
        computer.lookups = 0;
        const int loads = computer.loads();
        // Nothing is known about it: closed is closed, and the VPN keeps the
        // addresses that work.
        QVERIFY2(computer.service->blockNow(second, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.loads(), loads); QVERIFY(computer.closed()); QVERIFY(!computer.asked());
        QCOMPARE(computer.service->gatewayStatus().host, QString("vpn.example.com"));
        QCOMPARE(computer.saved().host, QString("vpn.example.com"));
        computer.service->noteSessionPeer("second.example.com", 443, "203.0.113.60");
        QVERIFY2(computer.service->blockNow(second, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.service->gatewayStatus().host, QString("second.example.com"));
        QVERIFY(!computer.pf.installed.contains("203.0.113.80")); QVERIFY(computer.pf.installed.contains("203.0.113.60"));
        // A block without any address has nothing to lose: the right name is
        // shown, and the next Connect asks for that one.
        Computer empty;
        QVERIFY(empty.service->blockNow(QUrl(), empty.error));
        QVERIFY(empty.service->blockNow(gateway, empty.error));
        QCOMPARE(empty.service->gatewayStatus().host, QString("vpn.example.com"));
        QCOMPARE(empty.service->gatewayStatus().notice, QString("gateway-unresolved"));
    }

    void aFailureNeverRecordsOff_data()
    {
        QTest::addColumn<QString>("fault"); QTest::addColumn<bool>("loaded");
        QTest::newRow("PF cannot be enabled") << "enable" << false;
        QTest::newRow("the rules are not taken") << "load" << false;
        QTest::newRow("the rules are not taken, and that cannot be read") << "load unreadable" << true;
        QTest::newRow("the states cannot be cleaned") << "flush" << true;
        QTest::newRow("the state cannot be read back") << "info" << true;
    }
    void aFailureNeverRecordsOff()
    {
        QFETCH(QString, fault); QFETCH(bool, loaded);
        for (const bool before : {false, true}) {
            Computer computer;
            QVERIFY(NetworkGuard::writeBootPolicy(computer.boot(), pinned(), before, computer.error));
            computer.pf.enableFails = fault == "enable"; computer.pf.loadFails = fault.startsWith("load");
            computer.pf.anchorUnreadable = fault == "load unreadable";
            computer.pf.flushFails = fault == "flush"; computer.pf.infoFails = fault == "info";
            for (int attempt = 0; attempt < 2; ++attempt) {
                QVERIFY(!computer.service->blockNow(gateway, computer.error));
                QVERIFY(!computer.error.isEmpty());
                QVERIFY(computer.savedOn()); QVERIFY(computer.service->isRequested());
                QCOMPARE(computer.saved().addresses, QStringList{"203.0.113.10"});
                QCOMPARE(computer.service->isArmed(), loaded);
                QCOMPARE(computer.pf.installed.contains("ocgui_ks_block"), loaded && !fault.startsWith("load"));
            }
            const bool enableFailed = computer.pf.enableFails;
            computer.pf.enableFails = computer.pf.loadFails = computer.pf.anchorUnreadable = computer.pf.flushFails = computer.pf.infoFails = false;
            QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
            QVERIFY(computer.closed()); QVERIFY(computer.savedOn()); QVERIFY(!computer.asked());
            if (enableFailed) QCOMPARE(computer.pf.calls.count("-E"), 3);
            // And by hand it can be opened, whatever happened before.
            QVERIFY2(computer.service->disable(computer.error), qPrintable(computer.error));
            QVERIFY(computer.pf.installed.isEmpty()); QVERIFY(!computer.pf.enabled); QVERIFY(!computer.savedOn());
        }
    }

    void theServiceStartsClosedAfterAFailure()
    {
        Computer computer;
        QVERIFY(NetworkGuard::writeBootPolicy(computer.boot(), pinned(), false, computer.error));
        computer.pf.loadFails = true;
        QVERIFY(!computer.service->blockNow(gateway, computer.error));
        computer.pf.loadFails = false;
        computer.start(); // it died before the next attempt
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(computer.pf.installed.contains("203.0.113.10"));
    }

    void switchesPfOnAgain()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        computer.pf.enabled = false; // "pfctl -d" by somebody else; our reference went with it
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(computer.pf.enabled); QCOMPARE(computer.pf.calls.count("-E"), 2);
        computer.pf.enabled = false;
        QVERIFY2(computer.service->setAccess({}, computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed());
    }

    void damagedFilesDoNotKeepTheNetworkOpen()
    {
        Computer computer;
        QVERIFY2(computer.service->arm(gateway, computer.error), qPrintable(computer.error));
        write(computer.state(), "{\"schema\":1,\"armed\":true,\"host\":"); write(computer.boot(), "half a fi");
        computer.start();
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(computer.savedOn());
        const auto kept = QDir(computer.directory.path()).entryList(QStringList{"*.corrupt.*"}, QDir::Files);
        QCOMPARE(kept.size(), 2); // for whoever wants to know what happened
        QVERIFY2(computer.service->disable(computer.error), qPrintable(computer.error));
        QVERIFY(computer.pf.installed.isEmpty());
    }

    void aFullDiskKeepsNothingOpenAndNoOfficeClosed_data()
    {
        QTest::addColumn<bool>("before");
        QTest::newRow("saved as OFF") << false; // the next start would be open, so it has to be tried again
        QTest::newRow("saved as ON") << true;   // nothing that matters is missing
    }
    void aFullDiskKeepsNothingOpenAndNoOfficeClosed()
    {
        if (!::geteuid()) QSKIP("root can write everywhere", 0);
        QFETCH(bool, before);
        Computer computer;
        QVERIFY(NetworkGuard::writeBootPolicy(computer.boot(), pinned(), before, computer.error));
        const auto directory = QFile::encodeName(computer.directory.path());
        // Nothing can be written: no lock, no journal, no intent.
        QCOMPARE(::chmod(directory.constData(), 0500), 0);
        QStringList installed, said; QList<bool> done;
        const auto step = [&](bool result) { done << result; said << computer.error; installed << computer.pf.installed; };
        step(computer.service->blockNow(gateway, computer.error));
        step(computer.service->setAccess(office(), computer.error));
        step(computer.service->blockNow(gateway, computer.error));
        step(computer.service->setAccess({}, computer.error));
        const bool whole = computer.closed() && computer.service->verify(computer.error);
        QCOMPARE(::chmod(directory.constData(), 0700), 0);
        QCOMPARE(done, (QList<bool>{before, true, before, true}));
        for (const int call : {0, 2}) QCOMPARE(said[call].startsWith("Cannot write "), !before);
        QVERIFY(installed[0].endsWith("block drop quick all label \"ocgui_ks_block\"")); QVERIFY(installed[0].contains("203.0.113.10"));
        for (const int call : {1, 2}) QVERIFY(installed[call].contains("pass out on en0 "));
        QCOMPARE(installed[3], installed[0]); QVERIFY(whole);
        QCOMPARE(computer.savedOn(), before); QVERIFY(!QFile::exists(computer.state()));
        // The service dies: the next one finds rules that it knows nothing about.
        if (before) {
            computer.start();
            QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
            QVERIFY(computer.closed());
        }
        // There is room again: the next attempt writes what is missing.
        const int loads = computer.loads();
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(computer.savedOn()); QCOMPARE(computer.loads(), loads);
        QCOMPARE(json(computer.state()).value("armed").toBool(), true);
        QVERIFY(computer.service->disable(computer.error)); QVERIFY(computer.pf.installed.isEmpty());
    }

    // Watch opens the office, and support the whole computer, by taking the block away.
    void aFullDiskDoesNotKeepTheBlockLoaded()
    {
        if (!::geteuid()) QSKIP("root can write everywhere", 0);
        Computer computer;
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        const auto directory = QFile::encodeName(computer.directory.path());
        QCOMPARE(::chmod(directory.constData(), 0500), 0);
        QStringList installed, said; QList<bool> done, armed;
        const auto step = [&](bool result) { done << result; said << computer.error; installed << computer.pf.installed; armed << computer.service->isArmed(); };
        step(computer.service->disable(computer.error));
        step(computer.service->disable(computer.error));
        step(computer.service->blockNow(gateway, computer.error)); // outside again
        step(computer.service->disable(computer.error));
        QCOMPARE(::chmod(directory.constData(), 0700), 0);
        for (const int call : {0, 1, 3}) {
            QVERIFY2(installed[call].isEmpty(), qPrintable(said[call])); QVERIFY(!armed[call]);
            // The next start would still close: it is said, and tried again.
            QVERIFY(!done[call]); QVERIFY2(said[call].startsWith("Cannot write "), qPrintable(said[call]));
        }
        QVERIFY(armed[2]); QVERIFY(installed[2].contains("block drop quick all "));
        // There is room again.
        QVERIFY(computer.savedOn());
        QVERIFY2(computer.service->disable(computer.error), qPrintable(computer.error));
        QVERIFY(computer.error.isEmpty()); QVERIFY(!computer.savedOn()); QVERIFY(!QFile::exists(computer.state()));
        // OFF is what is saved already: nothing that matters is missing.
        QCOMPARE(::chmod(directory.constData(), 0500), 0);
        const bool off = computer.service->disable(computer.error);
        QCOMPARE(::chmod(directory.constData(), 0700), 0);
        QVERIFY2(off, qPrintable(computer.error)); QVERIFY(computer.error.isEmpty());
    }

    void anIntentThatCannotBeSavedIsNotReplacedByOff()
    {
        if (!::geteuid()) QSKIP("root can write everywhere", 0);
        Computer computer;
        const auto directory = QFile::encodeName(computer.directory.path());
        QCOMPARE(::chmod(directory.constData(), 0500), 0);
        // There is room again at the worst moment: PF refuses, and what was
        // begun is taken back.
        computer.fault = [&](const QStringList& args) { return args == QStringList{"-E"} && !::chmod(directory.constData(), 0700); };
        QVERIFY(!computer.service->blockNow(gateway, computer.error));
        QCOMPARE(::chmod(directory.constData(), 0700), 0);
        QVERIFY(!QFile::exists(computer.boot())); QVERIFY(computer.service->isRequested());
        computer.fault = {};
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(computer.savedOn());
    }

    void anotherProcessIsWaitedFor()
    {
        Computer computer;
        QLockFile other(computer.state() + ".lock");
        QVERIFY(other.lock());
        std::thread done([&] { std::this_thread::sleep_for(std::chrono::milliseconds(150)); other.unlock(); });
        const bool closed = computer.service->blockNow(gateway, computer.error);
        done.join();
        QVERIFY2(closed, qPrintable(computer.error)); QVERIFY(computer.closed());
    }

    void aLaterOffWins()
    {
        // One call is in the middle of loading and the next one waits for it.
        // Then the person chooses OFF.
        QTemporaryDir directory; FakePf pf; QSemaphore loading, go;
        NetworkGuard guard([&](const QStringList& args, const QByteArray& input) {
                if (args == QStringList{"-E"}) { loading.release(); go.acquire(); }
                return pf(args, input);
            }, directory.filePath("state.json"), directory.filePath("boot.json"),
            [](const NetworkGuard::Policy&, bool, QString&) { return true; });
        QString error, ignored;
        std::thread first([&] { guard.blockNow(gateway, ignored); });
        const bool begun = loading.tryAcquire(1, 5000);
        // The window is told what is open without waiting for any of that.
        auto asked = std::async(std::launch::async, [&] { return guard.access(); });
        const bool answered = asked.wait_for(std::chrono::seconds(3)) == std::future_status::ready;
        guard.requestEnabled(false);
        std::atomic<bool> done{false};
        std::thread second([&] { done = guard.blockNow(QUrl("https://203.0.113.5"), error); });
        const bool wanted = QTest::qWaitFor([&] { return guard.isRequested(); }, 5000);
        guard.requestEnabled(false);
        go.release();
        first.join(); second.join();
        QVERIFY(begun); QVERIFY(wanted); QVERIFY(answered); QVERIFY(done); QVERIFY(error.isEmpty()); QVERIFY(!guard.isRequested());
        QVERIFY(!pf.installed.contains("203.0.113.5"));
        QVERIFY2(guard.disable(error), qPrintable(error)); QVERIFY(pf.installed.isEmpty());
    }

    void waitsForNoNameServer()
    {
        Computer computer;
        QVERIFY(computer.openWithoutBlock());
        QSemaphore asked, answer;
        computer.whileAsking = [&] { asked.release(); answer.acquire(); };
        QString error;
        std::atomic<bool> remembered{false};
        std::thread office([&] { remembered = computer.service->rememberGateway(gateway, error); });
        const bool begun = asked.tryAcquire(1, 5000);
        auto left = std::async(std::launch::async, [&] { return computer.service->blockNow(gateway, computer.error); });
        const bool closedAtOnce = left.wait_for(std::chrono::seconds(5)) == std::future_status::ready; // the question is still open
        answer.release(); office.join();
        const bool closed = left.get();
        QVERIFY(begun); QVERIFY2(closed, qPrintable(computer.error)); QVERIFY(closedAtOnce);
        // The answer may already come from the network outside.
        QVERIFY(remembered); QVERIFY(error.isEmpty());
        QVERIFY(computer.saved().addresses.isEmpty()); QVERIFY(!computer.pf.installed.contains("203.0.113.80"));
    }

    // --- rememberGateway ----------------------------------------------------

    void remembersWhileNothingIsBlocked()
    {
        Computer computer;
        QVERIFY(computer.openWithoutBlock());
        computer.pf.calls.clear();
        QVERIFY2(computer.service->rememberGateway(gateway, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.lookups.load(), 1); QVERIFY(computer.pf.calls.isEmpty());
        QCOMPARE(computer.saved().host, QString("vpn.example.com")); QCOMPARE(computer.saved().addresses, QStringList{"203.0.113.80"});
        QVERIFY(!computer.savedOn()); QVERIFY(!computer.service->isRequested()); QVERIFY(!computer.service->isArmed());
        // The same or a shorter answer writes nothing, a new address does.
        const auto file = inode(computer.boot());
        QVERIFY(computer.service->rememberGateway(gateway, computer.error)); QCOMPARE(inode(computer.boot()), file);
        computer.answer = QStringList{"203.0.113.80", "203.0.113.81", "2001:db8::80"};
        QVERIFY(computer.service->rememberGateway(gateway, computer.error));
        QCOMPARE(computer.saved().addresses, computer.answer);
        computer.answer = QStringList{"203.0.113.81"};
        QVERIFY(computer.service->rememberGateway(gateway, computer.error));
        QCOMPARE(computer.saved().addresses.size(), 3);
        // An answer that is none, or one that is of no use outside, neither.
        for (const auto& none : {QStringList(), QStringList{"10.20.0.9"}, QStringList{"fd00::9", "127.0.0.1"}}) {
            computer.answer = none;
            QVERIFY(computer.service->rememberGateway(gateway, computer.error)); QVERIFY(computer.error.isEmpty());
            QCOMPARE(computer.saved().addresses.size(), 3);
        }
        QVERIFY(computer.log.last().startsWith("Gateway lookup in the office: host=vpn.example.com addresses=0 of 1"));
        computer.answer = QStringList{"10.20.0.9", "203.0.113.82"};
        QVERIFY(computer.service->rememberGateway(gateway, computer.error));
        QCOMPARE(computer.saved().addresses, QStringList{"203.0.113.82"});
        // Outside they are there without a question.
        const int lookups = computer.lookups;
        QVERIFY(computer.service->blockNow(gateway, computer.error));
        QCOMPARE(computer.service->gatewayCandidate(gateway).addresses, QStringList{"203.0.113.82"});
        QCOMPARE(computer.lookups.load(), lookups); QCOMPARE(computer.blockedLookups.load(), 0);
    }

    void remembersInAnOfficeThatTheBlockLetsThrough()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        QCOMPARE(computer.service->gatewayStatus().notice, QString("gateway-unresolved"));
        const int loads = computer.loads();
        QVERIFY2(computer.service->rememberGateway(gateway, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.lookups.load(), 1); QCOMPARE(computer.blockedLookups.load(), 0);
        QCOMPARE(computer.loads(), loads + 1); QVERIFY(computer.savedOn());
        QVERIFY(computer.service->gatewayStatus().notice.isEmpty());
        QCOMPARE(computer.saved().addresses, QStringList{"203.0.113.80"});
        QVERIFY(computer.pf.installed.contains("to 203.0.113.80 port = 443")); QVERIFY(computer.pf.installed.contains("ocgui_ks_office"));
        // The same answer touches nothing.
        computer.pf.calls.clear();
        QVERIFY(computer.service->rememberGateway(gateway, computer.error)); QVERIFY(computer.pf.calls.isEmpty());
        // A session is connected: its address stays, and stays first.
        computer.service->noteSessionPeer("vpn.example.com", 443, "203.0.113.80");
        computer.answer = QStringList{"203.0.113.70", "203.0.113.71"};
        QVERIFY(computer.service->rememberGateway(gateway, computer.error));
        QCOMPARE(computer.service->gatewayCandidate(gateway).addresses, (QStringList{"203.0.113.80", "203.0.113.70", "203.0.113.71"}));
        // Another gateway is chosen: that one is needed outside. The session
        // goes on, and is written down once however often this is called.
        const QUrl second("https://second.example.com:8443");
        for (int i = 1; i < 4; ++i) {
            computer.answer = QStringList{QString("203.0.113.%1").arg(i)};
            QVERIFY2(computer.service->rememberGateway(second, computer.error), qPrintable(computer.error));
            QCOMPARE(computer.saved().addresses, computer.answer);
        }
        QCOMPARE(computer.service->gatewayStatus().host, QString("second.example.com"));
        QCOMPARE(computer.pf.installed.count("to 203.0.113.80 port = 443 user = 0 flags"), 1);
    }

    // Connect in the office: the pinned address is not reachable from inside,
    // and the name servers there give the gateway an inner one.
    void anInnerAddressDoesNotCostTheOneThatIsNeededOutside()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        QVERIFY2(computer.service->rememberGateway(gateway, computer.error), qPrintable(computer.error));
        computer.blockedAnswer = QStringList{"10.20.0.9"};
        QVERIFY2(computer.service->refreshGatewayAddresses(gateway, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.service->gatewayCandidate(gateway).addresses, (QStringList{"10.20.0.9", "203.0.113.80"}));
        // Outside, where perhaps no name server answers.
        QVERIFY(computer.service->setAccess(outside(), computer.error));
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(computer.pf.installed.contains("to 203.0.113.80 port = 443 user = 0"));
        QVERIFY(computer.saved().addresses.contains("203.0.113.80"));
        // There a gateway that has moved replaces both, as it always did.
        computer.blockedAnswer = QStringList{"203.0.113.91"};
        QVERIFY2(computer.service->refreshGatewayAddresses(gateway, computer.error), qPrintable(computer.error));
        QCOMPARE(computer.service->gatewayCandidate(gateway).addresses, QStringList{"203.0.113.91"});
    }

    void remembersNothingWhileTheNetworkIsClosed()
    {
        Computer computer;
        QVERIFY(computer.service->setAccess(outside(), computer.error));
        QVERIFY(computer.service->blockNow(gateway, computer.error));
        computer.pf.calls.clear();
        QVERIFY(computer.service->rememberGateway(gateway, computer.error));
        QCOMPARE(computer.lookups.load(), 0); QVERIFY(computer.pf.calls.isEmpty()); QVERIFY(computer.saved().addresses.isEmpty());
        // Open only because closing failed: the same.
        Computer failed;
        failed.pf.loadFails = true;
        QVERIFY(!failed.service->blockNow(gateway, failed.error));
        QVERIFY(failed.service->rememberGateway(gateway, failed.error)); QCOMPARE(failed.lookups.load(), 0);
    }

    void remembersWhatNeedsNoQuestionAndRefusesWhatIsNoGateway()
    {
        Computer computer;
        QVERIFY(computer.openWithoutBlock());
        QVERIFY(computer.service->rememberGateway(QUrl("https://203.0.113.5:8443"), computer.error));
        QCOMPARE(computer.saved().addresses, QStringList{"203.0.113.5"}); QCOMPARE(computer.saved().port, quint16(8443));
        QVERIFY(computer.service->rememberGateway(QUrl(), computer.error));
        QVERIFY(!computer.service->rememberGateway(QUrl("http://vpn.example.com"), computer.error));
        QCOMPARE(computer.error, QString("Kill switch requires a valid HTTPS VPN gateway"));
        QCOMPARE(computer.lookups.load(), 0);
        // A damaged file is not replaced: it could say ON.
        write(computer.boot(), "half a fi");
        QVERIFY(!computer.service->rememberGateway(gateway, computer.error));
        QCOMPARE(computer.error, QString("Invalid boot protection configuration"));
        QFile file(computer.boot()); QVERIFY(file.open(QIODevice::ReadOnly)); QCOMPARE(file.readAll(), QByteArray("half a fi"));
    }

    // --- Restarts -----------------------------------------------------------

    void aRestartedServiceKnowsItsOwnRules()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        // Still in the office: nothing is loaded, nobody notices.
        const int loads = computer.loads(), cleanups = int(computer.cleanups.size());
        computer.start();
        auto same = office(); same.neighbours[0].addresses = QStringList{"192.168.65.1/24"}; // in no rule, but the states are judged by it
        QVERIFY(computer.service->setAccess(same, computer.error));
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QVERIFY(computer.service->isArmed()); QCOMPARE(computer.loads(), loads); QCOMPARE(int(computer.cleanups.size()), cleanups);
        QVERIFY2(computer.service->verify(computer.error), qPrintable(computer.error));
        computer.blockedAnswer.clear();
        QVERIFY(!computer.service->refreshGatewayAddresses(gateway, computer.error)); QVERIFY(computer.error.isEmpty());
        QCOMPARE(computer.cleanups.last().policy.access, same);
        // Another address: exactly that one is open afterwards.
        computer.start();
        QVERIFY(computer.service->setAccess(office("en7", "10.20.31.8", "10.20.31.0/24"), computer.error));
        const int before = computer.loads();
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QCOMPARE(computer.loads(), before + 1);
        QVERIFY(computer.pf.installed.contains("on en7 ")); QVERIFY(!computer.pf.installed.contains("on en0 "));
        // Nobody said that anything is open: nothing is.
        computer.start();
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(!computer.pf.installed.contains("ocgui_ks_office"));
        QVERIFY(!json(computer.state()).contains("access")); // and the journal is the one of 1.4.x again
    }

    // What stops the restore leaves the rules as they are. That is right for
    // the block and wrong for what the run before had opened in it.
    void aRestoreThatFailsTakesTheOldExceptionsAway_data()
    {
        QTest::addColumn<bool>("foreign");
        QTest::newRow("foreign rules") << true;
        QTest::newRow("pfctl fails once") << false;
    }
    void aRestoreThatFailsTakesTheOldExceptionsAway()
    {
        QFETCH(bool, foreign);
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        bool failed = false;
        if (foreign) {
            computer.pf.root = "anchor \"cisco.anyconnect.vpn\" all\nanchor \"com.apple/*\" all\n";
            computer.pf.ciscoRules = "pass out quick on utun4 all flags any keep state\n";
            // The installer does not know what the office is and leaves it alone.
            bool leftOff = true;
            computer.start();
            QVERIFY(!computer.service->restoreBootProtectionForInstaller(computer.error, leftOff));
            QVERIFY(!leftOff); QVERIFY(computer.pf.installed.contains("pass out on en0 "));
        } else {
            computer.fault = [&](const QStringList& args) { return args.contains("-f") && !args.contains("-n") && !std::exchange(failed, true); };
        }
        computer.start(); // the service, in one of the two older modes now
        QVERIFY(!computer.service->restoreBootProtection(computer.error));
        QVERIFY2(computer.error.startsWith(foreign ? "Cisco Secure Client has active PF bypass rules" : "Cannot install kill switch rules"), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(!computer.pf.installed.contains("ocgui_ks_office"));
        QVERIFY(computer.savedOn());
        // The service repeats it: there is nothing left to take away.
        const int loads = computer.loads();
        QCOMPARE(computer.service->restoreBootProtection(computer.error), !foreign);
        QCOMPARE(computer.loads(), loads);
        computer.pf.ciscoRules.clear();
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed());
    }

    void aJournalWithoutExceptionsIsReadAsBefore()
    {
        Computer computer;
        QVERIFY2(computer.service->arm(gateway, computer.error), qPrintable(computer.error));
        QCOMPARE(json(computer.state()).keys(), (QStringList{"addresses", "armed", "host", "interface", "ipv4", "ipv6", "port", "rules", "schema", "statesCleared", "token", "udpPorts"}));
        computer.start(); // updated in place, one of the two older modes
        const int loads = computer.loads();
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QCOMPARE(computer.loads(), loads);
        computer.start(); // and the new mode, in the office
        QVERIFY(computer.service->setAccess(office(), computer.error));
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QVERIFY(computer.pf.installed.contains("ocgui_ks_office")); QCOMPARE(computer.pf.calls.count("-E"), 1);
    }

    void theComputerStartsWithTheExceptionsItIsTold()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        QVERIFY(!json(computer.boot()).contains("access"));
        computer.restartComputer();
        QVERIFY(computer.service->setAccess(office(), computer.error));
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QVERIFY(computer.pf.enabled); QVERIFY(computer.pf.installed.contains("ocgui_ks_office"));
        computer.restartComputer();
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(!computer.pf.installed.contains("ocgui_ks_office"));
    }

    void anUpdateInTheOfficeIsNotFelt()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        const int loads = computer.loads();
        bool leftOff = true;
        computer.start(); // the installer
        QVERIFY2(computer.service->restoreBootProtectionForInstaller(computer.error, leftOff), qPrintable(computer.error));
        QVERIFY(!leftOff); QCOMPARE(computer.loads(), loads);
        QCOMPARE(officePart(computer.service->access()), officePart(office()));
        computer.start(); // the new service
        QVERIFY(computer.service->setAccess(office(), computer.error));
        QVERIFY2(computer.service->restoreBootProtection(computer.error), qPrintable(computer.error));
        QCOMPARE(computer.loads(), loads);
        // Rules that are not the ones of the journal are not trusted.
        computer.pf.installed.replace("on en0 ", "on en9 ");
        computer.start();
        QVERIFY2(computer.service->restoreBootProtectionForInstaller(computer.error, leftOff), qPrintable(computer.error));
        QVERIFY(computer.closed()); QVERIFY(!computer.pf.installed.contains("ocgui_ks_office"));
    }

    void aJournalWithABadExceptionIsNotUsed()
    {
        Computer computer;
        QVERIFY2(computer.openInTheBlock(), qPrintable(computer.error));
        auto journal = json(computer.state());
        auto access = journal["access"].toObject(); auto links = access["links"].toArray(); auto link = links[0].toObject();
        link["name"] = "en0\" all\npass quick on \"en1"; links[0] = link; access["links"] = links; journal["access"] = access;
        write(computer.state(), QJsonDocument(journal).toJson());
        computer.start();
        QVERIFY(!computer.service->verifySavedState(computer.error));
        QVERIFY(computer.error.startsWith("An office exception is not valid: "));
        QVERIFY2(computer.service->blockNow(gateway, computer.error), qPrintable(computer.error));
        QVERIFY(computer.closed());
    }

    // --- Connections that are there already ---------------------------------

    void theAddressOnTheWireIsReadFromAState()
    {
        QByteArray wire(297, '\0');
        std::memcpy(wire.data() + 8, "all", 4);
        const auto v4 = [&](int at, const char* address, quint16 port) {
            qToBigEndian<quint32>(QHostAddress(address).toIPv4Address(), wire.data() + at);
            qToBigEndian<quint16>(port, wire.data() + at + 16);
        };
        v4(24, "192.168.64.7", 50000); v4(48, "10.20.30.40", 61000); v4(72, "198.51.100.20", 443);
        wire[282] = 2; wire[283] = 2; wire[284] = 6; wire[285] = 2;
        MacPfStates::State state; QString error;
        QVERIFY(MacPfStates::decode(wire, state, error));
        QCOMPARE(state.own, QHostAddress("10.20.30.40")); QCOMPARE(state.local, QHostAddress("192.168.64.7"));
        // Between two families (NAT64) each side has its own.
        const auto inner = QHostAddress("2001:db8:64::7").toIPv6Address(), server = QHostAddress("2001:db8::20").toIPv6Address();
        std::memcpy(wire.data() + 24, inner.c, 16); std::memcpy(wire.data() + 72, server.c, 16); wire[282] = 30;
        QVERIFY(MacPfStates::decode(wire, state, error));
        QCOMPARE(state.own, QHostAddress("10.20.30.40")); QCOMPARE(state.local, QHostAddress("2001:db8:64::7"));
    }

    void onlyConnectionsOfAnOpenOfficeSurvive()
    {
        auto policy = pinned(); policy.access = office();
        MacPfStates::Assigned assigned;
        assigned.insert(QHostAddress("10.20.30.40"), "en0"); assigned.insert(QHostAddress("192.0.2.7"), "en7");
        assigned.insert(QHostAddress("192.168.64.1"), "bridge100");
        const auto stays = [&](const MacPfStates::State& state, bool trusted = false) { return MacPfStates::permitted(state, policy, trusted, assigned); };
        // A virtual machine behind the office connection and behind another one.
        QVERIFY(stays(nat("10.20.30.40"))); QVERIFY(stays(nat("10.20.30.40", "en0")));
        QVERIFY(!stays(nat("192.0.2.7"))); QVERIFY(!stays(nat("192.0.2.7", "en7")));
        QVERIFY(!stays(nat("10.20.30.40", "en7")));
        QVERIFY(!stays(nat("10.20.30.41"))); // an address the computer no longer has
        // The machine's own side of it, passed on and to this computer.
        auto inside = nat("198.51.100.20"); inside.direction = 1;
        inside.local = inside.own; inside.remote = QHostAddress("192.168.64.7");
        QVERIFY(stays(inside)); inside.interfaceName = "bridge100"; QVERIFY(stays(inside)); inside.interfaceName = "en7"; QVERIFY(!stays(inside));
        inside.interfaceName = "all"; inside.local = inside.own = QHostAddress("192.168.64.1"); QVERIFY(stays(inside));
        // A foreign network that uses the addresses of the machines.
        inside.local = inside.own = QHostAddress("192.0.2.7"); QVERIFY(!stays(inside));
        // A range of the company is open only where the office is: a network
        // outside that gives out such an address stays closed.
        policy.access.links[0].networks = QStringList{"10.20.0.0/16"};
        assigned.insert(QHostAddress("10.20.99.9"), "en7");
        QVERIFY(stays(nat("10.20.30.40"))); QVERIFY(!stays(nat("10.20.99.9")));
        assigned.insert(QHostAddress("2001:db8:1:2::9"), "en0"); policy.access.links[0].networks << "2001:db8:1:2::/64";
        QVERIFY(stays(nat("2001:db8:1:2::9"))); QVERIFY(!stays(nat("2001:db8:1:3::9")));
        // The office is left: nothing of this survives, whatever neighbours
        // there are. Nothing goes out through them alone.
        policy.access = office(); policy.access.links.clear();
        inside.own = QHostAddress("198.51.100.20");
        for (const auto& state : {nat("10.20.30.40"), nat("10.20.30.40", "en0"), inside}) { QVERIFY(!stays(state, false)); QVERIFY(!stays(state, true)); }
    }

    void aRunningCheckSurvives()
    {
        for (const auto& access : {office(), outside()}) {
            auto policy = pinned(); policy.access = access;
            MacPfStates::State check;
            check.interfaceName = "en7"; check.direction = 2; check.protocol = 6;
            check.local = check.own = QHostAddress("192.0.2.7"); check.remote = QHostAddress("10.20.0.5"); check.remotePort = 8443;
            QVERIFY(MacPfStates::permitted(check, policy, true));
            QVERIFY(!MacPfStates::permitted(check, policy, false)); // may be anybody's from before the block
            for (const auto change : {0, 1, 2, 3, 4}) {
                auto other = check;
                if (change == 0) other.remotePort = 443; else if (change == 1) other.protocol = 17; else if (change == 2) other.direction = 1;
                else if (change == 3) other.interfaceName = "all"; else other.remote = QHostAddress("10.20.0.6");
                QVERIFY(!MacPfStates::permitted(other, policy, true));
            }
        }
    }

    void theCleanupIgnoresWhatTheNewRulesLetIn()
    {
        const auto state = [](char id, const QString& own, const QString& interfaceName) {
            auto made = nat(own, interfaceName); made.wire = QByteArray(297, '\0'); made.wire[7] = id; return made;
        };
        auto policy = pinned(); policy.access = office();
        QList<MacPfStates::State> table{state(1, "10.20.30.40", "en0"), state(2, "192.0.2.7", "en7")};
        QByteArray killed; int looks = 0; char next = 10; bool sticky = false; QString error;
        const auto read = [&](QList<MacPfStates::State>& states, QString&) {
            // The session's own packets make a new state all the time.
            ++looks; auto session = state(next++, "192.0.2.7", "en7"); session.remote = QHostAddress("203.0.113.10"); session.protocol = 17;
            states = table; if (looks > 1) states << session;
            return true;
        };
        const auto kill = [&](const MacPfStates::State& victim, QString&) {
            killed += victim.wire[7];
            if (!sticky) for (int i = table.size() - 1; i >= 0; --i) if (table[i].wire == victim.wire) table.removeAt(i);
            return true;
        };
        QVERIFY2(MacPfStates::pruneTable(policy, false, read, kill, error), qPrintable(error));
        QCOMPARE(killed, QByteArray("\2")); QCOMPARE(looks, 2); QCOMPARE(table.size(), 1);
        // The office is left: its states go too.
        policy.access = {}; killed.clear(); looks = 0;
        QVERIFY(MacPfStates::pruneTable(policy, false, read, kill, error)); QCOMPARE(killed, QByteArray("\1")); QVERIFY(table.isEmpty());
        // One that does not go is an error.
        table << state(3, "192.0.2.7", "en7"); sticky = true; looks = 0;
        QVERIFY(!MacPfStates::pruneTable(policy, false, read, kill, error)); QCOMPARE(looks, 3);
        QCOMPARE(error, QString("Disallowed PF states survived selective removal; protection is not confirmed"));
        QVERIFY(!MacPfStates::pruneTable(policy, false, [](QList<MacPfStates::State>&, QString& problem) { problem = "unreadable"; return false; }, kill, error));
        QCOMPARE(error, QString("unreadable"));
    }

    void aLockThatIsNotReleasedKeepsTheIntent()
    {
        const auto result = m_busy.get();
        QVERIFY(!result.closed); QVERIFY(result.on); QCOMPARE(result.loads, 0);
        QCOMPARE(result.error, QString("Another instance is updating the kill switch; try again shortly"));
        QVERIFY2(result.elapsed >= 4500 && result.elapsed < 9000, qPrintable(QString::number(result.elapsed)));
    }
};

QTEST_GUILESS_MAIN(MacOfficeGuardTest)
#include "MacOfficeGuardTest.moc"
