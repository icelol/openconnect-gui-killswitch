// SPDX-License-Identifier: GPL-2.0-or-later
// Printers and other devices at home: which network can be allowed, how it is
// known again, and when it is closed. The connections are made up.
#include "FakeOffice.h"
#include "LocalNetworks.h"
#include "TrustedDirectory.h"

#include <QElapsedTimer>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QThread>
#include <atomic>

using namespace Office;

namespace {
// Another flat: the same numbers, another router.
Link neighboursLink() { auto link = homeLink(); link.hardware = QStringLiteral("00:00:5e:00:53:98"); return link; }
// A phone that shares its connection: it made up the hardware address by itself.
Link phoneLink() { return link(QStringLiteral("172.20.10.2/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77")); }
Link withoutHardware(Link link) { link.hardware.clear(); return link; }
// The router at home hands out a larger range than the one that was allowed.
Link widerLink() { return link(QStringLiteral("192.168.200.7/16"), homeLink().router, homeLink().hardware); }
} // namespace

class LocalNetworksTest : public QObject {
    Q_OBJECT

    struct Rig {
        Rig() { trustedDirectory(directory.path()); }
        QTemporaryDir directory;
        World world;
        QStringList log;
        QList<bool> patience; // of every reading
        std::unique_ptr<LocalNetworks> local;
        std::function<QList<Link>(bool patient)> sees; // in the place of the world, see look(…)
        QStringList company; // "networks" of office.json, known before the first look

        QString file() const { return directory.filePath(QStringLiteral("local-networks.json")); }
        void begin()
        {
            local.reset();
            auto environment = world.environment();
            environment.links = [this, read = environment.links](const QString& tunnel, bool patient) {
                const auto links = read(tunnel, patient);
                QMutexLocker lock(&world.mutex);
                patience << patient;
                const auto eyes = sees;
                lock.unlock();
                return eyes ? eyes(patient) : links;
            };
            local = std::make_unique<LocalNetworks>(file(), environment);
            local->setLog([this](const QString& line) { log << line; });
            local->load();
            local->setCompany(company);
            local->start();
            settle();
        }
        void settle()
        {
            for (int round = 0; round < 4; ++round) {
                local->m_reader.waitForDone(); QCoreApplication::processEvents(); QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
            }
        }
        void go(const QList<Link>& links) { world.go(links); local->lookAgain(); settle(); }
        void look() { local->look(); settle(); }
        void look(const std::function<QList<Link>(bool patient)>& eyes) { QMutexLocker lock(&world.mutex); sees = eyes; }
        // "shown": the network the person saw when the box was ticked; not given: this one.
        bool allow(bool here = true, QString* why = nullptr, const QString* shown = nullptr)
        {
            QString error;
            const bool done = local->allowHere(here, shown ? *shown : name(), error);
            if (why) *why = error;
            settle();
            return done;
        }
        QString name() const { return local->status().value("network").toString(); }
        QString why() const { return local->status().value("why").toString(); }
        bool here() const { return local->status().value("here").toBool(); }
        bool canAdd() const { return local->status().value("canAdd").toBool(); }
        int networks() const { return local->status().value("networks").toInt(); }
        QStringList open() const
        {
            QStringList result;
            for (const auto& network : local->open()) result << network.own + ' ' + network.subnet + " - " + network.router + ' ' + network.name;
            return result;
        }
    };
    const QString home = QStringLiteral("192.168.1.7 192.168.1.0/24 - 192.168.1.1 en0");

private slots:
    void initTestCase()
    {
        QTemporaryDir probe;
        if (!trustedDirectory(probe.path())) return QTest::qSkip("Files like those of the service need the rights of an administrator", __FILE__, __LINE__);
    }

    void theNetworkIsNamedOnce()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look();
        // The status has the name, at every look: the very same text, not an equal one that was made anew.
        const auto name = rig.local->name(homeLink());
        QCOMPARE(name, rig.name());
        rig.local->lookAgain(); rig.settle();
        QVERIFY(rig.local->name(homeLink()).constData() == name.constData());
        const QStringList others{rig.local->name(neighboursLink()), rig.local->name(widerLink())};
        QVERIFY(others.first() != name && others.last() != name && others.first() != others.last());
        QCOMPARE(rig.local->name(homeLink()), name);
    }

    void whichNetworksCanBeAllowed_data()
    {
        QTest::addColumn<QString>("address"); QTest::addColumn<QString>("router"); QTest::addColumn<QString>("hardware"); QTest::addColumn<QString>("why");
        const QString device = homeLink().hardware;
        QTest::newRow("a home") << "192.168.1.7/24" << "192.168.1.1" << device << "";
        QTest::newRow("a small one") << "172.20.10.2/28" << "172.20.10.1" << device << "";
        QTest::newRow("the largest") << "10.7.3.4/16" << "10.7.0.1" << device << "";
        QTest::newRow("larger") << "10.7.3.4/15" << "10.6.0.1" << device << "too-wide";
        QTest::newRow("the whole range") << "10.7.3.4/8" << "10.0.0.1" << device << "too-wide";
        QTest::newRow("an address of the internet") << "203.0.113.7/24" << "203.0.113.1" << device << "not-private";
        QTest::newRow("behind the router of the provider") << "100.64.3.4/24" << "100.64.3.1" << device << "not-private";
        QTest::newRow("one address alone") << "192.168.1.7/32" << "192.168.1.1" << device << "no-router";
        QTest::newRow("two addresses") << "192.168.1.7/31" << "192.168.1.6" << device << "no-router";
        QTest::newRow("a router somewhere else") << "192.168.1.7/24" << "10.0.0.1" << device << "no-router";
        QTest::newRow("no router") << "192.168.1.7/24" << "" << "" << "no-router";
        QTest::newRow("its own router") << "192.168.1.7/24" << "192.168.1.7" << device << "no-router";
        QTest::newRow("IPv6 only") << "fd12:3456:789a:1::7/64" << "fe80::1" << device << "no-router";
        QTest::newRow("two routers that stand in for each other") << "192.168.1.7/24" << "192.168.1.1" << "00:00:5e:00:01:0a" << "shared-router";
        QTest::newRow("a router that does not say who it is") << "192.168.1.7/24" << "192.168.1.1" << "" << "no-router";
        // Whoever shares a connection makes its address up: tomorrow another one, or the same as somebody else's.
        QTest::newRow("a phone") << phoneLink().addresses.first() << phoneLink().router << phoneLink().hardware << "made-up-router";
        QTest::newRow("a computer that shares its connection") << "192.168.137.20/24" << "192.168.137.1" << "1e:00:5e:00:53:10" << "made-up-router";
        QTest::newRow("a virtual machine") << "192.168.122.20/24" << "192.168.122.1" << "52:54:00:00:53:10" << "made-up-router";
        QTest::newRow("written in capitals") << "192.168.122.20/24" << "192.168.122.1" << "5A:54:00:00:53:10" << "made-up-router";
    }
    void whichNetworksCanBeAllowed()
    {
        QFETCH(QString, address); QFETCH(QString, router); QFETCH(QString, hardware); QFETCH(QString, why);
        Rig rig; rig.world.go({link(address, router, hardware)}); rig.begin(); rig.look();
        QCOMPARE(rig.why(), why);
        QCOMPARE(rig.canAdd(), why.isEmpty());
        QString error;
        QCOMPARE(rig.allow(true, &error), why.isEmpty());
        QCOMPARE(error, why.isEmpty() ? QString() : "This network cannot be allowed: " + why);
        QCOMPARE(rig.here(), why.isEmpty());
        QCOMPARE(rig.local->open().size(), why.isEmpty() ? 1 : 0);
        QCOMPARE(QFile::exists(rig.file()), why.isEmpty());
        for (const auto& network : rig.local->open()) QCOMPARE(localProblem(network), QString());
    }

    void notUsedItDoesNothing()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin();
        QSignalSpy changed(rig.local.get(), &LocalNetworks::changed);
        rig.go({neighboursLink()}); rig.go({homeLink()});
        QCOMPARE(rig.world.readings, 0);
        QCOMPARE(changed.count(), 0);
        QVERIFY(!QFile::exists(rig.file()) && rig.open().isEmpty());
        QCOMPARE(rig.local->status(), (QJsonObject{{"available", true}, {"why", ""}, {"here", false}, {"canAdd", false}, {"networks", 0}, {"network", ""}, {"link", ""}}));
        // The page of the settings was opened: this network has to be known.
        QSignalSpy said(rig.local.get(), &LocalNetworks::statusChanged);
        rig.look();
        QVERIFY(rig.world.readings > 0 && said.count() > 0);
        QVERIFY(!rig.name().isEmpty());
        QCOMPARE(rig.local->status(), (QJsonObject{{"available", true}, {"why", ""}, {"here", false}, {"canAdd", true}, {"networks", 0}, {"network", rig.name()}, {"link", "en0"}}));
        rig.go({}); QCOMPARE(rig.why(), QString("offline")); QVERIFY(!rig.canAdd());
        // And closed again.
        rig.world.pass(60); rig.local->tick(); rig.settle();
        QCOMPARE(rig.why(), QString("offline"));
        rig.world.pass(61); rig.local->tick(); rig.settle();
        QCOMPARE(rig.why(), QString());
        const int readings = rig.world.readings;
        rig.local->tick(); rig.go({homeLink()});
        QCOMPARE(rig.world.readings, readings);
    }

    void itHoldsForThisNetworkOnly()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look();
        QSignalSpy changed(rig.local.get(), &LocalNetworks::changed);
        QVERIFY(rig.allow());
        QCOMPARE(changed.count(), 1);
        QCOMPARE(rig.open(), QStringList{home});
        QVERIFY(rig.here() && !rig.canAdd()); QCOMPARE(rig.networks(), 1);
        rig.world.pass(300); rig.local->tick(); rig.settle(); // the page is closed long since
        QCOMPARE(rig.open(), QStringList{home});
        // The flat next door, a hotel, nothing at all: closed with the first look.
        for (const auto& elsewhere : {QList<Link>{neighboursLink()}, QList<Link>{officeLink()}, QList<Link>{},
                 QList<Link>{link("192.168.1.7/24", "192.168.1.2", homeLink().hardware)}}) {
            const auto count = changed.count();
            rig.go(elsewhere);
            QCOMPARE(rig.open(), QStringList()); QCOMPARE(changed.count(), count + 1); QVERIFY(!rig.here());
            rig.go({homeLink()});
            QCOMPARE(rig.open(), QStringList{home}); QVERIFY(rig.here());
        }
        // Another own address there: the rules name it.
        rig.go({link("192.168.1.30/24", "192.168.1.1", homeLink().hardware)});
        QCOMPARE(rig.open(), QStringList{"192.168.1.30 192.168.1.0/24 - 192.168.1.1 en0"});
        // The network has become one that cannot be allowed.
        rig.go({link("192.168.1.30/8", "192.168.1.1", homeLink().hardware)});
        QCOMPARE(rig.open(), QStringList()); QCOMPARE(rig.why(), QString("too-wide"));
    }

    void cableAndWifiInTheSameNetwork()
    {
        const auto cable = link("192.168.1.8/24", "192.168.1.1", homeLink().hardware, "en7", 7);
        auto wifi = homeLink(); wifi.primary = false;
        const auto phone = link("172.20.10.2/28", "172.20.10.1", "00:00:5e:00:53:77", "en8", 8, false);
        Rig rig; rig.world.go({wifi, cable, phone}); rig.begin(); rig.look();
        QVERIFY(rig.allow());
        QCOMPARE(rig.open(), (QStringList{home, "192.168.1.8 192.168.1.0/24 - 192.168.1.1 en7"}));
        // "This network" is the one the ordinary traffic goes through.
        auto away = cable; away.primary = false;
        auto online = phone; online.primary = true;
        rig.go({wifi, away, online});
        QVERIFY(!rig.here() && rig.canAdd()); QCOMPARE(rig.open().size(), 2);
        // Somebody else's VPN and a virtual machine are no network at home.
        auto other = homeLink(); other.kind = Link::Kind::Tunnel;
        rig.go({other}); QCOMPARE(rig.open(), QStringList()); QCOMPARE(rig.why(), QString("offline"));
        other.kind = Link::Kind::Neighbour;
        rig.go({other}); QCOMPARE(rig.open(), QStringList());
    }

    // The office is not remembered behind such a router, and neither are the printers:
    // the address says nothing lasting about which network this is.
    void behindAMadeUpAddressNothingIsAllowed()
    {
        Rig rig; rig.world.go({phoneLink()}); rig.begin(); rig.look();
        QCOMPARE(rig.why(), QString("made-up-router"));
        QString error;
        QVERIFY(!rig.canAdd() && !rig.allow(true, &error));
        QCOMPARE(error, QString("This network cannot be allowed: made-up-router"));
        QCOMPARE(rig.networks(), 0); QVERIFY(!QFile::exists(rig.file()));
        // One that stands in the list all the same opens nothing.
        QFile file(rig.file()); QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("{\"schema\":1,\"networks\":[{\"router\":\"172.20.10.1\",\"hardware\":\"02:00:00:00:00:77\",\"subnet\":\"172.20.10.0/28\"}]}"); file.close();
        rig.begin();
        QCOMPARE(rig.networks(), 1);
        QCOMPARE(rig.open(), QStringList()); QVERIFY(!rig.here() && !rig.canAdd());
        QCOMPARE(rig.why(), QString("made-up-router"));
        // The home is not touched by that, also with the phone next to it.
        rig.go({homeLink()}); QVERIFY(rig.canAdd() && rig.allow()); QCOMPARE(rig.open(), QStringList{home});
        auto beside = phoneLink(); beside.name = QStringLiteral("en8"); beside.id = beside.index = 8; beside.primary = false;
        rig.go({homeLink(), beside}); QCOMPARE(rig.open(), QStringList{home}); QVERIFY(rig.here());
        // Now the traffic goes through the phone: the home stays open, and "this network" cannot be allowed.
        auto home2 = homeLink(); home2.primary = false; beside.primary = true;
        rig.go({home2, beside}); QCOMPARE(rig.open(), QStringList{home}); QVERIFY(!rig.here() && !rig.canAdd());
        QCOMPARE(rig.why(), QString("made-up-router"));
    }

    void unknownIsClosed()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look(); QVERIFY(rig.allow());
        // Right after the arrival nobody knows whose router this is.
        std::atomic<bool> answers{false};
        QList<QStringList> opened;
        rig.look([&](bool patient) { return QList<Link>{patient && answers ? homeLink() : withoutHardware(homeLink())}; });
        connect(rig.local.get(), &LocalNetworks::changed, this, [&] { opened << rig.open(); });
        rig.patience.clear();
        rig.local->lookAgain(); rig.settle();
        QCOMPARE(rig.open(), QStringList());
        QCOMPARE(rig.patience, (QList<bool>{false, true}));
        QCOMPARE(rig.why(), QString("no-router")); // it was asked and said nothing
        QVERIFY(!rig.allow() && !rig.canAdd()); QCOMPARE(rig.networks(), 1);
        answers = true;
        rig.local->lookAgain(); rig.settle();
        QCOMPARE(rig.open(), QStringList{home});
        QCOMPARE(opened, (QList<QStringList>{{}, {home}}));
    }

    void aQuickLookDoesNotWaitForAPatientOne()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look(); QVERIFY(rig.allow());
        std::atomic<bool> go{false};
        rig.look([&](bool patient) {
            if (!patient) return QList<Link>{withoutHardware(neighboursLink())};
            while (!go) QThread::msleep(2);
            return QList<Link>{homeLink()}; // what it saw is long over
        });
        rig.local->lookAgain();
        QTRY_VERIFY(rig.local->m_searching && !rig.local->m_reading);
        QCOMPARE(rig.open(), QStringList());
        rig.local->lookAgain();
        QTRY_VERIFY(rig.local->m_searchAgain && !rig.local->m_reading);
        rig.look([](bool) { return QList<Link>{neighboursLink()}; });
        QSignalSpy changed(rig.local.get(), &LocalNetworks::changed);
        go = true;
        rig.settle();
        QCOMPARE(changed.count(), 0); // not even for a moment
        QCOMPARE(rig.open(), QStringList());
        QVERIFY(rig.canAdd());
    }

    void theListSurvivesARestart()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look(); QVERIFY(rig.allow());
#ifndef Q_OS_WIN // there the list of the directory decides, which these bits do not show
        QCOMPARE(QFile::permissions(rig.file()) & (QFile::ReadGroup | QFile::ReadOther | QFile::WriteGroup | QFile::WriteOther), QFile::Permissions());
#endif
        rig.begin();
        QCOMPARE(rig.open(), QStringList{home});
        QCOMPARE(rig.networks(), 1);
        // One of them is forgotten, by the computer that is in it.
        rig.go({neighboursLink()}); QVERIFY(rig.canAdd() && rig.allow()); QCOMPARE(rig.networks(), 2);
        rig.go({homeLink()}); QVERIFY(rig.allow(false));
        QCOMPARE(rig.networks(), 1); QCOMPARE(rig.open(), QStringList());
        rig.begin(); QCOMPARE(rig.open(), QStringList()); QCOMPARE(rig.networks(), 1);
        rig.go({neighboursLink()}); QCOMPARE(rig.open().size(), 1);
        QString error;
        QVERIFY(rig.local->forget(error)); rig.settle();
        QCOMPARE(rig.open(), QStringList()); QCOMPARE(rig.networks(), 0);
        QVERIFY(!QFile::exists(rig.file()));
        // Nothing is watched any more.
        const int readings = rig.world.readings;
        rig.go({homeLink()}); QCOMPARE(rig.world.readings, readings);
    }

    void aFileThatSomebodyElseWroteIsNotBelieved_data()
    {
        QTest::addColumn<QByteArray>("text"); QTest::addColumn<int>("networks");
        const QByteArray good = "{\"router\":\"192.168.1.1\",\"hardware\":\"" + homeLink().hardware.toLatin1() + "\",\"subnet\":\"192.168.1.0/24\"}";
        const auto list = [](const QByteArray& entries) { return "{\"schema\":1,\"networks\":[" + entries + "]}"; };
        const auto range = [&](const QByteArray& subnet) { return QByteArray(good).replace("192.168.1.0/24", subnet); };
        QTest::newRow("as it was written") << QByteArray(list(good)) << 1;
        QTest::newRow("the same twice") << QByteArray(list(good + "," + good)) << 1;
        // The range belongs to it: without one the permission would hold for any.
        QTest::newRow("without its range") << QByteArray(list(QByteArray(good).replace(",\"subnet\":\"192.168.1.0/24\"", ""))) << 0;
        QTest::newRow("the same router with two ranges") << QByteArray(list(good + "," + range("192.168.0.0/16"))) << 1;
        QTest::newRow("a range the router is not in") << QByteArray(list(range("192.168.2.0/24"))) << 0;
        QTest::newRow("a range written in another way") << QByteArray(list(range("192.168.1.7/24"))) << 0;
        QTest::newRow("a mask for the range") << QByteArray(list(range("192.168.1.0/255.255.255.0"))) << 0;
        QTest::newRow("no range at all") << QByteArray(list(range("192.168.1.0"))) << 0;
        QTest::newRow("a range of IPv6") << QByteArray(list(range("2001:db8::/64"))) << 0;
        QTest::newRow("without a router") << QByteArray(list("{\"hardware\":\"00:00:5e:00:53:99\"}")) << 0;
        QTest::newRow("a name for the router") << QByteArray(list("{\"router\":\"router.example.com\",\"hardware\":\"00:00:5e:00:53:99\"}")) << 0;
        QTest::newRow("without its hardware address") << QByteArray(list("{\"router\":\"192.168.1.1\",\"hardware\":\"\"}")) << 0;
        QTest::newRow("half a hardware address") << QByteArray(list("{\"router\":\"192.168.1.1\",\"hardware\":\"00:00:5e\"}")) << 0;
        QTest::newRow("no list") << QByteArray("{\"schema\":1,\"networks\":{}}") << 0;
        QTest::newRow("another schema") << list(good).replace("\"schema\":1", "\"schema\":2") << 0;
        QTest::newRow("half a file") << list(good).left(30) << 0;
        QByteArray many;
        for (int index = 0; index < 40; ++index) many += (index ? "," : "") + QByteArray(good).replace(":99\"", ":" + QByteArray::number(10 + index) + "\"");
        QTest::newRow("more than there is room for") << QByteArray(list(many)) << 32;
    }
    void aFileThatSomebodyElseWroteIsNotBelieved()
    {
        QFETCH(QByteArray, text); QFETCH(int, networks);
        Rig rig;
        QFile file(rig.file()); QVERIFY(file.open(QIODevice::WriteOnly)); file.write(text); file.close();
        rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.networks(), networks);
        QCOMPARE(rig.open().size(), networks == 1 ? 1 : 0);
#ifndef Q_OS_WIN
        // Others may write to it.
        file.setPermissions(file.permissions() | QFile::WriteGroup);
        rig.begin(); QCOMPARE(rig.networks(), 0);
        const auto elsewhere = rig.directory.filePath("elsewhere.json");
        QVERIFY(file.setPermissions(QFile::ReadOwner | QFile::WriteOwner) && file.rename(elsewhere) && QFile::link(elsewhere, rig.file()));
        rig.begin(); QCOMPARE(rig.networks(), 0);
#endif
    }

    void thereIsRoomFor32()
    {
        Rig rig; rig.begin(); rig.look();
        const auto number = [](int index) { auto link = homeLink(); link.hardware = QStringLiteral("00:00:5e:00:53:%1").arg(index, 2, 16, QLatin1Char('0')); return link; };
        for (int index = 0; index < 32; ++index) { rig.go({number(index)}); QVERIFY(rig.allow()); }
        QCOMPARE(rig.networks(), 32);
        rig.go({number(32)});
        QCOMPARE(rig.why(), QString("full")); QVERIFY(!rig.canAdd() && !rig.allow()); QCOMPARE(rig.networks(), 32);
        rig.go({number(0)}); QVERIFY(rig.here());
        rig.begin(); QCOMPARE(rig.networks(), 32); QVERIFY(rig.here());
        // Another range behind a router that is in the list takes the place of the old one.
        auto wider = widerLink(); wider.hardware = number(0).hardware;
        rig.go({wider}); QCOMPARE(rig.why(), QString()); QVERIFY(rig.canAdd() && rig.allow());
        QCOMPARE(rig.networks(), 32); QVERIFY(rig.here());
    }

    void theAdministratorHasTheLastWord()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look(); QVERIFY(rig.allow());
        QSignalSpy changed(rig.local.get(), &LocalNetworks::changed);
        rig.local->setAllowed(false); rig.settle();
        QCOMPARE(changed.count(), 1);
        QCOMPARE(rig.open(), QStringList());
        QCOMPARE(rig.local->status(), (QJsonObject{{"available", false}, {"why", "policy"}, {"here", false}, {"canAdd", false}, {"networks", 1}, {"network", ""}, {"link", ""}}));
        QString error;
        QVERIFY(!rig.allow(true, &error)); QCOMPARE(error, QString("This network cannot be allowed: policy"));
        rig.look(); QCOMPARE(rig.open(), QStringList());
        rig.local->setAllowed(true); rig.settle();
        QCOMPARE(rig.open(), QStringList{home});
    }

    // --- Addresses of the company stay closed -------------------------------------------

    void rangesAreReadAsTheyAreWritten_data()
    {
        QTest::addColumn<QString>("text"); QTest::addColumn<QString>("read");
        QTest::newRow("a range") << "192.168.1.0/24" << "192.168.1.0/24";
        QTest::newRow("an address in it") << "192.168.1.77/24" << "192.168.1.0/24";
        QTest::newRow("with a mask") << "10.20.0.0/255.255.0.0" << "10.20.0.0/16";
        QTest::newRow("one address") << "192.168.1.10/32" << "192.168.1.10/32";
        QTest::newRow("one address, with a mask") << "192.168.1.10/255.255.255.255" << "192.168.1.10/32";
        QTest::newRow("everything") << "0.0.0.0/0" << "0.0.0.0/0";
        QTest::newRow("everything, with a mask") << "10.1.2.3/0.0.0.0" << "0.0.0.0/0";
        QTest::newRow("the upper half") << "128.0.0.0/1" << "128.0.0.0/1";
        for (const char* wrong : {"", "/", "/24", "192.168.1.0", "192.168.1.0/", "192.168.1.0/33", "192.168.1.0/-1", "192.168.1.0/ 24", "192.168.1.0/24 ",
                 "192.168.1.0/024", "192.168.1.0/24/24", "192.168.1/24", "192.168.01.0/24", "0xc0.168.1.0/24", "192.168.1.0/255.0.255.0",
                 "192.168.1.0/0.255.255.255", "192.168.1.0/255.255.255", "printer.example.com/24", "2001:db8::/32", "192.168.1.0/2001:db8::"})
            QTest::newRow(qPrintable(QStringLiteral("not one: \"%1\"").arg(QLatin1String(wrong)))) << wrong << "";
    }
    void rangesAreReadAsTheyAreWritten()
    {
        QFETCH(QString, text); QFETCH(QString, read);
        const auto found = range(text);
        QCOMPARE(found ? QHostAddress(found->first).toString() + '/' + QString::number(found->length) : QString(), read);
    }

    void rangesMeetWhereOneIsInsideTheOther()
    {
        const auto meet = [](const char* one, const char* other) {
            const auto a = range(QLatin1String(one)), b = range(QLatin1String(other));
            return a && b && a->meets(*b) && b->meets(*a);
        };
        QVERIFY(meet("192.168.1.0/24", "192.168.1.0/24"));
        QVERIFY(meet("192.168.1.0/24", "192.168.0.0/16") && meet("192.168.1.0/24", "192.168.1.128/25") && meet("192.168.1.0/24", "192.168.1.10/32"));
        QVERIFY(meet("192.168.1.0/24", "0.0.0.0/0") && meet("192.168.1.0/24", "128.0.0.0/1") && meet("0.0.0.0/0", "0.0.0.0/0"));
        QVERIFY(!meet("192.168.1.0/24", "192.168.0.0/24") && !meet("192.168.1.0/24", "192.168.2.0/23") && !meet("192.168.1.0/24", "10.0.0.0/8"));
        QVERIFY(!meet("192.168.1.0/24", "0.0.0.0/1") && !meet("192.168.1.10/32", "192.168.1.11/32") && !meet("10.20.0.0/16", "10.21.0.0/16"));
        // What a VPN names: the default route and its halves say nothing, and IPv6 is no matter.
        QVERIFY(vpnRanges({"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "0.0.0.0/0.0.0.0", "2001:db8::/32", "::/0"}) == QList<Range>());
        QVERIFY(vpnRanges({"10.20.0.0/16", "10.20.0.0/255.255.0.0", "64.0.0.0/2"}) == (QList<Range>{{0x0a140000, 16}, {0x40000000, 2}}));
        QVERIFY(!vpnRanges({"10.20.0.0/16", "10.20.0.0"}) && !vpnRanges({"2001:db8::/32", "db8::/x"}) && !vpnRanges({":"}));
        QStringList many;
        for (int index = 0; index < mostVpnNetworks; ++index) many << QStringLiteral("10.%1.%2.0/24").arg(index / 256).arg(index % 256);
        QCOMPARE(vpnRanges(many).value_or(QList<Range>()).size(), mostVpnNetworks);
        QVERIFY(!vpnRanges(many << "10.99.0.0/24"));
    }

    // What a program sends to a server of the company must not reach a device
    // that has the same address in the network at home, or in a hotel.
    void theAddressesOfTheCompanyAreNotOpened_data()
    {
        QTest::addColumn<QString>("address"); QTest::addColumn<QString>("router"); QTest::addColumn<QStringList>("company"); QTest::addColumn<QString>("why");
        const QString home = homeLink().addresses.first(), router = homeLink().router;
        QTest::newRow("no file, or none named") << home << router << QStringList() << "";
        QTest::newRow("another range") << home << router << QStringList{"10.20.0.0/16"} << "";
        QTest::newRow("the ranges next to it") << home << router << QStringList{"192.168.0.0/24", "192.168.2.0/23"} << "";
        QTest::newRow("only IPv6") << home << router << QStringList{"2001:db8::/32"} << "";
        QTest::newRow("a hotel with the range of the company") << "10.20.7.7/16" << "10.20.0.1" << QStringList{"10.20.0.0/16"} << "company";
        QTest::newRow("a part of the company") << home << router << QStringList{"10.20.0.0/16", "192.168.0.0/16"} << "company";
        QTest::newRow("a part of the company is inside") << home << router << QStringList{"192.168.1.128/25"} << "company";
        QTest::newRow("one server of the company is inside") << home << router << QStringList{"192.168.1.10/32"} << "company";
        QTest::newRow("everything is the company's") << home << router << QStringList{"0.0.0.0/0"} << "company";
        QTest::newRow("a list that cannot be read") << home << router << QStringList{"10.20.0.0/16", "192.168.1"} << "company";
        QStringList long33;
        for (int index = 0; index < 33; ++index) long33 << QStringLiteral("10.%1.0.0/16").arg(index);
        QTest::newRow("a longer list than the file may hold") << home << router << long33 << "company";
    }
    void theAddressesOfTheCompanyAreNotOpened()
    {
        QFETCH(QString, address); QFETCH(QString, router); QFETCH(QStringList, company); QFETCH(QString, why);
        Rig rig; rig.company = company; rig.world.go({link(address, router, homeLink().hardware)}); rig.begin(); rig.look();
        QCOMPARE(rig.why(), why);
        QCOMPARE(rig.canAdd(), why.isEmpty());
        QString error;
        QCOMPARE(rig.allow(true, &error), why.isEmpty());
        QCOMPARE(error, why.isEmpty() ? QString() : QString("This network cannot be allowed: company"));
        QCOMPARE(rig.local->open().size(), why.isEmpty() ? 1 : 0);
        QCOMPARE(QFile::exists(rig.file()), why.isEmpty());
    }

    // The file came, or changed, after the person had allowed the network.
    void allowedBeforeTheCompanyNamedTheseAddresses()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look(); QVERIFY(rig.allow());
        QCOMPARE(rig.open(), QStringList{home});
        QSignalSpy changed(rig.local.get(), &LocalNetworks::changed);
        rig.local->setCompany({"192.168.0.0/16"}); rig.settle();
        QCOMPARE(changed.count(), 1);
        QCOMPARE(rig.open(), QStringList());
        QCOMPARE(rig.why(), QString("company")); QVERIFY(!rig.here() && !rig.canAdd());
        QCOMPARE(rig.networks(), 1); // kept: the file may change again
        QVERIFY2(rig.log.join('\n').contains("company on en0"), qPrintable(rig.log.join('\n')));
        // The same file every few seconds changes nothing and says nothing.
        const auto lines = rig.log.size();
        rig.local->setCompany({"192.168.0.0/16"}); rig.local->lookAgain(); rig.settle();
        QCOMPARE(changed.count(), 1); QCOMPARE(rig.log.size(), lines);
        // Not for a moment after a start either.
        rig.company = QStringList{"192.168.0.0/16"};
        rig.log.clear();
        rig.begin();
        QCOMPARE(rig.open(), QStringList()); QCOMPARE(rig.networks(), 1);
        QVERIFY2(!rig.log.join('\n').contains("devices allowed"), qPrintable(rig.log.join('\n')));
        // Elsewhere nothing has changed.
        rig.go({neighboursLink()}); QCOMPARE(rig.why(), QString("company"));
        rig.go({link("10.7.3.4/24", "10.7.3.1", homeLink().hardware)}); QVERIFY(rig.canAdd() && rig.allow()); QCOMPARE(rig.open().size(), 1);
        // The file names other addresses again.
        rig.go({homeLink()});
        rig.local->setCompany({"10.20.0.0/16"}); rig.settle();
        QCOMPARE(rig.open(), QStringList{home}); QVERIFY(rig.here());
    }

    // While the tunnel is up a server behind it may have the address of a device at home.
    void whatTheVpnLeadsToIsClosedWhileItIsUp_data()
    {
        QTest::addColumn<QStringList>("networks"); QTest::addColumn<bool>("closed");
        QTest::newRow("everything, nothing by name") << QStringList() << false;
        QTest::newRow("the default route") << QStringList{"0.0.0.0/0"} << false;
        QTest::newRow("its two halves") << QStringList{"0.0.0.0/1", "128.0.0.0/1"} << false;
        QTest::newRow("the default route with a mask") << QStringList{"0.0.0.0/0.0.0.0"} << false;
        QTest::newRow("other networks") << QStringList{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/24", "192.168.2.0/23"} << false;
        QTest::newRow("networks of IPv6") << QStringList{"2001:db8::/32", "::/0"} << false;
        QTest::newRow("all private addresses") << QStringList{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} << true;
        QTest::newRow("the same network") << QStringList{"192.168.1.0/255.255.255.0"} << true;
        QTest::newRow("one server in it") << QStringList{"192.168.1.10/32"} << true;
        QTest::newRow("the range of its own address") << QStringList{"192.168.1.77/255.255.255.0"} << true;
        QTest::newRow("the default route and a network by name") << QStringList{"0.0.0.0/0", "192.168.0.0/16"} << true;
        QTest::newRow("a quarter of everything") << QStringList{"192.0.0.0/2"} << true;
        QTest::newRow("something that cannot be read") << QStringList{"10.0.0.0/8", "192.168"} << true;
        QTest::newRow("a mask with a hole") << QStringList{"10.0.0.0/255.0.255.0"} << true;
        QStringList many;
        for (int index = 0; index < mostVpnNetworks; ++index) many << QStringLiteral("10.%1.%2.0/24").arg(index / 256).arg(index % 256);
        QTest::newRow("as many as can be compared") << many << false;
        QTest::newRow("more than that") << (QStringList(many) << "10.99.0.0/24") << true;
    }
    void whatTheVpnLeadsToIsClosedWhileItIsUp()
    {
        QFETCH(QStringList, networks); QFETCH(bool, closed);
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look(); QVERIFY(rig.allow());
        QSignalSpy changed(rig.local.get(), &LocalNetworks::changed);
        rig.local->setTunnel("utun7", networks); rig.settle();
        QCOMPARE(rig.open(), closed ? QStringList() : QStringList{home});
        QCOMPARE(rig.why(), closed ? QString("vpn") : QString());
        QCOMPARE(rig.here(), !closed); QVERIFY(!rig.canAdd());
        QCOMPARE(rig.networks(), 1);
        QCOMPARE(rig.log.join('\n').contains("vpn on en0"), closed);
        // The session is over: what the VPN led to is nobody's any more.
        rig.local->setTunnel({}); rig.settle();
        QCOMPARE(rig.open(), QStringList{home}); QCOMPARE(rig.why(), QString()); QVERIFY(rig.here());
        QCOMPARE(changed.count(), closed ? 2 : 0);
    }

    void theNetworksOfTheVpnAreFollowed()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look(); QVERIFY(rig.allow());
        // Without a tunnel a list means nothing.
        rig.local->setTunnel({}, {"192.168.0.0/16"}); rig.settle();
        QCOMPARE(rig.open(), QStringList{home});
        rig.local->setTunnel("utun7", {"10.0.0.0/8"}); rig.settle();
        QCOMPARE(rig.open(), QStringList{home});
        // The server adds a network later: closed at once, with what was seen last.
        const int readings = rig.world.readings;
        QString error;
        rig.local->setTunnel("utun7", {"10.0.0.0/8", "192.168.1.0/24"});
        QCOMPARE(rig.open(), QStringList()); QCOMPARE(rig.world.readings, readings);
        rig.settle();
        // Nothing new is allowed there for that time, and what is allowed can be taken back.
        rig.go({neighboursLink()});
        QCOMPARE(rig.why(), QString("vpn")); QVERIFY(!rig.canAdd() && !rig.allow(true, &error));
        QCOMPARE(error, QString("This network cannot be allowed: vpn")); QCOMPARE(rig.networks(), 1);
        rig.go({homeLink()});
        QVERIFY(rig.allow(false)); QCOMPARE(rig.networks(), 0);
        // And takes it away again.
        rig.local->setTunnel("utun7", {"10.0.0.0/8"}); rig.settle();
        QVERIFY(rig.canAdd() && rig.allow()); QCOMPARE(rig.open(), QStringList{home});
        // Another tunnel in the same session: what the first one led to is forgotten.
        rig.local->setTunnel("utun7", {"192.168.1.0/24"}); rig.settle(); QCOMPARE(rig.open(), QStringList());
        rig.local->setTunnel("utun8", {}); rig.settle(); QCOMPARE(rig.open(), QStringList{home});
        // Somewhere else the same list closes nothing.
        rig.local->setTunnel("utun8", {"192.168.1.0/24"}); rig.settle();
        rig.go({link("10.7.3.4/24", "10.7.3.1", homeLink().hardware)}); QVERIFY(rig.canAdd() && rig.allow()); QCOMPARE(rig.open().size(), 1);
    }

    // The permission was for the addresses the person saw. A router that hands
    // out a larger range later would open that one, too.
    void anotherRangeBehindTheSameRouterIsAskedForAgain()
    {
        const QString wide = QStringLiteral("192.168.200.7 192.168.0.0/16 - 192.168.1.1 en0");
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look(); QVERIFY(rig.allow());
        QSignalSpy changed(rig.local.get(), &LocalNetworks::changed);
        rig.go({widerLink()});
        QCOMPARE(changed.count(), 1);
        QCOMPARE(rig.open(), QStringList());
        QCOMPARE(rig.why(), QString()); QVERIFY(!rig.here() && rig.canAdd());
        QCOMPARE(rig.networks(), 1);
        // A smaller one is another one as well.
        rig.go({link("192.168.1.7/25", homeLink().router, homeLink().hardware)});
        QCOMPARE(rig.open(), QStringList()); QVERIFY(rig.canAdd());
        rig.go({homeLink()}); QCOMPARE(rig.open(), QStringList{home});
        // Allowed anew, the permission is for the new range and for that one only.
        rig.go({widerLink()}); QVERIFY(rig.allow());
        QCOMPARE(rig.open(), QStringList{wide}); QCOMPARE(rig.networks(), 1);
        rig.go({homeLink()}); QCOMPARE(rig.open(), QStringList()); QVERIFY(rig.canAdd());
        rig.begin(); QCOMPARE(rig.open(), QStringList()); QCOMPARE(rig.networks(), 1);
        rig.go({widerLink()}); QCOMPARE(rig.open(), QStringList{wide});
        const auto saved = [&] { QFile file(rig.file()); return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray(); }();
        QCOMPARE(saved, QByteArray("{\"networks\":[{\"hardware\":\"00:00:5e:00:53:99\",\"router\":\"192.168.1.1\",\"subnet\":\"192.168.0.0/16\"}],\"schema\":1}"));
    }

    // The box was ticked in one network and saved in the next: the laptop was
    // carried on, or the Wi-Fi changed by itself.
    void theTickHoldsForTheNetworkThatWasShown()
    {
        const QString theOther = QStringLiteral("The network is another one now: nothing was changed");
        Rig rig; rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.name(), QString()); // nobody has asked
        rig.look();
        const auto shown = rig.name();
        QCOMPARE(shown.size(), 8);
        QCOMPARE(rig.local->status().value("link").toString(), QString("en0"));
        rig.go({neighboursLink()});
        const auto next = rig.name();
        QVERIFY(!next.isEmpty() && next != shown && rig.canAdd());
        QString error;
        QVERIFY(!rig.allow(true, &error, &shown)); QCOMPARE(error, theOther);
        const QString none, forged = QStringLiteral("00000000");
        QVERIFY(!rig.allow(true, &error, &none)); QCOMPARE(error, theOther);
        QVERIFY(!rig.allow(true, &error, &forged)); QCOMPARE(error, theOther);
        QCOMPARE(rig.networks(), 0); QVERIFY(rig.open().isEmpty() && !QFile::exists(rig.file()));
        QVERIFY(rig.allow(true, &error, &next)); QCOMPARE(rig.networks(), 1); QCOMPARE(rig.open().size(), 1);
        // Taking it back as well.
        rig.go({homeLink()});
        QCOMPARE(rig.name(), shown); // the same network has the same name
        QVERIFY(rig.allow()); QCOMPARE(rig.networks(), 2);
        QVERIFY(!rig.allow(false, &error, &next)); QCOMPARE(error, theOther);
        QCOMPARE(rig.networks(), 2); QCOMPARE(rig.open(), QStringList{home});
        // Another range behind the same router is another network, and so is one with another name for the same thing.
        rig.go({widerLink()}); QVERIFY(rig.name() != shown && !rig.name().isEmpty());
        QVERIFY(!rig.allow(true, &error, &shown)); QCOMPARE(error, theOther);
        // No network: nothing to name. What cannot be allowed is said first.
        rig.go({}); QCOMPARE(rig.name(), QString());
        QVERIFY(!rig.allow(true, &error, &shown)); QCOMPARE(error, QString("This network cannot be allowed: offline"));
        // The name tells nothing to another run of the service, and holds no address.
        Rig second; second.world.go({homeLink()}); second.begin(); second.look();
        QVERIFY(!second.name().isEmpty() && second.name() != shown);
        QVERIFY(!second.allow(true, &error, &shown)); QCOMPARE(error, theOther);
    }

    void whatCannotBeSavedIsSaid()
    {
#ifdef Q_OS_WIN
        QSKIP("Folders without the right to write are a matter of macOS here");
#else
        Rig rig; rig.world.go({homeLink()}); rig.begin(); rig.look();
        const auto all = QFile::permissions(rig.directory.path());
        const auto lock = [&](bool on) { QFile::setPermissions(rig.directory.path(), on ? QFileDevice::ReadOwner | QFileDevice::ExeOwner : all); };
        lock(true);
        QString error;
        QVERIFY(!rig.allow(true, &error)); QCOMPARE(error, QString("The list of allowed networks could not be saved"));
        QCOMPARE(rig.open(), QStringList()); QCOMPARE(rig.networks(), 0); // not allowed for this run only
        lock(false); QVERIFY(rig.allow());
        lock(true);
        QVERIFY(!rig.allow(false, &error)); QCOMPARE(error, QString("The list of allowed networks could not be saved"));
        QCOMPARE(rig.open(), QStringList()); // closed all the same
        lock(false);
#endif
    }

    void theNewsOfTheSystemAreWatchedOnlyWhileNeeded()
    {
        int watches = 0, alive = 0;
        struct Watch : QObject { int& alive; explicit Watch(int& count) : alive(count) { ++alive; } ~Watch() override { --alive; } };
        Rig rig; rig.world.go({homeLink()});
        auto environment = rig.world.environment();
        std::function<void()> ring;
        environment.watch = [&](const std::function<void()>& changed, QString&) -> std::unique_ptr<QObject> { ++watches; ring = changed; return std::make_unique<Watch>(alive); };
        LocalNetworks local(rig.file(), environment);
        local.load(); local.start();
        QCOMPARE(watches, 0); QVERIFY(!local.m_timer.isActive());
        local.look();
        QVERIFY(alive == 1 && local.m_timer.isActive()); QCOMPARE(local.m_timer.interval(), 10000);
        QString error;
        QTRY_VERIFY(local.status().value("canAdd").toBool());
        QVERIFY(local.allowHere(true, local.status().value("network").toString(), error));
        QCOMPARE(watches, 1);
        rig.world.go({neighboursLink()}); ring();
        QTRY_VERIFY(local.open().isEmpty());
        rig.world.pass(300); local.forget(error); local.tick();
        QCOMPARE(alive, 0); QVERIFY(!local.m_timer.isActive());
        // No news: looked at every two seconds.
        environment.watch = [&](const std::function<void()>&, QString& why) { why = "no news"; return std::unique_ptr<QObject>(); };
        LocalNetworks blind(rig.file(), environment);
        blind.start(); blind.look();
        QVERIFY(blind.m_timer.isActive()); QCOMPARE(blind.m_timer.interval(), 2000);
    }
};

QTEST_GUILESS_MAIN(LocalNetworksTest)
#include "LocalNetworksTest.moc"
