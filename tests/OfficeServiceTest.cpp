// SPDX-License-Identifier: GPL-2.0-or-later
// "Block outside the office" from the command of the window to the rules in
// the firewall: the real service, guard and control socket, with an office, a
// clock and a PF that exist only in memory.
#include "FakeOffice.h"
#include "FakePf.h"
#include "Footprint.h"
#include "LogShipper.h"
#include "NetworkClient.h"
#include "NetworkService.h"
#include "PortalWatch.h"

#include <QDir>
#include <QRandomGenerator>
#include <QSemaphore>
#include <QThreadPool>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtConcurrent>
#include <QtTest>
#include <fcntl.h>
#include <malloc/malloc.h>
#include <unistd.h>
extern "C" {
#include <openconnect.h>
}

class OfficeServiceTest : public QObject {
    Q_OBJECT

    struct Rig {
        QTemporaryDir directory;
        World world;
        FakePf pf;
        QMutex pfLock;
        std::atomic<int> lookups{0};
        std::atomic<bool> nameless{false}; // the resolver of the system gives no address
        std::unique_ptr<NetworkGuard> guard;
        std::unique_ptr<NetworkService> service;
        std::unique_ptr<NetworkClient> client;
        QList<QJsonObject> seen; // every status the window received
        int asked = 0;           // commands without an answer yet
        std::function<void(const QStringList&)> before; // called in the worker, ahead of every pfctl
        // What the page of the system answers, in the worker. Not set: nobody asks for it.
        // What it uses has to outlive the rig: a question may be under way at the end.
        std::function<Portal::Reply(const std::atomic<bool>* cancelled)> page;
        std::atomic<int> pages{0};
        QStringList pageRules; // the firewall while it was asked; read them at rest

        // First whoever still calls what stands above.
        ~Rig() { client.reset(); service.reset(); guard.reset(); }
        QString file(const char* name) const { return directory.filePath(QLatin1String(name)); }
        void put(const QByteArray& text)
        {
            QFile policyFile(file("office.json"));
            QVERIFY(policyFile.open(QIODevice::WriteOnly | QIODevice::Truncate));
            policyFile.write(text);
        }
        // A new process of the service, in the order of runNetworkServiceLoop().
        void begin(const QString& boot = QStringLiteral("boot-1"), bool healthy = true)
        {
            client.reset(); service.reset(); guard.reset(); asked = 0;
            QDir(directory.path()).mkpath(QStringLiteral("state"));
            guard = std::make_unique<NetworkGuard>([this](const QStringList& args, const QByteArray& input) {
                if (before) before(args);
                QMutexLocker lock(&pfLock); return pf(args, input);
            }, file("run.json"), file("boot.json"), NetworkGuard::StatePruner{}, // and no name server is asked for real
                [](const QString&, const QStringList&, QString&) { return QStringList{QStringLiteral("203.0.113.10")}; }, QStringList{QStringLiteral("192.0.2.53")});
            guard->setSystemLookup([this](const QString&, QString& detail) { ++lookups; detail = QStringLiteral("test"); return nameless ? QStringList() : QStringList{QStringLiteral("203.0.113.10")}; });
            if (!QFile::exists(file("boot.json"))) {
                NetworkGuard::Policy off; off.host = QStringLiteral("vpn.example.test"); off.port = 443; QString error;
                QVERIFY2(NetworkGuard::writeBootPolicy(file("boot.json"), off, false, error), qPrintable(error));
            }
            QString error, recovery;
            service = std::make_unique<NetworkService>(guard.get(), getuid(), file("control.sock"));
            QVERIFY2(service->listen(error), qPrintable(error));
            auto environment = world.environment(boot);
            // A question goes through the firewall like everything else.
            environment.check = [this, ask = environment.check](const Link& over, const QList<CheckServer>& servers, const Proofs& proofs, const std::atomic<bool>* stop) {
                const auto loaded = rules();
                if (loaded.isEmpty() || loaded.contains("OCGUI_OFFICE") || loaded.contains("to 10.20.0.5 port")) return ask(over, servers, proofs, stop);
                return CheckResult{Answer::Silent, servers.value(0), 1000, QStringLiteral("no way through the block")};
            };
            if (page) {
                environment.portal.names = [](const QString&) { return QStringList{QStringLiteral("203.0.113.10")}; };
                environment.portal.ask = [this](const Link&, const QStringList&, const std::atomic<bool>* stop) { ++pages; pageRules << rules(); return page(stop); };
            }
            service->setOffice(std::make_unique<OfficeMode>(file("office.json"), file("state"), environment));
            service->setLocalNetworks(std::make_unique<LocalNetworks>(file("state/local-networks.json"), environment));
            guard->restoreBootProtection(recovery) && guard->lockTunnel(recovery);
            QVERIFY2(!healthy || recovery.isEmpty(), qPrintable(recovery));
            QVERIFY2(service->start(error, recovery), qPrintable(error));
            service->m_monitor.stop();
            client = std::make_unique<NetworkClient>(nullptr, file("control.sock"), getuid());
            QObject::connect(client.get(), &NetworkClient::statusChanged, client.get(), [this](const QJsonObject& status) { seen << status; });
            client->start();
            QTRY_VERIFY(client->available());
            settle();
        }
        OfficeMode& mode() { return *service->m_office; }
        LocalNetworks& local() { return *service->m_local; }
        // Until nothing is under way any more.
        void settle()
        {
            QElapsedTimer limit; limit.start();
            for (int calm = 0; calm < 4;) {
                QVERIFY2(limit.elapsed() < 20000, "the service does not come to rest");
                mode().m_reader.waitForDone(); mode().m_checkers.waitForDone(); local().m_reader.waitForDone();
                service->m_bootRestore.waitForFinished(); service->m_gatewayLookup.waitForFinished();
                service->m_firewallTask.waitForFinished(); service->m_verification.waitForFinished();
                QCoreApplication::processEvents(); QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
                // Not waited for: what is on its way may be what ends it.
                const bool asking = service->m_portalTask.isRunning();
                if (asking) QThread::msleep(1);
                calm = service->m_busy || mode().m_reading || local().m_reading || local().m_searching || asked || asking ? 0 : calm + 1;
            }
        }
        void lookAgain() { mode().lookAgain(); local().lookAgain(); }
        void tick() { mode().tick(); service->lookForLogin(); local().tick(); }
        void go(const QList<Link>& links) { world.go(links); lookAgain(); settle(); }
        void pass(qint64 seconds) { world.pass(seconds); tick(); settle(); }
        void lookAtTheFirewall() { QMetaObject::invokeMethod(&service->m_monitor, "timeout", Qt::DirectConnection); settle(); }
        QString ask(const QString& method, const QJsonObject& params, QJsonObject* result = nullptr)
        {
            QString error;
            send(method, params, [&](const QJsonObject& reply, const QString& text) { error = text; if (result) *result = reply; });
            settle();
            return error;
        }
        void send(const QString& method, const QJsonObject& params, const std::function<void(const QJsonObject&, const QString&)>& then)
        {
            ++asked;
            client->request(method, params, [this, then](const QJsonObject& reply, const QString& error) { --asked; then(reply, error); });
        }
        QString rules() { QMutexLocker lock(&pfLock); return pf.installed; }
        void refuse(const QByteArray& rule) { QMutexLocker lock(&pfLock); pf.refused = rule; }
        void retry() { service->m_officeRetry.stop(); QMetaObject::invokeMethod(&service->m_officeRetry, "timeout", Qt::DirectConnection); settle(); }
        bool open(const QString& range) { return rules().contains("from " + range + " to any"); }
        // The printers at home, see homeLink().
        bool printers() { return rules().contains("pass out quick on en0 inet proto tcp from 192.168.1.7 to 192.168.1.0/24 flags S/SA keep state"); }
        QJsonObject devices() const { return service->status().value("local").toObject(); }
        // The box of the settings: the tick comes with the network the status has named.
        QString allow(bool here = true) { return ask("local-network", {{"here", here}, {"network", devices().value("network")}}); }
        QJsonObject office() const { return service->status().value("office").toObject(); }
        QJsonObject firewall() const { return service->status().value("firewall").toObject(); }
        QString place() const { return office().value("place").toString(); }
    };

    const QString range = QStringLiteral("10.20.0.0/16");
    const QJsonObject outside{{"mode", "outside"}, {"gateway", "https://vpn.example.test"}};

private slots:
    void withoutAPolicyFileTheServiceIsTheOldOne()
    {
        Rig rig; rig.begin();
        QVERIFY(!rig.service->status().contains("office"));
        QCOMPARE(rig.ask("office", outside), QString("The office is not set up on this computer"));
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
        QVERIFY(rig.guard->isArmed());
        QCOMPARE(rig.lookups.load(), 1);
        QCOMPARE(rig.ask("firewall", {{"enabled", false}}), QString());
        QVERIFY(!rig.guard->isArmed());
        QVERIFY(QDir(rig.file("state")).isEmpty());
    }

    void methodExceptionKeepsTheBlockAndOpensTheOffice()
    {
        Rig rig; rig.put(policy()); rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.office().value("mode").toString(), QString("never"));
        QCOMPARE(rig.ask("office", outside), QString());
        QVERIFY(rig.guard->isArmed() && rig.guard->isRequested());
        QCOMPARE(rig.lookups.load(), 0); // closing asks no name server
        QCOMPARE(rig.office().value("mode").toString(), QString("outside"));
        QCOMPARE(rig.firewall().value("notice").toString(), QString("gateway-unresolved"));
        QCOMPARE(rig.firewall().value("noticeDetail").toString(), QString("the name has not been looked up yet")); // the window knows these words
        rig.pass(6); QCOMPARE(rig.place(), QString("outside"));
        QVERIFY(!rig.open(range));
        rig.seen.clear();
        rig.go({officeLink()});
        QCOMPARE(rig.place(), QString("office"));
        QVERIFY(rig.guard->isArmed() && rig.open(range));
        QVERIFY(rig.firewall().value("verified").toBool());
        rig.go({homeLink()});
        QVERIFY(rig.guard->isArmed() && !rig.open(range));
        // None of this is a command: the window is never told to wait.
        for (const auto& status : rig.seen) QVERIFY(!status.value("firewall").toObject().value("busy").toBool());
        QVERIFY(!rig.seen.isEmpty());
    }

    void methodWatchLoadsTheBlockOnlyOutside()
    {
        Rig rig; rig.put(policy("\"method\":\"watch\"")); rig.world.go({officeLink()}); rig.begin();
        QCOMPARE(rig.ask("office", outside), QString());
        QCOMPARE(rig.place(), QString("office"));
        QVERIFY(!rig.guard->isArmed() && rig.rules().isEmpty());
        for (int day = 0; day < 3; ++day) {
            rig.go({homeLink()});
            QVERIFY(rig.guard->isArmed());
            QVERIFY(!rig.rules().contains("OCGUI_OFFICE"));
            rig.go({officeLink()});
            QVERIFY(!rig.guard->isArmed() && rig.rules().isEmpty());
        }
        QCOMPARE(rig.lookups.load(), 0);
        rig.world.go({officeLink(), link(QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"), QStringLiteral("en7"), 7, false)});
        rig.mode().lookAgain(); rig.settle(); rig.pass(6);
        QVERIFY(rig.guard->isArmed());
        QCOMPARE(rig.office().value("why").toString(), QString("second-connection"));
        QCOMPARE(rig.office().value("link").toString(), QString("en7"));
    }

    void changingTheMethodInTheOfficeIsNotFelt()
    {
        Rig rig; rig.put(policy()); rig.world.go({officeLink()}); rig.begin();
        QCOMPARE(rig.ask("office", outside), QString());
        QVERIFY(rig.guard->isArmed() && rig.open(range));
        QCOMPARE(rig.ask("office", {{"method", "watch"}}), QString());
        QVERIFY(!rig.guard->isArmed()); QCOMPARE(rig.place(), QString("office"));
        QCOMPARE(rig.ask("office", {{"method", "exception"}}), QString());
        QVERIFY(rig.guard->isArmed() && rig.open(range));
    }

    void aBlockThatCannotBeLoadedIsTriedAgainAndNeverRecordedAsOff()
    {
        Rig rig; rig.put(policy("\"method\":\"watch\"")); rig.world.go({officeLink()}); rig.begin();
        QCOMPARE(rig.ask("office", outside), QString());
        rig.pf.loadFails = true;
        rig.go({homeLink()});
        QVERIFY(!rig.guard->isArmed());
        QVERIFY(!rig.firewall().value("error").toString().isEmpty());
        QVERIFY(rig.firewall().value("requested").toBool() && rig.guard->isRequested());
        NetworkGuard::Policy saved; bool enabled = false; QString error;
        QVERIFY(NetworkGuard::readBootPolicy(rig.file("boot.json"), saved, enabled, error));
        QVERIFY(enabled);
        QVERIFY(rig.service->m_officeRetry.isActive());
        for (int attempt = 0; attempt < 5; ++attempt) { rig.retry(); }
        QVERIFY(rig.service->m_officeRetry.isActive() && rig.service->m_officeRetry.interval() == 15000);
        rig.pf.loadFails = false;
        rig.retry();
        QVERIFY(rig.guard->isArmed() && rig.firewall().value("verified").toBool());
        QCOMPARE(rig.firewall().value("error").toString(), QString());
        QVERIFY(!rig.service->m_officeRetry.isActive());
    }

    // "pfctl -d" or "pfctl -F" by another program, while the laptop stays where it is.
    void aFirewallThatSomebodySwitchedOffIsSwitchedOnAgain()
    {
        for (const QByteArray method : {"exception", "watch"}) {
            Rig rig; rig.put(policy("\"method\":\"" + method + "\"")); rig.world.go({homeLink()}); rig.begin();
            QCOMPARE(rig.ask("office", outside), QString());
            const auto loaded = rig.rules();
            QVERIFY(rig.pf.enabled && rig.firewall().value("verified").toBool());
            for (const bool emptied : {false, true}) {
                { QMutexLocker lock(&rig.pfLock); if (emptied) rig.pf.installed.clear(); else rig.pf.enabled = false; }
                QVERIFY(QMetaObject::invokeMethod(&rig.service->m_monitor, "timeout", Qt::DirectConnection));
                rig.settle();
                QVERIFY2(rig.pf.enabled, "outside, and the firewall stays off");
                QCOMPARE(rig.rules(), loaded);
                QVERIFY(rig.firewall().value("verified").toBool());
                QCOMPARE(rig.firewall().value("error").toString(), QString());
            }
        }
    }

    void exceptionsThatAreRefusedLeaveNothingOpen()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin();
        QVERIFY(rig.guard->isArmed() && rig.open(range));
        // At home now, and from here on PF takes no rules with an exception.
        rig.refuse("ocgui_ks_office");
        rig.go({homeLink()});
        QVERIFY(rig.guard->isArmed() && !rig.open(range));
        // Opened by hand: the refusal is said, and home stays closed.
        rig.ask("open", {{"minutes", 15}, {"reason", "portal"}});
        QCOMPARE(rig.place(), QString("opened"));
        QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_office"));
        QVERIFY2(rig.firewall().value("error").toString().startsWith("The office exceptions could not be applied: "), qPrintable(rig.firewall().value("error").toString()));
        QVERIFY(rig.service->m_officeRetry.isActive());
        // In the office from the Wi-Fi to a cable: what was open for the Wi-Fi goes.
        rig.refuse({});
        rig.go({officeLink()});
        QVERIFY(rig.rules().contains("on en0 inet from 10.20.0.0/16"));
        rig.refuse("ocgui_ks_office");
        rig.go({link(QStringLiteral("10.20.9.9/23"), QStringLiteral("10.20.0.1"), QStringLiteral("00:00:5e:00:53:01"), QStringLiteral("en5"), 5)});
        QCOMPARE(rig.place(), QString("office"));
        QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_office"));
        QVERIFY(rig.service->m_officeRetry.isActive());
        rig.refuse({});
        rig.retry();
        QVERIFY(rig.rules().contains("on en5 inet from 10.20.0.0/16"));
        QCOMPARE(rig.firewall().value("error").toString(), QString());
        // The computer starts in the office, and nothing was loaded yet.
        rig.refuse("ocgui_ks_office"); { QMutexLocker lock(&rig.pfLock); rig.pf.installed.clear(); rig.pf.enabled = false; }
        QFile::remove(rig.file("run.json"));
        rig.begin(QStringLiteral("boot-2"), false);
        QVERIFY2(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_office"), qPrintable(rig.firewall().value("error").toString()));
        QVERIFY(rig.firewall().value("error").toString().startsWith("The office exceptions could not be applied: "));
    }

    // The rules without the exception are in order, so a look at the firewall
    // finds nothing wrong. What was asked for is still closed: whoever reads
    // the status must not take it for open between two attempts.
    void whatCouldNotBeOpenedIsSaidUntilItIsOpen()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin();
        rig.go({homeLink()});
        rig.refuse("ocgui_ks_office");
        rig.ask("open", {{"minutes", 15}, {"reason", "portal"}});
        const auto look = [&] {
            QVERIFY(QMetaObject::invokeMethod(&rig.service->m_monitor, "timeout", Qt::DirectConnection));
            rig.settle();
        };
        for (int time = 0; time < 3; ++time) {
            look();
            QCOMPARE(rig.place(), QString("opened"));
            QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_office"));
            QVERIFY(rig.firewall().value("verified").toBool());
            QVERIFY(rig.firewall().value("error").toString().startsWith("The office exceptions could not be applied: "));
            rig.retry();
        }
        int failures = 0; // one trouble is one line of the journal, not one for every attempt
        for (const auto& entry : rig.mode().journal()) failures += entry.toObject().value("event").toString() == "error";
        QCOMPARE(failures, 1);
        rig.refuse({});
        rig.retry();
        QVERIFY(rig.rules().contains("ocgui_ks_office"));
        QCOMPARE(rig.firewall().value("error").toString(), QString());
        look();
        QCOMPARE(rig.firewall().value("error").toString(), QString());
    }

    void onlyWhatCannotBeOpenedStaysClosed()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\""));
        Link machines; machines.name = QStringLiteral("bridge100"); machines.id = machines.index = 9;
        machines.kind = Link::Kind::Neighbour; machines.addresses << QStringLiteral("192.168.64.1/24");
        rig.refuse("bridge100");
        rig.world.go({officeLink(), machines}); rig.begin();
        // The network of the virtual machines is refused, and only that one.
        QVERIFY(rig.guard->isArmed() && rig.open(range) && !rig.rules().contains("bridge100"));
        QCOMPARE(rig.firewall().value("error").toString(), QString());
        QVERIFY(rig.service->m_officeRetry.isActive());
        rig.refuse({}); rig.retry();
        QVERIFY(rig.open(range) && rig.rules().contains("bridge100"));
        QVERIFY(!rig.service->m_officeRetry.isActive());
        // The state cannot be written (a full disk): said, and the office stays open.
        const QFileDevice::Permissions all = QFile::permissions(rig.directory.path());
        QFile::setPermissions(rig.directory.path(), QFileDevice::ReadOwner | QFileDevice::ExeOwner);
        rig.retry();
        QFile::setPermissions(rig.directory.path(), all);
        QVERIFY(rig.guard->isArmed() && rig.open(range));
    }

    void offIsForADayAndTheModeComesBack()
    {
        Rig rig; rig.put(policy()); rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.ask("office", outside), QString());
        QVERIFY(rig.guard->isArmed());
        QCOMPARE(rig.ask("firewall", {{"enabled", false}}), QString()); // the recovery command
        QVERIFY(!rig.guard->isArmed() && rig.rules().isEmpty());
        QCOMPARE(rig.place(), QString("opened"));
        QCOMPARE(rig.office().value("openReason").toString(), QString("support"));
        QCOMPARE(rig.office().value("mode").toString(), QString("outside"));
        rig.begin(); // still open after the service was started again
        QVERIFY(!rig.guard->isArmed());
        rig.pass(86400);
        QVERIFY(rig.guard->isArmed());
        QCOMPARE(rig.ask("firewall", {{"enabled", false}}), QString());
        QVERIFY(!rig.guard->isArmed());
        QCOMPARE(rig.ask("close", {}), QString()); // or as soon as the person wants
        QVERIFY(rig.guard->isArmed());
    }

    void neverAndAlwaysEndTheMode()
    {
        Rig rig; rig.put(policy()); rig.world.go({officeLink()}); rig.begin();
        QCOMPARE(rig.ask("office", outside), QString());
        QVERIFY(rig.open(range));
        QCOMPARE(rig.ask("office", {{"mode", "always"}, {"gateway", "https://vpn.example.test"}}), QString());
        QVERIFY(rig.guard->isArmed() && !rig.open(range));
        QCOMPARE(rig.office().value("mode").toString(), QString("always"));
        QVERIFY(rig.guard->access() == Access{});
        rig.go({homeLink()}); rig.go({officeLink()}); // nothing is watched any more
        QVERIFY(!rig.open(range));
        QCOMPARE(rig.ask("office", {{"mode", "never"}}), QString());
        QVERIFY(!rig.guard->isArmed());
        QCOMPARE(rig.office().value("mode").toString(), QString("never"));
        QCOMPARE(rig.place(), QString());
    }

    void alwaysInTheFileOfTheAdministratorLeavesNothingOpen()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin();
        QVERIFY(rig.guard->isArmed() && rig.open(range));
        rig.put(policy("\"mode\":\"always\"", 2)); rig.pass(61);
        QCOMPARE(rig.office().value("mode").toString(), QString("always"));
        QVERIFY(rig.guard->isArmed() && !rig.open(range)); // the block was there already, its exceptions are not
        rig.put(policy("\"mode\":\"outside\"", 3)); rig.pass(61);
        QVERIFY(rig.guard->isArmed() && rig.open(range));
        rig.put(policy("\"mode\":\"never\"", 4)); rig.pass(61);
        QVERIFY(!rig.guard->isArmed() && rig.rules().isEmpty());
    }

    // The laptop has just woken up, or the installer ran without a network.
    void alwaysInTheFileIsCarriedOutAsSoonAsItCanBe()
    {
        for (const bool stopped : {false, true}) {
            Rig rig; rig.put(policy()); rig.world.go({homeLink()}); rig.begin();
            QCOMPARE(rig.ask("office", {{"gateway", "https://vpn.example.test"}}), QString());
            rig.nameless = true;
            rig.put(policy("\"mode\":\"always\"", 2)); rig.pass(61);
            QVERIFY(!rig.guard->isArmed() && !rig.firewall().value("error").toString().isEmpty());
            rig.nameless = false;
            if (stopped) rig.begin(QStringLiteral("boot-2")); else rig.pass(61);
            QVERIFY(rig.guard->isArmed());
            QCOMPARE(rig.office().value("mode").toString(), QString("always"));
            // Once is enough: the file is not locked, and the person decides from now on.
            QCOMPARE(rig.ask("office", {{"mode", "never"}}), QString());
            rig.pass(61); rig.begin(QStringLiteral("boot-3")); rig.pass(61);
            QVERIFY(!rig.guard->isArmed());
        }
        // Also before it could be carried out.
        Rig rig; rig.put(policy()); rig.begin();
        QCOMPARE(rig.ask("office", {{"gateway", "https://vpn.example.test"}}), QString());
        rig.nameless = true; rig.put(policy("\"mode\":\"always\"", 2)); rig.pass(61);
        QCOMPARE(rig.ask("firewall", {{"enabled", false}}), QString());
        rig.nameless = false; rig.pass(61);
        QVERIFY(!rig.guard->isArmed());
    }

    void onRightAfterOffIsOn()
    {
        Rig rig; rig.begin();
        const QJsonObject on{{"enabled", true}, {"gateway", "https://vpn.example.test"}}, off{{"enabled", false}};
        QCOMPARE(rig.ask("firewall", on), QString());
        QVERIFY(rig.guard->isArmed());
        // Every worker is busy, so the task that switches off begins only when
        // the person has already switched on again.
        auto& workers = *QThreadPool::globalInstance();
        QSemaphore gate;
        for (int thread = 0; thread < workers.maxThreadCount(); ++thread) workers.start([&gate] { gate.acquire(); });
        int answers = 0;
        rig.send("firewall", off, [&](const QJsonObject&, const QString& error) { QCOMPARE(error, QString()); ++answers; });
        rig.send("firewall", on, [&](const QJsonObject&, const QString& error) { QCOMPARE(error, QString()); ++answers; });
        const bool both = QTest::qWaitFor([&] { return answers == 2; });
        gate.release(workers.maxThreadCount());
        QVERIFY(both);
        rig.settle();
        QVERIFY(rig.firewall().value("requested").toBool());
        QVERIFY(rig.guard->isArmed() && !rig.rules().isEmpty());
    }

    void offDuringARepeatedRestoreIsOff()
    {
        Rig rig; rig.begin();
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
        // The computer starts, and the saved block cannot be loaded at first.
        rig.pf.installed.clear(); rig.pf.enabled = false; QFile::remove(rig.file("run.json"));
        rig.pf.loadFails = true;
        rig.begin(QStringLiteral("boot-2"), false);
        QVERIFY(!rig.guard->isArmed() && rig.service->m_bootRestorePending);
        rig.pf.loadFails = false;
        // The firewall is in use, the service waits to load the block once more,
        // and behind that OFF waits: the saved ON is read after OFF was given.
        QSemaphore started, gate;
        std::atomic<bool> first{true};
        rig.before = [&](const QStringList& args) { if (args.contains("-f") && first.exchange(false)) { started.release(); gate.acquire(); } };
        auto other = QtConcurrent::run([&] { QString ignored; return rig.guard->restoreBootProtection(ignored); });
        const bool held = started.tryAcquire(1, 10000);
        rig.service->retryBootRestore();
        QTest::qWait(50);
        QString answer = QStringLiteral("none");
        rig.send("firewall", {{"enabled", false}}, [&](const QJsonObject&, const QString& error) { answer = error; });
        const bool answered = QTest::qWaitFor([&] { return answer != "none"; });
        QTest::qWait(50);
        gate.release();
        other.waitForFinished();
        QVERIFY(held && answered);
        QCOMPARE(answer, QString());
        rig.settle();
        QVERIFY(!rig.guard->isArmed() && rig.rules().isEmpty());
        QVERIFY(!rig.guard->isRequested() && !rig.firewall().value("requested").toBool());
        NetworkGuard::Policy saved; bool enabled = true; QString error;
        QVERIFY(NetworkGuard::readBootPolicy(rig.file("boot.json"), saved, enabled, error) && !enabled);
    }

    void openingByHandReachesTheFirewall()
    {
        Rig rig; rig.put(policy()); rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.ask("open", {{"minutes", 15}, {"reason", "portal"}}), QString("Opening by hand is available only in the mode \"outside the office\""));
        QCOMPARE(rig.ask("office", outside), QString()); rig.pass(6);
        QCOMPARE(rig.ask("open", {{"minutes", 15}, {"reason", "portal"}}), QString());
        QVERIFY(rig.open("192.168.1.7") && rig.guard->isArmed());
        QCOMPARE(rig.place(), QString("opened"));
        rig.pass(900);
        QVERIFY(!rig.open("192.168.1.7") && rig.guard->isArmed());
        QCOMPARE(rig.ask("open", {{"minutes", 60}, {"reason", "vpn"}}), QString());
        QVERIFY(rig.open("192.168.1.7"));
        rig.go({link(QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"))});
        QVERIFY(!rig.open("192.168.1.7") && !rig.open("172.20.10.4"));
        QCOMPARE(rig.ask("close", {}), QString());
        for (const auto& wrong : {QJsonObject{{"minutes", 0}, {"reason", "vpn"}}, QJsonObject{{"minutes", 481}, {"reason", "vpn"}},
                 QJsonObject{{"minutes", 5}, {"reason", "because"}}, QJsonObject{{"minutes", 5}, {"reason", "vpn"}, {"x", 1}}})
            QCOMPARE(rig.ask("open", wrong), QString("Unsupported office parameter"));
    }

    // ---- a network that wants a login first ----

    void theLoginPageIsAskedForThroughTheBlock()
    {
        std::atomic<int> answer{int(Portal::Answer::Login)};
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()});
        rig.page = [&](const std::atomic<bool>*) { return Portal::Reply{Portal::Answer(answer.load()), {}}; };
        rig.begin();
        rig.pass(60);
        QCOMPARE(rig.place(), QString("office"));
        QCOMPARE(rig.pages.load(), 0);
        QCOMPARE(rig.office().value("portal"), QJsonValue(""));
        rig.go({homeLink()}); rig.seen.clear();
        rig.pass(6);
        QCOMPARE(rig.place(), QString("outside"));
        QCOMPARE(rig.pages.load(), 1);
        QCOMPARE(rig.office().value("portal"), QJsonValue("login"));
        // The block, and one line more: this service alone, to this address and port.
        const auto closed = rig.rules();
        auto during = rig.pageRules.first().split('\n');
        const auto more = during.filter("203.0.113.10");
        QCOMPARE(more.size(), 1);
        QVERIFY2(more.first().startsWith("pass out quick inet proto tcp from any to 203.0.113.10 port = 80 user = 0 flags S/SA keep state (if-bound)"), qPrintable(more.first()));
        during.removeAll(more.first());
        QCOMPARE(during.join('\n'), closed);
        QVERIFY(!closed.contains("port = 80 ") && !closed.contains("ocgui_ks_dns"));
        QVERIFY(rig.guard->isArmed() && rig.firewall().value("verified").toBool());
        // Nobody waits for it, and the status of the gateway knows nothing of it.
        QVERIFY(!rig.seen.isEmpty());
        for (const auto& status : rig.seen) QVERIFY(!status.value("firewall").toObject().value("busy").toBool());
        QCOMPARE(rig.firewall().value("noticeDetail").toString(), QString("the name has not been looked up yet"));
        // Every 20 s for three minutes.
        rig.pass(19); QCOMPARE(rig.pages.load(), 1);
        rig.pass(1); QCOMPARE(rig.pages.load(), 2);
        for (int more = 0; more < 20; ++more) rig.pass(20);
        QCOMPARE(rig.pages.load(), 10);
        QCOMPARE(rig.rules(), closed);
        QCOMPARE(rig.office().value("portal"), QJsonValue("login"));
        // Another network is asked again, and there the internet is.
        answer = int(Portal::Answer::Internet);
        rig.go({link(QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"))});
        QCOMPARE(rig.office().value("portal"), QJsonValue(""));
        rig.pass(6);
        QCOMPARE(rig.pages.load(), 11);
        QCOMPARE(rig.office().value("portal"), QJsonValue(""));
        rig.pass(60);
        QCOMPARE(rig.pages.load(), 11); // that is known now
        QCOMPARE(rig.rules(), closed);
    }

    void signingInEndsWithAWordAndTheOpeningWithTheVpn()
    {
        for (const QByteArray method : {"exception", "watch"}) {
            std::atomic<int> answer{int(Portal::Answer::Login)};
            Rig rig; rig.put(policy("\"mode\":\"outside\",\"method\":\"" + method + "\"")); rig.world.go({officeLink()});
            rig.page = [&](const std::atomic<bool>*) { return Portal::Reply{Portal::Answer(answer.load()), QStringLiteral("login.example.net")}; };
            rig.begin(); rig.go({homeLink()}); rig.pass(6);
            QCOMPARE(rig.office().value("portal"), QJsonValue("login"));
            const auto closed = rig.rules();
            const int before = rig.pages;
            QCOMPARE(rig.ask("open", {{"minutes", 15}, {"reason", "portal"}}), QString());
            QCOMPARE(rig.place(), QString("opened"));
            // The network is open: the question changes nothing in the firewall.
            const auto opened = rig.rules();
            QCOMPARE(rig.pages.load(), before + 1);
            QCOMPARE(rig.pageRules.last(), opened);
            QCOMPARE(rig.office().value("portal"), QJsonValue("login"));
            rig.pass(5); rig.pass(5);
            QCOMPARE(rig.pages.load(), before + 3);
            answer = int(Portal::Answer::Internet);
            rig.pass(5);
            QCOMPARE(rig.office().value("portal"), QJsonValue("done"));
            QCOMPARE(rig.rules(), opened);
            rig.pass(30);
            QCOMPARE(rig.pages.load(), before + 4);
            // The VPN is there: closed, and nothing is known of the network any more.
            rig.service->m_vpnState = "connected";
            rig.mode().vpnConnected(); rig.settle();
            QCOMPARE(rig.place(), QString("outside"));
            QCOMPARE(rig.rules(), closed);
            QCOMPARE(rig.office().value("portal"), QJsonValue(""));
            rig.pass(60);
            QCOMPARE(rig.pages.load(), before + 4); // through a VPN nobody asks
            rig.service->m_vpnState = "disconnected";
            rig.pass(1);
            QCOMPARE(rig.pages.load(), before + 5);
        }
    }

    void theLoginPageIsAskedForNowhereElse()
    {
        Rig rig; rig.world.go({homeLink()});
        rig.page = [](const std::atomic<bool>*) { return Portal::Reply{Portal::Answer::Login, {}}; };
        rig.put(policy("\"mode\":\"outside\",\"portalCheck\":false")); rig.begin(); // not even recognised once
        rig.pass(6); rig.pass(20);
        QCOMPARE(rig.pages.load(), 0);
        QCOMPARE(rig.ask("office", outside), QString()); rig.pass(6); rig.pass(20);
        QCOMPARE(rig.place(), QString("outside"));
        QCOMPARE(rig.pages.load(), 0); // the administrator does not want it
        for (const char* mode : {"always", "never"}) {
            QCOMPARE(rig.ask("office", {{"mode", mode}, {"gateway", "https://vpn.example.test"}}), QString());
            rig.put(policy({}, 2)); rig.pass(61);
            rig.pass(6); rig.pass(20);
            QCOMPARE(rig.pages.load(), 0);
        }
        // Opened for something else: nobody signs in there.
        QCOMPARE(rig.ask("office", outside), QString()); rig.pass(6);
        QCOMPARE(rig.pages.load(), 1);
        QCOMPARE(rig.ask("open", {{"minutes", 60}, {"reason", "vpn"}}), QString());
        rig.pass(20); rig.pass(20);
        QCOMPARE(rig.pages.load(), 1);
        // Switched off by the file: what was known is gone as well.
        QCOMPARE(rig.ask("close", {}), QString()); rig.pass(20);
        QCOMPARE(rig.office().value("portal"), QJsonValue("login"));
        rig.put(policy("\"portalCheck\":false", 3)); rig.pass(61);
        QCOMPARE(rig.office().value("portal"), QJsonValue(""));
        const int before = rig.pages;
        rig.pass(20);
        QCOMPARE(rig.pages.load(), before);
    }

    // Whatever is wanted meanwhile does not wait for a silent network.
    void theQuestionGivesWayToEverythingElse()
    {
        for (const QString wanted : {"open", "never", "network", "printers", "connect", "end"}) {
            std::atomic<int> cancelled{0};
            std::atomic<bool> silent{true};
            QSemaphore asking;
            Rig rig; rig.put(policy()); rig.world.go({homeLink()});
            rig.page = [&](const std::atomic<bool>* stop) {
                if (!silent) return Portal::Reply{};
                asking.release();
                QElapsedTimer limit; limit.start();
                while (!*stop && limit.elapsed() < 10000) QThread::msleep(5);
                cancelled += stop->load();
                return Portal::Reply{Portal::Answer::Login, {}};
            };
            rig.begin();
            if (wanted == "printers") {
                QCOMPARE(rig.ask("local-network", {{"look", true}}), QString());
                QCOMPARE(rig.allow(), QString());
            }
            QCOMPARE(rig.ask("office", outside), QString());
            const auto closed = rig.rules();
            rig.world.pass(6); rig.mode().tick(); rig.service->lookForLogin();
            QTRY_VERIFY(asking.available());
            QVERIFY(rig.service->m_busy && rig.rules().contains("port = 80 "));
            QElapsedTimer took; took.start();
            silent = false;
            if (wanted == "open") {
                QCOMPARE(rig.ask("open", {{"minutes", 15}, {"reason", "other"}}), QString());
                QVERIFY(rig.open("192.168.1.7"));
            } else if (wanted == "never") {
                QCOMPARE(rig.ask("office", {{"mode", "never"}}), QString());
                QVERIFY(rig.rules().isEmpty() && !rig.guard->isArmed());
            } else if (wanted == "network") {
                rig.go({officeLink()});
                QCOMPARE(rig.place(), QString("office"));
                QVERIFY(rig.open(range));
            } else if (wanted == "printers") {
                // They stay open during the question, and close at once when nobody wants them any more.
                QVERIFY(rig.printers() && closed.contains("ocgui_ks_local"));
                QCOMPARE(rig.ask("local-network", {{"forget", true}}), QString());
                QVERIFY(!rig.rules().contains("ocgui_ks_local") && rig.guard->isArmed());
                QCOMPARE(asking.available(), 1);
                QCOMPARE(rig.pages.load(), 2); // and the question was asked again
            } else if (wanted == "connect") {
                bool begun = false; // nobody listens there, so it is over in a moment
                QObject here; // the ear goes with "begun"
                connect(rig.service.get(), &NetworkService::changed, &here, [&] { begun |= rig.service->m_session != nullptr; });
                rig.service->m_pendingProfile = {{"gateway", "https://127.0.0.1:9"}};
                rig.service->broadcast();
                QTRY_VERIFY(begun);
                if (rig.service->m_session) rig.service->m_session->cancel();
                QTRY_VERIFY(!rig.service->m_session);
                rig.settle(); // closed and without a VPN again: the next question comes at once
            } else {
                rig.client.reset(); rig.service.reset(); // the service is stopped
                QCOMPARE(rig.rules(), closed);
            }
            QVERIFY2(took.elapsed() < 5000, qPrintable(wanted));
            QVERIFY2(cancelled.load() >= 1, qPrintable(wanted));
            if (!rig.service) continue;
            QVERIFY2(!rig.rules().contains("port = 80 "), qPrintable(wanted));
            QCOMPARE(rig.office().value("portal"), QJsonValue(""));
        }
    }

    // Behind a phone that shares its connection the servers of the office are
    // asked every few seconds, and the place changes without any sign from the
    // network. The question for a login page keeps its own rhythm there.
    void behindAPhoneTheLoginPageIsAskedForAsElsewhere()
    {
        const auto phone = link(QStringLiteral("10.20.3.4/24"), officeLink().router, QStringLiteral("02:00:00:00:00:77"));
        std::atomic<int> answer{int(Portal::Answer::Login)};
        std::atomic<bool> hangs{false};
        QSemaphore asking;
        Rig rig; rig.put(policy("\"mode\":\"outside\"").replace("\"networks\":[\"10.20.0.0/16\"],", ""));
        rig.world.serverHardware = phone.hardware;
        const auto key = rig.world.serverKey;
        rig.page = [&](const std::atomic<bool>* stop) {
            if (hangs) {
                asking.release();
                QElapsedTimer limit; limit.start();
                while (!*stop && limit.elapsed() < 10000) QThread::msleep(5);
                return Portal::Reply{};
            }
            return Portal::Reply{Portal::Answer(answer.load()), {}};
        };
        // It shares the Wi-Fi of the office: the mode of the file begins with the first proof.
        rig.world.go({phone}); rig.begin();
        rig.pass(6);
        QCOMPARE(rig.place(), QString("office"));
        QVERIFY(rig.mode().changeable() && rig.service->officeActive());
        QCOMPARE(rig.pages.load(), 0);
        // Its mobile network: closed within seconds, and asked at once whether it wants a login.
        { QMutexLocker lock(&rig.world.mutex); rig.world.serverKey.clear(); }
        int seconds = 0;
        for (; rig.place() != "outside" && seconds < 60; ++seconds) rig.pass(1);
        QVERIFY2(seconds <= 15, qPrintable(QString::number(seconds)));
        QCOMPARE(rig.pages.load(), 1);
        QCOMPARE(rig.office().value("portal"), QJsonValue("login"));
        const auto closed = rig.rules();
        QVERIFY(!closed.contains("port = 80 "));
        // Three minutes and more: the servers of the office every 15 s at most, the page every 20 s and ten times in all.
        const auto asked = [&] { QMutexLocker lock(&rig.world.mutex); return rig.world.checks; };
        const int before = asked();
        for (int second = 0; second < 190; ++second) {
            rig.pass(1);
            QCOMPARE(rig.pages.load(), std::min(10, 1 + (second + 1) / 20));
            QCOMPARE(rig.rules(), closed);
        }
        QVERIFY2(asked() - before >= 190 / 15, qPrintable(QString::number(asked() - before)));
        QCOMPARE(rig.office().value("portal"), QJsonValue("login"));
        // The phone is in the Wi-Fi of the office: nothing is known of a login, and nobody asks.
        { QMutexLocker lock(&rig.world.mutex); rig.world.serverKey = key; }
        for (seconds = 0; rig.place() != "office" && seconds < 60; ++seconds) rig.pass(1);
        QVERIFY2(seconds <= 20, qPrintable(QString::number(seconds)));
        QCOMPARE(rig.office().value("portal"), QJsonValue(""));
        for (int second = 0; second < 25; ++second) rig.pass(1);
        QCOMPARE(rig.pages.load(), 10);
        // It leaves: closed, and this is an arrival like any other.
        { QMutexLocker lock(&rig.world.mutex); rig.world.serverKey.clear(); }
        for (seconds = 0; rig.place() != "outside" && seconds < 60; ++seconds) rig.pass(1);
        QVERIFY2(seconds <= 15, qPrintable(QString::number(seconds)));
        rig.pass(1);
        QCOMPARE(rig.pages.load(), 11);
        QCOMPARE(rig.office().value("portal"), QJsonValue("login"));
        QCOMPARE(rig.rules(), closed);
        // Back and forth every few seconds: one question for each arrival outside, never more
        // often than every 20 s within one, and nothing of the way for it is left behind.
        int arrivals = 0;
        QString place = rig.place();
        for (int second = 0; second < 210; ++second) {
            if (second % 7 == 0) { QMutexLocker lock(&rig.world.mutex); rig.world.serverKey = rig.world.serverKey.isEmpty() ? key : QByteArray(); }
            rig.pass(1);
            if (rig.place() != place) { place = rig.place(); arrivals += place == "outside"; }
            QVERIFY2(place == "outside" || rig.office().value("portal").toString().isEmpty(), qPrintable(place));
            QVERIFY(!rig.rules().contains("port = 80 "));
        }
        QVERIFY2(arrivals >= 3, qPrintable(QString::number(arrivals)));
        QVERIFY2(rig.pages.load() - 11 >= arrivals && rig.pages.load() - 11 <= arrivals + 210 / 20, qPrintable(QStringLiteral("%1 questions, %2 arrivals").arg(rig.pages.load() - 11).arg(arrivals)));
        // A question that gets no answer does not keep the office closed when the phone is back.
        { QMutexLocker lock(&rig.world.mutex); rig.world.serverKey.clear(); }
        for (seconds = 0; rig.place() != "outside" && seconds < 60; ++seconds) rig.pass(1);
        hangs = true;
        while (asking.tryAcquire()) { }
        for (seconds = 0; !asking.available() && seconds < 60; ++seconds) { rig.world.pass(1); rig.mode().tick(); rig.service->lookForLogin(); QTest::qWait(20); }
        QVERIFY(asking.available() && rig.service->m_busy && rig.rules().contains("port = 80 "));
        { QMutexLocker lock(&rig.world.mutex); rig.world.serverKey = key; }
        QElapsedTimer took; took.start();
        // The next round of the office comes within 15 s; nobody waits for the page meanwhile.
        for (int look = 0; look < 80 && !rig.open(QStringLiteral("10.20.3.4")); ++look) { rig.world.pass(1); rig.mode().tick(); QTest::qWait(50); }
        QVERIFY2(took.elapsed() < 5000, qPrintable(QString::number(took.elapsed())));
        hangs = false;
        rig.settle();
        QCOMPARE(rig.place(), QString("office"));
        QVERIFY(rig.open(QStringLiteral("10.20.3.4")) && !rig.rules().contains("port = 80 "));
        // Printers are not for such a network: its router made its address up.
        rig.go({link(QStringLiteral("172.20.10.2/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"))});
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString());
        QCOMPARE(rig.devices().value("why"), QJsonValue("made-up-router"));
        QCOMPARE(rig.allow(), QString("This network cannot be allowed: made-up-router"));
        QVERIFY(!rig.rules().contains("ocgui_ks_local") && !rig.devices().value("canAdd").toBool());
    }

    void aWayThatFailsLeavesNothingOpen()
    {
        std::atomic<bool> stays{false};
        Rig rig; rig.put(policy()); rig.world.go({homeLink()});
        rig.page = [&](const std::atomic<bool>*) {
            if (stays) { QMutexLocker lock(&rig.pfLock); rig.pf.loadFails = true; }
            return Portal::Reply{Portal::Answer::Login, {}};
        };
        rig.begin();
        QCOMPARE(rig.ask("office", outside), QString());
        const auto closed = rig.rules();
        // PF does not take the way: nobody is asked, the block is as it was.
        rig.refuse("port 80 ");
        rig.pass(6);
        QCOMPARE(rig.pages.load(), 0);
        QCOMPARE(rig.rules(), closed);
        QCOMPARE(rig.office().value("portal"), QJsonValue(""));
        QCOMPARE(rig.firewall().value("error").toString(), QString());
        QVERIFY(!rig.service->m_officeRetry.isActive());
        // PF does not let it be taken away: tried again until it is gone.
        rig.refuse({}); stays = true;
        rig.pass(20);
        QCOMPARE(rig.pages.load(), 1);
        QVERIFY(rig.rules().contains("port = 80 "));
        QVERIFY(rig.service->m_officeRetry.isActive());
        rig.retry();
        QVERIFY(rig.service->m_officeRetry.isActive() && !rig.firewall().value("error").toString().isEmpty());
        { QMutexLocker lock(&rig.pfLock); rig.pf.loadFails = false; }
        stays = false;
        rig.retry();
        QCOMPARE(rig.rules(), closed);
        QCOMPARE(rig.firewall().value("error").toString(), QString());
        QVERIFY(!rig.service->m_officeRetry.isActive());
    }

    void whatTheAdministratorFixedStaysAndCanStillBeOpened()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\",\"locked\":true")); rig.world.go({officeLink()}); rig.begin();
        QVERIFY(rig.guard->isArmed() && rig.open(range)); // recognised, so in force without a click
        const QString managed("This setting is managed by the administrator");
        QCOMPARE(rig.ask("office", {{"mode", "never"}}), managed);
        QCOMPARE(rig.ask("office", {{"mode", "always"}}), managed);
        QCOMPARE(rig.ask("office", {{"method", "watch"}}), managed);
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), managed);
        QVERIFY(rig.guard->isArmed() && rig.open(range));
        rig.go({homeLink()});
        QCOMPARE(rig.ask("firewall", {{"enabled", false}}), QString());
        QVERIFY(!rig.guard->isArmed()); // nobody is locked out of the internet for good
    }

    void waitingForTheFirstProofLeavesTheSwitchAlone()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({homeLink()}); rig.begin(); rig.pass(6);
        QVERIFY(rig.office().value("waiting").toBool() && !rig.guard->isArmed());
        QCOMPARE(rig.ask("firewall", {{"enabled", false}}), QString());
        QVERIFY(!rig.guard->isArmed() && rig.office().value("waiting").toBool());
        rig.go({officeLink()});
        QVERIFY(!rig.office().value("waiting").toBool() && rig.guard->isArmed() && rig.open(range));
    }

    // Somebody had "always" on when the administrator's file came. That block
    // stays until the office is recognised, and that has to be possible.
    void theOfficeIsRecognisedThroughTheOlderBlock()
    {
        const QJsonObject on{{"enabled", true}, {"gateway", "https://vpn.example.test"}};
        for (const bool stopped : {false, true}) {
            Rig rig; rig.world.go({officeLink()}); rig.begin();
            QCOMPARE(rig.ask("firewall", on), QString());
            QVERIFY(rig.guard->isArmed() && rig.guard->access() == Access{});
            rig.put(policy("\"mode\":\"outside\",\"observe\":true"));
            if (stopped) rig.begin(); // by the installer
            rig.pass(61); rig.pass(1); rig.pass(5);
            // Only observing: "always" is in force, and the journal is right.
            QCOMPARE(rig.office().value("mode").toString(), QString("always"));
            QCOMPARE(rig.place(), QString("office"));
            QCOMPARE(rig.office().value("wouldClose").toInt(), 0);
            QVERIFY(rig.guard->isArmed() && !rig.open(range) && !rig.firewall().value("busy").toBool());
            QCOMPARE(rig.ask("office", {{"observe", false}}), QString());
            QVERIFY(rig.guard->isArmed() && rig.guard->access() == Access{}); // nobody asks any more
        }
        {
            Rig rig; rig.world.go({officeLink()}); rig.begin();
            QCOMPARE(rig.ask("firewall", on), QString());
            rig.pf.loadFails = true;
            rig.put(policy("\"mode\":\"outside\"")); rig.pass(61); rig.pass(5);
            QVERIFY(rig.office().value("waiting").toBool() && rig.service->m_officeRetry.isActive());
            rig.pf.loadFails = false; rig.retry(); rig.pass(5);
            QVERIFY(!rig.office().value("waiting").toBool() && rig.open(range));
        }
        for (const bool stopped : {false, true}) {
            Rig rig; rig.world.go({homeLink()}); rig.begin();
            QCOMPARE(rig.ask("firewall", on), QString());
            rig.put(policy("\"mode\":\"outside\",\"locked\":true"));
            if (stopped) rig.begin();
            rig.pass(61); rig.pass(6);
            QVERIFY(rig.office().value("waiting").toBool() && rig.guard->isArmed() && rig.guard->access().links.isEmpty());
            rig.go({officeLink()}); rig.pass(1); rig.pass(5);
            QVERIFY(!rig.office().value("waiting").toBool() && rig.guard->isArmed() && rig.open(range));
        }
    }

    // The mode was never in force, so the switch is still where the person put it.
    void aFileThatEndsTheWaitingLeavesAlwaysAlone()
    {
        for (const QByteArray next : {"\"mode\":\"never\"", "\"mode\":\"outside\",\"observe\":true"})
            for (const bool stopped : {false, true}) {
                Rig rig; rig.world.go({homeLink()}); rig.begin();
                QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
                rig.put(policy("\"mode\":\"outside\"")); rig.pass(61); rig.pass(6);
                QVERIFY(rig.office().value("waiting").toBool() && rig.guard->isArmed());
                rig.put(policy(next, 2));
                if (stopped) rig.begin(); else rig.pass(61);
                QVERIFY(!rig.office().value("waiting").toBool());
                QCOMPARE(rig.office().value("mode").toString(), QString("always"));
                QVERIFY(rig.guard->isArmed() && rig.firewall().value("requested").toBool());
            }
    }

    // A file names no gateway. The one of the saved block stays in it.
    void alwaysInTheFileKeepsTheGatewayOfTheBlock()
    {
        Rig rig;
        NetworkGuard::Policy saved; saved.host = QStringLiteral("vpn.example.test"); saved.port = 8443; saved.addresses << QStringLiteral("203.0.113.10");
        QString error;
        QVERIFY2(NetworkGuard::writeBootPolicy(rig.file("boot.json"), saved, true, error), qPrintable(error));
        rig.put(policy("\"mode\":\"always\"")); rig.world.go({homeLink()}); rig.begin();
        QVERIFY(rig.guard->isArmed());
        QCOMPARE(rig.firewall().value("notice").toString(), QString());
        QCOMPARE(rig.guard->gatewayCandidate(QUrl("https://vpn.example.test:8443")).address, QString("203.0.113.10"));
    }

    void aStartedServiceBeginsWithTheOfficeInTheBlock()
    {
        Rig rig; rig.put(policy()); rig.world.go({officeLink()}); rig.begin();
        QCOMPARE(rig.ask("office", outside), QString());
        QVERIFY(rig.open(range));
        // After a restart of the computer: no rules, no journal, only the saved files.
        rig.client.reset(); rig.service.reset(); rig.guard.reset();
        rig.pf.installed.clear(); rig.pf.enabled = false; QFile::remove(rig.file("run.json"));
        rig.world.go({}); // the Wi-Fi is not there yet
        rig.begin(QStringLiteral("boot-2"));
        QVERIFY(rig.guard->isArmed() && rig.open(range));
        rig.world.serverKey.clear(); rig.go({officeLink()});
        QCOMPARE(rig.place(), QString("office"));
        QVERIFY(rig.office().value("fromMemory").toBool() && rig.open(range));
        // The same when only the service was started again, now at home.
        rig.world.go({homeLink()}); rig.begin(QStringLiteral("boot-2"));
        QVERIFY(rig.guard->isArmed() && !rig.open(range));
    }

    void theGatewayIsLookedUpWhileTheOfficeIsOpen()
    {
        for (const QByteArray method : {"exception", "watch"}) {
            Rig rig; rig.put(policy("\"method\":\"" + method + "\"")); rig.world.go({officeLink()}); rig.begin();
            QCOMPARE(rig.ask("office", outside), QString());
            QCOMPARE(rig.lookups.load(), 0);
            QVERIFY(QMetaObject::invokeMethod(&rig.service->m_monitor, "timeout", Qt::DirectConnection));
            rig.service->m_gatewayLookup.waitForFinished(); rig.settle();
            QCOMPARE(rig.lookups.load(), 1);
            QVERIFY(QMetaObject::invokeMethod(&rig.service->m_monitor, "timeout", Qt::DirectConnection));
            rig.service->m_gatewayLookup.waitForFinished(); rig.settle();
            QCOMPARE(rig.lookups.load(), 1); // once is enough for hours
            rig.go({homeLink()});
            QCOMPARE(rig.lookups.load(), 1);
            QVERIFY(rig.guard->isArmed());
            QCOMPARE(rig.guard->gatewayCandidate(QUrl("https://vpn.example.test")).address, QString("203.0.113.10"));
        }
    }

    // The office needs no VPN, and nobody should have to think of it.
    void aVpnFromOutsideEndsInTheOffice()
    {
        const auto cafe = link(QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"));
        for (const QByteArray method : {"exception", "watch"}) {
            int descriptors[2];
            QVERIFY(::pipe(descriptors) == 0);
            const auto closePipe = qScopeGuard([&] { ::close(descriptors[0]); ::close(descriptors[1]); });
            for (const auto fd : descriptors) QVERIFY(::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
            Rig rig; rig.put(policy("\"method\":\"" + method + "\"")); rig.world.go({officeLink()}); rig.begin();
            QCOMPARE(rig.ask("office", outside), QString());
            const auto key = rig.world.serverKey;
            const auto forget = [&] { rig.service->m_sessionFromOutside = rig.service->m_sessionInOffice = rig.service->m_sessionWasUp = false; rig.service->m_sessionOffice.clear(); rig.service->m_sessionLeft.reset(); };
            const auto connected = [&] {
                auto session = new ServiceVpnSession(rig.guard.get(), {{"gateway", "https://vpn.example.test"}});
                session->beginAttempt(descriptors[1]);
                rig.service->m_session = session; rig.service->m_vpnState = "connecting";
                forget(); rig.service->endSessionFromOutside();
                rig.service->sessionEvent({{"event", "connected"}});
                return session;
            };
            const auto drop = [&](ServiceVpnSession* session) { rig.service->m_session = nullptr; session->endAttempt(); delete session; };
            const auto last = [&] { char command = 0; while (::read(descriptors[0], &command, 1) == 1) { } return command; };
            const auto state = [&] { return rig.service->m_vpnState; };

            // Connected in the office: it is wanted there.
            auto session = connected();
            rig.pass(1200); rig.go({}); rig.go({link(QStringLiteral("10.20.0.77/23"), QStringLiteral("10.20.0.1"), QStringLiteral("00:00:5e:00:53:01"))}); rig.pass(5);
            QCOMPARE(rig.place(), QString("office"));
            QCOMPARE(state(), QString("connected"));

            // Taken along and brought back: it ends with the answer of a server,
            // and not before, because a network can look like the office.
            rig.go({cafe}); rig.pass(6); // a few seconds are enough
            QCOMPARE(rig.place(), QString("outside"));
            QCOMPARE(state(), QString("connected"));
            rig.world.serverKey.clear(); last();
            rig.go({officeLink()});
            QCOMPARE(rig.place(), QString("office"));
            QVERIFY(rig.office().value("fromMemory").toBool());
            QCOMPARE(state(), QString("connected"));
            QCOMPARE(last(), char(OC_CMD_PAUSE)); // it tries to go on here meanwhile
            rig.world.serverKey = key; rig.pass(6);
            QVERIFY(!rig.office().value("fromMemory").toBool());
            QCOMPARE(state(), QString("disconnecting"));
            QCOMPARE(last(), char(OC_CMD_CANCEL));
            QVERIFY(!rig.service->m_networkChange.isValid());
            drop(session);

            // Connected outside.
            rig.service->m_vpnState = "disconnected";
            rig.go({cafe}); rig.pass(6);
            session = connected();
            QCOMPARE(state(), QString("connected"));
            rig.go({officeLink()}); rig.pass(1);
            QCOMPARE(state(), QString("disconnecting"));
            QCOMPARE(last(), char(OC_CMD_CANCEL));
            drop(session);

            // The way to the office was shorter than the way to the VPN.
            rig.service->m_vpnState = "disconnected";
            rig.go({cafe}); rig.pass(6);
            session = new ServiceVpnSession(rig.guard.get(), {{"gateway", "https://vpn.example.test"}});
            session->beginAttempt(descriptors[1]);
            forget(); rig.service->m_session = session; rig.service->m_vpnState = "connecting"; rig.service->endSessionFromOutside();
            rig.go({officeLink()}); rig.pass(1);
            QCOMPARE(state(), QString("connecting"));
            rig.service->sessionEvent({{"event", "connected"}});
            QCOMPARE(state(), QString("disconnecting"));
            drop(session);

            // Without the mode the VPN is nobody's business but the person's.
            rig.service->m_vpnState = "disconnected";
            rig.go({cafe}); rig.pass(6);
            session = connected();
            QCOMPARE(rig.ask("office", {{"mode", "never"}}), QString());
            rig.go({officeLink()}); rig.pass(6);
            QCOMPARE(state(), QString("connected"));
            drop(session);
        }
    }

    // A phone shares its connection. When it goes from the Wi-Fi of the office
    // to the mobile network and back, nothing changes for this computer: the
    // same router, the same address, no news.
    void aPhoneTakesTheVpnOutOfTheOfficeAndBack()
    {
        const auto phone = link(QStringLiteral("192.0.2.155/24"), officeLink().router, QStringLiteral("02:00:00:00:00:77"));
        struct Session {
            Rig& rig; ServiceVpnSession* session; int descriptors[2];
            explicit Session(Rig& r) : rig(r)
            {
                if (::pipe(descriptors) != 0) qFatal("no pipe");
                for (const auto fd : descriptors) ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
                session = new ServiceVpnSession(rig.guard.get(), {{"gateway", "https://vpn.example.test"}});
                session->beginAttempt(descriptors[1]);
                auto& s = *rig.service;
                s.m_session = session; s.m_vpnState = "connecting";
                s.m_sessionFromOutside = s.m_sessionInOffice = s.m_sessionWasUp = false; s.m_sessionOffice.clear(); s.m_sessionLeft.reset();
                s.endSessionFromOutside();
                s.sessionEvent({{"event", "connected"}});
            }
            ~Session()
            {
                rig.service->m_session = nullptr; rig.service->m_vpnState = "disconnected";
                session->endAttempt(); delete session; ::close(descriptors[0]); ::close(descriptors[1]);
            }
        };
        const auto state = [](Rig& rig) { return rig.service->m_vpnState; };
        // Seconds until the VPN is told to end, looking at it every second.
        const auto ended = [&](Rig& rig, int most) {
            for (int second = 0; second <= most; ++second) { if (state(rig) == "disconnecting") return second; rig.pass(1); }
            return -1;
        };
        const auto begin = [&](Rig& rig, bool inOffice) {
            rig.put(policy("\"networks\":[]").replace("\"networks\":[\"10.20.0.0/16\"],", "")); rig.world.serverHardware = phone.hardware;
            const auto key = rig.world.serverKey;
            if (!inOffice) rig.world.serverKey.clear();
            rig.world.go({phone}); rig.begin();
            QCOMPARE(rig.ask("office", outside), QString()); rig.pass(6);
            QCOMPARE(rig.place(), QString(inOffice ? "office" : "outside"));
            rig.world.serverKey = key;
        };
        {   // The VPN works on through the mobile network for an hour, then the phone is back in the office.
            Rig rig; begin(rig, false); const auto key = std::exchange(rig.world.serverKey, {});
            Session session(rig); QCOMPARE(state(rig), QString("connected"));
            for (int minute = 0; minute < 60; ++minute) rig.pass(60);
            QCOMPARE(state(rig), QString("connected"));
            rig.world.serverKey = key;
            const int seconds = ended(rig, 300);
            QVERIFY2(seconds >= 0 && seconds <= 20, qPrintable(QString::number(seconds)));
            QCOMPARE(rig.place(), QString("office"));
        }
        {   // The session notices first that its way is gone: no need to wait for the next round.
            Rig rig; begin(rig, false); const auto key = std::exchange(rig.world.serverKey, {});
            Session session(rig);
            for (int minute = 0; minute < 60; ++minute) rig.pass(60);
            rig.world.serverKey = key;
            rig.service->sessionEvent({{"event", "lost"}}); rig.settle();
            const int seconds = ended(rig, 300);
            QVERIFY2(seconds >= 0 && seconds <= 2, qPrintable(QString::number(seconds)));
        }
        {   // It is already being made anew, over OpenConnect.
            Rig rig; begin(rig, false); const auto key = std::exchange(rig.world.serverKey, {});
            Session session(rig); rig.pass(60);
            rig.service->sessionEvent({{"event", "lost"}}); rig.service->sessionEvent({{"event", "down"}}); rig.settle();
            QCOMPARE(state(rig), QString("connecting"));
            rig.world.serverKey = key;
            const int seconds = ended(rig, 300);
            QVERIFY2(seconds >= 0 && seconds <= 20, qPrintable(QString::number(seconds)));
        }
        {   // Connected in the office, through the phone; it was really used outside.
            Rig rig; begin(rig, true);
            Session session(rig); QCOMPARE(state(rig), QString("connected"));
            rig.pass(60); QCOMPARE(state(rig), QString("connected")); // it is wanted there
            const auto key = std::exchange(rig.world.serverKey, {});
            for (int second = 0; second < 90; ++second) rig.pass(1);
            QCOMPARE(rig.place(), QString("outside"));
            rig.world.serverKey = key;
            const int seconds = ended(rig, 300);
            QVERIFY2(seconds >= 0 && seconds <= 20, qPrintable(QString::number(seconds)));
        }
        {   // Without a VPN: closed soon after the phone has left, open soon after it is back.
            Rig rig; begin(rig, true);
            for (int round = 0; round < 3; ++round) {
                const auto key = std::exchange(rig.world.serverKey, {});
                int seconds = 0;
                while (rig.place() != "outside" && seconds < 300) { rig.pass(1); ++seconds; }
                QVERIFY2(seconds <= 15, qPrintable(QString::number(seconds)));
                QVERIFY(!rig.open(QStringLiteral("192.0.2.155")));
                for (int minute = 0; minute < 30; ++minute) rig.pass(60);
                rig.world.serverKey = key;
                for (seconds = 0; rig.place() != "office" && seconds < 300; ++seconds) rig.pass(1);
                QVERIFY2(seconds <= 20, qPrintable(QString::number(seconds)));
            }
        }
    }

    // Connected in the office: it stays until it was really used somewhere else.
    void aVpnOfTheOfficeIsLeftAlone()
    {
        const auto connect = [](Rig& rig) {
            auto session = new ServiceVpnSession(rig.guard.get(), {{"gateway", "https://vpn.example.test"}});
            rig.service->m_session = session; rig.service->m_vpnState = "connected"; rig.service->endSessionFromOutside();
            return session;
        };
        const auto state = [](Rig& rig) { return rig.service->m_vpnState; };
        const auto phone = link(QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"), QStringLiteral("en7"), 7);
        auto beside = officeLink(); beside.primary = false;
        {   // The servers are silent for hours in the same network, which is not remembered.
            Rig rig; rig.put(policy("\"rememberDays\":0")); rig.world.go({officeLink()}); rig.begin();
            QCOMPARE(rig.ask("office", outside), QString());
            const auto session = connect(rig); const auto drop = qScopeGuard([&] { rig.service->m_session = nullptr; delete session; });
            const auto key = std::exchange(rig.world.serverKey, {});
            rig.go({}); rig.go({officeLink()}); rig.pass(6); rig.pass(3600);
            QCOMPARE(rig.place(), QString("outside"));
            rig.world.serverKey = key; rig.pass(400);
            QCOMPARE(rig.place(), QString("office")); QCOMPARE(state(rig), QString("connected"));
            // A phone carries the traffic while the office network is there as well.
            rig.go({beside, phone}); rig.pass(6); rig.pass(600);
            QCOMPARE(rig.place(), QString("outside")); QCOMPARE(rig.office().value("why").toString(), QString("other-connection"));
            rig.go({officeLink()}); rig.pass(6);
            QCOMPARE(rig.place(), QString("office")); QCOMPARE(state(rig), QString("connected"));
            // The router is there again before its hardware address is known.
            auto bare = officeLink(); bare.hardware.clear();
            rig.world.serverKey.clear(); rig.go({}); rig.go({bare}); rig.pass(6); QCOMPARE(rig.place(), QString("outside"));
            rig.world.serverKey = key; rig.go({officeLink()}); rig.pass(6);
            QCOMPARE(rig.place(), QString("office")); QCOMPARE(state(rig), QString("connected"));
            // The phone alone, for a moment.
            rig.go({phone}); rig.pass(6); QCOMPARE(rig.place(), QString("outside"));
            rig.go({officeLink()}); rig.pass(6);
            QCOMPARE(rig.place(), QString("office")); QCOMPARE(state(rig), QString("disconnecting"));
        }
        {   // Everything is opened for a day, here in the office.
            Rig rig; rig.put(policy()); rig.world.go({officeLink()}); rig.begin();
            QCOMPARE(rig.ask("office", outside), QString());
            QCOMPARE(rig.ask("firewall", {{"enabled", false}}), QString()); QCOMPARE(rig.place(), QString("opened"));
            const auto session = connect(rig); const auto drop = qScopeGuard([&] { rig.service->m_session = nullptr; delete session; });
            rig.pass(3600); rig.pass(24 * 3600);
            QCOMPARE(rig.place(), QString("office")); QCOMPARE(state(rig), QString("connected"));
        }
        {   // A customer whose pair of routers has the very same addresses.
            const auto pair = [](const QString& own) { return link(own, QStringLiteral("10.20.0.1"), QStringLiteral("00:00:5e:00:01:01")); };
            QVERIFY(Office::Logic::sharedHardware(pair({}).hardware));
            Rig rig; rig.put(policy()); rig.world.serverHardware = pair({}).hardware; rig.world.go({pair(QStringLiteral("10.20.1.30/23"))}); rig.begin();
            QCOMPARE(rig.ask("office", outside), QString()); QCOMPARE(rig.place(), QString("office"));
            const auto session = connect(rig); const auto drop = qScopeGuard([&] { rig.service->m_session = nullptr; delete session; });
            const auto key = std::exchange(rig.world.serverKey, {});
            rig.go({}); rig.go({pair(QStringLiteral("10.20.1.99/24"))}); rig.pass(6); rig.pass(31);
            QCOMPARE(rig.place(), QString("outside"));
            rig.world.serverKey = key; rig.go({}); rig.go({pair(QStringLiteral("10.20.1.30/23"))}); rig.pass(6);
            QCOMPARE(rig.place(), QString("office")); QCOMPARE(state(rig), QString("disconnecting"));
        }
    }

    void aVpnFollowsTheNetworkAndADeadOneIsEndedInTheOffice()
    {
        int descriptors[2];
        QVERIFY(::pipe(descriptors) == 0);
        const auto closePipe = qScopeGuard([&] { ::close(descriptors[0]); ::close(descriptors[1]); });
        for (const auto fd : descriptors) QVERIFY(::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
        Rig rig; rig.put(policy()); rig.world.go({officeLink()}); rig.begin();
        QCOMPARE(rig.ask("office", outside), QString());
        rig.world.serverKey.clear(); // the office is only remembered from here on
        rig.go({homeLink()}); rig.pass(6);
        auto session = new ServiceVpnSession(rig.guard.get(), {{"gateway", "https://vpn.example.test"}});
        const auto drop = qScopeGuard([&] { rig.service->m_session = nullptr; session->endAttempt(); delete session; });
        session->beginAttempt(descriptors[1]);
        rig.service->m_session = session; rig.service->m_vpnState = "connected";
        char command = 0;
        const auto drain = [&] { while (::read(descriptors[0], &command, 1) == 1) { } };
        drain(); command = 0;
        rig.go({link(QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"))});
        drain(); QCOMPARE(command, char(OC_CMD_PAUSE)); // at once, not after dead-peer detection
        rig.service->sessionEvent({{"event", "reconnected"}});
        QVERIFY(!rig.service->m_networkChange.isValid());
        command = 0; rig.go({officeLink()}); drain(); QCOMPARE(command, char(OC_CMD_PAUSE));
        QVERIFY(rig.service->m_networkChange.isValid());
        rig.service->endLostSession();
        QCOMPARE(rig.service->m_vpnState, QString("connected")); // it still has time to answer
        rig.service->m_networkChange = QElapsedTimer(); rig.service->m_networkChange.start();
        command = 0;
        QTRY_VERIFY_WITH_TIMEOUT((rig.service->endLostSession(), rig.service->m_vpnState == "disconnecting"), 12000);
        drain(); QCOMPARE(command, char(OC_CMD_CANCEL));
    }

    void observingNeverTouchesTheFirewall()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\",\"observe\":true")); rig.world.go({officeLink()}); rig.begin();
        rig.go({homeLink()}); rig.pass(6);
        QVERIFY(!rig.guard->isArmed() && rig.rules().isEmpty());
        QCOMPARE(rig.office().value("mode").toString(), QString("never"));
        QVERIFY(rig.office().value("observe").toBool());
        QCOMPARE(rig.office().value("wouldClose").toInt(), 1);
        QJsonObject journal; QCOMPARE(rig.ask("office-journal", {}, &journal), QString());
        QVERIFY(journal.value("entries").toArray().size() >= 4);
        // The older switch still belongs to the person.
        QCOMPARE(rig.ask("office", {{"mode", "always"}, {"gateway", "https://vpn.example.test"}}), QString());
        QVERIFY(rig.guard->isArmed() && rig.office().value("observe").toBool());
        QCOMPARE(rig.ask("office", {{"mode", "outside"}, {"observe", true}}), QString("Unsupported office parameter"));
    }

    // The window hangs up on a message of more than 64 KB. An adapter may have
    // a long name, and a Cyrillic letter takes two bytes.
    void aJournalWithLongNamesStillReachesTheWindow()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\",\"observe\":true"));
        QVERIFY(QDir(rig.directory.path()).mkpath(QStringLiteral("state")));
        QFile file(rig.file("state/office-journal.jsonl")); QVERIFY(file.open(QIODevice::WriteOnly));
        for (int entry = 0; entry < 300; ++entry)
            file.write(QJsonDocument(QJsonObject{{"t", 1699000000 + entry}, {"event", "place"}, {"place", "outside"}, {"why", "other-connection"},
                {"link", QStringLiteral("Беспроводное сетевое соединение 2 (док-станция)")}, {"network", "0123abcd"},
                {"block", false}, {"observe", true}, {"fromMemory", false}}).toJson(QJsonDocument::Compact) + '\n');
        file.close();
        rig.world.go({officeLink()}); rig.begin();
        for (const auto method : {"office-journal", "diagnostics"}) {
            QJsonObject result; QCOMPARE(rig.ask(QLatin1String(method), {}, &result), QString());
            QVERIFY(rig.client->available());
            const auto entries = result.value(QLatin1String(method) == QLatin1String("diagnostics") ? "officeJournal" : "entries").toArray();
            QVERIFY2(entries.size() >= 50, qPrintable(QString::number(entries.size())));
            QCOMPARE(entries.last().toObject().value("link").toString(), QString("en0")); // the newest ones
        }
    }
    // The window drops a service that sends more than it takes in one message:
    // the journal of a firewall in trouble, with its long texts, did that.
    void theJournalFitsIntoOneAnswer()
    {
        Rig rig; rig.put(policy("\"mode\":\"outside\"")); rig.world.go({officeLink()}); rig.begin();
        for (int entry = 0; entry < 300; ++entry)
            rig.mode().firewallFailed(QStringLiteral("Cannot install kill switch rules: %1 ").arg(QString(300, 'x')) + QString::number(entry));
        QSignalSpy lost(rig.client.get(), &NetworkClient::unavailable);
        QJsonObject journal; QCOMPARE(rig.ask("office-journal", {}, &journal), QString());
        QCOMPARE(lost.size(), 0);
        const auto entries = journal.value("entries").toArray();
        QVERIFY2(entries.size() > 100 && entries.size() < 300, qPrintable(QString::number(entries.size())));
        QVERIFY(entries.last().toObject().value("text").toString().endsWith(" 299")); // the newest are what counts
    }

    // --- printers and other devices at home ---

    void printersWorkWithTheOlderSwitchAndWithoutAnOffice()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.devices(), (QJsonObject{{"available", true}, {"why", ""}, {"here", false}, {"canAdd", false}, {"networks", 0}, {"network", ""}, {"link", ""}}));
        const QJsonObject on{{"enabled", true}, {"gateway", "https://vpn.example.test"}};
        QCOMPARE(rig.ask("firewall", on), QString());
        const auto closed = rig.rules();
        QCOMPARE(rig.world.readings, 0); // nobody has asked for it
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString());
        QVERIFY(rig.devices().value("canAdd").toBool());
        QCOMPARE(rig.rules(), closed);
        rig.seen.clear();
        QCOMPARE(rig.allow(), QString());
        QVERIFY(rig.printers() && rig.guard->isArmed());
        QVERIFY(rig.devices().value("here").toBool()); QCOMPARE(rig.devices().value("networks").toInt(), 1);
        QVERIFY(!rig.seen.isEmpty() && rig.seen.last().value("local").toObject().value("here").toBool());
        // No command to the firewall: the window is never told to wait.
        for (const auto& status : rig.seen) QVERIFY(!status.value("firewall").toObject().value("busy").toBool() && status.value("firewall").toObject().value("verified").toBool());
        // Somewhere else, and with a router that only looks the same.
        auto next = homeLink(); next.hardware = QStringLiteral("00:00:5e:00:53:98");
        for (const auto& elsewhere : {officeLink(), next}) {
            rig.go({elsewhere}); QCOMPARE(rig.rules(), closed);
            rig.go({homeLink()}); QVERIFY(rig.printers());
        }
        // OFF and ON again.
        QCOMPARE(rig.ask("firewall", {{"enabled", false}}), QString()); QVERIFY(rig.rules().isEmpty());
        QCOMPARE(rig.ask("firewall", on), QString()); QVERIFY(rig.printers());
        rig.lookAtTheFirewall(); QVERIFY(rig.firewall().value("verified").toBool());
        // Not here any more, and then nowhere.
        QCOMPARE(rig.allow(false), QString()); QCOMPARE(rig.rules(), closed);
        QCOMPARE(rig.allow(), QString()); QVERIFY(rig.printers());
        QCOMPARE(rig.ask("local-network", {{"forget", true}}), QString()); QCOMPARE(rig.rules(), closed);
        QCOMPARE(rig.devices().value("networks").toInt(), 0);
        QVERIFY(QDir(rig.file("state")).isEmpty());
    }

    void printersWorkOutsideTheOfficeAndDoNotCloseIt()
    {
        // "named": the file says which addresses are the company's. Then the
        // network of the office cannot be allowed; without that it can, and
        // nothing has to be opened for it there.
        for (const QByteArray method : {"exception", "watch", "exception, no networks named"}) {
            const bool named = !method.contains(',');
            auto text = policy("\"method\":\"" + (named ? method : QByteArray("exception")) + "\"");
            if (!named) text.replace("\"networks\":[\"10.20.0.0/16\"],", "");
            Rig rig; rig.put(text); rig.world.go({homeLink()}); rig.begin();
            QCOMPARE(rig.ask("office", outside), QString());
            QCOMPARE(rig.ask("local-network", {{"look", true}}), QString());
            QCOMPARE(rig.allow(), QString());
            rig.pass(6); QCOMPARE(rig.place(), QString("outside"));
            QVERIFY(rig.guard->isArmed() && rig.printers());
            // Open by hand everything is open, the router and its name server too.
            QCOMPARE(rig.ask("open", {{"minutes", 15}, {"reason", "portal"}}), QString());
            QVERIFY(!rig.rules().contains("ocgui_ks_local")); QCOMPARE(rig.open("192.168.1.7"), method != "watch");
            QCOMPARE(rig.ask("close", {}), QString()); QVERIFY(rig.printers() && !rig.open("192.168.1.7"));
            // The office is remembered there too: it stays an office.
            rig.go({officeLink()}); QCOMPARE(rig.place(), QString("office"));
            QVERIFY(!rig.rules().contains("ocgui_ks_local"));
            QCOMPARE(rig.allow(), named ? QString("This network cannot be allowed: company") : QString());
            QCOMPARE(rig.devices().value("networks").toInt(), named ? 1 : 2);
            QCOMPARE(rig.place(), QString("office")); QVERIFY(!rig.rules().contains("ocgui_ks_local"));
            QCOMPARE(rig.guard->isArmed(), method != "watch"); QCOMPARE(rig.open(named ? range : QStringLiteral("10.20.1.30")), method != "watch");
            rig.go({homeLink()}); QVERIFY(rig.guard->isArmed() && rig.printers() && !rig.open(range));
        }
    }

    // --- What is the company's stays closed in the rules for devices -------------------

    // A hotel hands out the addresses the company has: what a program sends to
    // a server there would reach a stranger's device.
    void aNetworkWithTheAddressesOfTheCompanyIsNotOpened()
    {
        const auto hotel = link(QStringLiteral("10.20.7.7/16"), QStringLiteral("10.20.0.1"), QStringLiteral("00:00:5e:00:53:55"));
        for (const bool office : {false, true}) {
            Rig rig; rig.put(policy()); rig.world.go({hotel}); rig.begin();
            QCOMPARE(office ? rig.ask("office", outside) : rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
            rig.pass(6);
            QVERIFY(rig.guard->isArmed());
            if (office) QCOMPARE(rig.place(), QString("outside"));
            const auto closed = rig.rules();
            QCOMPARE(rig.ask("local-network", {{"look", true}}), QString());
            QCOMPARE(rig.devices().value("why").toString(), QString("company"));
            QVERIFY(!rig.devices().value("canAdd").toBool() && !rig.devices().value("here").toBool());
            QCOMPARE(rig.allow(), QString("This network cannot be allowed: company"));
            QCOMPARE(rig.devices().value("networks").toInt(), 0);
            QCOMPARE(rig.rules(), closed); QVERIFY(!closed.contains("ocgui_ks_local"));
            // At home the same person allows what is there.
            rig.go({homeLink()}); QCOMPARE(rig.allow(), QString()); QVERIFY(rig.printers());
        }
    }

    // The network was allowed, and then a file came that calls its addresses the company's.
    void allowedBeforeTheFileNamedTheAddresses()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString()); QCOMPARE(rig.allow(), QString());
        QVERIFY(rig.printers());
        const auto file = [](const QByteArray& networks, int version) { return policy({}, version).replace("10.20.0.0/16", networks); };
        rig.put(file("192.168.0.0/16", 2)); rig.pass(61); rig.lookAtTheFirewall();
        QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_local"));
        QCOMPARE(rig.devices().value("why").toString(), QString("company"));
        QVERIFY(!rig.devices().value("here").toBool() && !rig.devices().value("canAdd").toBool());
        QCOMPARE(rig.devices().value("networks").toInt(), 1);
        QCOMPARE(rig.allow(), QString("This network cannot be allowed: company"));
        // Not even for a moment after a start: the file is read before the network is looked at.
        rig.client.reset(); rig.service.reset(); rig.guard.reset();
        QStringList loads; rig.before = [&](const QStringList& args) { if (args.contains("-f") && !args.contains("-n")) { QMutexLocker lock(&rig.pfLock); loads << rig.pf.installed; } };
        rig.begin();
        rig.before = {};
        QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_local"));
        for (const auto& text : loads) QVERIFY(!text.contains("ocgui_ks_local"));
        // The file names other addresses again, or is taken away.
        rig.put(file("10.20.0.0/16", 3)); rig.pass(61); rig.lookAtTheFirewall();
        QVERIFY(rig.printers());
        rig.put(file("192.168.1.0/24", 4)); rig.pass(61); rig.lookAtTheFirewall();
        QVERIFY(!rig.rules().contains("ocgui_ks_local"));
        QFile::remove(rig.file("office.json")); rig.pass(61); rig.lookAtTheFirewall();
        QVERIFY(rig.printers());
    }

    // The VPN leads to the addresses the home has. For as long as it is up,
    // what goes there is meant for the company and must not reach a device at home.
    void whatTheVpnLeadsToIsNotOpenedWhileItIsUp()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString()); QCOMPARE(rig.allow(), QString());
        QVERIFY(rig.printers());
        const auto closed = [&] {
            const auto rules = rig.rules();
            return rig.guard->isArmed() && !rules.contains("ocgui_ks_local") && rig.devices().value("why").toString() == "vpn" && !rig.devices().value("here").toBool();
        };
        const auto tunnel = [&](const QString& name, const QJsonValue& networks) {
            rig.service->sessionEvent({{"event", "tunnel"}, {"name", name}, {"networks", networks}}); rig.settle();
        };
        // All traffic, and nothing by name: that is what the permission is for.
        tunnel("utun7", QJsonArray()); QVERIFY(rig.printers());
        tunnel("utun7", QJsonArray{"0.0.0.0/0", "2001:db8::/32"}); QVERIFY(rig.printers());
        tunnel("utun7", QJsonArray{"10.0.0.0/255.0.0.0", "172.16.0.0/12"}); QVERIFY(rig.printers());
        QCOMPARE(rig.devices().value("why").toString(), QString());
        // The server names the addresses of the home, now or later in the session.
        tunnel("utun7", QJsonArray{"10.0.0.0/8", "192.168.0.0/16"}); QVERIFY(closed());
        QCOMPARE(rig.devices().value("networks").toInt(), 1);
        QCOMPARE(rig.allow(), QString("This network cannot be allowed: vpn"));
        rig.lookAtTheFirewall(); QVERIFY(closed() && rig.firewall().value("verified").toBool());
        tunnel("utun7", QJsonArray{"10.0.0.0/8"}); QVERIFY(rig.printers());
        tunnel("utun7", QJsonArray{"192.168.1.10/32"}); QVERIFY(closed());
        // A list nobody can read closes as well.
        tunnel("utun7", QJsonArray{"10.0.0.0/8"}); QVERIFY(rig.printers());
        tunnel("utun7", QJsonArray{"10.0.0.0/8", 7}); QVERIFY(closed());
        tunnel("utun7", QJsonArray{"10.0.0.0/8"}); QVERIFY(rig.printers());
        tunnel("utun7", QStringLiteral("192.168.0.0/16")); QVERIFY(closed());
        // In another network the same VPN closes nothing that is not its own.
        const auto other = link(QStringLiteral("10.7.3.4/24"), QStringLiteral("10.7.3.1"), QStringLiteral("00:00:5e:00:53:44"));
        rig.go({other}); QCOMPARE(rig.devices().value("why").toString(), QString()); QCOMPARE(rig.allow(), QString());
        QVERIFY(rig.rules().contains("from 10.7.3.4 to 10.7.3.0/24 flags S/SA keep state"));
        rig.go({homeLink()}); QVERIFY(closed());
        // The tunnel is gone: the addresses are those of the home again.
        tunnel({}, QJsonArray{"192.168.0.0/16"}); QVERIFY(rig.printers());
        QCOMPARE(rig.devices().value("why").toString(), QString());
    }

    // The session tells the service what its server leads to: with the tunnel, and whenever that changes.
    void theSessionTellsWhatItsServerLeadsTo()
    {
        Rig rig; rig.begin();
        ServiceVpnSession session(rig.guard.get(), {{"gateway", "https://vpn.example.test"}});
        QList<QJsonObject> told;
        connect(&session, &ServiceVpnSession::notification, this, [&](const QJsonObject& event) { told << event; }, Qt::DirectConnection);
        const auto tunnel = [](const QString& name, const QStringList& networks) {
            return QJsonObject{{"event", "tunnel"}, {"name", name}, {"networks", QJsonArray::fromStringList(networks)}};
        };
        session.tunnelNetworks({"10.0.0.0/8", "192.168.0.0/255.255.0.0"});
        QVERIFY(told.isEmpty()); // there is no tunnel yet
        session.tunnelReady("utun7");
        QCOMPARE(told, (QList<QJsonObject>{tunnel("utun7", {"10.0.0.0/8", "192.168.0.0/255.255.0.0"})}));
        session.tunnelNetworks({"10.0.0.0/8"});
        QCOMPARE(told.size(), 2); QCOMPARE(told.last(), tunnel("utun7", {"10.0.0.0/8"}));
        // The tunnel is gone, and with it what it led to: the next one begins anew.
        session.tunnelReady({});
        QCOMPARE(told.last(), tunnel({}, {}));
        session.tunnelReady("utun8");
        QCOMPARE(told.last(), tunnel("utun8", {}));
        // None of it is for the window: the service keeps the event to itself.
        rig.seen.clear();
        QSignalSpy heard(rig.client.get(), &NetworkClient::notification);
        rig.service->sessionEvent(tunnel("utun7", {"10.0.0.0/8"})); rig.settle();
        QCOMPARE(heard.count(), 0);
        rig.service->sessionEvent(tunnel({}, {})); rig.settle();
    }

    // DHCP hands out a larger range behind the router that was allowed.
    void anotherRangeBehindTheRouterIsNotOpenedByItself()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString()); QCOMPARE(rig.allow(), QString());
        QVERIFY(rig.printers());
        rig.go({link(QStringLiteral("192.168.200.7/16"), homeLink().router, homeLink().hardware)});
        QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_local"));
        QVERIFY(!rig.devices().value("here").toBool() && rig.devices().value("canAdd").toBool());
        QCOMPARE(rig.devices().value("networks").toInt(), 1);
        // The person is asked, and says yes.
        QCOMPARE(rig.allow(), QString());
        QVERIFY(rig.rules().contains("from 192.168.200.7 to 192.168.0.0/16 flags S/SA keep state"));
        QCOMPARE(rig.devices().value("networks").toInt(), 1);
        rig.go({homeLink()}); QVERIFY(!rig.rules().contains("ocgui_ks_local") && rig.devices().value("canAdd").toBool());
    }

    // The settings were open while the laptop went on to the next network.
    void aTickForAnotherNetworkThanTheOneShownIsRefused()
    {
        const QString another = QStringLiteral("The network is another one now: nothing was changed");
        Rig rig; rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
        const auto closed = rig.rules();
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString());
        const auto shown = rig.devices().value("network").toString();
        QCOMPARE(shown.size(), 8); QCOMPARE(rig.devices().value("link").toString(), QString("en0"));
        QVERIFY(!rig.seen.isEmpty()); QCOMPARE(rig.seen.last().value("local").toObject().value("network").toString(), shown);
        // The window is told a name and no address.
        const auto said = QJsonDocument(rig.devices()).toJson(QJsonDocument::Compact);
        QVERIFY2(!said.contains("192.168.") && !said.contains("5e:00:53"), said.constData());
        auto next = homeLink(); next.hardware = QStringLiteral("00:00:5e:00:53:98");
        rig.go({next});
        QVERIFY(rig.devices().value("canAdd").toBool() && rig.devices().value("network").toString() != shown);
        QCOMPARE(rig.ask("local-network", {{"here", true}, {"network", shown}}), another);
        QCOMPARE(rig.ask("local-network", {{"here", true}, {"network", ""}}), another);
        QCOMPARE(rig.devices().value("networks").toInt(), 0); QCOMPARE(rig.rules(), closed);
        QVERIFY(QDir(rig.file("state")).isEmpty());
        // Taking a permission back is a tick, too.
        QCOMPARE(rig.allow(), QString()); QVERIFY(rig.rules().contains("ocgui_ks_local"));
        QCOMPARE(rig.ask("local-network", {{"here", false}, {"network", shown}}), another);
        QVERIFY(rig.rules().contains("ocgui_ks_local")); QCOMPARE(rig.devices().value("networks").toInt(), 1);
        rig.go({homeLink()}); QCOMPARE(rig.devices().value("network").toString(), shown);
        QCOMPARE(rig.ask("local-network", {{"here", true}, {"network", shown}}), QString()); QVERIFY(rig.printers());
    }

    void afterAStartNothingIsOpenUntilTheNetworkIsSeen()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString()); QCOMPARE(rig.allow(), QString());
        QVERIFY(rig.printers());
        // The service was away while the laptop moved, to a network with the same numbers.
        auto next = homeLink(); next.hardware = QStringLiteral("00:00:5e:00:53:98");
        rig.client.reset(); rig.service.reset(); rig.guard.reset();
        rig.world.go({next}); rig.begin();
        QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_local"));
        // At home it begins closed as well, and then sees where it is.
        rig.client.reset(); rig.service.reset(); rig.guard.reset();
        rig.world.go({homeLink()});
        QStringList loads; rig.before = [&](const QStringList& args) { if (args.contains("-f") && !args.contains("-n")) { QMutexLocker lock(&rig.pfLock); loads << rig.pf.installed; } };
        rig.begin();
        rig.before = {};
        // What was in force whenever the next text came.
        QVERIFY(rig.printers() && !loads.isEmpty());
        for (const auto& text : loads) QVERIFY(!text.contains("ocgui_ks_local"));
    }

    // PF takes no rule for the printers: they stay closed, everything else is
    // as it should be, and it is tried again.
    void printersThatAreRefusedKeepNothingElseFromTheFirewall()
    {
        for (const bool office : {false, true}) {
            Rig rig; if (office) rig.put(policy()); rig.world.go({homeLink()}); rig.begin();
            QCOMPARE(rig.ask("local-network", {{"look", true}}), QString());
            rig.refuse("ocgui_ks_local");
            if (!office) QCOMPARE(rig.allow(), QString());
            QCOMPARE(office ? rig.ask("office", outside) : rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
            if (office) QCOMPARE(rig.allow(), QString());
            QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_local"));
            QVERIFY(rig.firewall().value("verified").toBool()); QCOMPARE(rig.firewall().value("error").toString(), QString());
            QVERIFY(rig.service->m_officeRetry.isActive());
            rig.refuse({}); rig.retry();
            QVERIFY(rig.printers()); QVERIFY(!rig.service->m_officeRetry.isActive());
            // Gone from home while PF is out of order: closed as soon as it works again.
            rig.pf.loadFails = true; rig.go({officeLink()});
            QVERIFY(rig.guard->isArmed() && rig.service->m_officeRetry.isActive());
            rig.pf.loadFails = false; rig.retry();
            QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_local"));
        }
    }

    // A saved block that could not be loaded at the start comes later, and not
    // by a command. The printers come with it.
    void printersFollowABlockThatComesLate()
    {
        Rig rig; rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString()); QCOMPARE(rig.allow(), QString());
        QFile::remove(rig.file("run.json")); rig.pf.installed.clear(); rig.pf.enabled = false; rig.pf.loadFails = true;
        rig.begin(QStringLiteral("boot-2"), false);
        QVERIFY(!rig.guard->isArmed() && rig.devices().value("here").toBool());
        rig.pf.loadFails = false; rig.refuse("ocgui_ks_local"); // which must not be a reason to stay open
        for (int look = 0; look < 6; ++look) rig.lookAtTheFirewall();
        QVERIFY(rig.guard->isArmed() && !rig.printers() && rig.service->m_officeRetry.isActive());
        rig.refuse({}); rig.retry();
        QVERIFY(rig.printers()); QCOMPARE(rig.firewall().value("error").toString(), QString());
    }

    void theAdministratorMayForbidPrinters()
    {
        Rig rig; rig.put(policy("\"mode\":\"always\"")); rig.world.go({homeLink()}); rig.begin();
        QCOMPARE(rig.ask("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}}), QString());
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString()); QCOMPARE(rig.allow(), QString());
        QVERIFY(rig.printers());
        rig.put(policy("\"mode\":\"always\",\"localNetwork\":false", 2)); rig.pass(61);
        rig.lookAtTheFirewall();
        QVERIFY(rig.guard->isArmed() && !rig.rules().contains("ocgui_ks_local"));
        QVERIFY(!rig.devices().value("available").toBool()); QCOMPARE(rig.devices().value("why").toString(), QString("policy"));
        QCOMPARE(rig.allow(), QString("This network cannot be allowed: policy"));
        // Not even for a moment after a start.
        rig.begin(); QVERIFY(!rig.devices().value("available").toBool() && !rig.rules().contains("ocgui_ks_local"));
        rig.put(policy("\"mode\":\"always\"", 3)); rig.pass(61); rig.lookAtTheFirewall();
        QVERIFY(rig.printers());
    }

    // Whatever happens and in whatever order, also while something else is
    // still under way: as soon as it is quiet and PF works, the firewall holds
    // what the mode wants, the older switch stands where it was put last, and
    // both are saved for the next start.
    void theFirewallFollowsWhateverHappens_data()
    {
        QTest::addColumn<int>("seed");
        const auto first = qEnvironmentVariableIntValue("OFFICE_WALK_SEED");
        for (int seed = 1; seed <= 8; ++seed) QTest::addRow("%d", first + seed) << first + seed;
    }
    void theFirewallFollowsWhateverHappens()
    {
        if (qEnvironmentVariableIsSet("OFFICE_NO_WALK")) return QTest::qSkip("runs as a test of its own, office-service-random", __FILE__, __LINE__);
        QFETCH(int, seed);
        QRandomGenerator random{quint32(seed)};
        const auto roll = [&](int sides) { return int(random.bounded(sides)); };
        // Another network asks for a login, or not, and takes its time over it.
        std::atomic<int> turn{seed};
        Rig rig; rig.put(policy());
        rig.page = [&turn](const std::atomic<bool>* stop) {
            const int now = turn += 7;
            for (int ms = 0; ms < now % 40 && !*stop; ++ms) QThread::msleep(1);
            return Portal::Reply{*stop ? Portal::Answer::Silent : Portal::Answer(now % 3), {}};
        };
        rig.begin();
        std::optional<bool> wanted = false; // the older switch, where it is known for sure
        int boots = 1, version = 1;
        bool broken = false;   // PF fails at the moment
        bool excused = false;  // or did so lately: a command of the older switch may have failed, and says so
        QStringList history;
        const auto told = [&](const char* text) {
            return qPrintable(QStringLiteral("%1; %2\n  %3").arg(QLatin1String(text), QString::fromUtf8(QJsonDocument(rig.service->status()).toJson(QJsonDocument::Compact)),
                history.mid(std::max<qsizetype>(0, history.size() - 16)).join("\n  ")));
        };
        const auto breakPf = [&](int how) {
            QMutexLocker lock(&rig.pfLock);
            rig.pf.loadFails = how == 1; rig.pf.removeFails = how == 2; rig.pf.enableFails = how == 3;
            rig.pf.anchorUnreadable = how == 4; rig.pf.flushFails = how == 5; rig.pf.loadTimesOut = how == 6; rig.pf.releaseFails = how == 7;
            rig.pf.refused = how == 8 ? "ocgui_ks_office" : how == 9 ? "ocgui_ks_local" : "";
            broken = how != 0;
            excused |= broken;
        };
        const auto command = [&](const QString& method, const QJsonObject& params, std::optional<bool> puts) {
            rig.send(method, params, [&, puts](const QJsonObject&, const QString& error) {
                if (puts && !broken && error.isEmpty() && !rig.service->officeActive()) wanted = puts;
            });
        };
        // A phone that shares its connection, at times the Wi-Fi of the office: no sign of the change.
        const auto sharing = link(QStringLiteral("10.20.3.4/24"), officeLink().router, QStringLiteral("02:00:00:00:00:66"));
        for (int step = 0; step < 70; ++step) {
            QString what;
            switch (roll(23)) {
            case 22: {
                QMutexLocker lock(&rig.world.mutex);
                rig.world.sharedHardware = rig.world.sharedHardware.isEmpty() ? sharing.hardware : QString();
                what = rig.world.sharedHardware.isEmpty() ? "the phone shares its mobile network" : "the phone shares the office";
                break;
            }
            case 20: case 21: { // the printers at home, or wherever this is
                // A tick comes with the network that was shown, now or a while ago.
                static const QList<QJsonObject> asked{{{"look", true}}, {{"here", true}}, {{"here", true}}, {{"here", false}}, {{"forget", true}}};
                const int which = roll(int(asked.size()));
                auto params = asked[which];
                if (params.contains("here")) params.insert("network", rig.devices().value("network"));
                command("local-network", params, {});
                what = QStringLiteral("printers %1").arg(which);
                break;
            }
            case 16: { // somebody removes the rules
                rig.settle();
                { QMutexLocker lock(&rig.pfLock); if (rig.pf.installed.isEmpty()) break; rig.pf.installed.clear(); }
                for (int look = 0; look < 8; ++look) { QMetaObject::invokeMethod(&rig.service->m_monitor, "timeout", Qt::DirectConnection); rig.settle(); }
                if (!rig.service->officeActive()) excused = true;
                what = "the rules are removed";
                break;
            }
            case 17: { // the clock on the wall jumps
                static constexpr qint64 jumps[] = {-3 * 86400, -3600, 3600, 3 * 86400, -20 * 365 * 86400ll};
                const auto jump = jumps[roll(5)];
                { QMutexLocker lock(&rig.world.mutex); rig.world.now.wall = std::max<qint64>(1000000000, rig.world.now.wall + jump); }
                rig.tick();
                what = QStringLiteral("clock %1").arg(jump);
                break;
            }
            case 18: { // the state is lost, or a recovery, and the service starts again
                rig.settle();
                rig.client.reset(); rig.service.reset(); rig.guard.reset();
                const int how = roll(3);
                const auto state = rig.file("state/office-state.json");
                if (how == 0) QFile::remove(state);
                if (how == 1) { QFile file(state); if (file.open(QIODevice::WriteOnly)) file.write("{\"schema\":1,\"out"); }
                if (how == 2) { QFile file(rig.file("state/office-suspended")); if (file.open(QIODevice::WriteOnly)) file.write(QByteArray::number(rig.world.now.wall + 86400)); }
                wanted.reset();
                rig.begin(QStringLiteral("boot-%1").arg(boots), !broken);
                what = QStringLiteral("state %1").arg(how);
                break;
            }
            case 19: { // a session begins to be there, moves on, ends
                // Its server leads everywhere, to the addresses at home by name, or to others.
                static const QList<QJsonArray> leads{{}, {"192.168.0.0/16", "10.99.0.0/16"}, {"10.99.0.0/16"}};
                const int where = roll(int(leads.size()));
                if (!rig.service->m_session) {
                    rig.service->sessionEvent({{"event", "tunnel"}, {"name", "utun9"}, {"networks", leads[where]}});
                    rig.service->m_office->vpnConnected();
                }
                what = QStringLiteral("vpn %1").arg(where);
                break;
            }
            case 0: case 1: case 2: case 3: {
                QList<Link> links;
                const int where = roll(7);
                if (where == 6) links << sharing;
                if (where == 1 || where == 2) links << officeLink();
                if (where == 3 || where == 4) links << homeLink();
                if (where == 5) { links << officeLink(); links.last().hardware.clear(); }
                if (!roll(4)) links << link(QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"), QStringLiteral("en7"), 7, links.isEmpty());
                rig.world.go(links); rig.lookAgain();
                what = QStringLiteral("network %1, %2 connection(s)").arg(where).arg(links.size());
                break;
            }
            case 4: {
                const bool answers = roll(3);
                { QMutexLocker lock(&rig.world.mutex); rig.world.serverKey = answers ? keyA : roll(2) ? keyB : QByteArray(); }
                what = answers ? "the servers answer" : "the servers are away or have another key";
                break;
            }
            case 5: case 6: {
                static constexpr int lengths[] = {1, 6, 30, 61, 700, 4000, 90000};
                const int length = lengths[roll(int(std::size(lengths)))];
                rig.world.pass(length); rig.tick();
                what = QStringLiteral("%1 s later").arg(length);
                break;
            }
            case 7: case 8: {
                static const QStringList modes{"outside", "outside", "outside", "never", "always"};
                const auto mode = modes[roll(5)];
                command("office", {{"mode", mode}, {"gateway", "https://vpn.example.test"}}, mode == "outside" ? std::optional<bool>() : mode == "always");
                what = "mode " + mode;
                break;
            }
            case 9: {
                const auto method = roll(2) ? QStringLiteral("watch") : QStringLiteral("exception");
                command("office", {{"method", method}}, {});
                what = "method " + method;
                break;
            }
            case 10:
                if (roll(3)) { const int minutes = 1 + roll(480); command("open", {{"minutes", minutes}, {"reason", minutes % 2 ? "portal" : "other"}}, {}); }
                else command("close", {}, {});
                what = "opened or closed by hand";
                break;
            case 11: {
                const bool on = roll(2);
                command("firewall", on ? QJsonObject{{"enabled", true}, {"gateway", "https://vpn.example.test"}} : QJsonObject{{"enabled", false}}, on);
                what = QStringLiteral("the older switch, on=%1").arg(on);
                break;
            }
            case 12: {
                static const QList<QByteArray> contents{"", "\"mode\":\"outside\"", "\"mode\":\"outside\",\"locked\":true", "\"mode\":\"always\"", "\"mode\":\"never\"",
                    "\"mode\":\"outside\",\"observe\":true", "\"method\":\"watch\",\"mode\":\"outside\"", "\"method\":\"exception\""};
                const int which = roll(int(contents.size()) + 2);
                if (which < contents.size()) rig.put(policy(contents[which], ++version));
                else if (which == contents.size()) rig.put("{");
                else QFile::remove(rig.file("office.json"));
                rig.world.pass(61); rig.mode().tick();
                wanted.reset(); // it may move the switch, or not
                what = QStringLiteral("office.json %1").arg(which);
                break;
            }
            case 13: { const int how = roll(2) ? 0 : 1 + roll(9); rig.settle(); breakPf(how); if (how) wanted.reset(); what = QStringLiteral("PF fault %1").arg(how); break; }
            case 14:
                QMetaObject::invokeMethod(&rig.service->m_monitor, "timeout", Qt::DirectConnection);
                what = "the regular look";
                break;
            case 15: {
                const bool computer = roll(2);
                rig.settle();
                rig.client.reset(); rig.service.reset(); rig.guard.reset();
                if (computer) { ++boots; rig.pf.installed.clear(); rig.pf.enabled = false; QFile::remove(rig.file("run.json")); }
                rig.begin(QStringLiteral("boot-%1").arg(boots), !broken);
                what = computer ? "the computer starts again" : "the service starts again";
                break;
            }
            }
            history << what;
            if (QTest::currentTestFailed()) QFAIL(told("before"));
            if (roll(3) == 0) continue; // the next thing comes before this one is done
            rig.settle();
            if (QTest::currentTestFailed()) QFAIL(told("after"));
            const bool active = rig.service->officeActive();
            if (active) wanted.reset();
            const auto target = rig.mode().target();
            const bool block = active ? target.block : rig.service->m_desired;
            QSet<QString> expected;
            if (active && block) for (const auto& link : target.access.links) for (const auto& network : link.networks) expected << link.name + ' ' + network;
            const auto open = [&] {
                static const QRegularExpression line("pass out on (\\S+) inet6? from (\\S+) to any [^\\n]*OCGUI_OFFICE");
                const auto rules = rig.rules();
                QSet<QString> result;
                for (auto found = line.globalMatch(rules); found.hasNext();) {
                    const auto match = found.next();
                    if (match.captured(2) != "fe80::/10") result << match.captured(1) + ' ' + match.captured(2);
                }
                return result;
            };
            const auto both = [&] { return qPrintable("open: " + QStringList(open().values()).join(", ") + "; wanted: " + QStringList(expected.values()).join(", ")); };
            // An exception that is refused is no reason to keep an older one or
            // to have no block; another fault may have been there before this one.
            if (!rig.pf.refused.isEmpty() && active && block) {
                if (!rig.guard->isArmed()) rig.retry();
                QVERIFY2(rig.guard->isArmed() && (open() - expected).isEmpty(), told(both()));
            }
            if (broken) {
                // Never quietly open: it is said, and tried again.
                if (active && rig.mode().target().block && !rig.guard->isArmed())
                    QVERIFY2(rig.service->m_officeRetry.isActive() && !rig.firewall().value("error").toString().isEmpty()
                        && rig.firewall().value("requested").toBool(), told("open without a word"));
                continue;
            }
            for (int again = 0; again < 3 && rig.service->m_officeRetry.isActive(); ++again) rig.retry();
            QVERIFY2(!rig.mode().locked() || rig.mode().on(), told("locked, and not in the mode"));
            QVERIFY2(QJsonDocument(rig.service->status()).toJson(QJsonDocument::Compact).size() < 4096, told("the state grows"));
            // The printers, too: where they are allowed, never elsewhere, and
            // not where everything is open.
            auto access = active ? target.access : Office::Access{};
            access.locals = rig.local().open();
            QSet<QString> printers, allowed;
            if (block) for (const auto& network : access.localsInUse()) allowed << network.name + ' ' + network.own;
            {
                static const QRegularExpression line("pass out quick on (\\S+) inet proto tcp from (\\S+) to \\S+ flags S/SA keep state \\(if-bound\\) label \"ocgui_ks_local\"");
                const auto rules = rig.rules();
                for (auto found = line.globalMatch(rules); found.hasNext();) { const auto match = found.next(); printers << match.captured(1) + ' ' + match.captured(2); }
            }
            if (!excused || !active) QVERIFY2((printers - allowed).isEmpty(), told("printers are open elsewhere"));
            if (!active && excused && !rig.firewall().value("error").toString().isEmpty()) continue;
            QVERIFY2(printers == allowed, told("the printers are not what was allowed"));
            excused = false;
            QVERIFY2(rig.guard->isArmed() == block, told(block ? "the block is missing" : "the block is loaded"));
            QVERIFY2(rig.service->m_desired == block && rig.guard->isRequested() == block, told("the intent is another one"));
            QVERIFY2(!wanted || *wanted == block, told("the older switch moved by itself"));
            QVERIFY2(open() == expected, told(both()));
            QVERIFY2(!block || !rig.mode().on() || rig.rules().contains("to 10.20.0.5 port"), told("the servers cannot be asked through the block"));
            QVERIFY2(block != rig.rules().isEmpty(), told("the rules do not fit the state"));
            QVERIFY2(!rig.rules().contains("port = 80 ") && !rig.rules().contains("ocgui_ks_dns"), told("the way for the login page is still there"));
            QVERIFY2(rig.firewall().value("error").toString().isEmpty() && rig.firewall().value("verified").toBool(), told("an error that is over"));
            QVERIFY2(!rig.firewall().value("busy").toBool() && rig.firewall().value("armed").toBool() == block, told("the window is told something else"));
            NetworkGuard::Policy saved; bool enabled = !block; QString error;
            QVERIFY2(NetworkGuard::readBootPolicy(rig.file("boot.json"), saved, enabled, error) && enabled == block, told("another state is saved for the next start"));
        }
    }

    // The log of the service for a server of the company: the status says where
    // it goes, and what a session tells reaches the one who sends it.
    void theStatusSaysWhereTheLogOfTheServiceGoes()
    {
        Rig rig; rig.put(policy("\"logs\":{\"url\":\"https://logs.example.com:8443/upload\"}")); rig.begin();
        QVERIFY(!rig.service->status().contains("logs"));
        rig.service->setLogUpload(rig.file("state/log-upload.json"));
        QCOMPARE(rig.service->status().value("logs").toObject(), (QJsonObject{{"server", "logs.example.com:8443"}, {"last", 0}, {"error", ""}}));
        auto& logs = *rig.service->m_logs;
        QCOMPARE(logs.m_plan.next(), -1); // no VPN
        logs.sessionBegan("vpn.example.test");
        rig.service->sessionEvent({{"event", "tunnel"}, {"name", "utun9"}});
        rig.service->sessionEvent({{"event", "connected"}, {"ip", "10.20.99.7"}, {"ip6", ""}, {"dns", "10.20.0.2"}});
        rig.settle();
        QVERIFY(logs.m_session.up);
        QCOMPARE(logs.m_session.tunnel, QString("utun9"));
        QCOMPARE(logs.m_session.address, QString("10.20.99.7"));
        QVERIFY(logs.m_plan.next() > 0 && logs.m_timer.isActive()); // in a minute
        // The windows are told as well.
        QCOMPARE(rig.seen.last().value("logs").toObject().value("server").toString(), QString("logs.example.com:8443"));
        rig.service->sessionEvent({{"event", "down"}});
        QCOMPARE(logs.m_plan.next(), -1);
        // The file of the administrator is taken away: the mode goes on with
        // what was read last, the log does not leave the computer any more.
        QCOMPARE(rig.ask("office", {{"mode", "outside"}}), QString());
        QVERIFY(QFile::remove(rig.file("office.json")));
        rig.pass(61);
        QVERIFY(rig.mode().chosen());
        QVERIFY(!rig.service->status().contains("logs"));
        QVERIFY(!rig.seen.last().contains("logs"));

        // Without the field nothing of it exists: not in the status, not on the disk.
        Rig other; other.put(policy()); other.begin();
        other.service->setLogUpload(other.file("state/log-upload.json"));
        other.service->m_logs->sessionBegan("vpn.example.test");
        other.service->sessionEvent({{"event", "connected"}, {"ip", "10.20.99.7"}});
        other.service->m_logs->sessionEnded();
        other.settle();
        QVERIFY(!other.service->status().contains("logs"));
        QVERIFY(!other.seen.last().contains("logs"));
        QVERIFY(!QFile::exists(other.file("state/log-upload.json")) && !other.service->m_logs->m_timer.isActive());
    }

    // The service runs for as long as the computer does. Days of a laptop, with
    // every look of the service in its turn: at home, where the printers are
    // allowed, for hours on the VPN, in the office, behind a phone; its log
    // goes to a server that is away every other day.
    void daysOfLooksTakeNoMemory()
    {
        const int days = qEnvironmentVariableIntValue("OFFICE_DAYS");
        if (!days) return QTest::qSkip("runs as a test of its own, office-service-days", __FILE__, __LINE__);
        int descriptors[2];
        QVERIFY(::pipe(descriptors) == 0);
        const auto closePipe = qScopeGuard([&] { ::close(descriptors[0]); ::close(descriptors[1]); });
        for (const auto fd : descriptors) QVERIFY(::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
        const auto phone = link(QStringLiteral("172.20.10.4/28"), QStringLiteral("172.20.10.1"), QStringLiteral("02:00:00:00:00:77"));
        const auto cable = link(QStringLiteral("192.168.1.8/24"), homeLink().router, homeLink().hardware, QStringLiteral("en5"), 5);

        std::atomic<bool> away{false}; // the server for the log
        std::atomic<int> uploads{0};
        std::atomic<qint64> pages{0};
        Rig rig; rig.put(policy("\"logs\":{\"url\":\"https://logs.example.com/upload\"}")); rig.world.go({homeLink()});
        rig.page = [&](const std::atomic<bool>*) { return Portal::Reply{++pages % 2 ? Portal::Answer::Login : Portal::Answer::Internet, {}}; };
        rig.begin();
        QCOMPARE(rig.ask("office", outside), QString());
        rig.pass(6);
        QCOMPARE(rig.ask("local-network", {{"look", true}}), QString());
        QCOMPARE(rig.allow(), QString());
        QVERIFY(rig.printers());

        auto environment = LogShipper::Environment::system();
        environment.running = [&] { QMutexLocker lock(&rig.world.mutex); return rig.world.now.running; };
        environment.now = [&] { QMutexLocker lock(&rig.world.mutex); return QDateTime::fromSecsSinceEpoch(rig.world.now.wall); };
        environment.log = [&](const LogShip::Position& done, qsizetype most) { return LogShipper::systemLog({rig.file("service.log.previous"), rig.file("service.log")}, done, most); };
        environment.send = [&](const LogSend::Way&, const QByteArray&, const std::atomic<bool>*) { ++uploads; return LogSend::Reply{away ? 0 : 200, {}, {}}; };
        environment.timer = false;
        rig.service->m_logs = std::make_unique<LogShipper>(rig.service->m_office.get(), rig.file("state/log-upload.json"), environment);
        connect(rig.service->m_logs.get(), &LogShipper::statusChanged, rig.service.get(), &NetworkService::broadcast);

        ServiceVpnSession* session = nullptr;
        const auto connectVpn = [&] {
            session = new ServiceVpnSession(rig.guard.get(), {{"gateway", "https://vpn.example.test"}});
            session->beginAttempt(descriptors[1]);
            rig.service->m_session = session; rig.service->m_vpnState = "connecting";
            rig.service->m_logs->sessionBegan("vpn.example.test");
            rig.service->m_sessionFromOutside = rig.service->m_sessionInOffice = rig.service->m_sessionWasUp = false;
            rig.service->m_sessionOffice.clear(); rig.service->m_sessionLeft.reset(); rig.service->endSessionFromOutside();
            rig.service->sessionEvent({{"event", "tunnel"}, {"name", "utun9"}, {"networks", QJsonArray{"10.99.0.0/16"}}});
            rig.service->sessionEvent({{"event", "connected"}, {"ip", "10.20.99.7"}, {"ip6", ""}, {"dns", "10.20.0.2"}});
        };
        const auto dropVpn = [&] {
            rig.service->m_session = nullptr; session->endAttempt(); delete session; session = nullptr;
            rig.service->m_logs->sessionEnded(); rig.mode().setTunnel({}); rig.local().setTunnel({});
            rig.service->m_vpnState = "disconnected"; rig.service->m_vpnDetails = {}; rig.service->broadcast();
        };
        qint64 looks = 0;
        const auto rest = [&] {
            while (rig.service->m_logs->m_plan.busy()) { QCoreApplication::processEvents(); QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete); QThread::usleep(50); }
            rig.settle();
        };
        // In use is what was asked for and not given back. What the system counts
        // for the process goes up and down by 10 MB, with free memory it keeps.
        struct Memory { qint64 used = 0, counted = 0; };
        constexpr Memory most{256, 32 * 1024}; // KB
        const auto measured = [&] {
            { QMutexLocker lock(&rig.pfLock); rig.pf.calls = {}; rig.seen = {}; rig.pageRules = {}; } // this test's own
            malloc_statistics_t all{};
            malloc_zone_statistics(nullptr, &all);
            return Memory{qint64(all.size_in_use / 1024), footprint()};
        };
        Memory before; // the first, short day makes whatever is made once
        bool grows = false; // seen early, or a failure would take minutes
        // The timers: every 3 s the service, 10 s the connections, the servers when the mode wants to.
        const auto stay = [&](int seconds) {
            for (int second = 0; second < seconds && !grows; second += 3) {
                rig.world.pass(3); ++looks;
                QMetaObject::invokeMethod(&rig.service->m_monitor, "timeout", Qt::DirectConnection);
                if (session) rig.service->sessionEvent({{"event", "stats"}, {"tx", QString::number(looks)}, {"rx", QString::number(looks * 7)}});
                rig.mode().tick(); rig.service->lookForLogin();
                if (looks % 3 == 0) rig.local().tick();
                if (looks % 20 == 0) rig.service->m_logs->look();
                rest();
                if (looks % 200) continue;
                const auto now = measured();
                grows = before.used && (now.used - before.used > 8 * most.used || now.counted - before.counted > 2 * most.counted);
                // What the service writes.
                QFile log(rig.file("service.log"));
                if (log.size() > 1024 * 1024) { QFile::remove(rig.file("service.log.previous")); QVERIFY(QFile::rename(rig.file("service.log"), rig.file("service.log.previous"))); }
                QVERIFY(log.open(QIODevice::WriteOnly | QIODevice::Append));
                for (int line = 0; line < 100; ++line) log.write("2026-12-25T10:00:00.000+03:00 a line of the service, number " + QByteArray::number(looks * 100 + line) + '\n');
                char commands[256]; while (::read(descriptors[0], commands, sizeof(commands)) > 0) { }
            }
        };
        const auto go = [&](const Link& where) { rig.world.go({where}); rig.lookAgain(); rest(); };
        // "part" of an hour in every place, 24 of them.
        const auto day = [&](int part) {
            go(homeLink()); stay(6 * part);
            if (grows) return;
            QCOMPARE(rig.place(), QString("outside")); QVERIFY(rig.printers());
            connectVpn(); rest(); stay(4 * part);
            for (int hour = 0; hour < 4 && !grows; ++hour) { go(hour % 2 ? homeLink() : cable); stay(part / 2); rig.mode().firewallFailed(QStringLiteral("failure %1").arg(looks)); }
            QCOMPARE(rig.service->m_vpnState, QString("connected"));
            go(officeLink()); stay(3);
            if (grows) return dropVpn();
            QCOMPARE(rig.place(), QString("office")); QCOMPARE(rig.service->m_vpnState, QString("disconnecting"));
            dropVpn(); rest(); stay(8 * part);
            if (grows) return;
            QCOMPARE(rig.place(), QString("office"));
            go(phone); stay(part); connectVpn(); rest(); stay(3 * part); dropVpn(); rest();
        };
        const auto start = workedMs();
        day(600);
        if (QTest::currentTestFailed()) return;
        const double first = (workedMs() - start) / looks; // the work for one look
        double last = 0;
        before = measured();
        const auto begun = looks;
        for (int number = 1; number <= days; ++number) {
            away = number % 2;
            const auto morning = workedMs();
            const auto done = looks;
            day(3600);
            if (QTest::currentTestFailed()) return;
            last = (workedMs() - morning) / (looks - done);
            const auto now = measured();
            const auto said = QStringLiteral("day %1: %2 looks, %3 uploads, %4 KB more in use, %5 KB more counted, %6 ms of work for a look, at first %7").arg(number).arg(looks - begun)
                .arg(uploads.load()).arg(now.used - before.used).arg(now.counted - before.counted).arg(last, 0, 'f', 2).arg(first, 0, 'f', 2).toUtf8();
            QVERIFY2(!grows && now.used - before.used < most.used && now.counted - before.counted < most.counted, said.constData());
            // A slow core and a busy computer make it up to twice as much.
            QVERIFY2(last < 4 * first, said.constData());
            qInfo("%s", said.constData());
        }
        QVERIFY(uploads > 3 * days);
    }

    void wrongParametersAreRefused()
    {
        Rig rig; rig.put(policy()); rig.begin();
        for (const auto& wrong : {QJsonObject{{"mode", "sometimes"}}, QJsonObject{{"method", "b"}}, QJsonObject{{"observe", "yes"}}, QJsonObject{{"mode", "outside"}, {"x", 1}}})
            QCOMPARE(rig.ask("office", wrong), QString("Unsupported office parameter"));
        for (const auto& wrong : {QJsonObject{}, QJsonObject{{"here", "yes"}}, QJsonObject{{"here", 1}}, QJsonObject{{"forget", false}}, QJsonObject{{"look", false}},
                 QJsonObject{{"router", "192.168.1.1"}}, QJsonObject{{"here", true}, {"router", "192.168.1.1"}}, QJsonObject{{"here", true}, {"forget", true}},
                 // A tick without the network it is for, or with something that is no name of one.
                 QJsonObject{{"here", true}}, QJsonObject{{"here", false}}, QJsonObject{{"network", "5f2c19ab"}}, QJsonObject{{"here", true}, {"network", 5}},
                 QJsonObject{{"here", true}, {"network", QJsonArray{"5f2c19ab"}}}, QJsonObject{{"here", "yes"}, {"network", "5f2c19ab"}},
                 QJsonObject{{"here", true}, {"network", QString(65, 'a')}}, QJsonObject{{"here", true}, {"network", "5f2c19ab"}, {"look", true}},
                 QJsonObject{{"forget", true}, {"network", "5f2c19ab"}}, QJsonObject{{"look", true}, {"network", "5f2c19ab"}}})
            QCOMPARE(rig.ask("local-network", wrong), QString("Unsupported local network parameter"));
        QCOMPARE(rig.allow(), QString("This network cannot be allowed: looking"));
        QVERIFY(!rig.ask("office", {{"mode", "outside"}, {"gateway", "http://vpn.example.test"}}).isEmpty());
        QVERIFY(!rig.guard->isArmed());
    }
};

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    OfficeServiceTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "OfficeServiceTest.moc"
