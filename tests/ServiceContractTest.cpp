// SPDX-License-Identifier: GPL-2.0-or-later
// The 1.3.3 additions to what the root service tells its clients, and the way
// a session moves through pinned gateway addresses. PF exists only in memory
// (FakePf); the only sockets are local ones opened by these tests.
#include "FakeLoginGateway.h"
#include "FakePf.h"
#include "MacBootGuard.h"
#include "NetworkClient.h"
#include "NetworkGuard.h"
#include "NetworkService.h"
#include "server_storage.h"
#include "vpninfo.h"
#include <QNetworkInterface>
#include <QProcess>
#include <QSettings>
#include <QSignalSpy>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QtTest>
#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {
NetworkGuard::Policy pinned(const QStringList& addresses, quint16 port = 8443)
{
    NetworkGuard::Policy p;
    p.host = "vpn.example.test";
    p.addresses = addresses;
    p.port = port;
    p.udpPorts = {port};
    return p;
}

QJsonObject firewall(const NetworkService& service) { return service.status().value("firewall").toObject(); }

// The other half of the log tests below: this program started again as a
// stand-in for the service, with its stdout and stderr in files.
int logChild(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    const QByteArray scenario(argv[2]);
    ServiceLogStamper stamper;
    networkServiceLog("own line of the service");
    if (scenario == "lines") {
        std::fputs("foreign line on stderr\n", stderr);
        std::printf("foreign line on stdout\n");
        std::fflush(stdout);
        QProcess child; // a network script, pfctl, ...: it inherits the descriptors
        child.setProcessChannelMode(QProcess::ForwardedChannels);
        child.start("/bin/sh", {"-c", "echo line of a child process; echo child complaint >&2"});
        child.waitForFinished(5000);
        std::fputs("no newline at the end", stderr);
        return 0;
    }
    // "fatal": the process is killed by a signal right after its last words.
    // SIGUSR1 stands in for SIGABRT: it ends the process in the same way but
    // leaves no crash report on the machine that runs the tests.
    ::signal(SIGUSR1, ServiceLogStamper::fatalSignal);
    static const char words[] = "last words before the end\n";
    (void)::write(2, words, sizeof(words) - 1);
    ::raise(SIGUSR1);
    return 0;
}

// Answers the login form as the interface would with a remembered password:
// the user name, then the password once. A second question is left unanswered.
struct SignInAnswers : VpnCallbacks {
    int secrets = 0;
    QStringList lines;
    bool input(const QString&, const QString&, const QStringList&, bool secret,
        const QString&, const QString&, QString& answer) override
    {
        if (secret && ++secrets > 1) return false;
        answer = secret ? QStringLiteral("not-a-real-password") : QStringLiteral("probeuser");
        return true;
    }
    void connected(const QString&, const QString&, const QString&, const QString&, const QString&) override { }
    void stats(const oc_stats*, const QString&) override { }
    void error(const QString&) override { }
    void firewallError(const QString&) override { }
    void progress(int, const QString& line) override { lines << line; }
};

QList<QJsonObject> eventsOf(const QSignalSpy& spy, const QString& kind)
{
    QList<QJsonObject> result;
    for (const auto& call : spy) {
        const auto event = call.first().toJsonObject();
        if (event.value("event").toString() == kind) result << event;
    }
    return result;
}
}

class ServiceContractTest : public QObject {
    Q_OBJECT
    QTemporaryDir settingsDirectory;

    static void tick(NetworkService& service)
    {
        QVERIFY(QMetaObject::invokeMethod(&service.m_monitor, "timeout", Qt::DirectConnection));
        QTRY_VERIFY(!service.m_verification.isRunning());
        QCoreApplication::processEvents();
    }

private slots:
    void initTestCase()
    {
        // Nothing here may read or write the settings of an installed application.
        QCoreApplication::setApplicationName("OpenConnect service contract test");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDirectory.path());
        openconnect_init_ssl();
    }

    // D1/D6. "Enable" with a name that cannot be resolved: nothing is
    // blocked, the reason has a code, and it stays on screen.
    void enableThatCouldNotResolveIsReportedWithItsCodeAndStaysVisible()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"));
        guard.requestEnabled(false);
        guard.setSystemLookup([](const QString&, QString& detail) { detail = "2 DNS servers asked, none answered"; return QStringList{}; });
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY2(service.start(error), qPrintable(error));
        service.m_monitor.stop();
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        client.request("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}});
        QTRY_VERIFY(!firewall(service).value("error").toString().isEmpty());
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        auto state = firewall(service);
        QCOMPARE(state.value("errorCode").toString(), QString("gateway-unresolved-not-enabled"));
        QCOMPARE(state.value("error").toString(),
            QString("Kill switch was not enabled: the VPN gateway name could not be resolved. 2 DNS servers asked, none answered"));
        QCOMPARE(state.value("errorAction").toString(), QString("enable"));
        QVERIFY(!state.value("armed").toBool()); QVERIFY(!state.value("requested").toBool());
        QVERIFY(state.value("verified").toBool()); QVERIFY(!state.value("recoveryRequired").toBool());
        QCOMPARE(state.value("notice").toString(), QString());
        QCOMPARE(state.value("gatewayHost").toString(), QString()); QCOMPARE(state.value("gatewayPinned").toInt(), 0);
        QVERIFY(pf.installed.isEmpty()); QVERIFY(!guard.isRequested());
        // The periodic check has nothing to say about it and must not wipe it.
        for (int i = 0; i != 3; ++i) tick(service);
        QCOMPARE(firewall(service).value("errorCode").toString(), QString("gateway-unresolved-not-enabled"));
        // An ordinary session can still be started: the network is open.
        QVERIFY(guard.prepareConnection(QUrl("https://vpn.example.test"), error));
        // The next firewall command replaces it.
        client.request("firewall", {{"enabled", false}});
        QTRY_VERIFY(firewall(service).value("error").toString().isEmpty());
        QCOMPARE(firewall(service).value("errorCode").toString(), QString());
    }

    // D1(b)/D6. The block is on and the new server's name gives nothing:
    // the block stays, a persistent notice explains why nothing passes.
    void unresolvedGatewayUnderTheBlockIsAPersistentNotice()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        QStringList answer;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"), {},
            [&](const QString&, const QStringList&, QString&) { return answer; }, {"192.0.2.53"});
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY2(guard.arm(QUrl(), error), qPrintable(error));
        QVERIFY2(service.start(error), qPrintable(error));
        service.m_monitor.stop();
        auto state = firewall(service);
        QVERIFY(state.value("armed").toBool()); QVERIFY(state.value("verified").toBool());
        QCOMPARE(state.value("notice").toString(), QString("no-gateway"));
        QCOMPARE(state.value("gatewayHost").toString(), QString());
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        client.request("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}});
        QTRY_COMPARE(firewall(service).value("errorCode").toString(), QString("gateway-unresolved-blocked"));
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        state = firewall(service);
        QVERIFY(state.value("error").toString().startsWith("The VPN gateway name could not be resolved while the kill switch is on. "));
        QVERIFY(state.value("armed").toBool()); QVERIFY(state.value("requested").toBool());
        QVERIFY(state.value("verified").toBool()); QVERIFY(!state.value("recoveryRequired").toBool());
        QCOMPARE(state.value("notice").toString(), QString("gateway-unresolved"));
        QCOMPARE(state.value("noticeDetail").toString(), QString("1 DNS server asked, no address returned"));
        QCOMPARE(state.value("gatewayHost").toString(), QString("vpn.example.test"));
        QCOMPARE(state.value("gatewayPinned").toInt(), 0);
        // Verification passes every 3 s; neither the notice nor the error of
        // the explicit command may disappear because of that.
        for (int i = 0; i != 3; ++i) tick(service);
        state = firewall(service);
        QVERIFY(state.value("verified").toBool());
        QCOMPARE(state.value("notice").toString(), QString("gateway-unresolved"));
        QCOMPARE(state.value("errorCode").toString(), QString("gateway-unresolved-blocked"));
        // A Connect that fails for the same reason says so with the same
        // code and does not turn it into a firewall fault.
        ServiceVpnSession session(&guard, {{"gateway", "https://vpn.example.test"}, {"protocol", "anyconnect"}});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        session.start();
        QTRY_VERIFY_WITH_TIMEOUT(session.isFinished(), 10000);
        const auto errors = eventsOf(events, "error");
        QCOMPARE(errors.size(), 1);
        QCOMPARE(errors.first().value("code").toString(), QString("gateway-unresolved-blocked"));
        for (const auto& event : eventsOf(events, "firewallError")) QVERIFY(event.value("message").toString().isEmpty());
        QVERIFY(eventsOf(events, "attempt").isEmpty());
        // Once the name resolves, the notice goes; the error of the earlier
        // command goes with the first successful connect.
        answer = QStringList{"203.0.113.40"};
        QVERIFY2(guard.prepareConnection(QUrl("https://vpn.example.test"), error), qPrintable(error));
        state = firewall(service);
        QCOMPARE(state.value("notice").toString(), QString()); QCOMPARE(state.value("gatewayPinned").toInt(), 1);
        QCOMPARE(state.value("errorCode").toString(), QString("gateway-unresolved-blocked"));
        service.sessionEvent({{"event", "connected"}, {"ip", "10.23.0.2"}});
        QCOMPARE(firewall(service).value("error").toString(), QString());
        QCOMPARE(firewall(service).value("errorCode").toString(), QString());
    }

    // Final review of 1.3.3 (C5). The block pins one server; Connect and
    // enable name another one whose name gives no address under the block.
    // The pin of the first server stays, so there is nothing for a persistent
    // notice to say: the client gets the error with its code, once.
    void unresolvedOtherGatewayIsAnErrorWithItsCodeAndThePinStays()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto boot = directory.filePath("boot.json");
        int lookups = 0;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot, {},
            [&](const QString&, const QStringList&, QString&) { ++lookups; return QStringList{}; }, {"192.0.2.53"});
        QVERIFY2(guard.armPinned(pinned({"203.0.113.10", "203.0.113.11"}, 443), error), qPrintable(error));
        const auto rules = pf.installed;
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://vpn.example.test");
        QVERIFY2(service.start(error), qPrintable(error));
        service.m_monitor.stop();
        const auto intact = [&] {
            const auto state = firewall(service);
            NetworkGuard::Policy saved; bool enabled = false; QString ignored;
            return state.value("armed").toBool() && state.value("requested").toBool() && state.value("verified").toBool()
                && state.value("gatewayHost").toString() == "vpn.example.test" && state.value("gatewayPinned").toInt() == 2
                && state.value("notice").toString().isEmpty() && pf.installed == rules
                && NetworkGuard::readBootPolicy(boot, saved, enabled, ignored) && enabled
                && saved.host == "vpn.example.test" && saved.addresses == QStringList{"203.0.113.10", "203.0.113.11"};
        };
        QVERIFY(intact());
        // Connect to the other server.
        ServiceVpnSession session(&guard, {{"gateway", "https://second.example.test"}, {"protocol", "anyconnect"}});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        session.start();
        QTRY_VERIFY_WITH_TIMEOUT(session.isFinished(), 10000);
        QCOMPARE(lookups, 1);
        const auto errors = eventsOf(events, "error");
        QCOMPARE(errors.size(), 1);
        QCOMPARE(errors.first().value("code").toString(), QString("gateway-unresolved-blocked"));
        QVERIFY2(errors.first().value("message").toString().contains("second.example.test"), qPrintable(errors.first().value("message").toString()));
        for (const auto& event : eventsOf(events, "firewallError")) QVERIFY(event.value("message").toString().isEmpty());
        QVERIFY(eventsOf(events, "attempt").isEmpty());
        QVERIFY(intact());
        // The enable command for the other server.
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        client.request("firewall", {{"enabled", true}, {"gateway", "https://second.example.test"}});
        QTRY_COMPARE(firewall(service).value("errorCode").toString(), QString("gateway-unresolved-blocked"));
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        QCOMPARE(lookups, 2);
        QVERIFY(firewall(service).value("error").toString().contains("second.example.test"));
        QVERIFY(!firewall(service).value("recoveryRequired").toBool());
        QVERIFY(intact());
        // The first server connects as before, without a question to DNS.
        QVERIFY2(guard.prepareConnection(QUrl("https://vpn.example.test"), error), qPrintable(error));
        QCOMPARE(lookups, 2);
        QCOMPARE(guard.gatewayCandidate(QUrl("https://vpn.example.test")).total, 2);
    }

    // D4(b). One pfctl call that did not answer used to stop the periodic
    // check for good: "not confirmed" stayed until OFF and ON.
    void verificationGoesOnAfterAFailureAndClearsItsOwnError()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QVERIFY(guard.arm(QUrl("https://203.0.113.10"), error));
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QVERIFY(service.start(error));
        service.m_monitor.stop();
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        pf.infoFails = true;
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10"}});
        QTRY_VERIFY(!firewall(service).value("error").toString().isEmpty());
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        auto state = firewall(service);
        QVERIFY(!state.value("verified").toBool()); QVERIFY(state.value("recoveryRequired").toBool());
        QVERIFY(state.value("armed").toBool());
        QCOMPARE(state.value("errorCode").toString(), QString());
        tick(service); // still failing: checked again, still reported
        QVERIFY(!firewall(service).value("verified").toBool());
        QVERIFY(!firewall(service).value("error").toString().isEmpty());
        pf.infoFails = false;
        tick(service);
        state = firewall(service);
        QVERIFY(state.value("verified").toBool()); QVERIFY(!state.value("recoveryRequired").toBool());
        QCOMPARE(state.value("error").toString(), QString());
        // The same for a failure the monitor found itself.
        pf.infoFails = true; tick(service);
        QVERIFY(!firewall(service).value("verified").toBool());
        pf.infoFails = false; tick(service);
        QVERIFY(firewall(service).value("verified").toBool());
        QCOMPARE(firewall(service).value("error").toString(), QString());
    }

    void unconfirmedOffIsCheckedAgain()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QVERIFY(guard.arm(QUrl("https://203.0.113.10"), error));
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QVERIFY(service.start(error));
        service.m_monitor.stop();
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        client.request("firewall", {{"enabled", false}});
        QTRY_VERIFY(!guard.isArmed());
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        // Simulate the read-back that timed out right after OFF.
        service.m_verified = false; service.m_recoveryRequired = true; service.m_error = "PF could not be inspected";
        tick(service);
        QVERIFY(firewall(service).value("verified").toBool());
        QVERIFY(!firewall(service).value("recoveryRequired").toBool());
        QCOMPARE(firewall(service).value("error").toString(), QString());
    }

    // D4(c)/D6. Saved ON that could not be applied when the service started.
    void savedOnThatIsNotActiveHasItsCodeAndConnectAppliesIt()
    {
        QTemporaryDir directory; FakePf pf; QString error, recovery;
        const auto boot = directory.filePath("boot.json");
        QVERIFY(NetworkGuard::writeBootPolicy(boot, pinned({"203.0.113.10"}, 443), true, error));
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
        const auto systemRules = pf.root;
        pf.root.clear();
        QVERIFY(!guard.restoreBootProtection(recovery));
        NetworkService service(&guard, getuid(), directory.filePath("control.sock"));
        QVERIFY2(service.start(error, recovery), qPrintable(error));
        service.m_monitor.stop();
        auto state = firewall(service);
        QCOMPARE(state.value("errorCode").toString(), QString("requested-not-active"));
        QVERIFY(state.value("error").toString().startsWith("Kill switch is requested but is not active: "));
        QVERIFY(state.value("requested").toBool()); QVERIFY(!state.value("armed").toBool());
        QVERIFY(service.m_bootRestorePending);
        // Connect refuses with the same code while PF is still not usable...
        QString code;
        QVERIFY(!guard.prepareConnection(QUrl("https://vpn.example.test"), error, &code));
        QCOMPARE(code, QString("requested-not-active"));
        // ...and applies the saved ON as soon as it can. The service then
        // must not "restore" again underneath the session it belongs to.
        pf.root = systemRules;
        QVERIFY2(guard.prepareConnection(QUrl("https://vpn.example.test"), error, &code), qPrintable(error));
        QVERIFY(guard.isArmed());
        service.sessionEvent({{"event", "firewallError"}, {"message", ""}});
        state = firewall(service);
        QVERIFY(!service.m_bootRestorePending);
        QVERIFY(state.value("verified").toBool()); QVERIFY(!state.value("recoveryRequired").toBool());
        QCOMPARE(state.value("error").toString(), QString()); QCOMPARE(state.value("errorCode").toString(), QString());
        QCOMPARE(state.value("gatewayHost").toString(), QString("vpn.example.test"));
        QCOMPARE(state.value("gatewayPinned").toInt(), 1);
    }

    void sessionEventsCarryCodesAndTheAttemptIsMirroredInStatus()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY(service.start(error)); service.m_monitor.stop();
        NetworkClient client(nullptr, socket, getuid());
        QSignalSpy received(&client, &NetworkClient::notification);
        client.start(); QTRY_VERIFY(client.available());
        QTRY_COMPARE(service.m_clients.size(), 1);
        service.m_vpnState = "connecting";
        service.sessionEvent({{"event", "attempt"}, {"index", 2}, {"total", 3}});
        auto vpn = service.status().value("vpn").toObject();
        QCOMPARE(vpn.value("attempt").toInt(), 2); QCOMPARE(vpn.value("attempts").toInt(), 3);
        QTRY_VERIFY(!eventsOf(received, "attempt").isEmpty());
        QCOMPARE(eventsOf(received, "attempt").first().value("total").toInt(), 3);
        service.sessionEvent({{"event", "firewallError"}, {"message", "Kill switch is requested but is not active: PF"},
            {"code", "requested-not-active"}});
        QCOMPARE(firewall(service).value("errorCode").toString(), QString("requested-not-active"));
        // A session's complaint is not a user command: a check that passes clears it.
        tick(service);
        QCOMPARE(firewall(service).value("error").toString(), QString());
        QCOMPARE(firewall(service).value("errorCode").toString(), QString());
        service.sessionEvent({{"event", "connected"}, {"ip", "10.23.0.2"}});
        vpn = service.status().value("vpn").toObject();
        QVERIFY(!vpn.contains("attempt")); QVERIFY(!vpn.contains("attempts"));
    }

    // D7. The control socket is opened before any saved block is restored,
    // and a process that cannot open it leaves the firewall alone.
    void controlPathIsOpenedBeforeTheFirewallIsRestored()
    {
        QTemporaryDir directory; FakePf pf; QString error, recovery;
        const auto boot = directory.filePath("boot.json");
        QVERIFY(NetworkGuard::writeBootPolicy(boot, pinned({"203.0.113.10"}, 443), true, error));
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY2(service.listen(error), qPrintable(error));
        QVERIFY(pf.calls.isEmpty()); // listening touched nothing
        QVERIFY2(guard.restoreBootProtection(recovery), qPrintable(recovery));
        QVERIFY2(service.start(error, recovery), qPrintable(error));
        service.m_monitor.stop();
        QVERIFY(firewall(service).value("armed").toBool()); QVERIFY(firewall(service).value("requested").toBool());
        // A second process: it cannot get the control path and must stop
        // before it would have installed anything.
        FakePf other;
        NetworkGuard secondGuard(std::ref(other), directory.filePath("state.json"), boot);
        NetworkService second(&secondGuard, getuid(), socket);
        QVERIFY(!second.listen(error));
        QVERIFY(error.contains("already running"));
        QVERIFY(other.calls.isEmpty());
        // The first one still answers.
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
    }

    // D2. The time limit before the login form ends one attempt; it is not
    // the user's Cancel, which ends the whole Connect at once.
    void timeLimitBeforeLoginEndsOnlyTheAttemptAndCancelEndsEverything()
    {
        int descriptors[2];
        QVERIFY(::pipe(descriptors) == 0);
        const auto closePipe = qScopeGuard([&] { ::close(descriptors[0]); ::close(descriptors[1]); });
        for (const auto fd : descriptors) QVERIFY(::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
        QTemporaryDir directory; FakePf pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        ServiceVpnSession session(&guard, {});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        auto deadline = session.findChild<QTimer*>("vpnConnectDeadline"); QVERIFY(deadline);
        session.beginAttempt(descriptors[1]);
        const auto unbind = qScopeGuard([&] { session.endAttempt(); });
        QCoreApplication::processEvents(); // the timer is now tied to this attempt
        session.m_softDeadline = true;     // an attempt to a pinned address, no login form yet
        deadline->start(10);
        char command = 0;
        // QTRY_* evaluates its expression again after it succeeded.
        ssize_t received = -1;
        const auto commandArrived = [&] {
            if (received != 1) received = ::read(descriptors[0], &command, 1);
            return received == 1;
        };
        QTRY_VERIFY(commandArrived());
        QCOMPARE(command, char(OC_CMD_CANCEL));
        QVERIFY(session.m_attemptTimedOut);
        QVERIFY(!session.m_cancelled);     // the Connect itself goes on
        QVERIFY(eventsOf(events, "error").isEmpty());
        QVERIFY(session.endAttempt());     // "the time limit ended it"
        QVERIFY(!session.m_attemptTimedOut);
        // A limit that expires for an attempt that is already over does nothing.
        session.m_softDeadline = true;
        deadline->start(10);
        QTest::qWait(60);
        QVERIFY(eventsOf(events, "error").isEmpty()); QVERIFY(!session.m_cancelled);
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(-1));
        // The next attempt has its own command pipe state and its own limit.
        session.beginAttempt(descriptors[1]);
        QCoreApplication::processEvents();
        QVERIFY(deadline->isActive());
        session.m_softDeadline = true;
        session.cancel();                  // the user
        QVERIFY(session.m_cancelled);
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(1));
        QCOMPARE(command, char(OC_CMD_CANCEL));
        QVERIFY(!deadline->isActive());
        QVERIFY(!session.m_attemptTimedOut);
        QVERIFY(eventsOf(events, "error").isEmpty());
    }

    void timeLimitAfterTheLoginFormIsAnErrorAsBefore()
    {
        QTemporaryDir directory; FakePf pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        ServiceVpnSession session(&guard, {});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        auto deadline = session.findChild<QTimer*>("vpnConnectDeadline"); QVERIFY(deadline);
        session.beginAttempt(-1);
        QCoreApplication::processEvents();
        session.m_softDeadline = true;
        session.authFormSeen(); // from here credentials may have been typed
        QVERIFY(!session.m_softDeadline);
        session.phase("authenticating");
        QTRY_COMPARE(deadline->interval(), 90000);
        deadline->start(10);
        QTRY_COMPARE(eventsOf(events, "error").size(), 1);
        QVERIFY(eventsOf(events, "error").first().value("message").toString().contains("did not complete authentication"));
        QVERIFY(session.m_cancelled);
        session.endAttempt();
    }

    // D2. The same Connect goes through the pinned addresses, one attempt
    // each; the failed one is tried last next time, and that is saved.
    void failedAttemptMovesOnToTheNextPinnedAddressAndThenAsksDnsOnce()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto boot = directory.filePath("boot.json");
        QStringList answer{"203.0.113.10", "203.0.113.11"};
        int lookups = 0;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot, {},
            [&](const QString&, const QStringList&, QString&) { ++lookups; return answer; }, {"192.0.2.53"});
        QVERIFY2(guard.armPinned(pinned({"203.0.113.10", "203.0.113.11"}), error), qPrintable(error));
        const QUrl gateway("https://vpn.example.test:8443");
        ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        session.m_gateway = gateway; session.m_connectTime.start();
        const auto saved = [&] {
            NetworkGuard::Policy policy; bool enabled = false; QString ignored;
            NetworkGuard::readBootPolicy(boot, policy, enabled, ignored);
            return policy.addresses;
        };
        // Attempt 1 of 2: the first address does not answer within the limit.
        session.beginAttempt(-1);
        session.gatewayPrepared();
        QCOMPARE(eventsOf(events, "attempt").size(), 1);
        QCOMPARE(eventsOf(events, "attempt").last().value("index").toInt(), 1);
        QCOMPARE(eventsOf(events, "attempt").last().value("total").toInt(), 2);
        QCOMPARE(session.m_preAuthLimitMs.load(), 18000);
        QVERIFY(session.m_softDeadline);
        {
            VpnInfo vpn("attempt 1", new StoredServer, static_cast<VpnCallbacks*>(&session));
            vpn.loginAttempted = true;
            session.endAttempt();
            QVERIFY(session.retryAfterFailure(vpn, true));
        }
        QCOMPARE(saved(), (QStringList{"203.0.113.11", "203.0.113.10"}));
        QCOMPARE(lookups, 0);
        QVERIFY(eventsOf(events, "error").isEmpty()); // nothing is reported while another address is left
        // Attempt 2 of 2: TLS fails there. Everything pinned has been tried:
        // one fresh lookup, the same set, so this Connect is over.
        session.beginAttempt(-1);
        session.gatewayPrepared();
        QCOMPARE(eventsOf(events, "attempt").last().value("index").toInt(), 2);
        QCOMPARE(eventsOf(events, "attempt").last().value("total").toInt(), 2);
        {
            VpnInfo vpn("attempt 2", new StoredServer, static_cast<VpnCallbacks*>(&session));
            vpn.loginAttempted = true;
            vpn.last_err = "Could not reach the VPN login form (TLS/network error).";
            session.error("VPN server certificate validation failed: test"); // held, not sent
            QVERIFY(eventsOf(events, "error").isEmpty());
            session.endAttempt();
            QVERIFY(!session.retryAfterFailure(vpn, false));
        }
        QCOMPARE(lookups, 1);
        const auto errors = eventsOf(events, "error");
        QCOMPARE(errors.size(), 1);
        QCOMPARE(errors.first().value("code").toString(), QString("gateway-addresses-exhausted"));
        QCOMPARE(errors.first().value("message").toString(), QString("None of the 2 VPN gateway addresses answered."));
        QCOMPARE(errors.first().value("detail").toString(), QString("VPN server certificate validation failed: test"));
        QVERIFY(guard.isArmed()); QVERIFY(pf.installed.contains("ocgui_ks_block"));
        QVERIFY(pf.installed.contains("203.0.113.10")); QVERIFY(pf.installed.contains("203.0.113.11"));
    }

    void freshLookupWithANewAddressGivesOneMoreRound()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        QStringList answer{"203.0.113.10", "203.0.113.12"};
        int lookups = 0;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"), {},
            [&](const QString&, const QStringList&, QString&) { ++lookups; return answer; }, {"192.0.2.53"});
        QVERIFY(guard.armPinned(pinned({"203.0.113.10"}), error));
        const QUrl gateway("https://vpn.example.test:8443");
        ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        session.m_gateway = gateway; session.m_connectTime.start();
        session.beginAttempt(-1);
        session.gatewayPrepared();
        QCOMPARE(eventsOf(events, "attempt").last().value("total").toInt(), 1);
        QCOMPARE(session.m_preAuthLimitMs.load(), 18000); // one pinned address or several: the same limit
        {
            VpnInfo vpn("only address", new StoredServer, static_cast<VpnCallbacks*>(&session));
            vpn.loginAttempted = true;
            session.endAttempt();
            QVERIFY(session.retryAfterFailure(vpn, true)); // the gateway moved: a new address appeared
        }
        QCOMPARE(lookups, 1);
        QCOMPARE(guard.gatewayCandidate(gateway).address, QString("203.0.113.12"));
        session.beginAttempt(-1);
        session.gatewayPrepared();
        QCOMPARE(eventsOf(events, "attempt").last().value("index").toInt(), 1);
        QCOMPARE(eventsOf(events, "attempt").last().value("total").toInt(), 1); // only the new one is left to try
        {
            VpnInfo vpn("new address", new StoredServer, static_cast<VpnCallbacks*>(&session));
            vpn.loginAttempted = true;
            session.endAttempt();
            QVERIFY(!session.retryAfterFailure(vpn, true));
        }
        QCOMPARE(lookups, 1); // never a second lookup in one Connect
        QCOMPARE(eventsOf(events, "error").size(), 1);
        QCOMPARE(eventsOf(events, "error").first().value("code").toString(), QString("gateway-addresses-exhausted"));
    }

    void nothingIsRepeatedAfterTheLoginFormOrWithoutTheBlock()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        int lookups = 0;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"), {},
            [&](const QString&, const QStringList&, QString&) { ++lookups; return QStringList{"203.0.113.12"}; }, {"192.0.2.53"});
        QVERIFY(guard.armPinned(pinned({"203.0.113.10", "203.0.113.11"}), error));
        const QUrl gateway("https://vpn.example.test:8443");
        {
            ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}});
            QSignalSpy events(&session, &ServiceVpnSession::notification);
            session.m_gateway = gateway; session.m_connectTime.start();
            session.beginAttempt(-1);
            session.gatewayPrepared();
            session.authFormSeen(); // the user may have typed a password
            VpnInfo vpn("after the form", new StoredServer, static_cast<VpnCallbacks*>(&session));
            vpn.loginAttempted = true; vpn.authFormSeen = true;
            vpn.last_err = "VPN authentication did not complete.";
            session.endAttempt();
            QVERIFY(!session.retryAfterFailure(vpn, false));
            QCOMPARE(eventsOf(events, "error").size(), 1);
            QCOMPARE(eventsOf(events, "error").first().value("message").toString(), vpn.last_err);
            QVERIFY(!eventsOf(events, "error").first().contains("code"));
            QCOMPARE(guard.gatewayCandidate(gateway).addresses, (QStringList{"203.0.113.10", "203.0.113.11"}));
            QCOMPARE(lookups, 0);
        }
        // A failure before anything was sent (settings, firewall) is local.
        {
            ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}});
            QSignalSpy events(&session, &ServiceVpnSession::notification);
            session.m_gateway = gateway; session.m_connectTime.start();
            session.beginAttempt(-1);
            session.gatewayPrepared();
            VpnInfo vpn("local failure", new StoredServer, static_cast<VpnCallbacks*>(&session));
            vpn.last_err = "OpenConnect rejected one of the server settings.";
            session.endAttempt();
            QVERIFY(!session.retryAfterFailure(vpn, false));
            QCOMPARE(eventsOf(events, "error").size(), 1);
            QCOMPARE(guard.gatewayCandidate(gateway).address, QString("203.0.113.10"));
        }
        // Without the block there is no pinned list and no "attempt" event.
        QVERIFY(guard.disable(error));
        ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        session.m_gateway = gateway; session.m_connectTime.start();
        session.beginAttempt(-1);
        session.gatewayPrepared();
        QVERIFY(eventsOf(events, "attempt").isEmpty());
        QVERIFY(!session.m_softDeadline);
        VpnInfo vpn("open network", new StoredServer, static_cast<VpnCallbacks*>(&session));
        vpn.loginAttempted = true; vpn.last_err = "Could not reach the VPN login form (TLS/network error).";
        session.endAttempt();
        QVERIFY(!session.retryAfterFailure(vpn, false));
        QCOMPARE(eventsOf(events, "error").size(), 1);
        QCOMPARE(lookups, 0);
    }

    // Review finding. Enabling may now end with "not enabled" after several
    // seconds of name lookup. A Connect sent meanwhile waits for the command;
    // it was sent by someone who had just asked for protection and must not
    // become a tunnel without the kill switch.
    void connectQueuedBehindAFailedEnableIsRefusedAndTheErrorStays()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"));
        guard.requestEnabled(false);
        std::atomic<bool> answer{false};
        guard.setSystemLookup([&](const QString&, QString& detail) {
            while (!answer) QThread::msleep(5); // a resolver that is slow after wake
            detail = "2 DNS servers asked, none answered";
            return QStringList{};
        });
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY2(service.start(error), qPrintable(error));
        service.m_monitor.stop();
        NetworkClient client(nullptr, socket, getuid());
        QSignalSpy received(&client, &NetworkClient::notification);
        client.start(); QTRY_VERIFY(client.available());
        client.request("firewall", {{"enabled", true}, {"gateway", "https://vpn.example.test"}});
        QTRY_VERIFY(firewall(service).value("busy").toBool());
        client.request("connect", {{"gateway", "https://vpn.example.test"}, {"protocol", "anyconnect"}});
        QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
        QCOMPARE(service.status().value("vpn").toObject().value("state").toString(), QString("connecting"));
        answer = true;
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        QVERIFY(!service.m_session);                 // no session was started...
        QVERIFY(service.m_pendingProfile.isEmpty()); // ...and none is waiting
        QCOMPARE(service.status().value("vpn").toObject().value("state").toString(), QString("disconnected"));
        QTRY_COMPARE(eventsOf(received, "error").size(), 1);
        const auto refused = eventsOf(received, "error").first();
        QCOMPARE(refused.value("code").toString(), QString("gateway-unresolved-not-enabled"));
        QVERIFY(refused.value("message").toString().startsWith("Kill switch was not enabled: "));
        auto state = firewall(service);
        QVERIFY(!state.value("armed").toBool()); QVERIFY(!state.value("requested").toBool());
        QCOMPARE(state.value("errorCode").toString(), QString("gateway-unresolved-not-enabled"));
        QVERIFY(pf.installed.isEmpty());
        // A Connect the user sends after seeing that is an ordinary session
        // on the open network. Its success is not an answer to "the kill
        // switch was not enabled": only the next firewall command is.
        service.sessionEvent({{"event", "connected"}, {"ip", "10.23.0.2"}});
        state = firewall(service);
        QCOMPARE(state.value("errorCode").toString(), QString("gateway-unresolved-not-enabled"));
        QVERIFY(!state.value("error").toString().isEmpty());
        service.m_vpnState = "disconnected";
        client.request("firewall", {{"enabled", false}});
        QTRY_VERIFY(firewall(service).value("error").toString().isEmpty());
    }

    // Review finding. An enable whose rules PF did not take used to leave
    // "requested, armed, not confirmed" on screen while OFF was what had been
    // saved: the next start of the service silently removed the switch.
    void enableWhoseRulesWereNotLoadedIsOffInTheStatusAndOnDisk()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto boot = directory.filePath("boot.json");
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY2(service.start(error), qPrintable(error));
        service.m_monitor.stop();
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        pf.loadFails = true;
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10"}});
        QTRY_VERIFY(!firewall(service).value("error").toString().isEmpty());
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        auto state = firewall(service);
        QVERIFY(state.value("error").toString().contains("Cannot install kill switch rules"));
        QCOMPARE(state.value("errorAction").toString(), QString("enable"));
        QVERIFY(!state.value("requested").toBool()); QVERIFY(!state.value("armed").toBool());
        QVERIFY(state.value("verified").toBool()); QVERIFY(!state.value("recoveryRequired").toBool());
        QCOMPARE(state.value("gatewayHost").toString(), QString()); QCOMPARE(state.value("notice").toString(), QString());
        NetworkGuard::Policy saved; bool enabled = true;
        QVERIFY(NetworkGuard::readBootPolicy(boot, saved, enabled, error));
        QVERIFY(!enabled);
        QVERIFY(!QFile::exists(directory.filePath("state.json")));
        for (int i = 0; i != 2; ++i) tick(service); // the command's error is not the monitor's to clear
        QVERIFY(!firewall(service).value("error").toString().isEmpty());
        // The same file read by the next service: off, nothing to remove.
        NetworkGuard next(std::ref(pf), directory.filePath("state.json"), boot);
        QVERIFY2(next.restoreBootProtection(error), qPrintable(error));
        QVERIFY(!next.isArmed()); QVERIFY(!next.isRequested());
        // And the user's second try, with PF working, simply enables it.
        pf.loadFails = false;
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10"}});
        QTRY_VERIFY(firewall(service).value("armed").toBool());
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        state = firewall(service);
        QVERIFY(state.value("requested").toBool()); QVERIFY(state.value("verified").toBool());
        QCOMPARE(state.value("error").toString(), QString());
    }

    // Review finding. A connection made before the block has no state in PF
    // and the gateway rule admits only new connections, so the session's TCP
    // stream would stand still until dead-peer detection. The service tells
    // the library to drop and re-open its connections right away.
    void enablingTheBlockUnderAConnectedSessionMakesItReconnectAtOnce()
    {
        int descriptors[2];
        QVERIFY(::pipe(descriptors) == 0);
        const auto closePipe = qScopeGuard([&] { ::close(descriptors[0]); ::close(descriptors[1]); });
        for (const auto fd : descriptors) QVERIFY(::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        const QString gateway = "https://vpn.example.test";
        NetworkService service(&guard, getuid(), socket, gateway);
        QVERIFY2(service.start(error), qPrintable(error));
        service.m_monitor.stop();
        // A session that is connected: its command pipe is ours to read.
        auto session = new ServiceVpnSession(&guard, {{"gateway", gateway}});
        const auto drop = qScopeGuard([&] { service.m_session = nullptr; session->endAttempt(); delete session; });
        session->beginAttempt(descriptors[1]);
        QVERIFY(guard.prepareConnection(QUrl(gateway), error));
        guard.noteSessionPeer("vpn.example.test", 443, "203.0.113.50");
        service.m_session = session; service.m_vpnState = "connected";
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        char command = 0;
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(-1));
        client.request("firewall", {{"enabled", true}, {"gateway", gateway}});
        QTRY_VERIFY(guard.isArmed());
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        QCOMPARE(firewall(service).value("error").toString(), QString());
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(1));
        QCOMPARE(command, char(OC_CMD_PAUSE));   // reconnect, not cancel
        QVERIFY(!session->m_cancelled);
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(-1));
        // The reconnect goes to the address the session was on, without DNS.
        QCOMPARE(guard.gatewayCandidate(QUrl(gateway)).address, QString("203.0.113.50"));
        QCOMPARE(firewall(service).value("gatewayPinned").toInt(), 1);
        // With the block already there nothing is interrupted again.
        QSignalSpy changes(&service, &NetworkService::changed);
        client.request("firewall", {{"enabled", true}, {"gateway", gateway}});
        QTRY_VERIFY(changes.size() >= 2); // the command started and finished
        QVERIFY(!firewall(service).value("busy").toBool());
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(-1));
        // A session that is being cancelled is not asked to reconnect.
        session->cancel();
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(1));
        QCOMPARE(command, char(OC_CMD_CANCEL));
        QVERIFY(!session->reconnect());
    }

    // Final review of 1.3.3 (C3). ON, OFF, ON clicked before the first ON
    // has finished: the run that arms the block is superseded and used to
    // return before the reconnect, and the run that follows finds the block
    // already armed. The session then stood still until dead-peer detection.
    void supersededEnableUnderAConnectedSessionStillMakesItReconnect()
    {
        int descriptors[2];
        QVERIFY(::pipe(descriptors) == 0);
        const auto closePipe = qScopeGuard([&] { ::close(descriptors[0]); ::close(descriptors[1]); });
        for (const auto fd : descriptors) QVERIFY(::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
        QTemporaryDir directory; FakePf pf; QString error;
        // The first enable waits inside pfctl until the test lets it go on.
        std::atomic<bool> hold{true}, entered{false};
        const auto release = qScopeGuard([&] { hold = false; });
        NetworkGuard guard([&](const QStringList& args, const QByteArray& input) {
            if (args == QStringList{"-E"}) { entered = true; while (hold) QThread::msleep(2); }
            return pf(args, input);
        }, directory.filePath("state.json"), directory.filePath("boot.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        const QString gateway = "https://vpn.example.test";
        NetworkService service(&guard, getuid(), socket, gateway);
        QVERIFY2(service.start(error), qPrintable(error));
        service.m_monitor.stop();
        auto session = new ServiceVpnSession(&guard, {{"gateway", gateway}});
        const auto drop = qScopeGuard([&] { service.m_session = nullptr; session->endAttempt(); delete session; });
        session->beginAttempt(descriptors[1]);
        QVERIFY(guard.prepareConnection(QUrl(gateway), error));
        guard.noteSessionPeer("vpn.example.test", 443, "203.0.113.50");
        service.m_session = session; service.m_vpnState = "connected";
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        const auto generation = service.m_generation;
        client.request("firewall", {{"enabled", true}, {"gateway", gateway}});
        QTRY_VERIFY(entered.load());
        QVERIFY(firewall(service).value("busy").toBool());
        client.request("firewall", {{"enabled", false}});
        client.request("firewall", {{"enabled", true}, {"gateway", gateway}});
        QTRY_COMPARE(service.m_generation, generation + 3); // both arrived while the first one runs
        QVERIFY(!guard.isArmed());
        hold = false;
        QTRY_VERIFY(guard.isArmed());
        QTRY_VERIFY(!firewall(service).value("busy").toBool());
        QCoreApplication::processEvents();
        QVERIFY(firewall(service).value("armed").toBool()); QVERIFY(firewall(service).value("requested").toBool());
        QCOMPARE(firewall(service).value("error").toString(), QString());
        char command = 0;
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(1));
        QCOMPARE(command, char(OC_CMD_PAUSE));
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(-1)); // once, by the run that armed the block
        QVERIFY(!session->m_cancelled);
        QCOMPARE(guard.gatewayCandidate(QUrl(gateway)).address, QString("203.0.113.50"));
    }

    // Final review of 1.3.3 (C4). The cap of four attempts in a round is
    // for addresses that use up their time limit. Four addresses that fail
    // at once (IPv6 on a network without it; on Windows the pinned list is
    // in the order the answers arrived) used to end the round, and the
    // Connect, before the IPv4 address was tried.
    void addressesThatFailAtOnceDoNotUseUpTheRound()
    {
        const auto attempt = [](ServiceVpnSession& session, bool timedOut) {
            session.beginAttempt(-1);
            session.gatewayPrepared();
            const auto address = session.m_candidate.address;
            VpnInfo vpn("attempt", new StoredServer, static_cast<VpnCallbacks*>(&session));
            vpn.loginAttempted = true;
            vpn.last_err = "Could not reach the VPN login form (TLS/network error).";
            session.endAttempt();
            return qMakePair(address, session.retryAfterFailure(vpn, timedOut));
        };
        const QUrl gateway("https://vpn.example.test:8443");
        const QStringList pin{"2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "203.0.113.10"};
        {
            QTemporaryDir directory; FakePf pf; QString error;
            int lookups = 0;
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"), {},
                [&](const QString&, const QStringList&, QString&) { ++lookups; return pin; }, {"192.0.2.53"});
            QVERIFY2(guard.armPinned(pinned(pin), error), qPrintable(error));
            ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}});
            QSignalSpy events(&session, &ServiceVpnSession::notification);
            session.m_gateway = gateway; session.m_connectTime.start();
            for (int i = 0; i != 4; ++i) {
                const auto result = attempt(session, false);
                QCOMPARE(result.first, pin.at(i));
                QVERIFY(result.second); // the next address is tried in the same Connect
            }
            QCOMPARE(lookups, 0);
            QVERIFY(eventsOf(events, "error").isEmpty());
            const auto fifth = attempt(session, false);
            QCOMPARE(fifth.first, QString("203.0.113.10"));
            QCOMPARE(eventsOf(events, "attempt").size(), 5);
            QCOMPARE(eventsOf(events, "attempt").last().value("index").toInt(), 5);
            QCOMPARE(eventsOf(events, "attempt").last().value("total").toInt(), 5); // not "5 of 4"
            // Every pinned address has been tried: one fresh lookup, the same
            // set, and the Connect ends as before.
            QVERIFY(!fifth.second);
            QCOMPARE(lookups, 1);
            QCOMPARE(eventsOf(events, "error").size(), 1);
            QCOMPARE(eventsOf(events, "error").first().value("message").toString(), QString("None of the 5 VPN gateway addresses answered."));
        }
        {
            // Addresses that take their whole time limit: four, as before.
            QTemporaryDir directory; FakePf pf; QString error;
            int lookups = 0;
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"), {},
                [&](const QString&, const QStringList&, QString&) { ++lookups; return pin; }, {"192.0.2.53"});
            QVERIFY2(guard.armPinned(pinned(pin), error), qPrintable(error));
            ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}});
            QSignalSpy events(&session, &ServiceVpnSession::notification);
            session.m_gateway = gateway; session.m_connectTime.start();
            for (int i = 0; i != 3; ++i) QVERIFY(attempt(session, true).second);
            QVERIFY(!attempt(session, true).second);
            QCOMPARE(lookups, 1);
            QCOMPARE(eventsOf(events, "attempt").last().value("total").toInt(), 4);
            QCOMPARE(eventsOf(events, "error").first().value("message").toString(), QString("None of the 4 VPN gateway addresses answered."));
        }
    }

    // D2. The address that brought the login form is the one the next
    // Connect starts with, whatever happens to the login itself.
    void theAddressThatReachedTheLoginFormIsTriedFirstNextTime()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto boot = directory.filePath("boot.json");
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
        QVERIFY(guard.armPinned(pinned({"203.0.113.10", "203.0.113.11", "203.0.113.12"}), error));
        const QUrl gateway("https://vpn.example.test:8443");
        const auto saved = [&] {
            NetworkGuard::Policy policy; bool enabled = false; QString ignored;
            NetworkGuard::readBootPolicy(boot, policy, enabled, ignored);
            return policy.addresses;
        };
        {
            ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}});
            QSignalSpy events(&session, &ServiceVpnSession::notification);
            session.m_gateway = gateway; session.m_connectTime.start();
            session.beginAttempt(-1);
            session.gatewayPrepared();
            {
                VpnInfo vpn("no answer", new StoredServer, static_cast<VpnCallbacks*>(&session));
                vpn.loginAttempted = true;
                session.endAttempt();
                QVERIFY(session.retryAfterFailure(vpn, true));
            }
            QVERIFY(session.releaseForNextAttempt());
            session.beginAttempt(-1);
            session.gatewayPrepared();
            QCOMPARE(session.m_candidate.address, QString("203.0.113.11"));
            // Meanwhile the list is reordered by someone else (a fresh lookup).
            QVERIFY(guard.demoteGatewayAddress(gateway, "203.0.113.11", error));
            QCOMPARE(saved(), (QStringList{"203.0.113.12", "203.0.113.10", "203.0.113.11"}));
            session.authFormSeen();
            QCOMPARE(saved(), (QStringList{"203.0.113.11", "203.0.113.12", "203.0.113.10"}));
            // The password was wrong, or the user closed the form: no other
            // address is tried and this one keeps its place.
            VpnInfo vpn("after the form", new StoredServer, static_cast<VpnCallbacks*>(&session));
            vpn.loginAttempted = true; vpn.authFormSeen = true; vpn.last_err = "VPN authentication did not complete.";
            session.endAttempt();
            QVERIFY(!session.retryAfterFailure(vpn, false));
            QCOMPARE(eventsOf(events, "attempt").size(), 2);
            QVERIFY(!eventsOf(events, "error").first().contains("code"));
        }
        QCOMPARE(saved(), (QStringList{"203.0.113.11", "203.0.113.12", "203.0.113.10"}));
        // A restarted service begins with it as well.
        NetworkGuard restarted(std::ref(pf), directory.filePath("state.json"), boot);
        QVERIFY2(restarted.restoreBootProtection(error), qPrintable(error));
        QCOMPARE(restarted.gatewayCandidate(gateway).address, QString("203.0.113.11"));
    }

    // Review finding. Between two attempts the firewall is put back to "no
    // tunnel". When that failed the Connect just ended: no error event, and
    // the client went to "disconnected" without a reason.
    void cleanupFailureBetweenAttemptsEndsTheConnectWithItsError()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"));
        QVERIFY(guard.armPinned(pinned({"203.0.113.10", "203.0.113.11"}), error));
        const QUrl gateway("https://vpn.example.test:8443");
        ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        session.m_gateway = gateway; session.m_connectTime.start();
        session.beginAttempt(-1);
        session.gatewayPrepared();
        const QString reason = "Could not reach the VPN login form (TLS/network error).";
        {
            VpnInfo vpn("attempt 1", new StoredServer, static_cast<VpnCallbacks*>(&session));
            vpn.loginAttempted = true; vpn.last_err = reason;
            session.endAttempt();
            QVERIFY(session.retryAfterFailure(vpn, false)); // the second address is next
        }
        QVERIFY(eventsOf(events, "error").isEmpty());
        QVERIFY(session.releaseForNextAttempt());        // the ordinary case: nothing to report
        QVERIFY(eventsOf(events, "error").isEmpty());
        pf.flushFails = true;                            // now the cleanup fails
        QVERIFY(!session.releaseForNextAttempt());
        const auto errors = eventsOf(events, "error");
        QCOMPARE(errors.size(), 1);
        QCOMPARE(errors.first().value("message").toString(), reason);
        QVERIFY(errors.first().value("detail").toString().contains("Cannot remove disallowed PF states"));
        bool firewallReported = false;
        for (const auto& event : eventsOf(events, "firewallError")) firewallReported |= !event.value("message").toString().isEmpty();
        QVERIFY(firewallReported);
        QVERIFY(guard.isArmed()); QVERIFY(pf.installed.contains("ocgui_ks_block"));
    }

    // D2 with the real library and the whole run() loop: two pinned
    // addresses, both refuse the connection. Loopback cannot be a gateway, so
    // both are this Mac's own address, once as IPv4 and once IPv4-mapped;
    // nothing listens, so nothing here accepts connections from the network.
    void twoPinnedAddressesAreTriedInTurnByTheRealSession()
    {
        QHostAddress own;
        for (const auto& address : QNetworkInterface::allAddresses())
            if (address.protocol() == QAbstractSocket::IPv4Protocol && !address.isLoopback() && !address.isLinkLocal()) { own = address; break; }
        if (own.isNull()) QSKIP("No non-loopback IPv4 address on this machine", 0);
        // A port nobody listens on: bound for a moment, never listening.
        quint16 port = 0;
        {
            const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in name{}; name.sin_family = AF_INET; name.sin_len = sizeof(name);
            name.sin_addr.s_addr = htonl(own.toIPv4Address());
            socklen_t length = sizeof(name);
            if (fd >= 0 && ::bind(fd, reinterpret_cast<sockaddr*>(&name), sizeof(name)) == 0
                && ::getsockname(fd, reinterpret_cast<sockaddr*>(&name), &length) == 0) port = ntohs(name.sin_port);
            if (fd >= 0) ::close(fd);
        }
        if (!port) QSKIP("Cannot reserve a local port", 0);
        const QString first = own.toString(), second = "::ffff:" + own.toString();
        QTemporaryDir directory; FakePf pf; QString error;
        const auto boot = directory.filePath("boot.json");
        std::atomic<int> lookups{0};
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot, {},
            [&](const QString&, const QStringList&, QString&) { ++lookups; return QStringList{first, second}; }, {"192.0.2.53"});
        QVERIFY2(guard.armPinned(pinned({first, second}, port), error), qPrintable(error));
        const QUrl gateway(QStringLiteral("https://vpn.example.test:%1").arg(port));
        ServiceVpnSession session(&guard, {{"gateway", gateway.toString()}, {"protocol", "anyconnect"}});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        QElapsedTimer timer; timer.start();
        session.start();
        QTRY_VERIFY_WITH_TIMEOUT(session.isFinished(), 30000);
        QVERIFY2(timer.elapsed() < 20000, qPrintable(QString::number(timer.elapsed())));
        const auto attempts = eventsOf(events, "attempt");
        QCOMPARE(attempts.size(), 2);
        QCOMPARE(attempts.at(0).value("index").toInt(), 1); QCOMPARE(attempts.at(0).value("total").toInt(), 2);
        QCOMPARE(attempts.at(1).value("index").toInt(), 2); QCOMPARE(attempts.at(1).value("total").toInt(), 2);
        QCOMPARE(session.m_failedAddresses, (QStringList{first, second})); // each one once, in turn
        QCOMPARE(lookups.load(), 1);                                       // then DNS once; nothing new
        const auto errors = eventsOf(events, "error");
        QCOMPARE(errors.size(), 1);
        QCOMPARE(errors.first().value("code").toString(), QString("gateway-addresses-exhausted"));
        QCOMPARE(errors.first().value("message").toString(), QString("None of the 2 VPN gateway addresses answered."));
        QVERIFY(!errors.first().value("detail").toString().isEmpty());
        QVERIFY(!session.m_cancelled);
        // Both failed: the first one is back in front, the order is saved,
        // and the block never opened.
        QCOMPARE(guard.gatewayCandidate(gateway).addresses, (QStringList{first, second}));
        NetworkGuard::Policy saved; bool enabled = false;
        QVERIFY(NetworkGuard::readBootPolicy(boot, saved, enabled, error));
        QVERIFY(enabled); QCOMPARE(saved.addresses, (QStringList{first, second}));
        QVERIFY(guard.isArmed()); QVERIFY(pf.installed.contains("ocgui_ks_block"));
        QVERIFY(!pf.installed.contains("ocgui_ks_dns")); QVERIFY(!pf.installed.contains("ocgui_ks_tunnel"));
        QVERIFY2(guard.verify(error), qPrintable(error));
    }

    // Only "auth-refused" makes the interface forget a remembered password.
    // ocserv refuses a wrong password with a bare HTTP 401, and for that the
    // library has no return value of its own: it tries HTTP authentication,
    // which is off, and fails with -EINVAL. The real library and the real
    // VpnInfo against a login form on 127.0.0.1; the test's own authority is
    // trusted through the profile's CA certificate, the way a user would.
    void aPasswordRefusedWithHttp401IsARefusalAndABrokenAnswerIsNot_data()
    {
        QTest::addColumn<int>("answer");
        QTest::addColumn<QString>("code");
        QTest::newRow("401 without a body, as ocserv refuses a password")
            << int(FakeLoginGateway::Answer::Status401) << "auth-refused";
        QTest::newRow("403") << int(FakeLoginGateway::Answer::Status403) << "auth-refused";
        QTest::newRow("500: the server broke, the password was not judged")
            << int(FakeLoginGateway::Answer::Status500) << "auth-interrupted";
        QTest::newRow("the connection is dropped after the password went out")
            << int(FakeLoginGateway::Answer::Drop) << "auth-interrupted";
    }

    void aPasswordRefusedWithHttp401IsARefusalAndABrokenAnswerIsNot()
    {
        QFETCH(int, answer);
        QFETCH(QString, code);
        FakeLoginGateway gateway(static_cast<FakeLoginGateway::Answer>(answer));
        QVERIFY2(gateway.start(), qPrintable(gateway.error()));
        const QUrl url(QStringLiteral("https://127.0.0.1:%1").arg(gateway.port()));
        auto profile = new StoredServer;
        profile->set_server_gateway(url.toString());
        profile->set_protocol_name("anyconnect");
        profile->set_proxy(false);
        profile->set_username("probeuser");
        profile->set_disable_udp(true);
        QCOMPARE(profile->set_ca_cert(gateway.authorityFile()), 0);
        SignInAnswers answers;
        VpnInfo vpn("OpenConnect service contract test", profile, static_cast<VpnCallbacks*>(&answers)); // owns the profile
        vpn.setUrl(url);
        QVERIFY2(vpn.connect() != 0, "a refused sign-in cannot connect");
        QVERIFY2(vpn.authFormSeen, qPrintable(vpn.last_err + '\n' + answers.lines.join('\n')));
        QCOMPARE(answers.secrets, 1);
        QVERIFY(gateway.passwordsReceived() >= 1);
        QVERIFY2(vpn.last_err_code == code, qPrintable(vpn.last_err_code + '\n' + answers.lines.join('\n')));
        QVERIFY(vpn.last_err.startsWith("VPN authentication did not complete."));
        QVERIFY(!vpn.last_err.contains("not-a-real-password"));
        QVERIFY(!answers.lines.join('\n').contains("not-a-real-password"));
    }

    // D5. Everything in the service log has a timestamp, whoever wrote it,
    // and the service's own lines do not depend on the stamper's thread.
    void everyLineOfTheServiceLogIsStamped()
    {
        QTemporaryDir directory;
        const auto out = directory.filePath("out.log"), err = directory.filePath("err.log");
        QProcess child;
        child.setStandardOutputFile(out); child.setStandardErrorFile(err);
        child.start(QCoreApplication::applicationFilePath(), {"--log-child", "lines"});
        QVERIFY(child.waitForFinished(20000));
        QCOMPARE(child.exitStatus(), QProcess::NormalExit); QCOMPARE(child.exitCode(), 0);
        const QRegularExpression stamped("^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d\\.\\d{3}[+-]\\d\\d:\\d\\d (.+)$");
        const auto lines = [&](const QString& path) {
            QFile file(path);
            QStringList texts;
            if (!file.open(QIODevice::ReadOnly)) return QStringList{"unreadable"};
            for (const auto& line : file.readAll().split('\n')) {
                if (line.isEmpty()) continue;
                const auto match = stamped.match(QString::fromUtf8(line));
                texts << (match.hasMatch() ? match.captured(1) : "UNSTAMPED: " + QString::fromUtf8(line));
            }
            return texts;
        };
        auto errLines = lines(err);
        QCOMPARE(errLines.value(0), QString("own line of the service"));
        errLines.sort();
        QCOMPARE(errLines, (QStringList{"child complaint", "foreign line on stderr", "no newline at the end", "own line of the service"}));
        auto outLines = lines(out);
        outLines.sort();
        QCOMPARE(outLines, (QStringList{"foreign line on stdout", "line of a child process"}));
    }

    // Review finding. What is written just before abort(), a Qt fatal or a
    // crash is still in the stamper's pipe when the process dies.
    void lastWordsBeforeAFatalSignalReachTheLog()
    {
        QTemporaryDir directory;
        const auto err = directory.filePath("err.log");
        QProcess child;
        child.setStandardOutputFile(directory.filePath("out.log")); child.setStandardErrorFile(err);
        child.start(QCoreApplication::applicationFilePath(), {"--log-child", "fatal"});
        QVERIFY(child.waitForFinished(20000));
        QCOMPARE(child.exitStatus(), QProcess::CrashExit); // the signal still ends the process
        QFile file(err); QVERIFY(file.open(QIODevice::ReadOnly));
        const auto text = file.readAll();
        QVERIFY2(text.contains("own line of the service\n"), text.constData());
        QVERIFY2(text.contains("last words before the end\n"), text.constData());
    }

    // D7. What "--boot-guard --installer" prints for the install log.
    void installerRestoreStepSaysThatTheSwitchWasLeftOff()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        const auto boot = directory.filePath("boot.json");
        auto saved = pinned({}, 443);
        QVERIFY(NetworkGuard::writeBootPolicy(boot, saved, true, error));
        {
            QString printed, complaints;
            QTextStream out(&printed), err(&complaints);
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
            QCOMPARE(restoreSavedProtection(guard, true, saved.host, out, err), 0);
            QVERIFY2(printed.startsWith("OPENCONNECT_KILLSWITCH_LEFT_OFF: "), qPrintable(printed));
            QVERIFY(printed.contains("vpn.example.test")); QVERIFY(printed.contains("Enable it again in the application."));
            QVERIFY(complaints.isEmpty());
            QVERIFY(!guard.isArmed()); QVERIFY(pf.installed.isEmpty());
        }
        // The same file at boot (no "--installer"), or with an address: armed.
        for (const bool atBoot : {true, false}) {
            QVERIFY(NetworkGuard::writeBootPolicy(boot, atBoot ? saved : pinned({"203.0.113.10"}, 443), true, error));
            QString printed, complaints;
            QTextStream out(&printed), err(&complaints);
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
            QCOMPARE(restoreSavedProtection(guard, !atBoot, saved.host, out, err), 0);
            QVERIFY2(printed.contains("Boot kill switch armed"), qPrintable(printed));
            QVERIFY(!printed.contains("LEFT_OFF"));
            QVERIFY(guard.isArmed()); QVERIFY(pf.installed.contains("ocgui_ks_block"));
            QVERIFY(guard.disable(error));
        }
        // A failure is reported on stderr with a non-zero result.
        QVERIFY(NetworkGuard::writeBootPolicy(boot, pinned({"203.0.113.10"}, 443), true, error));
        pf.loadFails = true;
        QString printed, complaints;
        QTextStream out(&printed), err(&complaints);
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
        QCOMPARE(restoreSavedProtection(guard, true, saved.host, out, err), 1);
        QVERIFY(complaints.contains("Cannot install kill switch rules")); QVERIFY(printed.isEmpty());
    }

    // The whole path with the real library: a server that accepts TCP and
    // then says nothing. Loopback cannot be a gateway, so the server listens
    // on this Mac's own address; without one the test is skipped.
    void silentGatewayRunsIntoTheAttemptLimitThenAFreshLookupAndCancelIsImmediate()
    {
        QHostAddress own;
        for (const auto& address : QNetworkInterface::allAddresses())
            if (address.protocol() == QAbstractSocket::IPv4Protocol && !address.isLoopback() && !address.isLinkLocal()) { own = address; break; }
        // With the application firewall on, macOS asks the person at the
        // screen about every program that listens on such an address.
        QProcess firewallState;
        firewallState.start("/usr/libexec/ApplicationFirewall/socketfilterfw", {"--getglobalstate"});
        const bool asked = !firewallState.waitForFinished(3000) || !firewallState.readAllStandardOutput().contains("State = 0");
        if (asked && !qEnvironmentVariableIsSet("OCGUI_TEST_LAN_LISTENER"))
            QSKIP("Application firewall is on; set OCGUI_TEST_LAN_LISTENER=1 to run this test anyway", 0);
        QTcpServer silent;
        if (own.isNull() || !silent.listen(own)) QSKIP("No non-loopback IPv4 address to listen on", 0);
        QList<QTcpSocket*> held;
        connect(&silent, &QTcpServer::newConnection, &silent, [&] {
            while (auto socket = silent.nextPendingConnection()) held << socket;
        });
        QTemporaryDir directory; FakePf pf; QString error;
        std::atomic<int> lookups{0};
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"), {},
            [&](const QString&, const QStringList&, QString&) { ++lookups; return QStringList{own.toString()}; }, {"192.0.2.53"});
        QVERIFY2(guard.armPinned(pinned({own.toString()}, silent.serverPort()), error), qPrintable(error));
        const QJsonObject profile{{"gateway", QStringLiteral("https://vpn.example.test:%1").arg(silent.serverPort())}, {"protocol", "anyconnect"}};
        {
            ServiceVpnSession session(&guard, profile);
            QSignalSpy events(&session, &ServiceVpnSession::notification);
            session.start();
            QTRY_COMPARE_WITH_TIMEOUT(eventsOf(events, "attempt").size(), 1, 10000);
            QTRY_VERIFY_WITH_TIMEOUT(!held.isEmpty(), 5000); // TCP is up, the handshake gets no answer
            QTRY_VERIFY(session.m_softDeadline);
            auto deadline = session.findChild<QTimer*>("vpnConnectDeadline"); QVERIFY(deadline);
            QElapsedTimer sinceLimit; sinceLimit.start();
            deadline->start(50); // instead of waiting the real 30 s
            QTRY_VERIFY_WITH_TIMEOUT(session.isFinished(), 15000);
            QVERIFY2(sinceLimit.elapsed() < 8000, qPrintable(QString::number(sinceLimit.elapsed())));
            QVERIFY(!session.m_cancelled);   // the limit is not a cancel...
            QCOMPARE(lookups.load(), 1);     // ...so the fresh lookup was reached
            const auto errors = eventsOf(events, "error");
            QCOMPARE(errors.size(), 1);
            // One pinned address is "every pinned address" as well: the code
            // of the contract, with what happened to the attempt as detail.
            QCOMPARE(errors.first().value("code").toString(), QString("gateway-addresses-exhausted"));
            QCOMPARE(errors.first().value("message").toString(), QString("None of the 1 VPN gateway addresses answered."));
            QVERIFY2(errors.first().value("detail").toString().contains("timed out"), qPrintable(errors.first().value("detail").toString()));
            QCOMPARE(eventsOf(events, "attempt").size(), 1); // the same single address is not tried twice
            QVERIFY(guard.isArmed()); QVERIFY(pf.installed.contains("ocgui_ks_block"));
            QVERIFY(!pf.installed.contains("ocgui_ks_dns"));
        }
        lookups = 0; qDeleteAll(held); held.clear();
        ServiceVpnSession session(&guard, profile);
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        session.start();
        QTRY_COMPARE_WITH_TIMEOUT(eventsOf(events, "attempt").size(), 1, 10000);
        QTRY_VERIFY_WITH_TIMEOUT(!held.isEmpty(), 5000);
        QElapsedTimer sinceCancel; sinceCancel.start();
        session.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(session.isFinished(), 5000);
        QVERIFY2(sinceCancel.elapsed() < 2500, qPrintable(QString::number(sinceCancel.elapsed())));
        QVERIFY(eventsOf(events, "error").isEmpty());
        QCOMPARE(lookups.load(), 0); // a cancelled Connect does not look anything up
        QCOMPARE(eventsOf(events, "attempt").size(), 1);
        QVERIFY(guard.isArmed());
        qDeleteAll(held);
    }
};

int main(int argc, char** argv)
{
    if (argc == 3 && !qstrcmp(argv[1], "--log-child")) return logChild(argc, argv);
    QApplication app(argc, argv);
    ServiceContractTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "ServiceContractTest.moc"
