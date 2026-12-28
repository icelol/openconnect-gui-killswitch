// SPDX-License-Identifier: GPL-2.0-or-later
// The 1.3.3 additions to what the root service tells its clients, and the way
// a session moves through pinned gateway addresses. PF exists only in memory
// (FakePf); the only sockets are local ones opened by these tests.
#include "FakeLoginGateway.h"
#include "FakePf.h"
#include "LogShip.h"
#include "MacBootGuard.h"
#include "NetworkClient.h"
#include "NetworkGuard.h"
#include "NetworkService.h"
#include "ServiceLog.h"
#include "server_storage.h"
#include "vpninfo.h"
#include <QNetworkInterface>
#include <QProcess>
#include <QSettings>
#include <QSignalSpy>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QtConcurrent/QtConcurrentRun>
#include <QtTest>
#include <arpa/inet.h>
#include <bsm/audit.h>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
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

// A caller of a test is at its desktop wherever the tests themselves run.
ServiceUsers::Seat desktop(int, quint32&) { return ServiceUsers::Seat::Desktop; }

// What the service says in its log meanwhile; in a test that is stderr.
class LogHeard {
public:
    LogHeard() : m_saved(::dup(2))
    {
        std::fflush(stderr);
        if (m_file.open()) ::dup2(m_file.handle(), 2);
    }
    ~LogHeard() { text(); }
    QByteArray text()
    {
        if (m_saved >= 0) {
            std::fflush(stderr);
            ::dup2(m_saved, 2); ::close(m_saved); m_saved = -1;
            QFile written(m_file.fileName());
            if (written.open(QIODevice::ReadOnly)) m_text = written.readAll();
        }
        return m_text;
    }
private:
    QTemporaryFile m_file;
    int m_saved;
    QByteArray m_text;
};

// The other half of the log tests below: this program started again as a
// stand-in for the service, with its stdout and stderr in files.
int logChild(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    const QByteArray scenario(argv[2]);
    // "script" names the file its stdout is, as the service knows the one of launchd.
    ServiceLogStamper stamper(argc > 3 ? QString::fromLocal8Bit(argv[3]) : QString(), argc > 3 ? 20000 : 0);
    networkServiceLog("own line of the service");
    if (scenario == "script") {
        // What a network script prints at every connection, for months.
        for (int line = 0; line < 3000; ++line) std::printf("%d add net 10.20.0.0: gateway 192.0.2.1\n", line);
        std::fflush(stdout);
        QProcess child;
        child.setProcessChannelMode(QProcess::ForwardedChannels);
        child.start("/bin/sh", {"-c", "i=3000; while [ $i -lt 6000 ]; do echo \"$i add net 10.20.0.0: gateway 192.0.2.1\"; i=$((i+1)); done"});
        child.waitForFinished(20000);
        return 0;
    }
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

    // The end of the log for a client that may give commands anyway. Which
    // files are read is not up to it.
    void theServiceGivesItsLogInParts()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QCOMPARE(service.m_serviceLog.m_files, ServiceLogReader::systemFiles());
        // What the service writes now comes last, and before it the file it wrote until that one was begun.
        QCOMPARE(service.m_serviceLog.m_files.last(), networkServiceLogFile());
        QCOMPARE(service.m_serviceLog.m_files.value(service.m_serviceLog.m_files.size() - 2), ServiceLog::previous(networkServiceLogFile()));
        QCOMPARE(service.m_serviceLog.m_owner, 0u);
        QVERIFY2(service.start(error), qPrintable(error));
        const auto file = directory.filePath("service.log");
        QByteArray written;
        for (int index = 0; written.size() < 200000; ++index) written += "\"line\" " + QByteArray::number(index) + '\n';
        QFile log(file); QVERIFY(log.open(QIODevice::WriteOnly) && log.write(written) == written.size()); log.close();
        service.m_serviceLog.m_files = {file}; service.m_serviceLog.m_owner = getuid();
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        QSignalSpy lost(&client, &NetworkClient::unavailable);
        const auto ask = [&](const QJsonObject& params, QString& refused) {
            QJsonObject answer; bool done = false;
            client.request("service-log", params, [&](const QJsonObject& result, const QString& why) { answer = result; refused = why; done = true; });
            return QTest::qWaitFor([&] { return done; }) ? answer : QJsonObject();
        };
        QByteArray text; double from = 0; int parts = 0; bool end = false;
        while (!end && ++parts < 50) {
            QString refused;
            const auto answer = ask({{"from", from}}, refused);
            QCOMPARE(refused, QString());
            text += answer.value("text").toString().toUtf8(); from = answer.value("next").toDouble(); end = answer.value("end").toBool();
        }
        QCOMPARE(text, "=== service.log ===\n" + written);
        QVERIFY(parts > 4);
        for (const auto& params : {QJsonObject{{"from", 0}, {"path", "/etc/master.passwd"}}, QJsonObject{{"from", -1}}, QJsonObject{}}) {
            QString refused;
            QVERIFY(ask(params, refused).isEmpty());
            QCOMPARE(refused, QString("Unsupported service-log parameter"));
        }
        QVERIFY(lost.isEmpty()); // no message was too large
        // A client that leaves in the middle keeps nothing here.
        QString refused; ask({{"from", 0}}, refused);
        QCOMPARE(service.m_serviceLog.m_reading.size(), 1);
        service.m_clients.first()->abort();
        QTRY_COMPARE(service.m_serviceLog.m_reading.size(), 0);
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

    // The log of the service for a server of the company names every Connect.
    // A real one, to a port where nobody listens: it is one line that waits in
    // the file of the service for the next upload, without a word of the error.
    void aConnectThatFailsWaitsForTheNextUploadOfTheLog()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        QVERIFY(QDir(directory.path()).mkpath("state"));
        {
            QFile policy(directory.filePath("office.json"));
            QVERIFY(policy.open(QIODevice::WriteOnly));
            policy.write("{\"schema\":1,\"version\":1,\"dns\":[\"10.20.0.2\"],\"records\":[\"office.example.com TXT here\"],"
                         "\"logs\":{\"url\":\"https://logs.example.com/upload\"}}");
        }
        quint16 port = 0;
        {
            const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in name{}; name.sin_family = AF_INET; name.sin_len = sizeof(name);
            name.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            socklen_t length = sizeof(name);
            if (fd >= 0 && ::bind(fd, reinterpret_cast<sockaddr*>(&name), sizeof(name)) == 0
                && ::getsockname(fd, reinterpret_cast<sockaddr*>(&name), &length) == 0) port = ntohs(name.sin_port);
            if (fd >= 0) ::close(fd);
        }
        QVERIFY(port);
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock"), kept = directory.filePath("state/log-upload.json");
        NetworkService service(&guard, ServiceUsers::everybody(), socket);
        service.m_atScreen = [] { return getuid(); };
        service.m_seat = desktop;
        OfficeMode::Environment computer;
        computer.links = [](const QString&, bool) { return QList<Office::Link>(); };
        computer.check = [](const Office::Link&, const QList<Office::CheckServer>&, const Office::Proofs&, const std::atomic<bool>*) { return Office::CheckResult(); };
        computer.now = [] { return Office::Moment{1000, 1766646000}; };
        service.setOffice(std::make_unique<OfficeMode>(directory.filePath("office.json"), directory.filePath("state"), computer));
        service.setLogUpload(kept);
        QVERIFY2(service.start(error), qPrintable(error)); service.m_monitor.stop();
        QCOMPARE(service.status().value("logs").toObject().value("server").toString(), QString("logs.example.com"));
        QVERIFY(!QFile::exists(kept)); // nothing to remember yet

        NetworkClient client(nullptr, socket, getuid());
        QSignalSpy events(&client, &NetworkClient::notification);
        client.start();
        QTRY_VERIFY(client.available());
        client.request("connect", {{"gateway", QStringLiteral("https://127.0.0.1:%1").arg(port)}, {"protocol", "anyconnect"}});
        QTRY_VERIFY_WITH_TIMEOUT(!eventsOf(events, "error").isEmpty(), 40000);
        QTRY_VERIFY_WITH_TIMEOUT(!service.m_session && service.m_vpnState == "disconnected", 40000);
        QFile file(kept);
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto text = file.readAll();
        const auto state = LogShip::State::parse(text);
        QCOMPARE(state.sessions.size(), 1);
        const auto record = state.sessions.first().toObject();
        QCOMPARE(record.value("gateway").toString(), QString("127.0.0.1"));
        QVERIFY2(!record.value("end").toString().isEmpty() && !record.contains("connected") && !record.value("started").toString().isEmpty(), text.constData());
        QVERIFY(!text.contains(eventsOf(events, "error").first().value("message").toString().toUtf8()));
        QCOMPARE(state.tried, 0); // nothing was sent: there was no tunnel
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

    // 1.7. Everyone at the computer controls the service: whoever has the screen.
    void theServiceListensToWhoeverHasTheScreen()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, ServiceUsers::everybody("4294967"), socket); // installed by somebody else
        uint screen = getuid();
        service.m_atScreen = [&screen] { return screen; };
        service.m_seat = desktop;
        QVERIFY2(service.start(error), qPrintable(error)); service.m_monitor.stop();
        struct stat info{};
        QCOMPARE(::lstat(qPrintable(socket), &info), 0);
        QCOMPARE(info.st_mode & 0777, mode_t(0666)); QCOMPARE(info.st_uid, geteuid());
        NetworkClient client(nullptr, socket, getuid());
        QSignalSpy statuses(&client, &NetworkClient::statusChanged);
        client.start(); QTRY_VERIFY(!statuses.isEmpty());
        QCOMPARE(service.m_clients.size(), 1);

        // Somebody else takes the screen: the VPN goes on, the control has gone with the screen.
        service.m_session = new ServiceVpnSession(&guard, {}, &service);
        service.m_vpnState = "connected"; service.m_vpnAccount = QString::number(getuid());
        screen = getuid() + 1;
        QString refused;
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10"}},
            [&](const QJsonObject&, const QString& reason) { refused = reason; });
        QTRY_VERIFY(!refused.isEmpty());
        QVERIFY(service.m_clients.isEmpty());
        QVERIFY(!guard.isRequested()); QVERIFY(!service.m_busy); QVERIFY(pf.installed.isEmpty());
        QCOMPARE(service.m_vpnState, QString("connected")); QVERIFY(!service.m_session->m_cancelled);
        statuses.clear();
        QTest::qWait(2500); // the window knocks every second, and hears nothing
        QVERIFY(statuses.isEmpty()); QVERIFY(service.m_clients.isEmpty());
        // Nobody has the screen: neither has anybody the control.
        screen = 0; QTest::qWait(1200);
        QVERIFY(statuses.isEmpty());

        // Back at the screen the window finds the VPN it has left.
        screen = getuid();
        QTRY_VERIFY_WITH_TIMEOUT(!statuses.isEmpty(), 5000);
        const auto vpn = statuses.last().first().toJsonObject().value("vpn").toObject();
        QCOMPARE(vpn.value("state").toString(), QString("connected")); QVERIFY(!vpn.contains("other"));
    }

    // Whatever the command: asked for by an account that has lost the screen
    // it is not carried out, and there is not even an answer.
    void noCommandIsForAnAccountWithoutTheScreen()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, ServiceUsers::everybody(), socket);
        uint screen = getuid();
        service.m_atScreen = [&screen] { return screen; };
        service.m_seat = desktop;
        QVERIFY2(service.start(error), qPrintable(error)); service.m_monitor.stop();
        service.m_serviceLog.m_files.clear(); // the real ones are none of its business
        const QHash<QString, QJsonObject> commands{{"status", {}}, {"diagnostics", {}}, {"service-log", {{"from", 0}}}, {"firewall", {{"enabled", true}}},
            {"office", {{"mode", "never"}}}, {"open", {{"minutes", 15}, {"reason", "portal"}}}, {"close", {}}, {"office-journal", {}},
            {"local-network", {{"here", true}, {"network", ""}}}, {"connect", {{"gateway", "https://127.0.0.1"}}}, {"disconnect", {}}, {"auth", {{"challenge", "1"}, {"accepted", true}}}};
        for (auto command = commands.begin(); command != commands.end(); ++command) {
            const auto message = QJsonDocument(QJsonObject{{"id", 1}, {"method", command.key()}, {"params", command.value()}}).toJson(QJsonDocument::Compact) + '\n';
            for (const bool here : {true, false}) {
                if (here && command.key() == "connect") continue; // it would begin a real one
                screen = getuid();
                QLocalSocket peer; peer.connectToServer(socket);
                QTRY_VERIFY(peer.canReadLine());
                peer.readAll(); // the state, which comes first
                if (!here) screen = getuid() + 1;
                peer.write(message);
                if (here) {
                    QByteArray heard;
                    QTRY_VERIFY2((heard += peer.readAll()).contains("\"id\":1"), qPrintable(command.key()));
                    continue;
                }
                QTRY_VERIFY2(peer.state() == QLocalSocket::UnconnectedState, qPrintable(command.key()));
                QVERIFY2(peer.readAll().isEmpty(), qPrintable(command.key()));
                QVERIFY(service.m_clients.isEmpty() && service.m_pendingProfile.isEmpty());
            }
            QTRY_VERIFY(!service.m_busy && !service.m_diagnostics.isRunning());
        }
    }

    // The account at the screen is listened to from its desktop only. Signed in
    // over SSH under the same name, or started by the system as a job of that
    // account, a program gets no answer and its command is not carried out.
    void theAccountAtTheScreenIsListenedToFromItsDesktopOnly()
    {
        using Seat = ServiceUsers::Seat;
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, ServiceUsers::everybody(), socket);
        service.m_atScreen = [] { return getuid(); };
        Seat seat = Seat::Elsewhere;
        int asked = 0;
        service.m_seat = [&](int, quint32& bits) { ++asked; bits = 0x1020; return seat; };
        QVERIFY2(service.start(error), qPrintable(error)); service.m_monitor.stop();
        LogHeard log;
        const auto message = [](const QString& method, const QJsonObject& params) {
            return QJsonDocument(QJsonObject{{"id", 1}, {"method", method}, {"params", params}}).toJson(QJsonDocument::Compact) + '\n';
        };
        // Gone: the caller hung up, or let a program that has ended speak for it,
        // before the system could be asked where it runs.
        for (const auto where : {Seat::Elsewhere, Seat::Gone}) {
            seat = where;
            QLocalSocket peer; peer.connectToServer(socket);
            QVERIFY(peer.waitForConnected(5000));
            peer.write(message("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10"}}));
            QTRY_COMPARE(peer.state(), QLocalSocket::UnconnectedState);
            QVERIFY(peer.readAll().isEmpty()); // not even the state
            QVERIFY(service.m_clients.isEmpty());
            QVERIFY(!guard.isRequested()); QVERIFY(!service.m_busy); QVERIFY(pf.installed.isEmpty());
        }
        {
            seat = Seat::Elsewhere;
            NetworkClient window(nullptr, socket, getuid());
            QSignalSpy statuses(&window, &NetworkClient::statusChanged);
            window.start(); QTest::qWait(2500); // it knocks every second
            QVERIFY(statuses.isEmpty()); QVERIFY(service.m_clients.isEmpty());
            QVERIFY(asked >= 3);
        }
        // Support reads in the log why, once however often it knocks.
        const auto said = log.text();
        QCOMPARE(said.count("it does not run at the desktop (session bits 0x1020)"), 1);
        QCOMPARE(said.count("it has gone before the system said where it runs"), 1);
        QCOMPARE(said.count("is not listened to"), 2);

        // From the desktop. The system is asked once for a connection: a program
        // stays in the session it was started in.
        seat = Seat::Desktop; asked = 0;
        QLocalSocket peer; peer.connectToServer(socket);
        QTRY_VERIFY(peer.canReadLine());
        peer.readAll(); // the state, which comes first
        seat = Seat::Elsewhere;
        for (int round = 0; round < 3; ++round) {
            peer.write(message("status", {}));
            QByteArray heard;
            QTRY_VERIFY((heard += peer.readAll()).contains("\"id\":1"));
        }
        QCOMPARE(asked, 1);
        // The screen is asked about every time, as before.
        service.m_atScreen = [] { return getuid() + 1; };
        peer.write(message("status", {}));
        QTRY_COMPARE(peer.state(), QLocalSocket::UnconnectedState);
        QVERIFY(peer.readAll().isEmpty());
    }

    // A macOS that does not say where a program runs: the account at the screen
    // decides alone, as it did before, and the log says so. Once, not for every
    // knock of a window.
    void withoutAnAnswerAboutTheSessionTheAccountDecides()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, ServiceUsers::everybody(), socket);
        service.m_atScreen = [] { return getuid(); };
        service.m_seat = [](int, quint32&) { return ServiceUsers::Seat::Untold; };
        QVERIFY2(service.start(error), qPrintable(error)); service.m_monitor.stop();
        LogHeard log;
        for (int round = 0; round < 3; ++round) {
            NetworkClient window(nullptr, socket, getuid());
            window.start(); QTRY_VERIFY(window.available());
            bool answered = false;
            window.request("firewall", {{"enabled", false}}, [&](const QJsonObject&, const QString& reason) { answered = reason.isEmpty(); });
            QTRY_VERIFY(answered);
        }
        const auto heard = log.text();
        QCOMPARE(heard.count("does not say in which login session"), 1);
    }

    // Nothing made up: the system says who has the screen and where this test
    // runs, and the service listens to a window of the test at its desktop.
    void aProgramAtTheDesktopIsListenedTo()
    {
        auditinfo_addr_t mine{};
        QCOMPARE(::getaudit_addr(&mine, sizeof mine), 0);
        if (getuid() < ServiceUsers::firstPerson || ServiceUsers::atScreen() != getuid()
            || ServiceUsers::seat(quint32(mine.ai_flags)) != ServiceUsers::Seat::Desktop)
            QSKIP("This test does not run at the desktop of the account at the screen", 0);
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, ServiceUsers::everybody(), socket);
        QVERIFY2(service.start(error), qPrintable(error)); service.m_monitor.stop();
        NetworkClient window(nullptr, socket, getuid());
        QSignalSpy statuses(&window, &NetworkClient::statusChanged);
        window.start(); QTRY_VERIFY(!statuses.isEmpty());
        QCOMPARE(service.m_clients.size(), 1);
        const auto seat = service.m_clients.first()->property("seat");
        QVERIFY(seat.isValid());
        QCOMPARE(seat.toInt(), int(ServiceUsers::Seat::Desktop));
        QCOMPARE(service.m_seatsSaid, 0);
    }

    void withOneAccountTheScreenDoesNotMatter()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        bool asked = false;
        service.m_atScreen = [&asked] { asked = true; return 0u; };
        service.m_seat = [&asked](int, quint32&) { asked = true; return ServiceUsers::Seat::Elsewhere; };
        QVERIFY2(service.start(error), qPrintable(error)); service.m_monitor.stop();
        struct stat info{};
        QCOMPARE(::lstat(qPrintable(socket), &info), 0);
        QCOMPARE(info.st_mode & 0777, mode_t(0600)); QCOMPARE(info.st_uid, getuid());
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        bool answered = false;
        client.request("firewall", {{"enabled", false}}, [&](const QJsonObject&, const QString& reason) { answered = reason.isEmpty(); });
        QTRY_VERIFY(answered);
        QVERIFY(!asked);
        // Another account is refused there, whoever has the screen.
        QTemporaryDir elsewhere; FakePf other;
        NetworkGuard second(std::ref(other), elsewhere.filePath("state.json")); second.requestEnabled(false);
        NetworkService foreign(&second, getuid(), elsewhere.filePath("control.sock"));
        QVERIFY2(foreign.start(error), qPrintable(error)); foreign.m_monitor.stop();
        foreign.m_users = ServiceUsers(getuid() + 1);
        NetworkClient stranger(nullptr, elsewhere.filePath("control.sock"), getuid());
        QSignalSpy statuses(&stranger, &NetworkClient::statusChanged);
        stranger.start(); QTest::qWait(300);
        QVERIFY(statuses.isEmpty()); QVERIFY(foreign.m_clients.isEmpty());
        // As a rule the file is closed to it already, and the window says why.
        QCOMPARE(::chmod(qPrintable(elsewhere.filePath("control.sock")), 0), 0);
        NetworkClient closed(nullptr, elsewhere.filePath("control.sock"), getuid());
        QSignalSpy reasons(&closed, &NetworkClient::unavailable);
        closed.start(); QTRY_VERIFY(!reasons.isEmpty());
        QVERIFY2(reasons.first().first().toString().contains("из другой учётной записи"), qPrintable(reasons.first().first().toString()));
        NetworkClient missing(nullptr, elsewhere.filePath("missing.sock"), getuid());
        QSignalSpy others(&missing, &NetworkClient::unavailable);
        missing.start(); QTRY_VERIFY(!others.isEmpty());
        QVERIFY(others.first().first().toString().startsWith("Системная служба недоступна"));
    }

    // The VPN belongs to the account that connected it. Others see that there is
    // one and may end it; its questions are not for them.
    void theVpnBelongsToTheAccountThatConnectedIt()
    {
        QTemporaryDir directory; FakePf pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, ServiceUsers::everybody(), socket);
        service.m_atScreen = [] { return getuid(); };
        service.m_seat = desktop;
        QVERIFY2(service.start(error), qPrintable(error)); service.m_monitor.stop();
        service.m_busy = true; // the Connect waits, no real one is made
        struct Window {
            NetworkClient client;
            QSignalSpy events, statuses;
            explicit Window(const QString& path) : client(nullptr, path, getuid()),
                events(&client, &NetworkClient::notification), statuses(&client, &NetworkClient::statusChanged) { client.start(); }
            QJsonObject vpn() const { return statuses.isEmpty() ? QJsonObject() : statuses.last().first().toJsonObject().value("vpn").toObject(); }
        };
        Window neighbour(socket);
        QTRY_VERIFY(!neighbour.statuses.isEmpty());
        // One test has one account. That of an administrator is let in next to
        // it, as two people are who are signed in to one Windows computer.
        service.m_clients.first()->setProperty("account", "0");
        auto owner = std::make_unique<Window>(socket);
        QTRY_VERIFY(!owner->statuses.isEmpty());
        owner->client.request("connect", {{"gateway", "https://127.0.0.1"}, {"protocol", "anyconnect"}});
        QTRY_COMPARE(owner->vpn().value("state").toString(), QString("connecting"));
        QCOMPARE(service.m_vpnAccount, QString::number(getuid()));
        QVERIFY(!owner->vpn().contains("other"));
        QTRY_VERIFY(neighbour.vpn().value("other").toBool());
        // Asked for, the state says the same.
        QJsonObject asked;
        neighbour.client.request("status", {}, [&](const QJsonObject& state, const QString&) { asked = state; });
        QTRY_VERIFY(!asked.isEmpty());
        QVERIFY(asked.value("vpn").toObject().value("other").toBool());
        QString taken;
        neighbour.client.request("connect", {{"gateway", "https://127.0.0.2"}, {"protocol", "anyconnect"}},
            [&](const QJsonObject&, const QString& reason) { taken = reason; });
        QTRY_COMPARE(taken, QString("VPN session is already running"));
        QCOMPARE(service.m_vpnAccount, QString::number(getuid()));

        // A question goes to the window that connects, and only that one answers.
        service.m_pendingProfile = {};
        service.m_session = new ServiceVpnSession(&guard, {}, &service);
        connect(service.m_session, &ServiceVpnSession::notification, &service, &NetworkService::sessionEvent);
        auto question = QtConcurrent::run([session = service.m_session] {
            QString answer;
            return session->input("Test", "Password:", {}, true, {}, {}, answer) ? answer : QString();
        });
        QTRY_COMPARE(eventsOf(owner->events, "auth").size(), 1);
        const auto challenge = eventsOf(owner->events, "auth").first().value("challenge");
        QString foreign;
        neighbour.client.request("auth", {{"challenge", challenge}, {"accepted", true}, {"answer", "of somebody else"}},
            [&](const QJsonObject&, const QString& reason) { foreign = reason; });
        QTRY_COMPARE(foreign, QString("No matching authentication challenge"));
        QVERIFY(service.m_session->awaitingInput());
        QVERIFY(eventsOf(neighbour.events, "auth").isEmpty());
        owner->client.request("auth", {{"challenge", challenge}, {"accepted", true}, {"answer", "of the owner"}});
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), QString("of the owner"));

        // The person closes the window and the VPN stays. Its next question is
        // for another window of the same account, not for whoever is there.
        service.m_vpnState = "connected";
        owner.reset();
        QTRY_COMPARE(service.m_clients.size(), 1);
        const QJsonObject next{{"event", "auth"}, {"challenge", "2"}, {"title", "Test"}, {"label", "Code:"}, {"secret", true}};
        service.m_session->m_beside = true; // a tunnel waits, and goes on without the answer
        service.sessionEvent(next);
        QVERIFY(!service.m_owner); QVERIFY(!service.m_session->m_cancelled);
        Window again(socket);
        QTRY_VERIFY(!again.statuses.isEmpty());
        QCOMPARE(again.vpn().value("state").toString(), QString("connected")); QVERIFY(!again.vpn().contains("other"));
        service.sessionEvent(next);
        QTRY_COMPARE(eventsOf(again.events, "auth").size(), 1);
        QVERIFY(eventsOf(neighbour.events, "auth").isEmpty());

        // The other person ends it. The window of the owner learns that it was a person.
        neighbour.client.request("disconnect");
        QTRY_COMPARE(eventsOf(again.events, "ended").size(), 1);
        QVERIFY(service.m_session->m_cancelled); QCOMPARE(service.m_vpnState, QString("disconnecting"));
        QVERIFY(eventsOf(neighbour.events, "ended").isEmpty());
        // Ended by its owner it is no news to anybody.
        again.client.request("disconnect");
        bool done = false;
        again.client.request("status", {}, [&](const QJsonObject&, const QString&) { done = true; });
        QTRY_VERIFY(done);
        QCOMPARE(eventsOf(again.events, "ended").size(), 1);
        // Nothing of it stays once it is over.
        delete service.m_session; service.m_session = nullptr;
        service.m_vpnState = "disconnected"; service.broadcast();
        QTRY_COMPARE(neighbour.vpn().value("state").toString(), QString("disconnected"));
        QVERIFY(!neighbour.vpn().contains("other"));
        service.m_busy = false;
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

    // The file launchd opens for what the network script prints is never
    // given back: the service keeps the end of it, in place.
    void whatTheNetworkScriptPrintsDoesNotGrowWithoutEnd_data()
    {
        QTest::addColumn<bool>("atTheEnd");
        QTest::newRow("opened for writing at its end, as launchd does") << true;
        QTest::newRow("opened for writing where it stands") << false;
    }
    void whatTheNetworkScriptPrintsDoesNotGrowWithoutEnd()
    {
        QFETCH(bool, atTheEnd);
        QTemporaryDir directory;
        const auto out = directory.filePath("out.log"), err = directory.filePath("err.log");
        QProcess child;
        child.setStandardOutputFile(out, atTheEnd ? QIODevice::Append : QIODevice::Truncate); child.setStandardErrorFile(err);
        child.start(QCoreApplication::applicationFilePath(), {"--log-child", "script", out});
        QVERIFY(child.waitForFinished(60000));
        QCOMPARE(child.exitStatus(), QProcess::NormalExit); QCOMPARE(child.exitCode(), 0);
        QFile file(out); QVERIFY(file.open(QIODevice::ReadOnly));
        const auto text = file.readAll();
        QVERIFY2(text.size() > 9000 && text.size() <= 20000, qPrintable(QString::number(text.size())));
        QVERIFY(text.endsWith('\n') && !text.contains('\0'));
        const QRegularExpression stamped("^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d\\.\\d{3}[+-]\\d\\d:\\d\\d (\\d+) add net 10\\.20\\.0\\.0: gateway 192\\.0\\.2\\.1$");
        int expected = -1;
        for (const auto& line : text.chopped(1).split('\n')) {
            const auto match = stamped.match(QString::fromUtf8(line));
            QVERIFY2(match.hasMatch(), line.constData()); // whole lines, the first one too
            const int number = match.captured(1).toInt();
            QVERIFY2(expected < 0 || number == expected, line.constData());
            expected = number + 1;
        }
        QCOMPARE(expected, 6000); // the newest stay
        QCOMPARE(QDir(directory.path()).entryList(QDir::Files | QDir::Hidden), (QStringList{"err.log", "out.log"}));
        QFile errors(err); QVERIFY(errors.open(QIODevice::ReadOnly));
        QVERIFY(errors.readAll().endsWith(" own line of the service\n"));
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
    if (argc >= 3 && !qstrcmp(argv[1], "--log-child")) return logChild(argc, argv);
    QApplication app(argc, argv);
    ServiceContractTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "ServiceContractTest.moc"
