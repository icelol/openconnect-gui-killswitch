// SPDX-License-Identifier: GPL-2.0-or-later
// One address with two kinds of VPN: what the network service does with
// "automatic", with IKEv2 alone and with OpenConnect alone. The engine and the
// VPN library are the real ones; the engine has no tunnel (platform_none.c),
// the firewall is in memory, and both servers listen on this computer.
#include "FakeLoginGateway.h"
#include "FakePf.h"
#include "Ikev2Session.h"
#include "NetworkClient.h"
#include "NetworkGuard.h"
#include "NetworkService.h"
#include <QJsonArray>
#include <QLocalSocket>
#include <QProcess>
#include <QRandomGenerator>
#include <QSettings>
#include <QTemporaryDir>
#include <QUdpSocket>
#include <QtTest>
#include <csignal>

extern "C" {
#include <openconnect.h>
}

namespace {
const QString user = "user-7f3k", password = "correct horse";

// Two neighbouring free ports, as 500 and 4500 are for a real gateway.
quint16 freePorts()
{
    for (;;) {
        const auto port = quint16(QRandomGenerator::global()->bounded(20000, 39990));
        QUdpSocket first, second;
        if (first.bind(QHostAddress::LocalHost, port) && second.bind(QHostAddress::LocalHost, port + 1)) return port;
    }
}

struct IkeGateway {
    QProcess process;
    quint16 port = freePorts();
    IkeGateway(const QString& certificate, const QString& key, const QStringList& more = {})
    {
        process.setStandardErrorFile(QProcess::nullDevice());
        // Or it would hold the other server of this address open.
        process.setUnixProcessParameters(QProcess::UnixProcessFlag::CloseFileDescriptors);
        process.setProgram(IKEV2_GATEWAY);
        process.setArguments(QStringList{"--port", QString::number(port), "--cert", certificate, "--key", key, "--user", user,
            "--password", password, "--networks", "192.0.2.0/24,198.51.100.0/25", "--dns", "192.0.2.53", "--echo", "yes"} + more);
        comeBack();
    }
    ~IkeGateway() { fallSilent(); }
    bool ready() const { return process.state() == QProcess::Running; }
    void say(const QByteArray& command) { process.write(command + '\n'); }
    // Ended and started again, not stopped for a while: on macOS Qt loses sight
    // of a stopped process as soon as another one ends.
    void fallSilent() { process.kill(); process.waitForFinished(); }
    void comeBack() { process.start(); process.waitForReadyRead(10000); }
};

QStringList enginesRunning()
{
    QProcess look;
    look.start("/usr/bin/pgrep", {"-P", QString::number(QCoreApplication::applicationPid()), "-f", "ocgui-ikev2-dry"});
    look.waitForFinished();
    return QString::fromLatin1(look.readAllStandardOutput()).split('\n', Qt::SkipEmptyParts);
}

// The service and what a window does with it.
struct Computer {
    QTemporaryDir directory;
    FakePf pf;
    NetworkGuard guard;
    NetworkService service;
    NetworkClient client;
    QList<QJsonObject> questions, errors, events;
    QStringList phases, ways;

    Computer()
        : guard(std::ref(pf), directory.filePath("state.json"), directory.filePath("boot.json"))
        , service((guard.requestEnabled(false), &guard), getuid(), directory.filePath("control.sock"))
        , client(nullptr, directory.filePath("control.sock"), getuid())
    {
        QString error;
        if (!service.start(error)) qFatal("%s", qPrintable(error));
        QObject::connect(&client, &NetworkClient::notification, &client, [this](const QJsonObject& event) {
            events << event;
            const auto kind = event.value("event").toString();
            if (kind == "auth") questions << event;
            if (kind == "error") errors << event;
        });
        QObject::connect(&client, &NetworkClient::statusChanged, &client, [this](const QJsonObject& status) {
            const auto phase = status.value("vpn").toObject().value("phase").toString();
            if (!phase.isEmpty() && (phases.isEmpty() || phases.last() != phase)) phases << phase;
            const auto way = status.value("vpn").toObject().value("way").toObject().value("type").toString();
            if (!way.isEmpty() && (ways.isEmpty() || ways.last() != way)) ways << way;
        });
        client.start();
    }
    QJsonObject vpn() const { return service.status().value("vpn").toObject(); }
    QJsonObject way() const { return vpn().value("way").toObject(); }
    QString state() const { return vpn().value("state").toString(); }
    void connectTo(quint16 port, const QString& protocol, const QString& name = user, const QJsonObject& options = {})
    {
        questions.clear(); errors.clear(); events.clear(); phases.clear(); ways.clear();
        QJsonObject request{{"gateway", QStringLiteral("https://localhost:%1").arg(port)}, {"protocol", protocol}, {"username", name}};
        if (!options.isEmpty()) request.insert("options", options);
        client.request("connect", request, [this](const QJsonObject&, const QString& error) {
            if (!error.isEmpty()) errors << QJsonObject{{"refused", error}};
        });
    }
    void answer(const QString& text, bool accepted = true)
    {
        client.request("auth", {{"challenge", questions.last().value("challenge")}, {"accepted", accepted}, {"answer", text}});
    }
};
}

class Ikev2ServiceTest : public QObject {
    Q_OBJECT
    QTemporaryDir m_directory;
    std::unique_ptr<FakeLoginGateway> m_web; // the OpenConnect side of the address
    QString m_certificate, m_key;

    void use(quint16 ikePort, const QStringList& more = {}, int patienceMs = 0)
    {
        Ikev2Session::useForTests(IKEV2_ENGINE, {}, QStringList{QStringLiteral("port %1").arg(ikePort)} + more, patienceMs);
    }

    // Without anything to do: a file the system does not take for a program.
    QString deafEngine(const QByteArray& does = "exec /bin/sleep 600")
    {
        const auto deaf = m_directory.filePath("deaf-engine");
        QFile script(deaf);
        if (script.open(QIODevice::WriteOnly))
            script.write(does.isEmpty() ? QByteArray("#!/nonexistent/shell\n") : "#!/bin/sh\n[ \"$1\" = --clean ] && exit 0\n" + does + " # ocgui-ikev2-dry\n");
        script.close();
        QFile::setPermissions(deaf, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        return deaf;
    }
    void lose(Computer& computer, IkeGateway& ike, quint16 port, const QString& protocol = "auto");
    void comesBack(Computer& computer, IkeGateway& ike);

private slots:
    void initTestCase()
    {
        QCoreApplication::setApplicationName("OpenConnect IKEv2 service test");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, m_directory.path());
        openconnect_init_ssl();
        ServiceVpnSession::s_networkForTests = "home";
    }
    void init()
    {
        m_web = std::make_unique<FakeLoginGateway>(FakeLoginGateway::Answer::Status401);
        QVERIFY2(m_web->start(), qPrintable(m_web->error()));
        m_certificate = m_directory.filePath("gateway.pem"); m_key = m_directory.filePath("gateway.key");
        QVERIFY(m_web->writeCertificate(m_certificate, m_key));
        // Both ways trust what is delivered with the application.
        const auto resources = QCoreApplication::applicationDirPath() + "/../Resources";
        QVERIFY(QDir().mkpath(resources));
        QFile::remove(resources + "/ca-bundle.crt");
        QVERIFY(QFile::copy(m_web->authorityFile(), resources + "/ca-bundle.crt"));
    }
    void cleanup()
    {
        m_web.reset();
        QTRY_COMPARE(enginesRunning(), QStringList()); // none is left behind
        Ikev2Session::useForTests({}, {});
        ServiceVpnSession::s_networkForTests = "home";
    }

    void automaticTakesIkev2()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1);
        Computer computer;
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE(computer.questions.size(), 1);
        // The server has proved who it is before a password is wanted, and the
        // question looks like the one of OpenConnect.
        const auto question = computer.questions.first();
        QVERIFY(question.value("secret").toBool()); QCOMPARE(question.value("title").toString(), QStringLiteral("Пароль VPN"));
        QCOMPARE(question.value("label").toString(), "localhost");
        QCOMPARE(computer.vpn().value("phase").toString(), "credentials");
        QCOMPARE(computer.way(), (QJsonObject{{"type", "ikev2"}, {"automatic", true}}));
        computer.answer(password);
        QTRY_COMPARE(computer.state(), "connected");
        QCOMPARE(computer.errors, QList<QJsonObject>());
        const auto vpn = computer.vpn();
        QCOMPARE(vpn.value("ip").toString(), "10.77.0.7"); QCOMPARE(vpn.value("dns").toString(), "192.0.2.53");
        QVERIFY(vpn.value("cstp").toString().contains("AES_GCM"));
        QCOMPARE(vpn.value("server").toObject().value("routes").toInt(), 2);
        QCOMPARE(vpn.value("server").toObject().value("mtu").toInt(), 1400);
        QCOMPARE(computer.way(), (QJsonObject{{"type", "ikev2"}, {"automatic", true}}));
        QCOMPARE(computer.phases.mid(0, 4), (QStringList{"preparing", "login", "credentials", "authenticating"}));
        // What the gateway changes later is seen as well.
        ike.say("extra");
        QTRY_COMPARE(computer.vpn().value("server").toObject().value("routes").toInt(), 3);
        QTRY_VERIFY(std::any_of(computer.events.cbegin(), computer.events.cend(), [](const auto& event) { return event.value("event") == "stats"; }));
        QCOMPARE(m_web->visits(), 0); // nobody has knocked at the other door
        computer.client.request("disconnect");
        QTRY_COMPARE(computer.state(), "disconnected");
        QCOMPARE(computer.errors, QList<QJsonObject>());
    }

    // The gateway leads to addresses a home has as well. The devices there,
    // allowed by the person, are closed for as long as its tunnel is up: what
    // goes to such an address is meant for the company.
    void devicesAtHomeAreClosedWhereTheGatewayLeads_data()
    {
        QTest::addColumn<QString>("networks"); QTest::addColumn<bool>("closed");
        QTest::newRow("to the addresses of the home") << "192.168.0.0/16,198.51.100.0/25" << true;
        QTest::newRow("to other addresses") << "192.0.2.0/24,198.51.100.0/25" << false;
    }
    void devicesAtHomeAreClosedWhereTheGatewayLeads()
    {
        QFETCH(QString, networks); QFETCH(bool, closed);
        IkeGateway ike(m_certificate, m_key, {"--networks", networks}); QVERIFY(ike.ready());
        use(ike.port + 1);
        Computer computer;
        Office::Link home;
        home.name = "en0"; home.id = home.index = 1; home.primary = true;
        home.addresses << "192.168.1.7/24"; home.router = "192.168.1.1"; home.hardware = "00:00:5e:00:53:99";
        OfficeMode::Environment environment;
        environment.links = [home](const QString&, bool) { return QList<Office::Link>{home}; };
        environment.now = [] { return Office::Moment{1000000, 1700000000}; };
        computer.service.setLocalNetworks(std::make_unique<LocalNetworks>(computer.directory.filePath("local-networks.json"), environment));
        auto& devices = *computer.service.m_local;
        const auto local = [&] { return computer.service.status().value("local").toObject(); };
        devices.start(); devices.look();
        QTRY_VERIFY(local().value("canAdd").toBool());
        QString error;
        QVERIFY2(devices.allowHere(true, local().value("network").toString(), error), qPrintable(error));
        QCOMPARE(devices.open().size(), 1);

        computer.connectTo(m_web->port(), "ikev2");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QTRY_COMPARE(computer.state(), "connected");
        QCOMPARE(computer.errors, QList<QJsonObject>());
        QCOMPARE(local().value("why").toString(), closed ? "vpn" : "");
        QCOMPARE(devices.open().size(), closed ? 0 : 1);
        QCOMPARE(local().value("here").toBool(), !closed);
        // The list of the gateway is not for the window.
        for (const auto& event : std::as_const(computer.events)) QVERIFY(event.value("event") != "tunnel");
        computer.client.request("disconnect");
        QTRY_COMPARE(computer.state(), "disconnected");
        QCOMPARE(devices.open().size(), 1); QCOMPARE(local().value("why").toString(), "");
    }

    void automaticGoesOnWithOpenConnect_data()
    {
        QTest::addColumn<QString>("obstacle"); QTest::addColumn<QString>("reason");
        QTest::newRow("no answer over UDP") << "silent" << "silent";
        QTest::newRow("nothing in common") << "cipher" << "no-common-encryption";
        QTest::newRow("a name the gateway does not have") << "name" << "gateway-refused";
        QTest::newRow("no engine in this installation") << "engine" << "not-installed";
    }
    void automaticGoesOnWithOpenConnect()
    {
        QFETCH(QString, obstacle); QFETCH(QString, reason);
        std::unique_ptr<IkeGateway> ike;
        QUdpSocket deaf;
        QJsonObject options;
        if (obstacle == "silent") { QVERIFY(deaf.bind(QHostAddress::LocalHost)); use(deaf.localPort()); }
        else if (obstacle == "engine") Ikev2Session::useForTests("/nonexistent/ocgui-ikev2", {});
        else {
            ike = std::make_unique<IkeGateway>(m_certificate, m_key, obstacle == "cipher" ? QStringList{"--proposal", "aes128-sha1-modp1024"} : QStringList());
            QVERIFY(ike->ready()); use(ike->port + 1);
            if (obstacle == "name") options.insert("ikev2Name", "gw.example.org");
        }
        Computer computer;
        computer.connectTo(m_web->port(), "auto", user, options);
        QTRY_COMPARE_WITH_TIMEOUT(computer.questions.size(), 1, 12000);
        // The first question already comes from OpenConnect, and nothing of the
        // attempt before it was reported as an error.
        QCOMPARE(computer.questions.first().value("label").toString(), "Password:");
        QCOMPARE(computer.errors, QList<QJsonObject>());
        QCOMPARE(computer.way().value("type").toString(), "openconnect");
        QCOMPARE(computer.way().value("instead").toString(), reason);
        QVERIFY(m_web->visits() > 0);
        computer.answer({}, false);
        QTRY_COMPARE(computer.state(), "disconnected");
    }

    // The login was accepted there, and still no connection came of it: the
    // same words are good for the other door, nobody types them twice.
    void whatWasTypedIsNotAskedForAgain()
    {
        IkeGateway ike(m_certificate, m_key, {"--networks", "", "--extra", ""}); QVERIFY(ike.ready());
        use(ike.port + 1);
        Computer computer;
        computer.connectTo(m_web->port(), "auto", {});
        QTRY_COMPARE(computer.questions.size(), 1);
        QCOMPARE(computer.questions.last().value("title").toString(), QStringLiteral("Логин VPN"));
        computer.answer(user);
        QTRY_COMPARE(computer.questions.size(), 2);
        computer.answer(password);
        QTRY_COMPARE_WITH_TIMEOUT(m_web->passwordsReceived(), 1, 15000);
        QCOMPARE(computer.questions.size(), 2);
        QTRY_COMPARE(computer.state(), "disconnected"); // this server says 401 to everybody
        QTRY_COMPARE(computer.ways, (QStringList{"ikev2", "openconnect"}));
    }

    void aRefusedLoginGoesNowhereElse()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1);
        Computer computer;
        computer.connectTo(m_web->port(), "auto");
        for (int attempt = 1; attempt <= 3; ++attempt) {
            QTRY_COMPARE(computer.questions.size(), 2 * attempt - 1);
            QVERIFY(computer.questions.last().value("secret").toBool());
            computer.answer(attempt == 3 ? password : "wrong");
            if (attempt == 3) break;
            // Then both, as the login form of OpenConnect does.
            QTRY_COMPARE(computer.questions.size(), 2 * attempt);
            QCOMPARE(computer.questions.last().value("title").toString(), QStringLiteral("Логин VPN"));
            computer.answer(user);
        }
        QTRY_COMPARE(computer.state(), "connected");
        QCOMPARE(computer.errors, QList<QJsonObject>());
        QCOMPARE(m_web->visits(), 0);
        computer.client.request("disconnect");
        QTRY_COMPARE(computer.state(), "disconnected");

        // Three times wrong is the end, with the code the window knows.
        computer.connectTo(m_web->port(), "auto");
        for (int question = 1; question <= 5; ++question) {
            QTRY_COMPARE(computer.questions.size(), question);
            computer.answer(question % 2 ? "wrong" : user);
        }
        QTRY_COMPARE(computer.errors.size(), 1);
        QCOMPARE(computer.errors.first().value("code").toString(), "auth-refused");
        QTRY_COMPARE(computer.state(), "disconnected");
        QCOMPARE(m_web->visits(), 0);
    }

    void ikev2AloneSaysWhatIsWrong_data()
    {
        QTest::addColumn<QString>("obstacle"); QTest::addColumn<QString>("code"); QTest::addColumn<QString>("detail");
        QTest::newRow("silent") << "silent" << "ikev2-silent" << "";
        QTest::newRow("name") << "name" << "ikev2-gateway-refused" << "";
        QTest::newRow("authority") << "authority" << "ikev2-gateway-not-trusted" << "OpenConnect test authority";
    }
    void ikev2AloneSaysWhatIsWrong()
    {
        QFETCH(QString, obstacle); QFETCH(QString, code); QFETCH(QString, detail);
        std::unique_ptr<IkeGateway> ike;
        QUdpSocket deaf;
        if (obstacle == "silent") { QVERIFY(deaf.bind(QHostAddress::LocalHost)); use(deaf.localPort()); }
        else { ike = std::make_unique<IkeGateway>(m_certificate, m_key); QVERIFY(ike->ready()); use(ike->port + 1); }
        FakeLoginGateway stranger(FakeLoginGateway::Answer::Drop);
        if (obstacle == "authority") {
            QVERIFY(stranger.start());
            Ikev2Session::useForTests(IKEV2_ENGINE, stranger.authorityFile(), {QStringLiteral("port %1").arg(ike->port + 1)});
        }
        Computer computer;
        computer.connectTo(m_web->port(), "ikev2", user, obstacle == "name" ? QJsonObject{{"ikev2Name", "gw.example.org"}} : QJsonObject());
        QTRY_COMPARE_WITH_TIMEOUT(computer.errors.size(), 1, 12000);
        QCOMPARE(computer.errors.first().value("code").toString(), code);
        QVERIFY2(computer.errors.first().value("detail").toString().contains(detail), qPrintable(computer.errors.first().value("detail").toString()));
        QCOMPARE(computer.questions.size(), 0); // no password for a server that has not proved itself
        QTRY_COMPARE(computer.state(), "disconnected");
        QCOMPARE(m_web->visits(), 0);
    }

    void openConnectAloneNeverAsksIkev2()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1);
        Computer computer;
        computer.connectTo(m_web->port(), "anyconnect");
        QTRY_COMPARE(computer.questions.size(), 1);
        QCOMPARE(computer.questions.first().value("label").toString(), "Password:");
        QCOMPARE(computer.way(), (QJsonObject{{"type", "openconnect"}, {"automatic", false}}));
        QCOMPARE(enginesRunning(), QStringList());
        computer.client.request("disconnect");
        QTRY_COMPARE(computer.state(), "disconnected");
    }

    void cancelIsImmediate_data()
    {
        QTest::addColumn<QString>("when");
        for (const char* when : {"calling", "asking for the name", "asking for the password", "password window closed", "connected"}) QTest::newRow(when) << when;
    }
    void cancelIsImmediate()
    {
        QFETCH(QString, when);
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        QUdpSocket deaf; QVERIFY(deaf.bind(QHostAddress::LocalHost));
        use(when == "calling" ? deaf.localPort() : quint16(ike.port + 1));
        Computer computer;
        computer.connectTo(m_web->port(), "auto", when == "asking for the name" ? QString() : user);
        if (when == "calling") QTRY_COMPARE(computer.vpn().value("phase").toString(), "login");
        else QTRY_COMPARE(computer.questions.size(), 1);
        if (when == "connected") { computer.answer(password); QTRY_COMPARE(computer.state(), "connected"); }
        QElapsedTimer took; took.start();
        if (when == "password window closed") computer.answer({}, false); else computer.client.request("disconnect");
        QTRY_COMPARE(computer.state(), "disconnected");
        QVERIFY2(took.elapsed() < 3000, qPrintable(QString::number(took.elapsed())));
        QCOMPARE(computer.errors, QList<QJsonObject>());
        QCOMPARE(m_web->visits(), 0); // Cancel is not a reason to try the other way
    }

    void aLostConnectionComesBackByItself()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1, {"dpd 1", "tries 1"});
        Computer computer;
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QTRY_COMPARE(computer.state(), "connected");
        ike.fallSilent();
        QTRY_VERIFY_WITH_TIMEOUT(computer.vpn().value("lost").toBool(), 12000);
        QCOMPARE(computer.state(), "connected"); // nothing goes around the VPN meanwhile
        ike.comeBack();
        QTRY_VERIFY_WITH_TIMEOUT(!computer.vpn().contains("lost"), 12000);
        QCOMPARE(computer.state(), "connected");
        QCOMPARE(computer.questions.size(), 1); // the password was kept for this
        QCOMPARE(computer.errors, QList<QJsonObject>());
        // Ended by the administrator, it is over and says so.
        ike.say("bye");
        QTRY_COMPARE(computer.errors.size(), 1);
        QCOMPARE(computer.errors.first().value("code").toString(), "ikev2-closed-by-gateway");
        QTRY_COMPARE(computer.state(), "disconnected");
        QCOMPARE(m_web->passwordsReceived(), 0); // asked only whether it is there
    }

    // A network that lets only the web through, after one that let everything:
    // IKEv2 does not come back there, and the server is still to be reached.
    void aLostConnectionGoesOnWithOpenConnect()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1, {"dpd 1", "tries 1"}, 800);
        m_web->change(FakeLoginGateway::Answer::LetIn);
        Computer computer;
        lose(computer, ike, m_web->port());
        if (QTest::currentTestFailed()) return;
        const auto engines = enginesRunning();
        QCOMPARE(engines.size(), 1);
        std::atomic<bool> stillThere{false};
        m_web->whenAskedForATunnel([&stillThere, engine = pid_t(engines.first().toInt())] { stillThere = ::kill(engine, 0) == 0; });
        QStringList states;
        QObject::connect(&computer.client, &NetworkClient::statusChanged, &computer.client, [&](const QJsonObject& status) {
            const auto vpn = status.value("vpn").toObject(), way = vpn.value("way").toObject();
            const auto seen = QStringList{vpn.value("state").toString(), vpn.value("lost").toBool() ? "lost" : "", way.value("type").toString(),
                way.value("trying").toString(), way.value("instead").toString(), vpn.value("ip").toString()}.join(' ').simplified();
            if (states.isEmpty() || states.last() != seen) states << seen;
        });
        QTRY_COMPARE_WITH_TIMEOUT(m_web->tunnels(), 1, 15000);
        // The password that was good a moment ago is good here, nobody types it again.
        QCOMPARE(m_web->passwordsReceived(), 1);
        QVERIFY(m_web->heard(password));
        QCOMPARE(computer.questions.size(), 1);
        // Only now that it is let in the old tunnel goes.
        QVERIFY(stillThere);
        QTRY_COMPARE(enginesRunning(), QStringList());
        // Making a tunnel takes more rights than a test has.
        QTRY_COMPARE(computer.state(), "disconnected");
        QTRY_COMPARE(computer.errors.size(), 1);
        QVERIFY2(computer.errors.first().value("message").toString().contains("Cannot create the VPN interface"),
            qPrintable(computer.errors.first().value("message").toString()));
        QVERIFY2(states.contains("connected lost ikev2 openconnect 10.77.0.7") && states.contains("connected lost openconnect lost"),
            qPrintable(states.join(", ")));
    }

    // On macOS a server may let us in, and with the routes of the tunnel the
    // system has no way to it any more, for nothing that is bound to the network
    // of the computer. The engine says so before anybody is told "connected", and
    // the Connect goes on over OpenConnect with what was typed.
    void aTunnelThatCutsOffTheServerIsNotTaken()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1, {"cut 1"});
        m_web->change(FakeLoginGateway::Answer::LetIn);
        Computer computer;
        QStringList states;
        QJsonObject way; // the session is over a second later, and its status with it
        QObject::connect(&computer.client, &NetworkClient::statusChanged, &computer.client, [&](const QJsonObject& status) {
            states << status.value("vpn").toObject().value("state").toString();
            const auto now = status.value("vpn").toObject().value("way").toObject();
            if (now.value("type") == "openconnect") way = now;
        });
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QTRY_COMPARE_WITH_TIMEOUT(m_web->tunnels(), 1, 15000);
        QVERIFY(m_web->heard(password));
        QCOMPARE(m_web->passwordsReceived(), 1);
        QCOMPARE(computer.questions.size(), 1);
        QTRY_COMPARE(computer.state(), "disconnected"); // a tunnel takes more rights than a test has
        QVERIFY(!states.contains("connected"));
        QCOMPARE(enginesRunning(), QStringList());
        QCOMPARE(computer.ways, (QStringList{"ikev2", "openconnect"}));
        QCOMPARE(way.value("instead").toString(), "network-settings");
        QVERIFY2(way.value("detail").toString().contains("no way to the VPN server"), qPrintable(way.value("detail").toString()));
        // Nothing of the network was to blame: IKEv2 is asked the next time.
        QCOMPARE(computer.service.m_withoutData.size(), 0);
    }

    // The same after a loss: nothing comes back while the tunnel is there, and
    // nobody can look past it at the other door of the server. So the tunnel
    // goes first, and what follows is a Connect like any other, over OpenConnect
    // and with the password that was good a moment ago.
    void whenNothingGetsPastTheTunnelItIsGivenUp()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1, {"dpd 1", "tries 1", "cut 2"}, 800);
        m_web->change(FakeLoginGateway::Answer::LetIn);
        Computer computer;
        QStringList states;
        QObject::connect(&computer.client, &NetworkClient::statusChanged, &computer.client, [&](const QJsonObject& status) {
            const auto vpn = status.value("vpn").toObject(), way = vpn.value("way").toObject();
            const auto seen = QStringList{vpn.value("state").toString(), vpn.value("lost").toBool() ? "lost" : "", way.value("type").toString(),
                way.value("instead").toString(), vpn.value("ip").toString()}.join(' ').simplified();
            if (states.isEmpty() || states.last() != seen) states << seen;
        });
        std::atomic<int> enginesThen{-1};
        m_web->whenAskedForATunnel([&enginesThen] { enginesThen = int(enginesRunning().size()); });
        lose(computer, ike, m_web->port());
        if (QTest::currentTestFailed()) return;
        QTRY_COMPARE_WITH_TIMEOUT(m_web->tunnels(), 1, 20000);
        QTRY_VERIFY(enginesThen.load() >= 0); // the answer is written by the thread of that server
        QCOMPARE(enginesThen.load(), 0); // not beside the old tunnel: that one stood in the way
        QCOMPARE(m_web->passwordsReceived(), 1);
        QVERIFY(m_web->heard(password));
        QCOMPARE(computer.questions.size(), 1);
        // Nobody is told "connected" while there is no tunnel: it is a Connect again.
        QVERIFY2(states.contains("connecting openconnect lost"), qPrintable(states.join(", ")));
        QTRY_COMPARE(computer.state(), "disconnected"); // a tunnel takes more rights than a test has
        QCOMPARE(computer.ways, (QStringList{"ikev2", "openconnect"}));
    }

    // With IKEv2 alone there is nothing to go over to: it ends and says why.
    void withIkev2AloneATunnelInTheWayEnds()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1, {"dpd 1", "tries 1", "cut 2"});
        Computer computer;
        lose(computer, ike, m_web->port(), "ikev2");
        if (QTest::currentTestFailed()) return;
        QTRY_COMPARE_WITH_TIMEOUT(computer.errors.size(), 1, 12000);
        QCOMPARE(computer.errors.first().value("code").toString(), "ikev2-lost");
        QVERIFY2(computer.errors.first().value("detail").toString().contains("no way to the VPN server"), qPrintable(QJsonDocument(computer.errors.first()).toJson()));
        QTRY_COMPARE(computer.state(), "disconnected");
        QTRY_COMPARE(enginesRunning(), QStringList());
    }

    // Nothing is given up for a way that leads nowhere.
    void whenTheOtherWayFailsTheConnectionIsWaitedFor_data()
    {
        QTest::addColumn<int>("answer"); QTest::addColumn<bool>("again");
        QTest::newRow("refused") << int(FakeLoginGateway::Answer::Status401) << false;
        QTest::newRow("broken off") << int(FakeLoginGateway::Answer::Drop) << true;
        QTest::newRow("a question, declined") << int(FakeLoginGateway::Answer::AskMore) << false;
        QTest::newRow("a question to nobody") << int(FakeLoginGateway::Answer::AskMore) << false;
        QTest::newRow("a question, not needed any more") << int(FakeLoginGateway::Answer::AskMore) << false;
    }
    void whenTheOtherWayFailsTheConnectionIsWaitedFor()
    {
        QFETCH(int, answer); QFETCH(bool, again);
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1, {"dpd 1", "tries 1"}, 400);
        m_web->change(FakeLoginGateway::Answer(answer));
        Computer computer;
        lose(computer, ike, m_web->port());
        if (QTest::currentTestFailed()) return;
        QTRY_VERIFY_WITH_TIMEOUT(m_web->passwordsReceived() > 0, 15000);
        const int first = m_web->passwordsReceived();
        if (qstrcmp(QTest::currentDataTag(), "a question, declined") == 0) {
            QTRY_COMPARE(computer.questions.size(), 2);
            QCOMPARE(computer.vpn().value("phase").toString(), "credentials");
            computer.answer({}, false);
        } else if (qstrcmp(QTest::currentDataTag(), "a question to nobody") == 0) {
            QTRY_COMPARE(computer.questions.size(), 2);
            // The window crashes, and the system closes its end of the channel.
            for (auto socket : computer.service.m_clients) socket->abort();
            QTRY_VERIFY(!computer.vpn().value("way").toObject().contains("trying"));
        }
        if (qstrcmp(QTest::currentDataTag(), "a question, not needed any more") == 0) {
            // While somebody looks for the code, IKEv2 is back. That is not to
            // be taken away for an answer that comes too late.
            QTRY_COMPARE(computer.questions.size(), 2);
            comesBack(computer, ike);
            if (QTest::currentTestFailed()) return;
            computer.answer("123456");
            QTest::qWait(500);
            QCOMPARE(computer.state(), "connected");
            QCOMPARE(m_web->tunnels(), 0);
            return;
        }
        // The same tunnel all the time, and nothing of it is told as an error.
        QTRY_COMPARE(computer.way(), (QJsonObject{{"type", "ikev2"}, {"automatic", true}}));
        // A login that broke off is made again after a while. A refused password
        // is not sent, and nobody is asked, a second time.
        if (again) QTRY_VERIFY_WITH_TIMEOUT(m_web->passwordsReceived() > first, 8000);
        else { QTest::qWait(2500); QCOMPARE(m_web->passwordsReceived(), 1); }
        QCOMPARE(computer.questions.size() > 1, answer == int(FakeLoginGateway::Answer::AskMore));
        QTRY_VERIFY(!computer.way().contains("trying"));
        QCOMPARE(computer.state(), "connected");
        QCOMPARE(enginesRunning().size(), 1);
        comesBack(computer, ike);
    }

    // Without any network there is nothing to change to, nor behind the login
    // page of a hotel, which answers in the name of everybody.
    void withoutAnyNetworkALostConnectionIsWaitedFor_data()
    {
        QTest::addColumn<QString>("protocol"); QTest::addColumn<QString>("door");
        QTest::newRow("nothing answers") << "auto" << "closed";
        QTest::newRow("somebody else answers") << "auto" << "foreign";
        QTest::newRow("only IKEv2 is wanted") << "ikev2" << "open";
    }
    void withoutAnyNetworkALostConnectionIsWaitedFor()
    {
        QFETCH(QString, protocol); QFETCH(QString, door);
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        FakeLoginGateway foreign(FakeLoginGateway::Answer::LetIn); QVERIFY(foreign.start());
        use(ike.port + 1, {"dpd 1", "tries 1"}, 400);
        Computer computer;
        const auto port = m_web->port();
        if (door == "closed") m_web.reset();
        lose(computer, ike, door == "foreign" ? foreign.port() : port, protocol);
        if (QTest::currentTestFailed()) return;
        QTest::qWait(3000); // several times as long as it would take to give up
        QCOMPARE(computer.state(), "connected"); QVERIFY(computer.vpn().value("lost").toBool());
        QCOMPARE(computer.way().value("type").toString(), "ikev2");
        QVERIFY(!computer.way().contains("trying"));
        QCOMPARE(foreign.visits() > 0, door == "foreign");
        QCOMPARE(foreign.passwordsReceived(), 0);
        if (door == "open") QCOMPARE(m_web->visits(), 0);
        ike.comeBack();
        QTRY_VERIFY_WITH_TIMEOUT(!computer.vpn().contains("lost"), 12000);
        QCOMPARE(computer.state(), "connected"); QCOMPARE(computer.vpn().value("ip").toString(), "10.77.0.7");
        QCOMPARE(computer.errors, QList<QJsonObject>()); QCOMPARE(computer.questions.size(), 1);
    }

    // The gateway lets us in, and the network drops everything that is not IKE.
    void dataThatDoesNotComeThroughGoesOverOpenConnect()
    {
        IkeGateway ike(m_certificate, m_key, {"--swallows", "yes"}); QVERIFY(ike.ready());
        use(ike.port + 1, {"prove 1"});
        Computer computer;
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QStringList states;
        QObject::connect(&computer.client, &NetworkClient::statusChanged, &computer.client, [&](const QJsonObject& status) {
            states << status.value("vpn").toObject().value("state").toString();
        });
        QTRY_COMPARE_WITH_TIMEOUT(m_web->passwordsReceived(), 1, 8000);
        QVERIFY(m_web->heard(password));
        QCOMPARE(computer.questions.size(), 1);
        QVERIFY(!states.contains("connected")); // that would not have been true
        QTRY_COMPARE(computer.ways, (QStringList{"ikev2", "openconnect"}));
        QTRY_COMPARE(computer.state(), "disconnected"); // this server says 401
        // That proves nothing about OpenConnect, so nothing is remembered.
        QCOMPARE(computer.service.m_withoutData.size(), 0);
        m_web->change(FakeLoginGateway::Answer::LetIn);
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QTRY_COMPARE_WITH_TIMEOUT(m_web->tunnels(), 1, 8000);
        QTRY_COMPARE(computer.state(), "disconnected"); // a tunnel takes more rights than a test has
        const auto place = QStringLiteral("home > localhost:%1").arg(m_web->port());
        QCOMPARE(computer.service.m_withoutData.keys(), QStringList{place});
        // In the same network the next one begins with what works there. A wrong
        // password does not change that.
        m_web->change(FakeLoginGateway::Answer::Status401);
        const int before = m_web->visits();
        computer.connectTo(m_web->port(), "auto");
        QTRY_VERIFY(m_web->visits() > before);
        QCOMPARE(computer.way(), (QJsonObject{{"type", "openconnect"}, {"automatic", true}, {"instead", "no-data-before"}}));
        QTRY_COMPARE(computer.ways, QStringList{"openconnect"});
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer("wrong");
        QTRY_COMPARE(computer.state(), "disconnected");
        QCOMPARE(computer.service.m_withoutData.keys(), QStringList{place});
        // In another one it is asked again, and there it comes through.
        ServiceVpnSession::s_networkForTests = "elsewhere";
        ike.say("let-through");
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QTRY_COMPARE(computer.state(), "connected");
        QCOMPARE(computer.way().value("type").toString(), "ikev2");
    }

    // The same with IKEv2 alone: nobody is thrown out, and it is said.
    void withIkev2AloneItIsSaidThatNoDataComesThrough()
    {
        IkeGateway ike(m_certificate, m_key, {"--swallows", "yes"}); QVERIFY(ike.ready());
        use(ike.port + 1, {"prove 1"});
        Computer computer;
        computer.connectTo(m_web->port(), "ikev2");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QStringList states;
        QObject::connect(&computer.client, &NetworkClient::statusChanged, &computer.client, [&](const QJsonObject& status) {
            const auto vpn = status.value("vpn").toObject();
            if (vpn.value("state") == "connected") states << (vpn.value("stalled").toBool() ? "stalled" : "fine");
        });
        QTRY_COMPARE(computer.state(), "connected");
        QVERIFY(computer.vpn().value("stalled").toBool());
        QTRY_VERIFY(!states.isEmpty());
        QCOMPARE(states.first(), "stalled"); // nobody is told "connected" before
        QVERIFY(!computer.vpn().contains("lost"));
        QCOMPARE(m_web->visits(), 0);
        ike.say("let-through");
        QTRY_VERIFY_WITH_TIMEOUT(!computer.vpn().contains("stalled"), 8000);
        QCOMPARE(computer.state(), "connected"); QCOMPARE(computer.errors, QList<QJsonObject>());
        // The person wants IKEv2, whatever was before: "ikev2" always tries, and
        // what has worked is not avoided.
        QCOMPARE(computer.service.m_withoutData.size(), 0);
    }

    // In the middle of a session, after a change of the network.
    void dataThatStopsGoesOnOverOpenConnect()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1, {"prove 1"}, 400);
        m_web->change(FakeLoginGateway::Answer::LetIn);
        Computer computer;
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QTRY_COMPARE(computer.state(), "connected");
        ike.say("swallow");
        QTest::qWait(300);
        QVERIFY(computer.service.m_session->reconnect());
        QTRY_VERIFY_WITH_TIMEOUT(computer.vpn().value("stalled").toBool() && computer.vpn().value("lost").toBool(), 8000);
        QTRY_COMPARE_WITH_TIMEOUT(m_web->tunnels(), 1, 8000);
        QCOMPARE(computer.questions.size(), 1);
        QTRY_COMPARE(computer.way(), (QJsonObject{{"type", "openconnect"}, {"automatic", true}, {"instead", "no-data"}}));
        QCOMPARE(computer.service.m_withoutData.keys(), QStringList{QStringLiteral("home > localhost:%1").arg(m_web->port())});
    }

    // An engine that starts and says nothing, as one that is held up by a virus
    // scanner: it does not cost the connection.
    void aSilentEngineIsNotWaitedFor_data()
    {
        QTest::addColumn<QByteArray>("does"); QTest::addColumn<QString>("instead");
        QTest::newRow("says nothing") << QByteArray("exec /bin/sleep 600") << "not-started";
        QTest::newRow("dies at once") << QByteArray("exit 1") << "crashed";
        QTest::newRow("cannot begin") << QByteArray() << "not-started";
    }
    void aSilentEngineIsNotWaitedFor()
    {
        QFETCH(QByteArray, does); QFETCH(QString, instead);
        Ikev2Session::useForTests(deafEngine(does), {}, {}, 0, 700);
        Computer computer;
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE_WITH_TIMEOUT(computer.questions.size(), 1, 8000); // of OpenConnect
        QCOMPARE(computer.way(), (QJsonObject{{"type", "openconnect"}, {"automatic", true}, {"instead", instead}}));
        QCOMPARE(computer.errors, QList<QJsonObject>());
        computer.client.request("disconnect");
        QTRY_COMPARE(computer.state(), "disconnected");
    }

    // Right after an installation the first start of the engine takes seconds on
    // Windows. The service cleans up when it starts, and is there meanwhile.
    void aSlowCleanUpHoldsNobodyUp()
    {
        const auto slow = m_directory.filePath("slow-engine"), begun = m_directory.filePath("begun");
        { QFile script(slow); QVERIFY(script.open(QIODevice::WriteOnly)); script.write("#!/bin/sh\n: > '" + begun.toUtf8() + "'\nexec /bin/sleep 10\n"); }
        QVERIFY(QFile::setPermissions(slow, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        Ikev2Session::useForTests(slow, {});
        QElapsedTimer took; took.start();
        Ikev2Session::cleanUp();
        QVERIFY2(took.elapsed() < 1000, qPrintable(QString::number(took.elapsed())));
        QTRY_VERIFY(QFile::exists(begun)); // it runs, and a connection does not wait for it
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1);
        Computer computer;
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QTRY_COMPARE(computer.state(), "connected");
        QVERIFY2(took.elapsed() < 8000, qPrintable(QString::number(took.elapsed())));
        QCOMPARE(computer.way().value("type").toString(), "ikev2");
    }

    // The service ends a session that says nothing after a change of the
    // network (endLostSession): IKEv2 goes on without a new login, so it has to
    // say that it does.
    void aChangeOfTheNetworkIsConfirmed()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1);
        Computer computer;
        computer.connectTo(m_web->port(), "auto");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QTRY_COMPARE(computer.state(), "connected");
        QStringList said;
        connect(computer.service.m_session, &ServiceVpnSession::notification, &computer.client,
            [&](const QJsonObject& event) { said << event.value("event").toString(); });
        computer.service.m_networkChange.start();
        QVERIFY(computer.service.m_session->reconnect());
        QTRY_VERIFY(said.contains("reconnected"));
        QVERIFY(!said.contains("lost") && !computer.service.m_networkChange.isValid());
        QCOMPARE(computer.state(), "connected"); QCOMPARE(computer.questions.size(), 1);
        // Later answers of the gateway are nobody's news.
        ike.say("rekey");
        QTest::qWait(500);
        QCOMPARE(said.count("reconnected"), 1);
    }

    void aKilledEngineEndsTheSession()
    {
        IkeGateway ike(m_certificate, m_key); QVERIFY(ike.ready());
        use(ike.port + 1);
        Computer computer;
        computer.connectTo(m_web->port(), "ikev2");
        QTRY_COMPARE(computer.questions.size(), 1);
        computer.answer(password);
        QTRY_COMPARE(computer.state(), "connected");
        const auto engines = enginesRunning(); QCOMPARE(engines.size(), 1);
        ::kill(engines.first().toInt(), SIGKILL);
        QTRY_COMPARE(computer.errors.size(), 1);
        QCOMPARE(computer.errors.first().value("code").toString(), "ikev2-crashed");
        QTRY_COMPARE(computer.state(), "disconnected");
    }

    // The service must be able to stop, and with a block on that decides whether
    // the computer has a network: it does not wait for an engine that hangs.
    void anEngineThatDoesNotListenIsNotWaitedFor()
    {
        Ikev2Session::useForTests(deafEngine(), {});
        const auto sleeping = [] {
            QProcess look; look.start("/usr/bin/pgrep", {"-P", QString::number(QCoreApplication::applicationPid()), "-x", "sleep"}); look.waitForFinished();
            return !look.readAllStandardOutput().trimmed().isEmpty();
        };
        Computer computer;
        computer.connectTo(m_web->port(), "ikev2");
        QTRY_VERIFY(sleeping());
        QElapsedTimer took; took.start();
        computer.client.request("disconnect");
        QTRY_COMPARE_WITH_TIMEOUT(computer.state(), "disconnected", 9000);
        QVERIFY2(took.elapsed() < 8000, qPrintable(QString::number(took.elapsed())));
        QVERIFY(!sleeping());
        QCOMPARE(computer.errors, QList<QJsonObject>());
    }

    void whatTheServiceAccepts()
    {
        Computer computer;
        Ikev2Session::useForTests("/nonexistent/ocgui-ikev2", {});
        QVERIFY(!NetworkService::supportedProtocol("ikev2")); QVERIFY(NetworkService::supportedProtocol("auto"));
        computer.connectTo(m_web->port(), "ikev2");
        QTRY_COMPARE(computer.errors.size(), 1); QVERIFY(computer.errors.first().contains("refused"));
        Ikev2Session::useForTests(IKEV2_ENGINE, {});
        QVERIFY(NetworkService::supportedProtocol("ikev2"));
        for (const auto& name : {QStringLiteral("gw example"), QStringLiteral("gw\nstop"), QString(300, 'x')}) {
            computer.connectTo(m_web->port(), "auto", user, {{"ikev2Name", name}});
            QTRY_COMPARE(computer.errors.size(), 1); QVERIFY(computer.errors.first().contains("refused"));
        }
        QCOMPARE(computer.state(), "disconnected");
    }
};

// Connected over IKEv2, and then the gateway says nothing any more.
void Ikev2ServiceTest::lose(Computer& computer, IkeGateway& ike, quint16 port, const QString& protocol)
{
    computer.connectTo(port, protocol);
    QTRY_COMPARE(computer.questions.size(), 1);
    computer.answer(password);
    QTRY_COMPARE(computer.state(), "connected");
    QCOMPARE(computer.way().value("type").toString(), "ikev2");
    if (m_web) QCOMPARE(m_web->visits(), 0);
    ike.fallSilent();
    QTRY_VERIFY_WITH_TIMEOUT(computer.vpn().value("lost").toBool(), 12000);
}
// As if nothing had happened: the same session, and nobody was asked again.
void Ikev2ServiceTest::comesBack(Computer& computer, IkeGateway& ike)
{
    ike.comeBack();
    QTRY_VERIFY_WITH_TIMEOUT(!computer.vpn().contains("lost"), 12000);
    QCOMPARE(computer.state(), "connected");
    QCOMPARE(computer.vpn().value("ip").toString(), "10.77.0.7");
    QTRY_COMPARE(computer.way(), (QJsonObject{{"type", "ikev2"}, {"automatic", true}}));
    QCOMPARE(computer.errors, QList<QJsonObject>());
}

QTEST_GUILESS_MAIN(Ikev2ServiceTest)
#include "Ikev2ServiceTest.moc"
