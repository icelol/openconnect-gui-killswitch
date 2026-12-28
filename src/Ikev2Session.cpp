// SPDX-License-Identifier: GPL-2.0-or-later
#include "Ikev2Session.h"
#include "NetworkGuard.h"
#include "NetworkService.h"
#include "VpnCallbacks.h"
#include "common.h"
#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QThread>
#ifdef Q_OS_MACOS
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace {
// How long the engine may take to say goodbye to the gateway and to clean up,
// and how long to die when it is killed. The service has to stop well within
// the 15 seconds an update or a recovery waits for it.
constexpr int farewellMs = 5000, dyingMs = 2000;
// A healthy engine says where the gateway is within two seconds. One that says
// nothing at all is held up by the system, and nobody waits for it.
constexpr int firstWordMs = 10000;
// After a loss: how often the other door of the server is looked at, for how
// long it has to be open before the other way is tried, and the same when the
// gateway does say something.
constexpr int lookMs = 2500, knockMs = 4000, patienceMs = 10000, patienceWithTalkMs = 30000;
// When the gateway answers and no data comes through, IKEv2 has nothing more to
// try: the engine has asked for six seconds.
constexpr int patienceWithoutDataMs = 2000;
int testPatienceMs = 0, testFirstWordMs = 0;
constexpr qsizetype longestLine = 512 * 1024;
QString testProgram, testAuthorities;
QStringList testSettings;

QString besideTheProgram(const QString& name) { return QCoreApplication::applicationDirPath() + QLatin1Char('/') + name; }
QString program()
{
    if (!testProgram.isEmpty()) return testProgram;
#ifdef Q_OS_WIN
    return besideTheProgram("ocgui-ikev2.exe");
#else
    return besideTheProgram("ocgui-ikev2");
#endif
}
QString authorities()
{
    if (!testAuthorities.isEmpty()) return testAuthorities;
#ifdef Q_OS_MACOS
    return QDir::cleanPath(besideTheProgram("../Resources/ca-bundle.crt"));
#else
    return besideTheProgram("ca-bundle.crt");
#endif
}
// Nothing a person could have set for the service reaches the engine.
QProcessEnvironment environment()
{
    QProcessEnvironment result;
#ifdef Q_OS_WIN
    const auto own = QProcessEnvironment::systemEnvironment();
    for (const char* name : {"SystemRoot", "SystemDrive", "windir"})
        if (own.contains(name)) result.insert(name, own.value(name));
#else
    result.insert("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
#endif
    return result;
}
// The engine gets neither the settings nor the open files of the service.
void prepare(QProcess& process)
{
    process.setProcessEnvironment(environment());
    process.setProgram(program());
    process.setWorkingDirectory(QFileInfo(program()).absolutePath());
#ifdef Q_OS_UNIX
    process.setUnixProcessParameters(QProcess::UnixProcessFlag::CloseFileDescriptors);
#endif
}
// What this socket sends leaves through that interface, whatever the routes say.
bool boundTo(qintptr socket, quint32 index)
{
    if (!index) return !testProgram.isEmpty(); // there is no tunnel in the tests
#ifdef Q_OS_WIN
    const DWORD wanted = htonl(index); // of all things in network order
    return ::setsockopt(SOCKET(socket), IPPROTO_IP, 31 /* IP_UNICAST_IF */, reinterpret_cast<const char*>(&wanted), sizeof(wanted)) == 0;
#elif defined(Q_OS_MACOS)
    const unsigned int wanted = index;
    return ::setsockopt(int(socket), IPPROTO_IP, IP_BOUND_IF, &wanted, sizeof(wanted)) == 0;
#else
    Q_UNUSED(socket);
    return false;
#endif
}
// The engine reads lines: a line break would be a command of its own.
bool fits(const QString& text, qsizetype bytes)
{
    const auto encoded = text.toUtf8();
    const bool good = !encoded.isEmpty() && encoded.size() < bytes && !text.contains('\n') && !text.contains('\r') && !text.contains(QChar(0));
    return good;
}
bool ipv4(const QString& text)
{
    static const QRegularExpression shape(QStringLiteral("\\A[0-9]{1,3}(\\.[0-9]{1,3}){3}\\z"));
    QHostAddress address;
    return shape.match(text).hasMatch() && address.setAddress(text) && address.protocol() == QAbstractSocket::IPv4Protocol
        && !address.isLoopback() && !address.isMulticast() && address != QHostAddress(QHostAddress::AnyIPv4);
}
}

Ikev2Session::Ikev2Session(NetworkGuard* guard, VpnCallbacks* callbacks, QObject* parent)
    : QObject(parent), m_guard(guard), m_callbacks(callbacks)
{
    makeEngine();
    connect(&m_look, &QTimer::timeout, this, [this] { if (!m_door && !m_stopping && !m_ended) send("way"); });
    m_silence.setSingleShot(true);
    connect(&m_silence, &QTimer::timeout, this, [this] {
        if (m_stopping || m_ended) return;
        networkServiceLog("IKEv2: the engine says nothing and is ended");
        finish(End::NoLogin, "not-started");
        m_engine->kill();
        QTimer::singleShot(dyingMs, this, &Ikev2Session::leaveEngine);
    });
}

void Ikev2Session::makeEngine()
{
    m_engine = new QProcess(this);
    prepare(*m_engine);
    connect(m_engine, &QProcess::readyReadStandardOutput, this, &Ikev2Session::readEvents);
    connect(m_engine, &QProcess::readyReadStandardError, this, &Ikev2Session::readLog);
}

// It hangs somewhere in the system and cannot be ended. The session is over all
// the same: whatever led into its tunnel is taken away, the process is left to
// the system. Waiting for it would keep the service from stopping, and with a
// block on that is a computer without a network.
void Ikev2Session::leaveEngine()
{
    if (m_engine->state() == QProcess::NotRunning) return;
    networkServiceLog("IKEv2: the engine cannot be ended; going on without it");
    m_engine->disconnect();
    m_engine->setParent(nullptr); // its destructor would wait half a minute
    makeEngine();
    cleanUp(true);
    if (m_loop) m_loop->quit();
}

Ikev2Session::~Ikev2Session()
{
    m_request.password.fill(QChar(0));
    if (m_engine->state() == QProcess::NotRunning) return;
    m_engine->kill();
    if (!m_engine->waitForFinished(dyingMs)) leaveEngine();
}

void Ikev2Session::useForTests(const QString& engine, const QString& file, const QStringList& more, int patience, int firstWord)
{
    testProgram = engine; testAuthorities = file; testSettings = more; testPatienceMs = patience; testFirstWordMs = firstWord;
}

bool Ikev2Session::available() { return QFileInfo(program()).isExecutable(); }

// Not waited for. It is rarely needed at all, every engine does the same before
// it begins, and it can hang: with the service waiting here nobody
// could tell it to open the network.
void Ikev2Session::cleanUp(bool afterOneThatHangs)
{
    if (!available()) return;
    QProcess engine;
    prepare(engine);
    engine.setArguments(afterOneThatHangs ? QStringList{"--clean", "--left"} : QStringList{"--clean"});
    engine.setStandardInputFile(QProcess::nullDevice());
    engine.setStandardOutputFile(QProcess::nullDevice());
    engine.setStandardErrorFile(QProcess::nullDevice());
    QElapsedTimer took;
    took.start();
    if (!engine.startDetached()) networkServiceLog("IKEv2: the engine could not be started to clean up");
    else if (took.elapsed() > 1000) networkServiceLog(QStringLiteral("IKEv2: the system took %1 ms to start the engine").arg(took.elapsed()));
}

QString Ikev2Session::text(const QString& code, const QString& detail)
{
    static const struct { const char* code; const char* text; } known[] = {
        {"silent", "The VPN server does not answer over IKEv2 (UDP 500 and 4500)."},
        {"timeout", "The IKEv2 connection was not ready in time."},
        {"no-common-encryption", "The VPN server and this program have no IKEv2 encryption in common."},
        {"gateway-not-trusted", "The IKEv2 certificate of the VPN server was not issued by a trusted authority."},
        {"gateway-other-name", "The IKEv2 certificate of the VPN server was issued for another name."},
        {"gateway-refused", "The VPN server refused the IKEv2 connection before the login."},
        {"auth-refused", "VPN authentication did not complete."},
        {"no-networks", "The VPN server gave no networks for the IKEv2 connection."},
        {"no-address", "The VPN server gave no usable address for the IKEv2 connection."},
        {"bad-networks", "The VPN server sent an invalid network parameter (networks); the connection was refused."},
        {"network-settings", "The IKEv2 tunnel could not be set up on this computer."},
        {"closed-by-gateway", "The VPN server closed the IKEv2 connection."},
        {"no-data", "The VPN server lets us in over IKEv2, but nothing comes through the tunnel: this network or the server drops the data."},
        {"lost", "The IKEv2 connection was lost and the VPN server does not answer over IKEv2 any more."},
        {"no-ipv4", "The VPN server has no IPv4 address for IKEv2."},
        {"not-connected", "The VPN server ended the IKEv2 connection before it was ready."},
    };
    QString result = QStringLiteral("The IKEv2 connection failed (%1).").arg(code);
    for (const auto& item : known)
        if (code == QLatin1String(item.code)) result = QString::fromLatin1(item.text);
    return detail.isEmpty() ? result : result + QLatin1Char('\n') + detail;
}

// --- from any thread

void Ikev2Session::requestStop()
{
    QMetaObject::invokeMethod(this, [this] {
        if (m_stopping || m_engine->state() == QProcess::NotRunning) return;
        m_stopping = true;
        send("stop");
        // The farewell to a silent gateway has its own limits in the engine.
        QTimer::singleShot(farewellMs, this, [this] {
            if (m_engine->state() == QProcess::NotRunning) return;
            networkServiceLog("IKEv2: the engine does not end when it is told to and is killed");
            m_engine->kill();
            QTimer::singleShot(dyingMs, this, &Ikev2Session::leaveEngine);
        });
    }, Qt::QueuedConnection);
}
void Ikev2Session::requestReconnect() { QMetaObject::invokeMethod(this, [this] { send("reconnect"); }, Qt::QueuedConnection); }
void Ikev2Session::requestStats() { QMetaObject::invokeMethod(this, [this] { send("status"); }, Qt::QueuedConnection); }

// --- in the thread of the session

void Ikev2Session::send(const QString& line)
{
    // What is written while it starts is kept until it runs.
    if (m_engine->state() != QProcess::NotRunning) m_engine->write(line.toUtf8() + '\n');
}

Ikev2Session::Result Ikev2Session::run(const Request& request)
{
    m_request = request;
    m_result.password.fill(QChar(0));
    m_result = {}; m_log.clear();
    m_up = m_ended = m_stopping = m_loginSent = m_spoke = m_lost = m_stalled = m_shut = m_gatewaySpeaks = m_cleaned = m_noWay = m_local = false;
    m_again = true;
    m_networks = m_tries = 0; m_way = 0;
    m_gateway.clear(); m_interface.clear(); m_address.clear();
    const auto impossible = [](const char* code) { Result result; result.end = End::NoLogin; result.code = code; return result; };
    QStringList settings;
    for (const auto& address : request.addresses)
        if (ipv4(address) || !testProgram.isEmpty()) settings << "address " + address;
    if (settings.isEmpty()) return impossible("no-ipv4");
    settings << "host " + request.host << "user " + request.username << "authorities " + QDir::toNativeSeparators(authorities());
    if (!request.identity.isEmpty()) settings << "identity " + request.identity;
    if (request.mtu > 0) settings << QStringLiteral("mtu %1").arg(request.mtu);
    settings << testSettings;
    for (const auto& line : std::as_const(settings))
        if (!fits(line, 1000)) return impossible("bad-settings");

    prepare(*m_engine); // the tests change the program
    m_engine->start();
    for (const auto& line : std::as_const(settings)) m_engine->write(line.toUtf8() + '\n');
    if (!request.password.isEmpty()) {
        m_engine->write("password " + request.password.toUtf8() + '\n');
        m_loginSent = true;
    }
    m_engine->write("connect\n");
    m_silence.start(testFirstWordMs ? testFirstWordMs : firstWordMs);
    m_callbacks->phase("login");
    return wait();
}

// Until the session is over, or shut with the engine still at work.
Ikev2Session::Result Ikev2Session::wait()
{
    QEventLoop loop;
    m_loop = &loop;
    const auto over = connect(m_engine, &QProcess::finished, &loop, &QEventLoop::quit);
    const auto broken = connect(m_engine, &QProcess::errorOccurred, &loop, [this, &loop](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart) return;
        finish(End::NoLogin, "not-started");
        loop.quit();
    }, Qt::QueuedConnection);
    // It may have ended while nobody was looking, or never have begun: Windows
    // says so before start() returns.
    if (m_engine->state() != QProcess::NotRunning) loop.exec();
    else if (!m_spoke) finish(End::NoLogin, "not-started");
    disconnect(over); disconnect(broken);
    if (m_engine->state() == QProcess::NotRunning) ended();
    m_loop = nullptr;
    look(false);
    m_silence.stop();
    Result result;
    result.end = m_result.end; result.code = m_result.code; result.detail = m_result.detail;
    // "no-data" is what the service remembers the network by: not when this
    // computer itself did not send the packets.
    if (holds()) { result.end = End::Shut; result.code = !m_stalled ? QStringLiteral("lost") : m_local ? QStringLiteral("network-settings") : QStringLiteral("no-data"); }
    result.password = QString(m_result.password.constData(), m_result.password.size()); // a buffer of its own
    if (!holds()) m_request.password.fill(QChar(0));
    return result;
}

// The engine is no more.
void Ikev2Session::ended()
{
    readEvents(); readLog();
    if (!m_ended && !m_stopping) finish(endWith("crashed"), "crashed");
    // Killed, or it fell over: nobody has cleaned up. It says when it has. The
    // exit code does not tell: on Windows a process that was ended from outside
    // looks like any other. One that never said a word has not begun.
    if (m_cleaned || !m_spoke) return;
    m_cleaned = true;
    networkServiceLog("IKEv2: the engine did not end by itself; cleaning up after it");
    cleanUp();
}

bool Ikev2Session::holds() const { return m_shut && !m_ended && !m_stopping && m_engine->state() != QProcess::NotRunning; }

bool Ikev2Session::isBack()
{
    m_engine->waitForReadyRead(0);
    readEvents(); readLog();
    return !m_lost && holds();
}

Ikev2Session::Result Ikev2Session::goOn(bool again)
{
    m_shut = false;
    if (m_lost) {
        m_again = again;
        ++m_tries;
        send("reconnect");
        look(true);
    }
    return wait();
}

void Ikev2Session::stop()
{
    if (m_engine->state() == QProcess::NotRunning) return;
    networkServiceLog("IKEv2: the tunnel is given up");
    m_stopping = true;
    send("stop");
    if (!m_engine->waitForFinished(farewellMs)) {
        networkServiceLog("IKEv2: the engine does not end when it is told to and is killed");
        m_engine->kill();
        if (!m_engine->waitForFinished(dyingMs)) return leaveEngine();
    }
    ended();
}

bool Ikev2Session::goPast(qintptr socket) const { return boundTo(socket, m_way); }

void Ikev2Session::lost()
{
    // More than data that does not come: whatever was tried for that is over.
    if ((m_lost && !m_stalled) || m_ended) return;
    m_lost = true;
    m_stalled = false;
    m_tries = 0;
    networkServiceLog("IKEv2: the gateway does not answer any more; connecting again");
    m_callbacks->connectionLost();
    look(true);
}

// The gateway answers, and nothing comes out of the tunnel.
void Ikev2Session::stalled(int refused)
{
    if (m_stalled || m_ended) return;
    networkServiceLog(refused ? QStringLiteral("IKEv2: the gateway let us in, but the system itself did not send %1 packet(s) to it").arg(refused)
                              : QStringLiteral("IKEv2: the gateway answers, but no data comes through the tunnel"));
    m_stalled = true;
    // Then it is this computer and not the network: nothing to remember the
    // network by ("no-data" is what the service keeps for a day).
    m_local = refused > 0;
    // Not connected yet: the other way begins at once. With IKEv2 alone it is a
    // connection all the same, and connected() says what is wrong with it.
    if (!m_up) {
        if (!m_request.mayGoOn) return;
        if (m_local && m_result.detail.isEmpty()) m_result.detail = QStringLiteral("the system did not send %1 packet(s) to the VPN server").arg(refused);
        finish(End::NoLogin, m_local ? "network-settings" : "no-data");
        requestStop();
        return;
    }
    m_callbacks->dataFlows(false, m_request.mayGoOn);
    if (!m_request.mayGoOn) return;
    m_lost = true;
    m_tries = 0;
    look(true);
}

void Ikev2Session::found()
{
    m_again = true;
    m_lost = m_stalled = m_noWay = m_local = false;
    m_tries = 0;
    look(false);
}

// After a loss. In a network that lets nothing but the web through IKEv2 never
// comes back, while OpenConnect would work at once. That is so when the server
// itself greets at its ordinary port for a while and says nothing over IKEv2.
// Without any network, or with the login page of a hotel in front of it, there
// is nothing to change to: then it is waited.
void Ikev2Session::look(bool on)
{
    m_open.invalidate();
    delete m_door.data();
    if (!on || !m_lost || !m_request.mayGoOn || !m_again) { m_look.stop(); return; }
    m_since.start();
    m_look.start(testPatienceMs ? testPatienceMs / 4 : lookMs);
    send("way");
}

// Past the tunnel, which leads to nobody now and may be the way to the network
// of the server.
void Ikev2Session::knock(const QJsonObject& way)
{
    if (!m_look.isActive() || m_door || m_stopping || m_ended) return;
    m_gatewaySpeaks = way.value("answered").toBool();
    m_way = quint32(way.value("index").toDouble());
    // Nothing gets past the tunnel then, this look included. The engine gives the
    // tunnel up after a moment of it, and what follows is a Connect like any other.
    if (!way.value("reaches").toBool(true)) {
        if (!m_noWay) networkServiceLog("IKEv2: the system has no way to the server past the tunnel");
        m_noWay = true;
        return doorIsOpen(false);
    }
    m_noWay = false;
    const QHostAddress source(way.value("source").toString()), gateway(m_gateway);
    if (source.isNull() || gateway.isNull()) return doorIsOpen(false);
    m_door = new ServerDoor({m_request.tlsName.isEmpty() ? m_request.host : m_request.tlsName, gateway, m_request.port, authorities(), m_request.tlsPriority},
        // Before the first packet: not even that one may go another way.
        [this, source](QTcpSocket& socket) { return socket.bind(source) && goPast(socket.socketDescriptor()); }, knockMs, this);
    connect(m_door, &ServerDoor::answered, this, [this](bool there) {
        m_door->deleteLater();
        m_door.clear();
        doorIsOpen(there);
    });
}

void Ikev2Session::doorIsOpen(bool open)
{
    if (!m_look.isActive() || m_stopping || m_ended) return;
    if (!open) {
        m_open.invalidate();
        // Nobody needs a second of it when the lid was closed over the weekend.
        if (!testPatienceMs) m_look.setInterval(m_since.elapsed() < 60000 ? lookMs : 4 * lookMs);
        return;
    }
    // Longer after every time the other way was open and led nowhere.
    const int patience = (testPatienceMs ? testPatienceMs : m_stalled ? patienceWithoutDataMs
        : m_gatewaySpeaks ? patienceWithTalkMs : patienceMs) << qMin(m_tries, 4);
    if (!m_open.isValid()) {
        // The network is back, or was never gone. IKEv2 first, and at once
        // instead of after one of its pauses.
        m_open.start();
        m_look.setInterval(qMin(patience / 2, 15000)); // a server counts its visitors
        if (!m_stalled) send("reconnect");
        return;
    }
    if (m_open.elapsed() < patience * 9 / 10) return;
    networkServiceLog(m_stalled ? "IKEv2: the server is there, and the data has to go another way"
                                : "IKEv2: the server is there, but not over IKEv2 any more");
    m_shut = true;
    if (m_loop) m_loop->quit();
}

// What the end means for whoever may go on in another way.
Ikev2Session::End Ikev2Session::endWith(const QString& code) const
{
    const bool refused = code == QLatin1String("auth-refused");
    if (!m_up) return refused ? End::Refused : End::NoLogin;
    // While it was being made again, and not because of the password. "lost" is
    // the engine's word for a tunnel it gave up itself because nothing got past
    // it: that is no end of the connection, whatever arrived a moment before.
    return (m_lost || code == QLatin1String("lost")) && m_request.mayGoOn && !refused ? End::Shut : End::Dropped;
}

// The first reason counts: what follows is only its consequence.
void Ikev2Session::finish(End end, const QString& code)
{
    if (m_ended) return;
    m_ended = true;
    m_result.end = end;
    m_result.code = code;
}

void Ikev2Session::readLog()
{
    m_log += m_engine->readAllStandardError();
    qsizetype end;
    while ((end = m_log.indexOf('\n')) >= 0) {
        const auto line = QString::fromUtf8(m_log.left(end)).trimmed();
        m_log.remove(0, end + 1);
        if (!line.isEmpty()) networkServiceLog("IKEv2: " + line.left(1000));
    }
    if (m_log.size() > longestLine) m_log.clear();
}

void Ikev2Session::readEvents()
{
    while (m_engine->canReadLine()) {
        const auto line = m_engine->readLine(longestLine);
        QJsonParseError problem;
        const auto event = QJsonDocument::fromJson(line, &problem).object();
        if (problem.error != QJsonParseError::NoError) {
            networkServiceLog("IKEv2: an unreadable event of the engine was dropped");
            continue;
        }
        handle(event);
    }
}

void Ikev2Session::handle(const QJsonObject& event)
{
    const auto kind = event.value("event").toString();
    if (!m_spoke) { m_spoke = true; m_silence.stop(); }
    if (kind == "gateway") {
        m_gateway = event.value("address").toString();
        networkServiceLog(QStringLiteral("IKEv2: gateway %1 port %2 answered=%3").arg(event.value("address").toString())
            .arg(event.value("port").toInt()).arg(event.value("answered").toBool()));
    } else if (kind == "password") {
        // Later: the question is waited for, and this may be in the middle of
        // reading several events.
        QMetaObject::invokeMethod(this, &Ikev2Session::askPassword, Qt::QueuedConnection);
    } else if (kind == "certificate") {
        const auto subject = event.value("subject").toString().left(500), issuer = event.value("issuer").toString().left(500);
        if (m_result.detail.isEmpty())
            m_result.detail = event.value("why").toString() + QStringLiteral(": ") + subject + QStringLiteral(" / ") + issuer;
    } else if (kind == "failure") {
        if (m_result.detail.isEmpty()) m_result.detail = event.value("what").toString().left(300);
    } else if (kind == "networks") {
        m_networks = event.value("full").toBool() ? 0 : event.value("count").toInt();
        networkServiceLog(QStringLiteral("IKEv2: %1 added=%2 removed=%3").arg(event.value("full").toBool()
            ? QStringLiteral("all traffic goes through the VPN") : QStringLiteral("networks of the gateway: %1").arg(m_networks))
            .arg(event.value("added").toInt()).arg(event.value("removed").toInt()));
        m_callbacks->tunnelNetworks(event.value("list").toVariant().toStringList());
        if (m_up) m_callbacks->networksChanged(m_networks);
        else m_callbacks->phase("tunnel");
    } else if (kind == "dns") {
        networkServiceLog(QStringLiteral("IKEv2: %1 name server(s) of the gateway are in none of its networks and are not used")
            .arg(event.value("unreachable").toInt()));
    } else if (kind == "connected" || kind == "reconnected") {
        connected(event);
    } else if (kind == "answered") {
        networkServiceLog("IKEv2: the gateway answers after the change of the network");
        // Of the data another event tells.
        if (m_up && !m_stalled) { found(); m_callbacks->reconnected(); }
    } else if (kind == "data") {
        if (!event.value("flows").toBool()) return stalled(event.value("refused").toInt());
        networkServiceLog(QStringLiteral("IKEv2: data comes through the tunnel, the first after %1 ms").arg(event.value("after").toInt()));
        m_callbacks->dataFlows(true);
        if (m_up && m_stalled) { found(); m_callbacks->reconnected(); }
    } else if (kind == "taken") {
        networkServiceLog(QStringLiteral("IKEv2: %1 has a route already that is not ours, of the network this computer is in or of another VPN: "
            "it is not reached through this one").arg(event.value("network").toString().left(64)));
    } else if (kind == "limited") {
        networkServiceLog(QStringLiteral("IKEv2: the gateway lets only a part of the traffic into one of its networks (protocol %1, ports %2-%3)")
            .arg(event.value("protocol").toInt()).arg(event.value("from").toInt()).arg(event.value("to").toInt()));
    } else if (kind == "refused") {
        networkServiceLog(QStringLiteral("IKEv2: the gateway sent something that cannot be used (%1)").arg(event.value("what").toString().left(64)));
    } else if (kind == "size") {
        networkServiceLog(QStringLiteral("IKEv2: large packets do not get through this network; the tunnel takes %1 bytes now").arg(event.value("mtu").toInt()));
    } else if (kind == "way") {
        knock(event);
    } else if (kind == "lost") {
        lost();
    } else if (kind == "status") {
        oc_stats stats{};
        stats.rx_bytes = uint64_t(event.value("received").toDouble());
        stats.tx_bytes = uint64_t(event.value("sent").toDouble());
        stats.rx_pkts = uint64_t(event.value("receivedPackets").toDouble());
        stats.tx_pkts = uint64_t(event.value("sentPackets").toDouble());
        m_callbacks->stats(&stats, {});
    } else if (kind == "stopped") {
        m_cleaned = true;
    } else if (kind == "ended") {
        const auto code = event.value("code").toString();
        finish(endWith(code), code);
    }
}

void Ikev2Session::askPassword()
{
    if (m_stopping || m_ended) return;
    m_callbacks->authFormSeen();
    QString answer;
    // The name of the server is the label: it says whose password is wanted,
    // in every language, and the same question again is known by it.
    const bool answered = m_callbacks->input(QStringLiteral("Пароль VPN"), m_request.host, {}, true, {}, {}, answer);
    if (!answered || !fits(answer, 500)) {
        // An empty or an impossible password: as good as none.
        finish(End::Cancelled, "auth-interrupted");
        requestStop();
        return;
    }
    m_loginSent = true;
    m_result.password = QString(answer.constData(), answer.size());
    m_callbacks->phase("authenticating");
    auto line = "password " + answer.toUtf8() + '\n';
    m_engine->write(line);
    line.fill('\0');
    answer.fill(QChar(0));
}

void Ikev2Session::connected(const QJsonObject& event)
{
    if (m_ended) return; // given up a moment ago
    const bool withoutData = m_stalled && !m_up;
    const auto name = event.value("interface").toString(), address = event.value("address").toString(),
        gateway = event.value("gateway").toString();
    QStringList servers;
    for (const auto& server : event.value("dns").toArray()) servers << server.toString();
    // It came from the engine, and before that from the gateway: checked here
    // once more, as everything that reaches the firewall or the window.
    QString error;
    const bool good = ipv4(address) && std::all_of(servers.cbegin(), servers.cend(), ipv4) && !name.isEmpty();
    bool attached = good && !m_guard;
    // Windows shows a new address of an adapter a moment after it was set.
    for (int i = 0; good && !attached && i < 20 && !m_stopping; ++i) {
        if (i) QThread::msleep(100);
        attached = m_guard->attachTunnel(name, address, {}, error);
    }
    if (!attached) {
        networkServiceLog("IKEv2: the tunnel could not be handed to the firewall: " + error);
        m_result.detail = error;
        finish(endWith("network-settings"), "network-settings");
        requestStop();
        return;
    }
    if (m_guard) m_guard->noteSessionPeer(m_request.host, m_request.port, gateway);
    m_callbacks->firewallError({});
    m_callbacks->peer(gateway);
    m_callbacks->tunnelReady(name);
    // Nobody will ask for it again: from here on the engine alone keeps it, if
    // there is no other way it may be needed for.
    if (!m_request.mayGoOn) { m_result.password.fill(QChar(0)); m_result.password.clear(); }
    const auto domains = event.value("domains").toArray().size();
    networkServiceLog(QStringLiteral("IKEv2: %1, tunnel \"%2\", %3").arg(event.value("event").toString(), name, servers.isEmpty()
        ? QStringLiteral("no name server: names are found as before") : domains
        ? QStringLiteral("%1 name server(s) for the names of %2 domain(s), the others are found as before").arg(servers.size()).arg(domains)
        : QStringLiteral("%1 name server(s) for all names").arg(servers.size())));
    m_interface = name; m_address = address;
    found();
    // After a new login the address may be another one: what follows says so.
    if (m_up) m_callbacks->reconnected();
    m_up = true;
    QJsonObject assigned{{"routes", m_networks}};
    if (const int mtu = event.value("mtu").toInt(); mtu > 0) assigned.insert("mtu", mtu);
    m_callbacks->serverSettings(assigned);
    if (withoutData) { m_stalled = true; m_callbacks->dataFlows(false); } // said with "connected"
    m_callbacks->connected(servers.join(QStringLiteral(", ")), address, {}, event.value("cipher").toString().left(200), {});
}
