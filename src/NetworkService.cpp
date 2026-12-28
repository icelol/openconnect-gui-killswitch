// SPDX-License-Identifier: GPL-2.0-or-later
#include "NetworkService.h"
#include "DiskLimits.h"
#include "Ikev2Session.h"
#include "LogShipper.h"
#include "ServiceLog.h"
#include "NetworkLinks.h"
#include "OfficeFirewall.h"
#include "PortalWatch.h"
#include "VpnOptions.h"
#include "MacBootGuard.h"
#ifdef Q_OS_WIN
#include "WindowsSystemService.h"
#else
#include "MacPfStates.h"
#endif
#include "VpnProgress.h"
#include "config.h"
#include "server_storage.h"
#include "vpninfo.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLockFile>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSet>
#include <QScopeGuard>
#include <QtConcurrent/QtConcurrentRun>
#ifdef Q_OS_WIN
#include <winsock2.h>
#else
#include <sys/stat.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <thread>
#endif
#include <csignal>
#include <cstdio>

namespace {
constexpr qint64 maxMessage = 64 * 1024;
volatile std::sig_atomic_t stopping = 0;
void requestStop(int) { stopping = 1; }
bool writeCommand(qintptr fd, char command)
{
#ifdef Q_OS_WIN
    return ::send(SOCKET(fd), &command, 1, 0) == 1;
#else
    return ::write(fd, &command, 1) == 1;
#endif
}
bool supportedKeys(const QJsonObject& params, const QSet<QString>& keys)
{
    for (auto it = params.begin(); it != params.end(); ++it)
        if (!keys.contains(it.key())) return false;
    return true;
}
void send(QLocalSocket* socket, const QJsonObject& message)
{
    const auto data = QJsonDocument(message).toJson(QJsonDocument::Compact) + '\n';
    if (socket->bytesToWrite() > 1024 * 1024) { socket->abort(); return; }
    socket->write(data);
}

// Without the block there is one attempt and the limit of earlier versions.
// Under the block an attempt goes to one pinned address and, before the login
// form, may be followed by another address or by a fresh lookup, so it gets
// less time, whether one address is pinned or several.
constexpr int openAttemptLimitMs = 30000;
constexpr int pinnedAttemptLimitMs = 18000;
// One Connect tries at most this many addresses before and after a fresh
// lookup, and stops starting new attempts after the total time below.
constexpr int maxAttemptsPerRound = 4;
constexpr int maxConnectTimeMs = 100000;
// A server may lock an account after a few wrong passwords.
constexpr int maxIkeLogins = 3;
// The mode "block outside the office": how often a block is read back while
// the office is open (monitor ticks of 3 s), how often the gateway addresses
// are refreshed there, and how long a VPN session that came along from another
// network may stay silent in the office.
constexpr int calmVerificationTicks = 8;
constexpr qint64 gatewayLookupEveryMs = 6 * 3600 * 1000;
constexpr qint64 lostSessionMs = 10000;
// So long outside in a network that cannot be told from the office (the router
// has a shared address, or none is known yet), and it was another one.
constexpr qint64 sessionOutsideMs = 30000;

QByteArray timestamp()
{
    const auto now = QDateTime::currentDateTime();
    return now.toOffsetFromUtc(now.offsetFromUtc()).toString(Qt::ISODateWithMs).toLatin1();
}

#ifndef Q_OS_WIN
// Shared with networkServiceLog() and with the fatal-signal handler, which
// may use nothing but plain descriptors.
std::atomic<int> logSaved[2] = {-1, -1}, logRead[2] = {-1, -1};
// The stamper thread has taken text out of a pipe and has not written it yet.
std::atomic<int> logInTransit{0};
constexpr int fatalSignals[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE};

void writeAll(int fd, const char* data, size_t size)
{
    while (size) {
        const auto written = ::write(fd, data, size);
        if (written <= 0) { if (written < 0 && errno == EINTR) continue; return; } // a full disk must not stop the service
        data += written; size -= size_t(written);
    }
}

// What the network script and other programs print has a file of its own,
// and nobody adds to it but the stamper.
QString scriptLogName = Disk::scriptLogFile();
qint64 scriptLogMost = Disk::scriptLog;
void keepScriptLogShort()
{
    const int file = logSaved[0].load();
    if (file >= 0 && Disk::longer(file, scriptLogMost))
        ServiceLog::undisturbed([file] { Disk::keepEnd(file, scriptLogName, scriptLogMost); });
}
#endif
}

#ifndef Q_OS_WIN
// The launchd log files receive more than this code writes: Qt warnings, the
// network script and other child processes share the same descriptors. Their
// lines pass through a pipe and get a timestamp here, so every line of the
// service log says when it happened. Lines of networkServiceLog() carry the
// time of the event already and go straight to the file: they must be there
// even if the process dies in the next instruction.
struct ServiceLogStamper::State {
    QByteArray pending[2];
    std::atomic<bool> stop{false};
    std::thread thread;
    struct sigaction previous[std::size(fatalSignals)]{};
    bool handlers = false;

    void emitLine(int index, QByteArray line)
    {
        if (!line.endsWith('\n')) line += '\n';
        line.prepend(timestamp() + ' ');
        writeAll(logSaved[index].load(), line.constData(), size_t(line.size()));
        if (index) ServiceLog::written(); else keepScriptLogShort();
    }
    void drain(int index)
    {
        char buffer[4096];
        for (;;) {
            ++logInTransit;
            const auto size = ::read(logRead[index].load(), buffer, sizeof(buffer));
            if (size > 0) {
                pending[index].append(buffer, qsizetype(size));
                qsizetype end;
                while ((end = pending[index].indexOf('\n')) >= 0 || pending[index].size() > 8192) {
                    if (end < 0) end = pending[index].size() - 1;
                    emitLine(index, pending[index].left(end + 1));
                    pending[index].remove(0, end + 1);
                }
            }
            --logInTransit;
            if (size <= 0) return;
        }
    }
    void run()
    {
        for (;;) {
            pollfd watched[2] = {{logRead[0].load(), POLLIN, 0}, {logRead[1].load(), POLLIN, 0}};
            ::poll(watched, 2, 200);
            for (int index = 0; index < 2; ++index) if (logRead[index] >= 0) drain(index);
            if (stop) break;
        }
        for (int index = 0; index < 2; ++index)
            if (logRead[index] >= 0) { drain(index); if (!pending[index].isEmpty()) emitLine(index, pending[index]); }
    }
};

ServiceLogStamper::ServiceLogStamper(const QString& file, qint64 most) : m_state(new State)
{
    if (!file.isEmpty()) scriptLogName = file;
    if (most > 0) scriptLogMost = most;
    for (int index = 0; index < 2; ++index) {
        const int target = index + 1; // stdout, stderr
        int ends[2];
        const int saved = ::fcntl(target, F_DUPFD_CLOEXEC, 10);
        if (saved < 0) continue;
        if (::pipe(ends) != 0) { ::close(saved); continue; }
        ::fcntl(ends[0], F_SETFD, FD_CLOEXEC);
        ::fcntl(ends[0], F_SETFL, ::fcntl(ends[0], F_GETFL) | O_NONBLOCK);
        if (::dup2(ends[1], target) < 0) { ::close(ends[0]); ::close(ends[1]); ::close(saved); continue; }
        ::close(ends[1]);
        logSaved[index] = saved;
        logRead[index] = ends[0];
    }
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    if (logSaved[1] >= 0) ServiceLog::follow(networkServiceLogFile(), &logSaved[1]);
    keepScriptLogShort();
    if (logRead[0] < 0 && logRead[1] < 0) return;
    m_state->thread = std::thread([state = m_state] { state->run(); });
    // abort(), a Qt fatal message, an uncaught exception or a crash end the
    // process before the thread above runs again; the line that explains the
    // end would stay in the pipe. The handler moves it to the file first.
    struct sigaction action{};
    action.sa_handler = fatalSignal;
    sigemptyset(&action.sa_mask);
    for (size_t index = 0; index < std::size(fatalSignals); ++index)
        ::sigaction(fatalSignals[index], &action, &m_state->previous[index]);
    m_state->handlers = true;
}

ServiceLogStamper::~ServiceLogStamper()
{
    if (m_state->handlers)
        for (size_t index = 0; index < std::size(fatalSignals); ++index)
            ::sigaction(fatalSignals[index], &m_state->previous[index], nullptr);
    ServiceLog::follow({}, nullptr);
    // Give the descriptors back first: nothing written from now on can
    // wait for a reader that is about to stop.
    std::fflush(stdout); std::fflush(stderr);
    for (int index = 0; index < 2; ++index)
        if (logRead[index] >= 0) ::dup2(logSaved[index], index + 1);
    m_state->stop = true;
    if (m_state->thread.joinable()) m_state->thread.join();
    for (int index = 0; index < 2; ++index) {
        const int read = logRead[index].exchange(-1), saved = logSaved[index].exchange(-1);
        if (read >= 0) ::close(read);
        if (saved >= 0) ::close(saved);
    }
    delete m_state;
}

// Runs inside a signal handler: only read, write, dup2, poll, sigaction and
// raise, and no memory that another thread may be changing.
void ServiceLogStamper::fatalSignal(int signal)
{
    for (int index = 0; index < 2; ++index) {
        const int from = logRead[index].load(), to = logSaved[index].load();
        if (from < 0 || to < 0) continue;
        ::dup2(to, index + 1); // whatever is written from now on needs no reader
        char buffer[4096];
        for (;;) {
            const auto size = ::read(from, buffer, sizeof(buffer));
            if (size <= 0) break;
            writeAll(to, buffer, size_t(size));
        }
    }
    // The stamper thread may be between its read and its write.
    for (int waited = 0; waited < 50 && logInTransit.load() > 0; ++waited) ::poll(nullptr, 0, 1);
    struct sigaction standard{};
    standard.sa_handler = SIG_DFL;
    sigemptyset(&standard.sa_mask);
    ::sigaction(signal, &standard, nullptr);
    ::raise(signal);
}
#endif

namespace {
// Only the first line, without anything the progress filter would withhold.
QString loggable(const QString& text)
{
    return safeVpnProgress(text.section('\n', 0, 0)).left(300);
}
}

void networkServiceLog(const QString& line)
{
    QByteArray text = timestamp() + ' ' + line.toUtf8();
    text.replace('\n', ' ');
    text += '\n';
    // One write per line: lines of different threads do not interleave.
#ifndef Q_OS_WIN
    if (const int direct = logSaved[1].load(); direct >= 0) {
        writeAll(direct, text.constData(), size_t(text.size()));
        ServiceLog::written();
        return;
    }
#endif
    std::fwrite(text.constData(), 1, size_t(text.size()), stderr);
    std::fflush(stderr);
    ServiceLog::written();
}

QString networkServiceLogFile()
{
#ifdef Q_OS_WIN
    return QDir(WindowsSystemService::directory()).filePath("service.log");
#else
    return "/var/log/openconnect-network-service-error.log"; // as in the plist of the service
#endif
}

QString networkServiceSocket()
{
#ifdef Q_OS_WIN
    return "OpenConnectKillSwitch-control-v1";
#else
    return "/var/run/openconnect-gui-killswitch/control.sock";
#endif
}

ServiceVpnSession::ServiceVpnSession(NetworkGuard* guard, const QJsonObject& profile, QObject* parent)
    : QThread(parent), m_guard(guard), m_profile(profile)
{
    m_cancelRetry.setParent(this);
    m_cancelRetry.setInterval(100);
    connect(&m_cancelRetry, &QTimer::timeout, this, [this] {
        QMutexLocker lock(&m_lock);
        // The attempt this request was meant for may be over; a later one
        // must not inherit its cancellation.
        if (!m_cancelled && !m_attemptTimedOut) { m_cancelRetry.stop(); return; }
        queueCancelLocked();
    });
    m_connectDeadline.setParent(this);
    m_connectDeadline.setObjectName("vpnConnectDeadline");
    m_connectDeadline.setSingleShot(true);
    m_connectDeadline.setInterval(openAttemptLimitMs);
    connect(&m_connectDeadline, &QTimer::timeout, this, [this] {
        if (m_cancelled || m_connected || awaitingInput()) return;
        {
            QMutexLocker lock(&m_lock);
            if (m_deadlineSerial != m_attemptSerial) return; // that attempt has ended by itself
            // Beside a tunnel that still stands only the attempt is over.
            if (m_beside) {
                if (m_fd >= 0) { m_attemptTimedOut = true; queueCancelLocked(); }
                return;
            }
            // No login form yet, so nothing was typed and another pinned
            // address may still work: end this attempt only. This is not a
            // cancel by the user; the session thread decides what follows.
            if (m_softDeadline && !m_formSeen && m_fd >= 0) {
                m_attemptTimedOut = true;
                queueCancelLocked();
                return;
            }
        }
        report(m_phase == "authenticating"
            ? "VPN server did not complete authentication within 90 seconds. Password acceptance was not confirmed."
            : m_phase == "tunnel"
            ? "VPN tunnel setup timed out after authentication."
            : "VPN connection timed out while contacting the login server.");
        cancel();
    });
    connect(this, &ServiceVpnSession::notification, this, [this](const QJsonObject& event) {
        const auto kind = event.value("event").toString();
        if (kind == "auth" || kind == "connected" || kind == "error") m_connectDeadline.stop();
        if (kind == "phase") {
            m_phase = event.value("phase").toString();
            if (m_cancelled || m_connected || awaitingInput()) return;
            m_connectDeadline.start(m_phase == "authenticating" ? 90000 : m_phase == "tunnel" ? 60000 : m_preAuthLimitMs.load());
        }
    });
    m_connectDeadline.start();
}

ServiceVpnSession::~ServiceVpnSession() { cancel(); wait(); }

void ServiceVpnSession::cancel()
{
    m_cancelled = true;
    QMetaObject::invokeMethod(&m_connectDeadline, "stop", Qt::AutoConnection);
    QMutexLocker lock(&m_lock);
    if (m_ike) m_ike->requestStop();
    queueCancelLocked();
    m_answerReady.wakeAll();
}

void ServiceVpnSession::queueCancelLocked()
{
    if (m_fd >= 0 && !m_cancelCommandSent)
        m_cancelCommandSent = writeCommand(m_fd, OC_CMD_CANCEL);
    // Retry asynchronously when a nonblocking command endpoint is full. No
    // wait/retry loop may run on the control thread or while holding m_lock.
    if (m_fd >= 0 && !m_cancelCommandSent)
        QMetaObject::invokeMethod(&m_cancelRetry, "start", Qt::AutoConnection);
    else
        QMetaObject::invokeMethod(&m_cancelRetry, "stop", Qt::AutoConnection);
}

// The block was enabled under this running session. Its connection was made
// before the block: the firewall has no state for it, the gateway rule admits
// only new connections of this service, and nothing made earlier is trusted.
// Left alone the session would stall until dead-peer detection. "Pause" makes
// the library close its connections at once; VpnInfo::mainloop() then enters
// the main loop again, which reconnects with the session cookie - no login -
// to the address this session is on, now pinned first.
bool ServiceVpnSession::reconnect()
{
    QMutexLocker lock(&m_lock);
    if (m_beside && !m_cancelled) {
        // The login beside IKEv2 belongs to the network, or to the firewall, of
        // before. IKEv2 first; it is made again when that is not enough.
        m_interrupted = true;
        m_attemptTimedOut = true;
        queueCancelLocked();
        declineLocked();
    }
    if (m_ike && !m_cancelled) { m_ike->requestReconnect(); return true; }
    return m_fd >= 0 && !m_cancelled && writeCommand(m_fd, OC_CMD_PAUSE);
}

void ServiceVpnSession::requestStats()
{
    QMutexLocker lock(&m_lock);
    if (m_ike && !m_cancelled) { m_ike->requestStats(); return; }
    if (m_fd >= 0 && !m_cancelled && !m_statsPending)
        m_statsPending = writeCommand(m_fd, OC_CMD_STATS);
}

bool ServiceVpnSession::awaitingInput() const
{
    QMutexLocker lock(&m_lock);
    return !m_challenge.isEmpty();
}

bool ServiceVpnSession::answer(const QString& challenge, bool accepted, const QString& answer)
{
    QMutexLocker lock(&m_lock);
    if (m_challenge.isEmpty() || challenge != m_challenge || answer.size() > 4096 || m_answered)
        return false;
    m_answer = answer;
    m_accepted = accepted;
    // "Cancel" ends a Connect. One that is being made again only does without
    // the other way; its end has a button of its own.
    if (!accepted && !m_beside) {
        m_cancelled = true;
        queueCancelLocked();
    }
    m_answered = true;
    m_answerReady.wakeAll();
    if (accepted) {
        m_phase = "authenticating";
        m_connectDeadline.start(90000);
    }
    return true;
}

// The window that would have to answer is not there. A Connect ends with it; a
// tunnel that only waits for its server goes on without the answer.
void ServiceVpnSession::nobodyAnswers()
{
    if (!m_beside) return cancel();
    QMutexLocker lock(&m_lock);
    declineLocked();
}

void ServiceVpnSession::declineLocked()
{
    if (m_challenge.isEmpty() || m_answered) return;
    m_accepted = false;
    m_answered = true;
    m_answerReady.wakeAll();
}

bool ServiceVpnSession::input(const QString& title, const QString& label, const QStringList& choices,
    bool secret, const QString& banner, const QString& message, QString& answer)
{
    QMutexLocker lock(&m_lock);
    if (m_cancelled || choices.size() > 256)
        return false;
    m_asked = true;
    m_challenge = QString::number(QRandomGenerator::system()->generate64(), 16);
    m_answer.clear(); m_answered = false; m_accepted = false;
    emit notification({{"event", "auth"}, {"challenge", m_challenge}, {"title", title.left(256)},
        {"label", label.left(2048)}, {"secret", secret}, {"choices", QJsonArray::fromStringList(choices)},
        {"banner", banner.left(4096)}, {"message", message.left(4096)}});
    QDeadlineTimer deadline(120000);
    while (!m_answered && !m_cancelled && !deadline.hasExpired()) {
        if (!m_beside) { m_answerReady.wait(&m_lock, deadline); continue; }
        // The answer may not be needed any more.
        m_answerReady.wait(&m_lock, 500);
        lock.unlock();
        const bool back = m_old->isBack();
        lock.relock();
        if (back) { m_interrupted = true; break; }
    }
    const bool ok = m_answered && m_accepted && !m_cancelled;
    // Hand the caller its own buffer: an implicitly shared copy would make
    // fill() below detach and wipe nothing.
    answer = ok ? QString(m_answer.constData(), m_answer.size()) : QString();
    m_challenge.clear(); m_answer.fill(QChar(0)); m_answer.clear();
    return ok;
}

void ServiceVpnSession::connected(const QString& dns, const QString& ip, const QString& ip6,
    const QString& cstp, const QString& dtls)
{
    m_connected = true;
    // Nothing goes back to the login from here on.
    m_typedPassword.fill(QChar(0)); m_typedPassword.clear();
    QJsonObject event{{"event", "connected"}, {"dns", dns}, {"ip", ip}, {"ip6", ip6},
        {"cstp", cstp}, {"dtls", dtls}, {"server", m_assigned}, {"way", m_way}};
    if (m_noData) event.insert("stalled", true);
    m_noData = false;
    emit notification(event);
}

void ServiceVpnSession::serverSettings(const QJsonObject& assigned)
{
    for (auto it = assigned.begin(); it != assigned.end(); ++it)
        if (it.value().isDouble()) m_assigned.insert(it.key(), it.value());
}

void ServiceVpnSession::stats(const oc_stats* value, const QString& dtls)
{
    { QMutexLocker lock(&m_lock); m_statsPending = false; }
    // One session for whoever looks at it, over one tunnel after the other.
    m_sent = value->tx_bytes; m_received = value->rx_bytes;
    emit notification({{"event", "stats"}, {"tx", QString::number(m_sentBefore + m_sent)},
        {"rx", QString::number(m_receivedBefore + m_received)}, {"dtls", dtls}});
}

void ServiceVpnSession::error(const QString& message)
{
    // An attempt that may be repeated with another address keeps its error to
    // itself: the user is told once, when the Connect as a whole has failed.
    if (m_holdErrors) {
        QMutexLocker lock(&m_lock);
        if (m_heldError.isEmpty()) m_heldError = message;
        return;
    }
    report(message);
}

void ServiceVpnSession::report(const QString& message, const QString& code, const QString& detail)
{
    if (m_beside) { networkServiceLog("Beside IKEv2: " + loggable(message)); return; }
    if (m_cancelled || m_reportedError.exchange(true)) return;
    QJsonObject event{{"event", "error"}, {"message", message.left(4096)}};
    if (!code.isEmpty()) event.insert("code", code);
    if (!detail.isEmpty()) event.insert("detail", detail.left(1024));
    emit notification(event);
}

void ServiceVpnSession::firewallError(const QString& message)
{
    QJsonObject event{{"event", "firewallError"}, {"message", message.left(4096)}};
    if (!message.isEmpty()) {
        QMutexLocker lock(&m_lock);
        if (!m_failureCode.isEmpty()) event.insert("code", m_failureCode);
    }
    emit notification(event);
}

void ServiceVpnSession::failureCode(const QString& code)
{
    QMutexLocker lock(&m_lock);
    m_failureCode = code;
}

// Called by the session thread once the firewall accepted the gateway: from
// here the address this attempt goes to is known.
void ServiceVpnSession::gatewayPrepared()
{
    m_candidate = m_guard->gatewayCandidate(m_gateway);
    if (!m_candidate.total) return; // no block: one ordinary attempt, as always
    if (!m_roundTotal) {
        int untried = 0;
        for (const auto& address : m_candidate.addresses) untried += !m_failedAddresses.contains(address);
        m_roundIndex = 0;
        m_roundTotal = qBound(1, untried, maxAttemptsPerRound);
    }
    ++m_roundIndex;
    m_preAuthLimitMs = pinnedAttemptLimitMs;
    m_holdErrors = true;
    m_softDeadline = true;
    networkServiceLog(QStringLiteral("VPN attempt %1/%2: gateway=%3 address=%4 pinned=%5")
        .arg(m_roundIndex).arg(m_roundTotal).arg(m_gateway.host(), m_candidate.address).arg(m_candidate.total));
    if (m_cancelled) return;
    emit notification({{"event", "attempt"}, {"index", m_roundIndex}, {"total", qMax(m_roundIndex, m_roundTotal)}});
}

void ServiceVpnSession::tunnelReady(const QString& name)
{
    m_tunnel = name;
    if (name.isEmpty()) m_tunnelNetworks.clear();
    emit notification({{"event", "tunnel"}, {"name", name}, {"networks", QJsonArray::fromStringList(m_tunnelNetworks)}});
}

void ServiceVpnSession::tunnelNetworks(const QStringList& networks)
{
    m_tunnelNetworks = networks;
    if (!m_tunnel.isEmpty()) tunnelReady(m_tunnel);
}

void ServiceVpnSession::reconnected()
{
    // Of the data it is asked anew, and said again if it still does not come.
    m_noData = false;
    emit notification({{"event", "reconnected"}});
}

// The network the computer is in, by its router. Empty: it cannot be told.
QString ServiceVpnSession::networkHere() const
{
    if (!s_networkForTests.isNull()) return s_networkForTests;
    for (const auto& link : NetworkLinks::read(m_tunnel, false))
        if (link.primary) return link.hardware.isEmpty() || Office::Logic::sharedHardware(link.hardware) ? QString() : link.router + '|' + link.hardware;
    return {};
}

// Some networks let IKE through and drop the data, and the next time it is the
// same: "automatic" need not find it out again for a day. Of another server this
// says nothing.
QString ServiceVpnSession::placeHere() const
{
    const auto network = networkHere();
    return network.isEmpty() ? QString() : network + QStringLiteral(" > ") + m_gateway.host() + ':' + QString::number(m_gateway.port(443));
}

void ServiceVpnSession::dataFlows(bool flows, bool goesOn)
{
    m_noData = !flows;
    if (flows) emit notification({{"event", "place"}, {"key", placeHere()}, {"without", false}});
    if (m_connected && !flows) emit notification({{"event", "stalled"}, {"lost", goesOn}});
}

void ServiceVpnSession::connectionLost()
{
    // More than data that does not come; when it is back, that is asked anew.
    m_noData = false;
    emit notification({{"event", "lost"}});
}

void ServiceVpnSession::networksChanged(int count)
{
    emit notification({{"event", "networks"}, {"routes", count}});
}

void ServiceVpnSession::authFormSeen()
{
    m_formSeen = true;
    m_softDeadline = false;
    m_holdErrors = false;
    if (!m_candidate.total) return;
    networkServiceLog(QStringLiteral("VPN attempt %1/%2 reached the login form: address=%3")
        .arg(m_roundIndex).arg(m_roundTotal).arg(m_candidate.address));
    QString orderError;
    m_guard->promoteGatewayAddress(m_gateway, m_candidate.address, orderError);
    if (!orderError.isEmpty()) networkServiceLog("Gateway address order was not saved: " + orderError);
}

void ServiceVpnSession::beginAttempt(qintptr fd)
{
    quint64 serial;
    {
        QMutexLocker lock(&m_lock);
        m_fd = fd;
        m_cancelCommandSent = false;
        m_attemptTimedOut = false;
        m_failureCode.clear();
        m_heldError.clear();
        serial = ++m_attemptSerial;
    }
    m_candidate = {};
    m_formSeen = false;
    m_softDeadline = false;
    m_holdErrors = false;
    ++m_attempts;
    // The timer belongs to the control thread. The serial ties it to this
    // attempt: a limit that expires late must not end the next one.
    QMetaObject::invokeMethod(this, [this, serial] {
        m_deadlineSerial = serial;
        if (!m_cancelled && !m_connected) m_connectDeadline.start(m_preAuthLimitMs.load());
    }, Qt::QueuedConnection);
}

// Returns whether the time limit, and not the user or the server, ended it.
bool ServiceVpnSession::endAttempt()
{
    QMutexLocker lock(&m_lock);
    m_fd = -1;
    ++m_attemptSerial;
    m_softDeadline = false;
    return m_attemptTimedOut.exchange(false);
}

// A failed attempt of the session thread: true when the same Connect goes on
// with another pinned address. Never after the login form was seen, because
// that would send typed credentials again or ask for them twice.
bool ServiceVpnSession::retryAfterFailure(VpnInfo& vpn, bool timedOut)
{
    m_holdErrors = false;
    QString held;
    { QMutexLocker lock(&m_lock); held = m_heldError; }
    const auto timeoutText = QStringLiteral("VPN connection timed out while contacting the login server.");
    const auto reason = timedOut ? timeoutText : !held.isEmpty() ? held : vpn.last_err;
    m_lastFailure = reason;
    const bool beforeLogin = vpn.loginAttempted && !vpn.authFormSeen && !m_formSeen && !vpn.killSwitchFailed;
    if (!beforeLogin || !m_candidate.total) {
        if (vpn.authFormSeen || m_formSeen) networkServiceLog(QStringLiteral("VPN session did not complete after the login form%1").arg(timedOut ? " (time limit)" : ""));
        else networkServiceLog(QStringLiteral("VPN connection failed: %1 code=%2").arg(loggable(reason), vpn.last_err_code));
        report(reason, vpn.last_err_code);
        return false;
    }
    m_failedAddresses << m_candidate.address;
    networkServiceLog(QStringLiteral("VPN attempt %1/%2 failed before login: address=%3 reason=%4")
        .arg(m_roundIndex).arg(m_roundTotal).arg(m_candidate.address, timedOut
            ? QStringLiteral("no login form within %1 s").arg(m_preAuthLimitMs.load() / 1000) : loggable(reason)));
    QString orderError;
    m_guard->demoteGatewayAddress(m_gateway, m_candidate.address, orderError);
    if (!orderError.isEmpty()) networkServiceLog("Gateway address order was not saved: " + orderError);
    const bool timeLeft = m_connectTime.elapsed() < maxConnectTimeMs && m_attempts < 2 * maxAttemptsPerRound;
    auto next = m_guard->gatewayCandidate(m_gateway);
    // The cap of a round is there for addresses that take their whole time
    // limit. One that failed by itself (no route to its family, a refused
    // connection) cost nothing and must not keep the next address untried.
    if (timeLeft && next.total && !m_failedAddresses.contains(next.address)
        && (m_roundIndex < m_roundTotal || !timedOut)) {
        if (m_roundIndex >= m_roundTotal) m_roundTotal = m_roundIndex + 1; // never "5 of 4"
        return true;
    }
    // Every pinned address failed. The gateway may have moved, or the first
    // lookup happened behind a captive portal: ask once more, and go on only
    // if that produced an address that was not tried yet.
    if (timeLeft && !m_refreshed) {
        m_refreshed = true;
        QString refreshError;
        const bool changed = m_guard->refreshGatewayAddresses(m_gateway, refreshError);
        if (!refreshError.isEmpty()) firewallError(refreshError);
        next = m_guard->gatewayCandidate(m_gateway);
        networkServiceLog(QStringLiteral("Gateway addresses after a fresh lookup: changed=%1 pinned=%2").arg(changed).arg(next.total));
        if (changed && next.total && !m_failedAddresses.contains(next.address)) {
            m_roundTotal = 0; // counted again from the new list
            return true;
        }
    }
    // One pinned address or several: every one of them was tried. What the
    // last attempt said (a certificate, a time limit) goes along as detail.
    networkServiceLog(QStringLiteral("VPN connection failed: none of %1 gateway address(es) answered; last reason: %2")
        .arg(m_failedAddresses.size()).arg(loggable(reason)));
    report(QStringLiteral("None of the %1 VPN gateway addresses answered.").arg(m_failedAddresses.size()),
        QStringLiteral("gateway-addresses-exhausted"), reason);
    return false;
}

// Between two attempts of one Connect the tunnel exception and the endpoints
// of the failed attempt are removed. When that fails the Connect ends here,
// and it must end like any other: with the error the user is waiting for.
bool ServiceVpnSession::releaseForNextAttempt()
{
    QString cleanup;
    if (m_guard->lockTunnel(cleanup)) return true;
    firewallError(cleanup);
    networkServiceLog(QStringLiteral("VPN connect stopped between attempts: %1").arg(cleanup));
    report(m_lastFailure.isEmpty() ? cleanup : m_lastFailure, {}, cleanup);
    return false;
}

void ServiceVpnSession::progress(int level, const QString& message)
{
    if (level > PRG_INFO || m_cancelled) return;
    // The library has no call for these two; it only announces them.
    static const QRegularExpression timers(QStringLiteral("DPD (\\d{1,6}), Keepalive (\\d{1,6})"));
    if (const auto match = timers.match(message); match.hasMatch()) {
        m_assigned.insert("dpd", match.captured(1).toInt());
        m_assigned.insert("keepalive", match.captured(2).toInt());
    }
    const auto safe = safeVpnProgress(message);
    if (safe.isEmpty()) return;
    emit notification({{"event", "progress"}, {"message", safe}, {"level", level}});
}

void ServiceVpnSession::phase(const QString& phase)
{
    // Past the login (with or without a form) an attempt is never repeated
    // and its time limits are the long, final ones.
    if (phase == "tunnel" || phase == "authenticating") {
        m_formSeen = true; m_softDeadline = false; m_holdErrors = false;
    }
    if (!m_cancelled) emit notification({{"event", "phase"}, {"phase", phase}});
}

// "auto" is IKEv2, and OpenConnect when that is not to be had: the server does
// not speak it, a network lets nothing but the web through, or the certificate
// is not one to trust. A login the server has refused ends there: the same
// words at another door would count as one more wrong attempt. A connection
// that was up and does not come back goes on over OpenConnect too: that one
// logs in while the old tunnel still stands, and only then they are exchanged.
void ServiceVpnSession::run()
{
    m_gateway = QUrl(m_profile.value("gateway").toString());
    m_connectTime.start();
    const auto way = m_profile.value("protocol").toString("anyconnect");
    const bool automatic = way == "auto";
    m_way = {{"automatic", automatic}};
    bool ikev2 = automatic || way == "ikev2";
    if (automatic && !m_avoid.isEmpty() && m_avoid.contains(placeHere())) {
        networkServiceLog("IKEv2 is left out: no data of it came through here less than a day ago, and OpenConnect did");
        m_way.insert("instead", "no-data-before");
        ikev2 = false;
    }
    if (!ikev2 || !runIkev2(automatic)) {
        takesWay("openconnect");
        if (!m_cancelled) runOpenConnect();
        // Without IKEv2 it does not work here either, or took so long that the
        // person gave up: the next time it is asked again. A refused password
        // says the opposite, OpenConnect gets through.
        if (m_way.value("instead") == QLatin1String("no-data-before") && !m_connected && !m_formSeen)
            emit notification({{"event", "place"}, {"key", placeHere()}, {"without", false}});
    }
    m_typedPassword.fill(QChar(0)); m_typedPassword.clear();
    QString cleanup;
    if (!m_guard->lockTunnel(cleanup)) firewallError(cleanup);
}

// The IPv4 addresses of the server, the preferred one first. Under the block
// they are the pinned ones and no name server is asked.
QStringList ServiceVpnSession::gatewayAddresses()
{
    QStringList result;
    const auto pinned = m_guard->gatewayCandidate(m_gateway);
    if (pinned.total) {
        for (const auto& address : pinned.addresses)
            if (QHostAddress(address).protocol() == QAbstractSocket::IPv4Protocol) result << address;
        return result;
    }
    // Cancel must not wait for a name server that says nothing.
    auto lookup = QtConcurrent::run([host = m_gateway.host()] { return QHostInfo::fromName(host).addresses(); });
    QElapsedTimer waited;
    waited.start();
    while (!lookup.isFinished() && !m_cancelled && waited.elapsed() < 10000) QThread::msleep(20);
    if (lookup.isFinished())
        for (const auto& address : lookup.result())
            if (address.protocol() == QAbstractSocket::IPv4Protocol && !result.contains(address.toString())) result << address.toString();
    return result.mid(0, 8);
}

// As the login form of OpenConnect does it: an empty name is asked for again.
bool ServiceVpnSession::askUsername(QString& username)
{
    do {
        if (!input(QStringLiteral("Логин VPN"), m_gateway.host(), {}, false, {}, {}, username)) return false;
        username = username.trimmed();
    } while (username.isEmpty());
    return true;
}

void ServiceVpnSession::takesWay(const QString& type, const QString& trying)
{
    m_way.insert("type", type);
    if (trying.isEmpty()) m_way.remove("trying"); else m_way.insert("trying", trying);
    emit notification({{"event", "way"}, {"way", m_way}});
}

bool ServiceVpnSession::runIkev2(bool mayGoOn)
{
    takesWay("ikev2");
    // The Connect goes on over OpenConnect, or ends here with an error.
    const auto otherwise = [&](const QString& code, const QString& detail, const QString& message, const QString& reported) {
        networkServiceLog(QStringLiteral("IKEv2 is not possible: %1 %2").arg(code, loggable(detail)));
        if (m_cancelled) return true;
        if (!mayGoOn) { report(message, reported, detail); return true; }
        QString cleanup;
        if (!m_guard->lockTunnel(cleanup)) { firewallError(cleanup); report(message, reported, cleanup); return true; }
        m_way.insert("instead", code);
        if (!detail.isEmpty()) m_way.insert("detail", detail.left(1024));
        return false;
    };
    const auto failed = [&](const QString& code, const QString& detail = {}) {
        return otherwise(code, detail, Ikev2Session::text(code), "ikev2-" + code);
    };
    if (!Ikev2Session::available()) return failed("not-installed");

    QString problem, code;
    if (!m_guard->prepareConnection(m_gateway, problem, &code)) {
        if (code == QLatin1String("verification")) code.clear();
        // OpenConnect runs into the same and says so by itself.
        if (mayGoOn) return false;
        failureCode(code);
        if (code != QLatin1String("gateway-unresolved-blocked")) firewallError(problem);
        report(problem, code);
        return true;
    }
    firewallError({});
    Ikev2Session::Request request;
    request.host = m_gateway.host();
    request.port = quint16(m_gateway.port(443));
    request.addresses = gatewayAddresses();
    if (m_cancelled) return true;
    if (request.addresses.isEmpty()) return failed("no-ipv4");
    if (!m_guard->allowIke(problem)) {
        firewallError(problem);
        return otherwise("firewall", problem, problem, {});
    }
    const auto options = m_profile.value("options").toObject();
    request.identity = options.value("ikev2Name").toString();
    request.mtu = options.value("mtu").toInt();
    request.mayGoOn = mayGoOn;
    // The other door is looked at as OpenConnect would do it (gnutls.c there).
    request.tlsPriority = options.value("gnutlsPriority").toString().toUtf8();
    if (request.tlsPriority.isEmpty())
        request.tlsPriority = QByteArray("NORMAL:-VERS-SSL3.0:+SHA256:%COMPAT") + (m_profile.value("tls12Only").toBool() ? ":-VERS-ALL:+VERS-TLS1.2" : "")
            + (options.value("pfs").toBool() ? ":-RSA" : "") + (options.value("allowInsecureCrypto").toBool()
                ? ":+3DES-CBC:+ARCFOUR-128:+SHA1:%VERIFY_ALLOW_SIGN_WITH_SHA1:%UNSAFE_RENEGOTIATION" : ":-3DES-CBC:-ARCFOUR-128");
    request.tlsName = options.value("sni").toString();
    request.username = m_profile.value("username").toString().left(1024).trimmed();
    const auto unanswered = [&] {
        if (!m_cancelled) report(QObject::tr("VPN authentication did not complete."), "auth-interrupted");
        return true;
    };
    if (request.username.isEmpty() && !askUsername(request.username)) return unanswered();

    Ikev2Session session(m_guard, this);
    { QMutexLocker lock(&m_lock); m_ike = &session; }
    const auto unbind = qScopeGuard([this] { QMutexLocker lock(&m_lock); m_ike = nullptr; });
    // Before it is up: "connected" comes while run() is still at work.
    const auto tried = [&] { QMutexLocker lock(&m_lock); m_login = request.username; };
    tried();
    auto result = session.run(request);
    for (int attempt = 1;;) {
        if (m_cancelled) { session.stop(); return true; }
        m_typedUser = request.username;
        m_typedPassword.fill(QChar(0));
        m_typedPassword = QString(result.password.constData(), result.password.size());
        switch (result.end) {
        case Ikev2Session::End::Cancelled: return unanswered();
        case Ikev2Session::End::Dropped:
            networkServiceLog(QStringLiteral("IKEv2 session ended: %1 %2").arg(result.code, loggable(result.detail)));
            report(Ikev2Session::text(result.code), result.code == "auth-refused" ? result.code : "ikev2-" + result.code, result.detail);
            return true;
        case Ikev2Session::End::Refused:
            networkServiceLog(QStringLiteral("IKEv2: the login was refused, attempt %1").arg(attempt));
            if (attempt++ >= maxIkeLogins) { report(Ikev2Session::text(result.code), result.code); return true; }
            // Either of the two may be the wrong one.
            if (!askUsername(request.username)) return unanswered();
            tried();
            result = session.run(request);
            continue;
        case Ikev2Session::End::Shut:
            if (!session.holds()) {
                // The engine is gone, and its tunnel with it. What follows is a
                // Connect like any other, with a password known to be good.
                m_connected = false;
                m_noData = false; // that was said of the tunnel that is gone
                m_assigned = {};
                m_attempts = m_roundIndex = m_roundTotal = 0;
                m_connectTime.start();
                tunnelReady({});
                emit notification({{"event", "down"}});
                return failed(result.code, result.detail);
            }
            m_why = result.code;
            if (runOpenConnect(&session)) return true;
            if (m_cancelled) { session.stop(); return true; }
            takesWay("ikev2");
            // Nobody is asked, and no password refused, twice for one loss.
            result = session.goOn(m_interrupted || (!m_asked && !m_refused));
            continue;
        case Ikev2Session::End::NoLogin:
            return failed(result.code, result.detail);
        }
    }
}

// OpenConnect is let in: the tunnel that led nowhere goes, the new one comes.
void ServiceVpnSession::exchange(Ikev2Session& old)
{
    m_beside = false;
    m_old = nullptr;
    m_noData = false;
    { QMutexLocker lock(&m_lock); m_ike = nullptr; }
    old.stop(); // its last figures come with it
    m_sentBefore += m_sent; m_receivedBefore += m_received;
    m_sent = m_received = 0;
    m_assigned.remove("routes"); m_assigned.remove("mtu");
    QString problem;
    if (!m_guard->allowIke(problem, false)) firewallError(problem);
    m_way.insert("instead", m_why);
    takesWay("openconnect");
}

// "beside": an IKEv2 session that waits for its server and still holds the
// tunnel. Then this is one attempt, to the address of that session and past its
// tunnel, and nobody hears of it unless it succeeds; false: it did not.
bool ServiceVpnSession::runOpenConnect(Ikev2Session* beside)
{
    m_asked = m_refused = m_interrupted = false;
    if (beside) {
        m_old = beside;
        m_beside = true;
        m_connected = false; // for the time limits of a login
        m_connectTime.start();
        takesWay("ikev2", "openconnect");
    }
    const auto still = qScopeGuard([this] {
        if (!m_beside) return;
        m_beside = false;
        m_old = nullptr;
        m_connected = true;
        QMetaObject::invokeMethod(&m_connectDeadline, "stop", Qt::QueuedConnection);
        emit notification({{"event", "phase"}, {"phase", ""}});
    });
    // Under the kill switch every attempt goes to one pinned address. An
    // attempt that fails before the login form moves that address to the end
    // and the next one is tried, see retryAfterFailure().
    for (;;) {
        auto profile = new StoredServer;
        profile->set_server_gateway(m_profile.value("gateway").toString());
        const auto protocol = m_profile.value("protocol").toString("anyconnect");
        profile->set_protocol_name(protocol == "auto" ? QStringLiteral("anyconnect") : protocol);
        profile->set_proxy(false);
        profile->set_username(m_typedUser.isEmpty() ? m_profile.value("username").toString().left(1024) : m_typedUser);
        // Used once, for the first form; what is typed after that counts.
        if (!m_typedPassword.isEmpty()) profile->set_password(QString(m_typedPassword.constData(), m_typedPassword.size()));
        profile->set_groupname(m_profile.value("group").toString().left(1024));
        profile->set_disable_udp(m_profile.value("disableUdp").toBool());
        profile->set_tls12_only(m_profile.value("tls12Only").toBool());
        profile->set_legacy_auth(m_profile.value("legacyAuth").toBool());
        profile->set_reconnect_timeout(qBound(1, m_profile.value("reconnectTimeout").toInt(300), 3600));
        profile->set_dtls_reconnect_timeout(qBound(1, m_profile.value("dtlsPeriod").toInt(25), 120));
        profile->set_service_options(m_profile.value("options").toObject());
        bool retry = false;
        // Credentials are requested over authenticated IPC and retained only in
        // this process/session. No service-side QSettings writes or shell input.
        try {
            VpnInfo vpn("AnyConnect-compatible OpenConnect GUI VPN Agent", profile,
                static_cast<VpnCallbacks*>(this));
            profile = nullptr; // VpnInfo owns it now.
            vpn.killSwitch = m_guard;
            if (beside) {
                vpn.pastAddress = beside->gateway();
                vpn.goPast = [beside](qintptr socket) { return beside->goPast(socket); };
            }
            vpn.setUrl(m_gateway);
            beginAttempt(vpn.get_cmd_fd());
            // Destroy this binding before VpnInfo closes the descriptor, including
            // during exceptions. A recycled fd must never receive our commands.
            bool timedOut = false, bound = true;
            const auto unbind = qScopeGuard([&] { if (bound) endAttempt(); });
            if (m_cancelled) cancel();
            if (!m_cancelled) {
                int result = vpn.connect();
                if (beside && result == 0) {
                    // Let in, and not needed or not wanted any more.
                    if (beside->isBack()) m_interrupted = true;
                    if (m_interrupted || m_attemptTimedOut) result = -1;
                }
                if (result == 0 && !m_cancelled) {
                    m_softDeadline = false; m_holdErrors = false;
                    { QMutexLocker lock(&m_lock); m_login = vpn.ss->get_username(); }
                    // IKEv2 brought no data here, and this gets through: only now
                    // it is worth remembering.
                    if ((beside ? m_why : m_way.value("instead").toString()) == QLatin1String("no-data"))
                        emit notification({{"event", "place"}, {"key", placeHere()}, {"without", true}});
                    if (beside) {
                        vpn.pastAddress.clear(); vpn.goPast = nullptr; // a new connection finds its own way
                        exchange(*beside);
                    }
                    vpn.mainloop();
                } else if (beside) {
                    timedOut = endAttempt(); bound = false;
                    m_refused = vpn.last_err_code == QLatin1String("auth-refused");
                    networkServiceLog(QStringLiteral("OpenConnect did not take over, IKEv2 goes on: %1")
                        .arg(m_interrupted ? QStringLiteral("not needed or not in this network any more")
                            : timedOut ? QStringLiteral("time limit") : loggable(vpn.last_err)));
                } else {
                    timedOut = endAttempt(); bound = false;
                    // Nothing was typed yet, so repeating the attempt cannot
                    // resend or re-prompt for credentials.
                    if (!m_cancelled) retry = retryAfterFailure(vpn, timedOut);
                }
            }
        } catch (const std::exception& exception) {
            delete profile;
            m_holdErrors = false;
            report(QString::fromUtf8(exception.what()));
        }
        if (!retry || m_cancelled || !releaseForNextAttempt()) break;
    }
    return !m_beside;
}

NetworkService::NetworkService(NetworkGuard* guard, const ServiceUsers& users, const QString& socket,
    const QString& initialGateway, QObject* parent)
    : QObject(parent), m_guard(guard), m_users(users), m_socketPath(socket),
      m_gateway(initialGateway), m_desired(guard->isRequested())
{
    m_uptime.start(); m_phaseTime.start();
    connect(&m_server, &QLocalServer::newConnection, this, &NetworkService::accept);
    connect(&m_monitor, &QTimer::timeout, this, [this] {
        if (m_session && m_vpnState == "connected") m_session->requestStats();
        endSessionFromOutside();
        endLostSession();
        rememberGateway();
        followLocalNetworks();
        // Restoring also removes the tunnel exception, so never under a session.
        if (m_bootRestorePending && !m_busy && !m_session && !m_bootRestore.isRunning()
            && ++m_bootRestoreTicks >= bootRestoreRetryTicks) {
            m_bootRestoreTicks = 0;
            retryBootRestore();
            return;
        }
        // A startup failure is resolved by a command or by the restore above.
        // Everything else keeps being checked: one pfctl call that timed out
        // must not leave "not confirmed" on screen for the whole uptime. With
        // the block off only an unconfirmed OFF is worth another look.
        if (m_busy || m_startupFailure || m_verification.isRunning()
            || (!m_guard->isArmed() && m_verified)) return;
        // Eight hours at a desk: a confirmed block needs no look every 3 s.
        if (officeActive() && m_verified && m_office->place() == Office::placeName(Office::Place::Office)
            && ++m_calmTicks % calmVerificationTicks) return;
        auto watcher = new QFutureWatcher<QString>(this);
        const auto generation = m_generation;
        connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, generation] {
            const auto error = watcher->result(); watcher->deleteLater();
            if (m_busy || m_startupFailure || generation != m_generation) return; // a command took over
            const bool changed = m_verified != error.isEmpty();
            m_verified = error.isEmpty();
            if (error.isEmpty()) {
                // A passed check describes the present state: an earlier
                // verification failure must not stay on screen after it is
                // gone. What an explicit command reported is not its to clear.
                if (!m_errorSticky) { m_error.clear(); m_firewallErrorAction.clear(); m_errorCode.clear(); }
                m_recoveryRequired = m_errorSticky && m_firewallErrorAction == "disable";
                if (changed) networkServiceLog("Firewall verification passed again");
            } else if (!m_errorSticky) {
                if (m_error != error) networkServiceLog("Firewall verification failed: " + error);
                m_error = error; m_errorCode.clear();
            } else if (changed) {
                networkServiceLog("Firewall verification failed: " + error);
            }
            broadcast();
            // Another program switched PF off or emptied it. In this mode the
            // person was never asked to look after the block, and the next
            // change of network may be days away: it is loaded again now.
            if (!error.isEmpty() && officeActive() && !m_officeRetry.isActive()) officeTargetChanged();
        });
        m_verification = QtConcurrent::run([this] { QString e; m_guard->verify(e); return e; });
        watcher->setFuture(m_verification);
    });
    m_officeRetry.setSingleShot(true);
    connect(&m_officeRetry, &QTimer::timeout, this, [this] { if (officeActive()) officeTargetChanged(); else officeQuestionsChanged(); });
}

// ON is saved, the block is not installed: the network is open although the
// user asked for protection. Say so in one recognisable way.
void NetworkService::setRequestedNotActive(const QString& reason)
{
    m_error = QStringLiteral("Kill switch is requested but is not active: %1").arg(reason);
    m_errorCode = QStringLiteral("requested-not-active");
    m_errorSticky = false;
}

// The saved ON policy could not be applied when the service started, for
// example because the system PF ruleset was not loaded yet. Keep trying until
// it is applied or the user gives any firewall command: a single early failure
// must not leave the network open for the whole uptime.
void NetworkService::retryBootRestore()
{
    const auto generation = m_generation;
    auto watcher = new QFutureWatcher<FirewallResult>(this);
    connect(watcher, &QFutureWatcher<FirewallResult>::finished, this, [this, watcher, generation] {
        const auto result = watcher->result(); watcher->deleteLater();
        // A user command issued meanwhile owns the outcome and its own report.
        if (generation != m_generation || !m_bootRestorePending) return;
        if (!result.error.isEmpty()) {
            const auto before = m_error;
            if (m_guard->isArmed()) { m_error = result.error; m_errorCode.clear(); }
            else setRequestedNotActive(result.error);
            if (m_error != before) { networkServiceLog("Firewall restore failed again: " + result.error); broadcast(); }
            return;
        }
        m_bootRestorePending = false; m_startupFailure = false;
        m_desired = m_guard->isRequested();
        m_verified = result.verified;
        m_recoveryRequired = !m_verified;
        m_error.clear(); m_firewallErrorAction.clear(); m_errorCode.clear(); m_errorSticky = false;
        networkServiceLog(QStringLiteral("Firewall restored after a failed start: requested=%1 armed=%2 verified=%3")
            .arg(m_desired).arg(m_guard->isArmed()).arg(m_verified));
        broadcast();
    });
    m_bootRestore = QtConcurrent::run([this] {
        FirewallResult result;
        // restoreBootProtection re-reads the saved intent under the guard's
        // lock, so an OFF chosen in the meantime is never undone here.
        if (m_guard->restoreBootProtection(result.error) && m_guard->lockTunnel(result.error))
            result.verified = m_guard->verify(result.error);
        return result;
    });
    watcher->setFuture(m_bootRestore);
}

NetworkService::~NetworkService()
{
    m_monitor.stop();
    if (m_session) { m_session->cancel(); m_session->wait(); }
    if (m_portal) m_portal->cancel();
    m_portalTask.waitForFinished();
    m_firewallTask.waitForFinished(); m_verification.waitForFinished(); m_diagnostics.waitForFinished();
    m_bootRestore.waitForFinished();
    m_gatewayLookup.waitForFinished();
    for (auto client : m_clients) { client->disconnect(this); client->abort(); }
    m_clients.clear();
    m_server.close();
}

// The same VPN endpoint may be spelled differently by the profile and by a
// connect request (letter case, default port); the firewall policy is per
// host and port.
bool NetworkService::sameGateway(const QString& first, const QString& second)
{
    const QUrl a(first), b(second);
    return a.scheme() == b.scheme() && a.host().compare(b.host(), Qt::CaseInsensitive) == 0
        && a.port(443) == b.port(443);
}

bool NetworkService::validGateway(const QString& candidate, QString& error)
{
    const QUrl url(candidate);
    if (candidate.size() > 2048 || !url.isValid() || url.scheme() != "https"
        || url.host().isEmpty() || url.port(443) < 1 || url.port(443) > 65535
        || !url.userInfo().isEmpty() || url.hasQuery() || url.hasFragment()) {
        error = "Enter a valid HTTPS VPN gateway without embedded credentials, query or fragment";
        return false;
    }
    return true;
}

bool NetworkService::supportedProtocol(const QString& protocol)
{
    if (protocol == QLatin1String("auto")) return true;
    if (protocol == QLatin1String("ikev2")) return Ikev2Session::available();
    struct oc_vpn_proto* protocols = nullptr;
    bool found = false;
    if (openconnect_get_supported_protocols(&protocols) >= 0) {
        for (auto entry = protocols; entry->name; ++entry)
            found |= protocol == QString::fromUtf8(entry->name);
        openconnect_free_supported_protocols(protocols);
    }
    return found;
}

bool NetworkService::listen(QString& error)
{
    if (m_listening) return true;
#ifdef Q_OS_WIN
    const auto parent = WindowsSystemService::directory();
    if (!WindowsSystemService::isSystem() || !WindowsSystemService::trustedFile(parent)) {
        error = "Unsafe service directory or service identity"; return false;
    }
    m_server.setSocketOptions(QLocalServer::WorldAccessOption);
#else
    const auto parent = QFileInfo(m_socketPath).absolutePath();
    struct stat directory{};
    if (::lstat(QFile::encodeName(parent).constData(), &directory) != 0
        || !S_ISDIR(directory.st_mode) || directory.st_uid != ::geteuid() || (directory.st_mode & 0022)) {
        error = "Unsafe service socket directory";
        return false;
    }
#endif
    m_instance = std::make_unique<QLockFile>(parent + "/service.lock");
    m_instance->setStaleLockTime(0);
    if (!m_instance->tryLock(0)) { error = "Network service is already running"; return false; }
#ifndef Q_OS_WIN
    struct stat old{};
    const auto path = QFile::encodeName(m_socketPath);
    const uint account = m_users.account.toUInt();
    if (::lstat(path.constData(), &old) == 0) {
        if (!S_ISSOCK(old.st_mode) || (old.st_uid != ::geteuid() && old.st_uid != account)) {
            error = "Unsafe existing service socket"; return false;
        }
        if (::unlink(path.constData()) != 0) { error = "Cannot remove stale service socket"; return false; }
    }
#endif
    if (!m_server.listen(m_socketPath)) { error = m_server.errorString(); return false; }
#ifdef Q_OS_WIN
    // Requests are checked against the caller's token either way, so a pipe
    // that could not be narrowed still serves the user; the outcome is
    // reported in the diagnostics instead of leaving the computer without VPN.
    QString pipeError;
    m_controlPipeRestricted = WindowsSystemService::restrictControlPipe(m_socketPath, m_users, pipeError);
    if (!m_controlPipeRestricted) networkServiceLog("Control pipe: " + pipeError);
#endif
#ifndef Q_OS_WIN
    // For everyone the file lets any local program knock. Who is let in is
    // decided at every message, by the account at the other end (admits()).
    if (::chmod(path.constData(), m_users.everyone ? 0666 : 0600) != 0
        || ::chown(path.constData(), m_users.everyone || !account ? ::geteuid() : account, -1) != 0) {
        error = "Cannot protect network service socket"; m_server.close(); return false;
    }
#endif
    m_listening = true;
    networkServiceLog(m_users.everyone ? QStringLiteral("Every person who is signed in at the computer controls the program")
        : QStringLiteral("One account and the administrators control the program"));
    return true;
}

bool NetworkService::start(QString& error, const QString& recoveryError)
{
    if (!listen(error)) return false;
    // The saved intent may have been read after this object was created.
    m_desired = m_guard->isRequested();
    // Recovery failures must never remove the control path needed to turn OFF.
    // Keep the failure visible; accepting IPC does not claim a working firewall.
    m_recoveryRequired = m_startupFailure = !recoveryError.isEmpty();
    // Only a saved ON is retried; a failed cleanup for OFF stays a manual step.
    m_bootRestorePending = m_recoveryRequired && m_guard->isRequested();
    m_verified = !m_recoveryRequired && m_guard->verify(error);
    if (!m_verified) {
        m_error = recoveryError.isEmpty() ? error : recoveryError;
        if (m_bootRestorePending && !m_guard->isArmed()) setRequestedNotActive(recoveryError);
        networkServiceLog(QStringLiteral("Firewall state at start: requested=%1 armed=%2 verified=0 reason=%3")
            .arg(m_desired).arg(m_guard->isArmed()).arg(m_error));
    }
    m_monitor.start(3000);
    if (const auto saved = m_guard->gatewayStatus(); m_gateway.isEmpty() && !saved.host.isEmpty()) {
        // Nobody has connected yet since the update that brought the mode. A
        // file that says "always" names no gateway, and without one the block
        // that is there would forget its own and with it the way to the VPN.
        QUrl gateway;
        gateway.setScheme("https"); gateway.setHost(saved.host);
        if (saved.port != 443) gateway.setPort(saved.port);
        m_gateway = gateway.toString();
    }
    if (m_office) m_office->start();
    if (m_local) m_local->start();
    return true;
}

QJsonObject NetworkService::status() const
{
    auto vpn = m_vpnDetails;
    vpn.insert("state", m_vpnState);
    vpn.insert("phaseElapsedMs", QString::number(m_phaseTime.elapsed()));
    // A snapshot with its own lock: never waits for pfctl or a DNS lookup.
    const auto gateway = m_guard->gatewayStatus();
    QJsonObject result{{"schema", 1}, {"capabilities", QJsonObject{{"explicitOff", true}, {"diagnostics", true}, {"heartbeat", true}}},
        {"service", QJsonObject{{"version", PROJECT_VERSION}, {"pid", QString::number(QCoreApplication::applicationPid())},
            {"uptimeMs", QString::number(m_uptime.elapsed())},
#ifdef Q_OS_WIN
            {"controlPipeRestricted", m_controlPipeRestricted},
#endif
            }}, {"revision", QString::number(m_revision)},
        {"firewall", QJsonObject{{"requested", m_desired}, {"armed", m_guard->isArmed()},
            {"verified", m_verified}, {"busy", m_busy && !m_quiet}, {"recoveryRequired", m_recoveryRequired},
            {"tunnel", m_guard->hasTunnel()}, {"error", m_error}, {"errorAction", m_firewallErrorAction},
            {"errorCode", m_error.isEmpty() ? QString() : m_errorCode},
            {"gatewayHost", gateway.host}, {"gatewayPinned", gateway.pinned},
            {"notice", gateway.notice}, {"noticeDetail", gateway.noticeDetail}}},
        {"vpn", vpn}};
    if (m_office) {
        auto office = m_office->status();
        if (!office.isEmpty()) {
            if (office.value("mode").toString().isEmpty()) office.insert("mode", m_desired ? "always" : "never");
            office.insert("portal", m_portal->state());
            result.insert("office", office);
        }
    }
    if (m_logs) if (const auto logs = m_logs->status(); !logs.isEmpty()) result.insert("logs", logs);
    if (m_local) result.insert("local", m_local->status());
    return result;
}

bool NetworkService::ownsVpn(const QLocalSocket* client) const
{
    return client->property("account").toString() == m_vpnAccount;
}

QJsonObject NetworkService::status(const QLocalSocket* client) const
{
    auto result = status();
    if (m_vpnState != "disconnected" && !m_vpnAccount.isEmpty() && !ownsVpn(client)) {
        auto vpn = result.value("vpn").toObject();
        vpn.insert("other", true);
        result.insert("vpn", vpn);
    }
    return result;
}

// Who is at the other end, and may this account speak now? Asked for every
// message: a person who has gone and left the desktop to somebody else keeps
// the connection, but not the control.
bool NetworkService::admits(QLocalSocket* socket) const
{
#ifdef Q_OS_WIN
    QString account;
    if (!WindowsSystemService::trustedClient(socket->socketDescriptor(), m_users, account)) return false;
#else
    auto account = socket->property("account").toString();
    if (account.isEmpty()) {
        uid_t uid; gid_t gid;
        if (::getpeereid(int(socket->socketDescriptor()), &uid, &gid) != 0) return false;
        account = QString::number(uid);
    }
    // Asked once: a program stays in the login session it was started in.
    const auto seat = [this, socket] {
        using Seat = ServiceUsers::Seat;
        const auto known = socket->property("seat");
        if (known.isValid()) return Seat(known.toInt());
        quint32 bits = 0;
        const auto where = m_seat(int(socket->socketDescriptor()), bits);
        socket->setProperty("seat", int(where));
        // Each kind once: a window knocks every second.
        if (where != Seat::Desktop && !(m_seatsSaid & (1 << int(where)))) {
            m_seatsSaid |= 1 << int(where);
            networkServiceLog(where == Seat::Untold ? QStringLiteral("The system does not say in which login session a program runs: the account at the screen is listened to from anywhere")
                : where == Seat::Gone ? QStringLiteral("A program of the account at the screen is not listened to: it has gone before the system said where it runs")
                : QStringLiteral("A program of the account at the screen is not listened to: it does not run at the desktop (session bits 0x%1)").arg(bits, 0, 16));
        }
        return where;
    };
    if (!m_users.admitsUid(account.toUInt(), m_atScreen, seat)) return false;
#endif
    socket->setProperty("account", account);
    return true;
}

void NetworkService::reply(QLocalSocket* socket, const QJsonValue& id,
    const QJsonObject& result, const QString& error)
{
    send(socket, {{"id", id}, {"result", result}, {"error", error}});
}

void NetworkService::broadcast()
{
    ++m_revision;
    const auto clients = m_clients; // whoever does not read is cut off meanwhile
    for (auto client : clients)
        if (client->property("authenticated").toBool()) send(client, {{"event", "status"}, {"status", status(client)}});
    emit changed();
}

void NetworkService::accept()
{
    while (auto socket = m_server.nextPendingConnection()) {
#ifndef Q_OS_WIN
        if (!admits(socket)) { socket->abort(); socket->deleteLater(); continue; }
#endif
        if (m_clients.size() >= 32) { socket->abort(); socket->deleteLater(); continue; }
        socket->setReadBufferSize(maxMessage + 1);
        m_clients << socket;
        connect(socket, &QLocalSocket::readyRead, this, [this, socket] {
            if (socket->bytesAvailable() > maxMessage) { socket->abort(); return; }
            int messages = 0;
            while (socket->canReadLine() && ++messages <= 64) {
                QJsonParseError parse;
                const auto data = socket->readLine(maxMessage + 1);
                const auto document = QJsonDocument::fromJson(data, &parse);
                if (data.size() > maxMessage || parse.error != QJsonParseError::NoError || !document.isObject()) {
                    socket->abort(); return;
                }
                if (!admits(socket)) { socket->abort(); return; }
                socket->setProperty("authenticated", true);
                dispatch(socket, document.object());
            }
            if (socket->canReadLine()) socket->abort();
        });
        connect(socket, &QLocalSocket::disconnected, this, [this, socket] {
            m_clients.removeAll(socket);
            // An unfinished login also belongs to this client while the
            // server is processing a submitted form or setting up the tunnel.
            // Do not establish a new VPN after its GUI owner has disappeared.
            // An already established service session survives closing the GUI.
            // One that is being made again goes on without the answer it waits for.
            if (m_owner == socket && m_session) {
                if (m_vpnState != "connected") m_session->cancel();
                else if (m_session->awaitingInput()) m_session->nobodyAnswers();
            }
            if (m_owner == socket && !m_pendingProfile.isEmpty()) {
                m_pendingProfile = {}; m_vpnState = "disconnected"; broadcast();
            }
            socket->deleteLater();
        });
#ifdef Q_OS_WIN
        // No network/session details are sent before token authentication.
        QTimer::singleShot(2000, socket, [socket] {
            if (!socket->property("authenticated").toBool()) socket->abort();
        });
#else
        socket->setProperty("authenticated", true);
        send(socket, {{"event", "status"}, {"status", status(socket)}});
#endif
    }
}

void NetworkService::dispatch(QLocalSocket* socket, const QJsonObject& request)
{
    const auto id = request.value("id");
    const auto method = request.value("method").toString();
    const auto params = request.value("params").toObject();
    if (!id.isDouble()) { socket->abort(); return; }
    if (!request.value("params").isObject()) { reply(socket, id, {}, "params must be an object"); return; }
    QString error;
    if (method == "status") { reply(socket, id, status(socket)); return; }
    if (method == "diagnostics") {
        if (m_diagnostics.isRunning()) { reply(socket, id, {}, "Diagnostics are already running"); return; }
        auto watcher = new QFutureWatcher<QJsonObject>(this);
        QPointer<QLocalSocket> client(socket);
        connect(watcher, &QFutureWatcher<QJsonObject>::finished, this, [this, watcher, client, id] {
            auto result = watcher->result(); watcher->deleteLater();
            if (m_office && !m_office->status().isEmpty()) {
                result.insert("office", m_office->status());
                result.insert("officeJournal", m_office->journal(50, 16 * 1024));
            }
            if (client) reply(client, id, result);
        });
        m_diagnostics = QtConcurrent::run([this] { return m_guard->diagnostics(); });
        watcher->setFuture(m_diagnostics);
        return;
    }
    if (method == "service-log") {
        const auto part = m_serviceLog.answer(socket, params, error);
        reply(socket, id, part, error); return;
    }
    if (method == "firewall") {
        const auto gateway = params.value("gateway").toString(m_gateway);
        if (!supportedKeys(params, {"enabled", "gateway"})) { reply(socket, id, {}, "Unsupported firewall parameter"); return; }
        const bool enabled = params.value("enabled").toBool();
        if (!params.value("enabled").isBool()
            || (enabled && !gateway.isEmpty() && !validGateway(gateway, error))) {
            reply(socket, id, {}, error.isEmpty() ? "enabled must be boolean" : error); return;
        }
        if (enabled && m_session && !sameGateway(gateway, m_gateway)) {
            reply(socket, id, {}, "Disconnect the current VPN before choosing another gateway"); return;
        }
        if (!enabled && officeActive()) {
            // The recovery command, or a client that knows only ON and OFF. It
            // has to help at once; the mode comes back by itself after a day.
            m_office->suspend();
            reply(socket, id, {{"accepted", true}});
            return;
        }
        if (enabled && m_office && m_office->chosen() && !m_office->choose(false, {}, {}, error)) {
            reply(socket, id, {}, error); return;
        }
        // OFF carries no gateway. Keep the one a live session uses, otherwise
        // protection could not be turned back ON until the VPN is dropped.
        if (enabled || !m_session) m_gateway = gateway;
        if (m_office) { m_office->setGateway(m_gateway); m_office->switchSettled(); }
        reply(socket, id, {{"accepted", true}});
        setSwitch(enabled); return;
    }
    if (method == "office" || method == "open" || method == "close" || method == "office-journal") {
        dispatchOffice(socket, id, method, params); return;
    }
    if (method == "local-network" && m_local) { dispatchLocal(socket, id, params); return; }
    if (method == "connect") {
        if (m_session || !m_pendingProfile.isEmpty()) { reply(socket, id, {}, "VPN session is already running"); return; }
        if (!supportedKeys(params, {"gateway", "protocol", "proxy", "username", "group",
                "disableUdp", "tls12Only", "legacyAuth", "reconnectTimeout", "dtlsPeriod", "options"})) {
            reply(socket, id, {}, "Unsupported VPN parameter; scripts, files and saved credentials are not accepted"); return;
        }
        if (!validGateway(params.value("gateway").toString(), error)
            || (params.contains("tls12Only") && !params.value("tls12Only").isBool())
            || (params.contains("legacyAuth") && !params.value("legacyAuth").isBool())
            || !supportedProtocol(params.value("protocol").toString("anyconnect")) || params.value("proxy").toBool()) {
            reply(socket, id, {}, error.isEmpty() ? "Select a supported OpenConnect protocol without a proxy" : error); return;
        }
        // Per-server OpenConnect settings: every key and value is checked against
        // the table before a session is created with them.
        if (params.contains("options")
            && (!params.value("options").isObject()
                || !VpnOptions::validate(params.value("options").toObject(), error))) {
            reply(socket, id, {}, error.isEmpty() ? "VPN options must be an object" : error); return;
        }
        m_gateway = params.value("gateway").toString();
        if (m_office) m_office->setGateway(m_gateway);
        m_pendingProfile = params; m_owner = socket; m_vpnState = "connecting";
        m_vpnAccount = socket->property("account").toString();
        m_vpnDetails = {{"phase", "preparing"}}; m_phaseTime.restart();
        reply(socket, id, {{"accepted", true}}); broadcast();
        if (!m_busy) startVpn();
        return;
    }
    if (method == "disconnect") {
        if ((m_session || !m_pendingProfile.isEmpty()) && !ownsVpn(socket)) {
            // Whose VPN it was is told: a window of theirs that brings back a
            // lost VPN by itself would otherwise work against this person.
            networkServiceLog("The VPN session is ended from another account");
            const auto clients = m_clients;
            for (auto client : clients)
                if (client->property("authenticated").toBool() && ownsVpn(client)) send(client, {{"event", "ended"}, {"by", "other"}});
        }
        m_pendingProfile = {};
        if (m_session) { m_vpnState = "disconnecting"; m_session->cancel(); }
        else m_vpnState = "disconnected";
        reply(socket, id, {{"accepted", true}}); broadcast(); return;
    }
    if (method == "auth") {
        const bool ok = m_owner == socket && m_session && params.value("accepted").isBool()
            && m_session->answer(params.value("challenge").toString(), params.value("accepted").toBool(),
                params.value("answer").toString());
        reply(socket, id, {}, ok ? QString() : "No matching authentication challenge"); return;
    }
    reply(socket, id, {}, "Unsupported service command");
}

// The older switch: always or never, whatever the network.
void NetworkService::setSwitch(bool on)
{
    m_desired = on; ++m_generation;
    m_bootRestorePending = false; // an explicit command replaces the saved intent
    m_guard->requestEnabled(m_desired); // OFF intent never waits for DNS/auth.
    networkServiceLog(QStringLiteral("Firewall request: enabled=%1 gateway=%2")
        .arg(m_desired).arg(QUrl(m_gateway).host()));
    changeFirewall();
}

// --- Block outside the office ------------------------------------------------

void NetworkService::setOffice(std::unique_ptr<OfficeMode> office)
{
    m_office = std::move(office);
    m_office->setLog(networkServiceLog);
    m_office->load();
    if (m_gateway.isEmpty()) m_gateway = m_office->gateway();
    QString error;
    if (!m_guard->setAccess(m_office->savedAccess(), error)) networkServiceLog("Office exceptions of the last run were not taken over: " + error);
    m_portal = std::make_unique<PortalWatch>(m_guard, m_office.get());
    m_portal->setLog(networkServiceLog);
    connect(m_portal.get(), &PortalWatch::due, this, &NetworkService::lookForLogin);
    // Queued: it may begin a change of the firewall, never in the middle of another.
    connect(this, &NetworkService::changed, this, &NetworkService::lookForLogin, Qt::QueuedConnection);
    connect(m_office.get(), &OfficeMode::targetChanged, this, &NetworkService::officeTargetChanged);
    connect(m_office.get(), &OfficeMode::questionsChanged, this, &NetworkService::officeQuestionsChanged);
    connect(m_office.get(), &OfficeMode::statusChanged, this, &NetworkService::endSessionFromOutside);
    connect(m_office.get(), &OfficeMode::statusChanged, this, &NetworkService::broadcast);
    // Also when the block is loaded already: the exceptions of the mode are in it.
    connect(m_office.get(), &OfficeMode::switchWanted, this, &NetworkService::setSwitch);
    connect(m_office.get(), &OfficeMode::networkChanged, this, [this] {
        // The connections of the session belong to the network before. Waiting
        // for dead-peer detection would cost half a minute without internet.
        if (!officeActive() || !m_session || m_vpnState != "connected") return;
        m_networkChange.start();
#ifdef Q_OS_WIN
        // The network script of macOS does this at every new attempt, that of
        // Windows makes the route once, when the session begins.
        if (!m_session->findsItsWay())
            if (const auto way = NetworkLinks::leadTo(m_session->peer(), m_office->wayOut()); !way.isEmpty()) networkServiceLog(way);
#endif
        networkServiceLog(m_session->reconnect() ? "Another network: the VPN session reconnects"
                                                 : "Another network: the VPN session could not be told to reconnect");
    });
}

void NetworkService::dispatchOffice(QLocalSocket* socket, const QJsonValue& id, const QString& method, const QJsonObject& params)
{
    const auto unsupported = [&] { reply(socket, id, {}, "Unsupported office parameter"); };
    const auto done = [&] { reply(socket, id, {{"accepted", true}}); };
    QString error;
    if (!m_office) { reply(socket, id, {}, "The office is not set up on this computer"); return; }
    if (method == "office-journal") { reply(socket, id, {{"entries", m_office->journal()}}); return; }
    if (method == "close") { m_office->closeByHand(); done(); return; }
    if (method == "open") {
        const auto minutes = params.value("minutes").toInt(-1);
        const auto reason = params.value("reason").toString();
        static const QStringList reasons{"portal", "vpn", "client", "other"};
        if (!supportedKeys(params, {"minutes", "reason"}) || minutes < 1 || minutes > Office::Logic::longestOpeningMinutes
            || !reasons.contains(reason)) { unsupported(); return; }
        if (!m_office->openByHand(minutes, reason, error)) { reply(socket, id, {}, error); return; }
        done(); return;
    }
    const auto mode = params.value("mode").toString(), gateway = params.value("gateway").toString();
    const auto way = Office::methodFromName(params.value("method").toString());
    const bool modes = mode == "never" || mode == "outside" || mode == "always";
    std::optional<bool> outside, observe;
    if (params.contains("mode")) outside = mode == "outside";
    if (params.contains("observe")) observe = params.value("observe").toBool();
    if (!supportedKeys(params, {"mode", "method", "observe", "gateway"}) || (outside && !modes)
        || (params.contains("method") && !way) || (observe && !params.value("observe").isBool())
        // Only writing down and really closing exclude each other.
        || (observe.value_or(false) && outside.value_or(m_office->chosen()))) { unsupported(); return; }
    if (!gateway.isEmpty()) {
        if (!validGateway(gateway, error)) { reply(socket, id, {}, error); return; }
        if (m_session && mode != "never" && !sameGateway(gateway, m_gateway)) {
            reply(socket, id, {}, "Disconnect the current VPN before choosing another gateway"); return;
        }
    }
    const auto before = m_gateway;
    if (!gateway.isEmpty() && !m_session) m_gateway = gateway; // the change below already needs it
    if (!m_office->choose(outside, way, observe, error)) { m_gateway = before; reply(socket, id, {}, error); return; }
    m_office->setGateway(m_gateway);
    if (outside) m_office->switchSettled();
    done();
    if (outside && !*outside) setSwitch(mode == "always");
}

void NetworkService::officeTargetChanged()
{
    // Left: whoever ended the mode says where the switch stands now.
    if (!officeActive()) return;
    m_officeRetry.stop();
    m_desired = m_office->target().block; ++m_generation;
    m_bootRestorePending = false; // what follows replaces the saved block and is repeated until it works
    m_guard->requestEnabled(m_desired);
    changeFirewall();
}

// "Always" is in force until the office was recognised for the first time, and
// while the mode only observes. Its block must not keep the question from the
// servers: the answer would be "not the office" there for ever.
// The devices of a network at home change like this as well.
void NetworkService::officeQuestionsChanged()
{
    // A block that is loaded later gets them from changeFirewall().
    if (officeActive() || !m_desired) return;
    if (m_busy) { m_officeRetry.start(100); return; }
    m_busy = m_quiet = true;
    auto watcher = new QFutureWatcher<FirewallResult>(this);
    connect(watcher, &QFutureWatcher<FirewallResult>::finished, this, [this, watcher, generation = m_generation] {
        const auto result = watcher->result();
        watcher->deleteLater(); m_busy = false;
        if (generation != m_generation) { changeFirewall(); return; }
        if (!result.error.isEmpty()) networkServiceLog("The exceptions in the block could not be changed: " + result.error);
        if (!result.error.isEmpty() || result.partly) m_officeRetry.start(15000);
        if (!m_pendingProfile.isEmpty()) startVpn();
    });
    m_firewallTask = QtConcurrent::run([this, access = besideTheSwitch(m_guard->isArmed())] {
        FirewallResult result;
        applyExceptions(m_guard, access, result); // does nothing when they are in the block already
        return result;
    });
    watcher->setFuture(m_firewallTask);
}

NetworkService::FirewallResult NetworkService::applyOffice(NetworkGuard* guard, const OfficeMode::Target& target, const QUrl& gateway)
{
    FirewallResult result;
    if (target.block) {
        const auto loaded = Office::load(*guard, target.access, gateway);
        result.error = loaded.error;
        result.partly = !loaded.neighbours.isEmpty();
        if (result.partly) networkServiceLog("Office mode: the networks next to the office, or the devices at home, stay closed: " + loaded.neighbours);
    } else {
        guard->disable(result.error);
    }
    result.command = !result.error.isEmpty();
    QString verification;
    result.verified = guard->verify(verification);
    if (result.error.isEmpty()) result.error = verification;
    return result;
}

void NetworkService::officeApplied(const FirewallResult& result)
{
    m_startupFailure = false;
    const bool failed = !result.error.isEmpty(), changed = m_error != result.error;
    m_verified = result.verified;
    m_error = result.error;
    m_errorCode.clear();
    // The rules are read back every few seconds and are in order without an
    // exception that was refused. The network it was for is still closed, so
    // that does not take the message away: the next attempt does.
    m_errorSticky = result.command;
    m_firewallErrorAction = !failed ? QString() : m_desired ? "enable" : "disable";
    m_recoveryRequired = failed;
    networkServiceLog(QStringLiteral("Office mode applied: block=%1 armed=%2 verified=%3 open=%4%5")
        .arg(m_desired).arg(m_guard->isArmed()).arg(m_verified).arg(m_guard->access().links.size())
        .arg(failed ? QStringLiteral(" (%1)").arg(m_error) : QString()));
    if (!failed && !result.partly) { m_officeFailures = 0; return; }
    // The person did not ask for this change and will not repeat it. A block
    // that could not be loaded is the one thing that must not be left alone.
    static constexpr int pauses[] = {1000, 2000, 5000, 15000};
    m_officeRetry.start(pauses[std::min(m_officeFailures++, int(std::size(pauses)) - 1)]);
    if (failed && changed) m_office->firewallFailed(m_error);
}

// Outside, the VPN is the only way out and the name of its gateway may not be
// answered there. So its addresses are looked up while the office is open.
void NetworkService::rememberGateway()
{
    if (!officeActive() || m_busy || m_gateway.isEmpty() || m_gatewayLookup.isRunning()
        || m_office->place() != Office::placeName(Office::Place::Office)) return;
    if (m_gatewayLookedFor == m_gateway && m_gatewayLooked.isValid() && m_gatewayLooked.elapsed() < gatewayLookupEveryMs) return;
    m_gatewayLookedFor = m_gateway; m_gatewayLooked.start();
    m_gatewayLookup = QtConcurrent::run([this, gateway = QUrl(m_gateway)] {
        QString error;
        if (!m_guard->rememberGateway(gateway, error)) networkServiceLog("Gateway addresses were not refreshed in the office: " + error);
    });
}

// The office needs no VPN: one that was connected somewhere else ends as soon as
// a server of the office has answered. Being remembered is not enough, or a
// network that only looks like the office would take the VPN away.
// Whoever connects in the office wants it there and keeps it: silent servers in
// the same network do not make it one from outside, nor does another connection
// next to that of the office. Taken along to another network it is one.
void NetworkService::endSessionFromOutside()
{
    if (!m_office || !m_session) return;
    const auto place = m_office->place();
    // Opened for a day the place is not said, and nothing is ended.
    const bool opened = place == Office::placeName(Office::Place::Opened), proven = m_office->proven();
    if (place == Office::placeName(Office::Place::Outside) || (opened && !proven)) {
        if (m_sessionInOffice && m_office->officeBeside()) return;
        const auto network = m_office->network();
        const bool told = !network.isEmpty() && !m_sessionOffice.isEmpty();
        if (!m_sessionInOffice || (told && network != m_sessionOffice)) m_sessionFromOutside = true;
        else if ((!told || m_office->changeable()) && !m_sessionLeft) m_sessionLeft = m_office->running();
        return;
    }
    if (!opened && place != Office::placeName(Office::Place::Office)) return; // not known yet
    // Looked at only now: the laptop may have slept on the way.
    if (m_sessionLeft && m_office->running() - *m_sessionLeft >= sessionOutsideMs) m_sessionFromOutside = true;
    m_sessionLeft.reset();
    if (!m_sessionFromOutside) { m_sessionInOffice = true; m_sessionOffice = m_office->network(); return; }
    // While it is made anew after a loss, too: here it may never come back.
    const bool up = m_vpnState == "connected" || (m_vpnState == "connecting" && m_sessionWasUp);
    if (opened || !officeActive() || !m_office->confirmed() || !up) return;
    m_networkChange.invalidate();
    networkServiceLog("The computer is in the office: the VPN session from outside is ended");
    m_vpnState = "disconnecting"; m_session->cancel(); broadcast();
}

// A VPN that came along into the office and is dead there holds the default
// route: nothing works although everything is open. It is not needed here.
void NetworkService::endLostSession()
{
    if (!m_networkChange.isValid()) return;
    if (!m_session || m_vpnState != "connected") { m_networkChange.invalidate(); return; }
    if (!officeActive() || m_office->place() != Office::placeName(Office::Place::Office)
        || m_networkChange.elapsed() < lostSessionMs) return;
    m_networkChange.invalidate();
    networkServiceLog("The VPN session of the network before does not answer in the office and is ended");
    m_vpnState = "disconnecting"; m_session->cancel(); broadcast();
}

// --- Printers and other devices at home ----------------------------------------

void NetworkService::setLocalNetworks(std::unique_ptr<LocalNetworks> networks)
{
    m_local = std::move(networks);
    m_local->setLog(networkServiceLog);
    m_local->load();
    m_local->setAllowed(!m_office || m_office->localNetworkAllowed());
    m_local->setCompany(m_office ? m_office->companyNetworks() : QStringList());
    connect(m_local.get(), &LocalNetworks::changed, this, &NetworkService::localNetworksChanged);
    connect(m_local.get(), &LocalNetworks::statusChanged, this, &NetworkService::broadcast);
}

void NetworkService::dispatchLocal(QLocalSocket* socket, const QJsonValue& id, const QJsonObject& params)
{
    const auto what = params.size() == 1 ? params.begin().key() : QString();
    const auto value = params.value(what), here = params.value("here"), shown = params.value("network");
    QString error;
    // "here" comes with the network the person was shown, and holds for that one only.
    // "look": the page of the settings is open and has to know this network.
    if (params.size() == 2 && here.isBool() && shown.isString() && shown.toString().size() <= 64) m_local->allowHere(here.toBool(), shown.toString(), error);
    else if (what == "forget" && value.toBool()) m_local->forget(error);
    else if (what == "look" && value.toBool()) m_local->look();
    else error = "Unsupported local network parameter";
    reply(socket, id, error.isEmpty() ? QJsonObject{{"accepted", true}} : QJsonObject(), error);
}

void NetworkService::localNetworksChanged()
{
    // The question for a login page may hold the firewall for some seconds.
    if (m_portal && m_busy) m_portal->giveWay();
    if (officeActive()) officeTargetChanged(); else officeQuestionsChanged();
}

// Every few seconds. The administrator's file may have changed, and a block
// that came by another way than a command (a restore that worked later) has
// come without the devices.
void NetworkService::followLocalNetworks()
{
    if (!m_local) return;
    m_local->setAllowed(!m_office || m_office->localNetworkAllowed());
    m_local->setCompany(m_office ? m_office->companyNetworks() : QStringList());
    if (!m_busy && m_desired && m_guard->isArmed() && !m_officeRetry.isActive() && m_guard->access().locals != m_local->open()) localNetworksChanged();
}

Office::Access NetworkService::withLocalNetworks(Office::Access access) const
{
    if (m_local) access.locals = m_local->open();
    return access;
}

// What the block of the older switch lets through. Without the devices while
// it is not loaded: they must not keep it from coming.
Office::Access NetworkService::besideTheSwitch(bool devices) const
{
    const auto questions = m_office ? m_office->questions() : Office::Access{};
    return devices ? withLocalNetworks(questions) : questions;
}

// Devices that cannot be let through are no reason to keep the exceptions of
// the network before, nor to leave the computer without the block.
bool NetworkService::applyExceptions(NetworkGuard* guard, Office::Access access, FirewallResult& result)
{
    if (guard->setAccess(access, result.error)) return true;
    if (access.locals.isEmpty()) return false;
    networkServiceLog("The devices at home stay closed: " + result.error);
    access.locals.clear();
    return result.partly = guard->setAccess(access, result.error);
}

void NetworkService::commandApplied(const FirewallResult& result, bool enabled)
{
    m_error = result.error;
    m_verified = result.verified;
    // What the command itself reported stays until the next command or a
    // successful connect. A state that merely could not be read back (one
    // pfctl call timed out) heals with the next check that passes.
    const bool readBack = result.code == "verification";
    m_errorCode = readBack ? QString() : result.code;
    m_errorSticky = result.command && !readBack;
    m_startupFailure = false;
    m_recoveryRequired = !m_verified || (!enabled && !m_error.isEmpty());
    m_firewallErrorAction = m_error.isEmpty() ? QString() : enabled ? "enable" : "disable";
    if (!m_error.isEmpty()) { m_desired = m_guard->isArmed(); m_guard->requestEnabled(m_desired); }
    if (m_office && enabled && m_guard->isArmed()) m_office->switchSettled();
    if (result.partly) m_officeRetry.start(15000);
    const auto gateway = m_guard->gatewayStatus();
    networkServiceLog(QStringLiteral("Firewall result: requested=%1 armed=%2 verified=%3 gateway=%4 pinned=%5 notice=%6 code=%7 error=%8")
        .arg(m_desired).arg(m_guard->isArmed()).arg(m_verified).arg(gateway.host).arg(gateway.pinned)
        .arg(gateway.notice, m_errorCode, m_error));
}

void NetworkService::changeFirewall()
{
    const bool office = officeActive();
    if (m_busy) {
        if (!office) m_quiet = false; // the person waits for this one
        if (!m_quiet) broadcast();
        return;
    }
    m_busy = true; m_quiet = office;
    if (!office) { m_verified = false; m_error.clear(); m_errorCode.clear(); m_errorSticky = false; }
    auto target = office ? m_office->target() : OfficeMode::Target{};
    target.access = withLocalNetworks(target.access);
    const auto questions = besideTheSwitch(), first = besideTheSwitch(m_guard->isArmed());
    const bool enabled = m_desired;
    // Once more: an OFF that began late has put its own intent over an ON that
    // came right after it, and arm() would then do nothing and call it done.
    m_guard->requestEnabled(enabled);
    const bool wasArmed = m_guard->isArmed();
    const auto generation = m_generation;
    const auto gateway = m_gateway;
    auto watcher = new QFutureWatcher<FirewallResult>(this);
    connect(watcher, &QFutureWatcher<FirewallResult>::finished, this, [this, watcher, generation, enabled, wasArmed, office] {
        const auto result = watcher->result();
        watcher->deleteLater(); m_busy = false;
#ifndef Q_OS_WIN
        // PF keeps no state for a connection made before the block and the
        // rules admit only new ones: the session reconnects now instead of
        // stalling until dead-peer detection (see ServiceVpnSession::reconnect).
        // This comes before the check for a newer command: the run that armed
        // the block is the only one that knows it was not armed before.
        if (enabled && !wasArmed && m_guard->isArmed() && m_session && m_vpnState == "connected")
            networkServiceLog(m_session->reconnect()
                ? QStringLiteral("Kill switch enabled during a VPN session: the session reconnects to its pinned gateway")
                : QStringLiteral("Kill switch enabled during a VPN session: the reconnect request could not be sent"));
#else
        Q_UNUSED(wasArmed);
#endif
        if (generation != m_generation) { changeFirewall(); return; }
        if (office) officeApplied(result); else commandApplied(result, enabled);
        broadcast();
        if (enabled && !m_error.isEmpty() && !m_guard->isArmed() && !m_pendingProfile.isEmpty()) {
            // A Connect that arrived while this command was running was made
            // by someone who had just asked for protection. The block is not
            // there: starting that VPN now would be a tunnel without the kill
            // switch and without a word about it.
            m_pendingProfile = {};
            networkServiceLog(QStringLiteral("VPN connect refused: the kill switch could not be enabled (code=%1)").arg(m_errorCode));
            QJsonObject event{{"event", "error"}, {"message", m_error.left(4096)}};
            if (!m_errorCode.isEmpty()) event.insert("code", m_errorCode);
            if (m_owner) send(m_owner, event);
            m_vpnState = "disconnected"; m_vpnDetails = {}; broadcast();
        }
        if (!m_pendingProfile.isEmpty()) startVpn();
    });
    m_firewallTask = QtConcurrent::run([this, enabled, gateway, office, target, first, questions, restoring = m_bootRestore]() mutable {
        // A repeated restore takes the saved intent, the one before this
        // command: it has to be over before the command begins.
        if (restoring.isRunning()) { restoring.waitForFinished(); m_guard->requestEnabled(enabled); }
        if (office) return applyOffice(m_guard, target, QUrl(gateway));
        FirewallResult result;
        // Nothing is left open of the mode that was in force before.
        const bool closed = m_guard->access() == first || applyExceptions(m_guard, first, result);
        if (!enabled) m_guard->disable(result.error);
        else if (closed && m_guard->arm(QUrl(gateway), result.error, &result.code) && first != questions) applyExceptions(m_guard, questions, result);
        result.command = !result.error.isEmpty();
        QString verification;
        result.verified = m_guard->verify(verification);
        if (result.error.isEmpty()) result.error = verification;
        return result;
    });
    watcher->setFuture(m_firewallTask);
    if (!m_quiet) broadcast();
}

void NetworkService::startVpn()
{
    if (m_pendingProfile.isEmpty() || m_session) return;
    m_session = new ServiceVpnSession(m_guard, m_pendingProfile, this);
    m_withoutData.removeIf([](const auto& entry) { return entry.value() < QDateTime::currentDateTimeUtc(); });
    m_session->avoidIkev2In(m_withoutData.keys());
    m_pendingProfile = {};
    m_sessionFromOutside = m_sessionInOffice = m_sessionWasUp = false; m_sessionOffice.clear(); m_sessionLeft.reset();
    endSessionFromOutside(); // where it begins
    connect(m_session, &ServiceVpnSession::notification, this, &NetworkService::sessionEvent);
    if (m_logs) m_logs->sessionBegan(QUrl(m_gateway).host());
    connect(m_session, &QThread::finished, this, [this] {
        auto old = m_session; m_session = nullptr; old->deleteLater();
        if (m_logs) m_logs->sessionEnded();
        if (m_office) m_office->setTunnel({});
        if (m_local) m_local->setTunnel({});
        m_vpnState = "disconnected"; m_vpnDetails = {}; broadcast();
        // The window will connect again soon, unless this is the office now.
        if (m_office && m_sessionWasUp) m_office->vpnLost();
        networkServiceLog(QStringLiteral("VPN session ended: armed=%1").arg(m_guard->isArmed()));
    });
    networkServiceLog(QStringLiteral("VPN connect: gateway=%1 armed=%2 requested=%3")
        .arg(QUrl(m_gateway).host()).arg(m_guard->isArmed()).arg(m_guard->isRequested()));
    m_session->start();
}

void NetworkService::sessionEvent(const QJsonObject& event)
{
    const auto kind = event.value("event").toString();
    if (m_logs) m_logs->sessionEvent(event, m_session ? m_session->login() : QString());
    if (kind == "auth") {
        m_vpnDetails.insert("phase", "credentials"); restartPhase(); broadcast();
        // A session outlives the window that made it. Another one of the same
        // person may answer as well, nobody else.
        if (!m_owner)
            for (auto client : m_clients)
                if (client->property("authenticated").toBool() && ownsVpn(client)) m_owner = client;
        if (m_owner) send(m_owner, event); else if (m_session) m_session->nobodyAnswers();
    } else if (kind == "progress") {
        if (m_owner) send(m_owner, event);
    } else if (kind == "phase") {
        m_vpnDetails.insert("phase", event.value("phase")); restartPhase(); broadcast();
    } else if (kind == "attempt") {
        // Which pinned gateway address is being tried; mirrored in the status
        // for clients that connect later.
        m_vpnDetails.insert("attempt", event.value("index")); m_vpnDetails.insert("attempts", event.value("total"));
        broadcast();
        for (auto client : m_clients)
            if (client->property("authenticated").toBool()) send(client, event);
    } else if (kind == "tunnel") {
        if (m_office) m_office->setTunnel(event.value("name").toString());
        if (m_local) m_local->setTunnel(event.value("name").toString(), event.value("networks").toVariant().toStringList());
    } else if (kind == "reconnected") {
        m_networkChange.invalidate(); // it works in the new network as well
        if (m_vpnDetails.contains("lost") || m_vpnDetails.contains("stalled")) {
            m_vpnDetails.remove("lost"); m_vpnDetails.remove("stalled"); broadcast();
        }
    } else if (kind == "lost") {
        m_vpnDetails.insert("lost", true); m_vpnDetails.remove("stalled"); broadcast();
        if (m_office) m_office->vpnLost();
    } else if (kind == "place") {
        const auto key = event.value("key").toString();
        if (!event.value("without").toBool()) m_withoutData.remove(key);
        else if (!key.isEmpty()) m_withoutData.insert(key, QDateTime::currentDateTimeUtc().addDays(1));
    } else if (kind == "stalled") {
        m_vpnDetails.insert("stalled", true);
        if (event.value("lost").toBool()) m_vpnDetails.insert("lost", true);
        broadcast();
        if (m_office) m_office->vpnLost();
    } else if (kind == "down") {
        // Nothing is left of the connection that was lost: a new one is made.
        m_networkChange.invalidate();
        m_vpnState = "connecting"; m_vpnDetails = {{"phase", "preparing"}}; m_phaseTime.restart(); broadcast();
        if (m_office) m_office->vpnLost();
    } else if (kind == "way") {
        const auto way = event.value("way").toObject();
        // The tunnel these belong to is gone.
        if (m_vpnState == "connected" && way.value("type") != m_vpnDetails.value("way").toObject().value("type"))
            for (const char* gone : {"ip", "ip6", "dns", "cstp", "dtls", "server"}) m_vpnDetails.remove(gone);
        m_vpnDetails.insert("way", way); broadcast();
    } else if (kind == "networks") {
        auto server = m_vpnDetails.value("server").toObject();
        server.insert("routes", event.value("routes")); m_vpnDetails.insert("server", server); broadcast();
    } else if (kind == "connected") {
        if (m_office) m_office->vpnConnected();
        m_networkChange.invalidate(); // made just now, in this network
        m_vpnDetails = event; m_vpnDetails.remove("event"); m_vpnState = "connected"; m_sessionWasUp = true;
        // A working connection answers what an earlier command complained
        // about - unless the complaint is that the block could not be enabled
        // and it still is not: a tunnel does not make that untrue.
        if (m_errorSticky && !m_recoveryRequired && !(m_firewallErrorAction == "enable" && !m_guard->isArmed())) {
            m_error.clear(); m_firewallErrorAction.clear(); m_errorCode.clear(); m_errorSticky = false;
        }
        networkServiceLog(QStringLiteral("VPN connected: armed=%1 tunnel=%2").arg(m_guard->isArmed()).arg(m_guard->hasTunnel()));
        broadcast();
        endSessionFromOutside(); // it may have taken as long as the way to the office
    } else if (kind == "error") {
        m_vpnDetails.insert("phase", "cancelling"); m_vpnState = "disconnecting"; m_phaseTime.restart(); broadcast();
        if (m_owner) send(m_owner, event);
    } else if (kind == "firewallError") {
        const auto message = event.value("message").toString();
        if (!message.isEmpty()) {
            m_error = message; m_verified = false;
            m_errorCode = event.value("code").toString(); m_errorSticky = false;
            networkServiceLog(QStringLiteral("Firewall error reported by the VPN session: code=%1 %2").arg(m_errorCode, message));
        } else {
            // Connect applied a saved ON that could not be applied at start
            // (NetworkGuard::prepareConnection): nothing is left to restore,
            // and restoring now would take the tunnel away from this session.
            if (m_bootRestorePending && m_guard->isArmed()) {
                m_bootRestorePending = false; m_startupFailure = false; m_recoveryRequired = false;
                m_verified = true; m_desired = true;
                networkServiceLog("Firewall applied by Connect after a failed start");
            }
            // The session reports recovery; an explicit command's error stays.
            if (m_verified && !m_errorSticky) { m_error.clear(); m_firewallErrorAction.clear(); m_errorCode.clear(); }
        }
        broadcast();
    } else {
        for (auto client : m_clients)
            if (client->property("authenticated").toBool()) send(client, event);
    }
}

static int runNetworkServiceLoop(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
#ifdef Q_OS_WIN
    if (!WindowsSystemService::isSystem()) return 1;
#else
    if (::geteuid() != 0) { networkServiceLog("Network service requires root"); return 1; }
    ::signal(SIGPIPE, SIG_IGN);
    ::signal(SIGTERM, requestStop);
    ::signal(SIGINT, requestStop);
#endif
    QTimer shutdown;
    QObject::connect(&shutdown, &QTimer::timeout, &app, [&app] {
#ifdef Q_OS_WIN
        if (WindowsSystemService::stopping()) app.quit();
#else
        if (stopping) app.quit();
#endif
    });
    shutdown.start(100);
#ifdef Q_OS_WIN
    const auto runtime = WindowsSystemService::directory();
    ServiceUsers users;
    if (!WindowsSystemService::trustedFile(runtime) || !ServiceUsers::read(ServiceUsers::file(), users)) {
        networkServiceLog("Service configuration is damaged, or its ownership is invalid");
        return 1;
    }
    QString environmentError;
    if (!WindowsSystemService::prepareEnvironment(environmentError)) {
        networkServiceLog(environmentError);
        return 1;
    }
    Disk::keepServiceTemporaryTidy(&app, runtime + "/tmp"); // as prepareEnvironment() names it
    // Messages of Qt itself go to the same log; give them a timestamp too.
    qInstallMessageHandler([](QtMsgType, const QMessageLogContext&, const QString& message) { networkServiceLog(message); });
    openconnect_init_ssl();
    NetworkGuard guard({}, runtime + "/state.json");
    guard.setLog(networkServiceLog);
    QString recoveryError, error;
    NetworkService service(&guard, users, networkServiceSocket());
    // The control path comes first, as on macOS: a process that cannot be
    // told OFF must not be the one that installs the saved block.
    if (!service.listen(error)) { networkServiceLog("Control pipe is not available, firewall left untouched: " + error); return 1; }
    service.setOffice(std::make_unique<OfficeMode>(Office::Policy::systemFile(), runtime));
    service.setLocalNetworks(std::make_unique<LocalNetworks>(runtime + "/local-networks.json"));
    service.setLogUpload(runtime + "/log-upload.json");
    if (!guard.restoreBootProtection(recoveryError) || !guard.lockTunnel(recoveryError))
        networkServiceLog("Firewall recovery needs attention; OFF control remains available: " + recoveryError);
#else
    ServiceLogStamper stamper;
    networkServiceLog(QStringLiteral("Network service %1 starting, pid %2").arg(PROJECT_VERSION).arg(QCoreApplication::applicationPid()));
    qputenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    const QString configPath = ServiceUsers::file();
    ServiceUsers users;
    if (!ServiceUsers::read(configPath, users)) { networkServiceLog("Unsafe or damaged service configuration"); return 1; }
    struct stat info{};
    const QString runtime = "/var/run/openconnect-gui-killswitch";
    const auto bytes = QFile::encodeName(runtime);
    if (::lstat(bytes.constData(), &info) != 0 && ::mkdir(bytes.constData(), 0755) != 0) return 1;
    if (::lstat(bytes.constData(), &info) != 0 || !S_ISDIR(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0022)) return 1;
    if (::chmod(bytes.constData(), 0755) != 0) return 1;
    openconnect_init_ssl();
    NetworkGuard guard({}, runtime + "/state.json", bootProtectionPath());
    guard.setLog(networkServiceLog);
    QString error;
    NetworkService service(&guard, users, networkServiceSocket());
    // The control path comes first. If it cannot be opened this process exits
    // and launchd starts another one every few seconds: each of them would
    // install the saved block again and none could ever be told OFF.
    if (!service.listen(error)) { networkServiceLog("Control socket is not available, firewall left untouched: " + error); return 1; }
    service.setOffice(std::make_unique<OfficeMode>(Office::Policy::systemFile(), QFileInfo(configPath).absolutePath()));
    service.setLocalNetworks(std::make_unique<LocalNetworks>(QFileInfo(configPath).absolutePath() + "/local-networks.json"));
    service.setLogUpload(QFileInfo(configPath).absolutePath() + "/log-upload.json");
    // A restarted service owns no old VPN worker. Remove any stale/reused utun
    // exception before accepting commands, while preserving explicit OFF.
    QString recoveryError;
    if (!guard.restoreBootProtection(recoveryError) || !guard.lockTunnel(recoveryError))
        networkServiceLog("Cannot restore firewall; control remains available for OFF: " + recoveryError);
#endif
    if (!service.start(error, recoveryError)) { networkServiceLog(error); return 1; }
    {
        const auto gateway = guard.gatewayStatus();
        networkServiceLog(QStringLiteral("Network service ready: requested=%1 armed=%2 gateway=%3 pinned=%4 notice=%5")
            .arg(guard.isRequested()).arg(guard.isArmed()).arg(gateway.host).arg(gateway.pinned).arg(gateway.notice));
    }
    // Last, and not waited for: right after an installation Windows held the
    // new program up for seconds, and the installer waits for the service.
    Ikev2Session::cleanUp();
    return app.exec();
}

int runNetworkService(int argc, char** argv)
{
#ifdef Q_OS_WIN
    return WindowsSystemService::dispatch([&] { return runNetworkServiceLoop(argc, argv); });
#else
    return runNetworkServiceLoop(argc, argv);
#endif
}
