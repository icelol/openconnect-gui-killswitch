// SPDX-License-Identifier: GPL-2.0-or-later
#include "NetworkService.h"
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
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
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

ServiceLogStamper::ServiceLogStamper() : m_state(new State)
{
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
    if (const int direct = logSaved[1].load(); direct >= 0) { writeAll(direct, text.constData(), size_t(text.size())); return; }
#endif
    std::fwrite(text.constData(), 1, size_t(text.size()), stderr);
    std::fflush(stderr);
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
    return m_fd >= 0 && !m_cancelled && writeCommand(m_fd, OC_CMD_PAUSE);
}

void ServiceVpnSession::requestStats()
{
    QMutexLocker lock(&m_lock);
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
    if (!accepted) {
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

bool ServiceVpnSession::input(const QString& title, const QString& label, const QStringList& choices,
    bool secret, const QString& banner, const QString& message, QString& answer)
{
    QMutexLocker lock(&m_lock);
    if (m_cancelled || choices.size() > 256)
        return false;
    m_challenge = QString::number(QRandomGenerator::system()->generate64(), 16);
    m_answer.clear(); m_answered = false; m_accepted = false;
    emit notification({{"event", "auth"}, {"challenge", m_challenge}, {"title", title.left(256)},
        {"label", label.left(2048)}, {"secret", secret}, {"choices", QJsonArray::fromStringList(choices)},
        {"banner", banner.left(4096)}, {"message", message.left(4096)}});
    QDeadlineTimer deadline(120000);
    while (!m_answered && !m_cancelled && !deadline.hasExpired())
        m_answerReady.wait(&m_lock, deadline);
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
    emit notification({{"event", "connected"}, {"dns", dns}, {"ip", ip}, {"ip6", ip6},
        {"cstp", cstp}, {"dtls", dtls}, {"server", m_assigned}});
}

void ServiceVpnSession::serverSettings(const QJsonObject& assigned)
{
    for (auto it = assigned.begin(); it != assigned.end(); ++it)
        if (it.value().isDouble()) m_assigned.insert(it.key(), it.value());
}

void ServiceVpnSession::stats(const oc_stats* value, const QString& dtls)
{
    { QMutexLocker lock(&m_lock); m_statsPending = false; }
    emit notification({{"event", "stats"}, {"tx", QString::number(value->tx_bytes)},
        {"rx", QString::number(value->rx_bytes)}, {"dtls", dtls}});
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

void ServiceVpnSession::run()
{
    m_gateway = QUrl(m_profile.value("gateway").toString());
    m_connectTime.start();
    // Under the kill switch every attempt goes to one pinned address. An
    // attempt that fails before the login form moves that address to the end
    // and the next one is tried, see retryAfterFailure().
    for (;;) {
        auto profile = new StoredServer;
        profile->set_server_gateway(m_profile.value("gateway").toString());
        profile->set_protocol_name(m_profile.value("protocol").toString("anyconnect"));
        profile->set_proxy(false);
        profile->set_username(m_profile.value("username").toString().left(1024));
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
            vpn.setUrl(m_gateway);
            beginAttempt(vpn.get_cmd_fd());
            // Destroy this binding before VpnInfo closes the descriptor, including
            // during exceptions. A recycled fd must never receive our commands.
            bool timedOut = false, bound = true;
            const auto unbind = qScopeGuard([&] { if (bound) endAttempt(); });
            if (m_cancelled) cancel();
            if (!m_cancelled) {
                const int result = vpn.connect();
                if (result == 0 && !m_cancelled) {
                    m_softDeadline = false; m_holdErrors = false;
                    vpn.mainloop();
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
    QString cleanup;
    if (!m_guard->lockTunnel(cleanup)) firewallError(cleanup);
}

NetworkService::NetworkService(NetworkGuard* guard, NetworkServiceIdentity allowedUser, const QString& socket,
    const QString& initialGateway, QObject* parent)
    : QObject(parent), m_guard(guard), m_allowedUser(allowedUser), m_socketPath(socket),
      m_gateway(initialGateway), m_desired(guard->isRequested())
{
    m_uptime.start(); m_phaseTime.start();
    connect(&m_server, &QLocalServer::newConnection, this, &NetworkService::accept);
    connect(&m_monitor, &QTimer::timeout, this, [this] {
        if (m_session && m_vpnState == "connected") m_session->requestStats();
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
        });
        m_verification = QtConcurrent::run([this] { QString e; m_guard->verify(e); return e; });
        watcher->setFuture(m_verification);
    });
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
    m_firewallTask.waitForFinished(); m_verification.waitForFinished(); m_diagnostics.waitForFinished();
    m_bootRestore.waitForFinished();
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
    if (::lstat(path.constData(), &old) == 0) {
        if (!S_ISSOCK(old.st_mode) || (old.st_uid != ::geteuid() && old.st_uid != m_allowedUser)) {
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
    m_controlPipeRestricted = WindowsSystemService::restrictControlPipe(m_socketPath, pipeError);
    if (!m_controlPipeRestricted) networkServiceLog("Control pipe: " + pipeError);
#endif
#ifndef Q_OS_WIN
    if (::chmod(path.constData(), 0600) != 0 || ::chown(path.constData(), m_allowedUser, -1) != 0) {
        error = "Cannot protect network service socket"; m_server.close(); return false;
    }
#endif
    m_listening = true;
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
    return true;
}

QJsonObject NetworkService::status() const
{
    auto vpn = m_vpnDetails;
    vpn.insert("state", m_vpnState);
    vpn.insert("phaseElapsedMs", QString::number(m_phaseTime.elapsed()));
    // A snapshot with its own lock: never waits for pfctl or a DNS lookup.
    const auto gateway = m_guard->gatewayStatus();
    return {{"schema", 1}, {"capabilities", QJsonObject{{"explicitOff", true}, {"diagnostics", true}, {"heartbeat", true}}},
        {"service", QJsonObject{{"version", PROJECT_VERSION}, {"pid", QString::number(QCoreApplication::applicationPid())},
            {"uptimeMs", QString::number(m_uptime.elapsed())},
#ifdef Q_OS_WIN
            {"controlPipeRestricted", m_controlPipeRestricted},
#endif
            }}, {"revision", QString::number(m_revision)},
        {"firewall", QJsonObject{{"requested", m_desired}, {"armed", m_guard->isArmed()},
            {"verified", m_verified}, {"busy", m_busy}, {"recoveryRequired", m_recoveryRequired},
            {"tunnel", m_guard->hasTunnel()}, {"error", m_error}, {"errorAction", m_firewallErrorAction},
            {"errorCode", m_error.isEmpty() ? QString() : m_errorCode},
            {"gatewayHost", gateway.host}, {"gatewayPinned", gateway.pinned},
            {"notice", gateway.notice}, {"noticeDetail", gateway.noticeDetail}}},
        {"vpn", vpn}};
}

void NetworkService::reply(QLocalSocket* socket, const QJsonValue& id,
    const QJsonObject& result, const QString& error)
{
    send(socket, {{"id", id}, {"result", result}, {"error", error}});
}

void NetworkService::broadcast()
{
    ++m_revision;
    const QJsonObject message{{"event", "status"}, {"status", status()}};
    for (auto client : m_clients)
        if (client->property("authenticated").toBool()) send(client, message);
    emit changed();
}

void NetworkService::accept()
{
    while (auto socket = m_server.nextPendingConnection()) {
#ifndef Q_OS_WIN
        uid_t uid; gid_t gid;
        if (::getpeereid(int(socket->socketDescriptor()), &uid, &gid) != 0 || (uid != m_allowedUser && uid != 0)) {
            socket->abort(); socket->deleteLater(); continue;
        }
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
#ifdef Q_OS_WIN
                if (!WindowsSystemService::trustedClient(socket->socketDescriptor())) { socket->abort(); return; }
                socket->setProperty("authenticated", true);
#endif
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
            if (m_owner == socket && m_session && m_vpnState != "connected") m_session->cancel();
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
        send(socket, {{"event", "status"}, {"status", status()}});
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
    if (method == "status") { reply(socket, id, status()); return; }
    if (method == "diagnostics") {
        if (m_diagnostics.isRunning()) { reply(socket, id, {}, "Diagnostics are already running"); return; }
        auto watcher = new QFutureWatcher<QJsonObject>(this);
        QPointer<QLocalSocket> client(socket);
        connect(watcher, &QFutureWatcher<QJsonObject>::finished, this, [this, watcher, client, id] {
            const auto result = watcher->result(); watcher->deleteLater();
            if (client) reply(client, id, result);
        });
        m_diagnostics = QtConcurrent::run([this] { return m_guard->diagnostics(); });
        watcher->setFuture(m_diagnostics);
        return;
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
        // OFF carries no gateway. Keep the one a live session uses, otherwise
        // protection could not be turned back ON until the VPN is dropped.
        m_desired = enabled; ++m_generation;
        if (enabled || !m_session) m_gateway = gateway;
        m_bootRestorePending = false; // an explicit command replaces the saved intent
        m_guard->requestEnabled(m_desired); // OFF intent never waits for DNS/auth.
        networkServiceLog(QStringLiteral("Firewall request: enabled=%1 gateway=%2")
            .arg(m_desired).arg(QUrl(m_gateway).host()));
        reply(socket, id, {{"accepted", true}});
        changeFirewall(); return;
    }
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
        m_pendingProfile = params; m_owner = socket; m_vpnState = "connecting";
        m_vpnDetails = {{"phase", "preparing"}}; m_phaseTime.restart();
        reply(socket, id, {{"accepted", true}}); broadcast();
        if (!m_busy) startVpn();
        return;
    }
    if (method == "disconnect") {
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

void NetworkService::changeFirewall()
{
    if (m_busy) { broadcast(); return; }
    m_busy = true; m_verified = false; m_error.clear(); m_errorCode.clear(); m_errorSticky = false;
    const bool enabled = m_desired;
    const bool wasArmed = m_guard->isArmed();
    const auto generation = m_generation;
    const auto gateway = m_gateway;
    auto watcher = new QFutureWatcher<FirewallResult>(this);
    connect(watcher, &QFutureWatcher<FirewallResult>::finished, this, [this, watcher, generation, enabled, wasArmed] {
        const auto result = watcher->result();
        m_error = result.error; watcher->deleteLater(); m_busy = false;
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
        const auto gateway = m_guard->gatewayStatus();
        networkServiceLog(QStringLiteral("Firewall result: requested=%1 armed=%2 verified=%3 gateway=%4 pinned=%5 notice=%6 code=%7 error=%8")
            .arg(m_desired).arg(m_guard->isArmed()).arg(m_verified).arg(gateway.host).arg(gateway.pinned)
            .arg(gateway.notice, m_errorCode, m_error));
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
    m_firewallTask = QtConcurrent::run([this, enabled, gateway] {
        FirewallResult result;
        if (enabled) m_guard->arm(QUrl(gateway), result.error, &result.code); else m_guard->disable(result.error);
        result.command = !result.error.isEmpty();
        QString verification;
        result.verified = m_guard->verify(verification);
        if (result.error.isEmpty()) result.error = verification;
        return result;
    });
    watcher->setFuture(m_firewallTask);
    broadcast();
}

void NetworkService::startVpn()
{
    if (m_pendingProfile.isEmpty() || m_session) return;
    m_session = new ServiceVpnSession(m_guard, m_pendingProfile, this);
    m_pendingProfile = {};
    connect(m_session, &ServiceVpnSession::notification, this, &NetworkService::sessionEvent);
    connect(m_session, &QThread::finished, this, [this] {
        auto old = m_session; m_session = nullptr; old->deleteLater();
        m_vpnState = "disconnected"; m_vpnDetails = {}; broadcast();
        networkServiceLog(QStringLiteral("VPN session ended: armed=%1").arg(m_guard->isArmed()));
    });
    networkServiceLog(QStringLiteral("VPN connect: gateway=%1 armed=%2 requested=%3")
        .arg(QUrl(m_gateway).host()).arg(m_guard->isArmed()).arg(m_guard->isRequested()));
    m_session->start();
}

void NetworkService::sessionEvent(const QJsonObject& event)
{
    const auto kind = event.value("event").toString();
    if (kind == "auth") {
        m_vpnDetails.insert("phase", "credentials"); m_phaseTime.restart(); broadcast();
        if (m_owner) send(m_owner, event); else if (m_session) m_session->cancel();
    } else if (kind == "progress") {
        if (m_owner) send(m_owner, event);
    } else if (kind == "phase") {
        m_vpnDetails.insert("phase", event.value("phase")); m_phaseTime.restart(); broadcast();
    } else if (kind == "attempt") {
        // Which pinned gateway address is being tried; mirrored in the status
        // for clients that connect later.
        m_vpnDetails.insert("attempt", event.value("index")); m_vpnDetails.insert("attempts", event.value("total"));
        broadcast();
        for (auto client : m_clients)
            if (client->property("authenticated").toBool()) send(client, event);
    } else if (kind == "connected") {
        m_vpnDetails = event; m_vpnDetails.remove("event"); m_vpnState = "connected";
        // A working connection answers what an earlier command complained
        // about - unless the complaint is that the block could not be enabled
        // and it still is not: a tunnel does not make that untrue.
        if (m_errorSticky && !m_recoveryRequired && !(m_firewallErrorAction == "enable" && !m_guard->isArmed())) {
            m_error.clear(); m_firewallErrorAction.clear(); m_errorCode.clear(); m_errorSticky = false;
        }
        networkServiceLog(QStringLiteral("VPN connected: armed=%1 tunnel=%2").arg(m_guard->isArmed()).arg(m_guard->hasTunnel()));
        broadcast();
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
    const auto user = WindowsSystemService::allowedUser();
    if (user.isEmpty() || !WindowsSystemService::trustedFile(runtime)) {
        networkServiceLog("Service configuration ownership or account is invalid");
        return 1;
    }
    QString environmentError;
    if (!WindowsSystemService::prepareEnvironment(environmentError)) {
        networkServiceLog(environmentError);
        return 1;
    }
    // Messages of Qt itself go to the same log; give them a timestamp too.
    qInstallMessageHandler([](QtMsgType, const QMessageLogContext&, const QString& message) { networkServiceLog(message); });
    openconnect_init_ssl();
    NetworkGuard guard({}, runtime + "/state.json");
    guard.setLog(networkServiceLog);
    QString recoveryError, error;
    NetworkService service(&guard, user, networkServiceSocket());
    // The control path comes first, as on macOS: a process that cannot be
    // told OFF must not be the one that installs the saved block.
    if (!service.listen(error)) { networkServiceLog("Control pipe is not available, firewall left untouched: " + error); return 1; }
    if (!guard.restoreBootProtection(recoveryError) || !guard.lockTunnel(recoveryError))
        networkServiceLog("Firewall recovery needs attention; OFF control remains available: " + recoveryError);
#else
    ServiceLogStamper stamper;
    networkServiceLog(QStringLiteral("Network service %1 starting, pid %2").arg(PROJECT_VERSION).arg(QCoreApplication::applicationPid()));
    qputenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    const QString configPath = "/Library/Application Support/OpenConnect-GUI-KillSwitch/service.json";
    struct stat info{};
    if (::lstat(QFile::encodeName(configPath).constData(), &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_uid != 0 || (info.st_mode & 0077)) { networkServiceLog("Unsafe service configuration"); return 1; }
    QFile config(configPath);
    if (!config.open(QIODevice::ReadOnly) || config.size() > 4096) return 1;
    const auto settings = QJsonDocument::fromJson(config.readAll()).object();
    const auto uid = settings.value("uid").toInt(-1);
    if (settings.value("schema").toInt() != 2 || uid < 500) return 1;
    const QString runtime = "/var/run/openconnect-gui-killswitch";
    const auto bytes = QFile::encodeName(runtime);
    if (::lstat(bytes.constData(), &info) != 0 && ::mkdir(bytes.constData(), 0755) != 0) return 1;
    if (::lstat(bytes.constData(), &info) != 0 || !S_ISDIR(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0022)) return 1;
    if (::chmod(bytes.constData(), 0755) != 0) return 1;
    openconnect_init_ssl();
    NetworkGuard guard({}, runtime + "/state.json", bootProtectionPath());
    guard.setLog(networkServiceLog);
    QString error;
    NetworkService service(&guard, uint(uid), networkServiceSocket());
    // The control path comes first. If it cannot be opened this process exits
    // and launchd starts another one every few seconds: each of them would
    // install the saved block again and none could ever be told OFF.
    if (!service.listen(error)) { networkServiceLog("Control socket is not available, firewall left untouched: " + error); return 1; }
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
