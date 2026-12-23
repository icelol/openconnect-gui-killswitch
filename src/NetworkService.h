// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include "NetworkGuard.h"
#include "VpnCallbacks.h"
#include <QFuture>
#include <QElapsedTimer>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QPointer>
#include <QThread>
#include <QTimer>
#include <QWaitCondition>
#include <atomic>
#include <memory>
class QLockFile;
class VpnInfo;
#ifdef Q_OS_WIN
using NetworkServiceIdentity = QString;
#else
using NetworkServiceIdentity = uint;
#endif

QString networkServiceSocket();
int runNetworkService(int argc, char** argv);
// One line of the root-owned service log, with an ISO-8601 local timestamp.
// Gateway names and addresses may appear here; user names, passwords, cookies
// and tokens never do.
void networkServiceLog(const QString& line);

#ifndef Q_OS_WIN
// While it exists, everything written to stdout and stderr by this process
// and its children reaches the log with a timestamp in front of each line.
class ServiceLogStamper {
public:
    ServiceLogStamper();
    ~ServiceLogStamper();
    ServiceLogStamper(const ServiceLogStamper&) = delete;
    ServiceLogStamper& operator=(const ServiceLogStamper&) = delete;
    // Handler of the fatal signals: moves what is still on its way into the
    // log, then lets the signal end the process as it would have.
    static void fatalSignal(int signal);
private:
    struct State;
    State* m_state;
};
#endif

class ServiceVpnSession : public QThread, public VpnCallbacks {
    Q_OBJECT
public:
    ServiceVpnSession(NetworkGuard* guard, const QJsonObject& profile, QObject* parent = nullptr);
    ~ServiceVpnSession() override;
    void cancel();
    // Makes a connected session drop its connections and reconnect at once.
    bool reconnect();
    void requestStats();
    bool answer(const QString& challenge, bool accepted, const QString& answer);
    bool awaitingInput() const;
    bool input(const QString&, const QString&, const QStringList&, bool,
        const QString&, const QString&, QString&) override;
    void connected(const QString&, const QString&, const QString&, const QString&, const QString&) override;
    void stats(const oc_stats*, const QString&) override;
    void error(const QString&) override;
    void firewallError(const QString&) override;
    void progress(int, const QString&) override;
    void serverSettings(const QJsonObject&) override;
    void phase(const QString&) override;
    void failureCode(const QString&) override;
    void gatewayPrepared() override;
    void authFormSeen() override;
signals:
    void notification(const QJsonObject& event);
protected:
    void run() override;
private:
    friend class KillSwitchUiTest;
    friend class ServiceContractTest;
    void queueCancelLocked();
    void report(const QString& message, const QString& code = {}, const QString& detail = {});
    void beginAttempt(qintptr fd);
    bool endAttempt();
    bool retryAfterFailure(VpnInfo& vpn, bool timedOut);
    bool releaseForNextAttempt();
    NetworkGuard* m_guard;
    QJsonObject m_profile;
    // One Connect may try several pinned gateway addresses, one per attempt.
    // These belong to the session thread.
    QUrl m_gateway;
    NetworkGuard::Candidate m_candidate;
    QStringList m_failedAddresses;
    QString m_lastFailure; // why the latest attempt failed
    int m_attempts = 0, m_roundIndex = 0, m_roundTotal = 0;
    bool m_refreshed = false;
    QElapsedTimer m_connectTime;
    // Shared with the control thread. While m_softDeadline is set the time
    // limit ends only the current attempt (m_attemptTimedOut) and the session
    // thread decides what follows; a user cancel always ends everything.
    std::atomic<bool> m_softDeadline{false}, m_attemptTimedOut{false}, m_formSeen{false}, m_holdErrors{false};
    std::atomic<int> m_preAuthLimitMs{30000};
    quint64 m_attemptSerial = 0;  // guarded by m_lock
    quint64 m_deadlineSerial = 0; // control thread only: the attempt the timer was started for
    QString m_failureCode, m_heldError; // guarded by m_lock
    // What the server assigned; touched only by the session thread.
    QJsonObject m_assigned;
    mutable QMutex m_lock;
    QWaitCondition m_answerReady;
    QString m_challenge, m_answer;
    bool m_answered = false, m_accepted = false;
    std::atomic<bool> m_reportedError{false}, m_connected{false};
    QTimer m_connectDeadline, m_cancelRetry;
    bool m_cancelCommandSent = false, m_statsPending = false;
    QString m_phase = "preparing";
    qintptr m_fd = -1; // SOCKET is pointer-sized on Windows x64.
    std::atomic<bool> m_cancelled{false};
};

class NetworkService : public QObject {
    Q_OBJECT
public:
    NetworkService(NetworkGuard* guard, NetworkServiceIdentity allowedUser, const QString& socket,
        const QString& initialGateway = {}, QObject* parent = nullptr);
    ~NetworkService() override;
    // Takes the single-instance lock and opens the control socket. The
    // service does this BEFORE it restores a saved block: a block must never
    // be installed by a process that then has no way to be told OFF.
    bool listen(QString& error);
    bool start(QString& error, const QString& recoveryError = {});
    QJsonObject status() const;
    static bool validGateway(const QString& candidate, QString& error);
    static bool sameGateway(const QString& first, const QString& second);
    static bool supportedProtocol(const QString& protocol);
signals:
    void changed();
private:
    friend class KillSwitchUiTest;
    friend class ServiceContractTest;
    struct FirewallResult { QString error, code; bool verified = false, command = false; };
    void accept();
    void dispatch(QLocalSocket*, const QJsonObject&);
    void reply(QLocalSocket*, const QJsonValue& id, const QJsonObject& result, const QString& error = {});
    void broadcast();
    void changeFirewall();
    void retryBootRestore();
    void startVpn();
    void sessionEvent(const QJsonObject&);
    NetworkGuard* m_guard;
    NetworkServiceIdentity m_allowedUser;
    QString m_socketPath;
    QLocalServer m_server;
    std::unique_ptr<QLockFile> m_instance;
    QList<QLocalSocket*> m_clients;
    QPointer<QLocalSocket> m_owner;
    QJsonObject m_pendingProfile, m_vpnDetails;
    ServiceVpnSession* m_session = nullptr;
    QString m_vpnState = "disconnected", m_error, m_gateway;
    QString m_firewallErrorAction;
    // Contract code that goes with m_error, when there is one.
    QString m_errorCode;
    // m_error was produced by an explicit firewall command: it stays until
    // the next command or a successful connect (an enable that left the block
    // off stays even then). Anything else (periodic verification, a session)
    // is cleared by the next verification that passes.
    bool m_errorSticky = false;
    // The saved state could not be restored when the service started. Shown
    // until a command or a later restore replaces it; never verified away.
    bool m_startupFailure = false;
    bool m_listening = false;
    void setRequestedNotActive(const QString& reason);
    bool m_desired = false, m_busy = false, m_verified = false, m_recoveryRequired = false;
    quint64 m_generation = 0, m_revision = 0;
    QFuture<FirewallResult> m_firewallTask;
    QFuture<QString> m_verification;
    QFuture<FirewallResult> m_bootRestore;
    // Monitor ticks (3 s each) between attempts to apply a saved ON policy.
    static constexpr int bootRestoreRetryTicks = 5;
    bool m_bootRestorePending = false;
    // Windows: the control pipe is limited to the designated account.
    bool m_controlPipeRestricted = false;
    int m_bootRestoreTicks = 0;
    QTimer m_monitor;
    QElapsedTimer m_uptime, m_phaseTime;
    QFuture<QJsonObject> m_diagnostics;
};
