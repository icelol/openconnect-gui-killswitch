// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include "LocalNetworks.h"
#include "NetworkGuard.h"
#include "OfficeMode.h"
#include "ServiceLogReader.h"
#include "ServiceUsers.h"
#include "VpnCallbacks.h"
#include <QFuture>
#include <QDateTime>
#include <QElapsedTimer>
#include <QHash>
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
class Ikev2Session;
class LogShipper;
class PortalWatch;
class VpnInfo;

QString networkServiceSocket();
int runNetworkService(int argc, char** argv);
// One line of the root-owned service log, with an ISO-8601 local timestamp.
// Gateway names and addresses may appear here; user names, passwords, cookies
// and tokens never do.
void networkServiceLog(const QString& line);
QString networkServiceLogFile(); // the one before it: ServiceLog::previous()

#ifndef Q_OS_WIN
// While it exists, everything written to stdout and stderr by this process
// and its children reaches the log with a timestamp in front of each line.
class ServiceLogStamper {
public:
    // What they print to stdout has a file of its own, which launchd opens and
    // this keeps short (DiskLimits.h). A test names another one and its limit.
    explicit ServiceLogStamper(const QString& scriptLog = {}, qint64 most = 0);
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
    void nobodyAnswers();
    // Where "automatic" begins with OpenConnect, see placeHere(). Before start().
    void avoidIkev2In(const QStringList& places) { m_avoid = places; }
    // Its way to the server needs no route: it follows the computer into
    // another network by itself.
    bool findsItsWay() const { QMutexLocker lock(&m_lock); return m_ike; }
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
    void tunnelReady(const QString&) override;
    void tunnelNetworks(const QStringList&) override;
    void reconnected() override;
    void authFormSeen() override;
    void connectionLost() override;
    void dataFlows(bool flows, bool goesOn) override;
    void networksChanged(int count) override;
    void peer(const QString& address) override { QMutexLocker lock(&m_lock); m_peer = address; }
    QString peer() const { QMutexLocker lock(&m_lock); return m_peer; }
    // The login the server has let in, for LogShipper. In no event and no status.
    QString login() const { QMutexLocker lock(&m_lock); return m_login; }
signals:
    void notification(const QJsonObject& event);
protected:
    void run() override;
private:
    friend class KillSwitchUiTest;
    friend class ServiceContractTest;
    friend class OfficeServiceTest;
    friend class Ikev2ServiceTest;
    // The two ways to a server. The first returns whether the Connect is over,
    // and otherwise the second one goes on.
    bool runIkev2(bool mayGoOn);
    bool runOpenConnect(Ikev2Session* beside = nullptr);
    void exchange(Ikev2Session& old);
    void takesWay(const QString& type, const QString& trying = {});
    QString networkHere() const, placeHere() const;
    bool m_noData = false; // in the session thread: nothing comes through the tunnel
    inline static QString s_networkForTests;
    QStringList m_avoid;
    QString m_tunnel, m_why; // in the session thread: our interface; why IKEv2 is given up
    QStringList m_tunnelNetworks; // in the session thread: what the server leads into it
    bool askUsername(QString& username);
    QStringList gatewayAddresses();
    void queueCancelLocked();
    void declineLocked();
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
    QString m_failureCode, m_heldError, m_peer, m_login; // guarded by m_lock
    // What the server assigned; touched only by the session thread.
    QJsonObject m_assigned;
    // Which way this session takes, for the window: "type", "instead" with the
    // reason when it is not the first choice, and "trying": what is tried
    // meanwhile, beside a tunnel that waits.
    QJsonObject m_way;
    // Typed for one way and not judged there: the other way uses it.
    QString m_typedUser, m_typedPassword;
    mutable QMutex m_lock;
    Ikev2Session* m_ike = nullptr; // guarded by m_lock; lives in the session thread
    QWaitCondition m_answerReady;
    QString m_challenge, m_answer;
    bool m_answered = false, m_accepted = false;
    std::atomic<bool> m_reportedError{false}, m_connected{false};
    // OpenConnect logs in beside an IKEv2 tunnel that waits for its server.
    std::atomic<bool> m_beside{false};
    Ikev2Session* m_old = nullptr;           // that one; in the session thread
    bool m_asked = false, m_refused = false; // by the latest runOpenConnect()
    std::atomic<bool> m_interrupted{false};  // nothing was wrong with it
    quint64 m_sent = 0, m_received = 0, m_sentBefore = 0, m_receivedBefore = 0; // of the tunnels before this one
    QTimer m_connectDeadline, m_cancelRetry;
    bool m_cancelCommandSent = false, m_statsPending = false;
    QString m_phase = "preparing";
    qintptr m_fd = -1; // SOCKET is pointer-sized on Windows x64.
    std::atomic<bool> m_cancelled{false};
};

class NetworkService : public QObject {
    Q_OBJECT
public:
    NetworkService(NetworkGuard* guard, const ServiceUsers& users, const QString& socket,
        const QString& initialGateway = {}, QObject* parent = nullptr);
    ~NetworkService() override;
    // Takes the single-instance lock and opens the control socket. The
    // service does this BEFORE it restores a saved block: a block must never
    // be installed by a process that then has no way to be told OFF.
    bool listen(QString& error);
    // The mode "block outside the office". Given before a saved block is
    // restored: the exceptions that belong to it are handed to the firewall
    // here. Without it the service knows only the two older modes.
    void setOffice(std::unique_ptr<OfficeMode> office);
    // "Allow printers and other devices on this network". They are never open
    // before start(): the network has to be seen first.
    void setLocalNetworks(std::unique_ptr<LocalNetworks> networks);
    // The log of the service goes to a server of the company, if office.json
    // names one (LogShipper.h). After setOffice(). "stateFile": what was sent.
    void setLogUpload(const QString& stateFile);
    bool start(QString& error, const QString& recoveryError = {});
    QJsonObject status() const;
    // The same for one client: "vpn.other", when the VPN is that of another account.
    QJsonObject status(const QLocalSocket* client) const;
    static bool validGateway(const QString& candidate, QString& error);
    static bool sameGateway(const QString& first, const QString& second);
    // "auto" and "ikev2", and what OpenConnect knows.
    static bool supportedProtocol(const QString& protocol);
signals:
    void changed();
private:
    friend class KillSwitchUiTest;
    friend class ServiceContractTest;
    friend class OfficeServiceTest;
    friend class Ikev2ServiceTest;
    struct FirewallResult {
        QString error, code;
        bool verified = false, command = false;
        bool partly = false; // the office is open, the networks next to it or the devices at home are not: tried again
    };
    void accept();
    bool admits(QLocalSocket* socket) const;
    bool ownsVpn(const QLocalSocket* client) const;
    void dispatch(QLocalSocket*, const QJsonObject&);
    void reply(QLocalSocket*, const QJsonValue& id, const QJsonObject& result, const QString& error = {});
    void broadcast();
    void changeFirewall();
    void commandApplied(const FirewallResult& result, bool enabled);
    void setSwitch(bool on);
    void retryBootRestore();
    void dispatchOffice(QLocalSocket*, const QJsonValue& id, const QString& method, const QJsonObject& params);
    bool officeActive() const { return m_office && m_office->active(); }
    void officeTargetChanged();
    void officeQuestionsChanged();
    void dispatchLocal(QLocalSocket*, const QJsonValue& id, const QJsonObject& params);
    void localNetworksChanged();
    Office::Access withLocalNetworks(Office::Access access) const;
    void followLocalNetworks();
    Office::Access besideTheSwitch(bool devices = true) const;
    static bool applyExceptions(NetworkGuard* guard, Office::Access access, FirewallResult& result);
    static FirewallResult applyOffice(NetworkGuard* guard, const OfficeMode::Target& target, const QUrl& gateway);
    void officeApplied(const FirewallResult& result);
    void rememberGateway();
    void endLostSession();
    void endSessionFromOutside();
    void lookForLogin(); // NetworkServicePortal.cpp
    void startVpn();
    void sessionEvent(const QJsonObject&);
    NetworkGuard* m_guard;
    ServiceUsers m_users;
#ifndef Q_OS_WIN
    std::function<uint()> m_atScreen = ServiceUsers::atScreen;
    std::function<ServiceUsers::Seat(int, quint32&)> m_seat = ServiceUsers::seatOf;
    mutable int m_seatsSaid = 0; // in the log, each kind once
#endif
    QString m_socketPath;
    QLocalServer m_server;
    std::unique_ptr<QLockFile> m_instance;
    QList<QLocalSocket*> m_clients;
    QPointer<QLocalSocket> m_owner;
    QString m_vpnAccount; // whose VPN it is; only its windows are asked for a password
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
    QHash<QString, QDateTime> m_withoutData; // where no data of IKEv2 comes through and OpenConnect does, and until when that counts
    // While connected its age is that of the session, whatever is tried meanwhile.
    void restartPhase() { if (m_vpnState != "connected") m_phaseTime.restart(); }
    std::unique_ptr<OfficeMode> m_office;
    std::unique_ptr<LocalNetworks> m_local;
    // The change that is running was decided by the mode, not by the person:
    // no "busy", and what was verified stays so until the result is there.
    bool m_quiet = false;
    QTimer m_officeRetry;
    int m_officeFailures = 0;
    int m_calmTicks = 0;
    // Runs from the arrival in another network with a session up until that
    // session has reconnected.
    QElapsedTimer m_networkChange;
    // The session was needed in another place: it began outside the office or
    // went on there. "m_sessionOffice": the network of the office it was seen in;
    // "m_sessionLeft": since when it is in one that cannot be told from that.
    bool m_sessionFromOutside = false, m_sessionInOffice = false;
    bool m_sessionWasUp = false; // connected once: made anew it is still the same session
    QString m_sessionOffice;
    std::optional<qint64> m_sessionLeft;
    std::unique_ptr<PortalWatch> m_portal;
    QFuture<void> m_portalTask;
    QFuture<void> m_gatewayLookup;
    QElapsedTimer m_gatewayLooked;
    QString m_gatewayLookedFor;
    QFuture<QJsonObject> m_diagnostics;
    ServiceLogReader m_serviceLog;
    std::unique_ptr<LogShipper> m_logs; // NetworkServiceLogs.cpp
};
