// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QMutex>
#include <QStringList>
#include <QUrl>
#include <QJsonObject>
#include <functional>
#include <memory>
#include <atomic>
class QLockFile;
struct addrinfo;

// PF rules outlive this object and the GUI process. Only disable() removes them.
// No global ruleset reload, PF disable, or automatic fail-open cleanup is used.
class NetworkGuard {
public:
    struct Result {
        int exitCode = -1;
        QString output;
        QString error;
    };
    using Runner = std::function<Result(const QStringList&, const QByteArray&)>;

    struct Endpoint {
        QString host;
        QStringList addresses;
        quint16 port = 443;
        QList<quint16> udpPorts;
    };
    struct Policy {
        QString host;
        QStringList addresses;
        quint16 port = 443;
        QList<quint16> udpPorts;
        QString interfaceName;
        QString ipv4;
        QString ipv6;
        QList<Endpoint> sessionEndpoints;
    };
    using StatePruner = std::function<bool(const Policy&, bool, QString&)>;
    using DnsLookup = std::function<QStringList(const QString&, const QStringList&, QString&)>;
    // The ordinary system resolver, used only while the block is not installed.
    // Returns the addresses; "detail" says in a few English words what happened.
    using SystemLookup = std::function<QStringList(const QString& host, QString& detail)>;
    using Log = std::function<void(const QString&)>;
    // What the block protects right now, for the status shown to the user.
    // notice: "" | "no-gateway" (no server yet, nothing can pass) |
    // "gateway-unresolved" (the server name gave no address, so the gateway
    // cannot be reached either). It holds for as long as its condition does.
    struct GatewayStatus {
        QString host;
        int pinned = 0;
        QString notice;
        QString noticeDetail;
    };
    // The one address the next connection attempt goes to, and how many are pinned.
    struct Candidate {
        QString address;
        int total = 0;
        QStringList addresses; // all pinned ones, in the order they would be tried
    };

    explicit NetworkGuard(Runner runner = {},
        QString statePath = QStringLiteral("/var/run/openconnect-gui-killswitch/state.json"),
        QString bootPath = {}, StatePruner statePruner = {}, DnsLookup dnsLookup = {},
        QStringList dnsServers = {});
    ~NetworkGuard();
    // Destructor deliberately leaves the firewall armed.
    bool restore(QString& error);
    bool restoreBootProtection(QString& error);
    // The installer's restore step. A saved ON that has no gateway address and
    // is not loaded in the firewall now would only cut the user off during an
    // update: it is recorded as OFF instead ("leftOff"). Everything else is
    // restored exactly as restoreBootProtection() does.
    bool restoreBootProtectionForInstaller(QString& error, bool& leftOff);
    // The user's "enable". "code" receives the machine-readable reason of a
    // failure when there is one: gateway-unresolved-not-enabled (nothing was
    // changed, the network stays open), gateway-unresolved-blocked (the block
    // stays), or the internal "verification" (everything was applied, only
    // reading the state back failed; a later verify() that passes settles
    // it). When it fails and no block is installed, the saved intent is OFF.
    // macOS: when the block pins another gateway with addresses, the name of
    // the new one is asked before anything is changed. Without an address
    // the present pin, its rules and the saved policy stay exactly as they
    // were, and the error text names the gateway that was asked for.
    bool arm(const QUrl& gateway, QString& error, QString* code = nullptr);
    // Cached numeric endpoints: boot must not need a DNS exception.
    bool armPinned(const Policy& policy, QString& error);
    // Record UI intent immediately, before a worker can acquire the mutex.
    void requestEnabled(bool enabled);
    bool isRequested() const;
    // Connect does not refuse merely because a route is down. It arms only
    // when ON was requested but could not be applied earlier (the network is
    // open against the user's wish); failing that the code is
    // requested-not-active. An armed block whose gateway name still gives no
    // address fails at once with gateway-unresolved-blocked; a gateway other
    // than the pinned one is handled as described at arm().
    bool prepareConnection(const QUrl& gateway, QString& error, QString* code = nullptr);
    // The pinned gateway addresses did not answer. Resolve the host again
    // through the root-only DNS exception and re-pin; true only when the
    // addresses changed. Connect itself stays independent of DNS.
    bool refreshGatewayAddresses(const QUrl& gateway, QString& error);
    // Under the block one attempt goes to one pinned address, the head of the
    // list. An address that failed before authentication moves to the end, one
    // that reached the login form moves to the head; the order is saved, so
    // the next start begins with the address that worked. total is 0 when the
    // block does not pin this gateway.
    Candidate gatewayCandidate(const QUrl& gateway) const;
    bool demoteGatewayAddress(const QUrl& gateway, const QString& address, QString& error);
    bool promoteGatewayAddress(const QUrl& gateway, const QString& address, QString& error);
    // The address a session is really connected to. Enabling the block during
    // that session pins it, first in the list, without a DNS query. The
    // connection itself was made before the block and is not trusted: the
    // service makes the session reconnect to this address right away.
    void noteSessionPeer(const QString& host, quint16 port, const QString& address);
    GatewayStatus gatewayStatus() const;
    void setSystemLookup(SystemLookup lookup);
    void setLog(Log log);
    static bool readBootPolicy(const QString& path, Policy& policy, bool& enabled, QString& error);
    static bool writeBootPolicy(const QString& path, const Policy& policy, bool enabled, QString& error);
    bool attachTunnel(const QString& name, const QString& ipv4,
        const QString& ipv6, QString& error);
    bool allowDtlsPort(quint16 port, QString& error);
    bool lockTunnel(QString& error);
    bool disable(QString& error);
    bool verify(QString& error);
    bool verifySavedState(QString& error);
    bool isArmed() const;
    bool hasTunnel() const;
    bool checkGatewayRoute(QString& error) const;
    QJsonObject diagnostics();
    int resolve(const char* node, const char* service,
        const struct addrinfo* hints, struct addrinfo** result);
    static int resolvePinned(const QString& host, const QStringList& addresses,
        const char* node, const char* service, const struct addrinfo* hints,
        struct addrinfo** result);

    static QString anchor();
    static QString rules(const Policy& policy, QString& error);
    static QString dnsBootstrapRules(const Policy& policy, const QStringList& servers, QString& error);
    static bool validateEnvironment(const QString& rootRules,
        const QString& childAnchors, const QString& interfaces, QString& error);

private:
#ifdef Q_OS_WIN
    struct WindowsState;
    std::unique_ptr<WindowsState> m_windows;
    bool armRequested(const QUrl& gateway, QString& error, QString* code);
    bool saveIntent(bool enabled, QString& error);
#endif
    Result run(const QStringList& args, const QByteArray& input = {});
    bool checkEnvironment(QString& error);
    bool apply(const Policy& next, bool flushStates, QString& error);
    bool verifyUnlocked(QString& error);
    bool save(QString& error);
    bool load(QString& error);
    bool disableUnlocked(QString& error);
    QStringList lookupGatewayUnlocked(const QString& host, QString& error);
    bool armWithLookup(const QUrl& gateway, QString& error, QString& reason);
    bool armUnlocked(const QUrl& gateway, const QStringList* resolved, QString& error, QString& code, bool* needLookup);
    bool persistOrderUnlocked(QString& error);
    bool releaseTokenUnlocked(QString& detail);
    void publishUnlocked();
    void log(const QString& line) const;
    // Addresses ordinary sessions resolved, newest first; "live" while a
    // session is connected to "peer".
    struct Recent {
        QString host;
        quint16 port = 0;
        QStringList addresses;
        QString peer;
        bool live = false;
    };
    Recent* recentUnlocked(const QString& host, quint16 port, bool create);
    static QString filterRules(const QString& text);
    std::unique_ptr<QLockFile> transaction(QString& error) const;

    Runner m_runner;
    StatePruner m_statePruner;
    DnsLookup m_dnsLookup;
    SystemLookup m_systemLookup;
    Log m_log;
    QList<Recent> m_recent;
    // The last apply() loaded and cleaned everything and only the final
    // read-back failed: a state the periodic check can confirm later.
    bool m_failedVerification = false;
    QString m_lookupDetail;
    mutable QMutex m_statusMutex;
    GatewayStatus m_status;
    QStringList m_dnsServers;
    QString m_statePath;
    QString m_bootPath;
    mutable QMutex m_mutex;
    Policy m_policy;
    Policy m_tunnel;
    QString m_token;
    QString m_expectedRules;
    std::atomic<bool> m_armed{false};
    std::atomic<bool> m_hasTunnel{false};
    bool m_statesCleared = false;
    std::atomic<bool> m_requested{true};
};
