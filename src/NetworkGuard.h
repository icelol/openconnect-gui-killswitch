// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include "OfficeTypes.h"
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
        // An IKEv2 session is being made or is up: its engine may reach the
        // pinned IPv4 addresses on UDP 500 and 4500. Never part of what is
        // kept for the next start.
        bool ike = false;
        // Blocking outside the office: what the block lets through besides
        // the VPN (setAccess()). Empty in the two older modes.
        Office::Access access;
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
        quint16 port = 443;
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
    // For the session that begins now, until lockTunnel(). Also remembered
    // for a block that is loaded while it runs.
    bool allowIke(QString& error, bool on = true);
    bool lockTunnel(QString& error);

    // Blocking outside the office. The decision is made elsewhere
    // (OfficeMode); these three only put it into the firewall.
    //
    // What the block lets through besides the VPN. Remembered in any case and
    // part of every policy loaded from now on, a restored one included. While
    // the block is loaded it is applied at once, and nothing is touched when
    // the rules would stay the same. Exceptions that are taken away are gone
    // when it returns true. A failure leaves the block loaded.
    bool setAccess(const Office::Access& access, QString& error);
    Office::Access access() const;
    // Loads the block without asking any name server: with the addresses
    // remembered for this gateway, or with none (the name is then resolved
    // under the block by the next Connect). An empty gateway keeps the one that
    // is saved. A running session and its tunnel are kept like in arm(). Does
    // nothing when that block is loaded already. A failure leaves the saved
    // intent ON and never records OFF: the caller tries again.
    bool blockNow(const QUrl& gateway, QString& error);
    // Resolves the gateway with the ordinary resolver of the system while the
    // computer is open (no block, or one that lets an office through) and
    // saves the addresses for the time outside, without changing whether the
    // block is wanted. Under a loaded block the pinned addresses are exchanged
    // in place; the one a session uses stays first. Without an answer nothing
    // changes. Does nothing while the network is closed. Holds no lock during
    // the lookup.
    bool rememberGateway(const QUrl& gateway, QString& error);
    // Under a loaded block: the addresses of a name that is not the gateway's,
    // through the same short exception for this service and the name servers
    // that Connect uses. Nothing of it is kept. No address is no error; false:
    // it is not certain that the exception is gone, and the caller has the
    // block loaded again. Asks nobody while there is no block.
    bool lookUp(const QString& host, QStringList& addresses, QString& error);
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
    bool enforceUnlocked(QString& error); // the part of apply() after saving
    bool armRequested(const QUrl& gateway, QString& error, QString* code);
    bool saveIntent(bool enabled, QString& error);
#else
    friend class MacOfficeGuardTest;
    // The end of rules(): what is open for the office, then the block itself.
    static QString officeRules(const Office::Access& access, bool tagged = true);
    void wantUnlocked(const Office::Access& access);
    // The loaded rules hold the exceptions of the last setAccess() already.
    bool sameAccessUnlocked() const;
    bool lockedElsewhere(const std::unique_ptr<QLockFile>& lock) const;
    // The work behind apply(). "mustLoad" is for blockNow() and setAccess():
    // it says whether these rules are in force and leaves the saved intent
    // alone. A journal that cannot be written and foreign rules do not stop it.
    bool install(Policy next, bool mustLoad, QString& error);
    bool loadedUnlocked(QString& error);
    Policy knownPolicyUnlocked(const QString& host, quint16 port);
    void keepSessionUnlocked(Policy& next) const;
    // Set for the installer, which cannot know what the office is: the
    // exceptions that are loaded stay as they are until the service starts.
    bool m_adoptAccess = false;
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
    Office::Access m_access; // injected into every policy by apply()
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
