// SPDX-License-Identifier: GPL-2.0-or-later
#include "NetworkGuard.h"
#include "MacDnsBootstrap.h"
#include "MacPfStates.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMutexLocker>
#include <QLockFile>
#include <QNetworkInterface>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QTemporaryFile>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QTimer>
#ifndef Q_OS_WIN
#include <netdb.h>
#else
#include <ws2tcpip.h>
#endif

#ifdef Q_OS_MACOS
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>
#include <algorithm>
#endif

namespace {
NetworkGuard::Result executePf(const QStringList& args, const QByteArray& input)
{
    QProcess process;
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert("LC_ALL", "C");
    environment.insert("LANG", "C");
    environment.insert("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    process.setProcessEnvironment(environment);
    process.start(QStringLiteral("/sbin/pfctl"), args);
    if (!process.waitForStarted(3000))
        return {-1, {}, process.errorString()};
    process.write(input);
    process.closeWriteChannel();
    if (!process.waitForFinished(5000)) {
        process.kill();
        process.waitForFinished(1000);
        return {-1, {}, QStringLiteral("pfctl timed out; firewall state must be checked")};
    }
    return {process.exitStatus() == QProcess::NormalExit ? process.exitCode() : -1,
        QString::fromUtf8(process.readAllStandardOutput()),
        QString::fromUtf8(process.readAllStandardError())};
}

bool literalAddress(const QString& value, QAbstractSocket::NetworkLayerProtocol family)
{
    QHostAddress address;
    return !value.contains('%') && address.setAddress(value)
        && address.protocol() == family && !address.isNull()
        && !address.isLoopback() && !address.isMulticast();
}

bool stateDirectory(const QString& path, QString& error)
{
#ifdef Q_OS_MACOS
    const auto parent = QFileInfo(path).absolutePath();
    const auto bytes = QFile::encodeName(parent);
    struct stat info;
    if (::lstat(bytes.constData(), &info) != 0) {
        if (::mkdir(bytes.constData(), 0700) != 0
            || ::lstat(bytes.constData(), &info) != 0) {
            error = QStringLiteral("Cannot create the kill switch state directory");
            return false;
        }
    }
    if (!S_ISDIR(info.st_mode) || info.st_uid != ::geteuid()
        || (info.st_mode & 0022) != 0) {
        error = QStringLiteral("Kill switch state directory has unsafe ownership or permissions");
        return false;
    }
    if (QFileInfo(path).isSymLink()) {
        error = QStringLiteral("Refusing a symbolic link for kill switch state");
        return false;
    }
#else
    Q_UNUSED(path);
    error = QStringLiteral("The kill switch requires macOS");
    return false;
#endif
    return true;
}

bool savePrivateJson(const QString& path, const QJsonObject& object, QString& error)
{
    if (!stateDirectory(path, error))
        return false;
    // QSaveFile prechecks access using the real UID. Authorization Services
    // launches this GUI with real UID=user, effective UID=root, so that check
    // rejects an existing root-owned 0600 file despite valid write authority.
    // Create a private sibling and atomically rename using effective UID.
    QTemporaryFile file(QFileInfo(path).absolutePath() + "/.ocgui-state.XXXXXX");
    const auto bytes = QJsonDocument(object).toJson();
    if (!file.open() || !file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        || file.write(bytes) != bytes.size() || !file.flush()) {
        error = QStringLiteral("Cannot write %1: %2").arg(path, file.errorString());
        return false;
    }
#ifdef Q_OS_MACOS
    if (::fsync(file.handle()) != 0
        || ::rename(QFile::encodeName(file.fileName()).constData(), QFile::encodeName(path).constData()) != 0) {
        error = QStringLiteral("Cannot commit %1: %2").arg(path, QString::fromLocal8Bit(strerror(errno)));
        return false;
    }
    file.setAutoRemove(false);
    return true;
#else
    error = QStringLiteral("The kill switch requires macOS");
    return false;
#endif
}

bool preserveCorruptJson(const QString& path, QString& error)
{
    if (!QFileInfo::exists(path))
        return true;
    if (!stateDirectory(path, error))
        return false;
#ifdef Q_OS_MACOS
    struct stat info{};
    const auto bytes = QFile::encodeName(path);
    if (::lstat(bytes.constData(), &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_uid != ::geteuid() || (info.st_mode & 0022)) {
        error = QStringLiteral("Cannot preserve unsafe recovery metadata");
        return false;
    }
    // Reserve a collision-free sibling in the protected directory. Keep the
    // damaged file for diagnosis, but never reuse its partial policy or token.
    QTemporaryFile backup(path + ".corrupt.XXXXXX");
    if (!backup.open() || ::chmod(bytes.constData(), 0600) != 0
        || ::rename(bytes.constData(), QFile::encodeName(backup.fileName()).constData()) != 0) {
        error = QStringLiteral("Cannot preserve damaged recovery metadata");
        return false;
    }
    backup.setAutoRemove(false);
    return true;
#else
    error = QStringLiteral("The kill switch requires macOS");
    return false;
#endif
}

bool configuredTunnel(const QString& name, const QString& ipv4, const QString& ipv6, QString& error)
{
    const auto interface = QNetworkInterface::interfaceFromName(name);
    if (!QRegularExpression("^utun[0-9]{1,5}$").match(name).hasMatch()
        || !interface.isValid() || !interface.flags().testFlag(QNetworkInterface::IsUp)
        || (ipv4.isEmpty() && ipv6.isEmpty())) {
        error = QStringLiteral("The VPN tunnel interface is not up");
        return false;
    }
    for (const auto& address : {ipv4, ipv6}) {
        if (address.isEmpty())
            continue;
        bool found = false;
        for (const auto& entry : interface.addressEntries())
            found |= entry.ip() == QHostAddress(address);
        if (!found) {
            error = QStringLiteral("The VPN address was not configured on its interface");
            return false;
        }
    }
    return true;
}
}

NetworkGuard::NetworkGuard(Runner runner, QString statePath, QString bootPath, StatePruner statePruner,
    DnsLookup dnsLookup, QStringList dnsServers)
    : m_runner(runner ? runner : Runner(executePf))
    , m_statePruner(statePruner ? std::move(statePruner) : runner
        ? StatePruner([this](const Policy&, bool, QString& error) {
            const auto result = run({":prune-states"});
            if (result.exitCode) error = "Selective PF state cleanup failed";
            return result.exitCode == 0;
        }) : StatePruner(MacPfStates::prune))
    , m_dnsLookup(std::move(dnsLookup)) // empty: the built-in client, which also reports who answered
    // Tests inject a PF runner; they must never reach the real resolver.
    , m_systemLookup(runner ? SystemLookup([](const QString&, QString& detail) {
            detail = QStringLiteral("no system resolver is available here");
            return QStringList();
        }) : SystemLookup([](const QString& host, QString& detail) {
            const auto system = MacDnsBootstrap::systemLookup(host, 3000);
            if (!system.addresses.isEmpty()) {
                detail = QStringLiteral("system resolver, %1 ms").arg(system.elapsedMs);
                return system.addresses;
            }
            if (system.serversAnswered) {
                detail = QStringLiteral("the system resolver has no address for this name");
                return QStringList();
            }
            // No answer at all, not "no such name": mDNSResponder can be slow
            // right after a network change while the name servers themselves
            // already answer. Both limits are hard ones.
            const auto direct = MacDnsBootstrap::query(host, MacDnsBootstrap::systemServers(), 2000);
            detail = MacDnsBootstrap::describe(direct);
            return direct.addresses;
        }))
    , m_dnsServers(std::move(dnsServers))
    , m_statePath(std::move(statePath))
    , m_bootPath(std::move(bootPath))
{
}

namespace {
const QString unconfiguredHost = QStringLiteral("unconfigured.invalid");
// More addresses than this are never pinned: every one is a hole in the block.
constexpr int maxPinned = 8;

// Addresses still published come first, in the order experience gave them;
// newly published ones follow, IPv4 before IPv6.
QStringList mergeAddresses(const QStringList& known, const QStringList& fresh)
{
    if (fresh.isEmpty()) return known.mid(0, maxPinned);
    QStringList result;
    for (const auto& address : known) if (fresh.contains(address)) result << address;
    for (const auto& address : MacDnsBootstrap::ordered(fresh)) if (!result.contains(address)) result << address;
    return result.mid(0, maxPinned);
}

QStringList usableAddresses(const QStringList& addresses)
{
    QStringList result;
    for (const auto& address : addresses) if (MacDnsBootstrap::usable(address)) result << address;
    return MacDnsBootstrap::ordered(result).mid(0, maxPinned);
}
}

void NetworkGuard::setSystemLookup(SystemLookup lookup) { if (lookup) m_systemLookup = std::move(lookup); }
void NetworkGuard::setLog(Log log) { m_log = std::move(log); }
void NetworkGuard::log(const QString& line) const { if (m_log) m_log(line); }

NetworkGuard::GatewayStatus NetworkGuard::gatewayStatus() const
{
    QMutexLocker lock(&m_statusMutex);
    return m_status;
}

// Called with m_mutex held after every change of the policy. The snapshot has
// its own lock, so the status never waits for pfctl or DNS.
void NetworkGuard::publishUnlocked()
{
    GatewayStatus next;
    if (m_armed) {
        const bool unconfigured = m_policy.host == unconfiguredHost;
        next.host = unconfigured ? QString() : m_policy.host;
        next.pinned = int(m_policy.addresses.size());
        if (unconfigured) {
            next.notice = QStringLiteral("no-gateway");
        } else if (m_policy.addresses.isEmpty()) {
            next.notice = QStringLiteral("gateway-unresolved");
            next.noticeDetail = m_lookupDetail.isEmpty() ? QStringLiteral("the name has not been looked up yet") : m_lookupDetail;
        }
    }
    QMutexLocker lock(&m_statusMutex);
    if (next.notice != m_status.notice || next.host != m_status.host)
        log(next.notice.isEmpty() ? QStringLiteral("Kill switch notice cleared: gateway=%1 pinned=%2").arg(next.host).arg(next.pinned)
            : QStringLiteral("Kill switch notice %1: gateway=%2 %3").arg(next.notice, next.host, next.noticeDetail));
    m_status = next;
}

NetworkGuard::Recent* NetworkGuard::recentUnlocked(const QString& host, quint16 port, bool create)
{
    for (auto& entry : m_recent)
        if (entry.port == port && entry.host.compare(host, Qt::CaseInsensitive) == 0) return &entry;
    if (!create) return nullptr;
    if (m_recent.size() >= 4) m_recent.removeLast();
    Recent entry; entry.host = host; entry.port = port;
    m_recent.prepend(entry);
    return &m_recent.first();
}

QString NetworkGuard::anchor()
{
    // Runs before Apple's alphabetically named dynamic child anchors.
    return QStringLiteral("com.apple/000.openconnect-gui-killswitch");
}

NetworkGuard::~NetworkGuard() = default;

NetworkGuard::Result NetworkGuard::run(const QStringList& args, const QByteArray& input)
{
    return m_runner(args, input);
}

std::unique_ptr<QLockFile> NetworkGuard::transaction(QString& error) const
{
    if (!stateDirectory(m_statePath, error))
        return {};
    auto lock = std::make_unique<QLockFile>(m_statePath + ".lock");
    lock->setStaleLockTime(0); // Recover dead owners, never time out a live owner.
    if (!lock->tryLock(5000)) {
        error = QStringLiteral("Another instance is updating the kill switch; try again shortly");
        return {};
    }
    return lock;
}

QString NetworkGuard::rules(const Policy& policy, QString& error)
{
    error.clear();
    if (policy.host.isEmpty() || policy.port == 0) {
        error = QStringLiteral("A VPN gateway and valid port are required");
        return {};
    }
    for (const auto& ip : policy.addresses) {
        if (!literalAddress(ip, QAbstractSocket::IPv4Protocol)
            && !literalAddress(ip, QAbstractSocket::IPv6Protocol)) {
            error = QStringLiteral("VPN gateway must be a literal IPv4 or IPv6 address");
            return {};
        }
    }
    if (policy.sessionEndpoints.size() > 16) { error = "Too many VPN session endpoints"; return {}; }
    if (!policy.interfaceName.isEmpty()) {
        if (!QRegularExpression(QStringLiteral("^utun[0-9]{1,5}$"))
                 .match(policy.interfaceName).hasMatch()
            || (policy.ipv4.isEmpty() && policy.ipv6.isEmpty())
            || (!policy.ipv4.isEmpty() && !literalAddress(policy.ipv4, QAbstractSocket::IPv4Protocol))
            || (!policy.ipv6.isEmpty() && !literalAddress(policy.ipv6, QAbstractSocket::IPv6Protocol))) {
            error = QStringLiteral("Invalid VPN interface or assigned tunnel address");
            return {};
        }
    }

    QString text = QStringLiteral(
        "pass quick on lo0 all no state label \"ocgui_ks_loop\"\n"
        // No general DNS, mDNS, LAN, or 'any utun' exception.
        "pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 no state label \"ocgui_ks_dhcp4\"\n"
        "pass in quick inet proto udp from any port 67 to any port 68 no state label \"ocgui_ks_dhcp4\"\n"
        "pass out quick inet6 proto udp from fe80::/10 port 546 to { fe80::/10, ff02::1:2 } port 547 no state label \"ocgui_ks_dhcp6\"\n"
        "pass in quick inet6 proto udp from fe80::/10 port 547 to any port 546 no state label \"ocgui_ks_dhcp6\"\n"
        "pass out quick inet6 proto icmp6 from any to { fe80::/10, ff02::/16 } icmp6-type { 133, 135, 136 } no state label \"ocgui_ks_ndp\"\n"
        "pass in quick inet6 proto icmp6 from fe80::/10 to any icmp6-type { 134, 135, 136 } no state label \"ocgui_ks_ndp\"\n");

    // The order of policy.addresses is the order in which they are tried and
    // changes with experience (demoteGatewayAddress). The rules must not
    // change with it: they are compared with what PF has loaded.
    auto gatewayAddresses = policy.addresses;
    std::sort(gatewayAddresses.begin(), gatewayAddresses.end());
    for (const auto& ip : gatewayAddresses) {
        const auto family = QHostAddress(ip).protocol() == QAbstractSocket::IPv4Protocol
            ? QStringLiteral("inet") : QStringLiteral("inet6");
        text += QStringLiteral("pass out quick %1 proto tcp from any to %2 port %3 user 0 flags S/SA keep state (if-bound) label \"ocgui_ks_gateway\"\n")
                    .arg(family, ip).arg(policy.port);
        for (quint16 port : policy.udpPorts) {
            if (!port) {
                error = QStringLiteral("Invalid DTLS port");
                return {};
            }
            text += QStringLiteral("pass out quick %1 proto udp from any to %2 port %3 user 0 keep state (if-bound) label \"ocgui_ks_gateway\"\n")
                        .arg(family, ip).arg(port);
        }
    }
    for (const auto& endpoint : policy.sessionEndpoints) {
        if (endpoint.host.isEmpty() || !endpoint.port || endpoint.addresses.size() > 32) {
            error = "Invalid VPN session endpoint"; return {};
        }
        for (const auto& ip : endpoint.addresses) {
            if (!literalAddress(ip, QAbstractSocket::IPv4Protocol) && !literalAddress(ip, QAbstractSocket::IPv6Protocol)) {
                error = "Invalid VPN session endpoint address"; return {};
            }
            const auto family = QHostAddress(ip).protocol() == QAbstractSocket::IPv4Protocol ? "inet" : "inet6";
            text += QString("pass out quick %1 proto tcp from any to %2 port %3 user 0 flags S/SA keep state (if-bound) label \"ocgui_ks_endpoint\"\n").arg(family, ip).arg(endpoint.port);
            for (auto port : endpoint.udpPorts) {
                if (!port) { error = "Invalid VPN session UDP port"; return {}; }
                text += QString("pass out quick %1 proto udp from any to %2 port %3 user 0 keep state (if-bound) label \"ocgui_ks_endpoint\"\n").arg(family, ip).arg(port);
            }
        }
    }
    if (!policy.interfaceName.isEmpty()) {
        for (const auto& ip : {policy.ipv4, policy.ipv6}) {
            if (ip.isEmpty())
                continue;
            const auto family = QHostAddress(ip).protocol() == QAbstractSocket::IPv4Protocol
                ? QStringLiteral("inet") : QStringLiteral("inet6");
            // No states can float from the tunnel to a physical interface.
            text += QStringLiteral("pass out quick on %1 %2 from %3 to any no state label \"ocgui_ks_tunnel_out\"\n")
                        .arg(policy.interfaceName, family, ip);
            text += QStringLiteral("pass in quick on %1 %2 from any to %3 no state label \"ocgui_ks_tunnel_in\"\n")
                        .arg(policy.interfaceName, family, ip);
        }
    }
    text += QStringLiteral("block drop quick all label \"ocgui_ks_block\"\n");
    return text;
}

QString NetworkGuard::filterRules(const QString& text)
{
    QStringList result;
    for (const auto& line : text.split('\n')) {
        const auto value = line.trimmed();
        if (value.startsWith("pass ") || value.startsWith("block "))
            result << value;
    }
    return result.join('\n');
}

bool NetworkGuard::validateEnvironment(const QString& rootRules,
    const QString& childAnchors, const QString& interfaces, QString& error)
{
    error.clear();
    bool hasAnchor = false;
    for (const auto& line : rootRules.split('\n')) {
        const auto value = line.trimmed();
        if (value.isEmpty() || value.startsWith("scrub-anchor "))
            continue;
        if (value == "anchor \"com.apple/*\" all" || value == "anchor \"com.apple/*\"") {
            hasAnchor = true;
            continue;
        }
        // Our last quick block matches every remaining packet in the standard
        // Apple anchor. Later root rules cannot override that decision. Preserve
        // those rules instead of rejecting an otherwise compatible firewall.
        if (hasAnchor) continue;
        // A non-quick filter before our hook cannot bypass our final decision.
        if ((value.startsWith("pass ") || value.startsWith("block "))
            && !QRegularExpression("\\bquick\\b").match(value).hasMatch()) continue;
        // Cisco Secure Client leaves this hook even when disconnected. Its
        // contents are separately checked by checkEnvironment(). A quick
        // root anchor is never accepted.
        if (value == "anchor \"cisco.anyconnect.vpn\" all"
            || value == "anchor \"cisco.anyconnect.vpn\"")
            continue;
        // Custom root filter rules need an operator-reviewed integration.
        error = QStringLiteral("A PF rule before the OpenConnect hook may bypass protection; inspect service diagnostics");
        return false;
    }
    if (!hasAnchor) {
        error = QStringLiteral("The active PF ruleset has no standard com.apple/* anchor");
        return false;
    }
    const auto ownName = anchor().section('/', -1);
    for (const auto& line : childAnchors.split('\n')) {
        const auto value = line.trimmed().section('/', -1);
        if (!value.isEmpty() && value != ownName && value < ownName) {
            error = QStringLiteral("Another PF anchor runs before the kill switch");
            return false;
        }
    }
    for (const auto& line : interfaces.split('\n')) {
        const auto value = line.trimmed();
        if (value.contains("skip", Qt::CaseInsensitive)
            && value.section(QRegularExpression("\\s+"), 0, 0) != "lo0") {
            error = QStringLiteral("PF is configured to skip a network interface");
            return false;
        }
    }
    return true;
}

bool NetworkGuard::checkEnvironment(QString& error)
{
    const auto root = run({"-sr"});
    const auto children = run({"-a", "com.apple", "-s", "Anchors"});
    const auto interfaces = run({"-v", "-s", "Interfaces"});
    if (root.exitCode || children.exitCode || interfaces.exitCode) {
        error = QStringLiteral("Cannot inspect PF; administrator access is required");
        return false;
    }
    if (!validateEnvironment(root.output, children.output, interfaces.output, error))
        return false;
    if (root.output.indexOf("anchor \"cisco.anyconnect.vpn\"") >= 0
        && root.output.indexOf("anchor \"cisco.anyconnect.vpn\"") < root.output.indexOf("anchor \"com.apple/*\"")) {
        const auto cisco = run({"-a", "cisco.anyconnect.vpn", "-sr"});
        const auto nested = run({"-a", "cisco.anyconnect.vpn", "-s", "Anchors"});
        // An empty Cisco hook is harmless. Reject nested or quick passing
        // rules, which could prevent evaluation of our following anchor.
        if (cisco.exitCode || nested.exitCode || !nested.output.trimmed().isEmpty()
            || QRegularExpression("(?m)^\\s*pass\\b[^\\n]*\\bquick\\b")
                   .match(cisco.output).hasMatch()) {
            error = QStringLiteral("Cisco Secure Client has active PF bypass rules. Disconnect Cisco Secure Client before using this VPN.");
            return false;
        }
    }
    return true;
}

bool NetworkGuard::readBootPolicy(const QString& path, Policy& policy, bool& enabled, QString& error)
{
    error.clear();
    if (!stateDirectory(path, error))
        return false;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 65536) {
        error = QStringLiteral("Cannot read boot protection configuration");
        return false;
    }
    QJsonParseError parseError;
    const auto object = QJsonDocument::fromJson(file.readAll(), &parseError).object();
    if (parseError.error != QJsonParseError::NoError || object.value("schema").toInt() != 1
        || !object.value("enabled").isBool()) {
        error = QStringLiteral("Invalid boot protection configuration");
        return false;
    }
    policy = {};
    policy.host = object.value("host").toString();
    const auto port = object.value("port").toInt();
    if (port < 1 || port > 65535 || policy.host.isEmpty()) {
        error = QStringLiteral("Invalid boot VPN gateway");
        return false;
    }
    policy.port = quint16(port);
    policy.udpPorts << policy.port;
    for (const auto& ip : object.value("addresses").toArray())
        policy.addresses << ip.toString();
    enabled = object.value("enabled").toBool();
    if (!enabled && policy.addresses.isEmpty())
        return true; // An OFF installation needs neither DNS nor a reachable VPN.
    return !rules(policy, error).isEmpty();
}

bool NetworkGuard::writeBootPolicy(const QString& path, const Policy& policy, bool enabled, QString& error)
{
    error.clear();
    if ((enabled || !policy.addresses.isEmpty()) && rules(policy, error).isEmpty())
        return false;
    if (policy.host.isEmpty() || policy.port == 0) {
        error = QStringLiteral("Invalid boot VPN gateway");
        return false;
    }
    if (!stateDirectory(path, error))
        return false;
    QJsonArray addresses;
    for (const auto& ip : policy.addresses)
        addresses.append(ip);
    QJsonObject object{{"schema", 1}, {"enabled", enabled}, {"host", policy.host},
        {"port", int(policy.port)}, {"addresses", addresses}};
    return savePrivateJson(path, object, error);
}

bool NetworkGuard::save(QString& error)
{
    if (!stateDirectory(m_statePath, error))
        return false;
    QJsonArray addresses;
    for (const auto& address : m_policy.addresses)
        addresses.append(address);
    QJsonArray ports;
    for (auto port : m_policy.udpPorts)
        ports.append(int(port));
    QJsonObject object{{"schema", 1}, {"armed", m_armed.load()}, {"token", m_token},
        {"statesCleared", m_statesCleared},
        {"host", m_policy.host}, {"addresses", addresses}, {"port", int(m_policy.port)},
        {"udpPorts", ports}, {"interface", m_policy.interfaceName},
        {"ipv4", m_policy.ipv4}, {"ipv6", m_policy.ipv6}, {"rules", m_expectedRules}};
    return savePrivateJson(m_statePath, object, error);
}

bool NetworkGuard::load(QString& error)
{
    if (!QFileInfo::exists(m_statePath))
        return true;
    if (!stateDirectory(m_statePath, error))
        return false;
    QFile file(m_statePath);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 65536) {
        error = QStringLiteral("Cannot read kill switch recovery state");
        return false;
    }
    QJsonParseError parseError;
    const auto document = QJsonDocument::fromJson(file.readAll(), &parseError);
    const auto object = document.object();
    if (parseError.error != QJsonParseError::NoError || object.value("schema").toInt() != 1) {
        error = QStringLiteral("Invalid kill switch recovery state");
        return false;
    }
    const bool armed = object.value("armed").toBool();
    const auto token = object.value("token").toString();
    if (!token.isEmpty() && !QRegularExpression("^[0-9]+$").match(token).hasMatch()) {
        error = QStringLiteral("Invalid PF recovery token");
        return false;
    }
    Policy policy;
    policy.host = object.value("host").toString();
    policy.port = quint16(object.value("port").toInt());
    for (const auto& value : object.value("addresses").toArray())
        policy.addresses << value.toString();
    for (const auto& value : object.value("udpPorts").toArray())
        policy.udpPorts << quint16(value.toInt());
    policy.interfaceName = object.value("interface").toString();
    policy.ipv4 = object.value("ipv4").toString();
    policy.ipv6 = object.value("ipv6").toString();
    if (armed && rules(policy, error).isEmpty())
        return false;
    // Commit only a completely validated journal. Failed restoration must not
    // leave a partial armed flag or unvalidated token in the live instance.
    m_policy = policy;
    m_armed = armed;
    m_statesCleared = object.value("statesCleared").toBool();
    m_token = token;
    m_hasTunnel = !policy.interfaceName.isEmpty();
    m_expectedRules = object.value("rules").toString();
    publishUnlocked();
    return true;
}

bool NetworkGuard::restore(QString& error)
{
    QMutexLocker lock(&m_mutex);
    auto processLock = transaction(error);
    if (!processLock)
        return false;
    if (!load(error))
        return false;
    const auto actual = run({"-a", anchor(), "-sr"});
    if (actual.exitCode) {
        error = QStringLiteral("Cannot read kill switch state; administrator access is required");
        return false;
    }
    if (!m_armed && !filterRules(actual.output).isEmpty()) {
        m_armed = true;
        publishUnlocked();
        error = QStringLiteral("Orphaned kill switch rules found. Disable the switch to recover, then reconnect");
        return false;
    }
    if (!m_armed)
        return true;
    // Never adopt a stale/reused utun interface left by another process.
    auto next = m_policy;
    next.interfaceName.clear();
    next.ipv4.clear();
    next.ipv6.clear();
    return apply(next, true, error);
}

bool NetworkGuard::restoreBootProtection(QString& error)
{
    QMutexLocker lock(&m_mutex);
    auto processLock = transaction(error);
    if (!processLock)
        return false;
    Policy policy;
    bool enabled = false;
    // Re-read intent UNDER the same interprocess lock as GUI mutations. A
    // delayed boot worker must never restore an old ON after the user chose OFF.
    if (!readBootPolicy(m_bootPath, policy, enabled, error))
        return false;
    m_requested = enabled;
    if (!enabled)
        return disableUnlocked(error);
    if (!load(error))
        return false;
    if (m_armed && verifyUnlocked(error))
        return true; // Preserve a live tunnel already established this boot.
    policy.interfaceName.clear();
    policy.ipv4.clear();
    policy.ipv6.clear();
    return apply(policy, true, error);
}

bool NetworkGuard::restoreBootProtectionForInstaller(QString& error, bool& leftOff)
{
    leftOff = false;
    {
        QMutexLocker lock(&m_mutex);
        auto processLock = transaction(error);
        if (!processLock)
            return false;
        Policy policy;
        bool enabled = false;
        if (!readBootPolicy(m_bootPath, policy, enabled, error))
            return false;
        const auto actual = run({"-a", anchor(), "-sr"});
        // An update must not be the moment the network disappears. With no
        // gateway address the block lets nothing through, the VPN included,
        // and nothing is loaded now: the user is working on an open network
        // and never asked for this. A block that is loaded stays loaded, and
        // a saved ON with addresses is restored below (fail-closed).
        if (enabled && policy.addresses.isEmpty() && !actual.exitCode && filterRules(actual.output).isEmpty()) {
            m_requested = false;
            leftOff = true;
            log(QStringLiteral("Installer: saved kill switch ON for %1 has no gateway address and is not loaded; recorded OFF").arg(policy.host));
            return disableUnlocked(error);
        }
    }
    return restoreBootProtection(error);
}

// Apple's pfctl can report an absent reference as "pf: token invalid" instead
// of exposing DIOCSTOPREF's errno. Only these known C-locale errors, or a PF
// that is confirmed disabled, count as "already released"; permissions,
// timeouts and other failures keep the token for a later attempt.
bool NetworkGuard::releaseTokenUnlocked(QString& detail)
{
    if (m_token.isEmpty()) return true;
    const auto released = run({"-X", m_token});
    bool absent = released.error.contains("DIOCSTOPREF: Invalid argument")
        || released.error.contains("DIOCSTOPREF: No such file or directory")
        || released.error.split('\n').contains("pfctl: pf: token invalid");
    if (!absent && released.error.contains("pf not enabled")) {
        const auto status = run({"-s", "info"});
        absent = !status.exitCode && status.output.contains("Status: Disabled");
    }
    if (released.exitCode && !absent) { detail = released.error.trimmed(); return false; }
    m_token.clear();
    return true;
}

bool NetworkGuard::apply(const Policy& next, bool flushStates, QString& error)
{
    Q_UNUSED(flushStates);
    const bool wasArmed = m_armed;
    const bool hadToken = !m_token.isEmpty();
    m_failedVerification = false;
    // Existing gateway states cannot prove root ownership: only those made
    // while this service already had the root-only policy verified are kept.
    // That includes a session that was running when the block was enabled;
    // it is told to reconnect instead (NetworkService).
    const bool trustedGatewayStates = m_armed && m_statesCleared
        && (m_expectedRules.contains("user = 0") || m_expectedRules.contains("user = root"));
    const auto text = rules(next, error);
    if (text.isEmpty() || !checkEnvironment(error))
        return false;
    // The saved intent as it was, in case enabling fails before the block is
    // loaded: such an attempt must not come back at the next boot or update.
    Policy bootBefore;
    bool bootEnabledBefore = false, hadBoot = false;
    if (!m_bootPath.isEmpty() && !wasArmed) {
        QString ignored;
        hadBoot = readBootPolicy(m_bootPath, bootBefore, bootEnabledBefore, ignored);
    }
    // Enabling failed and the firewall holds none of our rules: everything
    // goes back to "not enabled" together - the saved intent, this object,
    // the journal and the PF reference taken by this call. Otherwise the
    // status would say ON while the next start reads OFF and removes it.
    const auto notEnabled = [&] {
        if (wasArmed) return;
        QString ignored;
        if (!m_bootPath.isEmpty()) {
            if (hadBoot) writeBootPolicy(m_bootPath, bootBefore, bootEnabledBefore, ignored);
            else writeBootPolicy(m_bootPath, next, false, ignored);
        }
        m_armed = false;
        m_hasTunnel = false;
        m_statesCleared = false;
        m_policy = {};
        m_expectedRules.clear();
        publishUnlocked();
        if (!hadToken && !releaseTokenUnlocked(ignored))
            log(QStringLiteral("Kill switch not enabled; the PF reference is kept for a later cleanup: %1").arg(ignored));
        // A reference that could not be released stays in the journal, so OFF
        // or the next start can release it.
        if (!m_token.isEmpty()) save(ignored);
        else if (QFileInfo::exists(m_statePath)) QFile::remove(m_statePath);
        log(QStringLiteral("Kill switch not enabled, nothing was loaded: %1").arg(error));
    };
    const auto parsed = run({"-n", "-v", "-a", anchor(), "-f", "-"}, text.toUtf8());
    const auto expected = filterRules(parsed.output);
    if (parsed.exitCode || !expected.endsWith("label \"ocgui_ks_block\"")) {
        error = QStringLiteral("PF rejected the kill switch rules: %1").arg(parsed.error.trimmed());
        return false;
    }
    if (!m_bootPath.isEmpty() && !writeBootPolicy(m_bootPath, next, true, error))
        return false;
    if (m_token.isEmpty()) {
        const auto enabled = run({"-E"});
        const auto match = QRegularExpression("Token\\s*:\\s*([0-9]+)")
                               .match(enabled.output + enabled.error);
        if (enabled.exitCode || !match.hasMatch()) {
            error = QStringLiteral("Cannot acquire the PF enable reference");
            notEnabled();
            return false;
        }
        m_token = match.captured(1);
        if (!save(error)) {
            notEnabled();
            return false;
        }
    }
    // Journal the intended state BEFORE mutation, so a crash can recover it.
    m_policy = next;
    m_hasTunnel = !next.interfaceName.isEmpty();
    m_expectedRules = expected;
    m_armed = true;
    m_statesCleared = false;
    publishUnlocked();
    if (!save(error)) {
        notEnabled();
        return false;
    }
    const auto loaded = run({"-a", anchor(), "-f", "-"}, text.toUtf8());
    if (loaded.exitCode) {
        // pfctl may have been killed at its time limit after the kernel took
        // the rules. What the anchor holds decides, not the exit code.
        const auto actual = run({"-a", anchor(), "-sr"});
        const auto present = actual.exitCode ? QString() : filterRules(actual.output);
        if (actual.exitCode || present != expected) {
            error = QStringLiteral("Cannot install kill switch rules: %1").arg(loaded.error.trimmed());
            // Confirmed empty: nothing was enabled. Unreadable or something
            // else (the previous policy): the journal and the saved ON stay,
            // and the next Connect or enable loads the rules again.
            if (!actual.exitCode && present.isEmpty()) notEnabled();
            return false;
        }
        log(QStringLiteral("pfctl reported a failure but the kill switch rules are loaded: %1").arg(loaded.error.trimmed()));
    }
    // Re-evaluate existing states on EVERY policy transition, including tunnel
    // removal. Delete only disallowed tuples; never globally flush PF states.
    if (!m_statePruner(next, trustedGatewayStates, error)) {
        save(error);
        error = QStringLiteral("Cannot remove disallowed PF states; rules retained: %1").arg(error);
        return false;
    }
    m_statesCleared = true;
    if (!save(error))
        return false;
    if (verifyUnlocked(error)) return true;
    m_failedVerification = true;
    return false;
}

QString NetworkGuard::dnsBootstrapRules(const Policy& policy, const QStringList& servers, QString& error)
{
    const auto base = rules(policy, error);
    if (base.isEmpty() || servers.size() > 8) return {};
    QString temporary;
    for (const auto& server : servers) {
        QHostAddress address(server);
        if (address.isNull() || address.isMulticast()) { error = "Invalid system DNS server"; return {}; }
        const auto family = address.protocol() == QAbstractSocket::IPv4Protocol ? "inet" : "inet6";
        address.setScopeId({}); // The DNS socket retains the scoped interface.
        temporary += QString("pass out quick %1 proto udp from any to %2 port 53 user 0 keep state (if-bound) label \"ocgui_ks_dns\"\n").arg(family, address.toString());
        temporary += QString("pass out quick %1 proto tcp from any to %2 port 53 user 0 flags S/SA keep state (if-bound) label \"ocgui_ks_dns\"\n").arg(family, address.toString());
    }
    return temporary + base;
}

bool NetworkGuard::arm(const QUrl& gateway, QString& error, QString* code)
{
    QString unused;
    QString& reason = code ? *code : unused;
    if (armWithLookup(gateway, error, reason)) return true;
    // This is the user's "enable", and nothing is enabled: the caller shows
    // the switch as off. The saved intent must say the same, or an ON that
    // could not be applied earlier would come back at the next start - with
    // this gateway possibly still unresolved - after the user last saw OFF.
    QMutexLocker lock(&m_mutex);
    if (m_armed || m_bootPath.isEmpty()) return false;
    QString ignored;
    auto processLock = transaction(ignored);
    Policy saved;
    bool enabled = false;
    if (processLock && readBootPolicy(m_bootPath, saved, enabled, ignored) && enabled
        && writeBootPolicy(m_bootPath, saved, false, ignored))
        log(QStringLiteral("Kill switch not enabled: the saved ON for %1 is recorded as OFF").arg(saved.host));
    return false;
}

// Also used by Connect (prepareConnection), where a failure leaves the saved
// intent alone: nobody gave a command, and ON is still what the user wants.
bool NetworkGuard::armWithLookup(const QUrl& gateway, QString& error, QString& reason)
{
    reason.clear();
    QMutexLocker lock(&m_mutex);
    bool needLookup = false;
    const bool done = armUnlocked(gateway, nullptr, error, reason, &needLookup);
    if (!needLookup) return done;
    // Nothing is blocked yet. Resolve the name now, over the open network and
    // with no lock held: OFF, status and a running session are not delayed,
    // and a name that cannot be resolved never becomes a block without a gateway.
    const auto host = gateway.host();
    lock.unlock();
    QStringList resolved;
    QString detail;
    QElapsedTimer timer; timer.start();
    try { resolved = usableAddresses(m_systemLookup(host, detail)); }
    catch (...) { detail = QStringLiteral("the resolver failed"); }
    lock.relock();
    m_lookupDetail = detail;
    log(QStringLiteral("Gateway lookup before enabling: host=%1 addresses=%2 total=%3 ms (%4)")
        .arg(host).arg(resolved.size()).arg(timer.elapsed()).arg(detail));
    return armUnlocked(gateway, &resolved, error, reason, nullptr);
}

bool NetworkGuard::armUnlocked(const QUrl& gateway, const QStringList* resolved, QString& error, QString& code, bool* needLookup)
{
    error.clear();
    if (!m_requested) return true;
    auto processLock = transaction(error);
    if (!processLock || (!m_armed && QFile::exists(m_statePath) && !load(error))) return false;
    const bool blockOnly = gateway.isEmpty();
    if (!blockOnly && (!gateway.isValid() || gateway.scheme().compare("https", Qt::CaseInsensitive)
        || gateway.host().isEmpty() || !gateway.userInfo().isEmpty() || gateway.hasQuery()
        || gateway.hasFragment() || gateway.port(443) < 1 || gateway.port(443) > 65535)) {
        error = "Kill switch requires a valid HTTPS VPN gateway"; return false;
    }
    const auto host = blockOnly ? unconfiguredHost : gateway.host();
    const auto port = quint16(gateway.port(443));
    const bool sameGateway = m_policy.host.compare(host, Qt::CaseInsensitive) == 0 && m_policy.port == port;
    // Rules whose states were not cleaned yet are not protection: an earlier
    // failure there must be retried by this call, not only by OFF and ON.
    if (m_armed && m_statesCleared && sameGateway && (!m_policy.addresses.isEmpty() || blockOnly)) {
        // "verification": nothing was changed, the present state could not be
        // read back. The caller may let a later check that passes clear it.
        if (!verifyUnlocked(error)) { code = QStringLiteral("verification"); return false; }
        return save(error);
    }
    Policy next;
    next.host = host; next.port = port; next.udpPorts << port;
    QHostAddress literal;
    const bool numeric = !blockOnly && literal.setAddress(host);
    if (numeric) next.addresses << literal.toString();
    if (sameGateway && next.addresses.isEmpty()) next.addresses = m_policy.addresses;
    // The saved list keeps the order experience gave it (see
    // demoteGatewayAddress) across OFF and ON.
    if (next.addresses.isEmpty() && !blockOnly && !m_bootPath.isEmpty()) {
        Policy cached; bool enabled; QString ignored;
        if (readBootPolicy(m_bootPath, cached, enabled, ignored)
            && cached.host.compare(host, Qt::CaseInsensitive) == 0 && cached.port == port)
            next.addresses = cached.addresses;
    }
    // What a session resolved while the network was open is what that session
    // is connected to: better than any new answer, and it needs no query.
    const auto recent = blockOnly ? nullptr : recentUnlocked(host, port, false);
    if (recent && !numeric)
        for (const auto& address : usableAddresses(recent->addresses))
            if (!next.addresses.contains(address)) next.addresses << address;
    if (!m_tunnel.interfaceName.isEmpty()
        && configuredTunnel(m_tunnel.interfaceName, m_tunnel.ipv4, m_tunnel.ipv6, error)) {
        next.interfaceName = m_tunnel.interfaceName;
        next.ipv4 = m_tunnel.ipv4; next.ipv6 = m_tunnel.ipv6; next.udpPorts.append(m_tunnel.udpPorts);
    }
    error.clear();
    if (!m_armed) {
        // A session is running on the open network. Its peer is pinned first,
        // so the reconnect that follows the block (the session's old
        // connection has no state in the firewall) goes exactly there; a
        // redirect target that is not the profile's own host becomes an
        // endpoint of this session only.
        for (const auto& entry : m_recent) {
            if (!entry.live || !MacDnsBootstrap::usable(entry.peer) || blockOnly) continue;
            if (&entry == recent) {
                next.addresses.removeAll(entry.peer);
                next.addresses.prepend(entry.peer);
            } else if (next.sessionEndpoints.size() < 16) {
                Endpoint endpoint;
                endpoint.host = entry.host; endpoint.port = entry.port; endpoint.addresses << entry.peer;
                endpoint.udpPorts << entry.port; endpoint.udpPorts.append(m_tunnel.udpPorts);
                next.sessionEndpoints << endpoint;
            }
        }
        if (!blockOnly && !numeric && !(recent && recent->live)) {
            if (!resolved) {
                if (needLookup) *needLookup = true;
                return false; // arm() resolves without the locks and calls again
            }
            next.addresses = mergeAddresses(next.addresses, *resolved);
        }
        if (!blockOnly && next.addresses.isEmpty()) {
            // Blocking now would cut off everything, the VPN included, with
            // no way to learn the gateway address: leave the network as it is.
            error = QStringLiteral("Kill switch was not enabled: the VPN gateway name could not be resolved. %1").arg(m_lookupDetail).trimmed();
            code = QStringLiteral("gateway-unresolved-not-enabled");
            log(QStringLiteral("Kill switch not enabled: host=%1 unresolved (%2)").arg(host, m_lookupDetail));
            return false;
        }
    } else if (next.addresses.isEmpty() && resolved && !numeric && !blockOnly) {
        next.addresses = mergeAddresses({}, *resolved);
    }
    next.addresses = next.addresses.mid(0, maxPinned);
    // The block pins another gateway and nothing is known about this one. Its
    // name is asked while the present policy stays loaded: a name that gives
    // no address must not cost the addresses that work, in memory, in the
    // rules or in boot.json. The lookup runs over the old policy and what
    // follows replaces that policy as a whole, so the exceptions of the two
    // gateways are never loaded together.
    if (m_armed && !sameGateway && !blockOnly && next.addresses.isEmpty() && !m_policy.addresses.isEmpty()) {
        // States that an earlier call could not clean are retried first, with
        // the present policy: nothing is asked through an unconfirmed block.
        if (!m_statesCleared && !apply(Policy(m_policy), true, error)) {
            publishUnlocked();
            if (m_failedVerification) code = QStringLiteral("verification");
            return false;
        }
        const auto kept = m_policy.host;
        const auto found = lookupGatewayUnlocked(host, error);
        publishUnlocked();
        if (!error.isEmpty()) return false;
        if (!m_requested) return true;
        if (found.isEmpty()) {
            error = QStringLiteral("The VPN gateway name could not be resolved while the kill switch is on. %1: %2. The kill switch still pins %3.")
                .arg(host, m_lookupDetail, kept);
            code = QStringLiteral("gateway-unresolved-blocked");
            log(QStringLiteral("Gateway not changed: host=%1 unresolved (%2); %3 stays pinned (%4)")
                .arg(host, m_lookupDetail, kept).arg(m_policy.addresses.size()));
            return false;
        }
        next.addresses = found;
    }
    const bool unchanged = m_armed && m_statesCleared && sameGateway && next.addresses == m_policy.addresses
        && next.interfaceName == m_policy.interfaceName && next.udpPorts == m_policy.udpPorts
        && m_policy.sessionEndpoints.isEmpty() && next.sessionEndpoints.isEmpty();
    // Install the block before doing DNS. Changing endpoints never opens the
    // ordinary network or retains the old gateway's exception.
    bool applied;
    if (unchanged) {
        // An anchor that no longer holds these rules (a temporary DNS
        // exception left behind, rules removed by hand) is loaded again.
        m_failedVerification = false;
        applied = verifyUnlocked(error) || apply(next, true, error);
    } else {
        applied = apply(next, true, error);
    }
    publishUnlocked();
    if (!applied) {
        if (m_failedVerification) code = QStringLiteral("verification");
        return false;
    }
    if (blockOnly || !next.addresses.isEmpty()) return true;
    // The block was already active and stays: the name is asked through the
    // temporary root-only DNS exception. No answer is a state the user must
    // see, not a success: nothing, the VPN included, can pass until a later
    // Connect resolves the name.
    const auto found = lookupGatewayUnlocked(host, error);
    if (!error.isEmpty()) { publishUnlocked(); return false; }
    if (!m_requested) return true;
    if (found.isEmpty()) {
        publishUnlocked();
        error = QStringLiteral("The VPN gateway name could not be resolved while the kill switch is on. %1").arg(m_lookupDetail).trimmed();
        code = QStringLiteral("gateway-unresolved-blocked");
        return false;
    }
    next.addresses = found;
    applied = apply(next, true, error);
    publishUnlocked();
    if (!applied && m_failedVerification) code = QStringLiteral("verification");
    return applied;
}

QStringList NetworkGuard::lookupGatewayUnlocked(const QString& host, QString& error)
{
    const auto servers = m_dnsServers.isEmpty() ? MacDnsBootstrap::systemServers() : m_dnsServers;
    if (servers.isEmpty()) {
        m_lookupDetail = QStringLiteral("no DNS server is configured on this network");
        log(QStringLiteral("Gateway lookup under the block: host=%1 skipped, %2").arg(host, m_lookupDetail));
        return {};
    }
    const auto temporary = dnsBootstrapRules(m_policy, servers, error);
    if (temporary.isEmpty()) return {};
    const auto parsed = run({"-n", "-v", "-a", anchor(), "-f", "-"}, temporary.toUtf8());
    if (parsed.exitCode) { error = "PF rejected the temporary DNS bootstrap rules"; return {}; }
    const auto loaded = run({"-a", anchor(), "-f", "-"}, temporary.toUtf8());
    if (loaded.exitCode) {
        // pfctl may have been killed at its time limit after the kernel took
        // the rules: put the base rules back before giving up, or the DNS
        // exception would stay loaded.
        const auto base = rules(m_policy, error);
        run({"-a", anchor(), "-f", "-"}, base.toUtf8());
        m_statePruner(m_policy, true, error);
        error = "Cannot install temporary DNS bootstrap rules";
        return {};
    }
    QString lookupError;
    QStringList addresses;
    QElapsedTimer timer; timer.start();
    try {
        if (m_dnsLookup) {
            addresses = m_dnsLookup(host, servers, lookupError);
            m_lookupDetail = QStringLiteral("%1 DNS server%2 asked, %3").arg(servers.size())
                .arg(QLatin1String(servers.size() == 1 ? "" : "s"),
                    QLatin1String(addresses.isEmpty() ? "no address returned" : "answered"));
        } else {
            const auto result = MacDnsBootstrap::query(host, servers);
            addresses = result.addresses;
            m_lookupDetail = MacDnsBootstrap::describe(result);
        }
    } catch (...) { m_lookupDetail = QStringLiteral("the DNS lookup failed"); }
    addresses = usableAddresses(addresses);
    log(QStringLiteral("Gateway lookup under the block: host=%1 path=root-only DNS exception servers=%2 addresses=%3 %4 ms (%5)")
        .arg(host).arg(servers.size()).arg(addresses.size()).arg(timer.elapsed()).arg(m_lookupDetail));
    // Temporary DNS rules never enter the journal. Always restore the base
    // policy and prune DNS states before accepting a resolved endpoint.
    const auto base = rules(m_policy, error);
    const auto removed = run({"-a", anchor(), "-f", "-"}, base.toUtf8());
    if (removed.exitCode || !m_statePruner(m_policy, true, error)) {
        error = "Cannot confirm removal of temporary DNS bootstrap access"; return {};
    }
    if (!verifyUnlocked(error)) return {};
    return addresses;
}

void NetworkGuard::requestEnabled(bool enabled)
{
    m_requested = enabled;
}

bool NetworkGuard::isRequested() const
{
    return m_requested;
}

bool NetworkGuard::prepareConnection(const QUrl& gateway, QString& error, QString* code)
{
    QString unused;
    QString& reason = code ? *code : unused;
    reason.clear();
    bool armed;
    {
        QMutexLocker lock(&m_mutex);
        m_tunnel = {};
        for (auto& entry : m_recent) entry.live = false; // the previous session is over
        armed = m_armed;
        if (!armed && !m_requested) { error.clear(); return true; }
    }
    if (armWithLookup(gateway, error, reason)) return true;
    if (!armed) {
        // ON is saved but was never applied (PF was not ready at start, the
        // rules were rejected, ...). The network is open and the user believes
        // it is protected: no VPN and no pretending, say exactly that.
        error = QStringLiteral("Kill switch is requested but is not active: %1").arg(error);
        reason = QStringLiteral("requested-not-active");
        log(error);
    }
    return false;
}

bool NetworkGuard::refreshGatewayAddresses(const QUrl& gateway, QString& error)
{
    error.clear();
    QMutexLocker lock(&m_mutex);
    const auto host = gateway.host();
    QHostAddress literal;
    if (!m_armed || !m_requested || host.isEmpty() || literal.setAddress(host)
        || m_policy.host.compare(host, Qt::CaseInsensitive) != 0 || !m_policy.interfaceName.isEmpty())
        return false;
    auto processLock = transaction(error);
    if (!processLock) return false;
    // A failed lookup keeps the pinned addresses; only a firewall problem
    // while removing the temporary DNS access is reported.
    const auto fresh = lookupGatewayUnlocked(host, error);
    if (!error.isEmpty() || fresh.isEmpty() || !m_requested) return false;
    // Only a new address is a reason to change the pin. A shorter answer (one
    // of the two questions lost, a rotating DNS) must not shrink a working
    // pin, and the same set in another order must not undo what was learned.
    QStringList added;
    for (const auto& address : fresh) if (!m_policy.addresses.contains(address)) added << address;
    if (added.isEmpty()) return false;
    auto next = m_policy;
    next.addresses = added;
    for (const auto& address : m_policy.addresses) if (fresh.contains(address)) next.addresses << address;
    next.addresses = next.addresses.mid(0, maxPinned);
    log(QStringLiteral("Gateway addresses changed: host=%1 pinned=%2 (%3 new)").arg(host).arg(next.addresses.size()).arg(added.size()));
    const bool applied = apply(next, true, error);
    publishUnlocked();
    return applied;
}

NetworkGuard::Candidate NetworkGuard::gatewayCandidate(const QUrl& gateway) const
{
    QMutexLocker lock(&m_mutex);
    if (!m_armed || m_policy.addresses.isEmpty() || m_policy.port != gateway.port(443)
        || m_policy.host.compare(gateway.host(), Qt::CaseInsensitive) != 0)
        return {};
    return {m_policy.addresses.first(), int(m_policy.addresses.size()), m_policy.addresses};
}

// The rules list every pinned address whatever the order, so reordering needs
// no pfctl call: only the journal and the boot policy are rewritten.
bool NetworkGuard::persistOrderUnlocked(QString& error)
{
    if (!save(error)) return false;
    return m_bootPath.isEmpty() || writeBootPolicy(m_bootPath, m_policy, true, error);
}

bool NetworkGuard::demoteGatewayAddress(const QUrl& gateway, const QString& address, QString& error)
{
    error.clear();
    QMutexLocker lock(&m_mutex);
    if (!m_armed || m_policy.port != gateway.port(443) || m_policy.host.compare(gateway.host(), Qt::CaseInsensitive) != 0
        || m_policy.addresses.size() < 2 || !m_policy.addresses.contains(address) || m_policy.addresses.last() == address)
        return false;
    auto processLock = transaction(error);
    if (!processLock) return false;
    m_policy.addresses.removeAll(address);
    m_policy.addresses << address;
    log(QStringLiteral("Gateway address demoted: host=%1 address=%2 next=%3").arg(m_policy.host, address, m_policy.addresses.first()));
    return persistOrderUnlocked(error);
}

bool NetworkGuard::promoteGatewayAddress(const QUrl& gateway, const QString& address, QString& error)
{
    error.clear();
    QMutexLocker lock(&m_mutex);
    if (!m_armed || m_policy.port != gateway.port(443) || m_policy.host.compare(gateway.host(), Qt::CaseInsensitive) != 0
        || !m_policy.addresses.contains(address) || m_policy.addresses.first() == address)
        return false;
    auto processLock = transaction(error);
    if (!processLock) return false;
    m_policy.addresses.removeAll(address);
    m_policy.addresses.prepend(address);
    log(QStringLiteral("Gateway address promoted: host=%1 address=%2").arg(m_policy.host, address));
    return persistOrderUnlocked(error);
}

void NetworkGuard::noteSessionPeer(const QString& host, quint16 port, const QString& address)
{
    QMutexLocker lock(&m_mutex);
    const auto peer = QHostAddress(address).toString();
    if (host.isEmpty() || !port || !MacDnsBootstrap::usable(peer)) return;
    auto entry = recentUnlocked(host, port, true);
    entry->addresses.removeAll(peer);
    entry->addresses.prepend(peer);
    entry->peer = peer;
    entry->live = true;
    // The address that carried a whole login is the one to start with next time.
    if (m_armed && m_policy.port == port && m_policy.host.compare(host, Qt::CaseInsensitive) == 0
        && m_policy.addresses.contains(peer) && m_policy.addresses.first() != peer) {
        QString error;
        auto processLock = transaction(error);
        if (!processLock) return;
        m_policy.addresses.removeAll(peer);
        m_policy.addresses.prepend(peer);
        log(QStringLiteral("Gateway address promoted: host=%1 address=%2").arg(m_policy.host, peer));
        persistOrderUnlocked(error);
    }
}

bool NetworkGuard::armPinned(const Policy& policy, QString& error)
{
    error.clear();
    QMutexLocker lock(&m_mutex);
    if (!m_requested)
        return true;
    auto processLock = transaction(error);
    if (!processLock || (!m_armed && QFile::exists(m_statePath) && !load(error)))
        return false;
    if (m_armed) {
        if (m_policy.host != policy.host || m_policy.port != policy.port) {
            error = QStringLiteral("A different VPN gateway is already protected");
            return false;
        }
        // States that were never cleaned are retried here as well.
        if (m_statesCleared) return verifyUnlocked(error);
    }
    auto next = policy;
    next.interfaceName.clear();
    next.ipv4.clear();
    next.ipv6.clear();
    return apply(next, true, error);
}

bool NetworkGuard::attachTunnel(const QString& name, const QString& ipv4,
    const QString& ipv6, QString& error)
{
    error.clear();
    QMutexLocker lock(&m_mutex);
    m_tunnel.interfaceName = name;
    m_tunnel.ipv4 = ipv4.section('/', 0, 0);
    m_tunnel.ipv6 = ipv6.section('/', 0, 0);
    if (!m_armed || !m_requested)
        return true; // VPN setup continues when the operator turns protection off.
    auto processLock = transaction(error);
    if (!processLock || !configuredTunnel(name, m_tunnel.ipv4, m_tunnel.ipv6, error))
        return false;
    auto next = m_policy;
    next.interfaceName = m_tunnel.interfaceName;
    next.ipv4 = m_tunnel.ipv4;
    next.ipv6 = m_tunnel.ipv6;
    return apply(next, false, error);
}

bool NetworkGuard::allowDtlsPort(quint16 port, QString& error)
{
    error.clear();
    QMutexLocker lock(&m_mutex);
    if (port && !m_tunnel.udpPorts.contains(port))
        m_tunnel.udpPorts << port;
    if (!m_armed || !m_requested)
        return true;
    auto processLock = transaction(error);
    if (!processLock)
        return false;
    if (!m_armed || !port) {
        error = QStringLiteral("Invalid DTLS exception");
        return false;
    }
    bool present = m_policy.udpPorts.contains(port);
    for (const auto& endpoint : m_policy.sessionEndpoints) present &= endpoint.udpPorts.contains(port);
    if (present)
        return true;
    auto next = m_policy;
    if (!next.udpPorts.contains(port)) next.udpPorts << port;
    for (auto& endpoint : next.sessionEndpoints)
        if (!endpoint.udpPorts.contains(port)) endpoint.udpPorts << port;
    return apply(next, false, error);
}

bool NetworkGuard::lockTunnel(QString& error)
{
    error.clear();
    QMutexLocker lock(&m_mutex);
    m_tunnel = {};
    for (auto& entry : m_recent) entry.live = false; // no session owns a connection any more
    if (!m_armed)
        return true;
    auto processLock = transaction(error);
    if (!processLock)
        return false;
    if (!m_armed)
        return true;
    auto next = m_policy;
    next.sessionEndpoints.clear();
    next.interfaceName.clear();
    next.ipv4.clear();
    next.ipv6.clear();
    return apply(next, false, error);
}

bool NetworkGuard::disable(QString& error)
{
    m_requested = false;
    error.clear();
    QMutexLocker lock(&m_mutex);
    auto processLock = transaction(error);
    if (!processLock)
        return false;
    return disableUnlocked(error);
}

bool NetworkGuard::disableUnlocked(QString& error)
{
    bool corruptJournal = false;
    if (!m_armed && QFile::exists(m_statePath) && !load(error)) {
        // OFF must remain available even after an interrupted/corrupt write.
        // A failed load may have assigned only some fields. None of that
        // partial data can authorize releasing a PF enable reference.
        corruptJournal = true;
        m_token.clear();
        m_policy = {};
        error.clear();
    }
    const auto result = run({"-a", anchor(), "-f", "-"});
    const auto actual = run({"-a", anchor(), "-sr"});
    if (result.exitCode || actual.exitCode || !filterRules(actual.output).isEmpty()) {
        error = QStringLiteral("Could not remove the kill switch rules; do not assume network access is restored");
        return false;
    }
    if (!m_bootPath.isEmpty()) {
        Policy bootPolicy;
        bool enabled = false;
        if (!readBootPolicy(m_bootPath, bootPolicy, enabled, error)) {
            if (!preserveCorruptJson(m_bootPath, error))
                return false;
            // No endpoint information is required to persist an explicit OFF.
            bootPolicy = {};
            bootPolicy.host = "unconfigured.invalid";
            error.clear();
        }
        if (!writeBootPolicy(m_bootPath, bootPolicy, false, error))
            return false;
    }
    if (corruptJournal && !preserveCorruptJson(m_statePath, error))
        return false;
    m_armed = false;
    m_hasTunnel = false;
    m_statesCleared = false;
    m_expectedRules.clear();
    m_lookupDetail.clear();
    publishUnlocked();
    QString releaseError;
    if (!releaseTokenUnlocked(releaseError)) {
        // The anchor was already read back as empty above; only the PF
        // reference is left, and the journal keeps it for a retry.
        save(error);
        error = QStringLiteral("Rules removed, but the PF reference needs cleanup; retry disabling the switch: %1")
            .arg(releaseError);
        return false;
    }
    m_token.clear();
    m_policy = {};
    if (QFileInfo::exists(m_statePath) && !QFile::remove(m_statePath)) {
        error = QStringLiteral("Rules removed, but recovery state could not be deleted");
        return false;
    }
    return true;
}

bool NetworkGuard::verifyUnlocked(QString& error)
{
    error.clear();
    if (!m_armed) {
        const auto actual = run({"-a", anchor(), "-sr"});
        if (actual.exitCode || !filterRules(actual.output).isEmpty()) {
            error = "OpenConnect blocking is not confirmed OFF; inspect service diagnostics or disable explicitly";
            return false;
        }
        return true;
    }
    if (!m_policy.addresses.isEmpty()
        && !m_expectedRules.contains("user = 0") && !m_expectedRules.contains("user = root")) {
        error = "Legacy firewall policy requires the root-only gateway upgrade";
        return false;
    }
    if (!m_statesCleared) {
        error = QStringLiteral("Existing connection states were not cleared; protection cannot be confirmed");
        return false;
    }
    const auto status = run({"-s", "info"});
    const auto actual = run({"-a", anchor(), "-sr"});
    if (status.exitCode || !status.output.contains("Status: Enabled")
        || actual.exitCode || m_expectedRules.isEmpty()
        || filterRules(actual.output) != m_expectedRules || !checkEnvironment(error)) {
        if (error.isEmpty())
            error = QStringLiteral("PF protection could not be verified. Network protection is uncertain; reconnect or disable explicitly");
        return false;
    }
    return true;
}

bool NetworkGuard::verify(QString& error)
{
    QMutexLocker lock(&m_mutex);
    return verifyUnlocked(error);
}

QJsonObject NetworkGuard::diagnostics()
{
    // Read-only and available over the authenticated local socket. No journal,
    // PF enable token, profile, credentials, or environment is disclosed.
    QJsonObject report;
    const QList<QPair<QString, QStringList>> commands{
        {"rootRules", {"-sr"}}, {"childAnchors", {"-a", "com.apple", "-s", "Anchors"}},
        {"interfaces", {"-v", "-s", "Interfaces"}}};
    for (const auto& command : commands) {
        const auto result = run(command.second);
        report.insert(command.first, result.output.left(6000));
        if (result.exitCode) report.insert(command.first + "Error", result.error.left(1000));
    }
    return report;
}

bool NetworkGuard::verifySavedState(QString& error)
{
    QMutexLocker lock(&m_mutex);
    if (!load(error))
        return false;
    if (!m_armed) {
        error = QStringLiteral("No armed kill switch state was found");
        return false;
    }
    return verifyUnlocked(error);
}

bool NetworkGuard::isArmed() const
{
    return m_armed;
}

bool NetworkGuard::hasTunnel() const
{
    return m_armed && m_hasTunnel;
}

bool NetworkGuard::checkGatewayRoute(QString& error) const
{
    QMutexLocker lock(&m_mutex);
    for (const auto& ip : m_policy.addresses) {
        QProcess process;
        auto environment = QProcessEnvironment::systemEnvironment();
        environment.insert("LC_ALL", "C");
        process.setProcessEnvironment(environment);
        QStringList args{"-n", "get"};
        if (QHostAddress(ip).protocol() == QAbstractSocket::IPv6Protocol)
            args << "-inet6";
        args << ip;
        process.start("/sbin/route", args);
        if (!process.waitForStarted(2000) || !process.waitForFinished(3000)) {
            process.kill();
            process.waitForFinished(1000);
            continue;
        }
        const auto output = QString::fromUtf8(process.readAllStandardOutput());
        const auto match = QRegularExpression("(?m)^\\s*interface:\\s*(\\S+)").match(output);
        if (process.exitCode() == 0 && match.hasMatch()
            && !QRegularExpression("^(utun|tun|tap)[0-9]+$").match(match.captured(1)).hasMatch())
            return true;
    }
    error = QStringLiteral("No direct route to the VPN gateway. Disconnect other VPN clients, check Wi-Fi/Ethernet, and try Connect again. Kill switch remains enabled.");
    return false;
}

int NetworkGuard::resolvePinned(const QString& host, const QStringList& addresses,
    const char* node, const char* service, const struct addrinfo* hints,
    struct addrinfo** result)
{
    if (!result)
        return EAI_FAIL;
    *result = nullptr;
    if (!node || !service)
        return EAI_NONAME;
    const auto requested = QString::fromUtf8(node);
    QStringList selected;
    if (requested.compare(host, Qt::CaseInsensitive) == 0) {
        selected = addresses;
    } else {
        const QHostAddress numeric(requested);
        for (const auto& ip : addresses) {
            if (!numeric.isNull() && numeric == QHostAddress(ip))
                selected << ip;
        }
    }
    if (selected.isEmpty())
        return EAI_NONAME; // Never fall back to a system DNS lookup.
    bool validPort = false;
    const auto port = QString::fromUtf8(service).toUInt(&validPort);
    if (!validPort || !port || port > 65535)
        return EAI_SERVICE;
    struct addrinfo numericHints{};
    if (hints)
        numericHints = *hints;
    numericHints.ai_flags |= AI_NUMERICHOST | AI_NUMERICSERV;
    struct addrinfo** tail = result;
    int lastError = EAI_NONAME;
    for (const auto& ip : selected) {
        struct addrinfo* entry = nullptr;
        const auto bytes = ip.toUtf8();
        const int status = ::getaddrinfo(bytes.constData(), service, &numericHints, &entry);
        if (status != 0) {
            lastError = status;
            continue;
        }
        *tail = entry;
        while (*tail)
            tail = &(*tail)->ai_next;
    }
    return *result ? 0 : lastError;
}

int NetworkGuard::resolve(const char* node, const char* service,
    const struct addrinfo* hints, struct addrinfo** result)
{
    QMutexLocker lock(&m_mutex);
    if (!m_armed && !m_requested) {
        lock.unlock();
        const int status = ::getaddrinfo(node, service, hints, result);
        // Remember what an ordinary session resolved: if the block is enabled
        // while that session runs, these addresses are pinned without asking
        // DNS again (the answer could differ from where the session is).
        if (status == 0 && result && *result && node) {
            QStringList addresses;
            for (auto entry = *result; entry; entry = entry->ai_next) {
                char text[NI_MAXHOST] = {};
                if (!::getnameinfo(entry->ai_addr, entry->ai_addrlen, text, sizeof(text), nullptr, 0, NI_NUMERICHOST)
                    && MacDnsBootstrap::usable(QString::fromLatin1(text)) && !addresses.contains(QHostAddress(QString::fromLatin1(text)).toString()))
                    addresses << QHostAddress(QString::fromLatin1(text)).toString();
            }
            bool valid = false;
            const auto name = QString::fromUtf8(node);
            auto port = service ? QString::fromLatin1(service).toUShort(&valid) : quint16(443);
            if (service && QString::fromLatin1(service) == "https") port = 443;
            if (port && !addresses.isEmpty() && name.size() <= 253) {
                lock.relock();
                auto recent = recentUnlocked(name, port, true);
                recent->addresses = addresses.mid(0, maxPinned);
                // A running session stays where it is whatever DNS says now.
                if (recent->live && !recent->peer.isEmpty()) {
                    recent->addresses.removeAll(recent->peer);
                    recent->addresses.prepend(recent->peer);
                }
            }
        }
        return status;
    }
    if (result) *result = nullptr;
    if (!m_armed || !node) return EAI_FAIL;
    const auto host = QString::fromUtf8(node);
    bool valid = false;
    quint16 port = service ? QString::fromLatin1(service).toUShort(&valid) : 443;
    if (service && QString::fromLatin1(service) == "https") { port = 443; valid = true; }
    if ((service && !valid) || !port || host.size() > 253) return EAI_SERVICE;
    const auto numeric = QHostAddress(host);
    // By name the library gets ONE address, the head of the pinned list. It
    // connects to the first address that accepts TCP and never moves on after
    // a TLS failure, so the choice of the next address is made here (see
    // demoteGatewayAddress) and not left to the order DNS once returned.
    if (port == m_policy.port && host.compare(m_policy.host, Qt::CaseInsensitive) == 0)
        return resolvePinned(m_policy.host, m_policy.addresses.mid(0, 1), node, service, hints, result);
    if (port == m_policy.port && m_policy.addresses.contains(numeric.toString()))
        return resolvePinned(m_policy.host, m_policy.addresses, node, service, hints, result);
    for (const auto& endpoint : m_policy.sessionEndpoints)
        if (port == endpoint.port && (host.compare(endpoint.host, Qt::CaseInsensitive) == 0
                || endpoint.addresses.contains(numeric.toString())))
            return resolvePinned(endpoint.host, endpoint.addresses, node, service, hints, result);
    // Only libOpenConnect's resolver callback reaches this path: a negotiated
    // gateway/redirect may have a separate hostname or port. Pin it for this
    // session, keep all normal traffic blocked, and retain TLS hostname checks.
    if (!m_requested || m_policy.sessionEndpoints.size() >= 16) return EAI_NONAME;
    QString error;
    QUrl candidate; candidate.setScheme("https"); candidate.setHost(host); candidate.setPort(port);
    if (!candidate.isValid() || candidate.host().isEmpty()
        || QUrl::toAce(candidate.host()).compare(QUrl::toAce(host), Qt::CaseInsensitive)) return EAI_NONAME;
    auto processLock = transaction(error);
    if (!processLock) return EAI_FAIL;
    Endpoint endpoint; endpoint.host = host; endpoint.port = port; endpoint.udpPorts << port;
    if (!numeric.isNull()) endpoint.addresses << numeric.toString();
    else if (host.compare(m_policy.host, Qt::CaseInsensitive) == 0) endpoint.addresses = m_policy.addresses;
    else endpoint.addresses = lookupGatewayUnlocked(host, error);
    if (!error.isEmpty() || endpoint.addresses.isEmpty() || !m_requested) return EAI_NONAME;
    auto next = m_policy; next.sessionEndpoints << endpoint;
    if (!apply(next, true, error)) return EAI_FAIL;
    return resolvePinned(endpoint.host, endpoint.addresses, node, service, hints, result);
}
