// SPDX-License-Identifier: GPL-2.0-or-later
#include "NetworkGuard.h"
#include "DiskLimits.h"
#include "LocalNetwork.h"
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
#include <QMap>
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
    // A file that is damaged again and again must not fill the folder.
    Disk::keepNewest(path + ".corrupt.", Disk::damagedCopies);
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

bool usableGateway(const QUrl& gateway)
{
    return gateway.isValid() && !gateway.scheme().compare("https", Qt::CaseInsensitive)
        && !gateway.host().isEmpty() && gateway.userInfo().isEmpty() && !gateway.hasQuery()
        && !gateway.hasFragment() && gateway.port(443) >= 1 && gateway.port(443) <= 65535;
}

// --- The office: what the block lets through without the VPN ---------------

const QString invalidAccess = QStringLiteral("An office exception is not valid: %1");
const QString accessNotApplied = QStringLiteral("The office exceptions could not be applied: %1");

// An own address ("10.20.30.40") or the range it lies in ("10.20.0.0/16"),
// always written the same way. Empty when it is neither. "Everything" is not
// an address: an exception for it would fit every network there is.
QString ownNetwork(const QString& text)
{
    const auto part = text.section('/', 0, 0);
    const bool ipv4 = literalAddress(part, QAbstractSocket::IPv4Protocol);
    const QHostAddress address(part);
    // Qt reads "10.20" as 10.0.0.20: only the full form says what is meant.
    if ((!ipv4 && !literalAddress(part, QAbstractSocket::IPv6Protocol)) || (ipv4 && address.toString() != part)
        || address == QHostAddress(QHostAddress::AnyIPv4) || address == QHostAddress(QHostAddress::AnyIPv6)) return {};
    if (!text.contains('/')) return address.toString();
    const auto digits = text.section('/', 1);
    const int prefix = digits.toInt();
    if (prefix < 1 || prefix > (ipv4 ? 32 : 128) || QString::number(prefix) != digits) return {};
    return QHostAddress::parseSubnet(text).first.toString() + '/' + digits;
}

QStringList sorted(QStringList values)
{
    values.sort();
    values.removeDuplicates();
    return values;
}

// Empty, or the entry that is wrong. One bad entry refuses all of them: half
// a set would open or close something nobody decided.
QString accessProblem(const Office::Access& access)
{
    static const QRegularExpression interface(QRegularExpression::anchoredPattern("[A-Za-z0-9._-]{1,15}"));
    const auto shown = [](const QString& value) { return '"' + value.simplified().left(64) + '"'; };
    using Office::Access;
    if (access.links.size() > Access::mostLinks) return QStringLiteral("more than %1 connections").arg(int(Access::mostLinks));
    if (access.neighbours.size() > Access::mostNeighbours) return QStringLiteral("more than %1 local networks").arg(int(Access::mostNeighbours));
    if (access.checks.size() > Access::mostChecks) return QStringLiteral("more than %1 check servers").arg(int(Access::mostChecks));
    for (const auto& link : access.links) {
        if (!interface.match(link.name).hasMatch()) return shown(link.name);
        if (std::max(link.networks.size(), link.subnets.size()) > Access::mostAddresses) return QStringLiteral("more than %1 addresses on %2").arg(int(Access::mostAddresses)).arg(link.name);
        for (const auto& network : link.networks + link.subnets) if (ownNetwork(network).isEmpty()) return shown(network);
    }
    for (const auto& neighbour : access.neighbours) {
        if (!interface.match(neighbour.name).hasMatch()) return shown(neighbour.name);
        for (const auto& address : neighbour.addresses) if (ownNetwork(address).isEmpty()) return shown(address);
    }
    for (const auto& check : access.checks)
        if (!check.port || !MacDnsBootstrap::usable(check.address)) return shown(check.address);
    if (access.locals.size() > Access::mostLocals) return QStringLiteral("more than %1 networks with devices").arg(int(Access::mostLocals));
    for (const auto& local : access.locals) {
        if (!interface.match(local.name).hasMatch()) return shown(local.name);
        if (const auto why = Office::localProblem(local); !why.isEmpty()) return shown(local.subnet) + ", " + why;
    }
    return {};
}

// The devices of the networks a person has allowed. Connections have a state,
// so nothing comes in but their answers. The answer to a search cannot have
// one: it comes from another address than the question went to.
QString localRules(const Office::Access& access)
{
    QStringList networks;
    for (const auto& local : access.localsInUse()) {
        QString text;
        const auto rule = [&](const QString& what, const QString& rest) {
            text += QStringLiteral("%1 quick on \"%2\" inet %3 label \"ocgui_ks_local\"\n").arg(what, local.name, rest);
        };
        for (const auto way : {"out", "in"})
            rule(QStringLiteral("block drop ") + way, QLatin1String(way) == QLatin1String("out") ? "from any to " + local.router : "from " + local.router + " to any");
        for (const auto port : Office::closedLocalPorts)
            for (const auto protocol : {"tcp", "udp"})
                rule("block drop out", QStringLiteral("proto %1 from any to %2 port %3").arg(protocol, local.subnet).arg(port));
        const auto there = QStringLiteral("from %1 to %2 ").arg(local.own, local.subnet);
        rule("pass out", "proto tcp " + there + "flags S/SA keep state (if-bound)");
        rule("pass out", "proto udp " + there + "keep state (if-bound)");
        rule("pass out", "proto icmp " + there + "icmp-type echoreq keep state (if-bound)");
        for (const auto& search : Office::discoveries) {
            rule("pass out", QStringLiteral("proto udp from %1 to %2 port %3 no state").arg(local.own, search.group).arg(search.port));
            const auto answer = QStringLiteral("proto udp from %1 port %2 to %3 port %4 no state").arg(local.subnet).arg(search.port);
            rule("pass in", answer.arg(local.own, QStringLiteral("%1:65535").arg(Office::firstOwnPort)));
            if (search.port != Office::mdnsPort) continue;
            for (const auto& to : {local.own, QString::fromLatin1(search.group)}) rule("pass in", answer.arg(to).arg(search.port));
        }
        networks << text;
    }
    return sorted(networks).join(QString());
}

// For the runtime journal: what the rules and the states are judged by.
QJsonObject accessToJson(const Office::Access& access)
{
    QJsonArray links, neighbours, checks;
    for (const auto& link : access.links)
        links.append(QJsonObject{{"name", link.name}, {"id", QString::number(link.id)}, {"lasting", link.lasting},
            {"networks", QJsonArray::fromStringList(link.networks)}, {"subnets", QJsonArray::fromStringList(link.subnets)}});
    for (const auto& neighbour : access.neighbours)
        neighbours.append(QJsonObject{{"name", neighbour.name}, {"addresses", QJsonArray::fromStringList(neighbour.addresses)}});
    for (const auto& check : access.checks)
        checks.append(QJsonObject{{"address", check.address}, {"port", int(check.port)}});
    QJsonObject object{{"links", links}, {"neighbours", neighbours}, {"checks", checks}};
    if (access.locals.isEmpty()) return object;
    QJsonArray locals;
    for (const auto& local : access.locals)
        locals.append(QJsonObject{{"name", local.name}, {"id", QString::number(local.id)}, {"own", local.own},
            {"subnet", local.subnet}, {"router", local.router}});
    object.insert("locals", locals);
    return object;
}

Office::Access accessFromJson(const QJsonObject& object)
{
    const auto texts = [](const QJsonValue& value) {
        QStringList result;
        for (const auto& entry : value.toArray()) result << entry.toString();
        return result;
    };
    Office::Access access;
    for (const auto& value : object.value("links").toArray()) {
        const auto entry = value.toObject();
        Office::Opening link;
        link.name = entry.value("name").toString(); link.id = entry.value("id").toString().toULongLong();
        link.networks = texts(entry.value("networks")); link.subnets = texts(entry.value("subnets"));
        link.lasting = entry.value("lasting").toBool();
        access.links << link;
    }
    for (const auto& value : object.value("neighbours").toArray()) {
        const auto entry = value.toObject();
        Office::Link neighbour;
        neighbour.kind = Office::Link::Kind::Neighbour;
        neighbour.name = entry.value("name").toString(); neighbour.addresses = texts(entry.value("addresses"));
        access.neighbours << neighbour;
    }
    for (const auto& value : object.value("checks").toArray()) {
        const auto entry = value.toObject();
        access.checks << Office::CheckServer{entry.value("address").toString(), quint16(entry.value("port").toInt())};
    }
    for (const auto& value : object.value("locals").toArray()) {
        const auto entry = value.toObject();
        access.locals << Office::LocalNetwork{entry.value("name").toString(), entry.value("id").toString().toULongLong(),
            entry.value("own").toString(), entry.value("subnet").toString(), entry.value("router").toString()};
    }
    return access;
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
        next.port = m_policy.port;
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
    const auto problem = accessProblem(policy.access);
    if (!problem.isEmpty()) { error = invalidAccess.arg(problem); return {}; }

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
        if (policy.ike && family == QLatin1String("inet"))
            for (const int port : {500, 4500})
                text += QStringLiteral("pass out quick inet proto udp from any to %1 port %2 user 0 keep state (if-bound) label \"ocgui_ks_ike\"\n").arg(ip).arg(port);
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
    return text + officeRules(policy.access);
}

// What is open besides the VPN, and the block itself. Without exceptions this
// is the one line it always was.
//
// The rules for the office are not "quick". They mark a packet, and the block
// drops what carries no mark: so a marked packet goes on to Apple's anchors
// behind this one (application firewall, AirDrop, Internet Sharing), which a
// quick rule would switch off. Without "tagged" the same is built from quick
// rules and the old last line, should the marks ever fail in practice.
//
// What this relies on in the kernel (xnu, bsd/net/pf.c):
// - pf_test_rule(): of all matching rules with a tag the last one counts, and
//   "! tagged" further down sees it at once. Every rule has a label, because
//   pfctl reorders and merges the ones without.
// - The mark stays on a packet that is passed on. What a virtual machine
//   sends is marked on its bridge and comes by again on the way out; the
//   first line takes the mark off, so each connection gives its own or none.
// - pf_test_fragment(): the pieces of a large datagram are tested one by one,
//   and there a rule cannot give a tag. An incoming rule therefore has a twin
//   for fragments that decides itself. What is sent is tested before it is
//   split (ip_output.c, ip6_output.c).
// - pf_test(): packets with IP options, IGMP for one, need "allow-opts", or
//   switches stop delivering multicast to this computer.
// - "no state": an exception that is taken away ends with its rule.
QString NetworkGuard::officeRules(const Office::Access& access, bool tagged)
{
    QStringList checks;
    for (const auto& check : access.checks) {
        const QHostAddress address(check.address);
        checks << QStringLiteral("pass out quick %1 proto tcp from any to %2 port %3 user 0 flags S/SA keep state (if-bound) label \"ocgui_ks_check\"\n")
                      .arg(address.protocol() == QAbstractSocket::IPv4Protocol ? "inet" : "inet6", address.toString()).arg(check.port);
    }
    QString text = sorted(checks).join(QString()) + localRules(access);
    const auto blockAll = QStringLiteral("block drop quick all label \"ocgui_ks_block\"\n");
    // Nothing leaves through a neighbour without a connection that is open.
    if (access.links.isEmpty()) return text + blockAll;

    const auto pass = [&](const QString& direction, const QString& interface, const QString& what) {
        text += QStringLiteral("pass%1%2 on \"%3\" %4 no state allow-opts label \"ocgui_ks_office\"%5\n")
                    .arg(direction, tagged ? "" : " quick", interface, what, tagged ? " tag OCGUI_OFFICE" : "");
        if (tagged && direction != " out")
            text += QStringLiteral("pass%1 quick on \"%2\" %3 fragment no state allow-opts label \"ocgui_ks_office\"\n")
                        .arg(direction, interface, what);
    };
    if (tagged) text += QStringLiteral("pass all no state label \"ocgui_ks_office\" tag OCGUI_NONE\n");

    // PF knows a connection by its name. Merged and sorted, so that the same
    // exceptions in another order are the same text and nothing is loaded.
    struct Open { QStringList own, own6, broadcasts; };
    QMap<QString, Open> connections;
    for (const auto& link : access.links) {
        auto& open = connections[link.name];
        for (const auto& entry : link.networks) {
            const auto network = ownNetwork(entry);
            (network.contains(':') ? open.own6 : open.own) << network;
        }
        for (const auto& entry : link.subnets) {
            const auto subnet = QHostAddress::parseSubnet(entry);
            if (subnet.first.protocol() == QAbstractSocket::IPv4Protocol && subnet.second < 31)
                open.broadcasts << QHostAddress(subnet.first.toIPv4Address() | 0xffffffffu >> subnet.second).toString();
        }
    }
    for (auto open = connections.cbegin(); open != connections.cend(); ++open) {
        const auto& name = open.key();
        if (!open->own.isEmpty()) {
            for (const auto& own : sorted(open->own)) pass(" out", name, "inet from " + own + " to any");
            for (const auto& to : sorted(open->own + open->broadcasts + QStringList{"255.255.255.255", "224.0.0.0/4"}))
                pass(" in", name, "inet from any to " + to);
        }
        if (!open->own6.isEmpty()) {
            for (const auto& own : sorted(open->own6 + QStringList{"fe80::/10"})) pass(" out", name, "inet6 from " + own + " to any");
            for (const auto& to : sorted(open->own6 + QStringList{"fe80::/10", "ff02::/16"}))
                pass(" in", name, "inet6 from any to " + to);
        }
    }
    QStringList neighbours;
    for (const auto& neighbour : access.neighbours) neighbours << neighbour.name;
    for (const auto& name : sorted(neighbours)) pass({}, name, "all");
    return text + (tagged ? QStringLiteral("block drop quick all ! tagged OCGUI_OFFICE label \"ocgui_ks_block\"\n") : blockAll);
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
    if (m_policy.access != Office::Access()) object.insert("access", accessToJson(m_policy.access));
    if (m_policy.ike) object.insert("ike", true);
    return savePrivateJson(m_statePath, object, error);
}

bool NetworkGuard::load(QString& error)
{
    if (!QFileInfo::exists(m_statePath))
        return true;
    if (!stateDirectory(m_statePath, error))
        return false;
    QFile file(m_statePath);
    // The largest set of office exceptions makes about 160 KB of rules.
    if (!file.open(QIODevice::ReadOnly) || file.size() > 1024 * 1024) {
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
    policy.access = accessFromJson(object.value("access").toObject()); // absent in 1.4.x: none
    policy.ike = object.value("ike").toBool();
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
    if (m_armed && verifyUnlocked(error)) {
        if (m_adoptAccess) wantUnlocked(m_policy.access);
        if (sameAccessUnlocked()) {
            m_policy.access = m_access;
            return true; // Preserve a live tunnel already established this boot.
        }
        // The block is intact, but it lets something else through than is
        // wanted now.
        policy = m_policy;
    } else {
        policy.interfaceName.clear();
        policy.ipv4.clear();
        policy.ipv6.clear();
    }
    const bool leftOver = m_armed && !m_adoptAccess && !sameAccessUnlocked();
    if (apply(policy, true, error))
        return true;
    // What stops it (foreign rules, an intent that cannot be saved) leaves the
    // rules of the run before in place. That is right for the block, but not
    // for the exceptions in it: nobody wants them any more.
    QString ignored;
    if (leftOver)
        install(policy, true, ignored);
    return false;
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
    // In the office an update is not felt either: exceptions that are loaded
    // and intact stay until the service starts and says what is open now.
    m_adoptAccess = true;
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
    return install(next, false, error);
}

bool NetworkGuard::install(Policy next, bool mustLoad, QString& error)
{
    next.access = m_access;
    // A journal that cannot be written (a full disk) ends an ordinary change.
    // It must not keep open what has to be closed, nor closed what is an
    // office: without it the next start loads its rules anew, that is all.
    const auto journal = [&] {
        if (save(error)) return true;
        if (mustLoad) log(QStringLiteral("Kill switch goes on without its journal: %1").arg(error));
        return mustLoad;
    };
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
    if (text.isEmpty())
        return false;
    // Half a block is better than none, and an office that is open stays open:
    // foreign rules that could weaken the block are for verify() to name then.
    if (!mustLoad && !checkEnvironment(error))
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
        if (!m_bootPath.isEmpty() && !mustLoad) {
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
    // As pfctl prints it, "! tagged" stands behind the label.
    if (parsed.exitCode || !(expected.endsWith("label \"ocgui_ks_block\"")
            || (!next.access.links.isEmpty() && expected.endsWith("label \"ocgui_ks_block\" ! tagged OCGUI_OFFICE")))) {
        error = QStringLiteral("PF rejected the kill switch rules: %1").arg(parsed.error.trimmed());
        return false;
    }
    if (!mustLoad && !m_bootPath.isEmpty() && !writeBootPolicy(m_bootPath, next, true, error))
        return false;
    // Somebody switched PF off as a whole (pfctl -d). The reference is gone
    // with it, and rules in a firewall that is off close nothing.
    if (mustLoad && !m_token.isEmpty() && run({"-s", "info"}).output.contains("Status: Disabled"))
        m_token.clear();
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
        if (!journal()) {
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
    if (!journal()) {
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
    if (!journal())
        return false;
    if (mustLoad ? !loadedUnlocked(error) : !verifyUnlocked(error)) {
        m_failedVerification = true;
        return false;
    }
    error.clear();
    return true;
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

// A policy for this gateway from what is known already; nobody is asked. A
// tunnel that is up stays usable.
NetworkGuard::Policy NetworkGuard::knownPolicyUnlocked(const QString& host, quint16 port)
{
    const bool blockOnly = host == unconfiguredHost;
    Policy next;
    next.host = host; next.port = port; next.udpPorts << port;
    QHostAddress literal;
    const bool numeric = !blockOnly && literal.setAddress(host);
    if (numeric) next.addresses << literal.toString();
    if (m_policy.host.compare(host, Qt::CaseInsensitive) == 0 && m_policy.port == port && next.addresses.isEmpty())
        next.addresses = m_policy.addresses;
    QString ignored;
    // The saved list keeps the order experience gave it (see
    // demoteGatewayAddress) across OFF and ON.
    if (next.addresses.isEmpty() && !blockOnly && !m_bootPath.isEmpty()) {
        Policy cached; bool enabled;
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
        && configuredTunnel(m_tunnel.interfaceName, m_tunnel.ipv4, m_tunnel.ipv6, ignored)) {
        next.interfaceName = m_tunnel.interfaceName;
        next.ipv4 = m_tunnel.ipv4; next.ipv6 = m_tunnel.ipv6; next.udpPorts.append(m_tunnel.udpPorts);
    }
    next.ike = m_tunnel.ike;
    return next;
}

// A session is running. Its peer is pinned first, so the reconnect that
// follows the block (the session's old connection has no state in the
// firewall) goes exactly there; a redirect target that is not the profile's
// own host becomes an endpoint of this session only.
void NetworkGuard::keepSessionUnlocked(Policy& next) const
{
    for (const auto& entry : m_recent) {
        if (!entry.live || !MacDnsBootstrap::usable(entry.peer)) continue;
        if (entry.port == next.port && entry.host.compare(next.host, Qt::CaseInsensitive) == 0) {
            next.addresses.removeAll(entry.peer);
            next.addresses.prepend(entry.peer);
        } else if (next.sessionEndpoints.size() < 16
            && std::none_of(next.sessionEndpoints.cbegin(), next.sessionEndpoints.cend(), [&](const Endpoint& known) {
                   return known.port == entry.port && known.addresses.contains(entry.peer)
                       && !known.host.compare(entry.host, Qt::CaseInsensitive);
               })) {
            Endpoint endpoint;
            endpoint.host = entry.host; endpoint.port = entry.port; endpoint.addresses << entry.peer;
            endpoint.udpPorts << entry.port; endpoint.udpPorts.append(m_tunnel.udpPorts);
            next.sessionEndpoints << endpoint;
        }
    }
}

bool NetworkGuard::armUnlocked(const QUrl& gateway, const QStringList* resolved, QString& error, QString& code, bool* needLookup)
{
    error.clear();
    if (!m_requested) return true;
    auto processLock = transaction(error);
    if (!processLock || (!m_armed && QFile::exists(m_statePath) && !load(error))) return false;
    const bool blockOnly = gateway.isEmpty();
    if (!blockOnly && !usableGateway(gateway)) {
        error = "Kill switch requires a valid HTTPS VPN gateway"; return false;
    }
    const auto host = blockOnly ? unconfiguredHost : gateway.host();
    const auto port = quint16(gateway.port(443));
    const bool sameGateway = m_policy.host.compare(host, Qt::CaseInsensitive) == 0 && m_policy.port == port;
    // Rules whose states were not cleaned yet are not protection: an earlier
    // failure there must be retried by this call, not only by OFF and ON.
    if (m_armed && m_statesCleared && sameGateway && sameAccessUnlocked()
        && (!m_policy.addresses.isEmpty() || blockOnly)) {
        // "verification": nothing was changed, the present state could not be
        // read back. The caller may let a later check that passes clear it.
        if (!verifyUnlocked(error)) { code = QStringLiteral("verification"); return false; }
        return save(error);
    }
    auto next = knownPolicyUnlocked(host, port);
    const bool numeric = !blockOnly && QHostAddress().setAddress(host);
    if (!m_armed) {
        if (!blockOnly) keepSessionUnlocked(next);
        const auto recent = blockOnly ? nullptr : recentUnlocked(host, port, false);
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
        && next.interfaceName == m_policy.interfaceName && next.udpPorts == m_policy.udpPorts && next.ike == m_policy.ike
        && m_policy.sessionEndpoints.isEmpty() && next.sessionEndpoints.isEmpty() && sameAccessUnlocked();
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
    // In the office the name may lead to an inner address. It is of use there,
    // but must not cost the one that is needed outside (see rememberGateway()).
    const bool inner = !m_policy.access.links.isEmpty()
        && std::all_of(added.cbegin(), added.cend(), [](const QString& address) { return QHostAddress(address).isPrivateUse(); });
    for (const auto& address : m_policy.addresses)
        if (fresh.contains(address) || (inner && !QHostAddress(address).isPrivateUse())) next.addresses << address;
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
        if (m_statesCleared && sameAccessUnlocked()) return verifyUnlocked(error);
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

bool NetworkGuard::allowIke(QString& error, bool on)
{
    error.clear();
    QMutexLocker lock(&m_mutex);
    m_tunnel.ike = on;
    if (!m_armed || !m_requested || m_policy.ike == on)
        return true;
    const auto processLock = transaction(error);
    if (!processLock)
        return false;
    auto next = m_policy;
    next.ike = on;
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
    next.ike = false;
    return apply(next, false, error);
}

bool NetworkGuard::disable(QString& error)
{
    m_requested = false;
    error.clear();
    QMutexLocker lock(&m_mutex);
    const auto processLock = transaction(error);
    if (lockedElsewhere(processLock))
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
    // The network is open now. That nothing can be written (a full disk) does
    // not end this halfway: what is not saved as OFF is said at the end.
    QString unsaved;
    if (!m_bootPath.isEmpty()) {
        Policy bootPolicy;
        bool enabled = true;
        if (!readBootPolicy(m_bootPath, bootPolicy, enabled, error)) {
            if (!preserveCorruptJson(m_bootPath, error))
                return false;
            // No endpoint information is required to persist an explicit OFF.
            bootPolicy = {};
            bootPolicy.host = "unconfigured.invalid";
            enabled = true;
            error.clear();
        }
        if (!writeBootPolicy(m_bootPath, bootPolicy, false, unsaved) && !enabled)
            unsaved.clear(); // it says OFF already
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
    if (QFileInfo::exists(m_statePath) && !QFile::remove(m_statePath) && unsaved.isEmpty())
        unsaved = QStringLiteral("Rules removed, but recovery state could not be deleted");
    error = unsaved;
    return unsaved.isEmpty();
}

bool NetworkGuard::lookUp(const QString& host, QStringList& addresses, QString& error)
{
    addresses.clear();
    error.clear();
    QMutexLocker lock(&m_mutex);
    if (!m_armed || !m_requested) return true;
    QString busy;
    const auto processLock = transaction(busy);
    if (!processLock) return true;
    // That detail is about the gateway, and the status shows it.
    const auto detail = m_lookupDetail;
    addresses = lookupGatewayUnlocked(host, error);
    m_lookupDetail = detail;
    return error.isEmpty();
}

// The rules as they were loaded, in a firewall that is on, and no connection
// left over from before them.
bool NetworkGuard::loadedUnlocked(QString& error)
{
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
        || filterRules(actual.output) != m_expectedRules) {
        error = QStringLiteral("PF protection could not be verified. Network protection is uncertain; reconnect or disable explicitly");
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
    return loadedUnlocked(error) && checkEnvironment(error);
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

// --- Blocking outside the office -------------------------------------------

bool NetworkGuard::sameAccessUnlocked() const
{
    return officeRules(m_policy.access) == officeRules(m_access);
}

// Two processes never load rules at the same time. But a lock that cannot
// even be made (a full disk) is not held by anybody, and nothing that has to
// be closed waits for free space.
bool NetworkGuard::lockedElsewhere(const std::unique_ptr<QLockFile>& lock) const
{
    return !lock && QFileInfo::exists(m_statePath + ".lock");
}

bool NetworkGuard::setAccess(const Office::Access& access, QString& error)
{
    error.clear();
    const auto problem = accessProblem(access);
    if (!problem.isEmpty()) { error = invalidAccess.arg(problem); return false; }
    QMutexLocker lock(&m_mutex);
    wantUnlocked(access);
    if (!m_armed) return true;
    if (m_statesCleared && sameAccessUnlocked()) {
        m_policy.access = m_access; // what is not in the rules, for the states
        return true;
    }
    // One pfctl call replaces everything at once: the block is never away, and
    // nothing passes that neither the old nor the new exceptions allow. The
    // connections of an office that stays open need no states for that.
    const auto processLock = transaction(error);
    if (!lockedElsewhere(processLock) && install(m_policy, true, error)) return true;
    error = accessNotApplied.arg(error);
    return false;
}

// Like the status it is asked by the thread that talks to the window, which
// must not wait for pfctl or a name server.
Office::Access NetworkGuard::access() const
{
    QMutexLocker lock(&m_statusMutex);
    return m_access;
}

void NetworkGuard::wantUnlocked(const Office::Access& access)
{
    QMutexLocker lock(&m_statusMutex);
    m_access = access;
}

// This is the fuse: it runs when the computer is already on a foreign network.
// So nothing here waits for a name server, and nothing that is missing, damaged
// or cannot be written keeps the network open.
bool NetworkGuard::blockNow(const QUrl& gateway, QString& error)
{
    error.clear();
    m_requested = true;
    QMutexLocker lock(&m_mutex);
    if (!m_requested) return true; // OFF was chosen while this call waited
    QString ignored;
    const auto processLock = transaction(error);
    const bool busy = lockedElsewhere(processLock);
    if (!m_armed && !busy && !load(ignored)) preserveCorruptJson(m_statePath, ignored);
    Policy wanted;
    bool enabled = false;
    if (!m_bootPath.isEmpty() && !readBootPolicy(m_bootPath, wanted, enabled, ignored)) {
        if (!busy) preserveCorruptJson(m_bootPath, ignored);
        wanted = {};
    }
    if (!m_policy.host.isEmpty()) wanted = m_policy;
    if (usableGateway(gateway)) {
        wanted.host = gateway.host();
        wanted.port = quint16(gateway.port(443));
    } else if (wanted.host.isEmpty()) {
        wanted.host = unconfiguredHost;
    }

    auto next = knownPolicyUnlocked(wanted.host, wanted.port);
    const bool sameGateway = m_policy.port == wanted.port && !m_policy.host.compare(wanted.host, Qt::CaseInsensitive);
    // Another gateway without an address would only cost the VPN the addresses
    // that work. Closed is closed: the present block stays.
    if (m_armed && !m_policy.addresses.isEmpty() && (sameGateway || next.addresses.isEmpty())) next = m_policy;
    else keepSessionUnlocked(next);
    next.addresses = next.addresses.mid(0, maxPinned);
    next.access = m_access;
    // First the intent: whatever stops the rest, the next start closes as well.
    // Where nothing can be written an older ON does the same.
    QString unsaved;
    if (!m_bootPath.isEmpty() && !writeBootPolicy(m_bootPath, next, true, unsaved)
        && readBootPolicy(m_bootPath, wanted, enabled, ignored) && enabled) unsaved.clear();
    if (busy) return false; // the caller tries again
    if (m_armed && next.host == m_policy.host && next.port == m_policy.port
        && rules(next, ignored) == rules(m_policy, ignored) && loadedUnlocked(ignored)) {
        save(ignored);
        error = unsaved;
        return unsaved.isEmpty();
    }
    if (!m_armed) m_lookupDetail.clear();
    const bool closed = install(next, true, error);
    if (closed) error = unsaved;
    log(QStringLiteral("Kill switch closed without a lookup: gateway=%1 pinned=%2 connections=%3 armed=%4 %5")
        .arg(next.host).arg(next.addresses.size()).arg(next.access.links.size()).arg(isArmed()).arg(error).trimmed());
    return closed && unsaved.isEmpty();
}

bool NetworkGuard::rememberGateway(const QUrl& gateway, QString& error)
{
    error.clear();
    if (gateway.isEmpty()) return true;
    if (!usableGateway(gateway)) { error = "Kill switch requires a valid HTTPS VPN gateway"; return false; }
    const auto host = gateway.host();
    const auto port = quint16(gateway.port(443));
    // A block that is wanted and could not be loaded leaves the network open
    // by accident. What answers there is not to be remembered.
    const auto open = [this] { return m_armed ? !m_policy.access.links.isEmpty() : !m_requested; };
    QMutexLocker lock(&m_mutex);
    if (!open()) return true;
    QStringList fresh;
    QHostAddress literal;
    if (literal.setAddress(host)) {
        fresh << literal.toString();
    } else {
        lock.unlock();
        QStringList found;
        QString detail;
        QElapsedTimer timer; timer.start();
        try { found = usableAddresses(m_systemLookup(host, detail)); }
        catch (...) { detail = QStringLiteral("the resolver failed"); }
        lock.relock();
        // Inside, a company may give its gateway an inner address. It is of no
        // use outside and would replace the one that is.
        for (const auto& address : found) if (!QHostAddress(address).isPrivateUse()) fresh << address;
        log(QStringLiteral("Gateway lookup in the office: host=%1 addresses=%2 of %3, %4 ms (%5)")
            .arg(host).arg(fresh.size()).arg(found.size()).arg(timer.elapsed()).arg(detail));
        // Closed meanwhile: the answer may come from outside already.
        if (fresh.isEmpty() || !open()) return true;
    }
    const auto processLock = transaction(error);
    if (!processLock) return false;
    const auto isFor = [&](const Policy& policy) {
        return policy.port == port && !policy.host.compare(host, Qt::CaseInsensitive);
    };
    // As in refreshGatewayAddresses(): only a new address is a reason to
    // change anything, a shorter answer is not.
    const auto complete = [&](const Policy& policy) {
        return isFor(policy) && std::all_of(fresh.cbegin(), fresh.cend(),
            [&](const QString& address) { return policy.addresses.contains(address); });
    };
    const auto renewed = [&](Policy policy) {
        policy.addresses = mergeAddresses(policy.addresses, fresh);
        keepSessionUnlocked(policy); // what a session uses stays, and stays first
        policy.addresses = policy.addresses.mid(0, maxPinned);
        return policy;
    };
    if (m_armed)
        return complete(m_policy)
            || apply(renewed(isFor(m_policy) ? m_policy : knownPolicyUnlocked(host, port)), true, error);
    if (m_bootPath.isEmpty()) return true;
    Policy saved;
    bool enabled = false;
    if (QFileInfo::exists(m_bootPath) && !readBootPolicy(m_bootPath, saved, enabled, error)) return false;
    if (!isFor(saved)) { saved = {}; saved.host = host; saved.port = port; }
    return complete(saved) || writeBootPolicy(m_bootPath, renewed(saved), enabled, error);
}
