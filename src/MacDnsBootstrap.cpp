// SPDX-License-Identifier: GPL-2.0-or-later
#include "MacDnsBootstrap.h"
#include "WindowsDnsBootstrap.h"
#include <QElapsedTimer>
#include <QHostAddress>
#include <QProcess>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QUrl>
#include <QtEndian>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>
#ifdef Q_OS_MACOS
#include <dns_sd.h>
#endif

namespace {
constexpr int maxServers = 8;
// Questions are repeated to servers that stayed silent: UDP may lose either
// direction, and a resolver that was just reconfigured may miss the first one.
constexpr int resendAtMs[] = {0, 700, 1500};
// Once an address is known, other servers get this long to add theirs before
// the lookup returns. A server that knows no address for the name (a home
// router asked about a company name) leaves the others a little longer.
constexpr int graceMs = 250;
constexpr int negativeGraceMs = 600;
// ...and never less than this from the start: the first repeat of the
// questions (0.7 s) must have had time to be answered. One fast "no" must not
// outrun a server that knows the name and lost the first datagram.
constexpr int negativeFloorMs = 1200;

QByteArray question(const QString& host, quint16 type, quint16 id)
{
    const auto ascii = QUrl::toAce(host);
    if (ascii.isEmpty() || ascii.size() > 253) return {};
    QByteArray data(12, '\0');
    qToBigEndian<quint16>(id, data.data());
    qToBigEndian<quint16>(0x0100, data.data() + 2); // recursion desired
    qToBigEndian<quint16>(1, data.data() + 4);
    for (const auto& label : ascii.split('.')) {
        if (label.isEmpty() || label.size() > 63) return {};
        data += char(label.size());
        data += label;
    }
    data += '\0';
    char tail[4];
    qToBigEndian<quint16>(type, tail);
    qToBigEndian<quint16>(1, tail + 2);
    data.append(tail, 4);
    return data;
}

// The reply must repeat our transaction id and our question; anything else is
// not an answer to this query, whoever sent it. Of the replies that are ours
// only "here it is" and "there is none" (NOERROR, NXDOMAIN) settle the
// question. SERVFAIL, REFUSED and the like say the server could not answer
// now: the question stays open and is asked again with the next round.
enum class Reply { NotOurs, Final, Failure };
Reply classify(const QByteArray& reply, const QByteArray& sent)
{
    if (reply.size() < sent.size() || sent.size() < 17) return Reply::NotOurs;
    const auto flags = qFromBigEndian<quint16>(reply.constData() + 2);
    if (reply.left(2) != sent.left(2) || !(flags & 0x8000) || (flags & 0x7800)
        || qFromBigEndian<quint16>(reply.constData() + 4) != 1
        || reply.mid(12, sent.size() - 12).toLower() != sent.mid(12).toLower()) return Reply::NotOurs;
    const int code = flags & 0x000f;
    return code == 0 || code == 3 ? Reply::Final : Reply::Failure;
}

bool socketAddress(const MacDnsBootstrap::Endpoint& endpoint, sockaddr_storage& storage, socklen_t& length)
{
    std::memset(&storage, 0, sizeof(storage));
    const auto text = endpoint.address.section('%', 0, 0).toLatin1();
    const auto scope = endpoint.address.section('%', 1).toLatin1();
    if (!endpoint.port) return false;
    auto v4 = reinterpret_cast<sockaddr_in*>(&storage);
    auto v6 = reinterpret_cast<sockaddr_in6*>(&storage);
    if (scope.isEmpty() && ::inet_pton(AF_INET, text.constData(), &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET; v4->sin_len = sizeof(sockaddr_in); v4->sin_port = htons(endpoint.port);
        length = sizeof(sockaddr_in);
        return true;
    }
    if (::inet_pton(AF_INET6, text.constData(), &v6->sin6_addr) != 1) return false;
    v6->sin6_family = AF_INET6; v6->sin6_len = sizeof(sockaddr_in6); v6->sin6_port = htons(endpoint.port);
    if (!scope.isEmpty()) {
        // scutil prints the interface name; a number is accepted as well.
        bool numeric = false;
        const auto index = scope.toUInt(&numeric);
        v6->sin6_scope_id = numeric ? index : ::if_nametoindex(scope.constData());
        if (!v6->sin6_scope_id) return false;
    }
    length = sizeof(sockaddr_in6);
    return true;
}

bool sameSource(const sockaddr_storage& from, const sockaddr_storage& server)
{
    if (from.ss_family != server.ss_family) return false;
    if (from.ss_family == AF_INET) {
        const auto a = reinterpret_cast<const sockaddr_in*>(&from), b = reinterpret_cast<const sockaddr_in*>(&server);
        return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
    }
    const auto a = reinterpret_cast<const sockaddr_in6*>(&from), b = reinterpret_cast<const sockaddr_in6*>(&server);
    return a->sin6_port == b->sin6_port && !std::memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(in6_addr));
}

struct Server {
    sockaddr_storage address{};
    socklen_t length = 0;
    int fd = -1;
    QByteArray sent[2]; // A, AAAA
    bool done[2] = {false, false};
    // The latest copy of the question was answered with an error code.
    bool refused[2] = {false, false};
    bool asked = false, answered = false, failed = false;
    bool gave = false; // this server supplied at least one usable address
};

struct Sockets {
    std::vector<Server> servers;
    ~Sockets() { for (auto& server : servers) if (server.fd >= 0) ::close(server.fd); }
};
}

bool MacDnsBootstrap::usable(const QString& text)
{
    QHostAddress address;
    if (text.contains('%') || !address.setAddress(text)) return false;
    return !address.isNull() && !address.isLoopback() && !address.isMulticast() && !address.isLinkLocal()
        && !address.isBroadcast() && address != QHostAddress(QHostAddress::AnyIPv4)
        && address != QHostAddress(QHostAddress::AnyIPv6);
}

QStringList MacDnsBootstrap::ordered(const QStringList& addresses)
{
    QStringList result;
    for (const auto family : {QAbstractSocket::IPv4Protocol, QAbstractSocket::IPv6Protocol})
        for (const auto& text : addresses) {
            const QHostAddress address(text);
            if (address.protocol() == family && !result.contains(address.toString())) result << address.toString();
        }
    return result;
}

QString MacDnsBootstrap::describe(const Result& result)
{
    if (!result.serversAsked) return result.error.isEmpty() ? QStringLiteral("no DNS server could be asked") : result.error;
    const auto asked = QStringLiteral("%1 DNS server%2 asked").arg(result.serversAsked).arg(result.serversAsked == 1 ? "" : "s");
    if (!result.serversAnswered && !result.serversFailed) return asked + QStringLiteral(", none answered");
    if (!result.addresses.isEmpty()) return asked + QStringLiteral(", %1 answered").arg(result.serversAnswered);
    QStringList outcome;
    if (result.serversAnswered) outcome << QStringLiteral("%1 answered without an address for this name").arg(result.serversAnswered);
    if (result.serversFailed) outcome << QStringLiteral("%1 answered with an error").arg(result.serversFailed);
    return asked + QStringLiteral(", ") + outcome.join(QStringLiteral(", "));
}

QStringList MacDnsBootstrap::parseServers(const QString& output)
{
    QStringList result;
    auto matches = QRegularExpression("nameserver\\[[0-9]+\\]\\s*:\\s*([^\\s]+)").globalMatch(output);
    while (matches.hasNext() && result.size() < maxServers) {
        const auto text = matches.next().captured(1);
        // "fe80::1%en0": the scope names the interface the server is reached
        // through and must survive, a link-local address is useless without it.
        QHostAddress address(text);
        if (address.isNull() || address.isMulticast()) continue;
        const auto value = address.toString();
        if (address.isLinkLocal() && address.scopeId().isEmpty()) continue;
        if (!result.contains(value)) result << value;
    }
    return result;
}

QStringList MacDnsBootstrap::systemServers()
{
    QProcess process;
    process.start("/usr/sbin/scutil", {"--dns"});
    if (!process.waitForStarted(1000) || !process.waitForFinished(1500)) {
        process.kill(); process.waitForFinished(500); return {};
    }
    return parseServers(QString::fromUtf8(process.readAllStandardOutput()));
}

MacDnsBootstrap::Result MacDnsBootstrap::queryEndpoints(const QString& host, const QList<Endpoint>& endpoints, int timeoutMs)
{
    Result result;
    QElapsedTimer timer; timer.start();
    Sockets sockets;
    constexpr quint16 types[2] = {1, 28};
    for (const auto& endpoint : endpoints.mid(0, maxServers)) {
        Server server;
        if (!socketAddress(endpoint, server.address, server.length)) continue;
        for (int i = 0; i < 2; ++i)
            server.sent[i] = question(host, types[i], quint16(QRandomGenerator::system()->generate()));
        if (server.sent[0].isEmpty()) { result.error = QStringLiteral("The VPN host name cannot be sent in a DNS question"); return result; }
        server.fd = ::socket(server.address.ss_family, SOCK_DGRAM, IPPROTO_UDP);
        if (server.fd < 0) continue;
        ::fcntl(server.fd, F_SETFD, FD_CLOEXEC);
        ::fcntl(server.fd, F_SETFL, ::fcntl(server.fd, F_GETFL) | O_NONBLOCK);
        sockets.servers.push_back(server);
    }
    auto& servers = sockets.servers;
    QStringList found;
    int rounds = 0;
    qint64 graceUntil = -1;
    bool graceFound = false;
    const auto finish = [&] {
        result.addresses = ordered(found);
        for (const auto& server : servers) {
            result.serversAsked += server.asked; result.serversAnswered += server.answered;
            result.serversFailed += server.failed && !server.answered;
        }
        result.elapsedMs = timer.elapsed();
        if (result.addresses.isEmpty())
            result.error = servers.empty() ? QStringLiteral("No usable system DNS server is configured")
                : QStringLiteral("VPN hostname could not be resolved using the system DNS servers");
        return result;
    };
    if (servers.empty()) return finish();
    while (timer.elapsed() < timeoutMs) {
        // One question type at a time across all servers: a dead first server
        // delays nobody, every server has its A question before any AAAA.
        if (rounds < int(std::size(resendAtMs)) && timer.elapsed() >= resendAtMs[rounds]) {
            ++rounds;
            for (int i = 0; i < 2; ++i)
                for (auto& server : servers) {
                    if (server.done[i]) continue;
                    server.refused[i] = false;
                    const auto sent = ::sendto(server.fd, server.sent[i].constData(), size_t(server.sent[i].size()), 0,
                        reinterpret_cast<const sockaddr*>(&server.address), server.length);
                    server.asked |= sent == server.sent[i].size();
                }
        }
        const bool lastRound = rounds >= int(std::size(resendAtMs));
        bool waiting = false, asked = false;
        std::vector<pollfd> watched;
        for (const auto& server : servers) {
            asked |= server.asked;
            // After the last round an error reply is as final as it gets.
            for (int i = 0; i < 2; ++i)
                waiting |= server.asked && !server.done[i] && !(lastRound && server.refused[i]);
            watched.push_back({server.fd, POLLIN, 0});
        }
        if (asked && !waiting) break; // every server that was asked has settled both questions
        // Sending can fail while an interface is still coming up; the later
        // rounds try again, after the last one there is nothing to wait for.
        if (!asked && lastRound) break;
        qint64 wake = timeoutMs;
        if (!lastRound) wake = qMin<qint64>(wake, resendAtMs[rounds]);
        if (graceUntil >= 0) wake = qMin(wake, graceUntil);
        const int wait = int(qMax<qint64>(0, wake - timer.elapsed()));
        if (graceUntil >= 0 && timer.elapsed() >= graceUntil) break;
        const int ready = ::poll(watched.data(), nfds_t(watched.size()), wait);
        if (ready < 0 && errno != EINTR) break;
        if (ready <= 0) continue;
        for (size_t index = 0; index < servers.size(); ++index) {
            if (!(watched[index].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            auto& server = servers[index];
            for (int packets = 0; packets < 16; ++packets) {
                char buffer[4096];
                sockaddr_storage from{};
                socklen_t fromLength = sizeof(from);
                const auto size = ::recvfrom(server.fd, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&from), &fromLength);
                if (size <= 0) break; // drained, or an ICMP error for a closed port
                if (!sameSource(from, server.address)) continue;
                QByteArray reply(buffer, qsizetype(size));
                for (int i = 0; i < 2; ++i) {
                    if (server.done[i]) continue;
                    const auto kind = classify(reply, server.sent[i]);
                    if (kind == Reply::NotOurs) continue;
                    if (kind == Reply::Failure) { server.refused[i] = server.failed = true; continue; }
                    server.done[i] = server.answered = true;
                    // A truncated reply still lists complete records; without
                    // EDNS0 that is up to 512 bytes, far more than is pinned.
                    reply[2] = char(reply[2] & ~0x02);
                    bool truncated = false;
                    for (const auto& address : WindowsDnsBootstrap::response(reply,
                             qFromBigEndian<quint16>(server.sent[i].constData()), host, types[i], truncated))
                        if (usable(address)) { found << address; server.gave = true; }
                }
            }
            // An address is enough to connect; one complete negative answer
            // is enough to stop waiting for servers that may never reply, but
            // not before the others were asked a second time.
            if (!found.isEmpty()) {
                if (!graceFound) graceUntil = timer.elapsed() + graceMs;
                graceFound = true;
            } else if (graceUntil < 0 && server.done[0] && server.done[1]) {
                graceUntil = qMax<qint64>(timer.elapsed() + negativeGraceMs, negativeFloorMs);
            }
            // Only the server that knows the name ends the lookup at once.
            // Another one that has settled both questions with "no" must not
            // cut off the address family this one has not answered yet.
            if (server.gave && server.done[0] && server.done[1]) return finish();
        }
    }
    return finish();
}

MacDnsBootstrap::Result MacDnsBootstrap::query(const QString& host, const QStringList& servers, int timeoutMs)
{
    QList<Endpoint> endpoints;
    for (const auto& server : servers) endpoints << Endpoint{server, 53};
    return queryEndpoints(host, endpoints, timeoutMs);
}

QStringList MacDnsBootstrap::lookup(const QString& host, const QStringList& servers, QString& error)
{
    if (servers.isEmpty()) { error = "No system DNS servers are available"; return {}; }
    const auto result = query(host, servers);
    error = result.error;
    return result.addresses;
}

#ifdef Q_OS_MACOS
namespace {
struct SystemAnswer {
    QStringList addresses;
    bool done[2] = {false, false}; // IPv4, IPv6
    bool failed = false;
};

void DNSSD_API systemReply(DNSServiceRef, DNSServiceFlags flags, uint32_t, DNSServiceErrorType code,
    const char*, const struct sockaddr* address, uint32_t, void* context)
{
    auto answer = static_cast<SystemAnswer*>(context);
    const int family = address && address->sa_family == AF_INET6 ? 1 : 0;
    if (code == kDNSServiceErr_NoError && address && (flags & kDNSServiceFlagsAdd)) {
        char text[INET6_ADDRSTRLEN] = {};
        if (address->sa_family == AF_INET)
            ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(address)->sin_addr, text, sizeof(text));
        else if (address->sa_family == AF_INET6 && !reinterpret_cast<const sockaddr_in6*>(address)->sin6_scope_id)
            ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr, text, sizeof(text));
        if (MacDnsBootstrap::usable(QString::fromLatin1(text))) answer->addresses << QString::fromLatin1(text);
    } else if (code != kDNSServiceErr_NoError && code != kDNSServiceErr_NoSuchRecord && code != kDNSServiceErr_NoSuchName) {
        answer->failed = true;
    }
    // Without an address the error concerns the whole request. Otherwise a
    // family ends with its last queued record or with "no such record".
    if (!address) { if (code != kDNSServiceErr_NoError) answer->done[0] = answer->done[1] = true; return; }
    if (code != kDNSServiceErr_NoError || !(flags & kDNSServiceFlagsMoreComing)) answer->done[family] = true;
}
}
#endif

MacDnsBootstrap::Result MacDnsBootstrap::systemLookup(const QString& host, int timeoutMs)
{
    Result result;
    QElapsedTimer timer; timer.start();
#ifdef Q_OS_MACOS
    const auto name = QUrl::toAce(host);
    SystemAnswer answer;
    DNSServiceRef service = nullptr;
    // ReturnIntermediates: also be told "no such record" instead of waiting
    // for the time limit when the name or one address family does not exist.
    if (name.isEmpty() || DNSServiceGetAddrInfo(&service, kDNSServiceFlagsReturnIntermediates, 0,
            kDNSServiceProtocol_IPv4 | kDNSServiceProtocol_IPv6,
            name.constData(), systemReply, &answer) != kDNSServiceErr_NoError || !service) {
        result.error = QStringLiteral("The system resolver is not available");
        return result;
    }
    result.serversAsked = 1;
    const int fd = DNSServiceRefSockFD(service);
    qint64 graceUntil = -1;
    while (fd >= 0 && timer.elapsed() < timeoutMs && !answer.failed && !(answer.done[0] && answer.done[1])) {
        if (graceUntil >= 0 && timer.elapsed() >= graceUntil) break;
        pollfd watched{fd, POLLIN, 0};
        const auto until = graceUntil >= 0 ? qMin<qint64>(graceUntil, timeoutMs) : timeoutMs;
        const int ready = ::poll(&watched, 1, int(qMax<qint64>(0, until - timer.elapsed())));
        if (ready < 0 && errno != EINTR) break;
        if (ready <= 0) continue;
        if (DNSServiceProcessResult(service) != kDNSServiceErr_NoError) break;
        // The other family may never be answered on a single-stack network.
        if (graceUntil < 0 && !answer.addresses.isEmpty()) graceUntil = timer.elapsed() + graceMs;
    }
    // Deallocation cancels the request inside mDNSResponder and closes the
    // socket: nothing of this lookup continues after the time limit.
    DNSServiceRefDeallocate(service);
    result.addresses = ordered(answer.addresses);
    result.serversAnswered = answer.done[0] || answer.done[1] || !answer.addresses.isEmpty() ? 1 : 0;
#else
    Q_UNUSED(host); Q_UNUSED(timeoutMs);
#endif
    result.elapsedMs = timer.elapsed();
    if (result.addresses.isEmpty()) result.error = QStringLiteral("The system resolver returned no address for the VPN host name");
    return result;
}
