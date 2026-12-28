// SPDX-License-Identifier: GPL-2.0-or-later
// Only a record just as it should be, or a finished handshake with a pinned key,
// is a proof, and only over the very connection that was asked about. Whatever
// goes wrong on this computer or on the way to the server is "Silent": it must
// not count as somebody else's answer.
//
// All servers are asked from one thread, by small state machines that never
// wait by themselves. So a round leaves no thread, socket or session behind,
// however it ends.
#include "OfficeCheck.h"

#include "WindowsDnsBootstrap.h"

#include <QElapsedTimer>
#include <QHash>
#include <QHostAddress>
#include <QRandomGenerator>
#include <QtEndian>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
// clang-format on
#else
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <cstring>
#include <memory>
#include <optional>
#include <vector>

namespace Office {
namespace {

constexpr int connectLimitMs = 1000;
constexpr int roundLimitMs = 2500;
constexpr int staggerMs = 150;
constexpr int maxServers = 16;
// "cancelled" and the time limits are looked at this often.
constexpr int sliceMs = 20;
// An address as text and the end of the line. Whoever sends more is no check server.
constexpr int lineLimit = 64;
constexpr int keySize = 32;
// What WindowsDnsBootstrap::response() reads.
constexpr int shortestAnswer = 12, longestAnswer = 8192;
// Two common groups only: a post-quantum one, which some builds of GnuTLS offer
// by default, makes the first message larger than a packet, and not every
// firewall lets that through. Without the RSA key exchange the key has to sign.
constexpr char priorities[] = "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-GROUP-ALL:+GROUP-SECP256R1:+GROUP-X25519:-RSA";

#ifdef Q_OS_WIN
using Socket = SOCKET;
constexpr Socket noSocket = INVALID_SOCKET;
int lastError() { return ::WSAGetLastError(); }
void closeSocket(Socket socket) { ::closesocket(socket); }
bool later(int code) { return code == WSAEWOULDBLOCK || code == WSAEINTR; }
#else
using Socket = int;
constexpr Socket noSocket = -1;
int lastError() { return errno; }
void closeSocket(Socket socket) { ::close(socket); }
bool later(int code) { return code == EAGAIN || code == EWOULDBLOCK || code == EINTR; }
#endif

QString networkError(int code)
{
    switch (code) {
#ifdef Q_OS_WIN
    case WSAECONNREFUSED: return QStringLiteral("the connection was refused");
    case WSAENETUNREACH: case WSAEHOSTUNREACH: case WSAEADDRNOTAVAIL: case WSAENETDOWN:
#else
    case ECONNREFUSED: return QStringLiteral("the connection was refused");
    case ENETUNREACH: case EHOSTUNREACH: case EADDRNOTAVAIL: case ENETDOWN:
#endif
        return QStringLiteral("the server cannot be reached over this connection");
    default: return QStringLiteral("network error %1").arg(code);
    }
}

struct Waiting { Socket socket; bool write; };

// True as soon as one of the sockets can go on, false when the time is over.
bool waitFor(const std::vector<Waiting>& sockets, int ms)
{
#ifdef Q_OS_WIN
    // Not WSAPoll(): before Windows 10 2004 it does not tell about a refused connection.
    fd_set reading, writing, failed;
    FD_ZERO(&reading); FD_ZERO(&writing); FD_ZERO(&failed);
    for (const auto& one : sockets) {
        FD_SET(one.socket, one.write ? &writing : &reading);
        FD_SET(one.socket, &failed);
    }
    const timeval limit { 0, ms * 1000 };
    return ::select(0, &reading, &writing, &failed, &limit) > 0;
#else
    std::vector<pollfd> entries;
    for (const auto& one : sockets) entries.push_back({ one.socket, short(one.write ? POLLOUT : POLLIN), 0 });
    return ::poll(entries.data(), nfds_t(entries.size()), ms) > 0;
#endif
}

// An address and a port the way the system wants them.
struct Name {
    union {
        sockaddr_in6 version6;
        sockaddr_in version4;
        sockaddr any;
    };
    socklen_t size = sizeof(sockaddr_in6);

    Name() : version6() {}
    Name(const QHostAddress& address, quint16 port) : Name()
    {
        if (address.protocol() == QHostAddress::IPv6Protocol) {
            const auto bytes = address.toIPv6Address();
            version6.sin6_family = AF_INET6;
            version6.sin6_port = htons(port);
            std::copy(std::begin(bytes.c), std::end(bytes.c), reinterpret_cast<unsigned char*>(&version6.sin6_addr));
        } else {
            size = sizeof(sockaddr_in);
            version4.sin_family = AF_INET;
            version4.sin_port = htons(port);
            version4.sin_addr.s_addr = htonl(address.toIPv4Address());
        }
#ifndef Q_OS_WIN
        any.sa_len = quint8(size);
#endif
    }
};

// "::ffff:192.0.2.7" is how a server that listens on IPv6 writes "192.0.2.7".
QHostAddress plain(const QHostAddress& address)
{
    bool version4 = false;
    const auto value = address.toIPv4Address(&version4);
    return version4 ? QHostAddress(value) : address;
}

#ifdef Q_OS_WIN
// The own address with which Windows would go to the server over this very
// adapter; null when there is no such way.
QHostAddress sourceOver(quint32 index, const Name& server)
{
    SOCKADDR_INET to {}, own {};
    std::memcpy(&to, &server, size_t(server.size));
    MIB_IPFORWARD_ROW2 way {};
    const bool found = ::GetBestRoute2(nullptr, index, nullptr, &to, 0, &way, &own) == NO_ERROR && way.InterfaceIndex == index;
    return found ? QHostAddress(reinterpret_cast<const sockaddr*>(&own)) : QHostAddress();
}
#endif

// One server. Whatever is held at the end goes with the object.
class Probe {
public:
    Probe(const Link& link, const CheckServer& server, const Proofs& proofs, int limitMs)
        : m_proofs(proofs), m_limitMs(limitMs), m_records(proofs.records)
    {
        m_result.server = server;
        m_clock.start();
        begin(link);
    }
    ~Probe() { release(); }
    Probe(const Probe&) = delete;
    Probe& operator=(const Probe&) = delete;

    bool done() const { return m_state == State::Done; }
    const CheckResult& result() const { return m_result; }
    // What the next step needs; only while the probe is not done.
    Waiting waiting() const
    {
        const bool write = m_state == State::Connecting || (m_session ? gnutls_record_get_direction(m_session) == 1 : m_state == State::Asking);
        return { m_socket, write };
    }

    // Goes as far as it can without waiting.
    void step()
    {
        if (m_state == State::Connecting) connected();
        if (m_state == State::Asking) askNames();
        if (m_state == State::Listening) hearNames();
        if (m_state == State::Handshake) handshake();
        if (m_state == State::Reading) readAddress();
        if (m_state == State::Done) return;
        const auto elapsed = m_clock.elapsed();
        if (m_state == State::Connecting && elapsed >= std::min<qint64>(m_limitMs, m_connectBy)) silent(QStringLiteral("no connection in time"));
        else if (elapsed >= m_limitMs) silent(QStringLiteral("no answer in time"));
    }

private:
    // A name server: Asking, Listening. A server with a key: Handshake, Reading.
    enum class State { Connecting, Asking, Listening, Handshake, Reading, Done };

    void finish(Answer answer, const QString& detail = {})
    {
        m_result.answer = answer;
        m_result.detail = detail;
        m_result.elapsedMs = int(m_clock.elapsed());
        m_state = State::Done;
        release();
    }
    void silent(const QString& detail) { finish(Answer::Silent, detail); }

    void release()
    {
        if (m_session) gnutls_deinit(m_session);
        if (m_credentials) gnutls_certificate_free_credentials(m_credentials);
        if (m_socket != noSocket) closeSocket(m_socket);
        m_session = nullptr; m_credentials = nullptr; m_socket = noSocket;
    }

    void begin(const Link& link)
    {
        // With the index 0 the system would choose the connection, and an answer
        // that came through a tunnel says nothing about the place.
        if (link.index == 0 || link.kind != Link::Kind::Uplink) return silent(QStringLiteral("this connection cannot be asked"));
        const QHostAddress target(m_result.server.address);
        if (target.isNull() || !target.scopeId().isEmpty()) return silent(QStringLiteral("not the address of a server"));
        for (const auto& entry : link.addresses) {
            const QHostAddress address(entry.section(QLatin1Char('/'), 0, 0));
            if (address.protocol() == target.protocol()) m_own << address;
        }
        if (m_own.isEmpty()) return silent(QStringLiteral("this connection has no address of the same kind as the server"));
        m_index = link.index;
        m_server = Name(target, m_result.server.port);
#ifdef Q_OS_WIN
        // The option that names the adapter is only a wish for Windows: where
        // it finds no way over the adapter, it looks for another one.
        const auto source = sourceOver(link.index, m_server);
        if (!m_own.contains(source)) return silent(QStringLiteral("the server cannot be reached over this connection"));
        m_own = { source };
#endif
        connectNow();
    }

    void connectNow()
    {
        const bool version6 = m_server.any.sa_family == AF_INET6;
        if (!open(version6) || !bindTo(m_index, version6))
            return silent(QStringLiteral("no socket for this connection: %1").arg(networkError(lastError())));
        m_connectBy = m_clock.elapsed() + connectLimitMs;
        if (::connect(m_socket, &m_server.any, m_server.size) != 0) {
            const int code = lastError();
#ifdef Q_OS_WIN
            if (code != WSAEWOULDBLOCK) return silent(networkError(code));
#else
            if (code != EINPROGRESS && code != EINTR) return silent(networkError(code));
#endif
        }
        m_state = State::Connecting;
    }

    bool open(bool version6)
    {
        const int family = version6 ? AF_INET6 : AF_INET, on = 1;
#ifdef Q_OS_WIN
        static const bool started = [] { WSADATA data; return ::WSAStartup(MAKEWORD(2, 2), &data) == 0; }();
        if (!started) return false;
        // The service starts other programs, and none of them may inherit this.
        m_socket = ::WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        u_long nonBlocking = 1;
        if (m_socket == noSocket || ::ioctlsocket(m_socket, FIONBIO, &nonBlocking) != 0) return false;
#else
        m_socket = ::socket(family, SOCK_STREAM, IPPROTO_TCP);
        // A server that hangs up must not end the service with SIGPIPE.
        if (m_socket == noSocket || ::fcntl(m_socket, F_SETFD, FD_CLOEXEC) != 0 || ::fcntl(m_socket, F_SETFL, O_NONBLOCK) != 0
            || ::setsockopt(m_socket, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) != 0) return false;
#endif
        return !version6 || ::setsockopt(m_socket, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&on), sizeof(on)) == 0;
    }

    // Called before connect(): not even the first packet may go another way.
    bool bindTo(quint32 index, bool version6)
    {
#ifdef Q_OS_WIN
        // For IPv4 the option wants the index in the byte order of the network.
        const DWORD wanted = version6 ? index : htonl(index);
        const Name name(m_own.first(), 0);
        return ::setsockopt(m_socket, version6 ? int(IPPROTO_IPV6) : int(IPPROTO_IP), version6 ? IPV6_UNICAST_IF : IP_UNICAST_IF,
                   reinterpret_cast<const char*>(&wanted), sizeof(wanted)) == 0
            && ::bind(m_socket, &name.any, name.size) == 0;
#else
        const unsigned int wanted = index;
        return ::setsockopt(m_socket, version6 ? IPPROTO_IPV6 : IPPROTO_IP, version6 ? IPV6_BOUND_IF : IP_BOUND_IF, &wanted, sizeof(wanted)) == 0;
#endif
    }

    void connected()
    {
        if (!waitFor({ { m_socket, true } }, 0)) return;
        int code = 0;
        socklen_t size = sizeof(code);
        if (::getsockopt(m_socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&code), &size) != 0) code = lastError();
        if (code) return silent(networkError(code));
        Name name;
        if (::getsockname(m_socket, &name.any, &name.size) != 0) return silent(networkError(lastError()));
        m_local = QHostAddress(&name.any);
        // The connection got another address meanwhile, or a program that takes
        // over connections stands in between.
        if (!m_own.contains(m_local)) return silent(QStringLiteral("this connection has another address by now"));
        m_result.reached = true;
        if (m_result.server.dns) {
            if (!askNext()) silent(QStringLiteral("no name to ask for"));
            return;
        }
        if (!beginTls()) return silent(QStringLiteral("TLS could not be started"));
        m_state = State::Handshake;
    }

    static quint16 typeOf(const Record& record)
    {
        return record.text ? 16 : record.value.contains(QLatin1Char(':')) ? 28 : 1;
    }

    // One after another: there are name servers that take a single question at a
    // time, or for each connection, and drop what came together with it. Who
    // has to look for an answer first gets the next question meanwhile; so the
    // answers may come in any order.
    bool askNext()
    {
        while (!m_records.isEmpty()) {
            const auto record = m_records.takeFirst();
            quint16 number;
            do number = quint16(QRandomGenerator::system()->generate()); while (m_questions.contains(number));
            const auto question = WindowsDnsBootstrap::question(record.name, typeOf(record), number);
            if (question.isEmpty()) continue;
            m_questions.insert(number, record);
            char length[2];
            qToBigEndian(quint16(question.size()), length);
            m_out.append(length, 2).append(question);
            m_askAt = m_clock.elapsed() + staggerMs;
            m_state = State::Asking;
            return true;
        }
        return false;
    }

    // What was not answered yet is asked over a new connection, if this one was
    // of any use. Every connection needs an answer for that, so there is an end.
    void hungUp(const QString& detail)
    {
        if (!m_answered) return silent(detail);
        m_answered = false;
        m_records = m_questions.values() + m_records;
        m_questions.clear(); m_out.clear(); m_in.clear();
        release();
        connectNow();
    }

    void askNames()
    {
        while (!m_out.isEmpty()) {
            const auto sent = ::send(m_socket, m_out.constData(), int(m_out.size()), 0);
            if (sent <= 0) {
                const int code = lastError();
                if (!later(code)) hungUp(networkError(code));
                return;
            }
            m_out.remove(0, qsizetype(sent));
        }
        m_state = State::Listening;
    }

    void hearNames()
    {
        // Every answer takes a question away and anything else ends the probe,
        // so nobody can keep it busy here.
        char buffer[2048];
        while (m_state == State::Listening) {
            const auto got = ::recv(m_socket, buffer, sizeof(buffer), 0);
            if (got < 0) {
                const int code = lastError();
                if (!later(code)) hungUp(networkError(code));
                else if (m_clock.elapsed() >= m_askAt) askNext();
                return;
            }
            if (got == 0) return hungUp(QStringLiteral("the name server hung up"));
            m_in.append(buffer, qsizetype(got));
            while (m_state == State::Listening && m_in.size() >= 2) {
                const int length = qFromBigEndian<quint16>(m_in.constData());
                if (length < shortestAnswer || length > longestAnswer) return silent(QStringLiteral("the answer is not DNS"));
                if (m_in.size() < length + 2) break;
                const auto answer = m_in.mid(2, length);
                m_in.remove(0, length + 2);
                hear(answer);
            }
        }
    }

    void hear(const QByteArray& answer)
    {
        const auto number = qFromBigEndian<quint16>(answer.constData());
        const auto asked = m_questions.constFind(number);
        if (asked == m_questions.constEnd()) return silent(QStringLiteral("the answer is not DNS"));
        const auto record = *asked;
        m_questions.erase(asked);
        m_answered = true;
        bool cut = false;
        const auto said = WindowsDnsBootstrap::response(answer, number, record.name, typeOf(record), cut);
        if (said.contains(record.value)) return finish(Answer::Office, record.name);
        const int code = answer.at(3) & 0x0f;
        m_said << record.name + (code == 3 ? QStringLiteral(": no such name")
            : code == 5 ? QStringLiteral(": the name server refuses to answer")
            : code ? QStringLiteral(": error %1 of the name server").arg(code)
            : said.isEmpty() ? QStringLiteral(": no such record")
            : record.text ? QStringLiteral(" has another text")
            : QStringLiteral(" is %1").arg(said.mid(0, 3).join(QStringLiteral(", "))));
        if (m_questions.isEmpty() && !askNext()) silent(m_said.join(QStringLiteral("; ")));
    }

    bool beginTls()
    {
        // No server name and no ticket of an earlier visit: the question tells a
        // stranger's network nothing. GnuTLS is not asked to check the
        // certificate either; its key is compared after the handshake.
        if (gnutls_certificate_allocate_credentials(&m_credentials) != GNUTLS_E_SUCCESS) { m_credentials = nullptr; return false; }
        if (gnutls_init(&m_session, GNUTLS_CLIENT | GNUTLS_NONBLOCK | GNUTLS_NO_TICKETS | GNUTLS_NO_STATUS_REQUEST) != GNUTLS_E_SUCCESS) {
            m_session = nullptr;
            return false;
        }
        gnutls_handshake_set_max_packet_length(m_session, 32 * 1024);
        gnutls_transport_set_ptr2(m_session, this, reinterpret_cast<gnutls_transport_ptr_t>(qintptr(m_socket)));
        gnutls_transport_set_pull_function(m_session, &Probe::pull);
        return gnutls_priority_set_direct(m_session, priorities, nullptr) == GNUTLS_E_SUCCESS
            && gnutls_credentials_set(m_session, GNUTLS_CRD_CERTIFICATE, m_credentials) == GNUTLS_E_SUCCESS;
    }

    // Reads for GnuTLS and looks at the very first byte. A login page answers
    // everything with HTTP; TLS begins with a handshake or an alert.
    static ssize_t pull(gnutls_transport_ptr_t self, void* data, size_t size)
    {
        auto& probe = *static_cast<Probe*>(self);
        const auto got = ::recv(probe.m_socket, static_cast<char*>(data), size, 0);
        if (got > 0 && !probe.m_heard) {
            const auto first = *static_cast<const unsigned char*>(data);
            probe.m_heard = true;
            probe.m_otherProtocol = first != 0x16 && first != 0x15;
        }
        return got;
    }

    void handshake()
    {
        const int code = gnutls_handshake(m_session);
        if (m_otherProtocol) return finish(Answer::OtherKey, QStringLiteral("the answer is not TLS"));
        if (code == GNUTLS_E_SUCCESS) return checkKey();
        // A handshake that breaks off names no key. The right server in trouble
        // looks like that as well, so it does not count as another one.
        if (gnutls_error_is_fatal(code)) silent(tlsError(code));
    }

    QString tlsError(int code) const
    {
        const char* name = code == GNUTLS_E_FATAL_ALERT_RECEIVED ? gnutls_alert_get_strname(gnutls_alert_get(m_session)) : gnutls_strerror_name(code);
        return QStringLiteral("TLS ended with %1").arg(name ? QString::fromLatin1(name) : QString::number(code));
    }

    void checkKey()
    {
        QByteArray key(keySize, '\0');
        auto size = size_t(keySize);
        unsigned int count = 0;
        const auto* chain = gnutls_certificate_get_peers(m_session, &count);
        gnutls_x509_crt_t leaf = nullptr;
        const bool known = chain && count > 0 && gnutls_x509_crt_init(&leaf) == GNUTLS_E_SUCCESS
            && gnutls_x509_crt_import(leaf, &chain[0], GNUTLS_X509_FMT_DER) == GNUTLS_E_SUCCESS
            && gnutls_x509_crt_get_key_id(leaf, GNUTLS_KEYID_USE_SHA256, reinterpret_cast<unsigned char*>(key.data()), &size) == GNUTLS_E_SUCCESS
            && size == size_t(keySize);
        if (leaf) gnutls_x509_crt_deinit(leaf);
        if (!known) return silent(QStringLiteral("the key of the server could not be read"));
        // Written the way office.json has it, for whoever has to compare them.
        if (!m_proofs.keys.contains(key)) return finish(Answer::OtherKey, QStringLiteral("another key: sha256/%1").arg(QString::fromLatin1(key.toBase64())));
        if (!m_proofs.checkAddress) return finish(Answer::Office);
        m_state = State::Reading;
    }

    void readAddress()
    {
        char buffer[lineLimit];
        for (;;) {
            const auto got = gnutls_record_recv(m_session, buffer, size_t(lineLimit - m_line.size()));
            if (got > 0) {
                m_line.append(buffer, qsizetype(got));
                if (m_line.contains('\n') || m_line.size() >= lineLimit) return judge(true);
            } else if (got == 0) {
                return judge(true);
            } else if (got == GNUTLS_E_PREMATURE_TERMINATION) {
                return judge(false);
            } else {
                if (gnutls_error_is_fatal(int(got))) silent(tlsError(int(got)));
                return;
            }
        }
    }

    // "whole": the server ended the line or the connection in good order.
    void judge(bool whole)
    {
        const QHostAddress seen(QString::fromLatin1(m_line.split('\n').first().trimmed()));
        if (!seen.isNull() && plain(seen) == m_local) return finish(Answer::Office);
        if (!whole) return silent(QStringLiteral("the server hung up before it named an address"));
        finish(Answer::OtherPath, seen.isNull() ? QStringLiteral("the server named no address") : QStringLiteral("the server sees another address"));
    }

    const Proofs m_proofs;
    const int m_limitMs;
    QElapsedTimer m_clock;
    CheckResult m_result;
    State m_state = State::Done;
    QList<QHostAddress> m_own; // the addresses of the connection, of the server's kind
    QHostAddress m_local;      // the one the socket has
    quint32 m_index = 0;       // of the connection
    Name m_server;
    qint64 m_connectBy = 0;
    Socket m_socket = noSocket;
    gnutls_certificate_credentials_t m_credentials = nullptr;
    gnutls_session_t m_session = nullptr;
    bool m_heard = false, m_otherProtocol = false;
    QByteArray m_line;
    QList<Record> m_records;            // still to be asked for
    QHash<quint16, Record> m_questions; // without an answer yet, by their number
    qint64 m_askAt = 0;                 // the next one does not wait any longer
    bool m_answered = false;            // something came over this very connection
    QByteArray m_out, m_in;
    QStringList m_said;
};

// How much an answer says.
int weight(const CheckResult& result)
{
    switch (result.answer) {
    case Answer::Office: return 4;
    case Answer::OtherPath: return 3;
    case Answer::OtherKey: return 2;
    case Answer::Silent: break;
    }
    return result.reached ? 1 : 0;
}

CheckResult ask(const Link& link, QList<CheckServer> servers, Proofs proofs, int limitMs, const std::atomic<bool>* cancelled)
{
    QElapsedTimer clock;
    clock.start();
    const auto nothing = [&](const QString& why) { return CheckResult { Answer::Silent, servers.value(0), int(clock.elapsed()), why }; };
    proofs.keys.removeIf([](const QByteArray& key) { return key.size() != keySize; });
    // Without a key to compare with, the right server would look like a stranger's.
    servers.removeIf([&](const CheckServer& server) { return server.dns ? proofs.records.isEmpty() : proofs.keys.isEmpty(); });
    if (servers.isEmpty()) return nothing(QStringLiteral("nobody to ask, or nothing to ask for"));

    std::vector<std::unique_ptr<Probe>> running;
    std::optional<CheckResult> best;
    qsizetype next = 0;
    qint64 nextAt = 0;
    for (;;) {
        if (cancelled && *cancelled) return nothing(QStringLiteral("cancelled"));
        const auto now = clock.elapsed();
        // The next one does not wait for its turn when nobody is left to answer.
        if (next < servers.size() && now < limitMs && (running.empty() || now >= nextAt)) {
            running.push_back(std::make_unique<Probe>(link, servers.at(next++), proofs, limitMs - int(now)));
            nextAt = now + staggerMs;
        }
        for (auto probe = running.begin(); probe != running.end();) {
            (*probe)->step();
            if (!(*probe)->done()) { ++probe; continue; }
            const auto result = (*probe)->result();
            if (result.answer == Answer::Office) return result;
            if (!best || weight(result) > weight(*best)) best = result;
            probe = running.erase(probe);
        }
        if (!running.empty()) {
            std::vector<Waiting> sockets;
            for (const auto& probe : running) sockets.push_back(probe->waiting());
            waitFor(sockets, sliceMs);
        } else if (next >= servers.size() || clock.elapsed() >= limitMs) {
            return best ? *best : nothing(QStringLiteral("no answer in time"));
        }
    }
}

} // namespace

CheckResult check(const Link& link, const CheckServer& server, const Proofs& proofs, int limitMs, const std::atomic<bool>* cancelled)
{
    return ask(link, { server }, proofs, limitMs, cancelled);
}

CheckResult checkAll(const Link& link, const QList<CheckServer>& servers, const Proofs& proofs, const std::atomic<bool>* cancelled)
{
    return ask(link, servers.mid(0, maxServers), proofs, roundLimitMs, cancelled);
}

} // namespace Office
