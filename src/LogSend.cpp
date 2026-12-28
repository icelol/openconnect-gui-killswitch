// SPDX-License-Identifier: GPL-2.0-or-later
#include "LogSend.h"

#include "LogShip.h"
#include "WindowsDnsBootstrap.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QNetworkDatagram>
#include <QNetworkInterface>
#include <QNetworkProxy>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QTcpSocket>
#include <QTimer>
#include <QUdpSocket>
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
// clang-format on
// Older headers do not name the two.
#ifndef IP_UNICAST_IF
#define IP_UNICAST_IF 31
#endif
#ifndef IPV6_UNICAST_IF
#define IPV6_UNICAST_IF 31
#endif
#else
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#include <cerrno>

namespace LogSend {
namespace {

constexpr int connectLimitMs = 8000;
constexpr int nameLimitMs = 1500; // for one name server
constexpr int mostNameServers = 3;
constexpr int mostAddresses = 2;
// "cancelled" and the time limits are looked at this often.
constexpr int sliceMs = 50;
// Nothing older than TLS 1.2: both ends belong to this project (contrib/log-server).
constexpr char priorities[] = "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2";

// From now on the socket sends through this interface, whatever the routes
// say, or not at all. Called before the first packet.
bool holdTo(qintptr socket, quint32 index, bool version6)
{
    if (socket < 0 || !index) return false;
#ifdef Q_OS_WIN
    // For IPv4 the option wants the index in the byte order of the network.
    const DWORD wanted = version6 ? index : htonl(index);
    return ::setsockopt(SOCKET(socket), version6 ? int(IPPROTO_IPV6) : int(IPPROTO_IP), version6 ? IPV6_UNICAST_IF : IP_UNICAST_IF,
               reinterpret_cast<const char*>(&wanted), sizeof(wanted)) == 0;
#elif defined(Q_OS_MACOS)
    const unsigned int wanted = index;
    return ::setsockopt(int(socket), version6 ? IPPROTO_IPV6 : IPPROTO_IP, version6 ? IPV6_BOUND_IF : IP_BOUND_IF, &wanted, sizeof(wanted)) == 0;
#else
    Q_UNUSED(version6);
    return false;
#endif
}

bool version6(const QHostAddress& address) { return address.protocol() == QAbstractSocket::IPv6Protocol; }

// The address this computer has in the tunnel, of the kind the other end has.
QHostAddress ownFor(const Way& way, const QHostAddress& other)
{
    for (const auto& text : way.own)
        if (const QHostAddress own(text); !own.isNull() && own.protocol() == other.protocol()) return own;
    return {};
}

// Somebody else's computer. This one is reached only from itself, which is
// never the case in a tunnel.
bool elsewhere(const QHostAddress& address, const QHostAddress& own)
{
    return !address.isNull() && !address.isMulticast() && !address.isBroadcast() && address.isLoopback() == own.isLoopback()
        && address != QHostAddress(QHostAddress::AnyIPv4) && address != QHostAddress(QHostAddress::AnyIPv6);
}

bool over(const std::atomic<bool>* cancelled) { return cancelled && *cancelled; }

// One connection to the server: the greeting, the request, the first line of
// the answer. Lives in the thread that calls run() and never blocks it longer
// than a slice.
class Exchange : public QObject {
public:
    Exchange(const Way& way, const QByteArray& request) : m_way(way), m_request(request), m_name(way.server.host.toUtf8())
    {
        m_socket.setProxy(QNetworkProxy::NoProxy);
        bool ready = !gnutls_certificate_allocate_credentials(&m_trusted);
        if (ready && way.server.keys.isEmpty()) {
            // Those of the computer and those delivered with the program, as
            // OpenConnect takes them. macOS has none in a form GnuTLS can read.
            const int own = gnutls_certificate_set_x509_system_trust(m_trusted);
            const int delivered = way.authorities.isEmpty() ? 0
                : gnutls_certificate_set_x509_trust_file(m_trusted, QFile::encodeName(way.authorities).constData(), GNUTLS_X509_FMT_PEM);
            ready = own > 0 || delivered > 0;
        }
        ready = ready && !gnutls_init(&m_session, GNUTLS_CLIENT | GNUTLS_NONBLOCK | GNUTLS_NO_TICKETS)
            && !gnutls_priority_set_direct(m_session, priorities, nullptr)
            && !gnutls_credentials_set(m_session, GNUTLS_CRD_CERTIFICATE, m_trusted)
            // An address is no name to ask for.
            && (!QHostAddress(way.server.host).isNull() || !gnutls_server_name_set(m_session, GNUTLS_NAME_DNS, m_name.constData(), size_t(m_name.size())));
        if (!ready) return;
        // With keys the key alone says who the server is: names, dates and
        // issuers of its certificate mean nothing then.
        if (way.server.keys.isEmpty()) gnutls_session_set_verify_cert(m_session, m_name.constData(), 0);
        gnutls_transport_set_ptr(m_session, this);
        gnutls_transport_set_push_function(m_session, push);
        gnutls_transport_set_pull_function(m_session, pull);
        m_ready = true;
    }
    ~Exchange() override
    {
        m_socket.disconnect(this);
        m_socket.abort();
        if (m_session) gnutls_deinit(m_session);
        if (m_trusted) gnutls_certificate_free_credentials(m_trusted);
    }

    Reply run(const QHostAddress& address, const QHostAddress& own, quint32 index, int limitMs, const std::atomic<bool>* cancelled)
    {
        if (!m_ready) return {0, QStringLiteral("tls"), QStringLiteral("no list of trusted authorities, or TLS cannot be used")};
        // Before the first packet: not even that one may go another way.
        if (!m_socket.bind(own) || !holdTo(m_socket.socketDescriptor(), index, version6(own)))
            return {0, QStringLiteral("connect"), QStringLiteral("the socket could not be bound to the tunnel")};
        QEventLoop loop;
        m_loop = &loop;
        QElapsedTimer clock;
        clock.start();
        // Queued: whatever is found out, run() has to be in its loop by then.
        connect(&m_socket, &QTcpSocket::connected, this, [this, own] {
            // On macOS a socket that was bound says "connected" of a refused
            // connection too. And another program may have taken it over.
            if (!m_socket.peerPort() || m_socket.localAddress() != own) return finish(0, QStringLiteral("connect"), QStringLiteral("refused"));
            m_step = Step::Greeting;
            go();
        }, Qt::QueuedConnection);
        connect(&m_socket, &QTcpSocket::readyRead, this, [this] { go(); }, Qt::QueuedConnection);
        const auto closed = [this] {
            if (m_step == Step::Over) return;
            go(); // what has arrived with the end is still to be read
            if (m_step == Step::Connecting) finish(0, QStringLiteral("connect"), m_socket.errorString());
            else finish(0, m_step == Step::Greeting ? QStringLiteral("tls") : QStringLiteral("answer"), QStringLiteral("the connection ended"));
        };
        connect(&m_socket, &QTcpSocket::errorOccurred, this, closed, Qt::QueuedConnection);
        connect(&m_socket, &QTcpSocket::disconnected, this, closed, Qt::QueuedConnection);
        QTimer look;
        connect(&look, &QTimer::timeout, this, [&] {
            const auto now = clock.elapsed();
            if (over(cancelled)) finish(0, QStringLiteral("timeout"), QStringLiteral("cancelled"));
            else if (now >= limitMs) finish(0, QStringLiteral("timeout"), {});
            else if (m_step == Step::Connecting && now >= qMin(connectLimitMs, limitMs)) finish(0, QStringLiteral("connect"), QStringLiteral("no connection in time"));
        });
        look.start(sliceMs);
        m_socket.connectToHost(address, m_way.server.port);
        if (m_step != Step::Over) loop.exec();
        m_loop = nullptr;
        m_socket.disconnect(this);
        m_socket.abort();
        return m_reply;
    }

private:
    enum class Step { Connecting, Greeting, Reading, Over };

    void finish(int status, const QString& problem, const QString& detail)
    {
        if (m_step == Step::Over) return;
        m_step = Step::Over;
        m_reply = {status, status ? QString() : problem, detail};
        if (m_loop) m_loop->quit();
    }

    QString tlsError(int code) const
    {
        const char* name = code == GNUTLS_E_FATAL_ALERT_RECEIVED ? gnutls_alert_get_strname(gnutls_alert_get(m_session)) : gnutls_strerror_name(code);
        return QString::fromLatin1(name ? name : "TLS error");
    }

    // SHA-256 of the SubjectPublicKeyInfo of the certificate the server showed.
    bool pinned() const
    {
        unsigned int count = 0;
        const auto* chain = gnutls_certificate_get_peers(m_session, &count);
        gnutls_x509_crt_t leaf = nullptr;
        QByteArray key(32, '\0');
        size_t size = size_t(key.size());
        const bool known = chain && count > 0 && gnutls_x509_crt_init(&leaf) == GNUTLS_E_SUCCESS
            && gnutls_x509_crt_import(leaf, &chain[0], GNUTLS_X509_FMT_DER) == GNUTLS_E_SUCCESS
            && gnutls_x509_crt_get_key_id(leaf, GNUTLS_KEYID_USE_SHA256, reinterpret_cast<unsigned char*>(key.data()), &size) == GNUTLS_E_SUCCESS
            && size == size_t(key.size());
        if (leaf) gnutls_x509_crt_deinit(leaf);
        return known && m_way.server.keys.contains(key);
    }

    void go()
    {
        if (m_step == Step::Greeting) greet();
        if (m_step == Step::Reading) read();
    }

    void greet()
    {
        int code;
        do code = gnutls_handshake(m_session);
        while (code < 0 && code != GNUTLS_E_AGAIN && !gnutls_error_is_fatal(code));
        if (code == GNUTLS_E_AGAIN) return;
        if (code != GNUTLS_E_SUCCESS) {
            const bool certificate = code == GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR || code == GNUTLS_E_CERTIFICATE_ERROR;
            return finish(0, certificate ? QStringLiteral("certificate") : QStringLiteral("tls"), tlsError(code));
        }
        // Nothing is told to a server that is not the one.
        if (!m_way.server.keys.isEmpty() && !pinned()) return finish(0, QStringLiteral("key"), QStringLiteral("the key of the server is none of office.json"));
        for (qsizetype sent = 0; sent < m_request.size();) {
            // push() takes everything, so this never has to wait.
            const auto part = gnutls_record_send(m_session, m_request.constData() + sent, size_t(m_request.size() - sent));
            if (part == GNUTLS_E_INTERRUPTED || part == GNUTLS_E_AGAIN) continue;
            if (part <= 0) return finish(0, QStringLiteral("tls"), tlsError(int(part)));
            sent += part;
        }
        m_step = Step::Reading;
    }

    void read()
    {
        for (;;) {
            char buffer[2048];
            const auto got = gnutls_record_recv(m_session, buffer, sizeof(buffer));
            if (got == GNUTLS_E_AGAIN) return;
            if (got > 0) m_answer.append(buffer, qsizetype(got));
            else if (got == 0 || gnutls_error_is_fatal(int(got)))
                return finish(0, QStringLiteral("answer"), m_answer.isEmpty() ? QStringLiteral("no answer") : QStringLiteral("not an answer of a web server"));
            // Only the first line counts; the rest is not even kept.
            if (const int status = LogShip::status(m_answer)) {
                gnutls_bye(m_session, GNUTLS_SHUT_WR);
                m_socket.flush();
                return finish(status, {}, {});
            }
            if (m_answer.size() >= LogShip::mostAnswer || (m_answer.size() >= 13 && !m_answer.startsWith("HTTP/")))
                return finish(0, QStringLiteral("answer"), QStringLiteral("not an answer of a web server"));
        }
    }

    static ssize_t push(gnutls_transport_ptr_t exchange, const void* data, size_t size)
    {
        auto& self = *static_cast<Exchange*>(exchange);
        const auto written = self.m_socket.write(static_cast<const char*>(data), qint64(size));
        if (written < 0) gnutls_transport_set_errno(self.m_session, ECONNRESET);
        return ssize_t(written);
    }

    static ssize_t pull(gnutls_transport_ptr_t exchange, void* data, size_t size)
    {
        auto& self = *static_cast<Exchange*>(exchange);
        if (self.m_socket.bytesAvailable()) return ssize_t(self.m_socket.read(static_cast<char*>(data), qint64(size)));
        if (self.m_socket.state() != QAbstractSocket::ConnectedState) return 0;
        gnutls_transport_set_errno(self.m_session, EAGAIN);
        return -1;
    }

    const Way& m_way;
    const QByteArray& m_request;
    const QByteArray m_name; // GnuTLS keeps only where it is
    QTcpSocket m_socket;
    QEventLoop* m_loop = nullptr;
    gnutls_session_t m_session = nullptr;
    gnutls_certificate_credentials_t m_trusted = nullptr;
    QByteArray m_answer;
    Reply m_reply;
    Step m_step = Step::Connecting;
    bool m_ready = false;
};

} // namespace

QList<Interface> interfaces()
{
    QList<Interface> all;
    for (const auto& one : QNetworkInterface::allInterfaces()) {
        Interface listed{one.name(), one.humanReadableName(), quint32(qMax(0, one.index())), {}};
        for (const auto& entry : one.addressEntries()) {
            auto address = entry.ip();
            address.setScopeId({});
            listed.addresses << address;
        }
        all << listed;
    }
    return all;
}

quint32 tunnelIndex(const QList<Interface>& all, const QHostAddress& own, const QString& name)
{
    const Interface* found = nullptr;
    bool named = false;
    for (const auto& one : all) {
        named |= !name.isEmpty() && (one.name == name || one.shownName == name);
        if (own.isNull() || !one.addresses.contains(own)) continue;
        if (found) return 0; // two with one address: nobody knows which of them a packet takes
        found = &one;
    }
    if (!found || (named && found->name != name && found->shownName != name)) return 0;
    return found->index;
}

QStringList addressesIn(const QString& line)
{
    QStringList addresses;
    for (const auto& word : line.split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts)) {
        const QHostAddress address(word);
        // QHostAddress also takes "10.1" and "0x0a.0.0.1": an address is written out.
        const bool written = version6(address) ? address.scopeId().isEmpty() : address.toString() == word;
        if (!address.isNull() && written && !addresses.contains(address.toString())) addresses << address.toString();
    }
    return addresses;
}

QString deliveredAuthorities()
{
    const auto beside = QCoreApplication::applicationDirPath();
#ifdef Q_OS_MACOS
    return QDir::cleanPath(beside + QStringLiteral("/../Resources/ca-bundle.crt"));
#else
    return beside + QStringLiteral("/ca-bundle.crt");
#endif
}

QList<QHostAddress> lookUp(const Way& way, int limitMs, const std::atomic<bool>* cancelled, Reply& reply)
{
    if (const QHostAddress literal(way.server.host); !literal.isNull()) return {literal};
    const auto servers = addressesIn(way.nameServers.join(QLatin1Char(' '))).mid(0, mostNameServers);
    if (servers.isEmpty()) {
        reply = {0, QStringLiteral("no-name-server"), QStringLiteral("the VPN has named no name server, and office.json has a name")};
        return {};
    }
    QElapsedTimer clock;
    clock.start();
    const auto all = interfaces();
    bool asked = false;
    for (const auto& text : servers) {
        const QHostAddress server(text);
        const auto own = ownFor(way, server);
        const auto index = tunnelIndex(all, own, way.tunnel);
        QUdpSocket socket;
        socket.setProxy(QNetworkProxy::NoProxy);
        if (!index || !socket.bind(own) || !holdTo(socket.socketDescriptor(), index, version6(own))) continue;
        // An address of each kind this computer has one of in the tunnel.
        struct Question { quint16 type, id; bool answered; };
        QList<Question> questions;
        for (const auto& mine : way.own)
            if (const QHostAddress address(mine); !address.isNull()) {
                const Question question{quint16(version6(address) ? 28 : 1), quint16(QRandomGenerator::system()->bounded(1, 65536)), false};
                const auto wire = WindowsDnsBootstrap::question(way.server.host, question.type, question.id);
                if (!wire.isEmpty() && socket.writeDatagram(wire, server, way.namePort) == wire.size()) questions << question;
            }
        if (questions.isEmpty()) continue;
        asked = true;
        QList<QHostAddress> found;
        const auto until = qMin<qint64>(clock.elapsed() + nameLimitMs, limitMs);
        while (clock.elapsed() < until && !over(cancelled)
            && std::any_of(questions.cbegin(), questions.cend(), [](const Question& question) { return !question.answered; })) {
            if (!socket.hasPendingDatagrams() && !socket.waitForReadyRead(sliceMs)) continue;
            const auto datagram = socket.receiveDatagram(8192);
            if (!datagram.isValid() || !datagram.senderAddress().isEqual(server, QHostAddress::TolerantConversion) || datagram.senderPort() != way.namePort) continue;
            for (auto& question : questions) {
                bool truncated = false;
                const auto wire = datagram.data();
                // Whose answer it is, the number in front says.
                if (question.answered || wire.size() < 2 || quint16(uchar(wire.at(0)) << 8 | uchar(wire.at(1))) != question.id) continue;
                question.answered = true;
                for (const auto& entry : WindowsDnsBootstrap::response(wire, question.id, way.server.host, question.type, truncated))
                    if (const QHostAddress address(entry); !address.isNull() && !found.contains(address)) found << address;
            }
        }
        if (over(cancelled)) break;
        if (!found.isEmpty()) {
            std::stable_sort(found.begin(), found.end(), [](const QHostAddress& a, const QHostAddress& b) { return !version6(a) && version6(b); });
            return found.mid(0, mostAddresses);
        }
        if (clock.elapsed() >= limitMs) break;
    }
    reply = asked ? Reply{0, QStringLiteral("name"), QStringLiteral("the name servers of the VPN have no address for the server")}
                  : Reply{0, QStringLiteral("no-address"), QStringLiteral("no address in the tunnel to ask its name servers from")};
    return {};
}

Reply post(const Way& way, const QByteArray& packed, const std::atomic<bool>* cancelled, int limitMs)
{
    QElapsedTimer clock;
    clock.start();
    Reply reply;
    const auto addresses = lookUp(way, limitMs / 5, cancelled, reply);
    if (addresses.isEmpty()) return reply;
    const auto all = interfaces();
    const auto request = LogShip::request(way.server, packed);
    bool tried = false;
    for (qsizetype number = 0; number < addresses.size() && !over(cancelled); ++number) {
        const auto& address = addresses.at(number);
        const auto own = ownFor(way, address);
        const auto index = elsewhere(address, own) ? tunnelIndex(all, own, way.tunnel) : 0;
        auto left = limitMs - clock.elapsed();
        if (!index || left <= 0) continue;
        // The second address is for a first one that is dead.
        if (number + 1 < addresses.size()) left = left * 2 / 3;
        tried = true;
        Exchange exchange(way, request);
        reply = exchange.run(address, own, index, int(left), cancelled);
        if (reply.status) return reply;
    }
    if (!tried) reply = {0, QStringLiteral("no-address"), QStringLiteral("this computer has no address in the tunnel the server could be reached from")};
    return reply;
}

} // namespace LogSend
