// SPDX-License-Identifier: GPL-2.0-or-later
// The question to a server of the office, asked over the loopback interface: a
// name server and a real TLS server of the test answer rightly, wrongly, rudely
// or not at all. The keys are made when the test starts and exist only in memory.
#ifdef _WIN32
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
// clang-format on
#else
#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include "OfficeCheck.h"

#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QMutex>
#include <QNetworkInterface>
#include <QTest>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <ctime>
#include <functional>
#include <memory>
#include <thread>

using namespace Office;

namespace {

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket noSocket = INVALID_SOCKET;
void closeSocket(Socket socket) { ::closesocket(socket); }
#else
using Socket = int;
constexpr Socket noSocket = -1;
void closeSocket(Socket socket) { ::close(socket); }
#endif

bool readable(Socket socket, int ms)
{
    fd_set set;
    FD_ZERO(&set);
    FD_SET(socket, &set);
    timeval limit { ms / 1000, (ms % 1000) * 1000 };
    return ::select(int(socket) + 1, &set, nullptr, nullptr, &limit) > 0;
}

// A key with a certificate that it signed itself.
class Identity {
public:
    // "valid": days before and after today.
    explicit Identity(const Identity* sameKey = nullptr, int validFrom = -1, int validTo = 365, bool rsa = false)
    {
        gnutls_x509_privkey_init(&m_key);
        if (sameKey) gnutls_x509_privkey_cpy(m_key, sameKey->m_key);
        else if (rsa) gnutls_x509_privkey_generate(m_key, GNUTLS_PK_RSA, 2048, 0);
        else gnutls_x509_privkey_generate(m_key, GNUTLS_PK_ECDSA, GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0);
        unsigned char serial[8];
        gnutls_rnd(GNUTLS_RND_NONCE, serial, sizeof(serial));
        serial[0] = (serial[0] & 0x7f) | 0x01;
        const auto now = std::time(nullptr);
        gnutls_x509_crt_init(&m_certificate);
        gnutls_x509_crt_set_version(m_certificate, 3);
        gnutls_x509_crt_set_dn_by_oid(m_certificate, GNUTLS_OID_X520_COMMON_NAME, 0, "check", 5);
        gnutls_x509_crt_set_key(m_certificate, m_key);
        gnutls_x509_crt_set_serial(m_certificate, serial, sizeof(serial));
        gnutls_x509_crt_set_activation_time(m_certificate, now + time_t(validFrom) * 86400);
        gnutls_x509_crt_set_expiration_time(m_certificate, now + time_t(validTo) * 86400);
        gnutls_x509_crt_sign2(m_certificate, m_certificate, m_key, GNUTLS_DIG_SHA256, 0);
        gnutls_certificate_allocate_credentials(&m_credentials);
        m_ready = gnutls_certificate_set_x509_key(m_credentials, &m_certificate, 1, m_key) >= 0;
        // The pin as an administrator gets it: the hash of the public key's DER form.
        gnutls_pubkey_t pubkey = nullptr;
        gnutls_datum_t der { nullptr, 0 };
        gnutls_pubkey_init(&pubkey);
        gnutls_pubkey_import_x509(pubkey, m_certificate, 0);
        m_ready &= gnutls_pubkey_export2(pubkey, GNUTLS_X509_FMT_DER, &der) == 0;
        m_pin = QCryptographicHash::hash(QByteArray(reinterpret_cast<const char*>(der.data), der.size), QCryptographicHash::Sha256);
        gnutls_free(der.data);
        gnutls_pubkey_deinit(pubkey);
    }
    ~Identity()
    {
        gnutls_certificate_free_credentials(m_credentials);
        gnutls_x509_crt_deinit(m_certificate);
        gnutls_x509_privkey_deinit(m_key);
    }
    Identity(const Identity&) = delete;
    Identity& operator=(const Identity&) = delete;

    bool ready() const { return m_ready; }
    QByteArray pin() const { return m_pin; }
    gnutls_certificate_credentials_t credentials() const { return m_credentials; }

private:
    gnutls_x509_privkey_t m_key = nullptr;
    gnutls_x509_crt_t m_certificate = nullptr;
    gnutls_certificate_credentials_t m_credentials = nullptr;
    QByteArray m_pin;
    bool m_ready = false;
};

// Whoever connects to the server, and what can be done with him.
class Visitor {
public:
    Visitor(Socket socket, const QByteArray& address, const std::atomic<bool>& stop) : address(address), m_socket(socket), m_stop(stop) {}
    ~Visitor()
    {
        if (m_session) gnutls_deinit(m_session);
        closeSocket(m_socket);
    }
    Visitor(const Visitor&) = delete;
    Visitor& operator=(const Visitor&) = delete;

    const QByteArray address; // as the server sees it

    bool handshake(const Identity& identity, const char* priorities = "NORMAL")
    {
        gnutls_init(&m_session, GNUTLS_SERVER);
        gnutls_priority_set_direct(m_session, priorities, nullptr);
        gnutls_credentials_set(m_session, GNUTLS_CRD_CERTIFICATE, identity.credentials());
        gnutls_transport_set_ptr(m_session, reinterpret_cast<gnutls_transport_ptr_t>(qintptr(m_socket)));
        gnutls_handshake_set_timeout(m_session, 3000);
        int code;
        do code = gnutls_handshake(m_session); while (code < 0 && !gnutls_error_is_fatal(code));
        if (code < 0) gnutls_alert_send_appropriate(m_session, code);
        return code == 0;
    }
    void say(const QByteArray& text) { gnutls_record_send(m_session, text.constData(), size_t(text.size())); }
    // Messages of TLS itself without an end, as fast as they can be sent.
    void chatter() { while (!m_stop && gnutls_rehandshake(m_session) >= 0) continue; }
    // The orderly end of the connection.
    void bye() { gnutls_bye(m_session, GNUTLS_SHUT_WR); leave(); }
    void plain(const QByteArray& text) { ::send(m_socket, text.constData(), int(text.size()), 0); }
    // Until something was said, or that long.
    bool listen(int ms = 1000) { return readable(m_socket, ms); }
    // The next question to a name server, without its length; empty: there is none.
    QByteArray question()
    {
        const auto take = [this](int size) {
            QByteArray result;
            char byte;
            while (result.size() < size && listen() && ::recv(m_socket, &byte, 1, 0) == 1) result += byte;
            return result;
        };
        const auto length = take(2);
        return length.size() == 2 ? take(uchar(length[0]) << 8 | uchar(length[1])) : QByteArray();
    }
    // Whatever arrived together, taken for one question.
    QByteArray packet()
    {
        char bytes[2048];
        const auto got = listen() ? int(::recv(m_socket, bytes, sizeof(bytes), 0)) : 0;
        return QByteArray(bytes, std::max(0, got)).mid(2);
    }
    // Ends the connection without losing what is still on the way.
    void leave()
    {
        ::shutdown(m_socket, 1);
        wait();
    }
    // Until the visitor has gone or the test is over.
    void wait()
    {
        char ignored[512];
        while (!m_stop) if (readable(m_socket, 10) && ::recv(m_socket, ignored, sizeof(ignored), 0) <= 0) return;
    }
    // The connection is torn down, nothing is waited for.
    void reset()
    {
        const linger now { 1, 0 };
        ::setsockopt(m_socket, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&now), sizeof(now));
    }

private:
    const Socket m_socket;
    const std::atomic<bool>& m_stop;
    gnutls_session_t m_session = nullptr;
};

class Server {
public:
    using Talk = std::function<void(Visitor&)>;

    explicit Server(Talk talk, bool version6 = false) : m_talk(std::move(talk))
    {
        const int family = version6 ? AF_INET6 : AF_INET;
        sockaddr_storage name {};
        socklen_t size = version6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
        if (version6) {
            auto& own = reinterpret_cast<sockaddr_in6&>(name);
            own.sin6_family = AF_INET6;
            own.sin6_addr = in6addr_loopback;
        } else {
            auto& own = reinterpret_cast<sockaddr_in&>(name);
            own.sin_family = AF_INET;
            own.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        }
        m_listener = ::socket(family, SOCK_STREAM, IPPROTO_TCP);
        if (m_listener == noSocket || ::bind(m_listener, reinterpret_cast<sockaddr*>(&name), size) != 0 || ::listen(m_listener, 16) != 0
            || ::getsockname(m_listener, reinterpret_cast<sockaddr*>(&name), &size) != 0) return;
        m_server.address = version6 ? QStringLiteral("::1") : QStringLiteral("127.0.0.1");
        m_server.port = ntohs(version6 ? reinterpret_cast<sockaddr_in6&>(name).sin6_port : reinterpret_cast<sockaddr_in&>(name).sin_port);
        if (m_talk) m_thread = std::thread([this] { serve(); });
    }
    ~Server()
    {
        m_stop = true;
        if (m_thread.joinable()) m_thread.join();
        if (m_listener != noSocket) closeSocket(m_listener);
    }
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    operator CheckServer() const { return m_server; }
    int visits() const { return m_visits; }
    // When the first visitor came and when he was gone, in ms on a clock that
    // all servers share; -1: not yet.
    qint64 cameAt() const { return m_came; }
    qint64 leftAt() const { return m_left; }

private:
    static qint64 now() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
    void serve()
    {
        while (!m_stop) {
            if (!readable(m_listener, 10)) continue;
            sockaddr_storage name {};
            socklen_t size = sizeof(name);
            const auto socket = ::accept(m_listener, reinterpret_cast<sockaddr*>(&name), &size);
            if (socket == noSocket) continue;
#ifndef _WIN32
            const int on = 1;
            ::setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
            if (!m_visits++) m_came = now();
            {
                Visitor visitor(socket, QHostAddress(reinterpret_cast<const sockaddr*>(&name)).toString().toLatin1(), m_stop);
                m_talk(visitor);
            }
            if (m_left < 0) m_left = now();
        }
    }

    const Talk m_talk;
    Socket m_listener = noSocket;
    CheckServer m_server;
    std::atomic<bool> m_stop { false };
    std::atomic<int> m_visits { 0 };
    std::atomic<qint64> m_came { -1 }, m_left { -1 };
    std::thread m_thread;
};

// --- a name server
QByteArray number(int value) { return QByteArray() + char(value >> 8) + char(value); }
QByteArray wired(const QByteArray& name)
{
    QByteArray result;
    for (const auto& label : name.split('.')) result += char(label.size()) + label;
    return result + '\0';
}
QByteArray address(const char* text)
{
    const QHostAddress value(QString::fromLatin1(text));
    if (value.protocol() == QHostAddress::IPv4Protocol) return number(int(value.toIPv4Address() >> 16)) + number(int(value.toIPv4Address() & 0xffff));
    const auto bytes = value.toIPv6Address();
    return QByteArray(reinterpret_cast<const char*>(bytes.c), 16);
}
QByteArray text(const QByteArray& value) { return char(value.size()) + value; }

struct Entry { QByteArray name; int type; QByteArray data; };
// What it says to a question, with the length before it.
QByteArray answer(const QByteArray& question, const QList<Entry>& zone, int code = 0)
{
    const auto asked = question.mid(12); // name, type, class
    QByteArray records;
    int count = 0;
    bool known = false;
    for (const auto& entry : zone) {
        known |= asked.startsWith(wired(entry.name));
        // An alias and what it leads to come together, as from a real one.
        const bool alias = zone.first().type == 5;
        if (alias ? !asked.startsWith(wired(zone.first().name)) : asked != wired(entry.name) + number(entry.type) + number(1)) continue;
        records += wired(entry.name) + number(entry.type) + number(1) + number(0) + number(60) + number(int(entry.data.size())) + entry.data;
        ++count;
    }
    const auto whole = question.left(2) + number(0x8180 | (code ? code : known ? 0 : 3)) + number(1) + number(count) + number(0) + number(0) + asked + records;
    return number(int(whole.size())) + whole;
}
Server::Talk knows(const QList<Entry>& zone, int code = 0)
{
    return [zone, code](Visitor& visitor) {
        for (auto question = visitor.question(); !question.isEmpty(); question = visitor.question()) visitor.plain(answer(question, zone, code));
    };
}
CheckServer asNameServer(const Server& server) { CheckServer result = server; result.dns = true; return result; }
Proofs recorded(const QList<Record>& records) { return { records, {}, true }; }
Record leadsTo(const char* name, const char* address) { return { QString::fromLatin1(name), false, QString::fromLatin1(address) }; }
Record tells(const char* name, const char* words) { return { QString::fromLatin1(name), true, QString::fromUtf8(words) }; }

// The loopback interface plays the connection that is asked about.
Link loopback()
{
    Link link;
    for (const auto& adapter : QNetworkInterface::allInterfaces())
        if (adapter.flags() & QNetworkInterface::IsLoopBack) { link.name = adapter.name(); link.index = quint32(adapter.index()); }
    link.id = link.index;
    link.addresses = QStringList { QStringLiteral("127.0.0.1/8"), QStringLiteral("::1/128") };
    link.primary = true;
    return link;
}

int openDescriptors()
{
#ifdef _WIN32
    DWORD count = 0;
    ::GetProcessHandleCount(::GetCurrentProcess(), &count);
    return int(count);
#else
    int count = 0;
    for (int fd = 0; fd < 1024; ++fd) count += ::fcntl(fd, F_GETFD) != -1;
    return count;
#endif
}

} // namespace

class OfficeCheckTest : public QObject {
    Q_OBJECT

    std::unique_ptr<Identity> m_right, m_reserve, m_stranger;
    Link m_link;

    static Proofs owns(const QList<QByteArray>& keys, bool address = true) { return { {}, keys, address }; }
    Proofs theKey(bool address = true) const { return owns({ m_right->pin() }, address); }
    Server::Talk tellsAddress(const Identity& identity) const
    {
        return [&identity](Visitor& visitor) { if (visitor.handshake(identity)) { visitor.say(visitor.address); visitor.bye(); } };
    }
    Server::Talk says(const QByteArray& text) const
    {
        return [this, text](Visitor& visitor) { if (visitor.handshake(*m_right)) { visitor.say(text); visitor.bye(); } };
    }
    static Server::Talk silent() { return [](Visitor& visitor) { visitor.wait(); }; }
    CheckResult ask(const CheckServer& server, bool address = true, int limit = 1500) const { return check(m_link, server, theKey(address), limit); }

private slots:
    void initTestCase()
    {
#ifdef _WIN32
        WSADATA data;
        QCOMPARE(::WSAStartup(MAKEWORD(2, 2), &data), 0);
#else
        // As a program finds it: a write to a closed connection ends it.
        std::signal(SIGPIPE, SIG_DFL);
#endif
        m_right = std::make_unique<Identity>();
        m_reserve = std::make_unique<Identity>();
        m_stranger = std::make_unique<Identity>();
        QVERIFY(m_right->ready() && m_reserve->ready() && m_stranger->ready());
        QCOMPARE(m_right->pin().size(), 32);
        QVERIFY(m_right->pin() != m_stranger->pin());
        m_link = loopback();
        QVERIFY(m_link.index != 0);
    }

    // --- the name servers of the company
    void aRecordAsItShouldBeIsTheOffice_data()
    {
        QTest::addColumn<QList<Record>>("records");
        QTest::addColumn<QString>("which");
        const auto intranet = leadsTo("intranet.example.com", "10.20.0.80");
        QTest::newRow("an address") << QList<Record>{intranet} << "intranet.example.com";
        QTest::newRow("an address of IPv6") << QList<Record>{leadsTo("six.example.com", "2001:db8::80")} << "six.example.com";
        QTest::newRow("one of two addresses") << QList<Record>{leadsTo("twins.example.com", "10.20.0.82")} << "twins.example.com";
        QTest::newRow("a text") << QList<Record>{tells("_office.example.com", "the first floor")} << "_office.example.com";
        QTest::newRow("a text in two pieces") << QList<Record>{tells("long.example.com", "the first floor")} << "long.example.com";
        QTest::newRow("a text next to others") << QList<Record>{tells("many.example.com", "third")} << "many.example.com";
        QTest::newRow("only the last one is right") << QList<Record>{leadsTo("gone.example.com", "10.20.0.80"), leadsTo("intranet.example.com", "10.20.0.99"),
            leadsTo("six.example.com", "10.20.0.80"), tells("_office.example.com", "The First Floor"), tells("many.example.com", "third")} << "many.example.com";
    }
    void aRecordAsItShouldBeIsTheOffice()
    {
        QFETCH(QList<Record>, records); QFETCH(QString, which);
        Server server(knows({ { "intranet.example.com", 1, address("10.20.0.80") }, { "six.example.com", 28, address("2001:db8::80") },
            { "twins.example.com", 1, address("10.20.0.81") }, { "twins.example.com", 1, address("10.20.0.82") },
            { "_office.example.com", 16, text("the first floor") }, { "long.example.com", 16, text("the first ") + text("floor") },
            { "many.example.com", 16, text("first") }, { "many.example.com", 16, text("") }, { "many.example.com", 16, text("third") } }));
        const auto result = check(m_link, asNameServer(server), recorded(records), 1500);
        QVERIFY2(result.answer == Answer::Office && result.reached, qPrintable(result.detail));
        QCOMPARE(result.detail, which); // for the administrator
        QVERIFY(result.server.dns && result.elapsedMs < 1000);
        QCOMPARE(server.visits(), 1);
    }

    void anAliasIsFollowed()
    {
        Server server(knows({ { "intranet.example.com", 5, wired("web.example.com") }, { "web.example.com", 5, wired("host.example.com") }, { "host.example.com", 1, address("10.20.0.80") } }));
        const auto result = check(m_link, asNameServer(server), recorded({ leadsTo("intranet.example.com", "10.20.0.80") }), 1500);
        QVERIFY2(result.answer == Answer::Office, qPrintable(result.detail));
    }

    void whatIsNotAsItShouldBeSaysNothingAboutThePlace_data()
    {
        QTest::addColumn<int>("code");
        QTest::addColumn<QList<Record>>("records");
        QTest::addColumn<QString>("detail");
        const auto intranet = leadsTo("intranet.example.com", "10.20.0.80");
        QTest::newRow("no such name") << 0 << QList<Record>{leadsTo("gone.example.com", "10.20.0.80")} << "gone.example.com: no such name";
        QTest::newRow("another address") << 0 << QList<Record>{leadsTo("intranet.example.com", "10.20.0.8")} << "intranet.example.com is 10.20.0.80";
        QTest::newRow("another text") << 0 << QList<Record>{tells("office.example.com", "the first floo")} << "office.example.com has another text";
        QTest::newRow("no text at all") << 0 << QList<Record>{tells("intranet.example.com", "10.20.0.80")} << "intranet.example.com: no such record";
        QTest::newRow("refused") << 5 << QList<Record>{intranet} << "intranet.example.com: the name server refuses to answer";
        QTest::newRow("in trouble") << 2 << QList<Record>{intranet} << "intranet.example.com: error 2 of the name server";
        QTest::newRow("two of them") << 0 << QList<Record>{leadsTo("gone.example.com", "10.20.0.80"), tells("office.example.com", "x")}
                                     << "gone.example.com: no such name; office.example.com has another text";
    }
    void whatIsNotAsItShouldBeSaysNothingAboutThePlace()
    {
        QFETCH(int, code); QFETCH(QList<Record>, records); QFETCH(QString, detail);
        Server server(knows({ { "intranet.example.com", 1, address("10.20.0.80") }, { "office.example.com", 16, text("the first floor") } }, code));
        const auto result = check(m_link, asNameServer(server), recorded(records), 1500);
        // Not "another key": the known office stays open when somebody changes a record.
        QVERIFY(result.answer == Answer::Silent && result.reached);
        QCOMPARE(result.detail, detail);
        QVERIFY(result.elapsedMs < 1000); // nobody is waited for
    }

    void theAnswersMayComeInAnyOrderAndInPieces()
    {
        Server server([](Visitor& visitor) {
            const auto first = visitor.question(), second = visitor.question(); // both are asked before anybody answers
            const QList<Entry> zone { { "intranet.example.com", 1, address("10.20.0.80") } };
            for (const char byte : answer(second, zone) + answer(first, zone)) visitor.plain(QByteArray(1, byte));
            visitor.wait();
        });
        const auto result = check(m_link, asNameServer(server), recorded({ leadsTo("intranet.example.com", "10.20.0.80"), leadsTo("gone.example.com", "10.20.0.80") }), 1500);
        QVERIFY2(result.answer == Answer::Office, qPrintable(result.detail));
    }

    void aStrangeNameServerProvesNothingAndKeepsNobody_data()
    {
        QTest::addColumn<QByteArray>("raw");
        QTest::addColumn<bool>("atOnce");
        const QByteArray other = number(0x1234) + number(0x8180) + number(1) + number(0) + number(0) + number(0);
        QTest::newRow("a login page") << QByteArray("HTTP/1.1 302 Found\r\nLocation: http://login.example.com/\r\n\r\n") << true;
        QTest::newRow("no length") << QByteArray(64, '\0') << true;
        QTest::newRow("a length that is too great") << QByteArray(number(8193) + QByteArray(9000, 'x')) << true;
        QTest::newRow("without an end") << QByteArray(2000000, 'x') << true;
        QTest::newRow("half an answer") << QByteArray(number(100) + QByteArray(50, 'x')) << false;
        QTest::newRow("half a length") << QByteArray(1, '\0') << false;
        QTest::newRow("nothing") << QByteArray() << false;
        QTest::newRow("an answer to nobody") << QByteArray(number(int(other.size())) + other) << true;
    }
    void aStrangeNameServerProvesNothingAndKeepsNobody()
    {
        QFETCH(QByteArray, raw); QFETCH(bool, atOnce);
        Server server([raw](Visitor& visitor) { visitor.question(); visitor.plain(raw); visitor.wait(); });
        const auto result = check(m_link, asNameServer(server), recorded({ leadsTo("intranet.example.com", "10.20.0.80") }), 400);
        QVERIFY2(result.answer == Answer::Silent && result.reached, qPrintable(result.detail));
        QVERIFY2(atOnce ? result.elapsedMs < 300 : result.elapsedMs >= 400 && result.elapsedMs < 700, qPrintable(QString::number(result.elapsedMs)));
    }

    void anAnswerToAnotherQuestionIsNone()
    {
        // The number fits, the name does not.
        Server server([](Visitor& visitor) {
            auto question = visitor.question();
            question = question.left(12) + wired("other.example.com") + number(1) + number(1);
            visitor.plain(answer(question, { { "other.example.com", 1, address("10.20.0.80") } }));
            visitor.wait();
        });
        QVERIFY(check(m_link, asNameServer(server), recorded({ leadsTo("intranet.example.com", "10.20.0.80") }), 1500).answer == Answer::Silent);
        // The right number and next to nothing behind it.
        Server terse([](Visitor& visitor) { visitor.plain(number(2) + visitor.question().left(2)); visitor.wait(); });
        const auto little = check(m_link, asNameServer(terse), recorded({ leadsTo("intranet.example.com", "10.20.0.80") }), 1500);
        QVERIFY(little.answer == Answer::Silent && little.elapsedMs < 1000);
        QCOMPARE(little.detail, QStringLiteral("the answer is not DNS"));
        // And one that hangs up without a word: it is not asked again.
        Server hasty([](Visitor& visitor) { visitor.question(); visitor.leave(); });
        const auto result = check(m_link, asNameServer(hasty), recorded({ leadsTo("a.example.com", "10.20.0.80"), leadsTo("b.example.com", "10.20.0.80") }), 1500);
        QVERIFY(result.answer == Answer::Silent && result.elapsedMs < 1000);
        QCOMPARE(result.detail, QStringLiteral("the name server hung up"));
        QCOMPARE(hasty.visits(), 1);
    }

    // The new record stands next to the old one, and only one of them is there.
    void aNameServerMayTakeOneQuestionAtATime_data()
    {
        QTest::addColumn<int>("kind");
        QTest::addColumn<int>("visits");
        QTest::newRow("hangs up after every answer") << 0 << 3;
        QTest::newRow("hangs up at once, whatever else was said") << 1 << 3;
        QTest::newRow("drops what comes behind a question") << 2 << 1;
        QTest::newRow("has to look for the first answer") << 3 << 1;
    }
    void aNameServerMayTakeOneQuestionAtATime()
    {
        QFETCH(int, kind); QFETCH(int, visits);
        const QList<Entry> zone { { "intranet.example.com", 1, address("10.20.0.80") }, { "office.example.com", 16, text("the first floor") } };
        Server server([zone, kind](Visitor& visitor) {
            if (kind < 2) {
                visitor.plain(answer(visitor.question(), zone));
                if (kind == 0) visitor.leave();
            } else if (kind == 2) {
                for (auto question = visitor.packet(); !question.isEmpty(); question = visitor.packet()) {
                    // The first one only, as its name says where it ends.
                    const auto end = question.indexOf('\0', 12) + 5;
                    visitor.plain(answer(question.left(end), zone));
                }
            } else {
                const auto first = visitor.question();
                for (auto question = visitor.question(); !question.isEmpty(); question = visitor.question()) visitor.plain(answer(question, zone));
                visitor.plain(answer(first, zone));
            }
        });
        const auto result = check(m_link, asNameServer(server), recorded({ leadsTo("gone.example.com", "10.20.0.80"),
            leadsTo("intranet.example.com", "10.20.0.79"), tells("office.example.com", "the first floor") }), 1500);
        QVERIFY2(result.answer == Answer::Office, qPrintable(result.detail));
        QCOMPARE(result.detail, QStringLiteral("office.example.com"));
        QCOMPARE(server.visits(), visits);
        QVERIFY2(result.elapsedMs < 1000, qPrintable(QString::number(result.elapsedMs)));
        // Without a right one all of them are answered, and nobody is asked for ever.
        const auto wrong = check(m_link, asNameServer(server), recorded({ leadsTo("gone.example.com", "10.20.0.80"), leadsTo("intranet.example.com", "10.20.0.79") }), 1500);
        if (kind < 3) QCOMPARE(wrong.detail, QStringLiteral("gone.example.com: no such name; intranet.example.com is 10.20.0.80"));
        QVERIFY(wrong.answer == Answer::Silent);
    }

    void bothKindsMayStandInOneFile()
    {
        // One proof is enough, whoever gives it.
        Server names(knows({ { "intranet.example.com", 1, address("10.20.0.80") } })), key(tellsAddress(*m_right)), mute(silent()), stranger(tellsAddress(*m_stranger));
        Proofs both = theKey();
        both.records << leadsTo("intranet.example.com", "10.20.0.80");
        QVERIFY(checkAll(m_link, { stranger, asNameServer(names) }, both).answer == Answer::Office);
        both.records = { leadsTo("intranet.example.com", "10.20.0.99") };
        QVERIFY(checkAll(m_link, { asNameServer(names), key }, both).answer == Answer::Office);
        // Without one, the answer that says most: this name server is there and knows better.
        const auto result = checkAll(m_link, { mute, asNameServer(names) }, both);
        QVERIFY(result.answer == Answer::Silent);
        QCOMPARE(result.detail, QStringLiteral("intranet.example.com is 10.20.0.80"));
        CheckServer nobody;
        { Server gone(silent()); nobody = asNameServer(gone); }
        QCOMPARE(checkAll(m_link, { nobody, asNameServer(names), nobody }, both).detail, QStringLiteral("intranet.example.com is 10.20.0.80"));
        QVERIFY(checkAll(m_link, { asNameServer(names), stranger }, both).answer == Answer::OtherKey);
        // Nobody is asked for what the file does not say.
        const auto visits = names.visits() + key.visits();
        QVERIFY(checkAll(m_link, { asNameServer(names) }, theKey()).answer == Answer::Silent);
        QVERIFY(checkAll(m_link, { key }, recorded(both.records)).answer == Answer::Silent);
        QTest::qWait(30);
        QCOMPARE(names.visits() + key.visits(), visits);
    }

    // --- servers with a key of their own
    void theRightKeyAndTheOwnAddressAreTheOffice()
    {
        Server server(tellsAddress(*m_right));
        const auto result = ask(server);
        QVERIFY2(result.answer == Answer::Office, qPrintable(result.detail));
        QCOMPARE(result.server, CheckServer(server));
        QVERIFY(result.elapsedMs < 1000);
        QCOMPARE(server.visits(), 1);
    }

    void everyPinnedKeyCounts()
    {
        // The reserve key is pinned from the first day, so that the keys can be changed later.
        Server server(tellsAddress(*m_reserve));
        QVERIFY(check(m_link, server, owns({ m_right->pin(), m_reserve->pin() }), 1500).answer == Answer::Office);
    }

    void namesAndDatesOfTheCertificateMeanNothing()
    {
        const Identity expired(m_right.get(), -800, -400);
        QVERIFY(expired.ready());
        QCOMPARE(expired.pin(), m_right->pin());
        Server server(tellsAddress(expired));
        QVERIFY(ask(server).answer == Answer::Office);
    }

    void anRsaKeyAndTls12AreFineToo()
    {
        const Identity rsa(nullptr, -1, 365, true);
        QVERIFY(rsa.ready());
        Server server([&rsa](Visitor& visitor) {
            if (visitor.handshake(rsa, "NORMAL:-VERS-ALL:+VERS-TLS1.2")) { visitor.say(visitor.address); visitor.bye(); }
        });
        const auto result = check(m_link, server, owns({ rsa.pin() }), 1500);
        QVERIFY2(result.answer == Answer::Office, qPrintable(result.detail));
    }

    void anotherKeyIsNamedForTheAdministrator()
    {
        Server server(tellsAddress(*m_stranger));
        const auto result = ask(server);
        QVERIFY(result.answer == Answer::OtherKey);
        QVERIFY2(result.detail.contains(QLatin1String("sha256/") + QString::fromLatin1(m_stranger->pin().toBase64())), qPrintable(result.detail));
        // Also when nothing would be read afterwards.
        QVERIFY(ask(server, false).answer == Answer::OtherKey);
    }

    void theAddressIsReadInEveryForm_data()
    {
        QTest::addColumn<QByteArray>("line");
        QTest::newRow("a line") << QByteArray("127.0.0.1\n");
        QTest::newRow("a line of Windows") << QByteArray("127.0.0.1\r\n");
        QTest::newRow("a line with more behind it") << QByteArray("127.0.0.1\nwelcome");
        QTest::newRow("from a server that listens on IPv6") << QByteArray("::ffff:127.0.0.1");
    }
    void theAddressIsReadInEveryForm()
    {
        QFETCH(QByteArray, line);
        Server server(says(line));
        const auto result = ask(server);
        QVERIFY2(result.answer == Answer::Office, qPrintable(result.detail));
    }

    void aLineIsEnoughWhileTheConnectionStaysOpen()
    {
        Server server([this](Visitor& visitor) { if (visitor.handshake(*m_right)) { visitor.say("127.0.0.1\n"); visitor.wait(); } });
        const auto result = ask(server);
        QVERIFY(result.answer == Answer::Office);
        QVERIFY(result.elapsedMs < 1000);
    }

    void anAddressInPiecesIsPutTogether()
    {
        Server server([this](Visitor& visitor) {
            if (visitor.handshake(*m_right)) { visitor.say("127."); visitor.listen(30); visitor.say("0.0.1"); visitor.bye(); }
        });
        QVERIFY(ask(server).answer == Answer::Office);
    }

    void aServerThatHangsUpAfterTheAddressIsFine()
    {
        // Without the orderly end of TLS, as simple servers do it.
        Server server([this](Visitor& visitor) { if (visitor.handshake(*m_right)) { visitor.say(visitor.address); visitor.leave(); } });
        const auto result = ask(server);
        QVERIFY2(result.answer == Answer::Office, qPrintable(result.detail));
    }

    void anotherAddressMeansAnotherWay_data()
    {
        QTest::addColumn<QByteArray>("line");
        QTest::newRow("another address") << QByteArray("192.0.2.9\n");
        QTest::newRow("another address without a line end") << QByteArray("192.0.2.9");
        QTest::newRow("a longer one that begins alike") << QByteArray("127.0.0.11");
        QTest::newRow("nothing") << QByteArray();
        QTest::newRow("an empty line") << QByteArray("\n");
        QTest::newRow("no address") << QByteArray("welcome\n");
        QTest::newRow("far too much") << QByteArray(5000, 'x');
    }
    void anotherAddressMeansAnotherWay()
    {
        QFETCH(QByteArray, line);
        Server server([this, line](Visitor& visitor) {
            if (visitor.handshake(*m_right)) { if (!line.isEmpty()) visitor.say(line); visitor.bye(); }
        });
        const auto result = ask(server);
        QVERIFY2(result.answer == Answer::OtherPath, qPrintable(result.detail));
        QVERIFY(!result.detail.contains(QLatin1String("192.0.2.9"))); // no addresses in the log
        // The key alone is enough where the administrator chose that.
        QVERIFY(ask(server, false).answer == Answer::Office);
    }

    void aConnectionThatIsCutProvesNothing()
    {
        Server early([this](Visitor& visitor) { if (visitor.handshake(*m_right)) visitor.leave(); });
        auto result = ask(early);
        QVERIFY2(result.answer == Answer::Silent, qPrintable(result.detail));
        // Half an address must not be taken for another one.
        Server half([this](Visitor& visitor) { if (visitor.handshake(*m_right)) { visitor.say("127.0."); visitor.leave(); } });
        result = ask(half);
        QVERIFY2(result.answer == Answer::Silent, qPrintable(result.detail));
        Server reset([](Visitor& visitor) { visitor.listen(); visitor.reset(); });
        result = ask(reset);
        QVERIFY2(result.answer == Answer::Silent, qPrintable(result.detail));
    }

    void whatIsNoTlsIsAnotherServer()
    {
        Server page([](Visitor& visitor) {
            visitor.listen();
            visitor.plain("HTTP/1.1 302 Found\r\nLocation: http://login.example.com/\r\nContent-Length: 0\r\n\r\n");
            visitor.leave();
        });
        auto result = ask(page);
        QVERIFY2(result.answer == Answer::OtherKey, qPrintable(result.detail));
        // One that keeps the connection open must not cost the whole time.
        Server patient([](Visitor& visitor) { visitor.listen(); visitor.plain("HTTP/1.1 400 Bad Request\r\n\r\n"); visitor.wait(); });
        result = ask(patient);
        QVERIFY2(result.answer == Answer::OtherKey, qPrintable(result.detail));
        QVERIFY(result.elapsedMs < 1000);
        // One that speaks first.
        Server banner([](Visitor& visitor) { visitor.plain("SSH-2.0-test\r\n"); visitor.leave(); });
        result = ask(banner);
        QVERIFY2(result.answer == Answer::OtherKey, qPrintable(result.detail));
    }

    void aBrokenHandshakeNamesNoKeyAndIsNoAnswer()
    {
        // A server that was set up too old: nothing says that it is not the right one.
        Server server([this](Visitor& visitor) { visitor.handshake(*m_right, "NORMAL:-VERS-ALL:+VERS-TLS1.1:%COMPAT"); visitor.leave(); });
        auto result = ask(server);
        QVERIFY(result.answer == Answer::Silent);
        QVERIFY2(result.detail.contains(QLatin1String("GNUTLS_")), qPrintable(result.detail));
        // One that says why: a fatal alert, "handshake_failure".
        Server alert([](Visitor& visitor) { visitor.listen(); visitor.plain(QByteArray::fromHex("15030300020228")); visitor.leave(); });
        result = ask(alert);
        QVERIFY(result.answer == Answer::Silent);
        QVERIFY2(result.detail.contains(QLatin1String("GNUTLS_A_HANDSHAKE_FAILURE")), qPrintable(result.detail));
    }

    void silenceEndsWithTheLimit()
    {
        Server mute(silent());
        auto result = ask(mute, true, 300);
        QVERIFY(result.answer == Answer::Silent);
        QVERIFY2(result.elapsedMs >= 300 && result.elapsedMs < 600, qPrintable(QString::number(result.elapsedMs)));
        // The right server that never names the address.
        Server lost([this](Visitor& visitor) { if (visitor.handshake(*m_right)) visitor.wait(); });
        result = ask(lost, true, 300);
        QVERIFY(result.answer == Answer::Silent);
        QVERIFY2(result.elapsedMs >= 300 && result.elapsedMs < 600, qPrintable(QString::number(result.elapsedMs)));
        // One that sends a little again and again.
        Server slow([this](Visitor& visitor) {
            if (visitor.handshake(*m_right)) for (int i = 0; i < 20; ++i) { visitor.say("1"); if (visitor.listen(30)) return; }
        });
        result = ask(slow, true, 300);
        QVERIFY(result.answer == Answer::Silent);
        QVERIFY2(result.elapsedMs >= 300 && result.elapsedMs < 600, qPrintable(QString::number(result.elapsedMs)));
        // One that never stops.
        Server endless([this](Visitor& visitor) { if (visitor.handshake(*m_right, "NORMAL:-VERS-ALL:+VERS-TLS1.2")) visitor.chatter(); });
        result = ask(endless, true, 300);
        QVERIFY(result.answer == Answer::Silent);
        QVERIFY2(result.elapsedMs >= 300 && result.elapsedMs < 600, qPrintable(QString::number(result.elapsedMs)));
    }

    void aRefusedConnectionIsSilence()
    {
        CheckServer nobody;
        { Server gone(silent()); nobody = gone; }
        const auto result = ask(nobody, true, 2400);
        QVERIFY(result.answer == Answer::Silent);
        // Windows tries a refused connection again for two seconds; there the
        // limit for the connection ends it.
        QVERIFY2(result.elapsedMs < 1300, qPrintable(QString::number(result.elapsedMs)));
#ifndef _WIN32
        QCOMPARE(result.detail, QStringLiteral("the connection was refused"));
#endif
    }

    void aConnectionHasOneSecond()
    {
#ifdef _WIN32
        QSKIP("A full queue refuses connections here; see aRefusedConnectionIsSilence()", 0);
#else
        // An address of the loopback network that this computer does not have:
        // what is sent there never leaves the computer and gets no answer at
        // all, neither a connection nor a refusal. A listener whose queue is
        // full does not do: now and then macOS lets one more in all the same
        // and ends it at once, or leaves it to wait for an answer.
        CheckServer server = Server(nullptr);
        server.address = QStringLiteral("127.0.0.2");
        for (const auto& own : QNetworkInterface::allAddresses())
            if (own == QHostAddress(server.address)) QSKIP("This computer has the address 127.0.0.2", 0);
        const auto result = ask(server, true, 2400);
        QVERIFY(result.answer == Answer::Silent);
        QVERIFY2(result.elapsedMs >= 1000 && result.elapsedMs < 1300, qPrintable(QString::number(result.elapsedMs) + ' ' + result.detail));
        QCOMPARE(result.detail, QStringLiteral("no connection in time"));
#endif
    }

    void cancelledWorksAtOnce()
    {
        Server mute(silent());
        std::atomic<bool> cancelled { false };
        for (const int moment : { 30, 330 }) { // one server is asked then, and all three
            cancelled = false;
            QElapsedTimer clock;
            std::atomic<qint64> at { 0 };
            clock.start();
            std::thread stopper([&] { std::this_thread::sleep_for(std::chrono::milliseconds(moment)); at = clock.elapsed(); cancelled = true; });
            const auto result = checkAll(m_link, { mute, mute, mute }, theKey(), &cancelled);
            const auto after = clock.elapsed() - at;
            stopper.join();
            QVERIFY(result.answer == Answer::Silent);
            QVERIFY2(after <= 100, qPrintable(QString::number(after)));
        }
        // Cancelled before it began: nobody is asked.
        Server server(tellsAddress(*m_right));
        QVERIFY(check(m_link, server, theKey(), 1500, &cancelled).answer == Answer::Silent);
        QTest::qWait(30);
        QCOMPARE(server.visits(), 0);
    }

    void theFirstProofEndsTheRound()
    {
        Server mute(silent()), right(tellsAddress(*m_right)), never(silent());
        QElapsedTimer clock;
        clock.start();
        const auto result = checkAll(m_link, { mute, right, never }, theKey());
        const auto took = clock.elapsed();
        QVERIFY2(result.answer == Answer::Office, qPrintable(result.detail));
        QCOMPARE(result.server, CheckServer(right));
        // The second one is asked 150 ms after the first; the third is not needed any more.
        QVERIFY2(took >= 150 && took < 1000, qPrintable(QString::number(took)));
        QVERIFY2(result.elapsedMs <= took - 140, qPrintable(QString::number(result.elapsedMs))); // its own time
        QTRY_VERIFY_WITH_TIMEOUT(mute.leftAt() >= 0, 500); // let go at once
        if (took < 290) QCOMPARE(never.visits(), 0);
    }

    void theNextOneIsAskedAtOnceWhenNobodyIsLeft()
    {
        Server other(tellsAddress(*m_stranger)), right(tellsAddress(*m_right));
        // The best of three: a busy computer may take its time, a pause of 150 ms would always be there.
        qint64 best = 1000;
        for (int i = 0; i < 3 && best >= 140; ++i) {
            QElapsedTimer clock;
            clock.start();
            QVERIFY(checkAll(m_link, { other, right }, theKey()).answer == Answer::Office);
            best = std::min(best, clock.elapsed());
        }
        QVERIFY2(best < 140, qPrintable(QString::number(best)));
    }

    void withoutAProofTheRoundIsOverInTime()
    {
        Server mute(silent()), other(tellsAddress(*m_stranger)), wrongWay(says("192.0.2.9\n"));
        QElapsedTimer clock;
        clock.start();
        const auto result = checkAll(m_link, { mute, other, wrongWay, mute }, theKey());
        const auto took = clock.elapsed();
        // The answer that says most, whoever gave it and whenever it came.
        QVERIFY2(result.answer == Answer::OtherPath, qPrintable(result.detail));
        QCOMPARE(result.server, CheckServer(wrongWay));
        QVERIFY2(took >= 2400 && took < 2800, qPrintable(QString::number(took)));
        // One after another, not together.
        QVERIFY2(other.cameAt() - mute.cameAt() >= 120, qPrintable(QString::number(other.cameAt() - mute.cameAt())));
        QVERIFY(wrongWay.cameAt() - mute.cameAt() >= 270);
    }

    void whenEverybodyHasAnsweredNobodyIsWaitedFor()
    {
        Server other(tellsAddress(*m_stranger)), wrongWay(says("192.0.2.9\n"));
        QElapsedTimer clock;
        clock.start();
        auto result = checkAll(m_link, { other, wrongWay, other }, theKey());
        QVERIFY(result.answer == Answer::OtherPath);
        Server rude([](Visitor& visitor) { visitor.reset(); });
        result = checkAll(m_link, { rude, other, rude }, theKey());
        QVERIFY(result.answer == Answer::OtherKey);
        QVERIFY2(clock.elapsed() < 1500, qPrintable(QString::number(clock.elapsed())));
    }

    void noMoreThanSixteenAreAsked()
    {
        Server other(tellsAddress(*m_stranger));
        QList<CheckServer> many;
        for (int i = 0; i < 20; ++i) many << other;
        QVERIFY(checkAll(m_link, many, theKey()).answer == Answer::OtherKey);
        QCOMPARE(other.visits(), 16);
    }

    void nobodyIsAskedWithoutAConnectionOrAKey()
    {
        Server server(tellsAddress(*m_right));
        const auto refuses = [&](const Link& link, const CheckServer& to, const Proofs& proofs) {
            const auto one = check(link, to, proofs, 1500), all = checkAll(link, { to }, proofs);
            return one.answer == Answer::Silent && all.answer == Answer::Silent && !one.detail.isEmpty() && one.elapsedMs < 200;
        };
        auto link = m_link;
        link.index = 0; // the system would choose a connection
        QVERIFY(refuses(link, server, theKey()));
        link = m_link; link.kind = Link::Kind::Tunnel;
        QVERIFY(refuses(link, server, theKey()));
        link.kind = Link::Kind::Neighbour;
        QVERIFY(refuses(link, server, theKey()));
        link = m_link; link.addresses = QStringList { QStringLiteral("2001:db8::5/64") }; // no IPv4 there
        QVERIFY(refuses(link, server, theKey()));
        link.addresses.clear();
        QVERIFY(refuses(link, server, theKey()));
        QVERIFY(refuses(m_link, server, {}));
        QVERIFY(refuses(m_link, server, owns({ QByteArray(20, 'x') }))); // not a SHA-256
        for (const auto address : { "", "vpn.example.com", "fe80::1%lo0", "127.0.0.1/8" })
            QVERIFY(refuses(m_link, { QString::fromLatin1(address), 443 }, theKey()));
        QVERIFY(refuses(m_link, { QStringLiteral("127.0.0.1"), 0 }, theKey()));
        QVERIFY(checkAll(m_link, {}, theKey()).answer == Answer::Silent);
        QTest::qWait(30);
        QCOMPARE(server.visits(), 0);
    }

    void anotherConnectionIsNeverUsedInstead()
    {
        // The server is there and answers, but not over the connection that was
        // asked about: first by its index, then by its address.
        Server server(tellsAddress(*m_right));
        auto link = m_link;
        link.index = 0;
        for (const auto& adapter : QNetworkInterface::allInterfaces())
            if (!(adapter.flags() & QNetworkInterface::IsLoopBack) && (adapter.flags() & QNetworkInterface::IsUp) && !adapter.addressEntries().isEmpty())
                link.index = quint32(adapter.index());
        if (link.index) {
            const auto result = check(link, server, theKey(), 600);
            QVERIFY2(result.answer == Answer::Silent, qPrintable(result.detail));
            QCOMPARE(server.visits(), 0);
        }
        link = m_link;
        link.addresses = QStringList { QStringLiteral("192.0.2.7/24") };
        const auto result = check(link, server, theKey(false), 600);
        QVERIFY2(result.answer == Answer::Silent, qPrintable(result.detail));
        link.index = 0x7ffffff0; // a connection that is gone
        link.addresses = m_link.addresses;
        QVERIFY(check(link, server, theKey(), 600).answer == Answer::Silent);
    }

    void aServerWithIPv6()
    {
        Server server(tellsAddress(*m_right), true);
        if (!CheckServer(server).port) QSKIP("No IPv6 on this computer", 0);
        const auto result = ask(server);
        QVERIFY2(result.answer == Answer::Office, qPrintable(result.detail));
        auto link = m_link;
        link.addresses = QStringList { QStringLiteral("127.0.0.1/8") };
        QVERIFY(check(link, server, theKey(), 1500).answer == Answer::Silent);
        QCOMPARE(server.visits(), 1);
    }

    void aVisitorThatIsThrownOutSurvives()
    {
        // The connection is reset at the moment the first message is written.
        Server rude([](Visitor& visitor) { visitor.reset(); });
        for (int i = 0; i < 200; ++i) QVERIFY(ask(rude).answer == Answer::Silent);
    }

    void nothingIsLeftBehind()
    {
        Server right(tellsAddress(*m_right)), other(tellsAddress(*m_stranger)), mute(silent()), rude([](Visitor& visitor) { visitor.reset(); }),
            page([](Visitor& visitor) { visitor.listen(); visitor.plain("HTTP/1.1 400 Bad Request\r\n\r\n"); visitor.leave(); }),
            names(knows({ { "intranet.example.com", 1, address("10.20.0.80") } }));
        const auto round = [&] {
            for (const auto good : { "10.20.0.80", "10.20.0.99" }) check(m_link, asNameServer(names), recorded({ leadsTo("intranet.example.com", good) }), 1500);
            check(m_link, asNameServer(mute), recorded({ leadsTo("intranet.example.com", "10.20.0.80") }), 10);
            for (const CheckServer& server : { CheckServer(right), CheckServer(other), CheckServer(rude), CheckServer(page) }) ask(server);
            ask(mute, true, 10);
            checkAll(m_link, { rude, page, right }, theKey());
            std::atomic<bool> cancelled { false };
            std::thread stopper([&] { std::this_thread::sleep_for(std::chrono::milliseconds(5)); cancelled = true; });
            checkAll(m_link, { mute, mute }, theKey(), &cancelled);
            stopper.join();
            auto link = m_link;
            link.index = 0x7ffffff0;
            check(link, right, theKey(), 100);
        };
        round();
        QTest::qWait(50);
        const int before = openDescriptors();
        for (int i = 0; i < 20; ++i) round();
        // Every round has a dozen connections. Windows counts other things as well.
        QTRY_VERIFY2_WITH_TIMEOUT(openDescriptors() <= before + 10, qPrintable(QStringLiteral("%1 -> %2").arg(before).arg(openDescriptors())), 1000);
    }
};

QTEST_GUILESS_MAIN(OfficeCheckTest)
#include "OfficeCheckTest.moc"
