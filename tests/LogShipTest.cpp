// SPDX-License-Identifier: GPL-2.0-or-later
// The log of the service for a server of the company. What is decided is asked
// without any network: when, what, how much, and what an answer does to it. The
// way to the server is walked on this computer alone: a name server and a web
// server with TLS on the loopback address, with keys made when the test starts.
// The service around it is made up, the files are real ones in a temporary
// directory.
#include "FakeOffice.h"
#include "TrustedDirectory.h"

#include "Digest.h"
#include "LogSend.h"
#include "LogShip.h"
#include "LogShipper.h"
#include "ServiceLog.h"
#include "SupportReport.h"

#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonDocument>
#include <QDir>
#include <QDirIterator>
#include <QFileInfo>
#include <QMutex>
#include <QRandomGenerator>
#include <QScopeGuard>
#include <QNetworkInterface>
#include <QProcess>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTest>
#include <QThread>
#include <QTimeZone>
#include <arpa/inet.h>
#include <fcntl.h>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <atomic>
#include <csignal>
#include <ctime>
#include <thread>

using namespace LogShip;

namespace {

const SupportReport::Cleaner nobody{SupportReport::Names{}};

bool readable(int socket, int ms)
{
    fd_set set;
    FD_ZERO(&set);
    FD_SET(socket, &set);
    timeval limit{ms / 1000, (ms % 1000) * 1000};
    return ::select(socket + 1, &set, nullptr, nullptr, &limit) > 0;
}

// A socket on the loopback address at a port the system chooses.
int loopback(int type, quint16& port)
{
    const int socket = ::socket(AF_INET, type, 0);
    sockaddr_in name{};
    name.sin_family = AF_INET;
    name.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof(name);
    if (socket < 0 || ::bind(socket, reinterpret_cast<sockaddr*>(&name), size) != 0
        || ::getsockname(socket, reinterpret_cast<sockaddr*>(&name), &size) != 0) return -1;
    port = ntohs(name.sin_port);
    return socket;
}

// A key with a certificate that it signed itself, for a name or an address.
class Identity {
public:
    explicit Identity(const QByteArray& address = "127.0.0.1")
    {
        gnutls_x509_privkey_init(&m_key);
        gnutls_x509_privkey_generate(m_key, GNUTLS_PK_ECDSA, GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0);
        unsigned char serial[8];
        gnutls_rnd(GNUTLS_RND_NONCE, serial, sizeof(serial));
        serial[0] = (serial[0] & 0x7f) | 0x01;
        const auto now = std::time(nullptr);
        in_addr bytes{};
        ::inet_pton(AF_INET, address.constData(), &bytes);
        gnutls_x509_crt_init(&m_certificate);
        gnutls_x509_crt_set_version(m_certificate, 3);
        gnutls_x509_crt_set_dn_by_oid(m_certificate, GNUTLS_OID_X520_COMMON_NAME, 0, "logs", 4);
        gnutls_x509_crt_set_key(m_certificate, m_key);
        gnutls_x509_crt_set_serial(m_certificate, serial, sizeof(serial));
        gnutls_x509_crt_set_activation_time(m_certificate, now - 86400);
        gnutls_x509_crt_set_expiration_time(m_certificate, now + 86400);
        gnutls_x509_crt_set_basic_constraints(m_certificate, 1, -1);
        gnutls_x509_crt_set_subject_alt_name(m_certificate, GNUTLS_SAN_IPADDRESS, &bytes, sizeof(bytes), GNUTLS_FSAN_SET);
        gnutls_x509_crt_sign2(m_certificate, m_certificate, m_key, GNUTLS_DIG_SHA256, 0);
        gnutls_certificate_allocate_credentials(&m_credentials);
        m_ready = gnutls_certificate_set_x509_key(m_credentials, &m_certificate, 1, m_key) >= 0;
        // The pin as an administrator gets it: the hash of the public key's DER form.
        gnutls_pubkey_t pubkey = nullptr;
        gnutls_datum_t der{nullptr, 0};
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
    // The key as a server of its own wants it, readable by this account only.
    QString keyFile(const QString& path) const
    {
        gnutls_datum_t pem{nullptr, 0};
        gnutls_x509_privkey_export2(m_key, GNUTLS_X509_FMT_PEM, &pem);
        QFile file(path);
        if (file.open(QIODevice::WriteOnly)) {
            file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
            file.write(reinterpret_cast<const char*>(pem.data), pem.size);
        }
        gnutls_free(pem.data);
        return path;
    }
    // The certificate as a list of trusted authorities; the path of the file.
    QString authorities(const QString& path) const
    {
        gnutls_datum_t pem{nullptr, 0};
        gnutls_x509_crt_export2(m_certificate, GNUTLS_X509_FMT_PEM, &pem);
        QFile file(path);
        if (file.open(QIODevice::WriteOnly)) file.write(reinterpret_cast<const char*>(pem.data), pem.size);
        gnutls_free(pem.data);
        return path;
    }

private:
    gnutls_x509_privkey_t m_key = nullptr;
    gnutls_x509_crt_t m_certificate = nullptr;
    gnutls_certificate_credentials_t m_credentials = nullptr;
    QByteArray m_pin;
    bool m_ready = false;
};

// A web server with TLS on the loopback address. It takes one request from
// whoever connects and answers what the test has told it to.
class Server {
public:
    explicit Server(const Identity& identity) : m_identity(identity)
    {
        m_socket = loopback(SOCK_STREAM, m_port);
        ::listen(m_socket, 8);
        m_thread = std::thread([this] { run(); });
    }
    ~Server()
    {
        m_stop = true;
        m_thread.join();
        ::close(m_socket);
    }
    quint16 port() const { return m_port; }
    // Empty: it listens and says nothing.
    void answer(const QByteArray& text) { QMutexLocker lock(&m_mutex); m_answer = text; }
    int connections() const { QMutexLocker lock(&m_mutex); return m_connections; }
    QList<QByteArray> requests() const { QMutexLocker lock(&m_mutex); return m_requests; }

private:
    void run()
    {
        while (!m_stop) {
            if (!readable(m_socket, 20)) continue;
            const int visitor = ::accept(m_socket, nullptr, nullptr);
            if (visitor < 0) continue;
            const int on = 1;
            ::setsockopt(visitor, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
            { QMutexLocker lock(&m_mutex); ++m_connections; }
            talk(visitor);
            ::close(visitor);
        }
    }
    void talk(int visitor)
    {
        gnutls_session_t session = nullptr;
        gnutls_init(&session, GNUTLS_SERVER);
        gnutls_priority_set_direct(session, "NORMAL", nullptr);
        gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, m_identity.credentials());
        gnutls_transport_set_int(session, visitor);
        gnutls_handshake_set_timeout(session, 3000);
        int code;
        do code = gnutls_handshake(session); while (code < 0 && !gnutls_error_is_fatal(code) && !m_stop);
        if (code == 0) {
            QByteArray request;
            qsizetype expected = -1;
            for (QElapsedTimer clock = started(); clock.elapsed() < 3000 && !m_stop;) {
                if (!gnutls_record_check_pending(session) && !readable(visitor, 20)) continue;
                char buffer[4096];
                const auto got = gnutls_record_recv(session, buffer, sizeof(buffer));
                if (got == GNUTLS_E_AGAIN || got == GNUTLS_E_INTERRUPTED) continue;
                if (got <= 0) break;
                request.append(buffer, qsizetype(got));
                if (const auto end = request.indexOf("\r\n\r\n"); expected < 0 && end >= 0) {
                    const auto length = request.indexOf("Content-Length: ");
                    expected = end + 4 + (length < 0 ? 0 : request.mid(length + 16, request.indexOf('\r', length) - length - 16).toLongLong());
                }
                if (expected >= 0 && request.size() >= expected) break;
            }
            QByteArray answer;
            {
                QMutexLocker lock(&m_mutex);
                if (!request.isEmpty()) m_requests << request;
                answer = m_answer;
            }
            if (!answer.isEmpty()) {
                gnutls_record_send(session, answer.constData(), size_t(answer.size()));
                gnutls_bye(session, GNUTLS_SHUT_WR);
            }
            // Until the visitor has gone, or the test.
            char ignored[256];
            while (!m_stop) if (readable(visitor, 10) && ::recv(visitor, ignored, sizeof(ignored), 0) <= 0) break;
        }
        gnutls_deinit(session);
    }
    static QElapsedTimer started() { QElapsedTimer clock; clock.start(); return clock; }

    const Identity& m_identity;
    int m_socket = -1;
    quint16 m_port = 0;
    std::atomic<bool> m_stop{false};
    std::thread m_thread;
    mutable QMutex m_mutex;
    QByteArray m_answer = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    int m_connections = 0;
    QList<QByteArray> m_requests;
};

// A name server on the loopback address that knows one name.
class NameServer {
public:
    NameServer(const QByteArray& name, const QByteArray& address) : m_name(name)
    {
        ::inet_pton(AF_INET, address.constData(), &m_address);
        m_socket = loopback(SOCK_DGRAM, m_port);
        m_thread = std::thread([this] { run(); });
    }
    ~NameServer()
    {
        m_stop = true;
        m_thread.join();
        ::close(m_socket);
    }
    quint16 port() const { return m_port; }
    int questions() const { return m_questions; }

private:
    void run()
    {
        while (!m_stop) {
            if (!readable(m_socket, 20)) continue;
            char bytes[512];
            sockaddr_in from{};
            socklen_t size = sizeof(from);
            const auto got = ::recvfrom(m_socket, bytes, sizeof(bytes), 0, reinterpret_cast<sockaddr*>(&from), &size);
            if (got < 17) continue;
            ++m_questions;
            const QByteArray question(bytes, qsizetype(got));
            // The name in the question, label by label.
            QByteArray name;
            qsizetype at = 12;
            while (at < question.size() && question.at(at)) {
                if (!name.isEmpty()) name += '.';
                name += question.mid(at + 1, uchar(question.at(at)));
                at += 1 + uchar(question.at(at));
            }
            const bool known = name == m_name, address = known && at + 2 < question.size() && question.at(at + 1) == 0 && question.at(at + 2) == 1;
            QByteArray answer = question.left(2);
            answer += char(0x81); answer += char(known ? 0x80 : 0x83);
            answer += QByteArray("\0\1", 2) + QByteArray(address ? "\0\1" : "\0\0", 2) + QByteArray(4, '\0');
            answer += question.mid(12, at + 5 - 12);
            if (address) answer += QByteArray("\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4", 12) + QByteArray(reinterpret_cast<const char*>(&m_address), 4);
            ::sendto(m_socket, answer.constData(), size_t(answer.size()), 0, reinterpret_cast<sockaddr*>(&from), size);
        }
    }

    const QByteArray m_name;
    in_addr m_address{};
    int m_socket = -1;
    quint16 m_port = 0;
    std::atomic<bool> m_stop{false};
    std::atomic<int> m_questions{0};
    std::thread m_thread;
};

// The server that comes with the program (contrib/log-server), started on the
// loopback address with a key made for the test, and what it has stored.
class TheirServer {
public:
    static QString script() { return qEnvironmentVariable("OCGUI_LOG_SERVER", QStringLiteral(OCGUI_SOURCE_DIR "/contrib/log-server/log_server.py")); }
    ~TheirServer()
    {
        if (m_process.state() == QProcess::NotRunning) return;
        m_process.terminate();
        if (!m_process.waitForFinished(5000)) m_process.kill();
        m_process.waitForFinished(5000);
    }
    bool start(const QStringList& more = {})
    {
        ::close(loopback(SOCK_STREAM, m_port));
        m_process.setProcessChannelMode(QProcess::MergedChannels);
        m_process.start(QStringLiteral(OCGUI_PYTHON), QStringList{"-B", script(), "--dir", store(), "--cert", identity.authorities(directory.filePath("server.pem")),
            "--key", identity.keyFile(directory.filePath("server.key")), "--listen", QStringLiteral("127.0.0.1:%1").arg(m_port)} + more);
        if (!m_process.waitForStarted()) return false;
        // On macOS a refused connection is "connected" for a moment, to nobody.
        return QTest::qWaitFor([this] { QTcpSocket probe; probe.connectToHost(QHostAddress::LocalHost, m_port); return probe.waitForConnected(200) && probe.peerPort(); }, 15000);
    }
    // Everything it has printed so far.
    QByteArray said() { m_said += m_process.readAll(); return m_said; }
    QString store() const { return directory.filePath("store"); }
    // The way to it. The service goes through its tunnel to the server of
    // office.json; here the loopback interface is the tunnel, and the key of
    // this server is the one that "keys" names.
    LogSend::Way way(LogSend::Way way = {}) const
    {
        way.server.host = QStringLiteral("127.0.0.1");
        way.server.port = m_port;
        way.server.keys = {identity.pin()};
        if (way.server.path.isEmpty()) way.server.path = QStringLiteral("/upload");
        way.own = QStringList{QStringLiteral("127.0.0.1")};
        way.tunnel.clear();
        for (const auto& one : QNetworkInterface::allInterfaces())
            for (const auto& entry : one.addressEntries()) if (entry.ip() == QHostAddress(QHostAddress::LocalHost)) way.tunnel = one.name();
        return way;
    }
    LogSend::Reply take(const QByteArray& packed) const { return LogSend::post(way(), packed, nullptr, 15000); }
    // The files it has made, as paths below its folder.
    QStringList files() const
    {
        QStringList found;
        for (QDirIterator all(store(), QDir::Files | QDir::Hidden, QDirIterator::Subdirectories); all.hasNext();) found << QDir(store()).relativeFilePath(all.next());
        found.sort();
        return found;
    }
    QByteArray contents(const QString& folder, const char* kind) const
    {
        QByteArray all;
        for (const auto& name : files()) {
            QFile file(QDir(store()).filePath(name));
            if ((folder.isEmpty() || name.startsWith(folder + QLatin1Char('/'))) && name.endsWith(QLatin1String(kind)) && file.open(QIODevice::ReadOnly)) all += file.readAll();
        }
        return all;
    }
    // The log of a person at a computer as "grep" gets it, without the line the server puts above every upload.
    QByteArray text(const QString& folder) const
    {
        QByteArray lines;
        for (const auto& line : contents(folder, ".log").split('\n')) if (!line.isEmpty() && !line.startsWith("=== ")) lines += line + '\n';
        return lines;
    }
    QList<QByteArray> headings(const QString& folder) const
    {
        QList<QByteArray> lines;
        for (const auto& line : contents(folder, ".log").split('\n')) if (line.startsWith("=== ")) lines << line;
        return lines;
    }
    // Its JSON lines of one kind: "upload", "session", "journal".
    QList<QJsonObject> records(const QString& folder, const char* kind) const
    {
        QList<QJsonObject> found;
        for (const auto& line : contents(folder, ".jsonl").split('\n')) {
            const auto record = QJsonDocument::fromJson(line).object();
            if (record.value("record").toString() == QLatin1String(kind)) found << record;
        }
        return found;
    }

    QTemporaryDir directory;
    const Identity identity;

private:
    QProcess m_process;
    QByteArray m_said;
    quint16 m_port = 0;
};

// A zlib stream that packs nothing: as long as the test wants it, to the byte.
QByteArray stored(const QByteArray& body)
{
    QByteArray stream("\x78\x01", 2);
    for (qsizetype at = 0; at < body.size() || at == 0; at += 65535) {
        const auto piece = body.mid(at, 65535);
        const quint16 size = quint16(piece.size());
        stream += char(at + 65535 >= body.size() ? 1 : 0);
        stream += char(size & 0xff); stream += char(size >> 8); stream += char(~size & 0xff); stream += char((~size >> 8) & 0xff);
        stream += piece;
    }
    quint32 low = 1, high = 0;
    for (const auto byte : body) { low = (low + uchar(byte)) % 65521; high = (high + low) % 65521; }
    const quint32 sum = high << 16 | low;
    for (int shift = 24; shift >= 0; shift -= 8) stream += char(sum >> shift & 0xff);
    return stream;
}

// A file of the log that exists only here.
Source file(const QByteArray& contents)
{
    Source source;
    source.size = contents.size();
    source.mark = Source::markOf(contents.left(512));
    source.read = [contents](qint64 from, qint64 size) { return contents.mid(from, size); };
    return source;
}

QByteArray lines(int first, int count, const char* word = "line")
{
    QByteArray text;
    for (int number = first; number < first + count; ++number)
        text += "2026-12-25T10:00:00.000+03:00 " + QByteArray(word) + ' ' + QByteArray::number(number) + '\n';
    return text;
}

Facts someFacts()
{
    Facts facts;
    facts.id = QString(32, QLatin1Char('1'));
    facts.installation = QString(32, QLatin1Char('2'));
    facts.reason = QStringLiteral("connected");
    facts.program = QStringLiteral("1.7.0");
    facts.system = QStringLiteral("TestOS 1 (test 1.0), arm64");
    facts.computer = QStringLiteral("laptop-7.local");
    facts.user = QStringLiteral("anna");
    facts.sent = QDateTime(QDate(2026, 12, 25), QTime(10, 0, 12), QTimeZone::fromSecondsAheadOfUtc(3 * 3600));
    facts.vpn = {{"way", "ikev2"}, {"gateway", "vpn.example.com"}, {"address", "10.20.99.7"}, {"since", "2026-12-25T09:59:12+03:00"}};
    return facts;
}

QJsonObject json(const QByteArray& text) { return QJsonDocument::fromJson(text).object(); }

} // namespace

class LogShipTest : public QObject {
    Q_OBJECT

    // The service around the shipper: a file of the administrator, a log, a
    // clock the test turns, and a server that is one variable.
    struct Rig {
        QTemporaryDir directory;
        World world;
        std::unique_ptr<OfficeMode> office;
        std::unique_ptr<LogShipper> shipper;
        qint64 running = 5000;
        QDateTime wall{QDate(2026, 12, 25), QTime(10, 0), QTimeZone::fromSecondsAheadOfUtc(3 * 3600)};
        QMutex mutex;
        LogSend::Reply reply{200, {}, {}};
        // Set: the upload really goes somewhere, and this is the answer.
        std::function<LogSend::Reply(const LogSend::Way&, const QByteArray& packed)> wire;
        QList<LogSend::Way> ways;
        QList<QByteArray> packs;
        QStringList said;

        QString path(const char* name) const { return directory.filePath(QLatin1String(name)); }
        QString stateFile() const { return path("log-upload.json"); }
        void put(const char* name, const QByteArray& text, bool append = false)
        {
            QFile file(path(name));
            QVERIFY(file.open(append ? QIODevice::WriteOnly | QIODevice::Append : QIODevice::WriteOnly | QIODevice::Truncate));
            file.write(text);
        }
        void write(const QByteArray& text) { put("service.log", text, true); }
        // A new process of the service on the same computer.
        void begin(const QByteArray& logs = "\"logs\":{\"url\":\"https://logs.example.com/upload\"}")
        {
            shipper.reset();
            office.reset();
            put("office.json", policy(logs));
            office = std::make_unique<OfficeMode>(path("office.json"), directory.path(), world.environment());
            office->load();
            LogShipper::Environment environment;
            environment.running = [this] { return running; };
            environment.now = [this] { return wall; };
            environment.log = [files = QStringList{path("service.log.previous"), path("service.log")}](const Position& done, qsizetype most) {
                return LogShipper::systemLog(files, done, most);
            };
            environment.send = [this](const LogSend::Way& way, const QByteArray& packed, const std::atomic<bool>*) {
                QMutexLocker lock(&mutex);
                ways << way;
                packs << packed;
                return wire ? wire(way, packed) : reply;
            };
            environment.program = QStringLiteral("1.7.0");
            environment.platform = QStringLiteral("TestOS 1");
            environment.computer = QStringLiteral("laptop-7");
            environment.timer = false;
            shipper = std::make_unique<LogShipper>(office.get(), stateFile(), environment);
            shipper->setLog([this](const QString& line) { said << line; });
            shipper->look();
        }
        void connectVpn(const QString& login = QStringLiteral("anna"))
        {
            shipper->sessionBegan(QStringLiteral("vpn.example.com"));
            shipper->sessionEvent({{"event", "way"}, {"way", QJsonObject{{"type", "ikev2"}}}}, login);
            shipper->sessionEvent({{"event", "tunnel"}, {"name", "utun7"}}, login);
            shipper->sessionEvent({{"event", "connected"}, {"ip", "10.20.99.7"}, {"ip6", ""}, {"dns", "10.20.0.2, 10.20.0.3"},
                {"way", QJsonObject{{"type", "ikev2"}}}}, login);
        }
        // Until an upload that has begun is over and the shipper knows it.
        void settle()
        {
            for (int round = 0; round < 200 && shipper->m_plan.busy(); ++round) {
                // Not waitForFinished(): that does the work itself when no thread has begun it.
                while (!shipper->m_task.isFinished()) QThread::usleep(200);
                QCoreApplication::processEvents();
                QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
            }
        }
        void pass(qint64 seconds)
        {
            running += seconds * 1000;
            wall = wall.addSecs(seconds);
            shipper->look();
            settle();
        }
        int sent() { QMutexLocker lock(&mutex); return int(packs.size()); }
        QJsonObject body(int index) { QMutexLocker lock(&mutex); return json(unpack(packs.value(index))); }
        QString text(int index) { return body(index).value("log").toObject().value("text").toString(); }
        State state() const
        {
            QFile file(stateFile());
            return file.open(QIODevice::ReadOnly) ? State::parse(file.readAll()) : State();
        }
    };

    // What the server has written down of one upload against what was sent.
    // Empty: nothing is missing and nothing was changed.
    static QString keptDiffers(const TheirServer& server, const QString& folder, const QJsonObject& sent)
    {
        const auto id = sent.value("id").toString();
        const auto compact = [](const QJsonValue& value) {
            return QString::fromUtf8(value.isArray() ? QJsonDocument(value.toArray()).toJson(QJsonDocument::Compact) : QJsonDocument(value.toObject()).toJson(QJsonDocument::Compact));
        };
        QJsonObject kept;
        for (const auto& record : server.records(folder, "upload")) if (record.value("id").toString() == id) kept = record;
        if (kept.isEmpty()) return QStringLiteral("the upload %1 is not in %2: %3").arg(id, folder, server.files().join(' '));
        // What the server adds: when it came and from where.
        if (!QDateTime::fromString(kept.take("received").toString(), Qt::ISODate).isValid() || kept.take("address").toString() != "127.0.0.1" || kept.take("record").toString() != "upload")
            return QStringLiteral("the server did not say when and from where");
        auto expected = sent;
        auto log = sent.value("log").toObject();
        const auto text = log.take("text").toString();
        log.insert("lines", int(text.count(QLatin1Char('\n'))));
        expected.insert("log", log);
        expected.insert("sessions", int(sent.value("sessions").toArray().size()));
        expected.insert("journal", int(sent.value("journal").toArray().size()));
        if (kept != expected) return QStringLiteral("kept %1\nsent %2").arg(compact(kept), compact(expected));
        // Every connection attempt and every entry of the journal has a line of its own.
        for (const auto& [kind, field] : {std::pair{"session", "sessions"}, std::pair{"journal", "journal"}}) {
            QJsonArray entries;
            for (const auto& record : server.records(folder, kind)) if (record.value("id").toString() == id) entries.append(record.value(QLatin1String(kind)));
            if (entries != sent.value(QLatin1String(field)).toArray()) return QStringLiteral("%1: kept %2\nsent %3").arg(QLatin1String(field), compact(entries), compact(sent.value(QLatin1String(field))));
        }
        // And the text says above its lines where in the log they stand.
        if (!text.isEmpty()) {
            const auto above = QStringLiteral(" 127.0.0.1 upload %1 from %2 skipped %3 ===").arg(id).arg(qint64(log.value("from").toDouble())).arg(qint64(log.value("skipped").toDouble())).toUtf8();
            bool found = false;
            for (const auto& heading : server.headings(folder)) found |= heading.endsWith(above);
            if (!found) return QStringLiteral("no line \"%1\" in the text").arg(QString::fromUtf8(above));
        }
        return {};
    }

private slots:
    void initTestCase() { ::signal(SIGPIPE, SIG_IGN); }

    // --- what an answer means ----------------------------------------------
    void theFirstLineOfAnAnswerIsRead()
    {
        QCOMPARE(status("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), 200);
        QCOMPARE(status("HTTP/1.0 503 Service Unavailable\r\n"), 503);
        QCOMPARE(status("HTTP/1.1 204\r\n"), 204);
        QCOMPARE(status("HTTP/1.1 413 "), 413);
        for (const auto wrong : {"", "HTTP/1.1 20", "HTTP/1.1 2000 OK\r\n", "HTTP/1.1 OK 200\r\n", "HTTP/2 200 OK\r\n", "http/1.1 200 OK\r\n",
                 "SSH-2.0-OpenSSH_9.6\r\n", "<html>HTTP/1.1 200 OK", "HTTP/1.1 099 x\r\n", "HTTP/1.1  200 OK\r\n", "HTTP/1.1 2x0 OK\r\n",
                 "HTTP/2.0 200 OK\r\n", "HTTP/1.2 200 OK\r\n", "HTTP/x.y 200 OK\r\n"})
            QVERIFY2(status(wrong) == 0, wrong);
    }
    void theAnswerDecidesWhatHappensToThePart()
    {
        for (const int taken : {200, 201, 202, 204, 299}) QVERIFY2(outcome(taken) == Outcome::Taken, qPrintable(QString::number(taken)));
        // The server may be better tomorrow; a redirect is not followed, and
        // "too many" and "too slow" say nothing against the part.
        for (const int later : {0, 100, 301, 302, 307, 408, 429, 500, 502, 503, 504, 599, 600})
            QVERIFY2(outcome(later) == Outcome::Later, qPrintable(QString::number(later)));
        for (const int dropped : {400, 401, 403, 404, 405, 409, 415, 422, 499}) QVERIFY2(outcome(dropped) == Outcome::Dropped, qPrintable(QString::number(dropped)));
        QVERIFY(outcome(413) == Outcome::TooLarge);
    }

    // --- when --------------------------------------------------------------
    void anUploadIsDueAMinuteAfterTheConnectionAndThenEveryFewHours()
    {
        constexpr qint64 hours = 2 * 3600 * 1000;
        Plan plan;
        QCOMPARE(plan.next(), -1); // no tunnel, nothing to send through
        plan.connected(1000);
        QCOMPARE(plan.next(), 61000);
        plan.connected(30000); // said again while it is up: nothing changes
        QCOMPARE(plan.next(), 61000);
        QCOMPARE(plan.begin(61000), QStringLiteral("connected"));
        QVERIFY(plan.busy());
        QCOMPARE(plan.next(), -1); // one at a time
        plan.end(62000, Outcome::Taken, hours);
        QVERIFY(!plan.busy());
        QCOMPARE(plan.next(), 62000 + hours);
        QCOMPARE(plan.begin(62000 + hours), QStringLiteral("timer"));
        plan.end(63000 + hours, Outcome::Dropped, hours);
        QCOMPARE(plan.next(), 63000 + 2 * hours);
        plan.disconnected();
        QCOMPARE(plan.next(), -1);
    }
    void neverSoonerThanTenMinutesAfterTheOneBefore()
    {
        constexpr qint64 hours = 3600 * 1000;
        Plan plan;
        plan.connected(0);
        QCOMPARE(plan.begin(60000), QStringLiteral("connected"));
        plan.end(61000, Outcome::Taken, hours);
        // A connection that comes and goes every minute.
        plan.disconnected();
        plan.connected(100000);
        QCOMPARE(plan.next(), 60000 + pauseMs);
        QCOMPARE(plan.begin(60000 + pauseMs), QStringLiteral("connected"));
        plan.end(61000 + pauseMs, Outcome::Taken, hours);
        // A service that was started again knows when the one before has tried.
        Plan restarted;
        restarted.triedAt(-200000);
        restarted.connected(5000);
        QCOMPARE(restarted.next(), -200000 + pauseMs);
        Plan fresh;
        fresh.triedAt(-pauseMs - 500000);
        fresh.connected(5000);
        QCOMPARE(fresh.next(), 5000 + afterConnectMs);
    }
    void aFailureIsTriedOnceMoreAndThenAtItsTime()
    {
        constexpr qint64 hours = 2 * 3600 * 1000;
        Plan plan;
        plan.connected(0);
        QCOMPARE(plan.begin(60000), QStringLiteral("connected"));
        plan.end(90000, Outcome::Later, hours);
        QCOMPARE(plan.next(), 90000 + pauseMs);
        // Nothing has arrived since the connection: it is still the first one.
        QCOMPARE(plan.begin(90000 + pauseMs), QStringLiteral("connected"));
        plan.end(700000, Outcome::Later, hours);
        QCOMPARE(plan.next(), 700000 + hours);
        plan.begin(700000 + hours);
        plan.end(700000 + hours, Outcome::Later, hours);
        QCOMPARE(plan.next(), 700000 + hours + pauseMs);
        plan.begin(700000 + hours + pauseMs);
        plan.end(700000 + hours + pauseMs, Outcome::Taken, hours);
        QCOMPARE(plan.next(), 700000 + 2 * hours + pauseMs);
        QCOMPARE(plan.begin(700000 + 2 * hours + pauseMs), QStringLiteral("timer"));
        // Too large: half as much in ten minutes, however often.
        for (qint64 now = 700000 + 2 * hours + pauseMs + 1000, round = 0; round < 3; ++round, now += pauseMs) {
            plan.end(now, Outcome::TooLarge, hours);
            QCOMPARE(plan.next(), now + pauseMs);
            plan.begin(now + pauseMs);
        }
    }
    void aTunnelThatWaitsForItsServerSendsNothing()
    {
        Plan plan;
        plan.connected(0);
        plan.waits(true);
        QCOMPARE(plan.next(), -1);
        plan.waits(false);
        QCOMPARE(plan.next(), afterConnectMs);
    }

    // --- the lines of the log ------------------------------------------------
    void theLinesSinceTheLastUploadAreTaken()
    {
        auto log = lines(1, 3);
        auto taken = take({file(log)}, {}, mostText);
        QCOMPARE(taken.text, log);
        QCOMPARE(taken.from, 0);
        QCOMPARE(taken.skipped, 0);
        QCOMPARE(taken.next.offset, log.size());
        QCOMPARE(taken.next.total, log.size());
        // Nothing new: nothing, and the place stays.
        auto again = take({file(log)}, taken.next, mostText);
        QVERIFY(again.text.isEmpty() && again.next == taken.next);
        // A line that is still being written waits for its end.
        const auto more = lines(4, 2);
        again = take({file(log + more + "2026-12-25T10:00:01.000+03:00 half a li")}, taken.next, mostText);
        QCOMPARE(again.text, more);
        QCOMPARE(again.from, log.size());
        QCOMPARE(again.next.total, log.size() + more.size());
        const auto whole = log + more + "2026-12-25T10:00:01.000+03:00 half a line\n";
        const auto last = take({file(whole)}, again.next, mostText);
        QCOMPARE(last.text, QByteArray("2026-12-25T10:00:01.000+03:00 half a line\n"));
        QCOMPARE(last.next.total, whole.size());
        // No file, an empty one, one without a whole line: nothing, and no harm.
        for (const auto& files : {QList<Source>{}, QList<Source>{file("")}, QList<Source>{file("no end")}}) {
            const auto none = take(files, {}, mostText);
            QVERIFY(none.text.isEmpty() && none.next.total == 0 && none.next.offset == 0 && none.skipped == 0);
        }
    }
    void aNewFileOfTheLogIsFollowed()
    {
        const auto first = lines(1, 100), second = lines(101, 50, "other"), third = lines(151, 20, "third");
        const auto begun = take({file(first)}, {}, mostText).next;
        // The service has begun a new file: the rest of the old one, then the new one.
        const auto more = lines(500, 3);
        auto taken = take({file(first + more), file(second)}, begun, mostText);
        QCOMPARE(taken.text, more + second);
        QCOMPARE(taken.from, first.size());
        QCOMPARE(taken.next.file, Source::markOf(second));
        QCOMPARE(taken.next.offset, second.size());
        QCOMPARE(taken.next.total, first.size() + more.size() + second.size());
        // The new file has no whole line yet: the place stays in the old one, at its end.
        auto between = take({file(first + more), file("2026-12-25T11:00")}, begun, mostText);
        QCOMPARE(between.text, more);
        QCOMPARE(between.next.file, Source::markOf(first));
        QCOMPARE(between.next.offset, first.size() + more.size());
        QCOMPARE(take({file(first + more), file(second)}, between.next, mostText).text, second);
        // Nothing left in the old one and nothing whole in the new one: not a line twice.
        const auto still = take({file(first + more), file("2026-12-25T11:00")}, between.next, mostText);
        QVERIFY(still.text.isEmpty() && still.next == between.next);
        // The old file is gone and the one after it is the old one now.
        auto moved = take({file(second), file(third)}, taken.next, mostText);
        QCOMPARE(moved.text, third);
        QCOMPARE(moved.from, taken.next.total);
        // Two new files since: whatever is there is new, nobody knows what was lost.
        const auto fourth = lines(900, 5, "fourth"), fifth = lines(905, 5, "fifth");
        auto lost = take({file(fourth), file(fifth)}, begun, mostText);
        QCOMPARE(lost.text, fourth + fifth);
        QCOMPARE(lost.from, begun.total);
        // A file that begins like the one before and is another one: its lines
        // are new from the first.
        auto same = first;
        same.replace("line 100\n", "LINE 100\n");
        QCOMPARE(take({file(same + more)}, begun, mostText).text, same + more);
        // A file that has become shorter is a new one as well.
        QCOMPARE(take({file(lines(1, 10))}, begun, mostText).text, lines(1, 10));
    }
    // The file with the place is gone, deleted under the service or begun anew
    // where it was, and the one before it lies there as it did: that one was
    // sent long ago and is not new a second time.
    void theFileBeforeIsNotNewASecondTime()
    {
        const auto older = lines(1, 100, "older"), present = lines(101, 50), anew = lines(151, 20, "anew");
        const auto done = take({file(older), file(present)}, {}, mostText);
        QCOMPARE(done.text, older + present);
        QCOMPARE(done.next.file, Source::markOf(present));
        QCOMPARE(done.next.before, Source::markOf(older));
        auto taken = take({file(older), file(anew)}, done.next, mostText);
        QCOMPARE(taken.text, anew);
        QCOMPARE(taken.from, done.next.total);
        QCOMPARE(taken.skipped, 0);
        QCOMPARE(taken.next.file, Source::markOf(anew));
        QCOMPARE(taken.next.offset, anew.size());
        QCOMPARE(taken.next.before, Source::markOf(older));
        QVERIFY(take({file(older), file(anew)}, taken.next, mostText).text.isEmpty());
        // Gone, and no new one yet, or one without a whole line: nothing, and
        // the place is the end of the one before.
        for (const auto& files : {QList<Source>{file(older)}, QList<Source>{file(older), file("2026-12-25T11:00")}}) {
            const auto none = take(files, done.next, mostText);
            QVERIFY(none.text.isEmpty());
            QCOMPARE(none.next.file, Source::markOf(older));
            QCOMPARE(none.next.offset, older.size());
            QCOMPARE(none.next.total, done.next.total);
            QCOMPARE(take({file(older), file(anew)}, none.next, mostText).text, anew);
            QVERIFY(take({file(older)}, none.next, mostText).next == none.next);
        }
        // The one small file keeps it for the next start of the service.
        State state = State::parse("");
        state.log = done.next;
        QVERIFY(State::parse(state.file()).log == done.next);
        QCOMPARE(take({file(older), file(anew)}, State::parse(state.file()).log, mostText).text, anew);
        // Two new files are two new files, as they were.
        const auto fourth = lines(900, 5, "fourth"), fifth = lines(905, 5, "fifth");
        QCOMPARE(take({file(fourth), file(fifth)}, done.next, mostText).text, fourth + fifth);
        // A place in the older of two files has none before it.
        QVERIFY(take({file(older), file("2026-12-25T11:00")}, {}, mostText).next.before.isEmpty());
    }
    // The limits of the log (ServiceLog.h) and the place of the upload, with
    // real files and the real change of the file: whatever happens to the
    // file, no line goes twice, and what is written afterwards arrives.
    void whateverHappensToTheFileOfTheLogNoLineGoesTwice()
    {
        QTemporaryDir directory;
        const auto log = directory.filePath("service.log"), before = ServiceLog::previous(log);
        std::atomic<int> file{::open(QFile::encodeName(log).constData(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644)};
        QVERIFY(file >= 0);
        constexpr qint64 most = 20000;
        ServiceLog::follow(log, &file, most);
        const auto end = qScopeGuard([&file] { ServiceLog::follow({}, nullptr); ::close(file.load()); });
        int written = 0;
        const auto write = [&](int count) {
            for (int number = 0; number < count; ++number) {
                const auto text = "2026-12-25T10:00:00.000+03:00 line " + QByteArray::number(++written) + '\n';
                if (::write(file.load(), text.constData(), size_t(text.size())) != ssize_t(text.size())) return false;
                ServiceLog::written();
            }
            return true;
        };
        Position place;
        QList<int> arrived;
        // One upload: the numbers of its lines, and the place moves on as after a "taken".
        const auto upload = [&] {
            const auto taken = LogShipper::systemLog({before, log}, place, mostText);
            place = taken.next;
            QList<int> numbers;
            for (const auto& line : taken.text.split('\n')) if (!line.isEmpty()) numbers << line.mid(line.lastIndexOf(' ') + 1).toInt();
            arrived << numbers;
            return numbers;
        };
        const auto numbers = [](int first, int last) { QList<int> list; for (int number = first; number <= last; ++number) list << number; return list; };

        // A new file once the limit is passed, the old one under its other name.
        QVERIFY(write(300));
        QCOMPARE(upload(), numbers(1, 300));
        QVERIFY(write(600));
        QVERIFY(QFile::exists(before) && QFileInfo(log).size() < most);
        QCOMPARE(upload(), numbers(301, 900));

        // Deleted under the service. Until the service begins it anew there is
        // nothing to send, and afterwards only what was written since: the
        // file before, sent long ago, still lies there.
        const auto older = QFileInfo(before).size();
        QVERIFY(older > 0 && QFile::remove(log));
        QCOMPARE(upload(), QList<int>());
        ServiceLog::trim();
        QVERIFY(QFile::exists(log));
        QVERIFY(write(100));
        QCOMPARE(QFileInfo(before).size(), older);
        QCOMPARE(upload(), numbers(901, 1000));

        // A name in the way: the file cannot get its other name, grows, and is
        // begun anew where it is. What was written before that and not sent yet
        // is lost; nothing comes twice.
        QVERIFY(QFile::remove(before) && QDir().mkdir(before));
        QVERIFY(write(2000));
        QVERIFY(QFileInfo(log).size() > most);
        QCOMPARE(upload(), numbers(1001, 3000));
        QVERIFY(write(4000));
        QVERIFY2(QFileInfo(log).size() < ServiceLog::utmost * most, qPrintable(QString::number(QFileInfo(log).size())));
        const auto last = upload();
        QVERIFY(!last.isEmpty() && last.first() > 3001 && last.last() == written);
        QCOMPARE(last, numbers(last.first(), written));
        // Nothing new: nothing.
        QCOMPARE(upload(), QList<int>());
        for (qsizetype index = 1; index < arrived.size(); ++index) QVERIFY2(arrived.at(index) > arrived.at(index - 1), qPrintable(QString::number(arrived.at(index))));
    }
    void tooMuchLogLosesItsOldestLines()
    {
        const auto log = lines(1, 1000);
        const auto taken = take({file(log)}, {}, 4096);
        QVERIFY(taken.text.size() <= 4096 && taken.text.size() > 4000);
        QVERIFY(taken.text.startsWith("2026-12-25T10:00:00.000+03:00 line ") && taken.text.endsWith(" line 1000\n"));
        QCOMPARE(taken.skipped, log.size() - taken.text.size());
        QCOMPARE(taken.from, taken.skipped);
        QCOMPARE(taken.next.total, log.size());
        QCOMPARE(taken.next.offset, log.size());
        // Across two files, too.
        const auto older = lines(1, 100), newer = lines(101, 100, "newer");
        const auto both = take({file(older), file(newer)}, {}, newer.size() + 100);
        QVERIFY(both.text.endsWith(newer) && both.text.size() <= newer.size() + 100 && both.text.size() > newer.size());
        QCOMPARE(both.from + both.text.size(), older.size() + newer.size());
        // What follows goes on where this ended, whatever was left out.
        const auto next = take({file(log + lines(1001, 2))}, taken.next, 4096);
        QCOMPARE(next.text, lines(1001, 2));
        QCOMPARE(next.from, log.size());
        QCOMPARE(next.skipped, 0);

        auto dropped = take({file(log)}, {}, mostText);
        const auto before = dropped;
        dropped.dropOldest(100);
        QVERIFY(dropped.text.startsWith("2026-12-25T10:00:00.000+03:00 line 4\n"));
        QCOMPARE(dropped.from + dropped.text.size(), before.text.size());
        QCOMPARE(dropped.skipped, dropped.from);
        QVERIFY(dropped.next == before.next);
        dropped.dropOldest(1 << 30);
        QVERIFY(dropped.text.isEmpty() && dropped.from == before.text.size());
    }
    void aLineLongerThanEverythingStillGoes()
    {
        const QByteArray line = QByteArray(5000, 'x') + '\n';
        auto taken = take({file(line + lines(1, 2))}, {}, 1024);
        QVERIFY(taken.text.endsWith(lines(1, 2)));
        // Never whole, and not for ever in the way either.
        const QByteArray endless(5000, 'y');
        taken = take({file(endless)}, {}, 1024);
        QCOMPARE(taken.text.size(), 1024);
        QCOMPARE(taken.next.total, endless.size());
    }

    // --- what is kept --------------------------------------------------------
    void theStateIsOneSmallFileThatForgivesEverything()
    {
        for (const auto broken : {"", "nonsense", "[]", "{\"installation\":7,\"limit\":-4,\"log\":[],\"sessions\":{\"a\":1},\"tried\":\"now\"}",
                 "{\"installation\":\"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ\",\"limit\":1e300,\"log\":{\"offset\":-1,\"total\":1.5,\"file\":\"../../etc\"}}"}) {
            const auto state = State::parse(broken);
            QVERIFY2(QRegularExpression("\\A[0-9a-f]{32}\\z").match(state.installation).hasMatch(), broken);
            QVERIFY(state.limit >= leastBody && state.limit <= mostBody);
            QVERIFY(state.log.file.isEmpty() && state.log.offset == 0 && state.log.total == 0 && state.sessions.isEmpty() && state.tried == 0);
        }
        QVERIFY(State::parse("").installation != State::parse("").installation);

        State state = State::parse("");
        state.server = "https://logs.example.com/upload";
        state.limit = 300000;
        state.log = {QByteArray(32, 'a'), QByteArray(32, 'b'), 12345, 99999999999, QByteArray(32, 'd')};
        state.journal = QByteArray(32, 'c');
        state.tried = 1766646000;
        state.sent = 1766645000;
        for (int number = 0; number < 70; ++number)
            state.add({{"started", QString::number(number)}, {"gateway", "vpn.example.com"}, {"way", "ikev2"}, {"ended", "x"}, {"end", ""}, {"lost", number},
                {"password", "hunter2"}, {"more", QJsonObject{{"deep", 1}}}});
        QCOMPARE(state.sessions.size(), mostSessions);
        QCOMPARE(state.sessions.first().toObject().value("started").toString(), QString("20"));
        const auto text = state.file();
        QVERIFY(text.size() < 16 * 1024 && !text.contains("hunter2") && !text.contains("deep"));
        const auto read = State::parse(text);
        QCOMPARE(read.installation, state.installation);
        QCOMPARE(read.server, state.server);
        QCOMPARE(read.limit, state.limit);
        QVERIFY(read.log == state.log);
        QCOMPARE(read.journal, state.journal);
        QCOMPARE(read.sessions, state.sessions);
        QVERIFY(read.tried == state.tried && read.sent == state.sent);
        QCOMPARE(read.file(), text);

        // Never more than 64 KB, whatever is in it: the oldest go first.
        State large = State::parse("");
        for (int number = 0; number < mostSessions; ++number)
            large.sessions.append(QJsonObject{{"started", QString::number(number)}, {"gateway", QString(253, QLatin1Char('g'))}, {"way", QString(253, QLatin1Char('w'))},
                {"ended", QString(253, QLatin1Char('e'))}, {"end", QString(253, QLatin1Char('x'))}, {"connected", QString(253, QLatin1Char('c'))},
                {"lost", 5}, {"padding", QString(2000, QLatin1Char('p'))}});
        QVERIFY(large.file().size() <= mostState);
        QVERIFY(json(large.file()).value("sessions").toArray().size() < mostSessions);
        QCOMPARE(json(large.file()).value("sessions").toArray().last().toObject().value("started").toString(), QString::number(mostSessions - 1));
        // And a file that is larger is not believed at all.
        QVERIFY(State::parse(text + QByteArray(mostState, ' ')).installation != state.installation);
    }
    void theAnswerMovesThePlaceOrLeavesIt()
    {
        State state = State::parse("");
        for (int number = 0; number < 3; ++number) state.add({{"started", QString::number(number)}});
        Upload upload;
        upload.body = QByteArray(400000, 'x');
        upload.log = {QByteArray(32, 'a'), QByteArray(32, 'b'), 100, 100, {}};
        upload.journal = QByteArray(32, 'c');
        upload.sessions = 2;
        const auto before = state;
        QVERIFY(!state.settle(upload, Outcome::Later));
        QVERIFY(state.log == before.log && state.journal == before.journal && state.sessions == before.sessions && state.limit == mostBody);
        // Too large: nothing moves, the next one is half of what this one was.
        QVERIFY(!state.settle(upload, Outcome::TooLarge));
        QVERIFY(state.log == before.log && state.sessions.size() == 3);
        QCOMPARE(state.limit, 200000);
        upload.body.resize(150000);
        QVERIFY(!state.settle(upload, Outcome::TooLarge));
        QCOMPARE(state.limit, 75000);
        QVERIFY(!state.settle(upload, Outcome::TooLarge));
        QCOMPARE(state.limit, 37500);
        // Less than that is not worth sending: the part is given up.
        QVERIFY(state.settle(upload, Outcome::TooLarge));
        QCOMPARE(state.limit, 37500);
        QVERIFY(state.log == upload.log && state.journal == upload.journal);
        QCOMPARE(state.sessions.size(), 1);
        QCOMPARE(state.sessions.first().toObject().value("started").toString(), QString("2"));

        for (const auto outcome : {Outcome::Taken, Outcome::Dropped}) {
            State other = before;
            QVERIFY(other.settle(upload, outcome));
            QVERIFY(other.log == upload.log && other.journal == upload.journal && other.sessions.size() == 1 && other.limit == mostBody);
        }
        // An upload without a journal leaves that mark alone.
        upload.journal.clear();
        QVERIFY(state.settle(upload, Outcome::Taken));
        QCOMPARE(state.journal, QByteArray(32, 'c'));
        // Another server has limits of its own.
        state.serve("https://logs.example.com/upload");
        QCOMPARE(state.limit, mostBody);
        state.limit = 50000;
        state.serve("https://logs.example.com/upload");
        QCOMPARE(state.limit, 50000);
        state.serve("https://other.example.com/upload");
        QCOMPARE(state.limit, mostBody);
    }

    // --- what is sent ----------------------------------------------------------
    void anUploadHasTheFieldsTheServerExpects()
    {
        auto facts = someFacts();
        facts.sessions = QJsonArray{QJsonObject{{"started", "2026-12-25T09:00:00+03:00"}, {"gateway", "vpn.example.com"}, {"way", "openconnect"},
            {"ended", "2026-12-25T09:00:20+03:00"}, {"end", "auth-refused"}, {"lost", 0}}};
        facts.journal = QJsonArray{QJsonObject{{"t", 1766646000}, {"event", "place"}, {"place", "outside"}}};
        const auto log = lines(1, 3);
        auto taken = take({file(log)}, {{}, {}, 0, 700, {}}, mostText);
        taken.skipped = 40;
        const auto upload = compose(facts, taken, mostBody, nobody);
        const auto body = json(upload.body);
        QCOMPARE(body.keys(), (QStringList{"computer", "id", "installation", "journal", "log", "program", "reason", "schema", "sent", "sessions", "system", "user", "vpn"}));
        QCOMPARE(body.value("schema").toInt(), 1);
        QCOMPARE(body.value("id").toString(), facts.id);
        QCOMPARE(body.value("installation").toString(), facts.installation);
        QCOMPARE(body.value("sent").toString(), QString("2026-12-25T10:00:12+03:00"));
        QCOMPARE(body.value("reason").toString(), QString("connected"));
        QCOMPARE(body.value("program").toString(), QString("1.7.0"));
        QCOMPARE(body.value("system").toString(), facts.system);
        QCOMPARE(body.value("computer").toString(), QString("laptop-7.local"));
        QCOMPARE(body.value("user").toString(), QString("anna"));
        QCOMPARE(body.value("vpn").toObject(), facts.vpn);
        QCOMPARE(body.value("sessions").toArray(), facts.sessions);
        QCOMPARE(body.value("journal").toArray(), facts.journal);
        QCOMPARE(body.value("log").toObject().keys(), (QStringList{"from", "skipped", "text"}));
        QCOMPARE(body.value("log").toObject().value("from").toDouble(), 700.0);
        QCOMPARE(body.value("log").toObject().value("skipped").toDouble(), 40.0);
        QCOMPARE(body.value("log").toObject().value("text").toString(), QString::fromUtf8(log));
        QVERIFY(upload.log == taken.next);
        QCOMPARE(upload.journal, markOf(facts.journal.last()));
        QCOMPARE(upload.sessions, 1);

        // On the wire: a zlib stream, and the headers that say so.
        QCOMPARE(upload.packed.left(1), QByteArray("\x78"));
        QCOMPARE(unpack(upload.packed), upload.body);
        Office::LogServer server;
        server.host = "logs.example.com"; server.path = "/in/upload";
        QCOMPARE(request(server, upload.packed), "POST /in/upload HTTP/1.1\r\nHost: logs.example.com\r\nContent-Type: application/json\r\n"
            "Content-Encoding: deflate\r\nContent-Length: " + QByteArray::number(upload.packed.size()) + "\r\nConnection: close\r\n\r\n" + upload.packed);
        server.host = "2001:db8::9"; server.port = 8443; server.path = "/";
        QVERIFY(request(server, "x").startsWith("POST / HTTP/1.1\r\nHost: [2001:db8::9]:8443\r\n"));

        // Without the login, when the administrator wants it so; and nothing of the journal or the sessions invented.
        facts.user.reset();
        facts.sessions = {};
        facts.journal = {};
        const auto bare = compose(facts, {}, mostBody, nobody);
        QVERIFY(!json(bare.body).contains("user"));
        // Nor a name for a VPN that lets a computer in without a login: one name would make all of them one person.
        facts.user = QString();
        QVERIFY(!json(compose(facts, {}, mostBody, nobody).body).contains("user"));
        QVERIFY(json(bare.body).value("sessions").toArray().isEmpty() && json(bare.body).value("journal").isArray());
        QVERIFY(bare.journal.isEmpty() && bare.sessions == 0);
        QCOMPARE(json(bare.body).value("log").toObject().value("text").toString(), QString());
    }
    void namesFitIntoTheNameOfAFolder()
    {
        QCOMPARE(pathName("a.ivanov"), QString("a.ivanov"));
        QCOMPARE(pathName("Ivanov@example.com"), QString("Ivanov@example.com"));
        QCOMPARE(pathName("OFFICE\\ivanov"), QString("OFFICE_ivanov"));
        QCOMPARE(pathName("../../etc/passwd"), QString(".._.._etc_passwd"));
        QCOMPARE(pathName("Анна laptop"), QString("_____laptop"));
        QCOMPARE(pathName(QString(100, QLatin1Char('a'))), QString(64, QLatin1Char('a')));
        QCOMPARE(pathName(""), QString("unknown"));
        QCOMPARE(pathName(".."), QString("__"));
        QCOMPARE(pathName("a\nb\0c"), QString("a_b"));
        auto facts = someFacts();
        facts.computer = "Ноутбук Анны/7";
        facts.user = "OFFICE\\anna";
        const auto body = json(compose(facts, {}, mostBody, nobody).body);
        QCOMPARE(body.value("computer").toString(), QString("_____________7"));
        QCOMPARE(body.value("user").toString(), QString("OFFICE_anna"));
    }
    // What the tests of the report ask of a log, asked of an upload.
    void noPasswordAnswerOrKeyIsInAnUpload()
    {
        const QByteArray log =
            "2026-12-25T10:00:00.000+03:00 VPN connect: gateway=vpn.example.com armed=1\n"
            "2026-12-25T10:00:01.000+03:00 Password: hunter2\n"
            "2026-12-25T10:00:02.000+03:00 Set-Cookie: webvpn=0123456789abcdef; path=/\n"
            "2026-12-25T10:00:03.000+03:00 GET https://vpn.example.com/+webvpn+/index.html?token=s3cr3t-token&x=1\n"
            "2026-12-25T10:00:04.000+03:00 Authorization: Bearer abc.def.ghi\n"
            "2026-12-25T10:00:05.000+03:00 -----BEGIN " "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END " "PRIVATE KEY-----\n"
            "2026-12-25T10:00:06.000+03:00 https://anna:word4anna@proxy.example.com/\n"
            "2026-12-25T10:00:07.000+03:00 \xd0\xbf\xd0\xb0\xd1\x80\xd0\xbe\xd0\xbb\xd1\x8c: qwerty-7\n"
            "2026-12-25T10:00:08.000+03:00 control\x01""character and a half letter \xd0\n"
            "2026-12-25T10:00:09.000+03:00 the session of anna in /Users/a.ivanova/x\n";
        auto facts = someFacts();
        facts.journal = QJsonArray{QJsonObject{{"t", 1}, {"event", "error"}, {"text", "refused, password=hunter2"}, {"password", "hunter2"},
            {"answer", "my first pet"}, {"token", "s3cr3t-token"}, {"link", "en0"}}};
        const auto upload = compose(facts, take({file(log)}, {}, mostText), mostBody, nobody);
        for (const auto secret : {"hunter2", "0123456789abcdef", "s3cr3t-token", "abc.def.ghi", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj", "word4anna",
                 "qwerty-7", "my first pet", "a.ivanova"})
            QVERIFY2(!upload.body.contains(secret), secret);
        // The rest of it stays, and it is JSON a server can read.
        const auto text = json(upload.body).value("log").toObject().value("text").toString();
        QVERIFY(text.contains("VPN connect: gateway=vpn.example.com armed=1\n") && text.contains("control character") && text.endsWith("/x\n"));
        QCOMPARE(text.count(QLatin1Char('\n')), log.count('\n') - 2); // the key was three lines long
        QCOMPARE(json(upload.body).value("journal").toArray().first().toObject().value("link").toString(), QString("en0"));
        // With "user": false the login is not in the lines either.
        QVERIFY(upload.body.contains("the session of anna in"));
        facts.user.reset();
        const auto without = compose(facts, take({file(log)}, {}, mostText), mostBody, SupportReport::Cleaner(SupportReport::Names{{"anna"}, {}, {}}));
        QVERIFY(!without.body.contains("anna") && without.body.contains("the session of <user> in"));
    }
    void anUploadFitsIntoWhatTheServerTakes()
    {
        // Lines that cannot be packed, more of them than anybody takes.
        QByteArray log;
        quint32 seed = 7;
        while (log.size() < 900 * 1024) {
            QByteArray line = "2026-12-25T10:00:00.000+03:00 ";
            for (int count = 0; count < 100; ++count) { seed = seed * 1664525u + 1013904223u; line += "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/"[seed >> 26]; }
            log += line + '\n';
        }
        const auto taken = take({file(log)}, {}, mostText);
        QVERIFY(taken.text.size() <= mostText && taken.text.size() > mostText - 200);
        auto facts = someFacts();
        for (int number = 0; number < 400; ++number) facts.journal.append(QJsonObject{{"t", number}, {"event", "place"}, {"network", QString::number(number * 7919)}});
        const auto upload = compose(facts, taken, mostBody, nobody);
        QVERIFY2(upload.body.size() <= mostBody && upload.packed.size() <= mostPacked, qPrintable(QString("%1 %2").arg(upload.body.size()).arg(upload.packed.size())));
        const auto sent = json(upload.body).value("log").toObject();
        const auto text = sent.value("text").toString().toUtf8();
        // The newest whole lines, and the count of what is missing before them.
        QVERIFY(text.size() > 100 * 1024 && log.endsWith(text) && text.startsWith("2026-12-25T10:00:00.000+03:00 "));
        QCOMPARE(qint64(sent.value("from").toDouble()), log.size() - text.size());
        QCOMPARE(qint64(sent.value("skipped").toDouble()), log.size() - text.size());
        QVERIFY(upload.log == taken.next); // what is left out is not sent the next time either
        QCOMPARE(json(upload.body).value("journal").toArray().size(), 400);

        // A server that has said "too large" gets what it can take, down to nothing of the log.
        for (const qsizetype limit : {qsizetype(512 * 1024), qsizetype(100 * 1024), leastBody}) {
            const auto smaller = compose(facts, taken, limit, nobody);
            QVERIFY2(smaller.body.size() <= limit, qPrintable(QString::number(smaller.body.size())));
            QVERIFY(log.endsWith(json(smaller.body).value("log").toObject().value("text").toString().toUtf8()));
            QVERIFY(smaller.log == taken.next);
            QCOMPARE(smaller.journal, markOf(facts.journal.last()));
        }
        // The journal gives way after the log: the newest entries stay.
        for (int number = 0; number < 2000; ++number) facts.journal.append(QJsonObject{{"t", number}, {"event", "place"}, {"network", QString(40, QLatin1Char('n'))}});
        const auto least = json(compose(facts, taken, leastBody, nobody).body);
        QVERIFY(least.value("log").toObject().value("text").toString().isEmpty());
        QVERIFY(least.value("journal").toArray().size() < 2400 && !least.value("journal").toArray().isEmpty());
        QCOMPARE(least.value("journal").toArray().last().toObject(), facts.journal.last().toObject());
        QCOMPARE(qint64(least.value("log").toObject().value("from").toDouble()), log.size());
        // A limit nobody could keep is not kept: the few lines about the computer go.
        QVERIFY(!compose(someFacts(), {}, 1, nobody).packed.isEmpty());
    }
    void theJournalGoesOnBehindWhatWasSent()
    {
        QJsonArray journal;
        for (int number = 0; number < 5; ++number) journal.append(QJsonObject{{"t", 1766646000 + number / 2}, {"event", "place"}, {"place", number % 2 ? "office" : "outside"}});
        QCOMPARE(newer(journal, {}), journal);
        QCOMPARE(newer(journal, markOf(journal.at(4))), QJsonArray());
        QCOMPARE(newer(journal, markOf(journal.at(1))).size(), 3);
        QCOMPARE(newer(journal, markOf(journal.at(1))).first(), journal.at(2));
        // The entry that was sent last is gone from the files: all of it is new.
        QCOMPARE(newer(journal, QByteArray(32, 'f')), journal);
        // Two entries that say the same: the later one is meant.
        journal.append(journal.at(0));
        QCOMPARE(newer(journal, markOf(journal.at(0))), QJsonArray());
        QVERIFY(markOf(journal.at(0)) != markOf(journal.at(1)) && markOf(journal.at(0)).size() == 32);
    }
    void aConnectBecomesOneLineOfSessions()
    {
        const QDateTime start(QDate(2026, 12, 25), QTime(9, 0), QTimeZone::fromSecondsAheadOfUtc(3 * 3600));
        Session session;
        session.tell({{"event", "connected"}, {"ip", "10.20.99.7"}}, "anna", start); // nobody has begun anything
        QVERIFY(!session.open && !session.up);
        session.begin("vpn.example.com", start);
        session.tell({{"event", "way"}, {"way", QJsonObject{{"type", "ikev2"}, {"automatic", true}}}}, {}, start);
        session.tell({{"event", "tunnel"}, {"name", "utun7"}}, {}, start);
        session.tell({{"event", "auth"}, {"challenge", "abc"}, {"label", "Password:"}}, {}, start);
        QVERIFY(session.open && !session.up);
        session.tell({{"event", "connected"}, {"ip", "10.20.99.7/32"}, {"ip6", "2001:db8:99::7/128"}, {"dns", "10.20.0.2, 10.20.0.3 10.20.0.4"},
            {"way", QJsonObject{{"type", "ikev2"}}}}, "anna", start.addSecs(12));
        QVERIFY(session.up && !session.waiting);
        QCOMPARE(session.address, QString("10.20.99.7"));
        QCOMPARE(session.address6, QString("2001:db8:99::7"));
        QCOMPARE(session.nameServers, (QStringList{"10.20.0.2", "10.20.0.3", "10.20.0.4"}));
        QCOMPARE(session.tunnel, QString("utun7"));
        QCOMPARE(session.user, QString("anna"));
        QCOMPARE(session.vpn(), (QJsonObject{{"way", "ikev2"}, {"gateway", "vpn.example.com"}, {"address", "10.20.99.7"}, {"since", "2026-12-25T09:00:12+03:00"}}));
        // Lost and back, twice; "stalled" after "lost" is the same loss.
        session.tell({{"event", "lost"}}, "anna", start.addSecs(100));
        session.tell({{"event", "stalled"}, {"lost", true}}, "anna", start.addSecs(101));
        QVERIFY(session.up && session.waiting);
        session.tell({{"event", "reconnected"}}, "anna", start.addSecs(130));
        QVERIFY(!session.waiting);
        session.tell({{"event", "stalled"}}, "anna", start.addSecs(200));
        session.tell({{"event", "reconnected"}}, "anna", start.addSecs(230));
        // Another kind of tunnel takes over: until it says so there is no address.
        session.tell({{"event", "way"}, {"way", QJsonObject{{"type", "openconnect"}, {"instead", "no-data"}}}}, "anna", start.addSecs(300));
        QVERIFY(!session.up && session.address.isEmpty() && session.nameServers.isEmpty());
        session.tell({{"event", "connected"}, {"ip", "10.20.98.3"}, {"ip6", ""}, {"dns", "10.20.0.2"}, {"way", QJsonObject{{"type", "openconnect"}}}}, "anna", start.addSecs(310));
        QVERIFY(session.up);
        QCOMPARE(session.vpn().value("since").toString(), QString("2026-12-25T09:00:12+03:00"));
        session.tell({{"event", "down"}}, "anna", start.addSecs(400));
        QVERIFY(!session.up && session.address.isEmpty());
        session.tell({{"event", "error"}, {"message", "The server said: go away, anna"}, {"code", "auth-refused"}}, "anna", start.addSecs(401));
        QCOMPARE(session.record(start.addSecs(402)), (QJsonObject{{"started", "2026-12-25T09:00:00+03:00"}, {"connected", "2026-12-25T09:00:12+03:00"},
            {"ended", "2026-12-25T09:06:42+03:00"}, {"gateway", "vpn.example.com"}, {"way", "openconnect"}, {"end", "auth-refused"}, {"lost", 2}}));

        // One that never got in, and says only words.
        session.begin("vpn.example.com", start);
        session.tell({{"event", "error"}, {"message", "Something of the server"}}, {}, start.addSecs(3));
        const auto failed = session.record(start.addSecs(3));
        QVERIFY(!failed.contains("connected") && !QJsonDocument(failed).toJson().contains("Something"));
        QCOMPARE(failed.value("end").toString(), QString("failed"));
        // Ended by the person: no word about a failure.
        session.begin("vpn.example.com", start);
        QCOMPARE(session.record(start).value("end").toString(), QString());
    }

    // --- the way to the server -------------------------------------------------
    void theTunnelIsTheInterfaceThatHasItsAddress()
    {
        using LogSend::Interface;
        const QList<Interface> all{{"lo0", "lo0", 1, {QHostAddress("127.0.0.1"), QHostAddress("::1")}}, {"en0", "en0", 4, {QHostAddress("192.168.1.7")}},
            {"utun4", "utun4", 9, {QHostAddress("10.20.99.7"), QHostAddress("2001:db8:99::7")}}, {"ethernet_32769", "OpenConnect", 23, {QHostAddress("10.20.98.3")}},
            {"bridge0", "bridge0", 0, {QHostAddress("10.99.0.1")}}, {"en5", "en5", 11, {QHostAddress("172.16.0.5")}}, {"en6", "en6", 12, {QHostAddress("172.16.0.5")}}};
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("10.20.99.7"), "utun4"), 9u);
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("2001:db8:99::7"), "utun4"), 9u);
        // Windows names it as people see it.
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("10.20.98.3"), "OpenConnect"), 23u);
        // The address is gone with the tunnel: nothing.
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("10.20.99.8"), "utun4"), 0u);
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress(), "utun4"), 0u);
        // It is on another interface than the tunnel now: not through that one.
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("192.168.1.7"), "utun4"), 0u);
        // Two interfaces with one address, or one the system gives no number.
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("172.16.0.5"), "en5"), 0u);
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("172.16.0.5"), "en6"), 0u);
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("172.16.0.5"), ""), 0u);
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("10.99.0.1"), "bridge0"), 0u);
        // A name no interface has says nothing: the address decides.
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("10.20.99.7"), ""), 9u);
        QCOMPARE(LogSend::tunnelIndex(all, QHostAddress("10.20.99.7"), "something else"), 9u);

        QCOMPARE(LogSend::addressesIn("10.20.0.2, 10.20.0.3 2001:db8::53,10.20.0.2"), (QStringList{"10.20.0.2", "10.20.0.3", "2001:db8::53"}));
        QCOMPARE(LogSend::addressesIn("dns.example.com, fe80::1%en0, , 10.20.0, 0x0a.1.2.3"), QStringList());
    }
    void anUploadReachesAServerOnThisComputer()
    {
        QTemporaryDir directory;
        const Identity identity, stranger, elsewhere("192.0.2.9");
        QVERIFY(identity.ready() && stranger.ready() && elsewhere.ready());
        Server server(identity);
        QVERIFY(server.port());
        // The "tunnel": the loopback interface and its address.
        QString loopbackName;
        for (const auto& one : QNetworkInterface::allInterfaces())
            for (const auto& entry : one.addressEntries()) if (entry.ip() == QHostAddress(QHostAddress::LocalHost)) loopbackName = one.name();
        QVERIFY(!loopbackName.isEmpty());
        LogSend::Way way;
        way.server.host = "127.0.0.1"; way.server.port = server.port(); way.server.path = "/in/upload"; way.server.keys = {identity.pin()};
        way.own = QStringList{"127.0.0.1"};
        way.tunnel = loopbackName;

        const auto upload = compose(someFacts(), take({file(lines(1, 200))}, {}, mostText), mostBody, nobody);
        auto reply = LogSend::post(way, upload.packed, nullptr, 10000);
        QVERIFY2(reply.status == 200 && reply.problem.isEmpty(), qPrintable(reply.problem + ' ' + reply.detail));
        QCOMPARE(server.requests().size(), 1);
        const auto request = server.requests().first();
        const auto head = request.left(request.indexOf("\r\n\r\n") + 4);
        QCOMPARE(head, "POST /in/upload HTTP/1.1\r\nHost: 127.0.0.1:" + QByteArray::number(server.port()) + "\r\nContent-Type: application/json\r\n"
            "Content-Encoding: deflate\r\nContent-Length: " + QByteArray::number(upload.packed.size()) + "\r\nConnection: close\r\n\r\n");
        QCOMPARE(request.mid(head.size()), upload.packed);
        QCOMPARE(json(unpack(request.mid(head.size()))).value("log").toObject().value("text").toString(), QString::fromUtf8(lines(1, 200)));

        // A server with another key is told nothing, whatever its certificate says.
        way.server.keys = {stranger.pin(), QByteArray(32, 'x')};
        reply = LogSend::post(way, upload.packed, nullptr, 10000);
        QVERIFY(reply.status == 0 && reply.problem == "key");
        QTRY_COMPARE(server.connections(), 2);
        QCOMPARE(server.requests().size(), 1);

        // Without keys: a certificate for this very address from an authority the computer trusts.
        way.server.keys.clear();
        way.authorities = identity.authorities(directory.filePath("trusted.pem"));
        reply = LogSend::post(way, upload.packed, nullptr, 10000);
        QVERIFY2(reply.status == 200, qPrintable(reply.problem + ' ' + reply.detail));
        QCOMPARE(server.requests().size(), 2);
        way.authorities = stranger.authorities(directory.filePath("other.pem"));
        reply = LogSend::post(way, upload.packed, nullptr, 10000);
        QVERIFY2(reply.status == 0 && reply.problem == "certificate", qPrintable(reply.problem + ' ' + reply.detail));
        {
            // Trusted, and made out to somebody else.
            Server other(elsewhere);
            auto wrong = way;
            wrong.server.port = other.port();
            wrong.authorities = elsewhere.authorities(directory.filePath("elsewhere.pem"));
            reply = LogSend::post(wrong, upload.packed, nullptr, 10000);
            QVERIFY2(reply.status == 0 && reply.problem == "certificate", qPrintable(reply.problem + ' ' + reply.detail));
            QVERIFY(other.requests().isEmpty());
        }
        QCOMPARE(server.requests().size(), 2);
        way.server.keys = {identity.pin()};
        way.authorities.clear();

        // What the server answers is told as it is. A redirect is not followed.
        const int before = server.connections();
        server.answer("HTTP/1.1 301 Moved Permanently\r\nLocation: https://127.0.0.1:" + QByteArray::number(server.port()) + "/elsewhere\r\nContent-Length: 0\r\n\r\n");
        QCOMPARE(LogSend::post(way, upload.packed, nullptr, 10000).status, 301);
        QCOMPARE(server.connections(), before + 1);
        for (const int code : {503, 413, 400, 204}) {
            server.answer("HTTP/1.1 " + QByteArray::number(code) + " Something\r\nContent-Type: text/plain\r\n\r\nwords that nobody reads");
            QCOMPARE(LogSend::post(way, upload.packed, nullptr, 10000).status, code);
        }
        server.answer("220 mail.example.com ESMTP ready\r\n");
        reply = LogSend::post(way, upload.packed, nullptr, 10000);
        QVERIFY2(reply.status == 0 && reply.problem == "answer", qPrintable(reply.problem));

        // A server that says nothing is not waited for longer than the limit.
        server.answer({});
        QElapsedTimer clock;
        clock.start();
        reply = LogSend::post(way, upload.packed, nullptr, 1500);
        QVERIFY2(reply.status == 0 && reply.problem == "timeout", qPrintable(reply.problem));
        QVERIFY2(clock.elapsed() >= 1400 && clock.elapsed() < 5000, qPrintable(QString::number(clock.elapsed())));
        // And whoever wants the service to end does not wait for it at all.
        std::atomic<bool> cancelled{false};
        std::thread later([&cancelled] { ::usleep(300 * 1000); cancelled = true; });
        clock.start();
        reply = LogSend::post(way, upload.packed, &cancelled, 20000);
        later.join();
        QVERIFY2(reply.status == 0 && clock.elapsed() < 5000, qPrintable(QString::number(clock.elapsed())));
        server.answer("HTTP/1.1 200 OK\r\n\r\n");

        // Without the tunnel nothing leaves: its address is on no interface any more,
        // or on another one than the tunnel.
        const int connections = server.connections();
        auto gone = way;
        gone.own = QStringList{"192.0.2.77"};
        reply = LogSend::post(gone, upload.packed, nullptr, 3000);
        QVERIFY2(reply.status == 0 && reply.problem == "no-address", qPrintable(reply.problem));
        gone = way;
        gone.own.clear();
        QCOMPARE(LogSend::post(gone, upload.packed, nullptr, 3000).problem, QString("no-address"));
        for (const auto& one : QNetworkInterface::allInterfaces()) {
            if (one.name() == loopbackName) continue;
            gone = way;
            gone.tunnel = one.name();
            QCOMPARE(LogSend::post(gone, upload.packed, nullptr, 3000).problem, QString("no-address"));
            break;
        }
        QCOMPARE(server.connections(), connections);

        // Nobody listens there.
        quint16 closedPort = 0;
        const int closed = loopback(SOCK_STREAM, closedPort);
        ::close(closed);
        auto nobodyThere = way;
        nobodyThere.server.port = closedPort;
        reply = LogSend::post(nobodyThere, upload.packed, nullptr, 3000);
        QVERIFY2(reply.status == 0 && reply.problem == "connect", qPrintable(reply.problem + ' ' + reply.detail));
    }
    // The two ends are written by two hands from one description. Here they
    // meet: the server that comes with the program takes what the program sends.
    void theServerOfTheProjectTakesWhatTheProgramSends()
    {
        if (!QFile::exists(TheirServer::script())) QSKIP("contrib/log-server is not in this tree");
        TheirServer server;
        QVERIFY2(server.start(), server.said().constData());
        auto facts = someFacts();
        facts.sessions = QJsonArray{Session().record(facts.sent)};
        facts.journal = QJsonArray{QJsonObject{{"t", 1766646000}, {"event", "place"}, {"place", "outside"}}};
        const auto upload = compose(facts, take({file(lines(1, 20, "for the server"))}, {}, mostText), mostBody, nobody);
        auto reply = server.take(upload.packed);
        QVERIFY2(reply.status >= 200 && reply.status < 300, qPrintable(QString("%1 %2 %3\n").arg(reply.status).arg(reply.problem, reply.detail) + server.said()));
        // The same bytes once more, as after an answer that was lost: taken, and stored once.
        reply = server.take(upload.packed);
        QVERIFY2(outcome(reply.status) != Outcome::Later, qPrintable(QString::number(reply.status)));
        // Under the names of the person and the computer, as the documents promise.
        QVERIFY2(server.text("anna/laptop-7.local") == lines(1, 20, "for the server"), qPrintable(server.files().join('\n') + '\n' + server.said()));
        // An upload the program would never make is not taken; what it answers then is a refusal, not "later".
        QCOMPARE(int(outcome(server.take(pack("{\"schema\":2}")).status)), int(Outcome::Dropped));
    }
    // The part inside the service, with its files and its clock, against that
    // server: every field of an upload is kept there as it was sent, a line of
    // the log stands there once, and an answer that is lost changes nothing.
    void whatTheServiceSendsIsWhatTheServerKeeps()
    {
        if (!QFile::exists(TheirServer::script())) QSKIP("contrib/log-server is not in this tree");
        TheirServer server;
        QVERIFY2(server.start(), server.said().constData());
        // The value for "keys" that the server prints at its start is the one the program goes by.
        const auto key = "with the key " + server.identity.pin().toHex();
        QVERIFY2(QTest::qWaitFor([&] { return server.said().contains(key); }, 5000), server.said().constData());

        Rig rig;
        std::atomic<bool> answerLost{false};
        rig.wire = [&](const LogSend::Way& way, const QByteArray& packed) {
            const auto reply = LogSend::post(server.way(way), packed, nullptr, 15000);
            return answerLost ? LogSend::Reply{} : reply;
        };
        rig.write(lines(1, 200, "before the VPN"));
        rig.begin();
        rig.office->start();
        rig.office->firewallFailed("the first failure");
        // A Connect that was refused, then the one that holds.
        rig.shipper->sessionBegan("vpn.example.com");
        rig.shipper->sessionEvent({{"event", "way"}, {"way", QJsonObject{{"type", "openconnect"}}}}, {});
        rig.shipper->sessionEvent({{"event", "error"}, {"message", "Wrong words"}, {"code", "auth-refused"}}, {});
        rig.pass(20);
        rig.shipper->sessionEnded();
        rig.connectVpn("A.Ivanova");
        rig.pass(60);
        QCOMPARE(rig.sent(), 1);
        QVERIFY2(rig.shipper->status().value("error").toString().isEmpty(), qPrintable(rig.said.join('\n') + '\n' + server.said()));
        QCOMPARE(rig.shipper->status().value("last").toDouble(), double(rig.wall.toSecsSinceEpoch()));
        // This upload has something in every part.
        QCOMPARE(rig.body(0).value("sessions").toArray().size(), 1);
        QVERIFY(rig.body(0).value("journal").toArray().size() >= 2);
        // The login and the name of the computer are the folders, in small letters.
        const auto folder = QStringLiteral("a.ivanova/laptop-7");
        QVERIFY2(server.text(folder) == lines(1, 200, "before the VPN"), qPrintable(server.files().join('\n') + '\n' + server.said()));
        QVERIFY2(keptDiffers(server, folder, rig.body(0)).isEmpty(), qPrintable(keptDiffers(server, folder, rig.body(0))));

        // Two hours later: what is new, behind what is there.
        rig.write(lines(201, 50, "with the VPN"));
        rig.office->firewallFailed("the second failure");
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 2);
        QCOMPARE(server.text(folder), lines(1, 200, "before the VPN") + lines(201, 50, "with the VPN"));
        QVERIFY2(keptDiffers(server, folder, rig.body(1)).isEmpty(), qPrintable(keptDiffers(server, folder, rig.body(1))));
        QCOMPARE(rig.body(1).value("journal").toArray().size(), 1);

        // The server has taken it and its answer is lost: the same bytes go once
        // more ten minutes later, and stand there once.
        answerLost = true;
        rig.write(lines(251, 10, "answer lost"));
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 3);
        QCOMPARE(rig.shipper->status().value("error").toString(), QString("timeout"));
        answerLost = false;
        rig.write(lines(261, 5, "afterwards"));
        rig.pass(600);
        QCOMPARE(rig.sent(), 4);
        QCOMPARE(rig.packs.at(3), rig.packs.at(2));
        QVERIFY2(rig.shipper->status().value("error").toString().isEmpty(), qPrintable(rig.said.join('\n') + '\n' + server.said()));
        // What was written meanwhile follows.
        rig.pass(600);
        QCOMPARE(rig.sent(), 5);
        QCOMPARE(server.text(folder), lines(1, 200, "before the VPN") + lines(201, 50, "with the VPN") + lines(251, 10, "answer lost") + lines(261, 5, "afterwards"));
        QCOMPARE(server.records(folder, "upload").size(), 4);
        for (const auto index : {2, 4}) QVERIFY2(keptDiffers(server, folder, rig.body(index)).isEmpty(), qPrintable(keptDiffers(server, folder, rig.body(index))));
        // One person at one computer: nothing lies anywhere else.
        for (const auto& name : server.files()) QVERIFY2(name.startsWith(folder + '/') || name.startsWith(".ids/"), qPrintable(name));
    }
    // Each end has its limits written down on its own side. The most the
    // program ever sends is taken, to the byte, and one byte more is answered
    // with what the program takes for "too large".
    void theLimitsOfTheProgramAndOfTheServerFit()
    {
        if (!QFile::exists(TheirServer::script())) QSKIP("contrib/log-server is not in this tree");
        TheirServer server;
        QVERIFY2(server.start(), server.said().constData());
        // Every upload here is one of another installation: how often one may come is not asked here.
        auto facts = someFacts();
        const auto another = [&facts] { facts.id = randomId(); facts.installation = randomId(); };
        // An upload that is so many bytes of JSON.
        const auto bodyOf = [&](qsizetype size) {
            another();
            QJsonObject body{{"schema", 1}, {"id", facts.id}, {"installation", facts.installation}, {"computer", "limits"}, {"log", QJsonObject{{"text", ""}}}};
            const auto without = QJsonDocument(body).toJson(QJsonDocument::Compact).size();
            body.insert("log", QJsonObject{{"text", QString(size - without, QLatin1Char('x'))}});
            return QJsonDocument(body).toJson(QJsonDocument::Compact);
        };
        QCOMPARE(bodyOf(1000).size(), 1000);

        // As it travels: 256 KiB, and one byte more. Four pieces that are not packed have 26 bytes around them.
        const auto most = stored(bodyOf(mostPacked - 26)), more = stored(bodyOf(mostPacked - 25));
        QCOMPARE(most.size(), mostPacked);
        QCOMPARE(unpack(most).size(), mostPacked - 26);
        QCOMPARE(more.size(), mostPacked + 1);
        QCOMPARE(server.take(most).status, 200);
        QCOMPARE(int(outcome(server.take(more).status)), int(Outcome::TooLarge));
        // As it is afterwards: 1 MiB, and one byte more.
        QCOMPARE(server.take(pack(bodyOf(mostBody))).status, 200);
        QCOMPARE(int(outcome(server.take(pack(bodyOf(mostBody + 1))).status)), int(Outcome::TooLarge));
        QCOMPARE(server.records("no-user/limits", "upload").size(), 2);

        // What the program makes of a log that does not pack: less of it, and that is taken whole.
        QByteArray noise;
        QRandomGenerator random(7);
        while (noise.size() < 2 * mostText) {
            noise += "2026-12-25T10:00:00.000+03:00 ";
            for (int word = 0; word < 12; ++word) noise += QByteArray::number(random.generate64(), 36);
            noise += '\n';
        }
        another(); facts.computer = "noise";
        auto upload = compose(facts, take({file(noise)}, {}, mostText), mostBody, nobody);
        QVERIFY2(upload.packed.size() <= mostPacked && upload.packed.size() > mostPacked / 3, qPrintable(QString::number(upload.packed.size())));
        auto text = json(upload.body).value("log").toObject().value("text").toString().toUtf8();
        QVERIFY(text.size() < mostText * 3 / 4 && text.size() > mostText / 4 && noise.endsWith(text));
        QCOMPARE(server.take(upload.packed).status, 200);
        QVERIFY(server.text("anna/noise") == text);

        // And of one in which every character is two in JSON.
        QByteArray quotes;
        while (quotes.size() < 2 * mostText) quotes += "2026-12-25T10:00:00.000+03:00 " + QByteArray::number(quotes.size()) + ' ' + QByteArray(200, '"') + QByteArray(100, '\\') + QByteArray(100, '\t') + '\n';
        another(); facts.computer = "quotes";
        upload = compose(facts, take({file(quotes)}, {}, mostText), mostBody, nobody);
        text = json(upload.body).value("log").toObject().value("text").toString().toUtf8();
        QVERIFY2(upload.body.size() <= mostBody && upload.body.size() > mostBody / 3 && quotes.endsWith(text), qPrintable(QString::number(upload.body.size())));
        QCOMPARE(server.take(upload.packed).status, 200);
        QVERIFY(server.text("anna/quotes") == text);

        // As many connection attempts as the program keeps, and as many entries
        // of the journal as it takes for one upload: the server leaves none out.
        State state;
        for (int number = 0; number < 70; ++number)
            state.add({{"started", moment(facts.sent)}, {"ended", moment(facts.sent)}, {"gateway", "vpn.example.com"}, {"way", "ikev2"}, {"end", "auth-refused"}, {"lost", number}});
        QJsonArray journal;
        for (int number = 0; number < 2000; ++number) journal.append(QJsonObject{{"t", 1766646000 + number}, {"event", "place"}, {"place", "outside"}});
        QVERIFY(QJsonDocument(journal).toJson(QJsonDocument::Compact).size() <= mostJournal);
        another(); facts.computer = "many"; facts.sessions = state.sessions; facts.journal = journal;
        upload = compose(facts, take({file(lines(1, 3))}, {}, mostText), mostBody, nobody);
        QCOMPARE(server.take(upload.packed).status, 200);
        QVERIFY2(keptDiffers(server, "anna/many", json(upload.body)).isEmpty(), qPrintable(keptDiffers(server, "anna/many", json(upload.body))));
        QCOMPARE(server.records("anna/many", "session").size(), mostSessions);
        QCOMPARE(server.records("anna/many", "journal").size(), 2000);
        QVERIFY(!server.records("anna/many", "upload").first().contains("dropped"));

        // Nothing new and no login, as with "user": false: taken all the same, so that the server sees the computer.
        another(); facts.computer = "quiet"; facts.user.reset(); facts.sessions = {}; facts.journal = {};
        upload = compose(facts, Taken{{}, 4096, 0, {}}, mostBody, nobody);
        QCOMPARE(server.take(upload.packed).status, 200);
        QVERIFY2(keptDiffers(server, "no-user/quiet", json(upload.body)).isEmpty(), qPrintable(keptDiffers(server, "no-user/quiet", json(upload.body))));
        QVERIFY(server.contents("no-user/quiet", ".log").isEmpty());

        // Names that are no good as folders are folders all the same, inside the folder of the server.
        another(); facts.user = "-rf"; facts.computer = "..";
        upload = compose(facts, take({file(lines(1, 3, "odd names"))}, {}, mostText), mostBody, nobody);
        QCOMPARE(server.take(upload.packed).status, 200);
        QCOMPARE(server.contents({}, ".log").count("odd names 2\n"), 1);
        for (const auto& name : server.files())
            QVERIFY2(!name.startsWith("..") && !name.startsWith('/') && !name.contains("/../") && (name.count('/') == 2 || name.startsWith(".ids/")), qPrintable(name));
        QVERIFY2(!server.said().contains("a mistake of the server"), server.said().constData());
    }
    // "Not now" of the server is what the program takes for it: the part stays
    // where it is and goes later, and nothing of it is lost or written twice.
    void whenTheServerSaysNotNowThePartStays()
    {
        if (!QFile::exists(TheirServer::script())) QSKIP("contrib/log-server is not in this tree");
        TheirServer server;
        QVERIFY2(server.start({"--rate-installation", "1"}), server.said().constData());
        Rig rig;
        rig.wire = [&](const LogSend::Way& way, const QByteArray& packed) { return LogSend::post(server.way(way), packed, nullptr, 15000); };
        rig.write(lines(1, 5));
        rig.begin();
        rig.connectVpn();
        rig.pass(60);
        QCOMPARE(rig.sent(), 1);
        QVERIFY2(rig.shipper->status().value("error").toString().isEmpty(), qPrintable(rig.said.join('\n') + '\n' + server.said()));
        const auto place = rig.state().log;
        // Too often for this server: the clock of the test runs faster than its own.
        rig.write(lines(6, 5));
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 2);
        QCOMPARE(rig.shipper->status().value("error").toString(), QString("http-503"));
        QVERIFY(rig.state().log == place);
        QVERIFY2(rig.said.last().contains("it stays for the next time"), qPrintable(rig.said.join('\n')));
        rig.pass(600);
        QCOMPARE(rig.sent(), 3);
        QCOMPARE(rig.packs.at(2), rig.packs.at(1));
        QVERIFY(rig.state().log == place);
        QCOMPARE(server.text("anna/laptop-7"), lines(1, 5));
        // What it has already is taken at once, however often it comes.
        QCOMPARE(server.take(rig.packs.at(0)).status, 200);
        QCOMPARE(server.text("anna/laptop-7"), lines(1, 5));

        // An address it was not told to listen to gets no answer at all, and soon:
        // for the program that is "later" as well.
        TheirServer deaf;
        QVERIFY2(deaf.start({"--allow", "192.0.2.0/24"}), deaf.said().constData());
        QElapsedTimer clock;
        clock.start();
        const auto none = deaf.take(rig.packs.at(0));
        QVERIFY2(none.status == 0 && clock.elapsed() < 10000, qPrintable(QString("%1 %2 %3 ms").arg(none.status).arg(none.problem).arg(clock.elapsed())));
        QVERIFY(deaf.files().isEmpty());
    }
    void theNameOfTheServerIsAskedThroughTheTunnel()
    {
        NameServer names("logs.example.com", "192.0.2.9");
        QString loopbackName;
        for (const auto& one : QNetworkInterface::allInterfaces())
            for (const auto& entry : one.addressEntries()) if (entry.ip() == QHostAddress(QHostAddress::LocalHost)) loopbackName = one.name();
        LogSend::Way way;
        way.server.host = "logs.example.com";
        way.own = QStringList{"127.0.0.1"};
        way.tunnel = loopbackName;
        way.nameServers = QStringList{"127.0.0.1"};
        way.namePort = names.port();
        LogSend::Reply reply;
        QCOMPARE(LogSend::lookUp(way, 3000, nullptr, reply), QList<QHostAddress>{QHostAddress("192.0.2.9")});
        QVERIFY(reply.problem.isEmpty());
        QCOMPARE(names.questions(), 1); // for the kind of address this computer has in the tunnel, no other
        // An address needs nobody.
        auto literal = way;
        literal.server.host = "10.20.0.9";
        literal.nameServers.clear();
        QCOMPARE(LogSend::lookUp(literal, 3000, nullptr, reply), QList<QHostAddress>{QHostAddress("10.20.0.9")});
        QCOMPARE(names.questions(), 1);
        // A name the servers do not know; a first server that is dead.
        auto unknown = way;
        unknown.server.host = "other.example.com";
        QVERIFY(LogSend::lookUp(unknown, 3000, nullptr, reply).isEmpty());
        QCOMPARE(reply.problem, QString("name"));
        quint16 deadPort = 0;
        const int dead = loopback(SOCK_DGRAM, deadPort);
        auto silent = way;
        silent.namePort = deadPort;
        QElapsedTimer clock;
        clock.start();
        QVERIFY(LogSend::lookUp(silent, 700, nullptr, reply).isEmpty());
        QVERIFY(reply.problem == "name" && clock.elapsed() < 3000);
        ::close(dead);
        // The VPN has named none: the name is asked of nobody else.
        auto none = way;
        none.nameServers = QStringList{"not an address"};
        const int asked = names.questions();
        QVERIFY(LogSend::lookUp(none, 3000, nullptr, reply).isEmpty());
        QCOMPARE(reply.problem, QString("no-name-server"));
        // No tunnel, no question.
        auto gone = way;
        gone.own = QStringList{"192.0.2.77"};
        QVERIFY(LogSend::lookUp(gone, 3000, nullptr, reply).isEmpty());
        QCOMPARE(reply.problem, QString("no-address"));
        QCOMPARE(names.questions(), asked);
        // And post() tells why it did not even try.
        QCOMPARE(LogSend::post(none, "x", nullptr, 3000).problem, QString("no-name-server"));
    }

    // --- the shipper in the service ---------------------------------------------
    void theLogGoesAMinuteAfterTheConnectionAndThenWhatIsNew()
    {
        Rig rig;
        rig.write(lines(1, 3));
        rig.begin();
        QCOMPARE(rig.shipper->status(), (QJsonObject{{"server", "logs.example.com"}, {"last", 0}, {"error", ""}}));
        rig.pass(3600);
        QCOMPARE(rig.sent(), 0); // no VPN, no upload
        rig.connectVpn();
        rig.pass(59);
        QCOMPARE(rig.sent(), 0);
        rig.pass(1);
        QCOMPARE(rig.sent(), 1);
        auto body = rig.body(0);
        QCOMPARE(body.value("reason").toString(), QString("connected"));
        QCOMPARE(body.value("user").toString(), QString("anna"));
        QCOMPARE(body.value("computer").toString(), QString("laptop-7"));
        QCOMPARE(body.value("program").toString(), QString("1.7.0"));
        QCOMPARE(body.value("system").toString(), QString("TestOS 1"));
        QCOMPARE(body.value("sent").toString(), QString("2026-12-25T11:01:00+03:00"));
        QCOMPARE(body.value("vpn").toObject(), (QJsonObject{{"way", "ikev2"}, {"gateway", "vpn.example.com"}, {"address", "10.20.99.7"}, {"since", "2026-12-25T11:00:00+03:00"}}));
        QCOMPARE(rig.text(0), QString::fromUtf8(lines(1, 3)));
        QVERIFY(QRegularExpression("\\A[0-9a-f]{32}\\z").match(body.value("id").toString()).hasMatch());
        const auto installation = body.value("installation").toString();
        QVERIFY(QRegularExpression("\\A[0-9a-f]{32}\\z").match(installation).hasMatch() && installation != body.value("id").toString());
        // Through the tunnel: its address, its interface, its name servers.
        QCOMPARE(rig.ways.first().own, QStringList{"10.20.99.7"});
        QCOMPARE(rig.ways.first().tunnel, QString("utun7"));
        QCOMPARE(rig.ways.first().nameServers, (QStringList{"10.20.0.2", "10.20.0.3"}));
        QCOMPARE(rig.ways.first().server.url(), QString("https://logs.example.com/upload"));
        QCOMPARE(rig.shipper->status(), (QJsonObject{{"server", "logs.example.com"}, {"last", double(rig.wall.toSecsSinceEpoch())}, {"error", ""}}));
        QVERIFY2(rig.said.size() == 1 && rig.said.first().startsWith("Log upload: logs.example.com has taken it"), qPrintable(rig.said.join('\n')));

        // Two hours later: only what is new, and it says so.
        rig.write(lines(4, 2));
        rig.pass(2 * 3600 - 1);
        QCOMPARE(rig.sent(), 1);
        rig.pass(1);
        QCOMPARE(rig.sent(), 2);
        body = rig.body(1);
        QCOMPARE(body.value("reason").toString(), QString("timer"));
        QCOMPARE(rig.text(1), QString::fromUtf8(lines(4, 2)));
        QCOMPARE(qint64(body.value("log").toObject().value("from").toDouble()), lines(1, 3).size());
        QCOMPARE(body.value("installation").toString(), installation);
        QVERIFY(body.value("id").toString() != rig.body(0).value("id").toString());
        QCOMPARE(rig.said.size(), 1); // the same every two hours is not said again
        // Nothing new: an upload all the same, so that the server sees the computer.
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 3);
        QCOMPARE(rig.text(2), QString());

        // What was sent is written down in one small file; a new process goes on from there.
        QVERIFY(QFile(rig.stateFile()).size() > 0 && QFile(rig.stateFile()).size() < 2048);
        QCOMPARE(QFile::permissions(rig.stateFile()) & (QFileDevice::ReadGroup | QFileDevice::ReadOther | QFileDevice::WriteGroup | QFileDevice::WriteOther), QFileDevice::Permissions());
        // Beside what the office keeps, the log and this one file there is nothing new.
        QCOMPARE(QDir(rig.directory.path()).entryList(QDir::Files).filter(QRegularExpression("^(?!office)")), (QStringList{"log-upload.json", "service.log"}));
        rig.write(lines(6, 1));
        rig.begin();
        QCOMPARE(rig.shipper->status().value("last").toDouble(), double(rig.wall.toSecsSinceEpoch()));
        rig.connectVpn();
        rig.pass(60);
        QCOMPARE(rig.sent(), 3); // ten minutes are not over
        rig.pass(540);
        QCOMPARE(rig.sent(), 4);
        QCOMPARE(rig.text(3), QString::fromUtf8(lines(6, 1)));
        QCOMPARE(rig.body(3).value("installation").toString(), installation);
        QCOMPARE(rig.body(3).value("reason").toString(), QString("connected"));
    }
    void withoutTheFieldNothingIsSentAndNothingIsKept()
    {
        Rig rig;
        rig.write(lines(1, 3));
        rig.begin("\"mode\":\"never\"");
        QVERIFY(rig.shipper->status().isEmpty());
        rig.connectVpn();
        rig.pass(3600);
        rig.shipper->sessionEnded();
        rig.connectVpn();
        rig.pass(86400);
        QCOMPARE(rig.sent(), 0);
        QVERIFY(!QFile::exists(rig.stateFile()));
        QVERIFY(rig.said.isEmpty());
    }
    void aServerThatIsDownGetsTheSameOnceMore()
    {
        Rig rig;
        rig.write(lines(1, 3));
        rig.begin();
        rig.connectVpn();
        rig.reply = {503, {}, {}};
        rig.pass(60);
        QCOMPARE(rig.sent(), 1);
        QCOMPARE(rig.shipper->status().value("error").toString(), QString("http-503"));
        QCOMPARE(rig.shipper->status().value("last").toDouble(), 0.0);
        QVERIFY(rig.said.last().contains("not sent to logs.example.com (http-503)"));
        rig.write(lines(4, 1));
        rig.pass(599);
        QCOMPARE(rig.sent(), 1);
        // Ten minutes later the very same bytes: the server may have them
        // already, and knows them by their id.
        rig.reply = {0, "timeout", "no answer"};
        rig.pass(1);
        QCOMPARE(rig.sent(), 2);
        QCOMPARE(rig.packs.at(1), rig.packs.at(0));
        QCOMPARE(rig.shipper->status().value("error").toString(), QString("timeout"));
        // Not every ten minutes for ever: the next one at its ordinary time, made anew.
        rig.pass(3600);
        QCOMPARE(rig.sent(), 2);
        rig.reply = {200, {}, {}};
        rig.pass(3600);
        QCOMPARE(rig.sent(), 3);
        QCOMPARE(rig.text(2), QString::fromUtf8(lines(1, 4)));
        QVERIFY(rig.body(2).value("id").toString() != rig.body(0).value("id").toString());
        QCOMPARE(rig.body(2).value("reason").toString(), QString("connected")); // the first one that arrived
        QCOMPARE(rig.shipper->status().value("error").toString(), QString());
        QVERIFY(rig.said.last().contains("has taken it"));

        // The second try arrives: what was written meanwhile follows ten minutes later, not in two hours.
        rig.reply = {502, {}, {}};
        rig.write(lines(5, 1));
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 4);
        rig.write(lines(6, 1));
        rig.reply = {200, {}, {}};
        rig.pass(600);
        QCOMPARE(rig.sent(), 5);
        QCOMPARE(rig.packs.at(4), rig.packs.at(3));
        rig.pass(600);
        QCOMPARE(rig.sent(), 6);
        QCOMPARE(rig.text(5), QString::fromUtf8(lines(6, 1)));
        QCOMPARE(rig.body(5).value("reason").toString(), QString("timer"));
    }
    void theSameIsNotSentOnceMoreToAnotherServerOrWithALoginThatWasTakenOut()
    {
        for (const auto& changed : {QByteArray("\"logs\":{\"url\":\"https://other.example.com/upload\"}"),
                 QByteArray("\"logs\":{\"url\":\"https://logs.example.com/upload\",\"user\":false}")}) {
            Rig rig;
            rig.write(lines(1, 3));
            rig.begin();
            rig.connectVpn();
            rig.reply = {503, {}, {}};
            rig.pass(60);
            QCOMPARE(rig.sent(), 1);
            QCOMPARE(rig.body(0).value("user").toString(), QString("anna"));
            // The administrator changes the file, and the service has read it.
            rig.put("office.json", policy(changed, 2));
            rig.office->load();
            rig.reply = {200, {}, {}};
            rig.pass(600);
            QCOMPARE(rig.sent(), 2);
            QVERIFY(rig.body(1).value("id").toString() != rig.body(0).value("id").toString());
            QCOMPARE(rig.ways.at(1).server.url(), rig.office->logServer().url());
            QCOMPARE(rig.body(1).contains("user"), rig.office->logServer().user);
            QCOMPARE(rig.text(1), QString::fromUtf8(lines(1, 3)));
        }
    }
    void aPlaceThatCannotBeWrittenDownIsSaidOnceAndTheLogStillGoes()
    {
        Rig rig;
        QVERIFY(QDir().mkdir(rig.stateFile())); // a folder where the file should be
        rig.write(lines(1, 3));
        rig.begin();
        rig.connectVpn();
        rig.pass(60);
        rig.write(lines(4, 1));
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 2);
        QCOMPARE(rig.text(1), QString::fromUtf8(lines(4, 1)));
        QCOMPARE(rig.said.filter("could not be written down").size(), 1);
    }
    void whatTheServerRefusesIsNotSentAgain()
    {
        Rig rig;
        rig.write(lines(1, 3));
        rig.begin();
        rig.connectVpn();
        rig.reply = {400, {}, {}};
        rig.pass(60);
        QCOMPARE(rig.sent(), 1);
        QCOMPARE(rig.shipper->status().value("error").toString(), QString("http-400"));
        QVERIFY(rig.said.last().contains("answers 400"));
        rig.write(lines(4, 2));
        rig.reply = {200, {}, {}};
        rig.pass(600);
        QCOMPARE(rig.sent(), 1); // no second try for this one
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 2);
        QCOMPARE(rig.text(1), QString::fromUtf8(lines(4, 2)));

        // "Too large": half of it ten minutes later, the newest lines.
        QByteArray much;
        quint32 seed = 3;
        for (int number = 0; number < 3000; ++number) {
            QByteArray line = "2026-12-25T12:00:00.000+03:00 ";
            for (int count = 0; count < 100; ++count) { seed = seed * 1664525u + 1013904223u; line += "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/"[seed >> 26]; }
            much += line + '\n';
        }
        rig.write(much);
        rig.reply = {413, {}, {}};
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 3);
        const auto first = rig.text(2).toUtf8();
        QVERIFY(much.endsWith(first) && first.size() > 100 * 1024);
        QVERIFY(rig.said.last().contains("too large"));
        rig.reply = {200, {}, {}};
        rig.pass(600);
        QCOMPARE(rig.sent(), 4);
        const auto second = rig.text(3).toUtf8();
        QVERIFY2(second.size() < first.size() * 2 / 3 && second.size() > first.size() / 4 && much.endsWith(second), qPrintable(QString("%1 %2").arg(first.size()).arg(second.size())));
        QVERIFY(rig.body(3).value("log").toObject().value("skipped").toDouble() > 0);
        QVERIFY(rig.state().limit < mostBody);
        // And what follows begins behind all of it.
        rig.write(lines(900, 1));
        rig.pass(2 * 3600);
        QCOMPARE(rig.text(4), QString::fromUtf8(lines(900, 1)));
    }
    void everyConnectIsToldOnce()
    {
        Rig rig;
        rig.begin();
        // Two that did not get in, then one that did.
        rig.shipper->sessionBegan("vpn.example.com");
        rig.shipper->sessionEvent({{"event", "way"}, {"way", QJsonObject{{"type", "openconnect"}}}}, {});
        rig.shipper->sessionEvent({{"event", "error"}, {"message", "Wrong words"}, {"code", "auth-refused"}}, {});
        rig.pass(20);
        rig.shipper->sessionEnded();
        rig.shipper->sessionEnded(); // said twice: one line all the same
        rig.shipper->sessionBegan("vpn.example.com");
        rig.pass(5);
        rig.shipper->sessionEnded();
        QCOMPARE(rig.state().sessions.size(), 2);
        rig.connectVpn();
        rig.pass(60);
        QCOMPARE(rig.sent(), 1);
        auto sessions = rig.body(0).value("sessions").toArray();
        QCOMPARE(sessions.size(), 2);
        QCOMPARE(sessions.at(0).toObject(), (QJsonObject{{"started", "2026-12-25T10:00:00+03:00"}, {"ended", "2026-12-25T10:00:20+03:00"},
            {"gateway", "vpn.example.com"}, {"way", "openconnect"}, {"end", "auth-refused"}, {"lost", 0}}));
        QCOMPARE(sessions.at(1).toObject().value("end").toString(), QString());
        QVERIFY(rig.state().sessions.isEmpty());
        // The one that is up is in "vpn" until it is over; then it is a line of the next upload.
        rig.shipper->sessionEvent({{"event", "lost"}}, "anna");
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 1); // it waits for its server: nothing would get through
        rig.shipper->sessionEvent({{"event", "reconnected"}}, "anna");
        rig.settle();
        QCOMPARE(rig.sent(), 2);
        QVERIFY(rig.body(1).value("sessions").toArray().isEmpty());
        rig.shipper->sessionEnded();
        rig.pass(86400);
        QCOMPARE(rig.sent(), 2);
        rig.connectVpn();
        rig.pass(60);
        QCOMPARE(rig.sent(), 3);
        sessions = rig.body(2).value("sessions").toArray();
        QCOMPARE(sessions.size(), 1);
        QCOMPARE(sessions.at(0).toObject().value("lost").toInt(), 1);
        QCOMPARE(sessions.at(0).toObject().value("connected").toString(), QString("2026-12-25T10:00:25+03:00"));
        // No more than fifty of them wait, however long nobody gets in.
        rig.shipper->sessionEnded();
        for (int number = 0; number < 70; ++number) { rig.shipper->sessionBegan("vpn.example.com"); rig.shipper->sessionEnded(); }
        QCOMPARE(rig.state().sessions.size(), mostSessions);
        QVERIFY(QFile(rig.stateFile()).size() < mostState);
    }
    void theJournalOfTheOfficeGoesWithIt()
    {
        Rig rig;
        rig.begin();
        rig.office->start();
        rig.office->firewallFailed("the first failure");
        const auto entries = rig.office->journal(2000, mostJournal);
        QVERIFY(entries.size() >= 2);
        rig.connectVpn();
        rig.pass(60);
        QCOMPARE(rig.sent(), 1);
        QCOMPARE(rig.body(0).value("journal").toArray(), entries);
        // The next one has only what came after.
        rig.office->firewallFailed("the second failure");
        rig.office->firewallFailed("the third failure, password=hunter2");
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 2);
        const auto next = rig.body(1).value("journal").toArray();
        QCOMPARE(next.size(), 2);
        QCOMPARE(next.at(0).toObject().value("text").toString(), QString("the second failure"));
        QVERIFY(next.at(1).toObject().value("text").toString().startsWith("the third failure") && !unpack(rig.packs.at(1)).contains("hunter2"));
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 3);
        QVERIFY(rig.body(2).value("journal").toArray().isEmpty());
        // A server that does not take an upload does not lose the journal of that time.
        rig.reply = {503, {}, {}};
        rig.office->firewallFailed("the fourth failure");
        rig.pass(2 * 3600);
        rig.pass(600);
        rig.reply = {200, {}, {}};
        rig.office->firewallFailed("the fifth failure");
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 6);
        QCOMPARE(rig.body(5).value("journal").toArray().size(), 2);
    }
    void theServiceDoesNotWaitForTheJournalToBeLookedThrough()
    {
        Rig rig;
        rig.begin();
        rig.office->start();
        rig.connectVpn();
        rig.pass(60);
        QCOMPARE(rig.sent(), 1);
        // The server is away for a day while much happens: every attempt looks
        // through all that was not sent yet, and not in the thread of the service.
        rig.reply = {0, "refused", {}};
        const int before = Digest::made;
        int entries = 0;
        for (int attempt = 0; attempt < 8; ++attempt) {
            for (int number = 0; number < 50; ++number) rig.office->firewallFailed(QStringLiteral("failure %1").arg(++entries));
            rig.pass(2 * 3600);
        }
        QVERIFY(rig.sent() > 5);
        const int refused = rig.sent();
        rig.reply = {200, {}, {}};
        for (int time = 0; time < 3; ++time) rig.pass(2 * 3600);
        QCOMPARE(Digest::made, before);
        // Every entry has arrived, once and in its place.
        QStringList told, expected;
        for (int upload = refused; upload < rig.sent(); ++upload)
            for (const auto& entry : rig.body(upload).value("journal").toArray()) told << entry.toObject().value("text").toString();
        for (int number = 1; number <= entries; ++number) expected << QStringLiteral("failure %1").arg(number);
        QCOMPARE(told, expected);
    }
    void theLoginStaysHereWhenTheAdministratorSaysSo()
    {
        Rig rig;
        rig.write("2026-12-25T10:00:00.000+03:00 IKEv2: the session of anna.ivanova is up\n");
        rig.begin("\"logs\":{\"url\":\"https://10.20.0.9:8443/\",\"user\":false,\"everyHours\":6}");
        QCOMPARE(rig.shipper->status().value("server").toString(), QString("10.20.0.9:8443"));
        rig.connectVpn("anna.ivanova");
        rig.pass(60);
        QCOMPARE(rig.sent(), 1);
        QVERIFY(!rig.body(0).contains("user"));
        QVERIFY(!unpack(rig.packs.first()).contains("ivanova"));
        QCOMPARE(rig.text(0), QString("2026-12-25T10:00:00.000+03:00 IKEv2: the session of <user> is up\n"));
        // And "everyHours" is the pause.
        rig.pass(6 * 3600 - 1);
        QCOMPARE(rig.sent(), 1);
        rig.pass(1);
        QCOMPARE(rig.sent(), 2);
    }
    // The certificate of the computer is enough for this VPN.
    void aVpnWithoutALoginNamesNobody()
    {
        Rig rig;
        rig.write(lines(1, 2));
        rig.begin();
        rig.connectVpn(QString());
        rig.pass(60);
        QCOMPARE(rig.sent(), 1);
        QVERIFY2(!rig.body(0).contains("user"), qPrintable(rig.body(0).value("user").toString()));
        QCOMPARE(rig.body(0).value("computer").toString(), QString("laptop-7"));
        QCOMPARE(rig.text(0).toUtf8(), lines(1, 2));
        // The next Connect has a login, and its uploads have it too.
        rig.shipper->sessionEnded();
        rig.connectVpn();
        rig.pass(2 * 3600);
        QCOMPARE(rig.sent(), 2);
        QCOMPARE(rig.body(1).value("user").toString(), QString("anna"));
    }
    void onlyAPlainFileOfTheServiceIsRead()
    {
        QTemporaryDir directory;
        const auto path = directory.filePath("service.log"), secret = directory.filePath("secret");
        const auto put = [](const QString& name, const QByteArray& text, int mode) {
            QFile::remove(name);
            QFile file(name);
            return file.open(QIODevice::WriteOnly) && file.write(text) == text.size() && ::chmod(QFile::encodeName(name).constData(), mode_t(mode)) == 0;
        };
        QVERIFY(put(path, lines(1, 3), 0644));
        auto source = LogShipper::source(path);
        QVERIFY(source && source->size == lines(1, 3).size() && source->mark == Source::markOf(lines(1, 3)));
        QCOMPARE(source->read(0, 1000), lines(1, 3));
        QCOMPARE(LogShipper::systemLog({directory.filePath("service.log.previous"), path}, {}, mostText).text, lines(1, 3));
        // What is written after the look belongs to the next upload.
        { QFile file(path); QVERIFY(file.open(QIODevice::Append)); file.write(lines(4, 1)); }
        QCOMPARE(source->size, lines(1, 3).size());
        // A link, a second name, a file others can write, a folder, nothing.
        QVERIFY(put(secret, "secret words\n", 0600));
        QVERIFY(QFile::remove(path));
        QCOMPARE(::symlink(QFile::encodeName(secret).constData(), QFile::encodeName(path).constData()), 0);
        QVERIFY(!LogShipper::source(path));
        QVERIFY(QFile::remove(path));
        QCOMPARE(::link(QFile::encodeName(secret).constData(), QFile::encodeName(path).constData()), 0);
        QVERIFY(!LogShipper::source(path));
        QVERIFY(put(path, "secret words\n", 0664));
        QVERIFY(!LogShipper::source(path));
        QVERIFY(put(path, "secret words\n", 0646));
        QVERIFY(!LogShipper::source(path));
        QVERIFY(QFile::remove(path) && QDir().mkdir(path));
        QVERIFY(!LogShipper::source(path));
        QVERIFY(!LogShipper::source(directory.filePath("absent")));
        QVERIFY(LogShipper::systemLog({path, directory.filePath("absent")}, {}, mostText).text.isEmpty());
    }
};

QTEST_GUILESS_MAIN(LogShipTest)
#include "LogShipTest.moc"
