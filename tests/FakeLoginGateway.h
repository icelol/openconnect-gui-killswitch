// SPDX-License-Identifier: GPL-2.0-or-later
// A stand-in for the login part of an AnyConnect-compatible gateway, for
// tests that run the real VPN library. It listens on 127.0.0.1 only, serves
// the login form over TLS and answers the request that carries the password
// as the test asks. Its certificate is signed by an authority made for this
// one object; both keys exist only in memory and go away with it.
#pragma once

#include <QByteArray>
#include <QFile>
#include <QString>
#include <QTemporaryDir>
#include <arpa/inet.h>
#include <atomic>
#include <cstring>
#include <ctime>
#include <functional>
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

class FakeLoginGateway {
public:
    // What the request with the password gets.
    enum class Answer {
        Status401, // as ocserv refuses a password: 401 with no body
        Status403,
        Status500,
        Drop,      // the connection is closed without an answer
        AskMore,   // another question, that only a person can answer
        LetIn,     // a session, and a tunnel for it
    };

    explicit FakeLoginGateway(Answer answer) : m_answer(answer) { }
    FakeLoginGateway(const FakeLoginGateway&) = delete;
    FakeLoginGateway& operator=(const FakeLoginGateway&) = delete;

    ~FakeLoginGateway()
    {
        m_stop = true;
        if (m_thread.joinable()) m_thread.join();
        if (m_listener >= 0) ::close(m_listener);
        if (m_credentials) gnutls_certificate_free_credentials(m_credentials);
        if (m_leaf) gnutls_x509_crt_deinit(m_leaf);
        if (m_authority) gnutls_x509_crt_deinit(m_authority);
        if (m_leafKey) gnutls_x509_privkey_deinit(m_leafKey);
        if (m_authorityKey) gnutls_x509_privkey_deinit(m_authorityKey);
    }

    // False with error() set when the certificate or the listener could not be made.
    bool start()
    {
        if (!makeCertificates() || !listen()) return false;
        m_thread = std::thread([this] { serve(); });
        return true;
    }

    QString error() const { return m_error; }
    quint16 port() const { return m_port; }
    // The authority's certificate, for the profile's "CA certificate".
    QString authorityFile() const { return m_directory.filePath("authority.pem"); }
    // How many requests carried a password.
    int passwordsReceived() const { return m_passwords.load(); }
    // How many connections there were at all.
    int visits() const { return m_visits.load(); }
    // Whether the last request with a password carried this one.
    bool heard(const QString& password)
    {
        const std::lock_guard lock(m_mutex);
        return m_lastLogin.contains('>' + password.toUtf8() + '<') || m_lastLogin.contains('=' + password.toUtf8().toPercentEncoding());
    }
    // From now on; what is asked for the tunnel is told in the thread of the server.
    void change(Answer answer) { m_answer = answer; }
    int tunnels() const { return m_tunnels.load(); }
    void whenAskedForATunnel(std::function<void()> tell) { m_tell = std::move(tell); }
    // Its own certificate and key, for another service at the same address.
    bool writeCertificate(const QString& certificate, const QString& key) const
    {
        gnutls_datum_t pem[2] { { nullptr, 0 }, { nullptr, 0 } };
        const bool made = !gnutls_x509_crt_export2(m_leaf, GNUTLS_X509_FMT_PEM, &pem[0])
            && !gnutls_x509_privkey_export2(m_leafKey, GNUTLS_X509_FMT_PEM, &pem[1]);
        bool written = made;
        for (int i = 0; i < 2; ++i) {
            QFile file(i ? key : certificate);
            written = written && file.open(QIODevice::WriteOnly) && file.write(reinterpret_cast<const char*>(pem[i].data), pem[i].size) == qint64(pem[i].size);
            gnutls_free(pem[i].data);
        }
        return written;
    }

private:
    bool fail(const char* what, int code = 0)
    {
        m_error = QString::fromLatin1(what);
        if (code) m_error += QStringLiteral(": ") + QString::fromLatin1(gnutls_strerror(code));
        return false;
    }

    static int newKey(gnutls_x509_privkey_t* key)
    {
        const int code = gnutls_x509_privkey_init(key);
        return code ? code : gnutls_x509_privkey_generate(*key, GNUTLS_PK_ECDSA,
            GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0);
    }

    // A certificate for `key`; signed by itself when `issuer` is null.
    static int newCertificate(gnutls_x509_crt_t* made, const char* name, gnutls_x509_privkey_t key,
        gnutls_x509_crt_t issuer, gnutls_x509_privkey_t issuerKey)
    {
        gnutls_x509_crt_t crt = nullptr;
        int code = gnutls_x509_crt_init(&crt);
        if (code) return code;
        *made = crt;
        unsigned char serial[8];
        static const unsigned char loopback[4] = { 127, 0, 0, 1 };
        const auto now = ::time(nullptr);
        if ((code = gnutls_rnd(GNUTLS_RND_NONCE, serial, sizeof(serial)))) return code;
        serial[0] = (serial[0] & 0x7f) | 0x01;
        if ((code = gnutls_x509_crt_set_version(crt, 3))
            || (code = gnutls_x509_crt_set_dn_by_oid(crt, GNUTLS_OID_X520_COMMON_NAME, 0, name, std::strlen(name)))
            || (code = gnutls_x509_crt_set_key(crt, key))
            || (code = gnutls_x509_crt_set_serial(crt, serial, sizeof(serial)))
            || (code = gnutls_x509_crt_set_activation_time(crt, now - 3600))
            || (code = gnutls_x509_crt_set_expiration_time(crt, now + 24 * 3600))
            || (code = gnutls_x509_crt_set_basic_constraints(crt, issuer ? 0 : 1, -1)))
            return code;
        if (!issuer) {
            if ((code = gnutls_x509_crt_set_key_usage(crt, GNUTLS_KEY_KEY_CERT_SIGN | GNUTLS_KEY_CRL_SIGN))) return code;
        } else if ((code = gnutls_x509_crt_set_key_usage(crt, GNUTLS_KEY_DIGITAL_SIGNATURE))
            || (code = gnutls_x509_crt_set_key_purpose_oid(crt, GNUTLS_KP_TLS_WWW_SERVER, 0))
            || (code = gnutls_x509_crt_set_subject_alt_name(crt, GNUTLS_SAN_DNSNAME, "localhost", 9, GNUTLS_FSAN_SET))
            || (code = gnutls_x509_crt_set_subject_alt_name(crt, GNUTLS_SAN_IPADDRESS, loopback, sizeof(loopback), GNUTLS_FSAN_APPEND))) {
            return code;
        }
        return gnutls_x509_crt_sign2(crt, issuer ? issuer : crt, issuerKey, GNUTLS_DIG_SHA256, 0);
    }

    bool makeCertificates()
    {
        if (!m_directory.isValid()) return fail("no temporary directory");
        int code;
        if ((code = newKey(&m_authorityKey)) || (code = newKey(&m_leafKey))) return fail("key", code);
        if ((code = newCertificate(&m_authority, "OpenConnect test authority", m_authorityKey, nullptr, m_authorityKey)))
            return fail("authority certificate", code);
        if ((code = newCertificate(&m_leaf, "localhost", m_leafKey, m_authority, m_authorityKey)))
            return fail("gateway certificate", code);
        gnutls_datum_t pem { nullptr, 0 };
        if ((code = gnutls_x509_crt_export2(m_authority, GNUTLS_X509_FMT_PEM, &pem))) return fail("export", code);
        QFile file(authorityFile());
        const bool written = file.open(QIODevice::WriteOnly)
            && file.write(reinterpret_cast<const char*>(pem.data), pem.size) == qint64(pem.size);
        gnutls_free(pem.data);
        if (!written) return fail("authority file");
        if ((code = gnutls_certificate_allocate_credentials(&m_credentials))) return fail("credentials", code);
        if ((code = gnutls_certificate_set_x509_key(m_credentials, &m_leaf, 1, m_leafKey))) return fail("credentials key", code);
        return true;
    }

    bool listen()
    {
        m_listener = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in name {};
        name.sin_family = AF_INET;
        name.sin_len = sizeof(name);
        name.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof(name);
        if (m_listener < 0 || ::bind(m_listener, reinterpret_cast<sockaddr*>(&name), sizeof(name)) != 0
            || ::listen(m_listener, 8) != 0
            || ::getsockname(m_listener, reinterpret_cast<sockaddr*>(&name), &length) != 0)
            return fail("loopback listener");
        m_port = ntohs(name.sin_port);
        return true;
    }

    void serve()
    {
        while (!m_stop) {
            pollfd waiting { m_listener, POLLIN, 0 };
            if (::poll(&waiting, 1, 50) <= 0) continue;
            const int fd = ::accept(m_listener, nullptr, nullptr);
            if (fd < 0) continue;
            ++m_visits;
            const int on = 1;
            ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
            const timeval limit { 5, 0 }; // a client that says nothing cannot hold the test
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
            ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
            gnutls_session_t session = nullptr;
            if (gnutls_init(&session, GNUTLS_SERVER) == 0) {
                gnutls_set_default_priority(session);
                gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, m_credentials);
                gnutls_transport_set_int(session, fd);
                int code;
                do code = gnutls_handshake(session); while (code == GNUTLS_E_INTERRUPTED);
                if (code == 0) talk(session);
                gnutls_deinit(session);
            }
            ::close(fd);
        }
    }

    // One request with its body; false when the client went away.
    bool request(gnutls_session_t session, QByteArray& head, QByteArray& body)
    {
        QByteArray data;
        char buffer[4096];
        qsizetype end = -1, length = 0;
        for (;;) {
            if (end < 0 && (end = data.indexOf("\r\n\r\n")) >= 0) {
                head = data.left(end);
                for (const auto& line : head.split('\n'))
                    if (line.toLower().startsWith("content-length:")) length = line.mid(15).trimmed().toLongLong();
            }
            if (end >= 0 && data.size() >= end + 4 + length) break;
            if (m_stop || data.size() > 1024 * 1024) return false;
            const auto got = gnutls_record_recv(session, buffer, sizeof(buffer));
            if (got == GNUTLS_E_INTERRUPTED) continue;
            if (got <= 0) return false;
            data.append(buffer, got);
        }
        body = data.mid(end + 4, length);
        return true;
    }

    static void answer(gnutls_session_t session, int status, const char* reason, const QByteArray& body, const QByteArray& more = {})
    {
        QByteArray out = "HTTP/1.1 " + QByteArray::number(status) + ' ' + reason + "\r\n" + more;
        if (!body.isEmpty()) out += "Content-Type: text/xml\r\n";
        out += "Content-Length: " + QByteArray::number(body.size()) + "\r\n\r\n" + body;
        qsizetype sent = 0;
        while (sent < out.size()) {
            const auto done = gnutls_record_send(session, out.constData() + sent, out.size() - sent);
            if (done == GNUTLS_E_INTERRUPTED) continue;
            if (done <= 0) return;
            sent += done;
        }
    }

    void talk(gnutls_session_t session)
    {
        static const QByteArray form =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<config-auth client=\"vpn\" type=\"auth-request\">\n"
            "<auth id=\"main\"><message>Please enter your username and password.</message>\n"
            "<form method=\"post\" action=\"/auth\">\n"
            "<input type=\"text\" name=\"username\" label=\"Username:\" />\n"
            "<input type=\"password\" name=\"password\" label=\"Password:\" />\n"
            "</form></auth></config-auth>";
        static const QByteArray more =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<config-auth client=\"vpn\" type=\"auth-request\">\n"
            "<auth id=\"main\"><message>One more thing.</message>\n"
            "<form method=\"post\" action=\"/auth\">\n"
            "<input type=\"password\" name=\"secondary_password\" label=\"Code:\" />\n"
            "</form></auth></config-auth>";
        static const QByteArray welcome =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<config-auth client=\"vpn\" type=\"complete\"><auth id=\"success\"><message>Welcome</message></auth></config-auth>";
        QByteArray head, body;
        while (request(session, head, body)) {
            if (head.startsWith("CONNECT ")) {
                ++m_tunnels;
                if (m_tell) m_tell();
                answer(session, 200, "CONNECTED", {}, "X-CSTP-Version: 1\r\nX-CSTP-Address: 10.30.0.9\r\n"
                    "X-CSTP-Netmask: 255.255.255.255\r\nX-CSTP-MTU: 1400\r\nX-CSTP-DPD: 30\r\nX-CSTP-Keepalive: 30\r\n");
                continue;
            }
            if (!body.contains("<password>") && !body.contains("password=")) {
                answer(session, 200, "OK", form);
                continue;
            }
            { const std::lock_guard lock(m_mutex); m_lastLogin = body; }
            ++m_passwords;
            switch (m_answer.load()) {
            case Answer::Status401: answer(session, 401, "Unauthorized", {}); break;
            case Answer::Status403: answer(session, 403, "Forbidden", "no"); break;
            case Answer::Status500: answer(session, 500, "Internal Server Error", "oops"); break;
            case Answer::Drop: return;
            case Answer::AskMore: answer(session, 200, "OK", more); break;
            case Answer::LetIn: answer(session, 200, "OK", welcome, "Set-Cookie: webvpn=0123456789abcdef; Secure\r\n"); break;
            }
        }
    }

    std::atomic<Answer> m_answer;
    std::function<void()> m_tell;
    std::mutex m_mutex;
    QByteArray m_lastLogin; // guarded by m_mutex
    QTemporaryDir m_directory;
    QString m_error;
    gnutls_x509_privkey_t m_authorityKey = nullptr, m_leafKey = nullptr;
    gnutls_x509_crt_t m_authority = nullptr, m_leaf = nullptr;
    gnutls_certificate_credentials_t m_credentials = nullptr;
    int m_listener = -1;
    quint16 m_port = 0;
    std::atomic<bool> m_stop { false };
    std::atomic<int> m_passwords { 0 }, m_visits { 0 }, m_tunnels { 0 };
    std::thread m_thread;
};
