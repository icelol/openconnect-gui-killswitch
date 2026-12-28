// SPDX-License-Identifier: GPL-2.0-or-later
#include "ServerDoor.h"
#include <QFile>
#include <QNetworkProxy>
#include <cerrno>

ServerDoor::ServerDoor(const Server& server, const Prepare& prepare, int milliseconds, QObject* parent)
    : QObject(parent), m_name(server.name.toUtf8())
{
    m_socket.setProxy(QNetworkProxy::NoProxy);
    // Later: whoever made this has to be able to hear the answer.
    const auto closed = [this] { over(false); };
    connect(&m_socket, &QTcpSocket::errorOccurred, this, closed, Qt::QueuedConnection);
    connect(&m_socket, &QTcpSocket::disconnected, this, closed, Qt::QueuedConnection);
    connect(&m_limit, &QTimer::timeout, this, closed);
    m_limit.setSingleShot(true);
    // On macOS a socket that was bound says "connected" of a refused connection
    // too. Then there is nobody at the other end.
    connect(&m_socket, &QTcpSocket::connected, this, [this] { m_socket.peerPort() ? greet() : over(false); }, Qt::QueuedConnection);
    connect(&m_socket, &QTcpSocket::readyRead, this, [this] { if (m_session) greet(); });

    bool ready = !gnutls_certificate_allocate_credentials(&m_trusted);
    if (ready) {
        // Those of the computer and those delivered with the program, as
        // OpenConnect takes them. macOS has none in a form GnuTLS can read.
        const int own = gnutls_certificate_set_x509_system_trust(m_trusted);
        const int delivered = gnutls_certificate_set_x509_trust_file(m_trusted, QFile::encodeName(server.authorities).constData(), GNUTLS_X509_FMT_PEM);
        ready = own > 0 || delivered > 0;
    }
    ready = ready && !gnutls_init(&m_session, GNUTLS_CLIENT | GNUTLS_NONBLOCK)
        && !gnutls_priority_set_direct(m_session, server.priority.isEmpty() ? "NORMAL:%COMPAT" : server.priority.constData(), nullptr)
        && !gnutls_credentials_set(m_session, GNUTLS_CRD_CERTIFICATE, m_trusted)
        // An address is no name to ask for.
        && (!QHostAddress(server.name).isNull() || !gnutls_server_name_set(m_session, GNUTLS_NAME_DNS, m_name.constData(), size_t(m_name.size())));
    if (ready) {
        gnutls_session_set_verify_cert(m_session, m_name.constData(), 0);
        gnutls_transport_set_ptr(m_session, this);
        gnutls_transport_set_push_function(m_session, push);
        gnutls_transport_set_pull_function(m_session, pull);
    }
    if (!ready || !prepare(m_socket)) { QMetaObject::invokeMethod(this, closed, Qt::QueuedConnection); return; }
    m_limit.start(milliseconds);
    m_socket.connectToHost(server.address, server.port);
}

ServerDoor::~ServerDoor()
{
    m_socket.disconnect(this);
    m_socket.abort();
    if (m_session) gnutls_deinit(m_session);
    if (m_trusted) gnutls_certificate_free_credentials(m_trusted);
}

void ServerDoor::greet()
{
    int code;
    do code = gnutls_handshake(m_session);
    while (code < 0 && code != GNUTLS_E_AGAIN && !gnutls_error_is_fatal(code));
    if (code == GNUTLS_E_AGAIN || m_over) return;
    if (code == GNUTLS_E_SUCCESS) { gnutls_bye(m_session, GNUTLS_SHUT_WR); m_socket.flush(); }
    over(code == GNUTLS_E_SUCCESS);
}

void ServerDoor::over(bool there)
{
    if (m_over) return;
    m_over = true;
    m_limit.stop();
    emit answered(there);
}

ssize_t ServerDoor::push(gnutls_transport_ptr_t door, const void* data, size_t size)
{
    auto& self = *static_cast<ServerDoor*>(door);
    const auto written = self.m_socket.write(static_cast<const char*>(data), qint64(size));
    if (written < 0) gnutls_transport_set_errno(self.m_session, ECONNRESET);
    return ssize_t(written);
}

ssize_t ServerDoor::pull(gnutls_transport_ptr_t door, void* data, size_t size)
{
    auto& self = *static_cast<ServerDoor*>(door);
    if (self.m_socket.bytesAvailable()) return ssize_t(self.m_socket.read(static_cast<char*>(data), qint64(size)));
    if (self.m_socket.state() != QAbstractSocket::ConnectedState) return 0;
    gnutls_transport_set_errno(self.m_session, EAGAIN);
    return -1;
}
