// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QByteArray>
#include <QHostAddress>
#include <QTcpSocket>
#include <QTimer>
#include <gnutls/gnutls.h>
#include <functional>

// Is the server there, at its ordinary port? Something that takes a connection
// is not enough: the login page of a hotel does so in the name of everybody. So
// it has to greet with the certificate of the server, checked as OpenConnect
// checks it. Nothing is told to it, and no login begins.
//
// Lives in the thread of its owner and never blocks it.
class ServerDoor : public QObject {
    Q_OBJECT
public:
    struct Server {
        QString name;          // the certificate must be issued for it
        QHostAddress address;
        quint16 port = 443;
        QString authorities;   // file with the trusted ones
        QByteArray priority;   // what may be used, in the words of GnuTLS
    };
    // Prepares the socket before the first packet; false: do not go at all.
    using Prepare = std::function<bool(QTcpSocket& socket)>;

    ServerDoor(const Server& server, const Prepare& prepare, int milliseconds, QObject* parent);
    ~ServerDoor() override;

signals:
    void answered(bool there); // once, never from the constructor

private:
    void greet();
    void over(bool there);
    static ssize_t push(gnutls_transport_ptr_t door, const void* data, size_t size);
    static ssize_t pull(gnutls_transport_ptr_t door, void* data, size_t size);

    QByteArray m_name; // GnuTLS keeps only where it is
    QTcpSocket m_socket;
    QTimer m_limit;
    gnutls_session_t m_session = nullptr;
    gnutls_certificate_credentials_t m_trusted = nullptr;
    bool m_over = false;
};
