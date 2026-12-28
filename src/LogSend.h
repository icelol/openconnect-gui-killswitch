// SPDX-License-Identifier: GPL-2.0-or-later
// The way of an upload to the server of the company: through the tunnel and no
// other way. Every socket is bound to the address this computer has in the
// tunnel and to the interface that carries it, before its first packet: where
// there is no tunnel any more, nothing leaves the computer. The name of the
// server is asked from the name servers the VPN has named, over the same way.
//
// The server proves who it is with a certificate for its name from an authority
// the computer trusts, or, where office.json names keys, with one of these keys
// and nothing else. A redirect is an answer like any other and is not followed.
#pragma once

#include "OfficePolicy.h"

#include <QByteArray>
#include <QHostAddress>
#include <QList>
#include <QString>
#include <QStringList>
#include <atomic>

namespace LogSend {

// One network interface as the system tells it.
struct Interface {
    QString name, shownName;
    quint32 index = 0;
    QList<QHostAddress> addresses;
};
QList<Interface> interfaces();
// The interface a socket has to be held to: the one that has this address, and
// the name where the system knows an interface of that name. 0: there is none,
// or more than one.
quint32 tunnelIndex(const QList<Interface>& all, const QHostAddress& own, const QString& name);

// The addresses in a line as the VPN names its name servers ("10.20.0.2, 10.20.0.3").
QStringList addressesIn(const QString& line);

struct Way {
    Office::LogServer server;
    QStringList own;         // the addresses of this computer in the tunnel
    QString tunnel;          // the name of its interface
    QStringList nameServers; // those the VPN has named
    QString authorities;     // the file with the trusted ones, beside those of the system
    quint16 namePort = 53;   // another one only in tests
};

struct Reply {
    int status = 0;  // of the answer; 0: there was none
    // Why not: "no-address", "no-name-server", "name", "connect", "tls",
    // "certificate", "key", "timeout", "answer". Empty with a status.
    QString problem;
    QString detail;  // a few English words for the service log
};

// One POST with this body, already packed. Blocks for as long as it takes, at
// most "limitMs": call it from a worker thread.
Reply post(const Way& way, const QByteArray& packed, const std::atomic<bool>* cancelled = nullptr, int limitMs = 30000);

// The addresses of a name, IPv4 first, asked over the tunnel. Empty: "reply" says why.
QList<QHostAddress> lookUp(const Way& way, int limitMs, const std::atomic<bool>* cancelled, Reply& reply);

// The list of authorities that comes with the program.
QString deliveredAuthorities();

} // namespace LogSend
