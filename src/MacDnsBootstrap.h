// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <QList>
#include <QStringList>

namespace MacDnsBootstrap {
// What a lookup did, for the service log and the status shown to the user.
struct Result {
    QStringList addresses;   // IPv4 first; never loopback, multicast, unspecified or link-local
    int serversAsked = 0;    // servers a question was actually sent to
    int serversAnswered = 0; // servers that settled a question: addresses, or "no such name / no such record"
    int serversFailed = 0;   // servers that replied only with an error code (SERVFAIL, REFUSED, ...)
    qint64 elapsedMs = 0;
    QString error;           // empty when at least one address was obtained
};
struct Endpoint {
    QString address; // may carry an IPv6 scope: fe80::1%en0
    quint16 port = 53;
};

// Name servers of the system configuration, in the order scutil prints them.
QStringList systemServers();
QStringList parseServers(const QString& scutilOutput);

// Self-contained UDP client: asks every server for A and AAAA from the calling
// thread and closes every socket before returning. No resolver library, no
// worker threads, nothing left running. Only the root service's own sockets
// match the temporary "user 0" firewall rules, so this must stay in-process.
Result query(const QString& host, const QStringList& servers, int timeoutMs = 3000);
// The same with explicit ports, for local test responders.
Result queryEndpoints(const QString& host, const QList<Endpoint>& servers, int timeoutMs = 3000);
QStringList lookup(const QString& host, const QStringList& servers, QString& error);

// The ordinary system resolver (mDNSResponder: /etc/hosts, per-domain
// resolvers, profile DNS settings) with a hard time limit and no thread left
// behind. Used only while the network is still open, before the block.
Result systemLookup(const QString& host, int timeoutMs = 4000);

// True for an address a VPN gateway can have: not loopback, multicast,
// unspecified, broadcast or link-local.
bool usable(const QString& address);
// IPv4 before IPv6, original order kept inside each family, no duplicates.
QStringList ordered(const QStringList& addresses);
// "3 DNS servers asked, none answered" and the like, for a status notice.
QString describe(const Result& result);
}
