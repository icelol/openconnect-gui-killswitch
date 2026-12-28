// SPDX-License-Identifier: GPL-2.0-or-later
// office.json: how this company's office network is recognised. Only an
// administrator can write it, the installers and the settings do it with these
// rights (OfficeTool.h); the service goes by it. Without the file the mode
// "outside the office" does not exist, and only the settings offer to set it up.
//
//   {
//     "schema": 1,
//     "version": 1,
//     "dns": ["10.20.0.2", "10.30.0.2"],
//     "records": ["intranet.example.com A 10.20.0.80", "office.example.com TXT any text"],
//     "networks": ["10.20.0.0/16"],
//     "rememberDays": 7,
//     "mode": "outside",
//     "method": "exception",
//     "observe": true,
//     "locked": false,
//     "portalCheck": true,
//     "localNetwork": true,
//     "logs": {"url": "https://logs.example.com/upload", "keys": ["64 hexadecimal digits"], "everyHours": 2, "user": true}
//   }
//
// This is the office if one of the name servers knows one of the records just
// like that. Nobody can fake the other kind of check, but it needs servers with
// a key of their own; both may stand in one file, and one proof is enough:
//
//     "servers": ["10.20.0.5:8443", "10.30.0.5:8443"],
//     "keys": ["sha256/RFC4648-base64=", "sha256/..."],
//     "checkAddress": true,
//
// Everything else may be left out. A file with an unknown field or a value that
// makes no sense is refused as a whole: a typing error must not quietly change
// what is closed.
#pragma once

#include "OfficeTypes.h"

#include <optional>

namespace Office {

// Where the service sends its log, through the VPN (LogShip.h). Without a
// host: nowhere.
struct LogServer {
    QString host;           // a name, or an address
    quint16 port = 443;
    QString path;           // "/upload"
    QList<QByteArray> keys; // SHA-256 of the SubjectPublicKeyInfo, 32 bytes each; none: an authority the computer trusts and the name decide
    int everyHours = 2;
    bool user = true;       // the VPN login goes with it

    bool wanted() const { return !host.isEmpty(); }
    // The host as people write it, with the port when it is not the usual one.
    QString shown() const;
    QString url() const { return wanted() ? QStringLiteral("https://") + shown() + path : QString(); }
    bool operator==(const LogServer& other) const
    {
        return std::tie(host, port, path, keys, everyHours, user) == std::tie(other.host, other.port, other.path, other.keys, other.everyHours, other.user);
    }
};

struct Policy {
    int version = 0;
    QList<CheckServer> servers; // of both kinds
    Proofs proofs;
    QStringList networks;      // the company's own ranges, normalised ("10.20.0.0/16")
    int rememberDays = 7;      // 0: a network opens only after an answer

    // What the company wants on this computer; absent: left to the person.
    std::optional<QString> mode;    // "never", "outside", "always"
    std::optional<Method> method;
    std::optional<bool> observe;    // only write down what would have been closed
    bool locked = false;            // the person cannot change the three above; only with "outside"
    bool portalCheck = true;        // look outside whether the network wants a login first (PortalCheck.h)
    bool localNetwork = true;       // the person may allow the printers at home while the block is on
    LogServer logs;                 // the log of the service goes to a server of the company

    QByteArray digest;              // SHA-256 of the file, tells one policy from another

    bool valid() const { return !servers.isEmpty(); }

    static bool parse(const QByteArray& json, Policy& policy, QString& error);
    // The file, only if it is a regular one that nobody but an administrator can
    // change. "policy" and "contents" may hold what was read last: the same text
    // is not taken apart again. A file that is refused leaves both as they were.
    static bool read(const QString& path, Policy& policy, QByteArray& contents, QString& error);
    static QString systemFile();
};

QString methodName(Method method);
std::optional<Method> methodFromName(const QString& name);

// A range written with its prefix length: "10.20.30.40/16" -> "10.20.0.0/16".
// Empty if it is not one.
QString normalisedRange(const QString& text);
bool rangeContains(const QString& range, const QString& address);
// Ranges that home routers, phones and hotels use all the time. Such a range
// never becomes an exception by itself: only the exact address does.
bool commonRange(const QString& range);

} // namespace Office
