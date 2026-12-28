// SPDX-License-Identifier: GPL-2.0-or-later
// Blocking outside the office: the data its parts exchange.
//
//   NetworkLinks  the network connections the computer has now
//   OfficeCheck   asks a server of the office over one connection: is this it?
//   OfficeLogic   decides from both what may be open; no clock and no I/O
//   OfficeMode    drives the three inside the service and keeps the state
//   NetworkGuard  puts the decision into the system firewall
#pragma once

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

#include <tuple>

namespace Office {

// How the network is closed outside the office.
enum class Method {
    // The block is always loaded and the office connection is an exception in
    // it. Another network does not match the exception, so it is closed by the
    // system itself, also while the service is not running.
    Exception,
    // Nothing is loaded in the office. The service loads the block as soon as
    // the computer has any connection that is not the office.
    Watch,
};

// One network connection as the system reports it now.
struct Link {
    enum class Kind {
        Uplink,    // has an address and a router of its own: it leads somewhere
        Neighbour, // no router: virtual machines, AirDrop, a test board on a cable
        Tunnel,    // somebody else's VPN: its packets leave through an uplink
    };
    QString name;          // macOS: "en0". Windows: the adapter's name as people see it
    quint64 id = 0;        // macOS: the interface index. Windows: the NET_LUID
    quint32 index = 0;     // the interface index a socket can be bound to
    Kind kind = Kind::Uplink;
    QStringList addresses; // own addresses with the prefix length ("10.20.1.30/23",
                           // "2001:db8::5/64"), IPv4 first; no link-local IPv6 ones
    QString router;        // the router's address, IPv4 where there is one
    QString hardware;      // the router's hardware address, "aa:bb:cc:dd:ee:ff"; empty while unknown
    bool automatic = true; // false: the address was typed in by hand, so it stays the same in every network
    bool primary = false;  // exactly one uplink has it: ordinary traffic goes there when no tunnel is up

    bool operator==(const Link& other) const
    {
        return std::tie(name, id, index, kind, addresses, router, hardware, automatic, primary)
            == std::tie(other.name, other.id, other.index, other.kind, other.addresses, other.router, other.hardware, other.automatic, other.primary);
    }
    bool operator!=(const Link& other) const { return !(*this == other); }
};

// Somebody inside the company who can say that this is the office.
struct CheckServer {
    QString address; // a literal IPv4 or IPv6 address, never a name
    quint16 port = 0;
    // One of the company's name servers, asked for Proofs::records. Otherwise
    // a server that owns one of Proofs::keys.
    bool dns = false;
    // To the firewall both are the same.
    bool operator==(const CheckServer& other) const
    {
        return std::tie(address, port)
            == std::tie(other.address, other.port);
    }
    bool operator!=(const CheckServer& other) const { return !(*this == other); }
};

// An entry of the company's own DNS that nobody outside gets to see.
struct Record {
    QString name;      // "intranet.example.com"
    bool text = false; // TXT; otherwise the value is an address (A, AAAA)
    QString value;
    bool operator==(const Record& other) const { return std::tie(name, text, value) == std::tie(other.name, other.text, other.value); }
};

// What counts as the office. One of them is enough.
struct Proofs {
    QList<Record> records;    // a name server knows one of these
    QList<QByteArray> keys;   // a server owns one of these: SHA-256 of the SubjectPublicKeyInfo, 32 bytes each
    bool checkAddress = true; // such a server must answer with the address it sees, too
};

enum class Answer {
    Office,    // a name server knows a record as it should be; or a server proved that it holds a pinned key and sees the address this connection really has
    OtherKey,  // something answered, but not with a pinned key, or not with TLS at all
    OtherPath, // the key is right, but the server sees another address: the way goes through a tunnel or a relay
    Silent,    // no connection, no answer in time, or nothing that says anything about the place
};

struct CheckResult {
    Answer answer = Answer::Silent;
    CheckServer server;
    int elapsedMs = 0;
    QString detail; // a few English words for the service log; never shown to the user
    bool reached = false; // somebody took the connection
};

// One connection that may be used without the VPN.
struct Opening {
    QString name;
    quint64 id = 0;
    // Own addresses the exception is for: exact ones ("10.20.1.30") or
    // ranges ("10.20.0.0/23", "2001:db8:1:2::/64").
    QStringList networks;
    // The network the connection is in, for incoming broadcasts ("10.20.0.0/23").
    QStringList subnets;
    // An office stays an exception while the service is not running. What was
    // opened by hand ends with the service where the system can do that.
    bool lasting = true;

    bool operator==(const Opening& other) const
    {
        return std::tie(name, id, networks, subnets, lasting)
            == std::tie(other.name, other.id, other.networks, other.subnets, other.lasting);
    }
    bool operator!=(const Opening& other) const { return !(*this == other); }
};

// The network at home, whose printers a person has allowed while the block is
// on: this computer may open connections to its devices and look for them.
// What stays closed there is in LocalNetwork.h. Never part of what is kept for
// the next start: the service opens it when it has seen the network again.
struct LocalNetwork {
    QString name;   // as in Link
    quint64 id = 0;
    QString own;    // this computer: "192.168.1.20"
    QString subnet; // "192.168.1.0/24"
    QString router; // "192.168.1.1"

    bool operator==(const LocalNetwork& other) const
    {
        return std::tie(name, id, own, subnet, router) == std::tie(other.name, other.id, other.own, other.subnet, other.router);
    }
    bool operator!=(const LocalNetwork& other) const { return !(*this == other); }
};

// Everything the block lets through besides what it always does.
struct Access {
    // With one more the firewall refuses the whole set, and the office is closed.
    static constexpr int mostLinks = 16, mostNeighbours = 32;
    static constexpr int mostChecks = 32;    // those of two policies, see OfficeMode::takePolicy()
    static constexpr int mostAddresses = 16; // of one link
    static constexpr int mostLocals = 16;
    QList<Opening> links;
    // Open together with "links", and only then: nothing leaves the computer
    // through them without passing one of the uplinks.
    QList<Link> neighbours;
    // The service itself (root / SYSTEM) may reach these to recognise the office.
    QList<CheckServer> checks;
    // Independent of the office, and also in the block of the older switch.
    QList<LocalNetwork> locals;

    // On a connection that is open as a whole nothing has to be allowed, and
    // what stays closed for a printer must not be closed there.
    QList<LocalNetwork> localsInUse() const
    {
        auto result = locals;
        result.removeIf([this](const LocalNetwork& local) {
            for (const auto& link : links) if (link.name == local.name || link.id == local.id) return true;
            return false;
        });
        return result;
    }

    bool operator==(const Access& other) const
    {
        return std::tie(links, neighbours, checks, locals)
            == std::tie(other.links, other.neighbours, other.checks, other.locals);
    }
    bool operator!=(const Access& other) const { return !(*this == other); }
};

} // namespace Office
