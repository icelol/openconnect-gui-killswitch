// SPDX-License-Identifier: GPL-2.0-or-later
// Which filters let an office through the block on Windows, as plain data:
// nothing here calls Windows, so the rules can be tested on every system.
// NetworkGuardWin.cpp loads them.
//
// A permit that outlives the service is always bound to an adapter AND to the
// own address there. In another network it does not match, so Windows itself
// keeps that network closed. Whatever would match in every network (broadcast,
// multicast, link-local IPv6, the neighbours) ends with the service.
#pragma once

#include "LocalNetwork.h"
#include "OfficePolicy.h"

#include "Digest.h"

#include <QHostAddress>
#include <QSet>
#include <QUuid>

namespace WindowsOffice {

// The order of "layers" in NetworkGuardWin.cpp.
enum Layer { Connect4, Connect6, Accept4, Accept6 };

// Everything that is given has to match; of several ranges one is enough.
struct Permit {
    enum class Kind {
        Office,    // ordinary traffic of the office connection
        Nearby,    // broadcast, multicast and link-local IPv6 on it
        Neighbour, // a virtual machine, a board on a cable, somebody else's VPN
        Check,     // a check server, for the service itself only
        Device,    // printers and the like in a network that a person has allowed
        Closed,    // no permit: what stays closed there. It weighs more than a permit
    };
    Kind kind = Kind::Office;
    Layer layer = Connect4;
    bool lasting = false; // stays while the service is not running
    quint64 adapter = 0;  // NET_LUID; 0 for a check server
    // The adapter a packet came in through instead of the one that owns the
    // local address: a broadcast or multicast address belongs to no adapter.
    bool arrival = false;
    QStringList local, remote; // ranges ("10.20.0.0/16", "10.20.0.7/32"); empty: any address
    quint16 port = 0;          // TCP, of a check server
    // Of the devices. Several ports of one side are one condition as well.
    quint8 protocol = 0; // 0: any
    QList<quint16> remotePorts, localPorts;
    quint16 localPortsFrom = 0; // this one and all above

    // The same content always gives the same key, so a restarted service
    // recognises what it loaded before.
    QUuid key() const;
};

// Tells the office permits from all other filters, whatever their content.
constexpr uint keyFamily = 0x9b1d3f40;
constexpr ushort keyFamilyPart = 0x5a27;
inline bool isOfficeKey(const QUuid& key) { return key.data1 == keyFamily && key.data2 == keyFamilyPart; }

inline QUuid Permit::key() const
{
    auto text = QStringLiteral("1 %1 %2 %3 %4 %5 local=%6 remote=%7 port=%8")
                    .arg(int(kind)).arg(int(layer)).arg(int(lasting)).arg(adapter).arg(int(arrival))
                    .arg(local.join(QLatin1Char(',')), remote.join(QLatin1Char(','))).arg(port);
    // The others keep the keys they always had: Windows holds them across an update.
    if (kind == Kind::Device || kind == Kind::Closed) {
        text += QStringLiteral(" protocol=%1 from=%2").arg(protocol).arg(localPortsFrom);
        for (const auto one : remotePorts) text += QStringLiteral(" to:%1").arg(one);
        for (const auto one : localPorts) text += QStringLiteral(" at:%1").arg(one);
    }
    const auto hash = Digest::sha256(text.toUtf8());
    const auto byte = [&](int index) { return uchar(hash.at(index)); };
    return QUuid(keyFamily, keyFamilyPart, ushort(byte(0) << 8 | byte(1)),
        byte(2), byte(3), byte(4), byte(5), byte(6), byte(7), byte(8), byte(9));
}

constexpr int maxLinks = Office::Access::mostLinks, maxNeighbours = Office::Access::mostNeighbours,
              maxChecks = Office::Access::mostChecks, maxNetworks = Office::Access::mostAddresses,
              maxLocals = Office::Access::mostLocals;

// The two errors a person may see; MainWindow::serviceErrorText() knows them.
inline QString notValid(const QString& detail) { return QStringLiteral("An office exception is not valid: %1").arg(detail); }
inline QString notApplied(const QString& detail) { return QStringLiteral("The office exceptions could not be applied: %1").arg(detail); }

namespace detail {

inline bool version4(const QString& address) { return !address.contains(QLatin1Char(':')); }
inline int prefixLength(const QString& range) { return range.section(QLatin1Char('/'), 1).toInt(); }

// "10.20.0.7" -> "10.20.0.7/32", a range stays one. Empty: neither.
inline QString asRange(const QString& text)
{
    if (text.contains(QLatin1Char('/'))) return Office::normalisedRange(text);
    return Office::normalisedRange(text + (version4(text) ? QStringLiteral("/32") : QStringLiteral("/128")));
}

// So wide that naming it is no condition at all.
inline bool tooWide(const QString& range) { return prefixLength(range) < (version4(range) ? 8 : 16); }

// Addresses that say nothing about the network the computer is in.
inline bool everywhere(const QString& range)
{
    for (const auto known : {"0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3", "::/8", "fe80::/10", "ff00::/8"})
        if (Office::rangeContains(QLatin1String(known), range) || Office::rangeContains(range, QLatin1String(known))) return true;
    return false;
}

inline QStringList sorted(QStringList list)
{
    list.removeDuplicates();
    list.sort();
    return list;
}

// Where broadcasts and multicasts of these networks go to.
inline QStringList groups4(const QStringList& subnets)
{
    QStringList result{QStringLiteral("255.255.255.255/32"), QStringLiteral("224.0.0.0/4")};
    for (const auto& subnet : subnets) {
        if (!version4(subnet) || prefixLength(subnet) > 30) continue; // no broadcast address
        const auto first = QHostAddress(subnet.section(QLatin1Char('/'), 0, 0)).toIPv4Address();
        result << QHostAddress(first | (~quint32(0) >> prefixLength(subnet))).toString() + QStringLiteral("/32");
    }
    return sorted(result);
}

} // namespace detail

// The filters for these exceptions. False: they are refused as a whole and
// "problem" says why; a mistake must not end in a filter that opens too much.
inline bool permits(const Office::Access& access, QList<Permit>& result, QString& problem)
{
    using namespace detail;
    result.clear();
    problem.clear();
    const auto refuse = [&](const QString& why) { result.clear(); problem = why; return false; };
    const auto tooMany = [&](const char* what, int most) {
        return refuse(QStringLiteral("more than %1 %2").arg(most).arg(QLatin1String(what)));
    };
    if (access.links.size() > maxLinks) return tooMany("connections", maxLinks);
    if (access.neighbours.size() > maxNeighbours) return tooMany("neighbours", maxNeighbours);
    if (access.checks.size() > maxChecks) return tooMany("check servers", maxChecks);

    QSet<QUuid> known;
    const auto add = [&](const Permit& next) {
        const auto key = next.key();
        if (known.contains(key)) return;
        known << key;
        result << next;
    };
    const auto permit = [](Permit::Kind kind, Layer layer, quint64 adapter, bool lasting = false) {
        Permit value;
        value.kind = kind; value.layer = layer; value.adapter = adapter; value.lasting = lasting;
        return value;
    };
    // What arrives for everybody in the network. It names the adapter only.
    const auto addGroups = [&](Permit::Kind kind, quint64 adapter, bool ipv4, const QStringList& subnets) {
        auto group = permit(kind, Accept6, adapter);
        group.arrival = true;
        group.local << QStringLiteral("ff00::/8");
        add(group);
        if (!ipv4) return;
        group.layer = Accept4;
        group.local = groups4(subnets);
        add(group);
    };

    for (const auto& link : access.links) {
        if (!link.id) return refuse(QStringLiteral("a connection without an adapter"));
        if (link.networks.size() > maxNetworks || link.subnets.size() > maxNetworks) return tooMany("networks on one connection", maxNetworks);
        QStringList four, six, subnets;
        for (const auto& entry : link.networks) {
            const auto range = asRange(entry);
            if (range.isEmpty() || tooWide(range) || everywhere(range)) return refuse(entry);
            (version4(range) ? four : six) << range;
        }
        for (const auto& entry : link.subnets) {
            const auto range = Office::normalisedRange(entry);
            if (range.isEmpty()) return refuse(entry);
            subnets << range;
        }
        // Bound to no address the exception would be good for every network.
        if (four.isEmpty() && six.isEmpty()) continue;
        for (const auto layer : {Connect4, Connect6, Accept4, Accept6}) {
            const bool ipv4 = layer == Connect4 || layer == Accept4;
            auto own = permit(Permit::Kind::Office, layer, link.id, link.lasting);
            own.local = sorted(ipv4 ? four : six);
            if (!own.local.isEmpty()) add(own);
            if (ipv4) continue;
            // Name resolution, printers and shares nearby also use these,
            // where the network has no IPv6 of its own as well.
            auto nearby = permit(Permit::Kind::Nearby, layer, link.id);
            nearby.local << QStringLiteral("fe80::/10");
            add(nearby);
        }
        addGroups(Permit::Kind::Nearby, link.id, !four.isEmpty(), subnets);
    }

    const bool open = !result.isEmpty();
    for (const auto& neighbour : access.neighbours) {
        if (!neighbour.id || neighbour.kind == Office::Link::Kind::Uplink) return refuse(QStringLiteral("a neighbour that is none"));
        QStringList four, six;
        for (const auto& entry : neighbour.addresses) {
            const auto range = Office::normalisedRange(entry);
            if (range.isEmpty()) return refuse(entry);
            if (!tooWide(range)) (version4(range) ? four : six) << range;
        }
        if (!open) continue;
        if (neighbour.kind == Office::Link::Kind::Tunnel) {
            // Its own packets leave through an uplink and are judged there.
            for (const auto layer : {Connect4, Connect6, Accept4, Accept6}) add(permit(Permit::Kind::Neighbour, layer, neighbour.id));
            continue;
        }
        // Nothing beyond the networks at the adapter itself. More than a
        // filter should hold are left out: closed is the safe side.
        four = sorted(four).mid(0, maxNetworks);
        six = sorted(six).mid(0, maxNetworks) << QStringLiteral("fe80::/10");
        for (const auto layer : {Connect4, Connect6, Accept4, Accept6}) {
            const bool ipv4 = layer == Connect4 || layer == Accept4;
            auto beside = permit(Permit::Kind::Neighbour, layer, neighbour.id);
            beside.remote = ipv4 ? four : six;
            if (beside.remote.isEmpty()) continue;
            if (layer == Connect4) beside.remote << QStringLiteral("255.255.255.255/32") << QStringLiteral("224.0.0.0/4");
            if (layer == Connect6) beside.remote << QStringLiteral("ff00::/8");
            beside.remote = sorted(beside.remote);
            add(beside);
        }
        addGroups(Permit::Kind::Neighbour, neighbour.id, !four.isEmpty(), four);
    }

    for (const auto& server : access.checks) {
        const auto range = asRange(server.address);
        const QHostAddress address(server.address);
        if (range.isEmpty() || server.address.contains(QLatin1Char('/')) || address.isLoopback() || address.isMulticast() || !server.port)
            return refuse(server.address + QLatin1Char(':') + QString::number(server.port));
        auto check = permit(Permit::Kind::Check, version4(range) ? Connect4 : Connect6, 0);
        check.remote << range;
        check.port = server.port;
        add(check);
    }

    if (access.locals.size() > maxLocals) return tooMany("networks with devices", maxLocals);
    for (const auto& local : access.locals)
        if (const auto why = local.id ? Office::localProblem(local) : QStringLiteral("no adapter"); !why.isEmpty())
            return refuse(local.subnet + QStringLiteral(", ") + why);
    for (const auto& local : access.localsInUse()) {
        constexpr quint8 udp = 17;
        const auto devices = sorted(Office::localDevices(local));
        // None of them outlives the service. Windows lets the answers of a
        // connection through by itself; only the answer to a search, which comes
        // from another address than was asked, has to be let in.
        const auto from = [&](Layer layer, Permit::Kind kind = Permit::Kind::Device) {
            auto value = permit(kind, layer, local.id);
            value.local << local.own + QStringLiteral("/32");
            return value;
        };
        auto closed = from(Connect4, Permit::Kind::Closed);
        for (const auto port : Office::closedLocalPorts) closed.remotePorts << port;
        add(closed);
        auto connection = from(Connect4);
        connection.remote = devices;
        add(connection);
        auto answer = from(Accept4);
        answer.remote = devices;
        answer.protocol = udp;
        answer.localPortsFrom = Office::firstOwnPort;
        for (const auto& search : Office::discoveries) {
            auto question = from(Connect4);
            question.remote << QLatin1String(search.group) + QStringLiteral("/32");
            question.protocol = udp;
            question.remotePorts << search.port;
            add(question);
            answer.remotePorts << search.port;
        }
        add(answer);
        // An answer of mDNS goes to the port the question came from, or to all.
        answer.localPortsFrom = 0;
        answer.remotePorts = answer.localPorts = {Office::mdnsPort};
        add(answer);
        answer.local = {QLatin1String(Office::discoveries[0].group) + QStringLiteral("/32")};
        answer.arrival = true;
        add(answer);
    }
    return true;
}

} // namespace WindowsOffice
