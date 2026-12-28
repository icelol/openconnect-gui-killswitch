// SPDX-License-Identifier: GPL-2.0-or-later
// Printers and other devices of a network at home while the block is on: what
// is let through there and what is not, for PF and for WFP alike. Plain data,
// nothing here calls the system.
//
// Open: connections from this computer to the addresses of its own network, and
// the questions with which devices are found. Closed: the router, name servers
// wherever they are, and everything from outside that is no answer. IPv4 only:
// the own link-local IPv6 address may be the same in every network, and then an
// exception for it is good in every network.
#pragma once

#include "OfficeTypes.h"

#include <QHostAddress>

#include <optional>

namespace Office {

// A question to a name server would leave the computer past the VPN: 853 is DNS over TLS.
constexpr quint16 closedLocalPorts[] = {53, 853};

// A device is looked for with a question to a group. Its answer comes from the
// address and this port of the device, which is another one than was asked.
struct Discovery {
    const char* group;
    quint16 port;
};
constexpr quint16 mdnsPort = 5353; // the only one where the group hears the answer, too
constexpr Discovery discoveries[] = {
    {"224.0.0.251", mdnsPort},  // mDNS: AirPrint, Bonjour
    {"239.255.255.250", 1900},  // SSDP: televisions, media servers
    {"239.255.255.250", 3702},  // WS-Discovery: printers and scanners in Windows
};
// Both systems take the port of an ordinary question from here upwards.
constexpr quint16 firstOwnPort = 49152;

// Qt reads "192.168.1" and "010.1.1.1" as well.
inline bool ipv4Literal(const QString& text, QHostAddress& address)
{
    return address.setAddress(text) && address.protocol() == QAbstractSocket::IPv4Protocol && address.toString() == text;
}

// IPv4 addresses that begin alike.
struct Range {
    quint32 first = 0;
    int length = 0;
    // Some address is in both.
    bool meets(const Range& other) const
    {
        const int common = qMin(length, other.length);
        return !common || (first ^ other.first) >> (32 - common) == 0;
    }
    bool operator==(const Range& other) const { return first == other.first && length == other.length; }
};

// "192.168.1.0/24", and what VPN servers send: "192.168.1.0/255.255.255.0",
// "192.168.1.77/24".
inline std::optional<Range> range(const QString& text)
{
    const auto slash = text.indexOf(QLatin1Char('/'));
    const auto tail = text.mid(slash + 1);
    QHostAddress address, mask;
    if (slash <= 0 || !ipv4Literal(text.left(slash), address)) return {};
    int length = tail.toInt();
    if (ipv4Literal(tail, mask)) {
        length = qPopulationCount(mask.toIPv4Address());
        if (quint64(mask.toIPv4Address()) != (quint64(0xffffffff) << (32 - length) & 0xffffffff)) return {}; // 255.0.255.0
    } else if (QString::number(length) != tail || length < 0 || length > 32) {
        return {};
    }
    return Range{length ? address.toIPv4Address() >> (32 - length) << (32 - length) : 0, length};
}

// A list of them, as office.json or a VPN server names its networks. IPv6 is no
// matter here. No value: an entry cannot be read or there are too many, and
// then nobody knows which addresses are meant.
inline std::optional<QList<Range>> ranges(const QStringList& texts, int most)
{
    if (texts.size() > most) return {};
    QList<Range> result;
    for (const auto& text : texts) {
        if (text.contains(QLatin1Char(':'))) {
            if (QHostAddress::parseSubnet(text).first.protocol() != QAbstractSocket::IPv6Protocol) return {};
            continue;
        }
        const auto one = range(text);
        if (!one) return {};
        if (!result.contains(*one)) result << *one;
    }
    return result;
}

// More than any list in use; the IKEv2 engine takes no more either.
constexpr int mostVpnNetworks = 2048;

// Where a VPN leads besides everywhere. A default route and its two halves say
// nothing about whose an address is: with them alone the devices at home stay
// what they are.
inline std::optional<QList<Range>> vpnRanges(const QStringList& named)
{
    auto result = ranges(named, mostVpnNetworks);
    if (result) result->removeIf([](const Range& one) { return one.length <= 1; });
    return result;
}

// Why such a network cannot be allowed; empty: it can. LocalSettings.h has the
// words for each.
inline QString localProblem(const LocalNetwork& network)
{
    const auto literal = ipv4Literal;
    const auto digits = network.subnet.section(QLatin1Char('/'), 1);
    const int length = digits.toInt();
    QHostAddress own, router, first;
    if (QString::number(length) != digits || length > 30 || !literal(network.own, own) || !literal(network.router, router)
        || !literal(network.subnet.section(QLatin1Char('/'), 0, 0), first)
        || QHostAddress::parseSubnet(network.subnet).first != first || own == router
        || !own.isInSubnet(first, length) || !router.isInSubnet(first, length)) return QStringLiteral("no-router");
    // None of the private ranges begins inside of a /16.
    if (length < 16) return QStringLiteral("too-wide");
    if (!first.isPrivateUse() && !first.isLinkLocal()) return QStringLiteral("not-private");
    return {};
}

// The network a connection is in. Only the one the router belongs to: by the
// router it is known again.
inline std::optional<LocalNetwork> localNetwork(const Link& link, QString& why)
{
    why = QStringLiteral("no-router");
    const QHostAddress router(link.router);
    if (router.protocol() != QAbstractSocket::IPv4Protocol) return {};
    for (const auto& entry : link.addresses) {
        const auto subnet = QHostAddress::parseSubnet(entry);
        if (subnet.first.protocol() != QAbstractSocket::IPv4Protocol || !router.isInSubnet(subnet)) continue;
        const LocalNetwork network{link.name, link.id, entry.section(QLatin1Char('/'), 0, 0),
            subnet.first.toString() + QLatin1Char('/') + QString::number(subnet.second), router.toString()};
        why = localProblem(network);
        if (why.isEmpty()) return network;
        return {};
    }
    return {};
}

// All addresses of the network but the router's: "192.168.1.0/24" without
// 192.168.1.1 is .0/32, .2/31, .4/30 and so on. At most 16 ranges.
inline QStringList localDevices(const LocalNetwork& network)
{
    const auto subnet = QHostAddress::parseSubnet(network.subnet);
    const auto router = QHostAddress(network.router).toIPv4Address();
    auto first = subnet.first.toIPv4Address();
    QStringList result;
    for (int length = subnet.second + 1; length <= 32; ++length) {
        const quint32 half = quint32(1) << (32 - length);
        const bool upper = router & half;
        result << QHostAddress(upper ? first : first | half).toString() + QLatin1Char('/') + QString::number(length);
        if (upper) first |= half;
    }
    return result;
}

} // namespace Office
