// SPDX-License-Identifier: GPL-2.0-or-later
#include "WindowsDnsBootstrap.h"
#include <QElapsedTimer>
#include <QHostAddress>
#include <QNetworkDatagram>
#include <QRandomGenerator>
#include <QSet>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QUrl>
#include <QtEndian>
#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
// clang-format off
// Winsock types must exist before IP Helper's conditional declarations.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
// clang-format on
#endif
#include <cstring>
#include <memory>
#include <vector>

namespace {
quint16 word(const QByteArray& data, int offset) { return qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(data.constData() + offset)); }
void append(QByteArray& data, quint16 value)
{
    char bytes[2];
    qToBigEndian(value, reinterpret_cast<uchar*>(bytes));
    data.append(bytes, 2);
}
bool name(const QByteArray& wire, int& position, QString& value)
{
    int at = position, after = -1;
    QByteArray result;
    QSet<int> seen;
    for (int steps = 0; steps < 128; ++steps) {
        if (at < 0 || at >= wire.size() || seen.contains(at))
            return false;
        seen.insert(at);
        const auto length = uchar(wire.at(at++));
        if ((length & 0xc0) == 0xc0) {
            if (at >= wire.size())
                return false;
            if (after < 0)
                after = at + 1;
            at = ((length & 0x3f) << 8) | uchar(wire.at(at));
            continue;
        }
        if (length & 0xc0 || length > 63 || at + length > wire.size())
            return false;
        if (!length) {
            position = after < 0 ? at : after;
            value = QString::fromLatin1(result).toLower();
            return result.size() <= 253;
        }
        if (!result.isEmpty())
            result += '.';
        result += wire.mid(at, length);
        at += length;
    }
    return false;
}
QByteArray query(const QString& host, quint16 type, quint16 id)
{
    const auto ascii = QUrl::toAce(host);
    if (ascii.isEmpty() || ascii.size() > 253)
        return {};
    QByteArray data;
    append(data, id);
    append(data, 0x100);
    append(data, 1);
    append(data, 0);
    append(data, 0);
    append(data, 0);
    for (const auto& part : ascii.split('.')) {
        if (part.isEmpty() || part.size() > 63)
            return {};
        data += char(part.size());
        data += part;
    }
    data += '\0';
    append(data, type);
    append(data, 1);
    return data;
}
// A complete reply to this very question that carries no address: the name has
// no record of this type, or does not exist. It settles the question as well
// as an address does. An error of the server (SERVFAIL, REFUSED) does not: the
// same server may still answer, and so may another one.
bool saysNoAddress(const QByteArray& wire, quint16 id, const QString& host, quint16 type)
{
    if (wire.size() < 12 || wire.size() > 8192 || word(wire, 0) != id || word(wire, 4) != 1)
        return false;
    const auto flags = word(wire, 2);
    const auto code = flags & 0x0f;
    if ((flags & 0xf800) != 0x8000 || flags & 0x0200 || (code != 0 && code != 3))
        return false;
    int at = 12;
    QString question;
    return name(wire, at, question) && question == QString::fromLatin1(QUrl::toAce(host)).toLower()
        && at + 4 <= wire.size() && word(wire, at) == type && word(wire, at + 2) == 1;
}
int remaining(const QElapsedTimer& timer, int timeoutMs, int maximum)
{
    return int(qMax<qint64>(0, qMin<qint64>(maximum, qint64(timeoutMs) - timer.elapsed())));
}
QByteArray tcp(const QHostAddress& server, quint16 port, const QByteArray& request, const QElapsedTimer& deadline, int timeoutMs)
{
    QTcpSocket socket;
    socket.setReadBufferSize(8194);
    const auto connectWait = remaining(deadline, timeoutMs, 300);
    if (!connectWait)
        return {};
    socket.connectToHost(server, port);
    if (!socket.waitForConnected(connectWait))
        return {};
    QByteArray frame;
    append(frame, quint16(request.size()));
    frame += request;
    if (socket.write(frame) != frame.size())
        return {};
    QElapsedTimer timer;
    timer.start();
    QByteArray result;
    int expected = -1;
    while (timer.elapsed() < 800 && remaining(deadline, timeoutMs, 800)) {
        if (socket.bytesAvailable())
            result += socket.readAll();
        if (result.size() >= 2 && expected < 0) {
            expected = word(result, 0);
            if (expected < 12 || expected > 8192)
                return {};
        }
        if (expected >= 0 && result.size() >= expected + 2)
            return result.mid(2, expected);
        const auto wait = qMin(remaining(deadline, timeoutMs, 40), remaining(timer, 800, 40));
        if (wait)
            socket.waitForReadyRead(wait);
    }
    return {};
}
}

QStringList WindowsDnsBootstrap::systemServers()
{
#ifdef Q_OS_WIN
    ULONG length = 16384;
    std::vector<uchar> data(length);
    ULONG result = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr,
        reinterpret_cast<IP_ADAPTER_ADDRESSES*>(data.data()), &length);
    if (result == ERROR_BUFFER_OVERFLOW) {
        data.resize(length);
        result = GetAdaptersAddresses(AF_UNSPEC,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(data.data()), &length);
    }
    if (result != NO_ERROR)
        return {};
    // fec0:0:0:ffff::1 to ::3 is what Windows lists for an adapter that has
    // IPv6 but was given no DNS server for it. Hardly anybody answers there,
    // and only the first few servers are asked: such addresses go last.
    QStringList addresses, unlikely;
    for (auto adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(data.data()); adapter; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp)
            continue;
        for (auto server = adapter->FirstDnsServerAddress; server; server = server->Next) {
            QHostAddress ip;
            const auto address = server->Address.lpSockaddr;
            if (!address)
                continue;
            if (address->sa_family == AF_INET)
                ip.setAddress(ntohl(reinterpret_cast<sockaddr_in*>(address)->sin_addr.s_addr));
            else if (address->sa_family == AF_INET6) {
                const auto v6 = reinterpret_cast<sockaddr_in6*>(address);
                Q_IPV6ADDR bytes;
                std::memcpy(bytes.c, &v6->sin6_addr, 16);
                ip.setAddress(bytes);
                if (v6->sin6_scope_id)
                    ip.setScopeId(QString::number(v6->sin6_scope_id));
            }
            auto& list = ip.isSiteLocal() ? unlikely : addresses;
            if (!ip.isNull() && !ip.isMulticast() && !list.contains(ip.toString()))
                list << ip.toString();
        }
    }
    return (addresses + unlikely).mid(0, 8);
#else
    return {}; // Parser tests are portable; Windows owns resolver discovery.
#endif
}

QByteArray WindowsDnsBootstrap::question(const QString& host, quint16 type, quint16 id) { return query(host, type, id); }

QStringList WindowsDnsBootstrap::response(const QByteArray& wire, quint16 id, const QString& host, quint16 type, bool& truncated)
{
    truncated = false;
    if (wire.size() < 12 || wire.size() > 8192 || word(wire, 0) != id || (word(wire, 2) & 0xf80f) != 0x8000 || word(wire, 4) != 1)
        return {};
    int at = 12;
    QString question;
    if (!name(wire, at, question) || question != QString::fromLatin1(QUrl::toAce(host)).toLower()
        || at + 4 > wire.size() || word(wire, at) != type || word(wire, at + 2) != 1)
        return {};
    truncated = word(wire, 2) & 0x200;
    if (truncated)
        return {};
    at += 4;
    const auto count = word(wire, 6);
    if (count > 128)
        return {};
    struct Record {
        QString owner, target, address, text;
        bool hasText = false;
    };
    QList<Record> records;
    for (int index = 0; index < count; ++index) {
        QString owner;
        if (!name(wire, at, owner) || at + 10 > wire.size())
            return {};
        const auto kind = word(wire, at), cls = word(wire, at + 2), length = word(wire, at + 8);
        at += 10;
        if (at + length > wire.size())
            return {};
        Record record;
        record.owner = owner;
        if (cls == 1 && kind == 5) {
            int offset = at;
            if (!name(wire, offset, record.target) || offset != at + length)
                return {};
        } else if (cls == 1 && kind == type && kind == 1 && length == 4)
            record.address = QHostAddress(qFromBigEndian<quint32>(reinterpret_cast<const uchar*>(wire.constData() + at))).toString();
        else if (cls == 1 && kind == type && kind == 28 && length == 16) {
            Q_IPV6ADDR address;
            std::memcpy(address.c, wire.constData() + at, 16);
            record.address = QHostAddress(address).toString();
        } else if (cls == 1 && kind == type && kind == 16) {
            // In pieces of up to 255 bytes, each behind its length.
            QByteArray text;
            for (int piece = at; piece < at + length;) {
                const int size = uchar(wire.at(piece++));
                if (piece + size > at + length)
                    return {};
                text += wire.mid(piece, size);
                piece += size;
            }
            record.text = QString::fromUtf8(text);
            record.hasText = true;
        }
        records << record;
        at += length;
    }
    QSet<QString> aliases{ question };
    for (int depth = 0; depth < 16; ++depth) {
        const auto before = aliases.size();
        for (const auto& record : records)
            if (aliases.contains(record.owner) && !record.target.isEmpty())
                aliases.insert(record.target);
        if (aliases.size() == before)
            break;
    }
    QStringList result;
    for (const auto& record : records) {
        if (record.hasText && aliases.contains(record.owner))
            result << record.text;
        QHostAddress ip(record.address);
        if (aliases.contains(record.owner) && !ip.isNull() && !ip.isLoopback() && !ip.isMulticast())
            result << ip.toString();
    }
    result.removeDuplicates();
    return result;
}

QStringList WindowsDnsBootstrap::lookup(const QString& host, const QStringList& servers, QString& error)
{
    return lookupWithDeadline(host, servers, error, 53, 2500);
}

QStringList WindowsDnsBootstrap::lookupWithDeadline(const QString& host, const QStringList& servers, QString& error, quint16 port, int timeoutMs)
{
    error.clear();
    QElapsedTimer timer;
    timer.start();
    struct Pending {
        QHostAddress server;
        quint16 id, type;
        QByteArray request;
        std::unique_ptr<QUdpSocket> socket;
        bool done = false, gave = false;
    };
    std::vector<Pending> pending;
    for (const auto& value : servers.mid(0, 4))
        for (quint16 type : { quint16(1), quint16(28) }) {
            Pending item;
            item.server = QHostAddress(value);
            item.id = quint16(QRandomGenerator::system()->generate());
            item.type = type;
            item.request = query(host, type, item.id);
            item.socket = std::make_unique<QUdpSocket>();
            if (item.server.isNull() || item.request.isEmpty())
                continue;
            if (!item.socket->bind(item.server.protocol() == QAbstractSocket::IPv4Protocol ? QHostAddress::AnyIPv4 : QHostAddress::AnyIPv6, 0))
                continue;
            if (!port || !remaining(timer, timeoutMs, timeoutMs)
                || item.socket->writeDatagram(item.request, item.server, port) < 0)
                continue;
            pending.push_back(std::move(item));
        }
    // An address is enough to connect. The server that gave it has said all it
    // knows once its other question is settled too; servers that have not
    // answered by then get a moment, not the whole budget. Waiting for all of
    // them made every "on" of the block take 2.5 seconds: a VPN server without
    // an IPv6 address was reason enough.
    constexpr int graceMs = 250;
    qint64 graceUntil = -1;
    bool complete = false;
    QStringList addresses;
    while (!complete && remaining(timer, timeoutMs, timeoutMs)) {
        if (graceUntil >= 0 && timer.elapsed() >= graceUntil)
            break;
        bool unfinished = false;
        for (auto& item : pending) {
            if (complete)
                break;
            if (item.done || !remaining(timer, timeoutMs, timeoutMs))
                continue;
            unfinished = true;
            if (!item.socket->hasPendingDatagrams())
                item.socket->waitForReadyRead(remaining(timer, timeoutMs, 15));
            while (!item.done && remaining(timer, timeoutMs, timeoutMs) && item.socket->hasPendingDatagrams()) {
                const auto datagram = item.socket->receiveDatagram(8192);
                if (datagram.senderAddress() != item.server || datagram.senderPort() != port)
                    continue;
                bool truncated = false;
                auto found = response(datagram.data(), item.id, host, item.type, truncated);
                if (truncated) {
                    bool ignored = false;
                    found = response(tcp(item.server, port, item.request, timer, timeoutMs), item.id, host, item.type, ignored);
                    // One validated fallback per query. Replayed TC packets
                    // must not multiply blocking TCP waits under DNS permits.
                    item.done = true;
                }
                if (!found.isEmpty()) {
                    addresses << found;
                    item.done = item.gave = true;
                    if (graceUntil < 0)
                        graceUntil = timer.elapsed() + graceMs;
                } else if (!truncated && saysNoAddress(datagram.data(), item.id, host, item.type))
                    item.done = true;
            }
            bool gave = false, settled = true;
            for (const auto& other : pending)
                if (other.server == item.server) {
                    gave |= other.gave;
                    settled &= other.done;
                }
            complete |= gave && settled;
        }
        if (!unfinished)
            break;
    }
    addresses.removeDuplicates();
    if (addresses.isEmpty())
        error = "VPN hostname could not be resolved through the system DNS servers";
    return addresses;
}
