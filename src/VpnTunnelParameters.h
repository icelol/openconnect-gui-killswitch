// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QHostAddress>
#include <QRegularExpression>
#include <QString>
#include <QUrl>

extern "C" {
#include <openconnect.h>
}

// Network parameters arrive in the VPN server's CSTP headers and are passed,
// unchanged, to the network configuration script that the privileged service
// runs. The Windows script builds command lines from them, so a value such as
// "1.1.1.1&command" would execute as SYSTEM. Accept only plain addresses,
// prefixes and host names; nothing here needs any other character.
namespace VpnTunnelParameters {

inline bool ipv4(const char* text)
{
    static const QRegularExpression shape(QStringLiteral("\\A[0-9]{1,3}(\\.[0-9]{1,3}){3}\\z"));
    const auto value = QString::fromLatin1(text);
    QHostAddress address;
    return shape.match(value).hasMatch() && address.setAddress(value)
        && address.protocol() == QAbstractSocket::IPv4Protocol;
}

inline bool ipv6(const QString& value)
{
    static const QRegularExpression shape(QStringLiteral("\\A[0-9A-Fa-f:.]{2,45}\\z"));
    QHostAddress address;
    return shape.match(value).hasMatch() && value.contains(':') && address.setAddress(value)
        && address.protocol() == QAbstractSocket::IPv6Protocol;
}

inline bool prefixLength(const QString& value, int maximum)
{
    static const QRegularExpression shape(QStringLiteral("\\A[0-9]{1,3}\\z"));
    return shape.match(value).hasMatch() && value.toInt() <= maximum;
}

// "address/netmask" or "address/length" for either family.
inline bool network(const char* text)
{
    const auto value = QString::fromLatin1(text);
    const auto slash = value.indexOf('/');
    if (slash <= 0 || value.indexOf('/', slash + 1) >= 0)
        return false;
    const auto address = value.left(slash), mask = value.mid(slash + 1);
    if (ipv6(address))
        return prefixLength(mask, 128);
    return ipv4(address.toLatin1().constData())
        && (prefixLength(mask, 32) || ipv4(mask.toLatin1().constData()));
}

// One or more DNS names separated by spaces or commas.
inline bool domains(const char* text)
{
    static const QRegularExpression shape(
        QStringLiteral("\\A[A-Za-z0-9_]([A-Za-z0-9._-]{0,252})([ ,]+[A-Za-z0-9_][A-Za-z0-9._-]{0,252})*\\z"));
    const auto value = QString::fromLatin1(text);
    return value.size() <= 1024 && shape.match(value).hasMatch();
}

inline bool proxyUrl(const char* text)
{
    static const QRegularExpression shape(QStringLiteral("\\A[A-Za-z0-9:/._~?=+@,-]{1,2048}\\z"));
    const auto value = QString::fromLatin1(text);
    const QUrl url(value, QUrl::StrictMode);
    return shape.match(value).hasMatch() && url.isValid()
        && (url.scheme() == QLatin1String("http") || url.scheme() == QLatin1String("https"));
}

// Returns the name of the first unacceptable parameter, or an empty string.
inline QString firstInvalid(const oc_ip_info& info)
{
    if (info.addr && !ipv4(info.addr)) return QStringLiteral("address");
    if (info.netmask && !ipv4(info.netmask)) return QStringLiteral("netmask");
    if (info.addr6 && !ipv6(QString::fromLatin1(info.addr6))) return QStringLiteral("IPv6 address");
    if (info.netmask6 && !network(info.netmask6)) return QStringLiteral("IPv6 prefix");
    for (const auto server : info.dns)
        if (server && !ipv4(server) && !ipv6(QString::fromLatin1(server))) return QStringLiteral("DNS server");
    for (const auto server : info.nbns)
        if (server && !ipv4(server)) return QStringLiteral("WINS server");
    if (info.domain && !domains(info.domain)) return QStringLiteral("default domain");
    if (info.proxy_pac && !proxyUrl(info.proxy_pac)) return QStringLiteral("proxy configuration URL");
    if (info.mtu < 0 || info.mtu > 65535) return QStringLiteral("MTU");
    for (auto item = info.split_dns; item; item = item->next)
        if (!item->route || !domains(item->route)) return QStringLiteral("split DNS domain");
    for (auto item = info.split_includes; item; item = item->next)
        if (!item->route || !network(item->route)) return QStringLiteral("included route");
    for (auto item = info.split_excludes; item; item = item->next)
        if (!item->route || !network(item->route)) return QStringLiteral("excluded route");
    return {};
}

}
