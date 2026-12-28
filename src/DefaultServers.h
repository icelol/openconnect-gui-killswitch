// SPDX-License-Identifier: GPL-2.0-or-later
// Servers prepared by an administrator, so that nobody has to type the address
// of the company VPN. The installer puts a small JSON file in a place only
// administrators can write; the interface adds its servers to the user's list
// the first time it sees them.
//
//   {"servers": [{"name": "Office", "gateway": "vpn.example.com",
//                 "protocol": "anyconnect", "tls12Only": false,
//                 "options": {"tcpKeepalive": 60}}],
//    "selected": "Office"}
//
// The file is read by the unprivileged interface and holds nothing secret.
// Every entry is checked exactly like a server the user typed in; whatever does
// not pass is skipped. A server the user later renamed, changed or removed is
// not brought back: each name is imported once.
#pragma once

#include "VpnOptions.h"
#include "dialog/SavedPassword.h"
#include "server_storage.h"

#include <OcSettings.h>
#include <QCoreApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QUrl>

namespace DefaultServers {

inline QString systemFile()
{
#if defined(OCGUI_SYSTEM_SERVERS) // the tests: whatever is installed on that computer
    return QStringLiteral(OCGUI_SYSTEM_SERVERS);
#elif defined(Q_OS_MACOS)
    return QStringLiteral("/Library/Application Support/OpenConnect-GUI-KillSwitch/default-servers.json");
#else
    // Next to the program: desktop users can read it, only administrators can change it.
    return QCoreApplication::applicationDirPath() + QStringLiteral("/default-servers.json");
#endif
}

// "vpn.example.com", "vpn.example.com:8443/group" or the same with https://.
// Returns the address in the https:// form, or nothing if it is not acceptable.
inline QString acceptedGateway(QString text)
{
    text = text.trimmed();
    if (text.isEmpty() || text.size() > 512) return {};
    if (!text.contains(QLatin1String("://"))) text.prepend(QLatin1String("https://"));
    const QUrl url(text, QUrl::StrictMode);
    if (!url.isValid() || url.scheme() != QLatin1String("https") || url.host().isEmpty()
        || !url.userInfo().isEmpty() || url.hasQuery() || url.hasFragment())
        return {};
    return url.toString();
}

inline bool acceptedName(const QString& name)
{
    static const QRegularExpression control(QStringLiteral("[\\x00-\\x1f\\x7f/\\\\]"));
    return !name.isEmpty() && name.size() <= 64 && name == name.trimmed() && !control.match(name).hasMatch();
}

// Adds the servers of `path` that this user has not been given yet.
// Returns the name to select (the file's "selected", if it was just added).
inline QString import(const QString& path, int* added = nullptr)
{
    if (added) *added = 0;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 64 * 1024) return {};
    const auto document = QJsonDocument::fromJson(file.readAll());
    if (!document.isObject()) return {};
    const auto servers = document.object().value(QLatin1String("servers")).toArray();
    const auto preferred = document.object().value(QLatin1String("selected")).toString();
    QString select;
    OcSettings settings;
    int count = 0;
    for (const auto& value : servers) {
        if (++count > 32) break;
        const auto entry = value.toObject();
        const auto name = entry.value(QLatin1String("name")).toString();
        const auto gateway = acceptedGateway(entry.value(QLatin1String("gateway")).toString());
        if (!acceptedName(name) || gateway.isEmpty()) continue;

        const auto wanted = entry.value(QLatin1String("protocol")).toString();
        static const QRegularExpression protocolName(QStringLiteral("\\A[a-z0-9-]{1,32}\\z"));
        const auto protocol = protocolName.match(wanted).hasMatch() ? wanted : QStringLiteral("anyconnect");
        const auto marker = QStringLiteral("Provisioned/") + name;
        const auto givenType = QStringLiteral("ProvisionedType/") + name;
        const auto profile = QStringLiteral("server:") + name + QStringLiteral("/server");
        const auto known = settings.value(marker).toString();
        if (!known.isEmpty()) {
            // Given earlier. Follow a change of address only if the user still
            // has the address we gave; anything they edited stays theirs.
            if (known != gateway && settings.value(profile).toString() == known) {
                // A remembered password belongs to the address it was typed
                // for. Forgotten before the new address is written: after
                // that nothing in the interface could name the old entry.
                SavedPassword::forget(SavedPassword::ofProfile(name));
                settings.setValue(profile, gateway);
                settings.setValue(marker, gateway);
            }
            // The type of the connection likewise: a server given before there
            // was IKEv2 learns of it, a type the user has chosen stays. Before
            // 1.6.0 nothing was noted, and "anyconnect" was all there was.
            const auto type = settings.value(givenType, QStringLiteral("anyconnect")).toString();
            if (type != protocol && settings.value(profile).toString() == gateway && StoredServer::protocol_of(name) == type)
                StoredServer::change_protocol(name, protocol);
            settings.setValue(givenType, protocol);
            continue;
        }
        settings.setValue(marker, gateway);
        settings.setValue(givenType, protocol);
        if (settings.contains(profile)) continue; // the user already has a server of this name

        StoredServer server;
        server.set_label(name);
        server.set_server_gateway(gateway);
        server.set_protocol_name(protocol);
        server.set_groupname(entry.value(QLatin1String("group")).toString().left(1024));
        server.set_tls12_only(entry.value(QLatin1String("tls12Only")).toBool());
        server.set_legacy_auth(entry.value(QLatin1String("legacyAuth")).toBool());
        server.set_disable_udp(entry.value(QLatin1String("disableUdp")).toBool());
        // set_option() drops every value the service would refuse.
        const auto options = entry.value(QLatin1String("options")).toObject();
        for (auto option = options.begin(); option != options.end(); ++option)
            server.set_option(option.key(), option.value().toVariant());
        server.save(true);
        if (added) ++*added;
        if (name == preferred || select.isEmpty()) select = name;
    }
    return select;
}

} // namespace DefaultServers
