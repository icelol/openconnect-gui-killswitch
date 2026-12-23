// SPDX-License-Identifier: GPL-2.0-or-later
// A remembered VPN password as the interface sees it.
//
// The password lives in the system store (SecretStore.h), under the gateway
// and the user name it was typed for. The profile of the server carries only
// a mark that a password was remembered for it, so that another server with
// the same address starts without one. Whatever identifies the server to the
// store - its address, its remembered user name, its name in the list -
// changes or goes away: the entry goes with it, unless another server with
// the same address and user name has remembered the same password.
#pragma once

#include "Lang.h"
#include "SecretStore.h"
#include "server_storage.h"

#include <OcSettings.h>
#include <QString>

namespace SavedPassword {

// What the store is asked about: taken from the profile, never from the server.
struct Entry {
    QString server;   // the name of the profile
    QString host;
    int port = 443;
    QString username;
    bool valid() const { return !server.isEmpty() && !host.isEmpty() && !username.trimmed().isEmpty(); }
};

// The entry a saved server would have with the user name remembered for it.
inline Entry ofProfile(const QString& server)
{
    Entry entry;
    if (server.isEmpty()) return entry;
    OcSettings settings;
    const QString prefix = QStringLiteral("server:") + server + QLatin1Char('/');
    const QString gateway = settings.value(prefix + QStringLiteral("server")).toString();
    if (gateway.isEmpty() || !StoredServer::gateway_endpoint(gateway, &entry.host, &entry.port)) return entry;
    entry.server = server;
    entry.username = settings.value(prefix + QStringLiteral("username")).toString();
    return entry;
}

// Is a password remembered for this server and this user?
inline bool stored(const Entry& entry)
{
    return entry.valid() && StoredServer::password_remembered(entry.server)
        && SecretStore::has(entry.host, entry.port, entry.username);
}

// Does another saved server remember a password under the same gateway and
// user name? The store has one entry for the two of them.
inline bool usedByAnotherServer(const Entry& entry)
{
    const QString key = SecretStore::key(entry.host, entry.port, entry.username);
    const QString prefix = QStringLiteral("server:"), suffix = QStringLiteral("/server");
    OcSettings settings;
    // The saved servers, found the way the list of the main window finds them.
    for (const QString& name : settings.allKeys()) {
        if (!name.startsWith(prefix) || !name.endsWith(suffix)) continue;
        const QString server = name.mid(prefix.size(), name.size() - prefix.size() - suffix.size());
        if (server == entry.server || !StoredServer::password_remembered(server)) continue;
        const Entry other = ofProfile(server);
        if (other.valid() && SecretStore::key(other.host, other.port, other.username) == key) return true;
    }
    return false;
}

// This server no longer has a remembered password: its mark goes, and the
// entry of the store with it, unless another server still uses that entry. A
// password the gateway refused is removed for everybody, and not through
// here (MainWindow::forgetStoredPassword).
inline void forget(const Entry& entry)
{
    if (!entry.host.isEmpty() && !entry.username.trimmed().isEmpty() && !usedByAnotherServer(entry))
        SecretStore::remove(entry.host, entry.port, entry.username);
    StoredServer::set_password_remembered(entry.server, false);
}

// "in the ..." of the sentence below.
inline QString storeName()
{
#if defined(Q_OS_MACOS)
    return Lang::t("the macOS Keychain", "связке ключей macOS");
#elif defined(Q_OS_WIN)
    return Lang::t("Windows Credential Manager", "диспетчере учётных данных Windows");
#else
    return Lang::t("the password store of the system", "системном хранилище паролей");
#endif
}

// One line under "Remember the password" and in the settings of a server.
inline QString explanation()
{
    const QString confirmation = SecretStore::confirmationName(Lang::russian());
    return confirmation.isEmpty()
        ? Lang::t("Kept in %1. Before each connection the system asks you to confirm that it is you.",
              "Хранится в %1. Перед каждым подключением система попросит подтвердить, что это вы.").arg(storeName())
        : Lang::t("Kept in %1. Before each connection the system asks for confirmation: %2.",
              "Хранится в %1. Перед каждым подключением система запросит подтверждение: %2.").arg(storeName(), confirmation);
}

// What the system prompt is told when a remembered password is about to be
// used, as SecretStore::read() wants it on every system: a phrase in the
// language of the interface that starts with a verb in lower case and has no
// full stop. macOS puts it into its own sentence, "<application> is trying
// to <reason>."; the Windows side of the store makes a sentence of it itself.
inline QString confirmationReason(const QString& server)
{
    return Lang::t("connect to “%1”", "подключиться к «%1»").arg(server);
}

// Said once after a saved password was sent and the server did not take it.
inline QString rejectedNote()
{
    return Lang::t("The saved password was not accepted and has been forgotten.",
        "Сохранённый пароль не подошёл и забыт.");
}

} // namespace SavedPassword
