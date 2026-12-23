// SPDX-License-Identifier: GPL-2.0-or-later
// A VPN password the user asked the application to remember.
//
// The password lives in the user's own system store (macOS Keychain, Windows
// Credential Manager), never in the application's settings, files or logs. It
// is handed out only after the person at the computer has confirmed that they
// are there: Touch ID or the account password on macOS, Windows Hello or the
// account credentials on Windows. Without that confirmation nothing is
// returned; there is no fallback that skips it.
//
// The interface (the unprivileged process) is the only user of this store. The
// privileged service never reads it: it receives the password exactly as it
// receives one typed into the sign-in window.
#pragma once

#include <QString>

#include <functional>
#include <memory>

class QWidget;

namespace SecretStore {

enum class Result {
    Ok,          // the password is returned
    NotFound,    // nothing is stored for this server and user
    Denied,      // the person did not confirm (cancelled, failed, timed out)
    Unavailable, // this computer cannot confirm a person or has no store
    Failed       // the store reported an error; `detail` says which
};

// What the platform does. Tests install their own with setBackendForTests().
class Backend {
public:
    virtual ~Backend() = default;
    // Can a password be stored and a person confirmed on this computer at all?
    virtual bool available() const = 0;
    // A short name of the confirmation for the interface, in the language
    // asked for: "Touch ID or the password of this Mac", "Windows Hello".
    virtual QString confirmationName(bool russian) const = 0;
    virtual bool save(const QString& key, const QString& password, QString* detail) = 0;
    // Presence of an entry, without asking the person and without reading it.
    virtual bool has(const QString& key) const = 0;
    virtual void remove(const QString& key) = 0;
    // Asks the person to confirm and then calls `done` exactly once, on the
    // thread of the interface. `reason` is shown by the system prompt.
    virtual void read(const QString& key, QWidget* parent, const QString& reason,
        std::function<void(Result, QString password, QString detail)> done) = 0;
    // Ends every read() that still waits for the person: each is answered
    // Denied, and its system prompt is taken off the screen where the system
    // lets a program do that. A backend that answers at once needs nothing.
    virtual void cancelReads() {}
};

// The key of an entry: the gateway as the block and the session know it (host,
// and the port when it is not 443, lower case) and the user name. A password is
// never offered to another gateway or under another user name. An IPv6 host is
// given as QUrl::host() gives it, without brackets; the key has it in brackets.
// The user name keeps its case: "Ivan" and "ivan" are two keys. Windows
// Credential Manager has one entry for such a pair; there the entry belongs to
// the name saved last, and the other name has none.
QString key(const QString& gatewayHost, int port, const QString& username);

bool available();
QString confirmationName(bool russian);
bool save(const QString& gatewayHost, int port, const QString& username, const QString& password, QString* detail = nullptr);
bool has(const QString& gatewayHost, int port, const QString& username);
void remove(const QString& gatewayHost, int port, const QString& username);
void read(const QString& gatewayHost, int port, const QString& username, QWidget* parent, const QString& reason,
    std::function<void(Result, QString password, QString detail)> done);
// About read():
//  - `reason` is a verb phrase in the language of the interface, lower case,
//    no full stop: "connect to “Name”". macOS shows "<application> is trying
//    to <reason>."; on Windows the backend makes a sentence of it.
//  - `parent` is the window the system prompt belongs to on Windows: a window
//    that stays (the main window), not a popup that hides when it loses focus.
//  - `done` is called on the thread of the interface; by the platform backends
//    always after read() has returned.

// For Cancel and Disconnect in the interface while a confirmation is on screen:
// every read() not answered yet is answered Denied ("cancelled" in `detail`),
// and its prompt is taken off the screen where the system allows it (Touch ID
// and Windows Hello prompts; the Windows account-password prompt stays until
// the person closes it, and whatever is typed there is then ignored). The
// stored entry is not touched.
void cancelReads();

// Replaces the platform backend; a null pointer restores it. For tests and the
// preview mode only.
void setBackendForTests(std::shared_ptr<Backend> backend);

// The backend of this platform, or null where there is none yet.
std::shared_ptr<Backend> platformBackend();

// A key on one line, as a person sees it in the system store after the name of
// the application: "host[:port]/user", an IPv6 host in brackets as key() wrote
// it ("[2001:db8::1]:8443/user"). '%', '/' and control characters of either
// part are written as %XX, so two different keys never look the same.
QString entryName(const QString& key);

// For tests: the backend of this platform storing under another service name,
// so that a test never touches the entries of the installed application. With
// `interactive` false no system prompt is ever shown: a read ends in Denied and
// a store that would ask (a locked keychain) fails instead.
std::shared_ptr<Backend> platformBackendForTests(const QString& service, bool interactive);

} // namespace SecretStore
