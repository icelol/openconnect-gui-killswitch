// SPDX-License-Identifier: GPL-2.0-or-later
#include "SecretStore.h"

#include <QMutex>
#include <QMutexLocker>

namespace SecretStore {
namespace {

QMutex s_lock;
std::shared_ptr<Backend> s_testBackend;

std::shared_ptr<Backend> backend()
{
    {
        QMutexLocker lock(&s_lock);
        if (s_testBackend) return s_testBackend;
    }
    static const std::shared_ptr<Backend> platform = platformBackend();
    return platform;
}

bool hasControlCharacter(const QString& text)
{
    for (const QChar c : text)
        if (c.unicode() < 0x20 || c.unicode() == 0x7f) return true;
    return false;
}

// A gateway and a user name that can make a key: both present, and neither
// with a line break or another control character in it. The line break is the
// separator of the key, so with one inside, two different pairs would share a key.
bool usable(const QString& gatewayHost, const QString& username)
{
    const QString host = gatewayHost.trimmed();
    const QString user = username.trimmed();
    return !host.isEmpty() && !user.isEmpty() && !hasControlCharacter(host) && !hasControlCharacter(user);
}

QString escaped(const QString& part)
{
    QString out;
    out.reserve(part.size());
    for (const QChar c : part) {
        const ushort u = c.unicode();
        if (u == '%' || u == '/' || u < 0x20 || u == 0x7f)
            out += QLatin1Char('%') + QString::number(u, 16).rightJustified(2, QLatin1Char('0')).toUpper();
        else
            out += c;
    }
    return out;
}

} // namespace

QString key(const QString& gatewayHost, int port, const QString& username)
{
    QString host = gatewayHost.trimmed().toLower();
    // An IPv6 address comes without brackets (QUrl::host()). It is written in
    // them, as in an address, so that its last group cannot be taken for a
    // port: "[2001:db8::1]:8443" and "[2001:db8::1:8443]" are two gateways.
    if (host.contains(QLatin1Char(':')) && !(host.startsWith(QLatin1Char('[')) && host.endsWith(QLatin1Char(']'))))
        host = QLatin1Char('[') + host + QLatin1Char(']');
    if (port > 0 && port != 443) host += QLatin1Char(':') + QString::number(port);
    return host + QLatin1Char('\n') + username.trimmed();
}

QString entryName(const QString& key)
{
    const qsizetype split = key.indexOf(QLatin1Char('\n'));
    if (split < 0) return escaped(key);
    return escaped(key.left(split)) + QLatin1Char('/') + escaped(key.mid(split + 1));
}

bool available()
{
    const auto b = backend();
    return b && b->available();
}

QString confirmationName(bool russian)
{
    const auto b = backend();
    return b ? b->confirmationName(russian) : QString();
}

bool save(const QString& gatewayHost, int port, const QString& username, const QString& password, QString* detail)
{
    const auto b = backend();
    if (!b || !b->available() || !usable(gatewayHost, username) || password.isEmpty())
        return false;
    return b->save(key(gatewayHost, port, username), password, detail);
}

bool has(const QString& gatewayHost, int port, const QString& username)
{
    const auto b = backend();
    return b && b->available() && usable(gatewayHost, username) && b->has(key(gatewayHost, port, username));
}

void remove(const QString& gatewayHost, int port, const QString& username)
{
    const auto b = backend();
    if (b && usable(gatewayHost, username)) b->remove(key(gatewayHost, port, username));
}

void read(const QString& gatewayHost, int port, const QString& username, QWidget* parent, const QString& reason,
    std::function<void(Result, QString password, QString detail)> done)
{
    const auto b = backend();
    if (!b || !b->available()) { done(Result::Unavailable, {}, {}); return; }
    // Nothing can be stored under such a pair, so nobody is asked to confirm.
    if (!usable(gatewayHost, username)) { done(Result::NotFound, {}, {}); return; }
    b->read(key(gatewayHost, port, username), parent, reason, std::move(done));
}

void cancelReads()
{
    if (const auto b = backend()) b->cancelReads();
}

void setBackendForTests(std::shared_ptr<Backend> backend)
{
    QMutexLocker lock(&s_lock);
    s_testBackend = std::move(backend);
}

} // namespace SecretStore
