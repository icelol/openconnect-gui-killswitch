// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <QByteArray>
#include <QStringList>
namespace WindowsDnsBootstrap {
QStringList systemServers();
QStringList lookup(const QString& host, const QStringList& servers, QString& error);
// Internal transport seam for local fixtures. The service always uses lookup(),
// with DNS port 53 and a fixed 2500 ms total budget; these are not IPC options.
QStringList lookupWithDeadline(const QString& host, const QStringList& servers, QString& error, quint16 port, int timeoutMs);
// The question as it goes over the wire; empty if this is no name. And what the
// answer to it says: addresses (types 1 and 28) or texts (type 16).
QByteArray question(const QString& host, quint16 type, quint16 id);
QStringList response(const QByteArray& wire, quint16 id, const QString& host, quint16 type, bool& truncated);
}
