// SPDX-License-Identifier: GPL-2.0-or-later
// The network connections of the computer and the news that they changed.
// Nothing here changes a setting of the system, except leadTo().
#pragma once

#include "OfficeTypes.h"

#include <QObject>
#include <memory>

class NetworkLinks : public QObject {
    Q_OBJECT
public:
    explicit NetworkLinks(QObject* parent = nullptr);
    ~NetworkLinks() override;

    // Begins to watch. The system reports a change from a thread of its own;
    // changed() is always emitted in the thread of this object, once for
    // several changes that come together (about 50 ms). False: no news will
    // come, and the caller has to look by itself from time to time.
    bool start(QString& error);

    // The connections as they are now, in a fixed order (by id). "ownTunnel"
    // is the name of our VPN interface and is left out. "patient": looks for the
    // hardware address of a router if the system does not know it yet, which
    // takes up to a second or three. From a worker thread.
    static QList<Office::Link> read(const QString& ownTunnel = {}, bool patient = true);

#ifdef Q_OS_WIN
    // Another network than the one a VPN session began in: its way to the VPN
    // server led through the router there, or goes into the tunnel itself now.
    // Leads it through the router of "link" instead. Returns what was done, for
    // the service log; empty: nothing had to be.
    static QString leadTo(const QString& vpnServer, const Office::Link& link);
#endif

signals:
    void changed();

private:
    struct Watch;
    std::unique_ptr<Watch> m_watch;
};
