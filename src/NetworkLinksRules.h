// SPDX-License-Identifier: GPL-2.0-or-later
// What a connection of the system is: a way out, a neighbour or a tunnel. This
// is decided from plain data, so every case can be tested on any computer.
// NetworkLinksMac.cpp and NetworkLinksWin.cpp bring the data.
#pragma once

#include "OfficeTypes.h"

#include <QHostAddress>
#include <QVariantMap>

namespace LinkRules {

// --- macOS -------------------------------------------------------------------

struct MacInterface {
    QString name;
    quint32 index = 0;
    bool up = false, loopback = false, pointToPoint = false;
    QStringList addresses; // all of them, with the prefix length
};

// From the kernel's routing table: the default way through a router (then
// "destination" is null), or a neighbour with its hardware address.
struct MacRoute {
    quint32 index = 0; // of the interface
    QHostAddress destination, router;
    QString hardware;
};

struct MacState {
    QList<MacInterface> interfaces;
    QList<MacRoute> routes;
    QVariantMap store; // configd's: "State:/Network/Global/IPv4" and its dictionary
};

// "incomplete": the hardware address of some router is not known yet.
QList<Office::Link> links(const MacState& state, const QString& ownTunnel, bool* incomplete = nullptr);

// --- Windows -----------------------------------------------------------------

struct WindowsAdapter {
    QString name, description;
    quint64 luid = 0;
    quint32 index = 0;
    quint32 type = 0;      // IfType
    bool up = false;
    bool hardware = false; // drives a device; false: a program made this adapter
    QStringList addresses; // those that can be used now, with the prefix length
    bool automatic = true;
};

// Only default routes and routes to a single address matter here.
struct WindowsRoute {
    quint64 luid = 0;
    QHostAddress destination;
    int prefix = 0;
    QHostAddress router; // null: the other side of the adapter itself
    quint32 metric = 0;  // together with the adapter's
    quint32 age = 0;     // seconds since it came
};

// A device next to an adapter.
struct WindowsNeighbour {
    quint64 luid = 0;
    QHostAddress address;
    QString hardware;
    quint32 silence = 0; // milliseconds since it was heard
};

struct WindowsState {
    QList<WindowsAdapter> adapters;
    QList<WindowsRoute> routes;
    QList<WindowsNeighbour> neighbours;
};

// The hardware address of a router that was not heard yet in this very network
// stays empty.
QList<Office::Link> links(const WindowsState& state, const QString& ownTunnel);

// The route to a VPN server that has to be there while "link" is the way out,
// and those that must not be. Nothing at all if there is no such router.
struct WayToServer {
    QList<WindowsRoute> wrong;
    bool missing = false;
};
WayToServer wayToServer(const QList<WindowsRoute>& routes, const QHostAddress& server, const Office::Link& link);

// --- Both --------------------------------------------------------------------

// "aa:bb:cc:0d:ee:ff"; empty for anything that is not the address of one device.
QString hardwareAddress(const QByteArray& bytes);
// Whether there is a router that could have one. Some networks name the
// computer itself instead of a router.
bool routerIsDevice(const Office::Link& link);

// The connections as they are now: the system's part of NetworkLinks::read().
// "waitMs": how long to wait for the hardware address of a router that is not
// known yet; 0 takes what is there. Windows decides itself how long it looks
// for a router: a few milliseconds, or 3 seconds when nobody answers.
QList<Office::Link> readLinks(const QString& ownTunnel, int waitMs);

#ifdef Q_OS_MACOS
// The answer of the kernel to a question about its routing table.
QList<MacRoute> parseRoutes(const QByteArray& table);
#endif

} // namespace LinkRules
