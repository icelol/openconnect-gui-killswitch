// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <QJsonObject>
#include <QStringList>
struct oc_stats;

// Implemented by the headless system service. No QWidget or GUI privileges.
class VpnCallbacks {
public:
    virtual ~VpnCallbacks() = default;
    virtual bool input(const QString& title, const QString& label, const QStringList& choices,
        bool secret, const QString& banner, const QString& message, QString& answer) = 0;
    virtual void connected(const QString& dns, const QString& ip, const QString& ip6,
        const QString& cstp, const QString& dtls) = 0;
    virtual void stats(const oc_stats* statistics, const QString& dtls) = 0;
    virtual void error(const QString& message) = 0;
    virtual void firewallError(const QString& message) = 0;
    virtual void progress(int, const QString&) { }
    virtual void phase(const QString&) { }
    // Numbers the server assigned to this session (MTU, idle timeout, number
    // of routed networks), reported once, just before connected().
    virtual void serverSettings(const QJsonObject&) { }
    // Why the failure reported next through error()/firewallError() happened:
    // a code of the service contract ("gateway-unresolved-blocked",
    // "requested-not-active"), or empty.
    virtual void failureCode(const QString&) { }
    // The firewall accepted this gateway: the address to be tried is known.
    virtual void gatewayPrepared() { }
    // The tunnel interface exists and has this name.
    virtual void tunnelReady(const QString&) { }
    // The networks the server leads into the tunnel, as it names them, before
    // tunnelReady() and whenever they change; none: everything.
    virtual void tunnelNetworks(const QStringList&) { }
    // The address of the VPN server this session is really connected to.
    virtual void peer(const QString&) { }
    // The library lost the connection and has a new one for the same session.
    virtual void reconnected() { }
    // The connection does not answer and is being made again, for the same
    // session. What is routed through the VPN stays routed through it.
    virtual void connectionLost() { }
    // Whether anything comes through the tunnel. The gateway may answer and the
    // network drop the data all the same. "goesOn": another way is looked for.
    virtual void dataFlows(bool, bool = false) { }
    // The server has added or taken away networks; 0: all traffic.
    virtual void networksChanged(int) { }
    // The login form arrived, so this gateway address works. Nothing was
    // typed before this point; after it an attempt is never repeated.
    virtual void authFormSeen() { }
};
