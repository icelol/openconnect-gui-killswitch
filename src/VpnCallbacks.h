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
    // The login form arrived, so this gateway address works. Nothing was
    // typed before this point; after it an attempt is never repeated.
    virtual void authFormSeen() { }
};
