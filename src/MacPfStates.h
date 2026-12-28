// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include "NetworkGuard.h"
#include <QHostAddress>
#include <QMultiHash>

// The only state mutation is deletion of a particular interface/protocol/tuple.
// There is deliberately no global state-flush operation or fallback.
class MacPfStates {
public:
    struct State {
        QByteArray wire;
        QString interfaceName;
        QHostAddress local, remote;
        // The address this computer has on the wire. Other than "local" only
        // where addresses are translated, for a virtual machine for example.
        QHostAddress own;
        quint16 localPort = 0, remotePort = 0;
        quint8 protocol = 0, family = 0, direction = 0;
    };
    // The addresses of this computer and the interfaces that have them.
    using Assigned = QMultiHash<QHostAddress, QString>;
    using Reader = std::function<bool(QList<State>&, QString&)>;
    using Killer = std::function<bool(const State&, QString&)>;
    static bool decode(const QByteArray& wire, State& state, QString& error);
    static bool permitted(const State& state, const NetworkGuard::Policy& policy,
        bool trustedGatewayStates, const Assigned& assigned = {});
    static QByteArray killRequest(const State& state, QString& error);
    static bool read(QList<State>& states, QString& error);
    // Call it only after the rules of this policy are loaded.
    static bool prune(const NetworkGuard::Policy& policy, bool trustedGatewayStates, QString& error);
    // The work of prune() with any table of states.
    static bool pruneTable(const NetworkGuard::Policy& policy, bool trustedGatewayStates,
        const Reader& read, const Killer& kill, QString& error);
};
