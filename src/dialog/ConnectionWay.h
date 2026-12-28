// SPDX-License-Identifier: GPL-2.0-or-later
// The type of a connection in words: the choice kept in the profile of a server
// ("auto", "ikev2" or a protocol of the OpenConnect library) and the way a
// session has really taken ("vpn.way" of the service status). No widget and
// nothing that is kept: the window, the menus, the settings and the messages
// call the same thing by the same name because all of them take it from here.
#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace ConnectionWay {

struct State {
    QString type;           // "ikev2" or "openconnect"; empty: the service did not say
    bool automatic = false; // the service has chosen it, not the person
    QString instead;        // why it is not IKEv2, a code of the engine
    QString detail;         // technical, for whoever looks closely
    QString trying;         // what is tried meanwhile, while the connection waits for its server

    // An older service sends none of this: everything looks as it did before.
    static State of(const QJsonObject& vpnStatus);
};

// What the menus offer. The other protocols of the OpenConnect library are for
// other equipment and are chosen in the settings of the server.
QStringList choices();
bool usesIkev2(const QString& protocol);
bool usesOpenConnect(const QString& protocol);

QString name(const QString& protocol);
// The same name inside a sentence.
QString nameInside(const QString& protocol);
QString help(const QString& protocol);

// The line under the title during a session, the row of the details and the
// reason why it is not IKEv2.
QString line(const State& way);
QString details(const State& way);
QString reason(const QString& code);

// A failure of IKEv2 for the card, by the code of the engine.
QString problem(const QString& code, const QString& detail);

// "ESP:AES_GCM_16_256/NO_EXT_SEQ" as people write it.
QString cipher(const QString& proposal);

} // namespace ConnectionWay
