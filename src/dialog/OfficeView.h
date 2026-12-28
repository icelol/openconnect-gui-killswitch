// SPDX-License-Identifier: GPL-2.0-or-later
// The part "office" of the service status as the interface reads it, and the
// words for it. No widget and nothing that is kept: the main window, the panel
// next to the clock and the small panel outside the office say the same thing
// because all of them take it from here.
#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace OfficeView {

// Where the computer is, as the service sees it. None: the mode "outside the
// office" is not in force, the block follows the switch alone.
enum class Place { None, Offline, Checking, Office, Outside, Opened };

struct State {
    bool answered = false;  // a service has said all this, also that there is no office
    bool available = false; // the office is set up on this computer: the mode can be chosen
    QString mode;           // "never", "outside" or "always"
    QString method;         // "exception" or "watch"
    bool observe = false, locked = false, waiting = false;
    Place place = Place::None;
    QString why, link, arrival, openReason, policyError;
    QString portal;         // the login page of the network: "login", "done" or nothing
    qint64 until = 0, checkingMs = 0, lastOffice = 0;
    int wouldClose = 0, policyVersion = 0;
    bool blocking = false;  // the rules are loaded; in the office too, with the office open in them

    // The network decides, not the switch: all words come from `place`. The
    // state of the firewall says little then, the rules are loaded in the
    // office as well.
    bool inForce() const { return place != Place::None; }
    // Between two networks: nobody can say yet whether a VPN is needed.
    bool undecided() const { return place == Place::Offline || place == Place::Checking; }
    // Open because the person asked for it, until the time is up or the
    // network changes; not the day an OFF command opens for.
    bool openedByHand() const { return place == Place::Opened && openReason != QLatin1String("support"); }
    // Closed, and the network wants a login first. Not where opening it has just failed.
    bool wantsLogin() const { return place == Place::Outside && portal == QLatin1String("login") && !why.endsWith(QLatin1String("not-opened")); }
    // Opened for the login, which is still to be done or is done.
    bool signingIn() const { return place == Place::Opened && openReason == QLatin1String("portal") && portal == QLatin1String("login"); }
    bool signedIn() const { return place == Place::Opened && openReason == QLatin1String("portal") && portal == QLatin1String("done"); }

    // An older service, or a computer without a usable office.json, gives an
    // empty state: everything looks as it did before there was a mode.
    static State of(const QJsonObject& serviceStatus);
};

// "15:40"; on another day than today with the date, "14:20 24.12".
QString moment(qint64 seconds);
// "15 minutes", "1 hour", "8 hours".
QString duration(int minutes);

QString modeName(const QString& mode);
// What the position of the control means, for whoever has not chosen it yet.
QString modeHelp(const QString& mode);
// The large line of the window, and the smaller one under it.
QString title(Place place);
QString subtitle(const State& state);
// The line under the control. `connected`: a VPN is up.
QString line(const State& state, bool connected);
// The name of a connection as the person knows it ("iPhone USB", not "en7").
QString connectionName(const QString& link);

// The service could not let a network through that should be open: the office,
// or what was opened by hand. It is closed.
bool officeNotOpened(const QString& firewallError);

// What is wrong with the file of the office settings, without the full stop.
QString policyProblem(const QString& error);

// One line of the journal, in words. Empty for an entry that only repeats the
// one before it.
QString journalText(const QJsonObject& entry, const QJsonObject& before = {});

} // namespace OfficeView
