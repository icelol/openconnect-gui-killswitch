// SPDX-License-Identifier: GPL-2.0-or-later
// Which connections may be used without the VPN, and what the person is told.
// No clock, no I/O and no threads of its own: the service hands in what it has
// learned together with the time, so every rule below can be tested.
//
// The rules:
//  1. A connection whose network never proved to be the office is closed.
//  2. A proof (a server of the office answered rightly over this very
//     connection) opens it. The servers are asked again and again behind that:
//     a phone that shares the Wi-Fi of the office goes on over the mobile
//     network without a sign, and it is the same network for this computer.
//     Behind a router that may be such a one a few lost rounds close; behind
//     any other one three minutes of silence, a server may start anew.
//  3. A network is told by its router, address and hardware address. The same
//     network again (after sleep, a pulled cable) is open at once if it was
//     proven within "rememberDays", for half a minute: until then a server
//     has to answer, or the network is forgotten.
//     Another router, or an answer with another key: closed. Half of all homes
//     have the same numbers, so without the hardware address, or with one that
//     was not known at the time of the proof, they count for seconds only.
//  4. What was opened by hand ends with its time, another network, a restart
//     of the computer, a connected VPN, or a click.
#pragma once

#include "OfficePolicy.h"

#include <QHash>
#include <QJsonObject>
#include <QSet>

namespace Office {

// Two clocks. "running" counts milliseconds, goes on while the computer
// sleeps and never jumps; "wall" is seconds since 1970 and anybody may set it.
struct Moment {
    qint64 running = 0;
    qint64 wall = 0;
};

enum class Place {
    Offline,  // no connection at all
    Checking, // a new network, the servers were not all asked yet; closed
    Office,   // open, the VPN is not needed
    Outside,  // closed until the VPN is connected
    Opened,   // open because the person asked for it, until Decision::openUntil
};

enum class Why {
    None,
    Silent,          // no server of the office answered here
    OtherKey,        // something answered with another key
    OtherPath,       // the server sees another address than this connection has
    OtherConnection, // the office connection works, but the computer uses another one
    SecondConnection, // method Watch: an office connection and one more that is not
};

QString placeName(Place place);
QString whyName(Why why);

struct Decision {
    Place place = Place::Offline;
    Why why = Why::None;
    bool block = true;       // the block has to be loaded
    Access access;           // what it lets through
    QString link;            // the connection "place" is about
    bool fromMemory = false; // Office, but no server has answered in this network yet
    QStringList closedLinks; // connections that stay closed next to an open one
    quint32 network = 0;     // the stay in the present network: another number after every change; 0 offline
    quint32 arrival = 0;     // another number for every arrival outside; 0 elsewhere
    qint64 openUntil = 0;    // Opened: wall clock, seconds
    QString openReason;
};

class Logic {
public:
    static constexpr int longestOpeningMinutes = 8 * 60;

    void setMethod(Method method) { m_method = method; }
    Method method() const { return m_method; }
    // "checks": every server that may answer, those of an earlier policy included.
    void setPolicy(const QStringList& networks, int rememberDays, const QList<CheckServer>& checks);

    void setLinks(const QList<Link>& links, const Moment& now);

    struct Question { Link link; quint32 network = 0; };
    // The connections whose servers have to be asked now. Each is handed out
    // once and has to be followed by setAnswer(), which returns false when the
    // connection has left that network meanwhile.
    QList<Question> questions(const Moment& now);
    bool setAnswer(quint64 link, quint32 network, Answer answer, const Moment& now);
    // After waking up or a new policy: ask at once instead of at the planned time.
    // "afresh": something says that the way out has changed; the pauses begin anew.
    void askAgain(const Moment& now, bool afresh = false);
    // Routers that are the same in many companies: their address names no network.
    static bool sharedHardware(const QString& hardware);
    // The network behind this router may become another one without a sign: a
    // phone, a computer that shares its connection. They make up their hardware
    // address; and their numbers are not the company's, where those are known.
    bool changeable(const QString& router, const QString& hardware) const;
    static bool madeUp(const QString& hardware); // not the address of a factory

    // Opens the present connections. False: there is no connection to open.
    bool openByHand(int minutes, const QString& reason, const Moment& now);
    // Opens everything, whatever the network: the way out for support.
    void openEverywhere(qint64 untilWall, const QString& reason, const Moment& now);
    // Also when the VPN connects: from then on it is not needed any more.
    // Returns whether something was open by hand. An opening made for support stays.
    bool closeByHand(bool everywhereToo = true);
    bool openedByHand() const { return m_hand.active; }

    Decision decide(const Moment& now);
    // When something changes without any news from outside; running clock.
    qint64 nextMoment(const Moment& now) const;

    // What has to survive the service: proven routers, open office connections
    // and an opening by hand (that one only until the computer restarts).
    QJsonObject save() const;
    void load(const QJsonObject& state, const QString& boot, const Moment& now);
    void setBoot(const QString& boot) { m_boot = boot; }
    // The exceptions to load together with a saved block, before anything is known.
    Access savedAccess() const;

    // The present network of a connection was proven by a server (for the log).
    bool proven(quint64 link) const;

private:
    struct Network {
        QString router, hardware;
        bool operator==(const Network& other) const { return router == other.router && hardware == other.hardware; }
    };
    struct Remembered { Network network; qint64 provenAt = 0; };
    // One uplink for as long as it stays in the same network.
    struct Presence {
        Link link;
        QString seen;          // the hardware address of the router as last known in this stay
        QString sign;          // the one that all below is about; empty if it was not known then
        qint64 holdsUntil = 0; // it is another one or unknown now: then what is below is over; 0: no doubt
        quint32 serial = 0;
        qint64 since = 0;
        bool proven = false;
        bool rejected = false; // another key, another way or silent for too long: memory does not open it
        bool unnamed = false;  // silent for too long while its router did not say who it is
        Answer last = Answer::Silent;
        int failures = 0;      // rounds without a proof, in a row
        qint64 silentSince = 0; // the first of them
        bool asking = false;
        qint64 askedAt = 0;
        qint64 nextRound = 0;
    };
    // An office connection that is away at the moment (sleep, a pulled cable):
    // the exception stays, it fits only this connection with an office address.
    // Every dock is a connection of its own, so the oldest ones have to go.
    struct Parked {
        Opening opening;
        Network network;
        qint64 provenAt = 0; // the last proof while it was there, wall clock
    };
    struct Hand {
        bool active = false, everywhere = false;
        QSet<quint32> stays;     // the connections it was made for, by their serial
        QList<Network> networks; // and how to know them again after an absence
        qint64 untilRunning = 0, untilWall = 0;
        QString reason;
    };

    static Network networkOf(const Link& link) { return {link.router, link.hardware}; }
    static bool sameNetwork(const Presence& before, const Link& now);
    // The router as it is known now, for some seconds also as it was before.
    static Network networkOf(const Presence& presence, const Moment& now);
    qint64 provenAt(const Network& network) const; // 0: never
    bool fresh(qint64 provenAt, qint64 wall) const;
    bool remembered(const Network& network, qint64 wall) const { return fresh(provenAt(network), wall); }
    bool office(const Presence& presence, const Moment& now) const;
    bool byHand(const Presence& presence, const Moment& now) const;
    void endHandInTime(const Moment& now);
    static void miss(Presence& presence, qint64 since);
    qint64 silenceEnds(const Presence& presence, const Moment& now) const; // 0: nothing is waited for
    void endSilence(const Moment& now);
    void forget(const Network& network, quint64 link);
    Opening openingFor(const Link& link, bool lasting) const;
    void park(const Presence& presence, const Moment& now);
    void followNames();
    QList<Parked> latestParked() const;

    Method m_method = Method::Exception;
    QStringList m_networks;
    int m_rememberDays = 7;
    QList<CheckServer> m_checks;
    QHash<quint64, Presence> m_uplinks;
    QList<Link> m_neighbours;
    QHash<quint64, Parked> m_parked;
    QList<Remembered> m_memory;
    Hand m_hand;
    QString m_boot;
    quint32 m_serial = 0;
    // Method Watch: the network was open when the last connection went away.
    bool m_watchOpen = false;
    qint64 m_offlineSince = 0;
    bool m_offline = true;
    QList<Link> m_openNeighbours; // as last let through; kept while there is no connection at all
};

} // namespace Office
