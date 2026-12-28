// SPDX-License-Identifier: GPL-2.0-or-later
// Does this network want a login first? Hotels, trains and airports answer
// every plain web page with one of their own until somebody has signed in.
//
// The question is the one the system asks itself: a page whose contents are
// known. It says nothing about this computer. The answer is only compared:
// nothing of it is shown, kept or logged but the host a redirect leads to.
//
// Here are the question, what an answer means and when to ask. Who lets the
// question through the block is PortalWatch.
#pragma once

#include "OfficeTypes.h"

#include <QByteArray>
#include <QString>
#include <atomic>
#include <functional>
#include <optional>

namespace Portal {

// The page of the system: a host that belongs to its maker, and what it says there.
struct Page {
    QString host, path;
    QByteArray mark; // in lower case; the whole page is hardly longer
};
Page applePage();
Page windowsPage();
Page systemPage();
// What a browser has to open to be shown the login page.
QString address(const Page& page = systemPage());

enum class Answer {
    Silent,   // no answer, or nothing that says anything
    Internet, // the page as it should be
    Login,    // a redirect or another page: somebody stands in between
};
struct Reply {
    Answer answer = Answer::Silent;
    QString host; // of a redirect, for the log
};

constexpr int mostBytes = 8 * 1024; // of an answer
constexpr int mostAddresses = 2;    // of the host, each a hole in the block for some seconds
constexpr quint16 port = 80;

QByteArray question(const Page& page);
// What has come so far; "ended": nothing will follow. Nothing yet: read on.
std::optional<Reply> judge(const QByteArray& received, bool ended, const Page& page);
// Those the connection can reach, IPv4 first.
QStringList reachable(const Office::Link& link, const QStringList& addresses);

// Asks over this very connection, 5 s at most. Blocks: call it from a worker thread.
Reply ask(const Office::Link& link, const QStringList& addresses, const Page& page,
    const std::atomic<bool>* cancelled = nullptr, quint16 port = Portal::port);

// What it takes from the computer it runs on; both run in worker threads.
struct Environment {
    std::function<Reply(const Office::Link&, const QStringList& addresses, const std::atomic<bool>* cancelled)> ask;
    // Asks the name servers of the system while the network is open.
    std::function<QStringList(const QString& host)> names;
};

// When to ask, and what is known about this network. No clock of its own.
class Rounds {
public:
    // Closed: at once, then every 20 s for three minutes; a network needs a
    // moment after it is there. Opened for the login: until it is done.
    static constexpr int closedRounds = 10, openRounds = 180;
    static constexpr qint64 closedPauseMs = 20 * 1000, openPauseMs = 5 * 1000;

    enum class Door {
        None,   // nothing to ask: a VPN is on its way, or the place is not known
        Closed, // the block is loaded and there is no VPN
        Opened, // open by hand to sign in
    };
    struct Here {
        quint32 network = 0; // the stay in this network; another number: all is forgotten
        Door door = Door::None;
        bool operator==(const Here& other) const { return network == other.network && door == other.door; }
    };

    // False: nothing has changed. True: an answer that is on its way is void.
    bool follow(const Here& here, qint64 now);
    // The same for a question that has to give way: it is asked again as soon
    // as it can be. False: none is on its way.
    bool again(qint64 now);
    const Here& here() const { return m_here; }
    // The next question on the running clock; -1: none, or one is on its way.
    qint64 next() const { return m_here.door != Door::None && m_left > 0 && !m_asking ? m_next : -1; }
    // The number is for answered().
    quint32 ask(qint64 now);
    void answered(quint32 number, Answer answer);

    enum class State {
        Unknown,
        Login, // the network wants a login first
        Done,  // it did, and since it was opened the internet is there
    };
    State state() const { return m_state; }

private:
    Here m_here;
    Door m_plan = Door::None; // what m_left and m_next were made for
    State m_state = State::Unknown;
    int m_left = 0;
    qint64 m_next = 0;
    bool m_asking = false;
    quint32 m_number = 0;
};

// The field "portal" of the status.
QString stateName(Rounds::State state);

} // namespace Portal
