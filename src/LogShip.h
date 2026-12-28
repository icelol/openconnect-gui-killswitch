// SPDX-License-Identifier: GPL-2.0-or-later
// The log of the service for a server of the company: what one upload holds,
// when it is due and what the answer of the server does to it. No socket, no
// file and no clock here: LogSend has the way to the server, LogShipper the
// rest. docs/office-mode.md describes the form for whoever writes the server.
#pragma once

#include "OfficePolicy.h"

#include <QByteArray>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>
#include <functional>
#include <optional>

namespace SupportReport { class Cleaner; }

namespace LogShip {

constexpr qsizetype mostBody = 1024 * 1024;   // of one upload, as JSON
constexpr qsizetype mostPacked = 256 * 1024;  // and packed: the server takes no more
constexpr qsizetype mostText = 512 * 1024;    // of the log in it
constexpr qsizetype mostJournal = 128 * 1024;
constexpr qsizetype leastBody = 32 * 1024;    // "too large" is not answered with less than this
constexpr qsizetype mostState = 64 * 1024;    // of the one file that is kept
constexpr int mostSessions = 50;
constexpr qint64 afterConnectMs = 60 * 1000, pauseMs = 10 * 60 * 1000;
constexpr int limitMs = 30 * 1000;            // of one upload, from the name of the server to its answer
constexpr int mostAnswer = 8 * 1024;

// What the answer of the server does to the part that was sent.
enum class Outcome {
    Taken,    // 2xx: the next upload begins behind it
    Later,    // 5xx, no answer, a redirect, "too many", "too slow": it stays
    Dropped,  // any other 4xx: the server will not take it the next time either
    TooLarge, // 413: half as much, the newest
};
// The number in the first line of an answer; 0: this is no answer.
int status(const QByteArray& received);
Outcome outcome(int status);

// When an upload is due: 60 s after the tunnel is up, then every few hours, and
// never sooner than ten minutes after the one before. Has no clock: every time
// is milliseconds of one that only runs forward.
class Plan {
public:
    void connected(qint64 now);
    void disconnected() { m_up = false; }
    // The tunnel waits for its server: nothing gets through it.
    void waits(bool waiting) { m_waits = waiting; }
    // The latest attempt of the run before this one, if that is known.
    void triedAt(qint64 at) { m_tried = at; }
    // -1: none, or one is on its way.
    qint64 next() const;
    // An upload begins. Why: "connected" for the first one that arrives after a
    // connection, "timer" for those after it.
    QString begin(qint64 now);
    void end(qint64 now, Outcome outcome, qint64 everyMs);
    bool busy() const { return m_busy; }

private:
    bool m_up = false, m_waits = false, m_busy = false, m_first = false, m_again = false;
    qint64 m_due = 0;
    std::optional<qint64> m_tried;
};

// Where in the log the next upload begins.
struct Position {
    QByteArray file;  // Source::mark of the file it is in
    QByteArray last;  // Source::lastOf() what stands right before it there
    qint64 offset = 0;
    qint64 total = 0; // everything before it, in every file there was, sent or left out
    // Source::mark of the file before that one, if there was one. When the
    // file of the place is gone (deleted, or begun anew where it was) and the
    // one before is still there, that one is not taken for new a second time.
    QByteArray before;
    bool operator==(const Position& other) const
    {
        return file == other.file && last == other.last && offset == other.offset && total == other.total && before == other.before;
    }
};

// One file of the log. The service begins a new one now and then and keeps the
// one before (ServiceLog.h); that one comes first here.
struct Source {
    QByteArray mark; // tells it from the one before and after it; empty: it has no whole line yet
    qint64 size = 0;
    std::function<QByteArray(qint64 from, qint64 size)> read;
    // From the beginning of a file: its first line, with the time in it.
    static QByteArray markOf(const QByteArray& beginning);
    // Of the bytes before a place, lastSize of them: a file that begins like
    // the one before is still not taken for it.
    static constexpr qint64 lastSize = 256;
    static QByteArray lastOf(const QByteArray& before);
    QByteArray lastAt(qint64 offset) const;
};

struct Taken {
    QByteArray text;    // whole lines as they stand in the files
    qint64 from = 0;    // Position::total of its first byte
    qint64 skipped = 0; // how much right before it was left out: too much, or gone
    Position next;      // where to go on when this has arrived
    // Leaves out that much of the oldest, and what is left of that line.
    void dropOldest(qsizetype bytes);
};
// The lines since "done", the newest "most" bytes of them.
Taken take(const QList<Source>& files, const Position& done, qsizetype most);

// What the service knows of the Connect that is running.
struct Session {
    bool open = false; // between begin() and its record
    bool up = false;   // a tunnel stands
    bool waiting = false; // and nothing comes through it: it waits for its server
    QString gateway, way, tunnel, address, address6, user, end;
    QStringList nameServers; // those the VPN has named
    QDateTime started, connected;
    int lost = 0;

    void begin(const QString& host, const QDateTime& now);
    // What the session tells the service (NetworkService::sessionEvent). The
    // login is the one the server has let in; it is in no event.
    void tell(const QJsonObject& event, const QString& login, const QDateTime& now);
    // Its line in "sessions", when it is over.
    QJsonObject record(const QDateTime& now) const;
    // "vpn" of an upload.
    QJsonObject vpn() const;
};

// A time as the upload says it: that of this computer, with its distance to UTC.
QString moment(const QDateTime& time);
// A name the server can make a folder of: A-Z a-z 0-9 . _ @ - and 64 of them.
QString pathName(const QString& name);
// Tells one entry of the office journal from the others.
QByteArray markOf(const QJsonValue& entry);
// The entries behind the one with this mark; all of them when it is not there.
QJsonArray newer(const QJsonArray& journal, const QByteArray& mark);

// Everything of one upload but the log.
struct Facts {
    QString id, installation, reason, program, system, computer;
    std::optional<QString> user; // none: office.json does not want the login sent; empty: the VPN has let in without one
    QDateTime sent;
    QJsonObject vpn;
    QJsonArray sessions, journal;
};

struct Upload {
    QByteArray body;    // the JSON
    QByteArray packed;  // as it goes over the wire: a zlib stream
    Position log;       // where the next one begins when this has arrived
    QByteArray journal; // the same for the journal
    int sessions = 0;   // so many of State::sessions are in it
    bool empty() const { return packed.isEmpty(); }
};
// Fits into "limit" and into what the server takes: the oldest lines of the log
// are left out first, then the oldest entries of the journal. Every text goes
// through the cleaner of the report: no password, answer or key.
Upload compose(const Facts& facts, Taken log, qsizetype limit, const SupportReport::Cleaner& cleaner);
// The same as a zlib stream ("Content-Encoding: deflate"), and back, for tests.
QByteArray pack(const QByteArray& body);
QByteArray unpack(const QByteArray& packed, qsizetype most = mostBody);
// The whole request, headers and body.
QByteArray request(const Office::LogServer& server, const QByteArray& packed);

// What is kept between two uploads, and nothing else.
struct State {
    QString installation;       // 32 hexadecimal digits, made once
    QString server;             // "limit" was learned from this one
    qsizetype limit = mostBody;
    Position log;
    QByteArray journal;
    QJsonArray sessions;        // over and not sent yet, the oldest first
    qint64 tried = 0, sent = 0; // seconds: the latest attempt, and the latest that arrived

    // Whatever is wrong with the file, the answer is a state that can be used.
    static State parse(const QByteArray& file);
    // Never longer than mostState: the oldest sessions go first.
    QByteArray file() const;
    void add(const QJsonObject& session);
    // The limit belongs to one server.
    void serve(const QString& url);
    // True: the part is done with, an upload after it begins behind it.
    bool settle(const Upload& upload, Outcome outcome);
};

// 32 hexadecimal digits that nobody can guess.
QString randomId();

} // namespace LogShip
