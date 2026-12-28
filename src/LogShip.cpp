// SPDX-License-Identifier: GPL-2.0-or-later
#include "LogShip.h"

#include "Digest.h"
#include "SupportReport.h"

#include <QJsonDocument>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QtEndian>
#include <algorithm>

namespace LogShip {
namespace {

constexpr qint64 largestNumber = Q_INT64_C(1) << 52; // what JSON keeps exactly

QByteArray digest(const QByteArray& data)
{
    return Digest::sha256(data).toHex().left(32);
}

// Text that can stand in JSON as it is: whole characters, and of the control
// characters only the line feed and the tab.
QString readable(const QByteArray& data)
{
    auto text = QString::fromUtf8(data);
    text.remove(QLatin1Char('\r'));
    for (auto& letter : text)
        if ((letter.unicode() < 0x20 && letter != QLatin1Char('\n') && letter != QLatin1Char('\t')) || letter.unicode() == 0x7f)
            letter = QLatin1Char(' ');
    return text;
}

bool hexadecimal(const QString& text, qsizetype size)
{
    return text.size() == size && std::all_of(text.begin(), text.end(), [](QChar letter) {
        return (letter >= QLatin1Char('0') && letter <= QLatin1Char('9')) || (letter >= QLatin1Char('a') && letter <= QLatin1Char('f'));
    });
}

// A number of the state file: whole and not negative, or nothing.
qint64 counted(const QJsonValue& value)
{
    const auto number = value.toDouble(-1);
    return value.isDouble() && number >= 0 && number < double(largestNumber) && number == double(qint64(number)) ? qint64(number) : 0;
}

QByteArray marked(const QJsonValue& value)
{
    const auto text = value.toString();
    return hexadecimal(text, 32) ? text.toLatin1() : QByteArray();
}

// Only what Session::record() writes: the file may have been made by an older
// or a newer program.
QJsonObject sessionAsKept(const QJsonObject& session)
{
    QJsonObject kept;
    for (const auto key : {"started", "connected", "ended", "gateway", "way", "end"})
        if (const auto value = session.value(QLatin1String(key)); value.isString()) kept.insert(QLatin1String(key), value.toString().left(253));
    kept.insert(QLatin1String("lost"), int(qMin<qint64>(counted(session.value(QLatin1String("lost"))), 100000)));
    return kept;
}

} // namespace

int status(const QByteArray& received)
{
    // "HTTP/1.1 200 OK"
    if (received.size() < 13 || !(received.startsWith("HTTP/1.1 ") || received.startsWith("HTTP/1.0 "))) return 0;
    int code = 0;
    for (int at = 9; at < 12; ++at) {
        if (received.at(at) < '0' || received.at(at) > '9') return 0;
        code = code * 10 + (received.at(at) - '0');
    }
    const char after = received.at(12);
    return (after == ' ' || after == '\r' || after == '\n') && code >= 100 ? code : 0;
}

Outcome outcome(int status)
{
    if (status >= 200 && status < 300) return Outcome::Taken;
    if (status == 413) return Outcome::TooLarge;
    // "Later" is what these two say; nothing is wrong with the part itself.
    if (status == 408 || status == 429) return Outcome::Later;
    if (status >= 400 && status < 500) return Outcome::Dropped;
    return Outcome::Later;
}

void Plan::connected(qint64 now)
{
    if (m_up) return;
    m_up = true;
    m_first = true;
    m_again = false;
    m_due = now + afterConnectMs;
}

qint64 Plan::next() const
{
    if (!m_up || m_waits || m_busy) return -1;
    return m_tried ? qMax(m_due, *m_tried + pauseMs) : m_due;
}

QString Plan::begin(qint64 now)
{
    m_busy = true;
    m_tried = now;
    return m_first ? QStringLiteral("connected") : QStringLiteral("timer");
}

void Plan::end(qint64 now, Outcome outcome, qint64 everyMs)
{
    m_busy = false;
    switch (outcome) {
    case Outcome::Taken:
    case Outcome::Dropped:
        m_first = m_again = false;
        m_due = now + everyMs;
        break;
    case Outcome::TooLarge:
        m_due = now + pauseMs; // half as much each time: that ends by itself
        break;
    case Outcome::Later:
        // Once more, and then at its ordinary time: a server that is down for
        // a day is not asked every ten minutes.
        m_due = now + (m_again ? everyMs : pauseMs);
        m_again = !m_again;
        break;
    }
}

QByteArray Source::markOf(const QByteArray& beginning)
{
    constexpr qsizetype most = 512;
    const auto head = beginning.left(most);
    const auto end = head.indexOf('\n');
    if (end < 0 && head.size() < most) return {};
    return digest(end < 0 ? head : head.left(end + 1));
}

QByteArray Source::lastOf(const QByteArray& before) { return digest(before.right(lastSize)); }

QByteArray Source::lastAt(qint64 offset) const
{
    const auto size = qMin(offset, lastSize);
    return lastOf(size > 0 && read ? read(offset - size, size) : QByteArray());
}

void Taken::dropOldest(qsizetype bytes)
{
    if (bytes <= 0) return;
    const auto line = bytes >= text.size() ? -1 : text.indexOf('\n', bytes - 1);
    const auto gone = line < 0 ? text.size() : line + 1;
    text.remove(0, gone);
    from += gone;
    skipped += gone;
}

Taken take(const QList<Source>& files, const Position& done, qsizetype most)
{
    // Where the file stands now in which "done" lies: what is behind that place
    // is new. Not found: the service has begun two new files since, or this is
    // the first time, and everything that is there is new.
    auto place = done;
    qsizetype known = -1;
    for (qsizetype index = 0; index < files.size() && !done.file.isEmpty(); ++index) {
        const auto& file = files.at(index);
        if (file.mark == done.file && file.size >= done.offset && file.lastAt(done.offset) == done.last) known = index;
    }
    // Or only that file is gone, deleted under the service or begun anew where
    // it was (ServiceLog.h), and the one before it still lies there: all of
    // that one was before the place, so the place is its end.
    for (qsizetype index = 0; index < files.size() && known < 0 && !done.before.isEmpty(); ++index) {
        const auto& file = files.at(index);
        if (file.mark != done.before) continue;
        known = index;
        place.file = file.mark;
        place.offset = file.size;
        place.last = file.lastAt(file.size);
        place.before = index > 0 ? files.at(index - 1).mark : QByteArray();
    }
    struct Piece { qsizetype file; qint64 from, size; };
    QList<Piece> pieces;
    qint64 pending = 0;
    for (qsizetype index = qMax<qsizetype>(known, 0); index < files.size(); ++index) {
        const qint64 from = index == known ? place.offset : 0;
        if (files.at(index).size <= from) continue;
        pieces << Piece{index, from, files.at(index).size - from};
        pending += pieces.last().size;
    }

    Taken taken;
    // Too much: the oldest is left out.
    qint64 begin = qMax<qint64>(0, pending - qMax<qsizetype>(most, 0));
    qint64 passed = 0;
    for (const auto& piece : std::as_const(pieces)) {
        const auto& file = files.at(piece.file);
        if (const auto skip = qBound<qint64>(0, begin - passed, piece.size); skip < piece.size) {
            auto data = file.read ? file.read(piece.from + skip, piece.size - skip) : QByteArray();
            // Every byte is counted, also one that could not be read.
            data.resize(piece.size - skip, '\n');
            taken.text += data;
        }
        passed += piece.size;
    }
    // Whole lines: not the rest of one whose beginning was left out, and not
    // the beginning of one that is still being written.
    if (begin > 0) {
        const auto line = taken.text.indexOf('\n');
        if (line >= 0 && line + 1 < taken.text.size()) { taken.text.remove(0, line + 1); begin += line + 1; }
    }
    auto end = pending;
    // One line that is longer than everything that fits goes as it is:
    // otherwise nothing would ever follow it.
    if (const auto line = taken.text.lastIndexOf('\n'); line + 1 < taken.text.size() && (line >= 0 || taken.text.size() < most)) {
        end -= taken.text.size() - (line + 1);
        taken.text.truncate(line + 1);
    }
    taken.from = done.total + begin;
    taken.skipped = begin;

    // The place behind the last byte that was taken. Between two files that is
    // the end of the older one, and with nothing taken the place before: a
    // file that has no line yet cannot be known again.
    taken.next = known >= 0 ? place : Position{{}, Source::lastOf({}), 0, 0, {}};
    taken.next.total = done.total + end;
    passed = 0;
    for (const auto& piece : std::as_const(pieces)) {
        if (end <= 0 && known >= 0) break;
        const auto& file = files.at(piece.file);
        taken.next.file = file.mark;
        taken.next.offset = piece.from + qBound<qint64>(0, end - passed, piece.size);
        taken.next.last = file.lastAt(taken.next.offset);
        taken.next.before = piece.file > 0 ? files.at(piece.file - 1).mark : QByteArray();
        passed += piece.size;
        if (end <= passed) break;
    }
    if (taken.next.file.isEmpty()) { taken.next.offset = 0; taken.next.last = Source::lastOf({}); taken.next.before.clear(); }
    return taken;
}

void Session::begin(const QString& host, const QDateTime& now)
{
    *this = {};
    open = true;
    gateway = host.left(253);
    started = now;
}

void Session::tell(const QJsonObject& event, const QString& login, const QDateTime& now)
{
    if (!open) return;
    const auto kind = event.value(QLatin1String("event")).toString();
    const auto type = [](const QJsonValue& way) { return way.toObject().value(QLatin1String("type")).toString().left(32); };
    const auto gone = [this] { up = waiting = false; address.clear(); address6.clear(); nameServers.clear(); };
    if (kind == QLatin1String("tunnel")) {
        tunnel = event.value(QLatin1String("name")).toString();
    } else if (kind == QLatin1String("way")) {
        // Another kind of tunnel: the address belongs to the one before.
        if (const auto next = type(event.value(QLatin1String("way"))); !next.isEmpty()) {
            if (up && next != way) gone();
            way = next;
        }
    } else if (kind == QLatin1String("connected")) {
        up = true;
        waiting = event.value(QLatin1String("stalled")).toBool();
        if (!connected.isValid()) connected = now;
        address = event.value(QLatin1String("ip")).toString().section(QLatin1Char('/'), 0, 0);
        address6 = event.value(QLatin1String("ip6")).toString().section(QLatin1Char('/'), 0, 0);
        nameServers.clear();
        for (const auto& server : event.value(QLatin1String("dns")).toString().split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts))
            if (nameServers.size() < 4) nameServers << server;
        if (const auto next = type(event.value(QLatin1String("way"))); !next.isEmpty()) way = next;
        user = login;
    } else if (kind == QLatin1String("down")) {
        gone();
    } else if (kind == QLatin1String("lost") || kind == QLatin1String("stalled")) {
        if (!waiting) ++lost;
        waiting = true;
    } else if (kind == QLatin1String("reconnected")) {
        waiting = false;
    } else if (kind == QLatin1String("error")) {
        // The code, never the words: those may repeat what a server has said.
        const auto code = event.value(QLatin1String("code")).toString();
        end = code.isEmpty() ? QStringLiteral("failed") : code.left(64);
    }
}

QJsonObject Session::record(const QDateTime& now) const
{
    QJsonObject record{{"started", moment(started)}, {"gateway", gateway}, {"way", way}, {"ended", moment(now)}, {"end", end}, {"lost", lost}};
    if (connected.isValid()) record.insert(QLatin1String("connected"), moment(connected));
    return record;
}

QJsonObject Session::vpn() const
{
    return {{"way", way}, {"gateway", gateway}, {"address", address.isEmpty() ? address6 : address}, {"since", moment(connected)}};
}

QString moment(const QDateTime& time)
{
    return time.isValid() ? time.toOffsetFromUtc(time.offsetFromUtc()).toString(Qt::ISODate) : QString();
}

QString pathName(const QString& name)
{
    QString result;
    for (const auto letter : name.left(64)) {
        const auto code = letter.unicode();
        const bool plain = (code >= 'a' && code <= 'z') || (code >= 'A' && code <= 'Z') || (code >= '0' && code <= '9')
            || code == '.' || code == '_' || code == '@' || code == '-';
        result += plain ? letter : QLatin1Char('_');
    }
    // "." and ".." are folders of their own.
    if (result.count(QLatin1Char('.')) == result.size()) result.replace(QLatin1Char('.'), QLatin1Char('_'));
    return result.isEmpty() ? QStringLiteral("unknown") : result;
}

QByteArray markOf(const QJsonValue& entry)
{
    return digest(QJsonDocument(entry.toObject()).toJson(QJsonDocument::Compact));
}

QJsonArray newer(const QJsonArray& journal, const QByteArray& mark)
{
    qsizetype first = 0;
    for (qsizetype index = journal.size(); index > 0 && !mark.isEmpty(); --index)
        if (markOf(journal.at(index - 1)) == mark) { first = index; break; }
    QJsonArray result;
    for (auto index = first; index < journal.size(); ++index) result.append(journal.at(index));
    return result;
}

QByteArray pack(const QByteArray& body)
{
    // qCompress() puts the length in front, in four bytes; the rest is the stream.
    return qCompress(body, 9).mid(4);
}

QByteArray unpack(const QByteArray& packed, qsizetype most)
{
    QByteArray length(4, '\0');
    qToBigEndian(quint32(most), length.data());
    const auto body = qUncompress(length + packed);
    return body.size() > most ? QByteArray() : body;
}

Upload compose(const Facts& facts, Taken log, qsizetype limit, const SupportReport::Cleaner& cleaner)
{
    limit = qBound(leastBody, limit, mostBody);
    if (log.text.size() > mostText) log.dropOldest(log.text.size() - mostText);
    auto journal = facts.journal;
    Upload upload;
    for (;;) {
        QJsonObject body{{"schema", 1}, {"id", facts.id}, {"installation", facts.installation}, {"sent", moment(facts.sent)},
            {"reason", facts.reason}, {"program", facts.program}, {"system", facts.system}, {"computer", pathName(facts.computer)},
            {"vpn", facts.vpn}, {"sessions", facts.sessions}, {"journal", cleaner.json(journal)},
            {"log", QJsonObject{{"from", double(log.from)}, {"skipped", double(log.skipped)}, {"text", cleaner.text(readable(log.text))}}}};
        if (facts.user && !facts.user->isEmpty()) body.insert(QLatin1String("user"), pathName(*facts.user));
        upload.body = QJsonDocument(body).toJson(QJsonDocument::Compact);
        upload.packed = pack(upload.body);
        if (upload.body.size() <= limit && upload.packed.size() <= mostPacked) break;
        if (!log.text.isEmpty()) log.dropOldest(qMax<qsizetype>(1, log.text.size() / 2));
        else if (!journal.isEmpty()) for (auto count = qMax<qsizetype>(1, journal.size() / 2); count > 0; --count) journal.removeFirst();
        else break; // the rest is a few lines about this computer
    }
    upload.log = log.next;
    if (!facts.journal.isEmpty()) upload.journal = markOf(facts.journal.last());
    upload.sessions = int(facts.sessions.size());
    return upload;
}

QByteArray request(const Office::LogServer& server, const QByteArray& packed)
{
    return "POST " + server.path.toLatin1() + " HTTP/1.1\r\nHost: " + server.shown().toLatin1()
        + "\r\nContent-Type: application/json\r\nContent-Encoding: deflate\r\nContent-Length: " + QByteArray::number(packed.size())
        + "\r\nConnection: close\r\n\r\n" + packed;
}

State State::parse(const QByteArray& file)
{
    State state;
    const auto object = file.size() > mostState ? QJsonObject() : QJsonDocument::fromJson(file).object();
    state.installation = object.value(QLatin1String("installation")).toString();
    if (!hexadecimal(state.installation, 32)) state.installation = randomId();
    state.server = object.value(QLatin1String("server")).toString().left(2048);
    if (const auto limit = counted(object.value(QLatin1String("limit"))); limit > 0) state.limit = qBound<qint64>(leastBody, limit, mostBody);
    const auto log = object.value(QLatin1String("log")).toObject();
    state.log.file = marked(log.value(QLatin1String("file")));
    state.log.last = marked(log.value(QLatin1String("last")));
    state.log.offset = counted(log.value(QLatin1String("offset")));
    state.log.total = counted(log.value(QLatin1String("total")));
    state.log.before = marked(log.value(QLatin1String("before")));
    state.journal = marked(object.value(QLatin1String("journal")));
    for (const auto& session : object.value(QLatin1String("sessions")).toArray())
        if (session.isObject()) state.add(sessionAsKept(session.toObject()));
    state.tried = counted(object.value(QLatin1String("tried")));
    state.sent = counted(object.value(QLatin1String("sent")));
    return state;
}

QByteArray State::file() const
{
    auto kept = sessions;
    for (;;) {
        const auto text = QJsonDocument(QJsonObject{{"schema", 1}, {"installation", installation}, {"server", server}, {"limit", double(limit)},
            {"log", QJsonObject{{"file", QString::fromLatin1(log.file)}, {"last", QString::fromLatin1(log.last)},
                {"offset", double(log.offset)}, {"total", double(log.total)}, {"before", QString::fromLatin1(log.before)}}},
            {"journal", QString::fromLatin1(journal)}, {"sessions", kept}, {"tried", double(tried)}, {"sent", double(sent)}}).toJson(QJsonDocument::Compact) + '\n';
        if (text.size() <= mostState || kept.isEmpty()) return text;
        kept.removeFirst();
    }
}

void State::add(const QJsonObject& session)
{
    sessions.append(sessionAsKept(session));
    while (sessions.size() > mostSessions) sessions.removeFirst();
}

void State::serve(const QString& url)
{
    if (server == url) return;
    server = url;
    limit = mostBody;
}

bool State::settle(const Upload& upload, Outcome outcome)
{
    if (outcome == Outcome::Later) return false;
    if (outcome == Outcome::TooLarge) {
        // Half of what was too much, which may be less than the limit was.
        const auto half = qMin(limit, upload.body.size()) / 2;
        if (half >= leastBody) { limit = half; return false; }
    }
    log = upload.log;
    if (!upload.journal.isEmpty()) journal = upload.journal;
    for (int count = 0; count < upload.sessions && !sessions.isEmpty(); ++count) sessions.removeFirst();
    return true;
}

QString randomId()
{
    quint32 words[4];
    QRandomGenerator::system()->fillRange(words);
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(words), sizeof(words)).toHex());
}

} // namespace LogShip
