// SPDX-License-Identifier: GPL-2.0-or-later
#include "LogShipper.h"

#include "OfficeMode.h"
#include "ServiceFile.h"
#include "ServiceLog.h"
#include "SupportReport.h"

#include <QFile>
#include <QFutureWatcher>
#include <QUrl>
#include <QtConcurrent/QtConcurrentRun>
#ifndef Q_OS_WIN
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using LogShip::Outcome;

namespace {
constexpr qint64 hourMs = 3600 * 1000;
}

LogShipper::LogShipper(OfficeMode* office, const QString& stateFile, Environment environment, QObject* parent)
    : QObject(parent), m_office(office), m_file(stateFile), m_environment(std::move(environment))
{
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, &LogShipper::look);
    // The file of the administrator may name a server from now on, or none any more.
    if (m_office) connect(m_office, &OfficeMode::statusChanged, this, &LogShipper::look);
}

LogShipper::~LogShipper()
{
    if (m_cancel) m_cancel->store(true);
    m_task.waitForFinished();
}

Office::LogServer LogShipper::server() const { return m_office ? m_office->logServer() : Office::LogServer(); }

// Only when there is a server: without one nothing is read and nothing written.
void LogShipper::load()
{
    if (m_loaded) return;
    m_loaded = true;
    m_state = LogShip::State::parse(ServiceFile::read(m_file, LogShip::mostState).value_or(QByteArray()));
    // "Not sooner than ten minutes after the one before" holds for a service
    // that was started again as well.
    const auto ago = m_environment.now().toSecsSinceEpoch() - m_state.tried;
    if (m_state.tried > 0 && ago >= 0 && ago * 1000 < LogShip::pauseMs) m_plan.triedAt(m_environment.running() - ago * 1000);
}

void LogShipper::save()
{
    // Said once: the next time it is the same again.
    const bool unwritten = !ServiceFile::write(m_file, m_state.file());
    if (unwritten && !m_unwritten) log(QStringLiteral("Log upload: what was sent could not be written down; after a restart some lines may be sent twice"));
    m_unwritten = unwritten;
}

void LogShipper::sessionBegan(const QString& gateway)
{
    m_session.begin(gateway, m_environment.now());
    m_plan.disconnected();
}

void LogShipper::sessionEvent(const QJsonObject& event, const QString& login)
{
    const bool up = m_session.up, waiting = m_session.waiting;
    m_session.tell(event, login, m_environment.now());
    if (m_session.up == up && m_session.waiting == waiting) return;
    if (!m_session.up) m_plan.disconnected();
    else if (!up) m_plan.connected(m_environment.running());
    m_plan.waits(m_session.waiting);
    look();
}

void LogShipper::sessionEnded()
{
    if (!m_session.open) return;
    m_plan.disconnected();
    const auto record = m_session.record(m_environment.now());
    m_session = {};
    m_timer.stop();
    if (!server().wanted()) return;
    load();
    m_state.add(record);
    save();
}

QJsonObject LogShipper::status() const
{
    const auto server = this->server();
    if (!server.wanted()) return {};
    return {{"server", server.shown()}, {"last", double(m_state.sent)}, {"error", m_error}};
}

void LogShipper::look()
{
    m_timer.stop();
    const auto server = this->server();
    if (server.wanted()) load();
    else m_error.clear();
    if (const auto shown = server.url() + QLatin1Char(' ') + m_error + QLatin1Char(' ') + QString::number(m_state.sent); shown != m_shown) {
        m_shown = shown;
        emit statusChanged();
    }
    const auto next = server.wanted() ? m_plan.next() : -1;
    if (next < 0) return;
    const auto now = m_environment.running();
    if (next <= now) begin();
    else if (m_environment.timer) m_timer.start(int(qBound<qint64>(1000, next - now, hourMs)));
}

void LogShipper::begin()
{
    const auto server = this->server();
    const auto url = server.url();
    const auto wall = m_environment.now();
    m_state.serve(url);
    m_state.tried = wall.toSecsSinceEpoch();
    save();

    LogShip::Facts facts;
    facts.reason = m_plan.begin(m_environment.running());
    facts.id = LogShip::randomId();
    facts.installation = m_state.installation;
    facts.program = m_environment.program;
    facts.system = m_environment.platform;
    facts.computer = m_environment.computer;
    if (server.user) facts.user = m_session.user;
    facts.sent = wall;
    facts.vpn = m_session.vpn();
    facts.sessions = m_state.sessions;

    LogSend::Way way;
    way.server = server;
    for (const auto& own : {m_session.address, m_session.address6}) if (!own.isEmpty()) way.own << own;
    way.tunnel = m_session.tunnel;
    way.nameServers = m_session.nameServers;
    way.authorities = m_environment.authorities;

    // Sent before and not answered: the very same once more. Not to another
    // server, and not with a login the administrator has taken out since.
    const auto madeFor = url + (server.user ? QStringLiteral(" +") : QStringLiteral(" -"));
    auto again = std::exchange(m_again, {});
    if (m_againFor != madeFor) again = {};
    m_againFor.clear();
    // What of it is new is looked for in the worker: with a server that is away
    // these are hundreds of entries, at every attempt.
    const auto journal = m_office && again.empty() ? m_office->journal(2000, LogShip::mostJournal) : QJsonArray();
    // Without the login in "user" it does not go in the lines of the log either.
    QStringList hidden;
    if (!server.user && !m_session.user.isEmpty()) hidden << m_session.user;

    m_cancel = std::make_shared<std::atomic<bool>>(false);
    auto watcher = new QFutureWatcher<Result>(this);
    connect(watcher, &QFutureWatcher<Result>::finished, this, [this, watcher, madeFor] {
        const auto result = watcher->result();
        watcher->deleteLater();
        finished(result, madeFor);
    });
    const auto task = QtConcurrent::run([known = facts, journal, way, again, hidden, read = m_environment.log, send = m_environment.send,
                                            done = m_state.log, told = m_state.journal, limit = m_state.limit, cancel = m_cancel] {
        Result result;
        result.again = !again.empty();
        if (result.again) result.upload = again;
        else {
            SupportReport::Names names;
            names.vpnUsers = hidden;
            const auto log = read ? read(done, qMin(limit, LogShip::mostText)) : LogShip::Taken{{}, done.total, 0, done};
            auto facts = known;
            facts.journal = LogShip::newer(journal, told);
            result.upload = LogShip::compose(facts, log, limit, SupportReport::Cleaner(names));
        }
        if (!*cancel && send) result.reply = send(way, result.upload.packed, cancel.get());
        return result;
    });
    m_task = QFuture<void>(task);
    watcher->setFuture(task);
}

void LogShipper::finished(const Result& result, const QString& madeFor)
{
    const auto server = this->server();
    const auto& reply = result.reply;
    auto outcome = reply.status ? LogShip::outcome(reply.status) : Outcome::Later;
    // Too large and nothing left to leave out: then it is not taken at all.
    if (m_state.settle(result.upload, outcome) && outcome == Outcome::TooLarge) outcome = Outcome::Dropped;
    if (outcome == Outcome::Taken) m_state.sent = m_environment.now().toSecsSinceEpoch();
    // The server may have it and only its answer was lost. Once, not for ever.
    if (outcome == Outcome::Later && !result.again && !result.upload.empty()) { m_again = result.upload; m_againFor = madeFor; }
    save();
    // What was sent a second time is old by now: the lines since then follow soon.
    m_plan.end(m_environment.running(), outcome,
        result.again && outcome != Outcome::Later ? LogShip::pauseMs : qMax(1, server.wanted() ? server.everyHours : 2) * hourMs);

    const auto name = QUrl(madeFor.section(QLatin1Char(' '), 0, 0)).host();
    m_error = outcome == Outcome::Taken ? QString() : reply.status ? QStringLiteral("http-%1").arg(reply.status)
        : reply.problem.isEmpty() ? QStringLiteral("timeout") : reply.problem;
    QString said;
    switch (outcome) {
    case Outcome::Taken:
        // The same every two hours tells nothing: said after a start and after a failure.
        said = m_said.contains(QLatin1String(" has taken it")) ? m_said
            : QStringLiteral("Log upload: %1 has taken it, %2 KB").arg(name).arg((result.upload.packed.size() + 1023) / 1024);
        break;
    case Outcome::Later:
        said = QStringLiteral("Log upload: not sent to %1 (%2%3); it stays for the next time").arg(name, m_error,
            reply.detail.isEmpty() ? QString() : QStringLiteral(": ") + reply.detail.left(200));
        break;
    case Outcome::Dropped:
        said = QStringLiteral("Log upload: %1 answers %2 and does not take this part; the next one begins behind it").arg(name).arg(reply.status);
        break;
    case Outcome::TooLarge:
        said = QStringLiteral("Log upload: too large for %1; the next one is at most %2 KB").arg(name).arg(m_state.limit / 1024);
        break;
    }
    if (said != m_said) { m_said = said; log(said); }
    look();
}

std::optional<LogShip::Source> LogShipper::source(const QString& path)
{
    auto file = std::make_shared<QFile>(path);
#ifdef Q_OS_WIN
    if (!QFile::exists(path) || !WindowsSystemService::trustedFile(path) || !file->open(QIODevice::ReadOnly)) return {};
#else
    // Neither a link nor something that waits for a writer is opened.
    const int descriptor = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (descriptor < 0) return {};
    struct stat info{};
    if (::fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1 || info.st_uid != ::geteuid() || (info.st_mode & 0022)
        || !file->open(descriptor, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        if (!file->isOpen()) ::close(descriptor);
        return {};
    }
#endif
    LogShip::Source source;
    // What is written after this moment belongs to the next upload.
    source.size = file->size();
    source.read = [file](qint64 from, qint64 size) { return file->seek(from) ? file->read(size) : QByteArray(); };
    source.mark = LogShip::Source::markOf(source.read(0, qMin<qint64>(source.size, 512)));
    return source;
}

LogShip::Taken LogShipper::systemLog(const QStringList& files, const LogShip::Position& done, qsizetype most)
{
    LogShip::Taken taken;
    // The service begins a new file while it runs. Between the two readings
    // that would lose lines or bring them twice.
    ServiceLog::undisturbed([&] {
        QList<LogShip::Source> sources;
        for (const auto& path : files)
            if (const auto one = source(path)) sources << *one;
        taken = LogShip::take(sources, done, most);
    });
    return taken;
}
