// SPDX-License-Identifier: GPL-2.0-or-later
#include "OfficeMode.h"
#include "ServiceFile.h"

#include "Digest.h"

#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QJsonDocument>
#include <QRandomGenerator>
#include <QtConcurrent>
#include <utility>

using Office::Answer;
using Office::Method;
using Office::Moment;
using Office::Place;

namespace {

constexpr qint64 policyEveryMs = 60 * 1000;
// The system tells about changes by itself. Looking from time to time is the
// net below that, and the only way where the news do not work.
constexpr qint64 lookEveryMs = 10 * 1000;
constexpr qint64 lookWithoutNewsMs = 2 * 1000;
// A tick that comes this much too late: the computer slept.
constexpr qint64 sleptMs = 20 * 1000;
constexpr qint64 journalLimit = 512 * 1024; // then the file before it is replaced
constexpr qint64 suspendSeconds = 24 * 3600;

const QString notSetUp = QStringLiteral("The office is not set up on this computer");
const QString managed = QStringLiteral("This setting is managed by the administrator");
const QString notSaved = QStringLiteral("The office settings could not be saved");

} // namespace

OfficeMode::OfficeMode(const QString& policyFile, const QString& directory, Environment environment, QObject* parent)
    : QObject(parent), m_policyFile(policyFile), m_directory(directory), m_environment(std::move(environment))
{
    // A quick reading never waits for a patient one.
    m_reader.setMaxThreadCount(2);
    m_checkers.setMaxThreadCount(4);
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, &OfficeMode::tick);
}

OfficeMode::~OfficeMode()
{
    m_news.reset();
    for (const auto& cancel : std::as_const(m_cancel)) cancel->store(true);
    m_reader.waitForDone();
    m_checkers.waitForDone();
}

// --- What is kept ------------------------------------------------------------

void OfficeMode::readState()
{
    const auto moment = now();
    QJsonObject state;
    if (const auto text = ServiceFile::read(file("office-state.json"), 512 * 1024))
        state = QJsonDocument::fromJson(*text).object();
    if (state.value("schema").toInt() != 1) state = {};
    m_outside = state.value("outside").toBool();
    m_byPolicy = state.value("byPolicy").toBool();
    m_observe = state.value("observe").toBool();
    m_confirmed = state.value("confirmed").toBool();
    m_logic.setMethod(Office::methodFromName(state.value("method").toString()).value_or(Method::Exception));
    m_gateway = state.value("gateway").toString();
    m_lastOffice = qint64(state.value("lastOffice").toDouble());
    m_wouldClose = state.value("wouldClose").toInt();
    m_wishes = QByteArray::fromHex(state.value("wishes").toString().toLatin1());
    m_alwaysDue = state.value("alwaysDue").toBool();
    m_salt = QByteArray::fromHex(state.value("salt").toString().toLatin1());
    if (m_salt.size() != 16) {
        m_salt.resize(16);
        for (auto& byte : m_salt) byte = char(QRandomGenerator::system()->bounded(256));
    }
    m_name.clear();
    m_provenText = state.value("provenPolicy").toString().toUtf8();
    // The policy of the last run counts until its file was read: a file that is
    // damaged or gone must neither open nor close anything.
    Office::Policy policy; QString ignored;
    const auto text = state.value("policy").toString().toUtf8();
    if (!text.isEmpty() && Office::Policy::parse(text, policy, ignored)) takePolicy(policy, text);
    // A locked file wants the mode. Where the mode was left all the same, the
    // lock had ended with its file: only a file that can be read brings it
    // back, or nobody could turn the mode on again.
    if (m_policy.locked && !asWished()) m_fileMissing = true;
    m_logic.load(state.value("logic").toObject(), m_environment.boot, moment);
    m_saved = state;
}

Office::Access OfficeMode::savedAccess(const QString& directory, Environment environment)
{
    OfficeMode mode({}, directory, std::move(environment));
    mode.readState();
    return mode.savedAccess();
}

void OfficeMode::load()
{
    const auto moment = now();
    m_run = QString::number(moment.wall, 36);
    readState();
    readPolicy();

    // Written by the recovery script while the service was stopped.
    const auto note = file("office-suspended");
    if (const auto until = ServiceFile::read(note, 64)) {
        const auto deadline = until->trimmed().toLongLong();
        if (chosen() && deadline > moment.wall) {
            m_logic.openEverywhere(deadline, QStringLiteral("support"), moment);
            log(QStringLiteral("Office mode: suspended by the recovery command until %1")
                .arg(QDateTime::fromSecsSinceEpoch(deadline).toString(Qt::ISODate)));
        }
        QFile::remove(note);
    }
    m_decision = m_logic.decide(moment);
    m_target = {m_decision.block, m_decision.access};
    save();
}

bool OfficeMode::save()
{
    // Nothing is left behind on a computer that never had the mode.
    if (!available() && m_saved.isEmpty()) return true;
    QJsonObject state{{"schema", 1}, {"outside", m_outside}, {"byPolicy", m_byPolicy}, {"observe", m_observe},
        {"confirmed", m_confirmed}, {"method", Office::methodName(m_logic.method())}, {"gateway", m_gateway},
        {"lastOffice", double(m_lastOffice)}, {"wouldClose", m_wouldClose}, {"wishes", QString::fromLatin1(m_wishes.toHex())}, {"alwaysDue", m_alwaysDue},
        {"salt", QString::fromLatin1(m_salt.toHex())}, {"policy", QString::fromUtf8(m_policyText)},
        {"provenPolicy", QString::fromUtf8(m_provenText)}, {"logic", m_logic.save()}};
    if (state == m_saved) return true;
    if (!ServiceFile::write(file("office-state.json"), QJsonDocument(state).toJson(QJsonDocument::Compact))) {
        log(QStringLiteral("Office mode: the state could not be written"));
        return false;
    }
    m_saved = state;
    return true;
}

Office::Access OfficeMode::savedAccess() const
{
    return active() && m_logic.method() == Method::Exception ? m_logic.savedAccess() : questions();
}

Office::Access OfficeMode::questions() const
{
    Office::Access access;
    if (on() && !active()) access.checks = m_logic.savedAccess().checks;
    return access;
}

// --- The administrator's file ------------------------------------------------

void OfficeMode::readPolicy()
{
    m_policyRead = now().running;
    const QFileInfo info(m_policyFile);
    if (!info.exists() && !info.isSymLink()) {
        m_fileMissing = true;
        if (on()) {
            // Not a way out of the mode by accident; whoever took the file away on
            // purpose can leave the mode in the window ("locked" ends with the file).
            const auto error = QStringLiteral("office.json is missing; the settings read last stay in force");
            if (m_policyError != error) { m_policyError = error; log("Office mode: " + error); write({{"event", "policy"}, {"error", error}}); }
        } else {
            m_policy = {}; m_policyText.clear(); m_policyError.clear(); m_alwaysDue = false;
        }
        return;
    }
    // Every minute, and nearly always the same: see Policy::read().
    auto policy = m_policy; auto contents = m_policyText; QString error;
    if (Office::Policy::read(m_policyFile, policy, contents, error)) {
        // Only now: a lock that ended with its file is not brought back by one
        // that cannot be read, or nobody could turn the mode on again.
        m_fileMissing = false;
        m_policyError.clear();
        takePolicy(policy, contents);
        // While the file was away the person could choose something else. With
        // the same file back nobody else could turn the mode on again.
        if (m_policy.locked && !asWished()) applyWishes();
        return;
    }
    if (m_policyError == error) return;
    m_policyError = error;
    log(QStringLiteral("Office mode: office.json was refused: %1").arg(error));
    write({{"event", "policy"}, {"error", error}});
}

void OfficeMode::takePolicy(const Office::Policy& policy, const QByteArray& contents)
{
    if (contents == m_policyText && m_policy.valid()) return;
    m_policy = policy;
    m_policyText = contents;
    takeServers();
    m_logic.askAgain(now());
    if (m_wishes == m_policy.digest) return; // the same file as in the last run
    log(QStringLiteral("Office mode: office.json version %1, %2 server(s) to ask").arg(m_policy.version).arg(m_policy.servers.size()));
    write({{"event", "policy"}, {"version", m_policy.version}});
    applyWishes();
}

// Until the new file has recognised an office once, the one that did is asked
// as well: a typing error in it must not close every laptop.
void OfficeMode::takeServers()
{
    m_older.reset();
    if (!m_provenText.isEmpty() && m_provenText != m_policyText) {
        Office::Policy older; QString ignored;
        if (Office::Policy::parse(m_provenText, older, ignored)) m_older = Servers{older.servers, older.proofs};
    }
    auto checks = m_policy.servers;
    if (m_older) for (const auto& server : m_older->servers) if (!checks.contains(server)) checks << server;
    m_logic.setPolicy(m_policy.networks, m_policy.rememberDays, checks);
}

// What the administrator wants on this computer, once for every new file.
void OfficeMode::applyWishes()
{
    m_wishes = m_policy.digest;
    m_alwaysDue = false;
    if (m_policy.method) m_logic.setMethod(*m_policy.method);
    if (m_policy.observe) m_observe = *m_policy.observe;
    if (!m_policy.mode) return;
    const bool wasOutside = m_outside, wasActive = active();
    // "observe" is the trial before the mode: it closes nothing.
    const bool outside = *m_policy.mode == QLatin1String("outside") && !m_policy.observe.value_or(false);
    if (outside) m_observe = false;
    if (outside && !m_outside) { m_outside = true; m_byPolicy = true; }
    if (!outside) { m_outside = false; m_byPolicy = false; }
    if (outside != wasOutside)
        write({{"event", "mode"}, {"mode", *m_policy.mode}, {"method", Office::methodName(m_logic.method())},
            {"observe", m_observe}, {"by", "administrator"}});
    // The older switch gets a definite position where a mode that was in force
    // is left; apart from that only "always" is carried out: a file must not
    // quietly take the block away from somebody who chose it.
    if (*m_policy.mode == QLatin1String("always")) wantSwitch(true);
    else if (!outside && wasActive) wantSwitch(false);
}

// Of a locked file, which always wants "outside", or the trial before it.
bool OfficeMode::asWished() const
{
    const bool trial = m_policy.observe.value_or(false);
    return m_outside == !trial && m_observe == trial && m_policy.method.value_or(m_logic.method()) == m_logic.method();
}

void OfficeMode::wantSwitch(bool always)
{
    // Without a network the block may have no way to the VPN yet, and is then
    // not loaded. The file is read only once, so the wish is kept until it is.
    m_alwaysDue = always;
    // An installer replaces the file while the service is stopped: it is then
    // read by load(), before anybody listens.
    if (m_started) emit switchWanted(always); else m_switchWanted = always;
}

// --- Commands ------------------------------------------------------------------

bool OfficeMode::choose(std::optional<bool> outside, std::optional<Method> method, std::optional<bool> observe, QString& error)
{
    error.clear();
    const bool changes = (outside && *outside != m_outside)
        || (method && *method != m_logic.method()) || (observe && *observe != m_observe);
    if (!available()) {
        if (outside.value_or(false) || observe.value_or(false) || method) { error = notSetUp; return false; }
        if (m_outside || m_observe) { m_outside = m_observe = m_byPolicy = false; save(); }
        return true;
    }
    if (locked() && changes) { error = managed; return false; }
    const auto before = std::tuple(m_outside, m_observe, m_byPolicy, m_logic.method());
    if (observe) m_observe = *observe;
    if (method) m_logic.setMethod(*method);
    // A person who chooses the mode does not wait for the first proof.
    if (outside && !locked()) { m_outside = *outside; m_byPolicy = false; }
    if (m_outside) m_observe = false; // the mode writes down more than the trial does
    if (!save()) {
        std::tie(m_outside, m_observe, m_byPolicy, std::ignore) = before;
        m_logic.setMethod(std::get<3>(before));
        error = notSaved;
        return false;
    }
    // Choosing the mode again also ends what was opened for support.
    if (outside && m_logic.closeByHand()) { m_openedNow = false; write({{"event", "closed"}, {"by", "mode"}}); }
    if (changes || m_byPolicy != std::get<2>(before)) {
        log(QStringLiteral("Office mode: chosen=%1 method=%2 observe=%3").arg(m_outside).arg(Office::methodName(m_logic.method())).arg(m_observe));
        write({{"event", "mode"}, {"mode", m_outside ? "outside" : "other"}, {"method", Office::methodName(m_logic.method())},
            {"observe", m_observe}, {"by", "person"}});
    }
    watch();
    evaluate();
    return true;
}

bool OfficeMode::openByHand(int minutes, const QString& reason, QString& error)
{
    error.clear();
    if (!active()) { error = QStringLiteral("Opening by hand is available only in the mode \"outside the office\""); return false; }
    if (!m_logic.openByHand(minutes, reason, now())) { error = QStringLiteral("There is no network connection to open"); return false; }
    log(QStringLiteral("Office mode: opened by hand for %1 min, reason=%2").arg(minutes).arg(reason));
    write({{"event", "opened"}, {"minutes", minutes}, {"reason", reason}});
    evaluate();
    return true;
}

bool OfficeMode::closeByHand()
{
    if (!m_logic.closeByHand()) return false;
    m_openedNow = false;
    log("Office mode: closed by hand");
    write({{"event", "closed"}, {"by", "hand"}});
    evaluate();
    return true;
}

void OfficeMode::suspend()
{
    const auto moment = now();
    m_logic.openEverywhere(moment.wall + suspendSeconds, QStringLiteral("support"), moment);
    log("Office mode: suspended for 24 hours by an OFF command");
    write({{"event", "opened"}, {"minutes", int(suspendSeconds / 60)}, {"reason", "support"}});
    evaluate();
}

bool OfficeMode::confirmed() const
{
    return on() && m_decision.place == Place::Office && !m_decision.fromMemory;
}

bool OfficeMode::proven() const
{
    return on() && m_logic.proven(wayOut().id);
}

bool OfficeMode::officeBeside() const
{
    return m_decision.why == Office::Why::OtherConnection || m_decision.why == Office::Why::SecondConnection;
}

QString OfficeMode::network() const
{
    const auto link = wayOut();
    return link.hardware.isEmpty() || Office::Logic::sharedHardware(link.hardware) ? QString() : networkName(link);
}

Office::Link OfficeMode::wayOut() const
{
    for (const auto& link : m_present) if (link.primary) return link;
    return {};
}

void OfficeMode::setTunnel(const QString& name)
{
    if (m_tunnel == name) return;
    m_tunnel = name;
    lookAgain();
}

void OfficeMode::vpnLost()
{
    if (!on()) return;
    m_logic.askAgain(now(), true);
    ask();
}

bool OfficeMode::changeable() const
{
    const auto link = wayOut();
    return m_logic.changeable(link.router, link.hardware);
}

void OfficeMode::vpnConnected()
{
    if (!chosen() && !observing()) return;
    if (m_outsideSince) {
        write({{"event", "vpn"}, {"seconds", double((now().running - m_outsideSince) / 1000)}});
        m_outsideSince = 0;
    }
    if (!m_logic.closeByHand(false)) return;
    m_openedNow = false;
    write({{"event", "closed"}, {"by", "vpn"}});
    evaluate();
}

void OfficeMode::setGateway(const QString& gateway)
{
    if (gateway.isEmpty() || gateway == m_gateway) return;
    m_gateway = gateway;
    save();
}

void OfficeMode::switchSettled()
{
    if (!std::exchange(m_alwaysDue, false)) return;
    save();
}

void OfficeMode::firewallFailed(const QString& error)
{
    write({{"event", "error"}, {"text", error.left(500)}});
}

// --- Watching --------------------------------------------------------------------

void OfficeMode::start()
{
    if (m_started) return;
    m_started = true;
    if (available()) write({{"event", "start"}});
    if (m_alwaysDue) m_switchWanted = true;
    if (m_switchWanted) emit switchWanted(*std::exchange(m_switchWanted, {}));
    watch();
    evaluate();
}

void OfficeMode::watch()
{
    if (!m_started) return;
    if (!on()) {
        m_news.reset();
        for (const auto& cancel : std::as_const(m_cancel)) cancel->store(true);
        m_cancel.clear();
        // Begun again later it must not go on with what was seen today.
        m_present.clear(); m_seen = false; m_network = 0;
        m_logic.setLinks({}, now());
        return;
    }
    if (!m_news && m_environment.watch) {
        QString error;
        m_news = m_environment.watch([this] { lookAgain(); }, error);
        if (!m_news) log(QStringLiteral("Office mode: no news about the network, looking every %1 s: %2").arg(lookWithoutNewsMs / 1000).arg(error));
    }
    lookAgain();
}

void OfficeMode::lookAgain() { read(false); }

void OfficeMode::read(bool patient)
{
    if (!m_started || !on()) return;
    m_lastRead = now().running; // one that has to wait counts as well, or the timer would not rest until its turn
    if (!patient) {
        if (m_reading) { m_readAgain = true; return; }
        m_reading = true;
    } else {
        // One at a time: the other thread belongs to the quick ones.
        if (m_searching) { m_searchAgain = true; return; }
        m_searching = true;
    }
    const auto number = ++m_readings;
    auto watcher = new QFutureWatcher<QList<Office::Link>>(this);
    connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, number, patient] {
        const auto links = watcher->result();
        watcher->deleteLater();
        (patient ? m_searching : m_reading) = false;
        // A patient reading may be overtaken by a quick one that saw more.
        if (on() && number > m_newest) {
            m_newest = number;
            m_present = links; m_seen = true;
            m_logic.setLinks(links, now());
            evaluate();
            ask();
            bool unknown = false;
            for (const auto& link : links) unknown |= link.kind == Office::Link::Kind::Uplink && link.hardware.isEmpty();
            if (unknown && !patient) read(true);
        }
        if (auto& again = patient ? m_searchAgain : m_readAgain) { again = false; read(patient); }
    });
    watcher->setFuture(QtConcurrent::run(&m_reader, [links = m_environment.links, tunnel = m_tunnel, patient] { return links(tunnel, patient); }));
}

void OfficeMode::ask()
{
    if (!m_started || !on()) return;
    for (const auto& question : m_logic.questions(now())) {
        auto& cancel = m_cancel[question.link.id];
        if (cancel) cancel->store(true);
        cancel = std::make_shared<std::atomic<bool>>(false);
        auto watcher = new QFutureWatcher<Answered>(this);
        connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, question, asked = m_policyText] {
            const auto answer = watcher->result();
            watcher->deleteLater();
            answered(question, answer, asked);
        });
        const Servers present{m_policy.servers, m_policy.proofs};
        watcher->setFuture(QtConcurrent::run(&m_checkers, [check = m_environment.check, link = question.link, present, older = m_older, cancel] {
            Answered answer;
            answer.result = check(link, present.servers, present.proofs, cancel.get());
            if (answer.result.answer != Answer::Office && older && !*cancel) {
                const auto other = check(link, older->servers, older->proofs, cancel.get());
                if (other.answer == Answer::Office) answer = {other, true};
            }
            return answer;
        }));
    }
    schedule();
}

void OfficeMode::answered(const Office::Logic::Question& question, const Answered& answer, const QByteArray& asked)
{
    if (!on()) return;
    const auto moment = now();
    const bool before = m_logic.proven(question.link.id);
    if (!m_logic.setAnswer(question.link.id, question.network, answer.result.answer, moment)) return;
    const auto server = answer.result.server.address + QLatin1Char(':') + QString::number(answer.result.server.port);
    if (answer.result.answer == Answer::Office) {
        // For people, who read it in days: no news every minute.
        if (!before || moment.wall < m_lastOffice || moment.wall - m_lastOffice >= 600) m_lastOffice = moment.wall;
        if (!before) {
            log(QStringLiteral("Office mode: %1 is in the office, server %2 answered in %3 ms%4")
                .arg(question.link.name, server).arg(answer.result.elapsedMs).arg(answer.older ? " (the office.json before)" : ""));
            write({{"event", "proof"}, {"server", server}, {"ms", answer.result.elapsedMs}, {"link", question.link.name},
                {"network", networkName(question.link)}});
        }
        // Another file may have been read since the servers were asked.
        if (!answer.older && m_provenText != asked) {
            m_provenText = asked;
            takeServers();
        }
        if (!m_confirmed) {
            m_confirmed = true;
            log("Office mode: the office was recognised on this computer for the first time");
        }
        m_answer.clear();
    } else {
        // Every round says the same again.
        const auto text = QStringLiteral("Office mode: %1: server %2: %3%4").arg(question.link.name, server,
            answer.result.answer == Answer::OtherKey ? "another key: " : answer.result.answer == Answer::OtherPath ? "another way: "
                : answer.result.reached ? "" : "no answer: ", answer.result.detail.left(200));
        if (text != m_answer) log(text);
        m_answer = text;
    }
    evaluate();
}

// --- Deciding -------------------------------------------------------------------------

void OfficeMode::evaluate()
{
    const auto moment = now();
    m_decision = m_logic.decide(moment);
    const Target next{m_decision.block, m_decision.access};
    const bool isActive = active();
    const bool changed = isActive != m_wasActive || (isActive && next != m_target);
    m_target = next;
    m_wasActive = isActive;
    const auto asked = std::exchange(m_questions, questions());
    if (m_decision.place != Place::Checking) m_checkingSince = 0;
    else if (!m_checkingSince) m_checkingSince = moment.running;
    writePlace();
    save();
    if (!m_started) return;
    if (changed) emit targetChanged();
    else if (m_questions != asked) emit questionsChanged();
    if (on() && m_decision.network && m_decision.network != m_network) {
        const bool first = !m_network; // where the watching began is no change
        m_network = m_decision.network;
        if (!first) emit networkChanged();
    }
    auto shown = status();
    shown.remove("checkingMs");
    if (shown != m_shown) { m_shown = shown; emit statusChanged(); }
    schedule();
}

void OfficeMode::writePlace()
{
    if (!on() || !m_seen) return;
    if (m_openedNow && !m_logic.openedByHand()) write({{"event", "closed"}, {"by", "time"}});
    m_openedNow = m_logic.openedByHand();
    // "Checking" lasts seconds and ends with one of the others.
    if (m_decision.place == Place::Checking) return;
    if (m_decision.place == m_written.place && m_decision.why == m_written.why && m_decision.link == m_written.link
        && m_decision.network == m_written.network && m_decision.arrival == m_written.arrival) return;
    const bool arrived = m_decision.place == Place::Outside && m_decision.arrival != m_written.arrival;
    m_written = m_decision;
    if (arrived) m_outsideSince = now().running;
    else if (m_decision.place != Place::Outside) m_outsideSince = 0;
    if (arrived && observing()) ++m_wouldClose;
    QString network;
    for (const auto& link : std::as_const(m_present)) if (link.name == m_decision.link) network = networkName(link);
    log(QStringLiteral("Office mode: place=%1 why=%2 link=%3 network=%4 block=%5%6%7").arg(Office::placeName(m_decision.place),
        Office::whyName(m_decision.why), m_decision.link, network).arg(m_decision.block)
        .arg(m_decision.fromMemory ? " (known from before)" : "", observing() ? " (only observing)" : waiting() ? " (waiting for the first proof)" : ""));
    write({{"event", "place"}, {"place", Office::placeName(m_decision.place)}, {"why", Office::whyName(m_decision.why)},
        {"link", m_decision.link}, {"network", network}, {"block", m_decision.block}, {"observe", !active()},
        {"fromMemory", m_decision.fromMemory}});
}

void OfficeMode::tick()
{
    const auto moment = now();
    if (m_expected && moment.running - m_expected > sleptMs) m_logic.askAgain(moment); // awake again, perhaps elsewhere
    const bool wasOn = on();
    if (moment.running - m_policyRead >= policyEveryMs) {
        const bool due = m_alwaysDue;
        readPolicy();
        if (due && m_alwaysDue) emit switchWanted(true);
    }
    if (on() != wasOn) watch();
    if (on() && moment.running - m_lastRead >= (m_news ? lookEveryMs : lookWithoutNewsMs)) lookAgain();
    evaluate();
    ask();
    schedule();
}

void OfficeMode::schedule()
{
    if (!m_started || !m_environment.watch) return;
    const auto moment = now();
    auto next = m_policyRead + policyEveryMs;
    if (on()) next = std::min({next, m_lastRead + (m_news ? lookEveryMs : lookWithoutNewsMs), m_logic.nextMoment(moment)});
    const auto pause = std::clamp<qint64>(next - moment.running, 10, policyEveryMs);
    m_expected = moment.running + pause;
    m_timer.start(int(pause));
}

// --- Telling ------------------------------------------------------------------------------

QString OfficeMode::place() const
{
    if (!on()) return {};
    return Office::placeName(m_seen || m_decision.place == Place::Opened ? m_decision.place : Place::Checking);
}

QJsonObject OfficeMode::status() const
{
    if (!available() && m_policyError.isEmpty()) return {};
    const auto where = place();
    const bool outside = where == Office::placeName(Place::Outside), opened = where == Office::placeName(Place::Opened);
    return {{"available", available()}, {"mode", chosen() ? "outside" : ""}, {"method", Office::methodName(m_logic.method())},
        {"observe", observing()}, {"locked", locked()}, {"waiting", waiting()},
        {"place", where}, {"why", outside ? Office::whyName(m_decision.why) : QString()}, {"link", on() ? m_decision.link : QString()},
        {"closedLinks", QJsonArray::fromStringList(on() ? m_decision.closedLinks : QStringList())},
        {"fromMemory", on() && m_decision.fromMemory},
        {"arrival", outside ? m_run + QLatin1Char('-') + QString::number(m_decision.arrival) : QString()},
        {"until", opened ? double(m_decision.openUntil) : 0}, {"openReason", opened ? m_decision.openReason : QString()},
        {"checkingMs", m_checkingSince ? double(now().running - m_checkingSince) : 0},
        {"lastOffice", double(m_lastOffice)}, {"wouldClose", m_wouldClose},
        {"policyVersion", m_policy.version}, {"policyError", m_policyError}};
}

QString OfficeMode::networkName(const Office::Link& link) const
{
    // Enough to tell networks apart in the journal, and no address in it.
    const auto network = link.router.toUtf8() + '|' + link.hardware.toUtf8();
    if (m_name.isEmpty() || network != m_named) {
        m_named = network;
        m_name = QString::fromLatin1(Digest::sha256(m_salt + network).toHex().left(8));
    }
    return m_name;
}

void OfficeMode::write(QJsonObject entry) const
{
    entry.insert("t", double(now().wall));
    const auto path = file("office-journal.jsonl");
    const QFileInfo info(path);
    if (info.size() > journalLimit) {
        const auto older = file("office-journal.1.jsonl");
        QFile::remove(older);
        QFile::rename(path, older);
    }
    QFile journal(path);
    // Where the file before cannot give way, because somebody holds one of the
    // two or a name is taken, this one must not grow for ever.
    const auto how = QFileInfo(path).size() > 8 * journalLimit ? QIODevice::Truncate : QIODevice::Append;
    if (info.isSymLink() || !journal.open(QIODevice::WriteOnly | how)) return;
    journal.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    journal.write(QJsonDocument(entry).toJson(QJsonDocument::Compact) + '\n');
}

QJsonArray OfficeMode::journal(int limit, qsizetype bytes) const
{
    QList<QByteArray> lines;
    for (const auto name : {"office-journal.1.jsonl", "office-journal.jsonl"})
        if (const auto text = ServiceFile::read(file(name), 2 * journalLimit)) lines << text->split('\n');
    QJsonArray entries;
    lines.removeAll(QByteArray());
    auto first = lines.size();
    for (; first > 0 && lines.size() - first < limit; --first)
        if ((bytes -= lines.at(first - 1).size() + 1) < 0) break;
    for (auto line = first; line < lines.size(); ++line) {
        const auto entry = QJsonDocument::fromJson(lines.at(line)).object();
        if (!entry.isEmpty()) entries.append(entry);
    }
    return entries;
}
