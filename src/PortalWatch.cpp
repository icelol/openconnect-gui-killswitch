// SPDX-License-Identifier: GPL-2.0-or-later
#include "PortalWatch.h"

#include "NetworkGuard.h"
#include "OfficeMode.h"

using Portal::Answer;
using Portal::Rounds;

PortalWatch::PortalWatch(NetworkGuard* guard, OfficeMode* office, QObject* parent)
    : QObject(parent), m_guard(guard), m_office(office)
{
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, &PortalWatch::due);
}

PortalWatch::Question PortalWatch::next(bool connected, bool connecting, bool busy)
{
    m_timer.stop();
    const auto& computer = m_office->environment();
    if (!computer.portal.ask) return {};
    Rounds::Here here;
    // The office, a VPN and a file that does not want it: nothing is known here.
    if (m_office->active() && m_office->portalCheck() && !connected) {
        using Office::Place;
        const auto& decision = m_office->decision();
        if (decision.place != Place::Office && decision.place != Place::Offline) here.network = decision.network;
        if (!connecting && here.network && decision.place == Place::Outside && m_guard->isArmed()) here.door = Rounds::Door::Closed;
        if (!connecting && here.network && decision.place == Place::Opened && decision.openReason == QLatin1String("portal"))
            here.door = Rounds::Door::Opened;
    }
    const auto now = m_office->running();
    const auto before = m_rounds.here().network;
    if (m_rounds.follow(here, now)) cancel();
    if (here.network != before) m_said.clear();
    const auto at = m_rounds.next();
    if (at < 0) return {};
    const auto link = m_office->wayOut();
    if (at > now || busy || link.name.isEmpty()) {
        if (computer.watch) m_timer.start(int(qBound<qint64>(500, at - now, Rounds::closedPauseMs)));
        return {};
    }
    Question question;
    question.number = m_rounds.ask(now);
    question.link = link.name;
    question.changesRules = here.door == Rounds::Door::Closed;
    m_cancel = std::make_shared<std::atomic<bool>>(false);
    if (question.changesRules)
        question.work = [guard = m_guard, link, computer = computer.portal, cancel = m_cancel] { return throughTheBlock(*guard, link, computer, cancel.get()); };
    else
        question.work = [link, computer = computer.portal, cancel = m_cancel] {
            Outcome outcome;
            const auto addresses = Portal::reachable(link, computer.names ? computer.names(Portal::systemPage().host) : QStringList());
            if (!addresses.isEmpty() && !*cancel) outcome.reply = computer.ask(link, addresses, cancel.get());
            return outcome;
        };
    return question;
}

void PortalWatch::giveWay()
{
    if (m_rounds.again(m_office->running())) cancel();
}

PortalWatch::Outcome PortalWatch::throughTheBlock(NetworkGuard& guard, const Office::Link& link, const Portal::Environment& computer,
    const std::atomic<bool>* cancelled)
{
    Outcome outcome;
    QStringList addresses;
    if (!guard.lookUp(Portal::systemPage().host, addresses, outcome.problem) || *cancelled) return outcome;
    // To the firewall these are servers the service may ask, as those of the office are.
    const auto before = guard.access();
    auto during = before;
    for (const auto& address : Portal::reachable(link, addresses))
        if (during.checks.size() < Office::Access::mostChecks) during.checks << Office::CheckServer{address, Portal::port};
    if (during == before) return outcome;
    if (guard.setAccess(during, outcome.refused)) outcome.reply = computer.ask(link, addresses, cancelled);
    guard.setAccess(before, outcome.problem);
    return outcome;
}

void PortalWatch::take(const Question& question, const Outcome& outcome)
{
    m_rounds.answered(question.number, outcome.reply.answer);
    QString said = QStringLiteral("no answer");
    if (outcome.reply.answer == Answer::Internet) said = QStringLiteral("the internet is there");
    if (outcome.reply.answer == Answer::Login)
        said = outcome.reply.host.isEmpty() ? QStringLiteral("a login page") : QStringLiteral("a login page, it leads to ") + outcome.reply.host;
    if (!outcome.refused.isEmpty()) said = QStringLiteral("not asked: ") + outcome.refused;
    if (said != m_said && !(m_cancel && *m_cancel)) {
        m_said = said;
        log(QStringLiteral("Login page of the network over %1: %2").arg(question.link, said));
    }
    if (!outcome.problem.isEmpty()) log(QStringLiteral("The way for the question about a login page may still be there: %1").arg(outcome.problem));
}

// The mode may be in another network already while the rounds are not.
QString PortalWatch::state() const
{
    return m_office->decision().network == m_rounds.here().network ? Portal::stateName(m_rounds.state()) : QString();
}

bool PortalWatch::news()
{
    const auto now = state();
    return std::exchange(m_told, now) != now;
}
