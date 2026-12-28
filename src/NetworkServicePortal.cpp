// SPDX-License-Identifier: GPL-2.0-or-later
// The part of NetworkService that has a foreign network asked for its login page.
#include "NetworkService.h"
#include "PortalWatch.h"

#include <QFutureWatcher>
#include <QtConcurrent/QtConcurrentRun>

void NetworkService::lookForLogin()
{
    // One that was cancelled may need a moment to end.
    const auto question = m_portal->next(m_vpnState == "connected", m_session || !m_pendingProfile.isEmpty(),
        m_busy || m_portalTask.isRunning());
    if (m_portal->news()) broadcast();
    if (!question.work) return;
    // As in officeQuestionsChanged(): nobody waits for this change, and what is
    // wanted meanwhile cancels the question and has its turn after it.
    if (question.changesRules) m_busy = m_quiet = true;
    auto watcher = new QFutureWatcher<PortalWatch::Outcome>(this);
    connect(watcher, &QFutureWatcher<PortalWatch::Outcome>::finished, this, [this, watcher, question, generation = m_generation] {
        const auto outcome = watcher->result();
        watcher->deleteLater();
        m_portal->take(question, outcome);
        if (question.changesRules) {
            m_busy = false;
            if (generation != m_generation) changeFirewall();
            else {
                // The whole block is loaded again, without the way for the question.
                if (!outcome.problem.isEmpty()) m_officeRetry.start(1000);
                if (!m_pendingProfile.isEmpty()) startVpn();
            }
        }
        lookForLogin(); // the next one
    });
    const auto task = QtConcurrent::run(question.work);
    m_portalTask = QFuture<void>(task);
    watcher->setFuture(task);
}
