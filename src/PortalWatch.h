// SPDX-License-Identifier: GPL-2.0-or-later
// Outside the office, with the block loaded and no VPN: has the question of
// PortalCheck asked and keeps what is known about the network.
//
// The block stays. For the seconds of one question it lets the service itself,
// nobody else, reach the addresses of the page on port 80; the name is
// resolved like that of the VPN gateway. Whatever goes wrong, these go again.
//
// Lives in the main thread of the service. The work runs in a worker thread;
// NetworkService starts it, because the firewall is changed by one at a time.
#pragma once

#include "PortalCheck.h"

#include <QObject>
#include <QTimer>
#include <memory>

class NetworkGuard;
class OfficeMode;

class PortalWatch : public QObject {
    Q_OBJECT
public:
    PortalWatch(NetworkGuard* guard, OfficeMode* office, QObject* parent = nullptr);
    ~PortalWatch() override { cancel(); }

    using Log = std::function<void(const QString&)>;
    void setLog(Log log) { m_log = std::move(log); }

    struct Outcome {
        Portal::Reply reply;
        QString refused; // the block did not let the question through
        QString problem; // the way for it may still be there
    };
    struct Question {
        std::function<Outcome()> work; // empty: nothing to ask now
        bool changesRules = false;     // meanwhile nobody else may touch the firewall
        quint32 number = 0;
        QString link;
    };
    // Comes with everything that changes in the service, and when it is time.
    // What does not fit any more is cancelled here. "busy": the firewall is
    // being changed; "connecting": a VPN is on its way.
    Question next(bool connected, bool connecting, bool busy);
    void take(const Question& question, const Outcome& outcome);
    void cancel() { if (m_cancel) m_cancel->store(true); }
    // Somebody has to change the firewall now: the question comes again after that.
    void giveWay();

    // The field "portal" of the status: "", "login" or "done".
    QString state() const;
    // state() is another one than at the last call.
    bool news();

    // The work under the block.
    static Outcome throughTheBlock(NetworkGuard& guard, const Office::Link& link, const Portal::Environment& computer,
        const std::atomic<bool>* cancelled);

signals:
    void due();

private:
    void log(const QString& text) const { if (m_log) m_log(text); }

    NetworkGuard* const m_guard;
    OfficeMode* const m_office;
    Log m_log;
    Portal::Rounds m_rounds;
    std::shared_ptr<std::atomic<bool>> m_cancel; // of the latest question
    QString m_told, m_said; // to news(), and to the log about this network
    QTimer m_timer;
};
