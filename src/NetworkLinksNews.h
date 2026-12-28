// SPDX-License-Identifier: GPL-2.0-or-later
// Turns the news of the system into a signal. They come from threads of the
// system, many for one change, and the last one possibly after the object that
// wanted them is gone.
#pragma once

#include <QHash>
#include <QMutex>
#include <QTimer>
#include <functional>
#include <memory>

class NetworkNews {
public:
    // "tell" is called in the thread of "owner", which has to live longer.
    NetworkNews(QObject* owner, std::function<void()> tell)
        : m_tell(std::move(tell)), m_timer(new QTimer(owner))
    {
        m_timer->setSingleShot(true);
        m_timer->setInterval(gatherMs);
        QObject::connect(m_timer.get(), &QTimer::timeout, m_timer.get(), [this] {
            {
                // Before telling, not after: what changes from now on is told again.
                QMutexLocker lock(&all().mutex);
                m_rung = false;
            }
            // The one who is told may well destroy this object.
            const auto tell = m_tell;
            tell();
        });
        QMutexLocker lock(&all().mutex);
        m_number = ++all().last;
        all().waiting.insert(m_number, this);
    }
    ~NetworkNews()
    {
        QMutexLocker lock(&all().mutex);
        all().waiting.remove(m_number);
    }
    NetworkNews(const NetworkNews&) = delete;
    NetworkNews& operator=(const NetworkNews&) = delete;

    // What a callback of the system gets: a number and not an address, so that
    // a late one finds nobody instead of memory that is used for something else.
    void* context() const { return reinterpret_cast<void*>(m_number); }

    // From any thread and at any time. The first of several changes starts the
    // clock; a stream of them does not put the signal off.
    static void ring(void* context)
    {
        QMutexLocker lock(&all().mutex);
        const auto news = all().waiting.value(reinterpret_cast<quintptr>(context));
        if (!news || news->m_rung) return;
        news->m_rung = true;
        QMetaObject::invokeMethod(news->m_timer.get(), qOverload<>(&QTimer::start), Qt::QueuedConnection);
    }

private:
    static constexpr int gatherMs = 50;
    struct All {
        QMutex mutex;
        QHash<quintptr, NetworkNews*> waiting;
        quintptr last = 0;
    };
    // Never destroyed: a callback may come while the program ends.
    static All& all() { static auto* const one = new All; return *one; }

    const std::function<void()> m_tell;
    const std::unique_ptr<QTimer> m_timer; // a child of the owner, so it moves to another thread with it
    quintptr m_number = 0;
    bool m_rung = false;
};
