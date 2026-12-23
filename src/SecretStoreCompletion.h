// SPDX-License-Identifier: GPL-2.0-or-later
// The answer of one SecretStore read, for the platform backends.
//
// The system reports a confirmation on a thread of its own, and more than one
// path can end a read (the answer, a time limit, a failure half way, a Cancel
// in the interface). Whichever comes first wins; the callback then runs once,
// on the thread of the application object, and a password travels with nothing
// but Result::Ok.
#pragma once

#include "Lang.h"
#include "SecretStore.h"

#include <QCoreApplication>
#include <QMetaObject>
#include <QMutex>
#include <QMutexLocker>

#include <atomic>
#include <functional>
#include <memory>
#include <utility>
#include <vector>

namespace SecretStore {

// What the system prompt is given when the caller passed no reason.
inline QString reasonOrDefault(const QString& reason)
{
    const QString text = reason.trimmed();
    return text.isEmpty() ? Lang::t("use the saved VPN password", "использовать сохранённый пароль VPN") : text;
}

// The reason as a line that stands on its own. The interface passes a verb
// phrase ("connect to “Name”"), which is what macOS wants: it writes
// "<application> is trying to <reason>." itself. Windows Hello and the Windows
// password prompt show the text as it is, so there it is made a sentence.
inline QString promptSentence(const QString& reason)
{
    return Lang::t("Confirm that it is you to %1.", "Подтвердите, что это вы, чтобы %1.").arg(reasonOrDefault(reason));
}

namespace Internal {

// An answer can arrive from a system thread at the very moment the application
// object is being destroyed (the interface was told to quit with a prompt still
// open). Posting to it then would touch a dying object. The object says it is
// leaving through a post routine, which runs at the start of its destructor;
// an answer is posted only under this lock and only before that.
struct Delivery {
    QMutex lock;
    bool watching = false;
    bool closed = false;
};

inline Delivery& delivery()
{
    // Never destroyed: an answer may still come while the process is exiting.
    static Delivery* const state = new Delivery;
    return *state;
}

inline void closeDelivery()
{
    Delivery& state = delivery();
    QMutexLocker lock(&state.lock);
    state.closed = true;
    state.watching = false;
}

// Called where a read begins, on the thread of the application object.
inline void watchApplication()
{
    Delivery& state = delivery();
    QMutexLocker lock(&state.lock);
    if (state.watching || !QCoreApplication::instance()) return;
    state.watching = true;
    state.closed = false;
    qAddPostRoutine(closeDelivery);
}

} // namespace Internal

class Completion {
public:
    using Done = std::function<void(Result, QString password, QString detail)>;

    static std::shared_ptr<Completion> create(Done done)
    {
        Internal::watchApplication();
        return std::shared_ptr<Completion>(new Completion(std::move(done)));
    }

    bool finished() const { return m_finished.load(); }

    // Safe from any thread. Later calls are ignored.
    void finish(Result result, QString password = {}, QString detail = {})
    {
        // A password that is not delivered is overwritten, not just let go.
        if (m_finished.exchange(true)) {
            drop(password);
            return;
        }
        if (result != Result::Ok) drop(password);
        Done done = std::move(m_done);
        m_done = nullptr;
        // The prompt is over; what could take it off the screen is let go.
        takeDismiss();
        if (!done) return;
        Internal::Delivery& delivery = Internal::delivery();
        QMutexLocker lock(&delivery.lock);
        QCoreApplication* app = QCoreApplication::instance();
        // No application object: the process is leaving and nobody waits.
        if (!app || delivery.closed) return;
        QMetaObject::invokeMethod(app,
            [done = std::move(done), result, password = std::move(password), detail = std::move(detail)]() mutable {
                done(result, std::move(password), std::move(detail));
            },
            Qt::QueuedConnection);
    }

    // How to take the system prompt of this read off the screen. Used by
    // cancel() only, at most once; dropped unused when the read is answered.
    void setDismiss(std::function<void()> dismiss)
    {
        QMutexLocker lock(&m_lock);
        if (!m_finished.load()) m_dismiss = std::move(dismiss);
    }

    // The interface no longer wants the answer: the read ends as Denied and
    // its prompt is taken off the screen. Nothing happens to a read that has
    // been answered already.
    void cancel()
    {
        // Taken first: finish() lets it go.
        const std::function<void()> dismiss = takeDismiss();
        if (m_finished.load()) return;
        // Answered first, so that whatever the system reports about the
        // dismissed prompt comes second and is ignored.
        finish(Result::Denied, {}, QStringLiteral("cancelled"));
        if (dismiss) dismiss();
    }

private:
    explicit Completion(Done done) : m_done(std::move(done)) {}

    // Overwrites the characters when this is the only holder of them, which
    // is the case for a password moved in by a backend.
    static void drop(QString& password)
    {
        password.fill(QChar(0));
        password.clear();
    }

    std::function<void()> takeDismiss()
    {
        QMutexLocker lock(&m_lock);
        std::function<void()> dismiss = std::move(m_dismiss);
        m_dismiss = nullptr;
        return dismiss;
    }

    std::atomic<bool> m_finished { false };
    Done m_done;
    QMutex m_lock;
    std::function<void()> m_dismiss;
};

// The reads of one backend that may still be waiting for a person.
class PendingReads {
public:
    void add(const std::shared_ptr<Completion>& completion)
    {
        QMutexLocker lock(&m_lock);
        std::vector<std::weak_ptr<Completion>> waiting;
        for (const auto& held : m_reads) {
            const auto read = held.lock();
            if (read && !read->finished()) waiting.push_back(held);
        }
        waiting.push_back(completion);
        m_reads.swap(waiting);
    }

    void cancelAll()
    {
        std::vector<std::weak_ptr<Completion>> reads;
        {
            QMutexLocker lock(&m_lock);
            reads.swap(m_reads);
        }
        for (const auto& held : reads)
            if (const auto read = held.lock()) read->cancel();
    }

private:
    QMutex m_lock;
    std::vector<std::weak_ptr<Completion>> m_reads;
};

} // namespace SecretStore
