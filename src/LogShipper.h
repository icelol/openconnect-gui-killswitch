// SPDX-License-Identifier: GPL-2.0-or-later
// The log of the service goes to a server of the company: office.json says
// where to ("logs"), and without that nothing is sent and nothing is kept.
// Through the VPN only, a minute after it is connected and then every few
// hours. What is decided is in LogShip, the way to the server in LogSend.
//
// Lives in the main thread of the service. One upload runs in a worker thread
// for 30 s at most; the service never waits for it.
#pragma once

#include "LogSend.h"
#include "LogShip.h"

#include <QFuture>
#include <QJsonObject>
#include <QObject>
#include <QStringList>
#include <QTimer>
#include <atomic>
#include <functional>
#include <memory>

class OfficeMode;

class LogShipper : public QObject {
    Q_OBJECT
public:
    // Everything that depends on the computer; tests bring their own.
    struct Environment {
        std::function<qint64()> running; // milliseconds that only run forward
        std::function<QDateTime()> now;
        // Both run in the worker thread. The lines of the log since a position:
        std::function<LogShip::Taken(const LogShip::Position& done, qsizetype most)> log;
        std::function<LogSend::Reply(const LogSend::Way&, const QByteArray& packed, const std::atomic<bool>* cancelled)> send;
        QString program, platform, computer, authorities; // "platform": the system and its version
        bool timer = true; // false (tests): nothing happens by itself, look() is called
        static Environment system();
    };

    // "office" has the file of the administrator and the journal; without it
    // nothing is ever sent. "stateFile" lies where only the service writes.
    LogShipper(OfficeMode* office, const QString& stateFile, Environment environment = Environment::system(), QObject* parent = nullptr);
    ~LogShipper() override;

    using Log = std::function<void(const QString&)>;
    void setLog(Log log) { m_log = std::move(log); }

    // What the service tells about a Connect: it begins, what its session
    // says, it is over. "login": the VPN login the server has let in.
    void sessionBegan(const QString& gateway);
    void sessionEvent(const QJsonObject& event, const QString& login);
    void sessionEnded();

    // The part "logs" of the service status: {"server", "last", "error"}.
    // Empty: nothing is sent from this computer.
    QJsonObject status() const;

    // The files of the log on this system as LogShip::take() wants them, and
    // one of them. Only a plain file that nobody but the service or an
    // administrator can change is read.
    static LogShip::Taken systemLog(const QStringList& files, const LogShip::Position& done, qsizetype most);
    static std::optional<LogShip::Source> source(const QString& path);

public slots:
    // Is an upload due? Begins it, or sets the timer for it.
    void look();

signals:
    void statusChanged();

private:
    friend class LogShipTest;
    friend class OfficeServiceTest;
    struct Result {
        LogShip::Upload upload;
        LogSend::Reply reply;
        bool again = false; // the same bytes as the time before
    };

    Office::LogServer server() const;
    void load();
    void save();
    void begin();
    void finished(const Result& result, const QString& madeFor);
    void log(const QString& text) const { if (m_log) m_log(text); }

    OfficeMode* const m_office;
    const QString m_file;
    const Environment m_environment;
    Log m_log;
    LogShip::State m_state;
    LogShip::Plan m_plan;
    LogShip::Session m_session;
    // Sent and not answered: the same bytes once more, so that the server
    // can tell the second from a new one.
    LogShip::Upload m_again;
    QString m_againFor; // the server it was made for, and whether with the login
    QString m_error, m_shown, m_said;
    bool m_loaded = false, m_unwritten = false;
    std::shared_ptr<std::atomic<bool>> m_cancel;
    QFuture<void> m_task;
    QTimer m_timer;
};
