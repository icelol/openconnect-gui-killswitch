// SPDX-License-Identifier: GPL-2.0-or-later
// What goes into a report for support and what never does. No window and no
// service here: ReportMaker brings the pieces together.
//
// The logs and the answers of the service are made without passwords, answers
// to login questions and keys in the first place. Cleaner is the second net
// under that, and the one that takes the names of the person out.
#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QElapsedTimer>
#include <QIODevice>
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include <atomic>
#include <memory>

namespace SupportReport {

// The names that must not be in a report.
struct Names {
    QStringList vpnUsers;
    QStringList accounts; // the one of this computer: its name and that of its folder
    QStringList computers; // every name it has: often that of its person
    static Names ofThisComputer();
};

class Cleaner {
public:
    explicit Cleaner(const Names& names);
    QString text(const QString& text) const;
    // Strings only: the form of the document stays.
    QJsonValue json(const QJsonValue& value) const;
private:
    QRegularExpression m_names;
};

// What the window remembers of its run for the report, nothing of it on disk:
// the last failures it has shown, and the user names typed at a login, which
// may never have been saved.
class Memory {
public:
    Memory() { m_running.start(); }
    qint64 seconds() const { return m_running.elapsed() / 1000; }
    void failure(const QString& text);
    void vpnUser(const QString& name);
    const QStringList& failures() const { return m_failures; }
    const QStringList& vpnUsers() const { return m_users; }
private:
    QElapsedTimer m_running;
    QStringList m_failures, m_users;
};

struct Part {
    QString name;
    QByteArray data;
};

struct Facts {
    QString program, system, server;
    QDateTime made;
    qint64 systemUptime = 0, programUptime = 0; // seconds
    bool administrator = false;
    QJsonObject status;     // of the service
    QString serviceSilent;  // why there is none; empty: the service has answered
    QStringList failures;   // with their time, the newest last
    QStringList missing;    // "file: why it is not there"
};
QString summary(const Facts& facts);

QString systemName();
qint64 systemUptime();
bool accountIsAdministrator();

// One line for each entry, with its time and what is known besides.
QString journal(const QJsonArray& entries);

// The last lines of a file of this person, at most "limit" bytes.
bool fileEnd(const QString& path, qsizetype limit, QByteArray& data, QString& error);
// Decodes what a program of the system has printed or logged.
QString decoded(const QByteArray& data);

// /var/log/install.log is about every installation on the Mac: only the lines
// about this product, and what its scripts have said.
QString installLines(QIODevice& log, qsizetype limit = 512 * 1024);

struct Command {
    QString title, program;
    QStringList arguments;
};
// The adapters, addresses, routes and name servers, as the tools of the system
// tell them to everybody.
QList<Command> networkCommands();
// All of them at once, together no longer than "timeoutMs". One that does not
// answer is ended; the text says so.
QString run(const QList<Command>& commands, int timeoutMs, const std::shared_ptr<std::atomic<bool>>& cancelled = {});

// "OpenConnect-report-2026-12-25_10-15-00.zip"
QString fileName(const QDateTime& made);
QByteArray archive(const QList<Part>& parts, const QDateTime& made, QString& error);

} // namespace SupportReport
