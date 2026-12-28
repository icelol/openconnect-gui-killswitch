// SPDX-License-Identifier: GPL-2.0-or-later
#include "ReportMaker.h"

#include "FileLogger.h"
#include "Lang.h"
#include "NetworkClient.h"
#include "OfficePolicy.h"
#include "OfficeTool.h"
#include "ServiceLogReader.h"
#include "logger.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QJsonDocument>
#include <QtConcurrent/QtConcurrentRun>

using Lang::t;
using namespace SupportReport;

namespace {
// The person waits. A service that answers at all is done in a second or two.
constexpr int serviceTimeMs = 20000;
constexpr int networkTimeMs = 10000;
constexpr qsizetype windowLogBytes = 1024 * 1024; // of each of its two files

QByteArray indented(const QJsonValue& value)
{
    return QJsonDocument(value.toObject()).toJson(QJsonDocument::Indented);
}
}

ReportMaker::Places ReportMaker::Places::system()
{
    Places places;
    places.windowLogs = FileLogger::newestFiles();
    places.officeFile = Office::Policy::systemFile();
    places.officeBrought = OfficeTool::broughtFile(places.officeFile);
    places.network = networkCommands();
    places.names = Names::ofThisComputer();
#ifdef Q_OS_WIN
    places.installLog = QCoreApplication::applicationDirPath() + QStringLiteral("/installer.log");
#else
    places.serviceLogs = ServiceLogReader::systemFiles();
    places.installLog = QStringLiteral("/var/log/install.log");
#endif
    return places;
}

ReportMaker::ReportMaker(NetworkClient* client, const Window& window, const Places& places, QObject* parent)
    : QObject(parent), m_client(client), m_window(window), m_places(places)
{
    m_deadline.setSingleShot(true);
    m_deadline.setInterval(serviceTimeMs);
    connect(&m_deadline, &QTimer::timeout, this, [this] {
        const auto late = t("the service did not answer in time", "служба не ответила вовремя");
        if (m_collected.status.isEmpty()) m_serviceSilent = late;
        else m_collected.missing << t("a part of what the service knows: %1", "часть сведений службы: %1").arg(late);
        pack();
    });
}

ReportMaker::~ReportMaker() { *m_cancelled = true; }

void ReportMaker::start()
{
    m_made = QDateTime::currentDateTime();
    m_deadline.start();
    ask("status", {}, &ReportMaker::statusCame);
}

// One question after the other: every answer may be as large as the window
// takes in one piece.
void ReportMaker::ask(const QString& method, const QJsonObject& params, Next next)
{
    const int step = ++m_step;
    const auto answered = [self = QPointer<ReportMaker>(this), step, next](const QJsonObject& result, const QString& error) {
        if (self && !self->m_packing && self->m_step == step) (self->*next)(result, error);
    };
    if (m_client) m_client->request(method, params, answered);
    else answered({}, t("there is no connection to it", "нет связи с ней"));
}

void ReportMaker::statusCame(const QJsonObject& result, const QString& error)
{
    if (!error.isEmpty() || result.isEmpty()) {
        m_serviceSilent = error.isEmpty() ? QStringLiteral("-") : m_window.errorText ? m_window.errorText(error) : error;
        pack();
        return;
    }
    m_collected.status = result;
    ask("service-log", {{"from", 0}}, &ReportMaker::logCame);
}

void ReportMaker::logCame(const QJsonObject& result, const QString& error)
{
    const auto next = qint64(result.value("next").toDouble(-1));
    const bool end = result.value("end").toBool();
    m_collected.serviceLog += result.value("text").toString();
    if (!error.isEmpty()) m_collected.missing << QStringLiteral("service.log: ") + error;
    else if (!end && next > m_logFrom && next <= ServiceLogReader::whole) {
        m_logFrom = next;
        ask("service-log", {{"from", double(next)}}, &ReportMaker::logCame);
        return;
    } else if (!end) m_collected.missing << QStringLiteral("service.log: ") + t("the rest of it was not understood", "продолжение не распознано");
    if (m_collected.status.contains("office")) ask("office-journal", {}, &ReportMaker::journalCame);
    else ask("diagnostics", {}, &ReportMaker::diagnosticsCame);
}

void ReportMaker::journalCame(const QJsonObject& result, const QString& error)
{
    m_collected.journal = result.value("entries").toArray();
    if (!error.isEmpty()) m_collected.missing << QStringLiteral("office-journal.txt: ") + error;
    ask("diagnostics", {}, &ReportMaker::diagnosticsCame);
}

// The slowest question, and the one that fails when the firewall is in
// trouble, comes last.
void ReportMaker::diagnosticsCame(const QJsonObject& result, const QString& error)
{
    // The window "Diagnostics" asks for the same when it opens.
    if (error == QLatin1String("Diagnostics are already running") && ++m_attempts <= 10) {
        QTimer::singleShot(500, this, [this] { if (!m_packing) ask("diagnostics", {}, &ReportMaker::diagnosticsCame); });
        return;
    }
    m_collected.diagnostics = result;
    m_collected.diagnostics.remove("office");        // in the status
    m_collected.diagnostics.remove("officeJournal"); // asked for in full
    if (!error.isEmpty()) m_collected.missing << QStringLiteral("service-diagnostics.json: ") + error;
    pack();
}

// Files, programs and packing: none of it in the thread of the window.
void ReportMaker::pack()
{
    if (m_packing) return;
    m_packing = true;
    m_deadline.stop();

    Facts facts;
    facts.program = m_window.program;
    facts.programUptime = m_window.uptime;
    facts.server = m_window.server;
    facts.failures = m_window.failures;
    facts.made = m_made;
    facts.status = m_collected.status;
    facts.serviceSilent = m_serviceSilent;
    auto names = m_places.names;
    names.vpnUsers << m_window.vpnUsers;

    struct Packed { QByteArray archive; QString problem; };
    auto watcher = new QFutureWatcher<Packed>(this);
    connect(watcher, &QFutureWatcher<Packed>::finished, this, [this, watcher] {
        auto packed = watcher->result();
        watcher->deleteLater();
        m_archive = packed.archive;
        m_problem = packed.problem;
        emit finished();
    });
    // Copies only: the window may be gone before this is done.
    watcher->setFuture(QtConcurrent::run([facts, names, places = m_places, collected = m_collected, cancelled = m_cancelled]() mutable {
        const Cleaner cleaner(names);
        QList<Part> parts;
        const auto add = [&](const QString& name, const QString& text) { parts << Part{name, cleaner.text(text).toUtf8()}; };
        const auto missing = [&](const QString& name, const QString& why) { facts.missing << name + QStringLiteral(": ") + why; };
        facts.missing = collected.missing;
        facts.system = systemName();
        facts.systemUptime = systemUptime();
        facts.administrator = accountIsAdministrator();

        bool window = false;
        for (const auto& path : std::as_const(places.windowLogs)) {
            QByteArray data;
            QString error;
            const bool newest = path == places.windowLogs.last();
            if (!QFileInfo::exists(path) || !fileEnd(path, windowLogBytes, data, error)) continue;
            add(newest ? QStringLiteral("window.log") : QStringLiteral("window-before.log"), decoded(data));
            window |= newest;
        }
        if (!window) {
            // Nothing is written on this computer: what the window still has in memory.
            QStringList lines;
            for (const auto& message : Logger::instance().getMessages())
                lines << QDateTime::fromMSecsSinceEpoch(message.timeStamp).toString(QStringLiteral("yyyy-MM-dd HH:mm:ss | ")) + message.text;
            add(QStringLiteral("window.log"), lines.join(QLatin1Char('\n')) + QLatin1Char('\n'));
        }

        if (collected.serviceLog.isEmpty() && !places.serviceLogs.isEmpty()) {
            collected.serviceLog = QString::fromUtf8(ServiceLogReader(places.serviceLogs, places.serviceLogOwner).collect());
            if (!collected.serviceLog.isEmpty() && !facts.serviceSilent.isEmpty())
                collected.serviceLog.prepend(QStringLiteral("(The service did not answer: read from its files.)\n"));
        }
        if (!collected.serviceLog.isEmpty()) add(QStringLiteral("service.log"), collected.serviceLog);
        else if (!facts.serviceSilent.isEmpty())
            missing(QStringLiteral("service.log"), t("only the service may read it", "прочитать его может только служба"));
        if (!collected.status.isEmpty()) parts << Part{QStringLiteral("service-status.json"), indented(cleaner.json(collected.status))};
        if (!collected.diagnostics.isEmpty()) parts << Part{QStringLiteral("service-diagnostics.json"), indented(cleaner.json(collected.diagnostics))};
        if (!collected.journal.isEmpty()) add(QStringLiteral("office-journal.txt"), journal(cleaner.json(collected.journal).toArray()));

        // Two of them, where the settings were changed on this computer.
        for (const auto& [name, path] : {std::pair(QStringLiteral("office.json"), places.officeFile), std::pair(QStringLiteral("office.default.json"), places.officeBrought)}) {
            QFile office(path);
            if (path.isEmpty() || !office.exists()) continue;
            if (office.open(QIODevice::ReadOnly)) add(name, QString::fromUtf8(office.read(64 * 1024)));
            else missing(name, office.errorString());
        }
        QString installed, error;
#ifdef Q_OS_WIN
        if (QByteArray data; fileEnd(places.installLog, windowLogBytes, data, error)) installed = decoded(data);
#else
        if (QFile log(places.installLog); log.open(QIODevice::ReadOnly)) installed = installLines(log);
        else error = log.errorString();
#endif
        if (!installed.isEmpty()) add(QStringLiteral("installer.log"), installed);
        else missing(QStringLiteral("installer.log"), error.isEmpty() ? t("says nothing about this program", "о программе в нём ничего нет") : error);
        add(QStringLiteral("network.txt"), run(places.network, networkTimeMs, cancelled));

        // First in the archive, last to be known.
        parts.prepend(Part{QStringLiteral("summary.txt"), cleaner.text(summary(facts)).toUtf8()});
        Packed packed;
        packed.archive = SupportReport::archive(parts, facts.made, packed.problem);
        return packed;
    }));
}
