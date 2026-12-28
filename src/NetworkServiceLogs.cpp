// SPDX-License-Identifier: GPL-2.0-or-later
// The part of NetworkService that has its log sent to a server of the company.
#include "NetworkService.h"

#include "LogShipper.h"
#include "ServiceLog.h"
#include "SupportReport.h"
#include "config.h"

#include <QSysInfo>
#include <chrono>

void NetworkService::setLogUpload(const QString& stateFile)
{
    m_logs = std::make_unique<LogShipper>(m_office.get(), stateFile);
    m_logs->setLog(networkServiceLog);
    connect(m_logs.get(), &LogShipper::statusChanged, this, &NetworkService::broadcast);
    m_logs->look();
}

LogShipper::Environment LogShipper::Environment::system()
{
    Environment environment;
    environment.running = [started = std::chrono::steady_clock::now()] {
        return qint64(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count());
    };
    environment.now = [] { return QDateTime::currentDateTime(); };
    // The file the service writes itself, and the one before it. What other
    // programs print on macOS, the network script above all, stays here.
    environment.log = [files = QStringList{ServiceLog::previous(networkServiceLogFile()), networkServiceLogFile()}](
                          const LogShip::Position& done, qsizetype most) { return systemLog(files, done, most); };
    environment.send = [](const LogSend::Way& way, const QByteArray& packed, const std::atomic<bool>* cancelled) {
        return LogSend::post(way, packed, cancelled, LogShip::limitMs);
    };
    environment.program = QStringLiteral(PROJECT_VERSION);
    environment.platform = SupportReport::systemName();
    environment.computer = QSysInfo::machineHostName();
    environment.authorities = LogSend::deliveredAuthorities();
    return environment;
}
