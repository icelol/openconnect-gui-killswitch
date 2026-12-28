// SPDX-License-Identifier: GPL-2.0-or-later
// Collects everything for support and packs it: asks the service for what only
// it may read, reads the files of this person, asks the tools of the system
// about the network. Needs no rights. What cannot be had is left out, and the
// summary says so; a service that is silent ends nothing.
#pragma once

#include "SupportReport.h"

#include <QObject>
#include <QPointer>
#include <QTimer>
#include <functional>

class NetworkClient;

class ReportMaker : public QObject {
    Q_OBJECT
public:
    // Where things are on this computer; tests bring their own.
    struct Places {
        QStringList windowLogs;  // the older first
        QStringList serviceLogs; // read here only when the service is silent and everybody may read them
        uint serviceLogOwner = 0;
        QString officeFile, officeBrought; // the file in force, and the one of the installer
        QString installLog;
        QList<SupportReport::Command> network;
        SupportReport::Names names;
        static Places system();
    };
    // What the window knows.
    struct Window {
        QString program, server;
        qint64 uptime = 0; // seconds
        QStringList vpnUsers, failures;
        // The words of the window for an error of the service.
        std::function<QString(const QString&)> errorText;
    };

    ReportMaker(NetworkClient* client, const Window& window, const Places& places = Places::system(), QObject* parent = nullptr);
    ~ReportMaker() override;
    void start();

    // After finished(). Empty: it could not be packed, see problem().
    const QByteArray& archive() const { return m_archive; }
    const QString& problem() const { return m_problem; }
    QDateTime made() const { return m_made; }
    bool serviceAnswered() const { return m_serviceSilent.isEmpty(); }

signals:
    void finished();

private:
    friend class SupportReportTest;
    struct Collected {
        QJsonObject status, diagnostics;
        QJsonArray journal;
        QString serviceLog;
        QStringList missing;
    };
    using Next = void (ReportMaker::*)(const QJsonObject& result, const QString& error);
    void ask(const QString& method, const QJsonObject& params, Next next);
    void statusCame(const QJsonObject& result, const QString& error);
    void logCame(const QJsonObject& result, const QString& error);
    void journalCame(const QJsonObject& result, const QString& error);
    void diagnosticsCame(const QJsonObject& result, const QString& error);
    void pack();

    QPointer<NetworkClient> m_client;
    const Window m_window;
    const Places m_places;
    Collected m_collected;
    QTimer m_deadline;
    int m_step = 0;     // an answer to an earlier question is of no use any more
    int m_attempts = 0;
    qint64 m_logFrom = 0;
    bool m_packing = false;
    QString m_serviceSilent;
    QDateTime m_made;
    QByteArray m_archive;
    QString m_problem;
    std::shared_ptr<std::atomic<bool>> m_cancelled = std::make_shared<std::atomic<bool>>(false);
};
