/*
 * Copyright (C) 2014 Red Hat
 *
 * This file is part of openconnect-gui.
 *
 * openconnect-gui is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#pragma once

#include "common.h"
#include "OcSettings.h"

#include <QCoreApplication>
#include <QFutureWatcher>
#include <QMainWindow>
#include <QMenu>
#include <QMutex>
#include <QSystemTrayIcon>
#include <QTimer>
#include <QNetworkReply>
#include <QProgressDialog>
#include <QJsonObject>
#include <QPointer>

#ifndef _WIN32
#include <cerrno>
#include <sys/socket.h>
#include <sys/types.h>
#else
#include <winsock2.h>
#endif

extern "C" {
#include <openconnect.h>
}

class LogDialog;
class QStateMachine;
class NetworkGuard;
class NetworkClient;
class TrayPanel;
class QDialog;

namespace Ui {
class MainWindow;
}
enum status_t {
    STATUS_DISCONNECTING,
    STATUS_DISCONNECTED,
    STATUS_CONNECTING,
    STATUS_CONNECTED
};

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = 0, bool useTray = false, const QString profileName = {},
        NetworkGuard* guard = nullptr, NetworkClient* service = nullptr);
    ~MainWindow();

    void updateStats(const struct oc_stats* stats, QString dtls);
    void reload_settings();

    void vpn_status_changed(int connected);
    void vpn_status_changed(int connected,
        QString& dns,
        QString& ip,
        QString& ip6,
        QString& cstp_cipher,
        QString& dtls_cipher);

    int get_log_level();
    // Preview mode only: puts the named view on screen with sample data and
    // returns the widget to render ("main", "details", "connected", "blocked",
    // "panel", "server", "preferences", "diagnostics").
    QWidget* previewView(const QString& name);
    // True when the application should start with only its tray icon.
    bool startsHidden() const;
    void killSwitchError(const QString& error);
    void connectionError(const QString& error);

public slots:
    // The one way to bring the main window to the screen.
    void showMainWindow();
    void iconActivated(QSystemTrayIcon::ActivationReason reason);
    void statsChanged(QString, QString, QString);
    void changeStatus(int);

    void blink_ui(void);

    void request_update_stats();

    void on_connectClicked();
    void on_disconnectClicked();

    void closeEvent(QCloseEvent* event) override;

    void on_actionAbout_triggered();
    void on_actionCheckForUpdates_triggered();

    void on_actionNewProfile_triggered();
    void on_actionNewProfileAdvanced_triggered();
    void on_actionEditSelectedProfile_triggered();
    void on_actionRemoveSelectedProfile_triggered();

    void on_actionLicense_triggered();
    void on_actionReport_an_issue_triggered();
    void on_actionWebSite_triggered();

signals:
    void stats_changed_sig(QString, QString, QString);
    void vpn_status_changed_sig(int);
    void timeout(void);
    void readyToShutdown();
    void version_download_completed_sig();
    void killSwitchErrorChanged(const QString& error);
    void connectionErrorChanged(const QString& error);
    void cancelAuthDialogs();

private slots:
    void showDiagnostics();
    void showPreferences();
    void toggleTrayPanel();
    void tryCheckLatestVersion();
    void checkForUpdatesDialog();
    void toggleKillSwitch(bool enabled);
    void refreshKillSwitch();

private:
    friend class KillSwitchUiTest;
    void initializeNetworkClient(NetworkClient* client);
    void applyServiceStatus(const QJsonObject& status);
    void updateServiceIndicator();
    void refreshConnectAvailability();
    void retranslateUi();
    // Gives the window the height its contents need at the current width.
    void fitWindowHeight();
    // A connection that ended by itself: tell the user and, unless switched
    // off, connect again.
    void connectionDropped();
    void scheduleReconnect();
    void notify(const QString& title, const QString& text, bool warning);
    void cancelDialogsQuietly();
    void updateStatusHeader();
    void syncTrayPanel();
    void hideToTray();
    void applicationActivated();
    void gotLatestVersion(QNetworkReply *reply);
    void checkLatestVersion() const;

    static QString normalize_byte_size(uint64_t bytes);
    void createTrayIcon();

    void readSettings();
    void writeSettings();

    /* we keep the fd instead of a pointer to vpninfo to avoid
     * any multithread issues */
    SOCKET cmd_fd;
    bool minimize_on_connect = false;
    Ui::MainWindow* ui;
    QTimer* timer;
    QTimer* blink_timer;
    QFutureWatcher<void> futureWatcher; // watches the vpninfo

    QString dns;
    QString ip;
    QString ip6;
    QString cstp_cipher;
    QString dtls_cipher;

    QString latest_version;
    time_t last_check_time;
    QProgressDialog *downloadProgress;

    QNetworkAccessManager *manager;

    QStateMachine* m_appWindowStateMachine;
    QSystemTrayIcon* m_trayIcon;
    QMenu* m_trayIconMenu = nullptr;
    TrayPanel* m_trayPanel = nullptr;
    QTimer* m_panelTimer = nullptr;
    QAction* m_openWindowAction = nullptr;
    QPointer<QDialog> m_diagnostics;
    int m_shownStatus = STATUS_DISCONNECTED;
    // Reconnection after a drop (sleep, another network, a failure).
    QTimer* m_reconnectTimer = nullptr;
    bool m_autoReconnect = true;
    bool m_wasConnected = false;       // this session reached "connected"
    bool m_userDisconnect = false;     // the user ended or declined it
    bool m_automaticAttempt = false;   // on_connectClicked() runs for the timer
    bool m_recovering = false;         // between a drop and the next "connected"
    bool m_dialogsCancelledByCode = false;
    int m_reconnectAttempts = 0;
    qint64 m_dropTime = 0;
    bool m_blinkDim = false;
    qint64 m_startedAt = 0;
    QMenu* m_trayIconMenuConnections;
    QAction* m_disconnectAction;
    QAction* m_minimizeAction;
    QAction* m_restoreAction;
    QAction* m_quitAction;
    NetworkGuard* m_killSwitch = nullptr;
    NetworkClient* m_networkClient = nullptr;
    int m_remoteVpnState = -1;
    bool m_connectRequestPending = false;
    bool m_quitRequested = false;
    bool m_connectClickActive = false;
    void quitAfterDisconnect();
    bool m_confirmedArmed = false;
    bool m_serviceResponding = false;
    qint64 m_serviceLatency = -1;
    QJsonObject m_serviceStatus;
    QString m_killSwitchError;
    bool m_killSwitchBusy = false;
    bool m_connectAfterKillSwitch = false;
    QTimer* m_killSwitchTimer = nullptr;
    QFuture<QString> m_killSwitchOperation;
    QFuture<QString> m_killSwitchVerification;
};
