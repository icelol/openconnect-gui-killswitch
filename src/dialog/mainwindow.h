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

#include "ConnectionWay.h"
#include "common.h"
#include "OcSettings.h"
#include "OfficeView.h"
#include "SupportReport.h"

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
#include <QUrl>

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
class OfficeOpenDialog;
class OutsidePanel;
class PortalCard;
class TrayPanel;
class QDialog;
class QModelIndex;
class QPushButton;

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
    // returns the widget to render. Every state of the window has a view:
    // "off" ("main"), "connecting", "connected", "details", "disconnecting",
    // "blocked", "blocked-connecting", "blocked-no-gateway",
    // "blocked-unresolved", "blocked-details", "error", "error-killswitch",
    // "unreachable", "starting", "confirm", "empty", "panel", "panel-off",
    // "panel-connecting", "panel-blocked", "panel-confirm", "panel-error",
    // "panel-unreachable", "server", "server-password", "password",
    // "password-forgotten", "preferences", "diagnostics", "report". `step`
    // (1..4) picks the step shown by "connecting"; `errorText` replaces the
    // sample message of the error views (the service's English text), and
    // `errorDetail` is the detail the service sends along with it.
    QWidget* previewView(const QString& name, int step = 2, const QString& errorText = {},
        const QString& errorDetail = {});
    static QStringList previewViews();
    // The views of the block outside the office: "office-inside",
    // "office-outside", "office-other-connection", "office-second-connection",
    // "office-opened", "office-offline", "office-checking", "office-connected",
    // "office-waiting", "office-locked", "office-confirm", "office-tray",
    // "office-tray-inside", "office-tray-opened", "office-panel",
    // "office-panel-connection", "office-panel-ending", "office-panel-intro",
    // "office-portal", "office-portal-page", "office-portal-done", "office-panel-portal",
    // "office-panel-portal-done", "office-open-dialog", "office-journal", "office-settings",
    // "office-network", "office-devices" (the page "Local network").
    static QStringList officePreviewViews();
    // The text shown for a message of the service, in the chosen language.
    static QString serviceErrorText(const QString& error);
    // The text for a code the service attaches to a message (1.3.3 and later);
    // empty when the code is not known, so the caller falls back to the text.
    static QString codeText(const QString& code, const QString& message);
    // The code of a message that came without one (recognised by its text).
    static QString codeOfMessage(const QString& message);
    // For a Connect that failed because of the block: a sentence about that
    // attempt, which stays true whatever the block does afterwards. Empty for
    // any other code.
    static QString attemptText(const QString& code);
    static bool isAttemptText(const QString& text);
    // What the card of the VPN shows for an "error" event of the service.
    static QString vpnEventText(const QString& code, const QString& message, const QString& detail);
    // What removes the block when the application cannot: for the Terminal
    // (macOS) or an administrator command prompt (Windows).
    static QString recoveryCommand();
    // True when the application should start with only its tray icon: at
    // sign-in, if the settings say so, and whenever the start asked for the
    // icon alone (a silent update). Started by a person, it always opens its
    // window; without a tray icon there is always a window.
    bool startsHidden(bool atSignIn, bool iconOnly = false) const;
    void killSwitchError(const QString& error);
    void connectionError(const QString& error);

public slots:
    // The one way to bring the main window to the screen.
    void showMainWindow();
    void iconActivated(QSystemTrayIcon::ActivationReason reason);
    void statsChanged(QString, QString, QString);
    void changeStatus(int);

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

protected:
    void showEvent(QShowEvent* event) override;
    void hideEvent(QHideEvent* event) override;
    void changeEvent(QEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;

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
    friend class OfficeUiTest;
    void initializeNetworkClient(NetworkClient* client);
    void applyServiceStatus(const QJsonObject& status);
    void updateServiceIndicator();
    void refreshConnectAvailability();
    void retranslateUi();
    // Gives the window the height its contents need at the current width.
    void fitWindowHeight();
    int neededHeight() const;
    // A connection that ended by itself: tell the user and, unless switched
    // off, connect again.
    void connectionDropped();
    void scheduleReconnect();
    void notify(const QString& title, const QString& text, bool warning);
    void cancelDialogsQuietly();
    // ---- Signing in: the user name and the password of one Connect ----
    // One Connect of a saved server, from the request to "connected" or to
    // its end. Everything a remembered password is looked up or saved under
    // comes from the profile that was connected, never from a text the VPN
    // server sent.
    struct SignIn {
        bool active = false;
        bool started = false;       // the service has shown this Connect as "connecting"
        quint64 serial = 0;         // tells an answer that comes late from one of this Connect
        QString server;             // the name of the profile
        QString host;               // its gateway as the store of passwords knows it
        int port = 443;
        QString profileUser;        // the user name the profile had when the Connect was sent
        QString typedUser;          // the one typed during this Connect
        int secrets = 0;            // questions for a secret asked so far
        QString firstSecretLabel;   // the caption of the first of them: the password
        bool secretAnswered = false;
        bool storedSent = false;    // the remembered password answered a question...
        QString storedUser;         // ...under this user name
        bool storedForgotten = false;
        QString pending;            // a typed password to remember once connected
        QString reading;            // the challenge the system store is being asked for
        QString note;               // said once, in the next question
    };
    SignIn m_signIn;
    quint64 m_signInSerial = 0;
    int m_authOpen = 0;             // questions of the sign-in on screen
    QString m_passwordNote;         // added once to the message of a failed Connect
    void beginSignIn(const QString& server, const QUrl& gateway, const QString& username);
    void endSignIn();
    void signInSucceeded();
    // The form came back, or the same secret is asked again: what was sent was not accepted.
    void signInRefused();
    void forgetStoredPassword();
    QString signInUser() const;
    bool mayOfferToRemember() const;
    void handleAuthEvent(const QJsonObject& event);
    void showInputPrompt(const QJsonObject& event, bool username);
    void showSecretPrompt(const QJsonObject& event, bool offerRemember);
    void answerAuth(const QString& challenge, bool accepted, const QString& answer);
    static bool isUsernamePrompt(const QJsonObject& event);
    // Did the error of a failed Connect say that the server refused the sign-in?
    static bool signInWasRefused(const QString& code, const QString& message);
    static void wipe(QString& secret);
    void updateStatusHeader();
    void syncTrayPanel();
    // What the large button and the title show.
    enum class Hero { Off, Connecting, Connected, Disconnecting, Blocked, Unknown,
        Office, Opened, Offline, Checking }; // only with the mode "outside the office"
    Hero hero() const;
    // The kill switch is on and no VPN tunnel is up: nothing passes.
    bool blockedNow() const;
    bool blockArmed() const;
    bool awaitingFirstStatus() const;
    QString unknownSubtitle() const;
    QString restingSubtitle() const;
    QString panelSubtitle() const;
    void setKillSwitchStatus(const QString& text, bool problem);
    void updateDetails();
    void showAssigned();
    void clearAssigned();
    void tellAboutTheLoss();
    // How the connection is made: the choice at rest, what was taken during a session.
    void updateConnectionType();
    void fillTypeMenu(QMenu* menu, const QString& server);
    // False when the user decided not to quit after all.
    bool confirmQuitWhileBlocked();
    // Sends the command. toggleKillSwitch() may first ask the user to confirm.
    void requestKillSwitch(bool enabled);
    // The service did not carry a command out: said until the next one.
    void commandRefused(const QString& error);
    QString selectedGateway() const;
    bool killSwitchNeedsConfirmation(QString* reason = nullptr) const;
    void askKillSwitchConfirmation(const QString& reason, const QString& mode = {});
    void closeKillSwitchConfirmation();
    // Starts and stops everything that moves or ticks, depending on whether
    // anyone can see it.
    void updateMotion();
    bool motionRunning() const;
    void applyStyle();
    void setSubtitle(const QString& text);
    void setActionText(const QString& text);
    void showVpnError(const QString& text);
    void updateNotice();
    // ---- The block outside the office ----
    // The service decides by the network it is in; here is only what a person
    // sees and does. Without "office" in the status all of this stays at rest.
    void readOfficeStatus(const QJsonObject& status);
    // What follows from a new state: whatever waited for it goes on or ends.
    void followOffice();
    QString officeLine(bool connected) const;
    void syncOfficeChoice();
    void chooseMode(const QString& mode);
    void requestMode(const QString& mode);
    bool confirmationSettled(bool busy) const;
    // The button that ends the block: what it does depends on the mode.
    enum class Leave { TurnOff, OpenForAWhile, CloseAgain };
    Leave leaveAction() const;
    void leaveBlock();
    bool mayOpenByHand() const;
    void openWithoutVpn();
    void sendOpening(const QString& reason, int minutes);
    // The login page of a Wi-Fi: opens for it, and connects once it is done.
    void openForLogin();
    void connectFromOutside();
    void giveUpRecovery();
    bool inFront() const;
    void rememberExplained(const QString& arrival);
    void updateOutsidePanel();
    OutsidePanel* outsidePanel();      // made when it is needed for the first time
    void showOfficeJournal(QWidget* parent);
    void makeReport(QWidget* parent);
    void placeReportLink();
    void askLocalNetwork(const QJsonObject& params);
    QWidget* officePreview(const QString& name);
    void updateServerList();
    void syncServerSelection();
    void refreshServerHosts();
    void connectToServer(int row);
    void chooseServer(const QString& name);
    QMenu* serverMenu(int row);
    void showServerMenu(const QModelIndex& index, const QPoint& position);
    int connectingStep() const;
    QString sessionClock() const;
    QJsonObject previewStatus(const QString& view, int step) const;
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

    QStateMachine* m_appWindowStateMachine = nullptr;
    // Read by updateStatusHeader(), which runs before the tray icon is made.
    QSystemTrayIcon* m_trayIcon = nullptr;
    QMenu* m_trayIconMenu = nullptr;
    TrayPanel* m_trayPanel = nullptr;
    QTimer* m_panelTimer = nullptr;
    QAction* m_openWindowAction = nullptr;
    QPointer<QDialog> m_diagnostics;
    QPushButton* m_reportLink = nullptr;
    SupportReport::Memory m_reportMemory;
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
    qint64 m_startedAt = 0;
    QMenu* m_trayIconMenuConnections = nullptr;
    QAction* m_disconnectAction = nullptr;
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

    // The service has stopped answering and has not answered since.
    bool m_serviceLost = false;
    bool m_serviceLostLong = false;    // ...for long enough to explain it in full
    bool m_keptOut = false;            // ...because it obeys another account only
    QTimer* m_serviceLostTimer = nullptr;
    // Optional fields of the status (1.3.3 and later); empty or -1 when absent.
    QString m_firewallNotice, m_gatewayHost, m_phase;
    int m_gatewayPinned = -1;
    int m_attempt = 0, m_attempts = 0;
    ConnectionWay::State m_way;
    bool m_otherAccount = false; // the VPN is that of another account of this computer
    bool m_linkLost = false; // connected, and the gateway does not answer at the moment
    bool m_noData = false;   // connected, and nothing comes through the tunnel
    qint64 m_lostAt = 0; // since when; -1: the person was told
    bool m_questionWhileLost = false;
    bool m_firewallErrorLive = false;
    // An error the user's own firewall command produced stays on screen until
    // the next firewall command or a successful connection, whatever later
    // status messages say.
    struct CommandError { QString text, code, action; bool armed = false; };
    CommandError m_commandError;
    QString m_requestError;            // the service refused the command itself
    bool m_confirmPending = false;
    QString m_subtitle;                // without the session clock
    qint64 m_connectedAt = 0;
    QTimer* m_clock = nullptr;         // ticks only while a connected state is on screen
    QTimer* m_idleTimer = nullptr;     // the application has not been used for a while
    bool m_idleLong = false;
    bool m_darkStyle = false, m_styleApplied = false;
    bool m_shownOnce = false;          // the window has been on screen: its text has a width to wrap at
    int m_restHeight = 0;              // the height the user gave the window: the one to return to
    int m_fitTarget = 0;               // the height the window last gave itself
    bool m_grown = false;              // ...and it is taller than m_restHeight because of that
    int m_acceptedNeed = 0;            // content height the user chose to scroll rather than see whole
    int m_lastWidth = 0;
    bool m_previewStarting = false;    // preview of "the service has not answered yet"
    int m_trayIconKind = 0;            // 0 not connected, 1 connected, 2 blocked (a lock in the corner)

    OfficeView::State m_office;        // as the service said it last
    OfficeView::State m_officeShown;   // on screen: a short check of the network keeps what was there
    QTimer* m_checkTimer = nullptr;    // until a check has gone on for three seconds
    bool m_checkingLong = false;
    QString m_wantedMode;              // sent to the service, not yet confirmed by it
    int m_modeSerial = 0;              // tells the answer to the last choice from an earlier one
    bool m_modeAnswered = false;
    QString m_confirmMode;             // what is being asked about; empty: the switch, as before
    QString m_hintedGateway;           // told to the service without a command of the user
    QPointer<OfficeOpenDialog> m_openDialog;
    bool m_dropHeld = false;           // a session ended while nobody knew which network this is
    QString m_heldError;               // ...and what was said about it
    OutsidePanel* m_outsidePanel = nullptr;
    QString m_outsideTopic;            // what the small panel on the screen is about
    QString m_outsideClosed;           // the topic the user has closed it on
    qint64 m_outsideClosedAt = 0;      // ...and when
    PortalCard* m_portalCard = nullptr;
    QString m_portalTold;              // what the small panel has said about a login page
    QString m_explainedArrival;        // the closed network it was shown for last, also by an earlier run
    bool m_introDone = false;
    QAction* m_openWithoutVpnAction = nullptr;
    // Clicks on the icon next to the clock: two in a row are a double click,
    // whether the system reports them as one or not.
    qint64 m_trayClickAt = 0;          // the last single click
    qint64 m_trayDoubleClickAt = 0;    // the last double click
};
