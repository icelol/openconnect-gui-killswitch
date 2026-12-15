/*
 * Copyright (C) 2014, 2015 Red Hat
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

#include "mainwindow.h"
#include "NewProfileDialog.h"
#include "config.h"
#include "ServerSettingsDialog.h"
#include "logdialog.h"
#include "openconnect-gui.h"
#include "server_storage.h"
#include "timestamp.h"
#include "ui_mainwindow.h"
#include "vpninfo.h"
#include "logger.h"
#include "NetworkGuard.h"
#include "MacBootGuard.h"
#include "NetworkClient.h"
#include "MyInputDialog.h"
#include "Appearance.h"
#include "Lang.h"
#include "DefaultServers.h"
#include "SettingRow.h"
#include "TrayPanel.h"
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QListWidget>
#include <QTabWidget>
#include <QJsonArray>
#include <QPointer>

extern "C" {
#include <gnutls/gnutls.h>
}
#include <spdlog/spdlog.h>

#include <QCloseEvent>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialog>
#include <QEventTransition>
#include <QFileSelector>
#include <QFutureWatcher>
#include <QLineEdit>
#include <QMessageBox>
#include <OcSettings.h>
#include <QSignalTransition>
#include <QStateMachine>
#include <QUrl>
#include <QTimer>
#include <QtConcurrent/QtConcurrentRun>
#include <QtNetwork/QNetworkProxy>
#include <QtNetwork/QNetworkProxyFactory>
#include <QtNetwork/QNetworkProxyQuery>
#include <QNetworkRequest>
#include <QScopedValueRollback>
#include <QNetworkReply>
#include <QNetworkAccessManager>
#include <QProgressDialog>
#include <QSignalBlocker>
#include <QPlainTextEdit>
#include <QDialogButtonBox>
#include <QJsonDocument>

#include <cmath>
#include <cstdarg>
#include <cstdio>

#ifdef _WIN32
#define pipe_write(x, y, z) send(x, y, z, 0)
#else
#define pipe_write(x, y, z) write(x, y, z)
#endif

static int app_loglevel_tab(int mode)
{
    // keep in sync with the order of the QAction items in src/dialog/mainwindow.ui
    switch (mode) {
    case PRG_ERR:
        return 0;
    case PRG_INFO:
        return 1;
    case PRG_DEBUG:
        return 2;
    case PRG_TRACE:
        return 3;
    default:
        return -1;
    }
}

static int app_loglevel_rtab[] = {
    // keep in sync with the order of the QAction items in src/dialog/mainwindow.ui
    PRG_ERR,   // [0]
    PRG_INFO,  // [1]
    PRG_DEBUG, // [2]
    PRG_TRACE  // [3]
};

// The service reports errors in English. Known ones are shown in the chosen
// language; anything else is shown as received.
static QString serviceErrorText(const QString& error)
{
    if (!Lang::russian()) return error;
    static const struct { const char* prefix; const char* russian; } known[] = {
        {"Custom PF root rules", "Другие правила PF выполняются раньше блокировки OpenConnect. Подробности — в «Справка → Диагностика»."},
        {"A PF rule before", "Другие правила PF выполняются раньше блокировки OpenConnect. Подробности — в «Справка → Диагностика»."},
        {"VPN server did not complete authentication", "Сервер VPN не завершил авторизацию за 90 секунд. Принятие пароля не подтверждено."},
        {"VPN connection timed out", "Сервер VPN не ответил на этапе соединения. Проверьте адрес сервера и настройки шифрования."},
        {"VPN tunnel setup timed out", "Авторизация завершилась, но создание VPN-туннеля заняло слишком много времени."},
        {"VPN authentication did not complete", "Вход в VPN не завершён."},
        {"Could not reach the VPN login form", "Не удалось открыть страницу входа VPN-сервера (ошибка сети или TLS)."},
        {"Error establishing the CSTP channel", "Не удалось установить VPN-соединение с сервером."},
        {"The VPN server sent an invalid network parameter", "Сервер VPN прислал недопустимый сетевой параметр; соединение отклонено."},
        {"Cannot create the VPN interface", "Не удалось создать сетевой интерфейс VPN. Подробности — в «Справка → Диагностика»."},
        {"VPN server certificate validation failed", "Сертификат VPN-сервера не прошёл проверку."},
        {"Kill switch supports direct OpenConnect connections", "Блокировка работает только с прямым соединением, без прокси."},
        {"OpenConnect rejected one of the server settings", "OpenConnect не принял одну из настроек сервера. Проверьте «Настройки сервера»."},
        {"Unsupported VPN option", "Служба не поддерживает одну из настроек сервера. Обновите приложение."},
        {"Invalid value for VPN option", "Служба отклонила значение одной из настроек сервера. Проверьте «Настройки сервера»."},
        {"Enter a valid HTTPS VPN gateway", "Укажите адрес VPN-сервера без логина, пароля и параметров, например vpn.example.com."},
        {"VPN session is already running", "VPN-соединение уже устанавливается или установлено."},
        {"Select a supported OpenConnect protocol", "Выберите поддерживаемый тип VPN; прокси не поддерживается."},
        {"Cannot identify the VPN tunnel", "Не удалось определить VPN-туннель для блокировки."},
    };
    for (const auto& item : known)
        if (error.startsWith(QLatin1String(item.prefix))) {
            const auto translated = QString::fromUtf8(item.russian);
            // Keep the technical detail after the first sentence, if any.
            const int detail = error.indexOf(QLatin1Char('\n'));
            return detail > 0 ? translated + error.mid(detail) : translated;
        }
    return error;
}


MainWindow::MainWindow(QWidget* parent, bool useTray, const QString profileName, NetworkGuard* guard,
    NetworkClient* service)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    m_startedAt = QDateTime::currentMSecsSinceEpoch();
    {
        OcSettings settings;
        Lang::setChoice(settings.value("Settings/language", "system").toString());
    }
    setStyleSheet(Appearance::styleSheet());
    ui->connectionButton->setProperty("primary", true);
    ui->statusTitleLabel->setProperty("role", "title");
    ui->vpnPhaseLabel->setProperty("role", "muted");
    ui->killSwitchTitleLabel->setProperty("role", "heading");
    ui->killSwitchStatusLabel->setProperty("role", "muted");
    ui->vpnErrorLabel->setProperty("role", "error");
    ui->serviceStatusLabel->setProperty("role", "hint");
    ui->detailsToggle->setProperty("role", "disclosure");
    for (auto label : {ui->ipV4LabelText, ui->ipV6LabelText, ui->dnsLabelText, ui->cipherCSTPLabelText,
             ui->cipherDTLSLabelText, ui->downloadLabelText, ui->uploadLaberText, ui->assignedLabelText})
        label->setProperty("role", "muted");
    ui->vpnErrorLabel->hide();
    // Shown only when the switch itself could not do its job.
    ui->killSwitchOffButton->hide();
    connect(ui->killSwitchOffButton, &QPushButton::clicked, this, [this] { toggleKillSwitch(false); });
    connect(ui->actionDiagnostics, &QAction::triggered, this, &MainWindow::showDiagnostics);
    connect(ui->actionLogWindow, &QAction::triggered, this, &MainWindow::showDiagnostics);
    connect(ui->actionPreferences, &QAction::triggered, this, &MainWindow::showPreferences);
    connect(ui->actionRestore, &QAction::triggered, this, &MainWindow::showMainWindow);
    connect(ui->actionMinimize, &QAction::triggered, this, &QWidget::showMinimized);
    connect(ui->detailsToggle, &QToolButton::toggled, this, [this](bool open) {
        ui->detailsWidget->setVisible(open);
        ui->detailsToggle->setArrowType(open ? Qt::DownArrow : Qt::RightArrow);
        if (!qApp->property("previewMode").toBool()) {
            OcSettings settings;
            settings.setValue("MainWindow/details", open);
        }
        fitWindowHeight();
    });
    {
        OcSettings settings;
        const bool open = settings.value("MainWindow/details", false).toBool();
        ui->detailsWidget->setVisible(open);
        QSignalBlocker blocker(ui->detailsToggle);
        ui->detailsToggle->setChecked(open);
        ui->detailsToggle->setArrowType(open ? Qt::DownArrow : Qt::RightArrow);
    }
    // Clicking the Dock icon, or switching to the application while it has no
    // window on screen, brings the main window back.
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        if (state == Qt::ApplicationActive) QTimer::singleShot(0, this, &MainWindow::applicationActivated);
    });
    connect(this, &MainWindow::connectionErrorChanged, this, [this](const QString& error) {
        cancelDialogsQuietly();
        ui->vpnErrorLabel->setText(serviceErrorText(error));
        ui->vpnErrorLabel->setVisible(!error.isEmpty());
        fitWindowHeight();
        Logger::instance().addMessage(serviceErrorText(error));
    }, Qt::QueuedConnection);



#ifdef Q_OS_MACOS
    if (guard) { // Injected offline test backend; production GUI never owns PF.
    const bool bootInstalled = false;
    m_killSwitch = guard ? guard : new NetworkGuard({}, "/var/run/openconnect-gui-killswitch/state.json",
        bootInstalled ? bootProtectionPath() : QString());
    bool bootEnabled = false;
    if (!qApp->property("previewMode").toBool()) {
        if (bootInstalled)
            m_killSwitch->restoreBootProtection(m_killSwitchError);
        else
            m_killSwitch->restore(m_killSwitchError);
        if (bootInstalled) {
            NetworkGuard::Policy policy;
            QString error;
            if (!NetworkGuard::readBootPolicy(bootProtectionPath(), policy, bootEnabled, error))
                m_killSwitchError = error;
        }
    }
    {
        QSignalBlocker blocker(ui->killSwitchCheckBox);
        OcSettings settings;
        ui->killSwitchCheckBox->setChecked(m_killSwitch->isArmed()
            || (bootInstalled ? bootEnabled : settings.value("Settings/killSwitch", false).toBool()));
    }
    m_killSwitch->requestEnabled(ui->killSwitchCheckBox->isChecked());
    connect(ui->killSwitchCheckBox, &QCheckBox::toggled,
        this, &MainWindow::toggleKillSwitch);
    connect(this, &MainWindow::killSwitchErrorChanged, this,
        [this](const QString& error) {
            m_killSwitchError = error;
            if (!error.isEmpty())
                Logger::instance().addMessage(error);
            refreshKillSwitch();
        }, Qt::QueuedConnection);
    m_killSwitchTimer = new QTimer(this);
    connect(m_killSwitchTimer, &QTimer::timeout, this, [this] {
        if (m_killSwitchBusy || m_killSwitchVerification.isRunning() || !m_killSwitch->isArmed())
            return;
        auto watcher = new QFutureWatcher<QString>(this);
        connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher] {
            const auto error = watcher->result();
            watcher->deleteLater();
            if (!m_killSwitchBusy && m_killSwitch->isArmed() && !error.isEmpty())
                m_killSwitchError = error;
            refreshKillSwitch();
        });
        m_killSwitchVerification = QtConcurrent::run([this] {
            QString error;
            m_killSwitch->verify(error);
            return error;
        });
        watcher->setFuture(m_killSwitchVerification);
    });
    m_killSwitchTimer->start(3000);
    connect(&futureWatcher, &QFutureWatcher<void>::finished, this, &MainWindow::refreshKillSwitch);
    refreshKillSwitch();
    } else if (!qApp->property("previewMode").toBool()) {
        initializeNetworkClient(service);
    } else {
        ui->killSwitchCheckBox->setEnabled(false);
        ui->killSwitchOffButton->setEnabled(false);
        ui->killSwitchStatusLabel->setText(Lang::t("Preview — the network is not changed.", "Просмотр интерфейса — сеть не изменяется."));
    }
#elif defined(Q_OS_WIN)
    if (!qApp->property("previewMode").toBool()) initializeNetworkClient(service);
    else {
        ui->killSwitchCheckBox->setEnabled(false);
        ui->killSwitchOffButton->setEnabled(false);
        ui->killSwitchStatusLabel->setText(Lang::t("Preview — the network is not changed.", "Просмотр интерфейса — сеть не изменяется."));
    }
#else
    ui->killSwitchCheckBox->hide();
    ui->killSwitchOffButton->hide();
    ui->killSwitchStatusLabel->hide();
#endif

    timer = new QTimer(this);
    blink_timer = new QTimer(this);
    m_reconnectTimer = new QTimer(this);
    m_reconnectTimer->setSingleShot(true);
    m_reconnectTimer->setObjectName("vpnReconnectTimer");
    connect(m_reconnectTimer, &QTimer::timeout, this, [this] {
        if (!m_recovering || m_userDisconnect || m_shownStatus != STATUS_DISCONNECTED) return;
        const QScopedValueRollback<bool> automatic(m_automaticAttempt, true);
        on_connectClicked();
    });
    this->cmd_fd = INVALID_SOCKET;

    downloadProgress = nullptr;
    manager = new QNetworkAccessManager();

    connect(ui->actionQuit, &QAction::triggered,
        [=]() {
            if (m_trayIcon && m_disconnectAction->isEnabled()) {
                quitAfterDisconnect();
            } else {
                qApp->quit();
            }
        });

    connect(blink_timer, &QTimer::timeout,
        this, &MainWindow::blink_ui,
        Qt::QueuedConnection);
    connect(timer, &QTimer::timeout,
        this, &MainWindow::request_update_stats,
        Qt::QueuedConnection);
    // Enter in an editable combo box would insert the typed text as an item of
    // its own. Only saved profiles belong in the list; a typed gateway becomes
    // one through the quick-connect dialog.
    ui->serverList->setInsertPolicy(QComboBox::NoInsert);
    connect(ui->serverList->lineEdit(), &QLineEdit::textChanged,
        this, &MainWindow::refreshConnectAvailability);
    connect(ui->serverList->lineEdit(), &QLineEdit::returnPressed,
        this, &MainWindow::on_connectClicked,
        Qt::QueuedConnection);
    connect(this, &MainWindow::vpn_status_changed_sig,
        this, &MainWindow::changeStatus,
        Qt::QueuedConnection);
    connect(ui->connectionButton, &QPushButton::clicked,
        this, &MainWindow::on_connectClicked,
        Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));
    connect(this, &MainWindow::stats_changed_sig,
        this, &MainWindow::statsChanged,
        Qt::QueuedConnection);

    QNetworkProxyFactory::setUseSystemConfiguration(true);
    last_check_time = 0;

    if (useTray) {
        createTrayIcon();

        connect(m_trayIcon, &QSystemTrayIcon::activated,
            this, &MainWindow::iconActivated);
        connect(m_trayIcon, &QSystemTrayIcon::messageClicked, this, &MainWindow::showMainWindow);

        QFileSelector selector;
        QIcon icon(selector.select(QStringLiteral(":/images/network-disconnected.png")));
        icon.setIsMask(true);
        m_trayIcon->setIcon(icon);
        m_trayIcon->show();
    } else {
        Logger::instance().addMessage(QLatin1String("System doesn't support tray icon"));
        m_trayIcon = nullptr;
    }

    // TODO: initial state machine
    QStateMachine* machine = new QStateMachine(this);
    QState* s1_noProfiles = new QState();
    connect(s1_noProfiles, &QState::entered, this, &MainWindow::refreshConnectAvailability);
    s1_noProfiles->assignProperty(ui->serverList, "enabled", true);
    s1_noProfiles->assignProperty(ui->actionEditSelectedProfile, "enabled", false);
    s1_noProfiles->assignProperty(ui->actionRemoveSelectedProfile, "enabled", false);

    if (m_trayIcon) {
        s1_noProfiles->assignProperty(m_trayIconMenuConnections, "title", Lang::t("No saved servers", "Нет сохранённых серверов"));
        s1_noProfiles->assignProperty(m_trayIconMenuConnections, "enabled", false);
        s1_noProfiles->assignProperty(m_disconnectAction, "enabled", false);
    }
    machine->addState(s1_noProfiles);

    QState* s2_connectionReady = new QState();
    connect(s2_connectionReady, &QState::entered, this, &MainWindow::refreshConnectAvailability);
    s2_connectionReady->assignProperty(ui->serverList, "enabled", true);
    s2_connectionReady->assignProperty(ui->actionEditSelectedProfile, "enabled", true);
    s2_connectionReady->assignProperty(ui->actionRemoveSelectedProfile, "enabled", true);

    if (m_trayIcon) {
        s2_connectionReady->assignProperty(m_trayIconMenuConnections, "title", Lang::t("Connect to", "Подключиться к"));
        s2_connectionReady->assignProperty(m_trayIconMenuConnections, "enabled", true);
    }
    machine->addState(s2_connectionReady);

    class ServerListTransition : public QSignalTransition {
    public:
        ServerListTransition(QComboBox* cb, bool hasServers)
            : QSignalTransition(cb, SIGNAL(currentIndexChanged(int)))
            , hasServers(hasServers)
        {
        }

    protected:
        bool eventTest(QEvent* e)
        {
            if (!QSignalTransition::eventTest(e)) {
                return false;
            }
            QStateMachine::SignalEvent* se = static_cast<QStateMachine::SignalEvent*>(e);
            bool isEmpty = se->arguments().at(0).toInt() == -1;
            return (hasServers ? !isEmpty : isEmpty);
        }

    private:
        bool hasServers;
    };

    ServerListTransition* t1 = new ServerListTransition(ui->serverList, true);
    t1->setTargetState(s2_connectionReady);
    s1_noProfiles->addTransition(t1);

    ServerListTransition* t2 = new ServerListTransition(ui->serverList, false);
    t2->setTargetState(s1_noProfiles);
    s2_connectionReady->addTransition(t2);

    machine->setInitialState(s1_noProfiles);
    machine->start();
    connect(machine, &QStateMachine::started, [=]() {
        // Servers the administrator prepared at installation join the list
        // the first time this user starts the application.
        QString provisioned;
        if (!qApp->property("previewMode").toBool())
            provisioned = DefaultServers::import(DefaultServers::systemFile());
        // LCA: find better way to load/fill combobox...
        this->reload_settings();

        if (!profileName.isEmpty()) {
            // TODO: better place when refactor SM...
            const int profileIndex = ui->serverList->findText(profileName);
            if (profileIndex != -1) {
                ui->serverList->setCurrentIndex(profileIndex);
                emit on_connectClicked();
                return;
            } else {
                QMessageBox::warning(this,
                    Lang::t("Connection failed", "Не удалось подключиться"),
                    Lang::t("Selected VPN profile '<b>%1</b>' does not exist.", "Сервера «<b>%1</b>» нет в списке.").arg(profileName));
            }
        }

        OcSettings settings;
        const int currentIndex = settings.value("Profiles/currentIndex", -1).toInt();
        if (currentIndex != -1 && currentIndex < ui->serverList->count()) {
            ui->serverList->setCurrentIndex(currentIndex);
        }
        if (const int index = ui->serverList->findText(provisioned); !provisioned.isEmpty() && index != -1)
            ui->serverList->setCurrentIndex(index);
        if (m_killSwitch && ui->killSwitchCheckBox->isChecked()
            && !m_killSwitch->isArmed() && !qApp->property("previewMode").toBool())
            toggleKillSwitch(true);
    });

    // The gear opens the application settings; everything else the menu bar
    // offers is repeated at the bottom of that window.
    ui->settingsButton->setIcon(Appearance::settingsIcon(palette().color(QPalette::WindowText)));
    ui->settingsButton->setIconSize(QSize(20, 20));
    connect(ui->settingsButton, &QToolButton::clicked, this, &MainWindow::showPreferences);

    QMenu* serverProfilesMenu = new QMenu(this);
    serverProfilesMenu->addAction(ui->actionNewProfile);
    serverProfilesMenu->addAction(ui->actionNewProfileAdvanced);
    serverProfilesMenu->addAction(ui->actionEditSelectedProfile);
    serverProfilesMenu->addAction(ui->actionRemoveSelectedProfile);
    ui->serverListControl->setMenu(serverProfilesMenu);

    readSettings();
    // TODO: initial app window state machine
    m_appWindowStateMachine = new QStateMachine(this);

    QState* s111_normalWindow = new QState();
    m_appWindowStateMachine->addState(s111_normalWindow);
    s111_normalWindow->assignProperty(ui->actionRestore, "enabled", false);
    s111_normalWindow->assignProperty(ui->actionMinimize, "enabled", true);

    QState* s112_minimizedWindow = new QState();
    m_appWindowStateMachine->addState(s112_minimizedWindow);
#ifdef Q_OS_MACOS
    // On macOS a minimised window stays in the Dock like any other window, and
    // "hide to the menu bar" is a plain hide(). The two used to be combined:
    // the window was minimised and, 10 ms later, hidden while the animation
    // still ran. AppKit and Qt could then disagree about whether the window was
    // on screen, and when the system later brought it back the application
    // still treated it as hidden and painted nothing — an empty white window.
    Q_UNUSED(s112_minimizedWindow);
#else
    connect(s112_minimizedWindow, &QState::entered, [=]() {
        showMinimized();
        if (ui->actionMinimizeToTheNotificationArea->isChecked()) {
            QTimer::singleShot(10, this, SLOT(hide()));
        }
    });
    connect(s112_minimizedWindow, &QState::exited, [=]() {
        showMainWindow();
    });
#endif
    s112_minimizedWindow->assignProperty(ui->actionRestore, "enabled", true);
    s112_minimizedWindow->assignProperty(ui->actionMinimize, "enabled", false);

#ifdef Q_OS_MACOS
    // Starting hidden is decided before the window is first shown (startsHidden).
    m_appWindowStateMachine->setInitialState(s111_normalWindow);
#else
    if (ui->actionStartMinimized->isChecked()) {
        m_appWindowStateMachine->setInitialState(s112_minimizedWindow);
    } else {
        m_appWindowStateMachine->setInitialState(s111_normalWindow);
    }
#endif

    // TODO: move outside...
    class MinimizeEventTransition : public QEventTransition {
    public:
        MinimizeEventTransition(QMainWindow* mw, Qt::WindowState state)
            : QEventTransition(mw, QEvent::WindowStateChange)
            , m_mw(mw)
            , m_state(state)
        {
        }

    protected:
        bool eventTest(QEvent* e) override
        {
            if (!QEventTransition::eventTest(e)) {
                return false;
            }
            QStateMachine::WrappedEvent* we = static_cast<QStateMachine::WrappedEvent*>(e);
            if (we->event()->type() == QEvent::WindowStateChange) {
                return (m_mw->windowState() == m_state);
            }
            return false;
        }

    private:
        QMainWindow* m_mw;
        Qt::WindowState m_state;
    };
    // TODO: move outside...
    class RestoreEventTransition : public QEventTransition {
    public:
        RestoreEventTransition(QMainWindow* mw, Qt::WindowState state)
            : QEventTransition(mw, QEvent::WindowStateChange)
            , m_mw(mw)
            , m_state(state)
        {
        }

    protected:
        bool eventTest(QEvent* e) override
        {
            if (!QEventTransition::eventTest(e)) {
                return false;
            }
            QStateMachine::WrappedEvent* we = static_cast<QStateMachine::WrappedEvent*>(e);
            if (we->event()->type() == QEvent::WindowStateChange) {
                return (m_mw->windowState() == m_state);
            }
            return false;
        }

    private:
        QMainWindow* m_mw;
        Qt::WindowState m_state;
    };

    MinimizeEventTransition* minimizeEvent = new MinimizeEventTransition(this, Qt::WindowMinimized);
    minimizeEvent->setTargetState(s112_minimizedWindow);
    s111_normalWindow->addTransition(minimizeEvent);

    RestoreEventTransition* restoreEvent = new RestoreEventTransition(this, Qt::WindowNoState);
    restoreEvent->setTargetState(s111_normalWindow);
    s112_minimizedWindow->addTransition(restoreEvent);

    // start timer to check latest version
    QTimer::singleShot(4000, this, &MainWindow::tryCheckLatestVersion);

    m_appWindowStateMachine->start();
    retranslateUi();
    updateStatusHeader();
    fitWindowHeight();
}

// The window is a card: as tall as what it shows. Wrapped lines (an error, the
// values from the server) change that height, which a plain size hint misses.
void MainWindow::fitWindowHeight()
{
    QTimer::singleShot(0, this, [this] {
        auto layout = ui->centralWidget->layout();
        layout->activate();
        const int chrome = height() - ui->centralWidget->height();
        const int width = ui->centralWidget->width();
        const int content = layout->hasHeightForWidth() ? layout->totalHeightForWidth(width)
                                                        : layout->totalMinimumSize().height();
        if (content > 0 && content + chrome != height()) resize(this->width(), content + chrome);
    });
}

QWidget* MainWindow::previewView(const QString& name)
{
    if (!qApp->property("previewMode").toBool()) return this;
    if (name == "details" || name == "connected" || name == "panel") {
        ip = QStringLiteral("10.20.4.17"); dns = QStringLiteral("10.20.0.2");
        cstp_cipher = QStringLiteral("TLS 1.3 · AES-256-GCM"); dtls_cipher = QStringLiteral("DTLS 1.2 · AES-256-GCM");
        changeStatus(STATUS_CONNECTING);
        changeStatus(STATUS_CONNECTED);
        statsChanged(QStringLiteral("22 MB"), QStringLiteral("184 MB"), dtls_cipher);
        ui->vpnPhaseLabel->setText(ui->serverList->currentText() + QStringLiteral(" · ") + ip);
        ui->assignedLabel->setText(QStringLiteral("MTU 1406 · ") + Lang::t("link check every %1 s", "проверка связи каждые %1 с").arg(60)
            + QStringLiteral(" · ") + Lang::t("keepalive %1 s", "keepalive %1 с").arg(300)
            + QStringLiteral(" · ") + Lang::t("all traffic through the VPN", "весь трафик через VPN"));
        ui->killSwitchStatusLabel->setText(Lang::t("On — the network is reachable only through this VPN.",
            "Включено — сеть доступна только через этот VPN."));
        ui->killSwitchCheckBox->setEnabled(true);
        ui->killSwitchCheckBox->setChecked(true);
        ui->connectionButton->setEnabled(true);
        m_serviceResponding = true;
        updateServiceIndicator();
        if (name != "connected") ui->detailsToggle->setChecked(true);
        updateStatusHeader();
        fitWindowHeight();
    }
    if (name == "panel" && m_trayPanel) {
        syncTrayPanel();
        m_trayPanel->adjustSize();
        return m_trayPanel;
    }
    if (name == "server") {
        auto dialog = new ServerSettingsDialog(ui->serverList->currentText(), this);
        if (auto tabs = dialog->findChild<QTabWidget*>("serverSettingsTabs")) {
            bool ok = false;
            const int page = qEnvironmentVariableIntValue("OCGUI_PREVIEW_PAGE", &ok);
            if (ok) tabs->setCurrentIndex(page);
        }
        dialog->show();
        return dialog;
    }
    if (name == "diagnostics") {
        showDiagnostics();
        return m_diagnostics;
    }
    return this;
}

bool MainWindow::startsHidden() const
{
#ifdef Q_OS_MACOS
    return m_trayIcon && ui->actionStartMinimized->isChecked() && !qApp->property("previewMode").toBool();
#else
    return false; // the window-state machine minimises it after the first show
#endif
}

// State and visibility are two separate things. A window that the system puts
// on screen while the widget still counts as hidden is never painted, so every
// path that brings the window back goes through this one function, which sets
// both.
void MainWindow::showMainWindow()
{
    if (m_trayPanel) m_trayPanel->hide();
    setWindowState(windowState() & ~Qt::WindowMinimized);
    show();
    raise();
    activateWindow();
}

void MainWindow::hideToTray()
{
    hide();
}

void MainWindow::applicationActivated()
{
#ifdef Q_OS_MACOS
    // Launching the application activates it too; that must not undo "start hidden".
    if (QDateTime::currentMSecsSinceEpoch() - m_startedAt < 1500) return;
    if (QGuiApplication::applicationState() != Qt::ApplicationActive) return;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->isVisible() && widget->windowType() != Qt::ToolTip) return;
    }
    showMainWindow();
#endif
}

void MainWindow::updateStatusHeader()
{
    using Appearance::Status;
    bool blocked = false;
    if (m_networkClient)
        blocked = m_confirmedArmed && !m_serviceStatus.value("firewall").toObject().value("tunnel").toBool();
    else if (m_killSwitch)
        blocked = m_killSwitch->isArmed() && !m_killSwitch->hasTunnel();
    Status badge = Status::Off;
    QString title;
    switch (m_shownStatus) {
    case STATUS_CONNECTED:
        badge = Status::On; title = Lang::t("Connected", "Подключено"); break;
    case STATUS_CONNECTING:
        badge = m_blinkDim ? Status::BusyDim : Status::Busy; title = Lang::t("Connecting…", "Подключение…"); break;
    case STATUS_DISCONNECTING:
        badge = m_blinkDim ? Status::BusyDim : Status::Busy; title = Lang::t("Disconnecting…", "Отключение…"); break;
    default:
        badge = blocked ? Status::Blocked : Status::Off;
        title = blocked ? Lang::t("Internet is blocked", "Интернет заблокирован") : Lang::t("Not connected", "Не подключено");
        break;
    }
    ui->iconLabel->setPixmap(Appearance::statusPixmap(badge, 44));
    ui->statusTitleLabel->setText(title);
    if (m_trayPanel) m_trayPanel->badge->setPixmap(Appearance::statusPixmap(badge, 32));
    syncTrayPanel();
}

// The panel shows what the main window shows; it keeps no state of its own.
void MainWindow::syncTrayPanel()
{
    if (!m_trayPanel) return;
    auto panel = m_trayPanel;
    const auto before = panel->sizeHint();
    panel->title->setText(ui->statusTitleLabel->text());
    panel->subtitle->setText(ui->vpnPhaseLabel->text());
    panel->subtitle->setVisible(!ui->vpnPhaseLabel->text().isEmpty());
    {
        QSignalBlocker blocker(panel->servers);
        panel->servers->setCurrentIndex(ui->serverList->currentIndex());
    }
    panel->servers->setEnabled(ui->serverList->isEnabled());
    panel->servers->setVisible(ui->serverList->count() > 0);
    panel->action->setText(ui->connectionButton->text());
    panel->action->setEnabled(ui->connectionButton->isEnabled());
    const bool hasError = !ui->vpnErrorLabel->isHidden() && !ui->vpnErrorLabel->text().isEmpty();
    panel->error->setText(ui->vpnErrorLabel->text());
    panel->error->setVisible(hasError);
    {
        QSignalBlocker blocker(panel->killSwitch);
        panel->killSwitch->setChecked(ui->killSwitchCheckBox->isChecked());
    }
    panel->killSwitch->setEnabled(ui->killSwitchCheckBox->isEnabled());
    panel->killSwitch->setVisible(!ui->killSwitchCheckBox->isHidden());
    panel->killSwitchLabel->setVisible(!ui->killSwitchCheckBox->isHidden());
    QString details = ui->killSwitchStatusLabel->text();
    if (m_shownStatus == STATUS_CONNECTED && !ui->downloadLabel->text().isEmpty())
        details = QStringLiteral("↓ %1 · ↑ %2").arg(ui->downloadLabel->text(), ui->uploadLabel->text());
    panel->details->setText(details);
    if (panel->isVisible() && panel->sizeHint() != before) panel->adjustSize();
}

void MainWindow::toggleTrayPanel()
{
    if (!m_trayPanel || !m_trayIcon) return;
    if (m_trayPanel->isVisible()) { m_trayPanel->hide(); return; }
    // The click that closed the panel is the same click that reports here.
    if (QDateTime::currentMSecsSinceEpoch() - m_trayPanel->hiddenAt < 300) return;
    syncTrayPanel();
    m_trayPanel->showNear(m_trayIcon->geometry());
}

// Every static caption of the main window, its menus and the tray, in the
// chosen language. Called again when the language is changed.
void MainWindow::retranslateUi()
{
    using Lang::t;
    ui->menuFile->setTitle(t("&Server", "&Сервер"));
    ui->menuHelp->setTitle(t("&Help", "&Справка"));
    ui->actionNewProfile->setText(t("&Add a server…", "&Добавить сервер…"));
    ui->actionNewProfileAdvanced->setText(t("Add a server with all settings…", "Добавить сервер со всеми настройками…"));
    ui->actionEditSelectedProfile->setText(t("Server &settings…", "&Настройки сервера…"));
    ui->actionRemoveSelectedProfile->setText(t("&Remove the server…", "&Удалить сервер…"));
    ui->actionPreferences->setText(t("Application settings…", "Настройки приложения…"));
    ui->actionQuit->setText(t("&Quit", "&Выйти"));
    ui->actionDiagnostics->setText(t("&Diagnostics…", "&Диагностика…"));
    ui->actionCheckForUpdates->setText(t("Check for &updates…", "Проверить &обновления…"));
    ui->actionLicense->setText(t("&Licenses", "&Лицензии"));
    ui->actionAbout->setText(t("&About", "&О программе"));
    ui->actionMinimize->setText(t("Mi&nimize", "&Свернуть"));
    ui->actionRestore->setText(t("&Open the window", "&Открыть окно"));
    for (auto action : {ui->actionNewProfile, ui->actionNewProfileAdvanced, ui->actionEditSelectedProfile,
             ui->actionRemoveSelectedProfile, ui->actionAbout, ui->actionMinimize, ui->actionRestore}) {
        action->setToolTip({});
        action->setStatusTip({});
    }

    ui->serverList->setToolTip(t("A saved server, or type an address to add a new one",
        "Сохранённый сервер — или введите адрес, чтобы добавить новый"));
    ui->serverList->lineEdit()->setPlaceholderText(t("Server address, for example vpn.example.com",
        "Адрес сервера, например vpn.example.com"));
    ui->serverListControl->setText(QStringLiteral("⋯"));
    ui->serverListControl->setToolTip(t("Add, set up or remove a server", "Добавить, настроить или удалить сервер"));
    ui->serverListControl->setAccessibleName(ui->serverListControl->toolTip());
    ui->killSwitchTitleLabel->setText(t("Block the internet without VPN", "Блокировать интернет без VPN"));
    const auto killSwitchHelp = t(
        "On: the network works only through the chosen VPN, and stays blocked if the VPN drops. Off: ordinary network access.",
        "Включено: сеть работает только через выбранный VPN и остаётся закрытой, если VPN оборвётся. Выключено: обычный доступ к сети.");
    ui->killSwitchCheckBox->setText({});
    ui->killSwitchCheckBox->setAccessibleName(ui->killSwitchTitleLabel->text());
    ui->killSwitchCheckBox->setToolTip(killSwitchHelp);
    ui->killSwitchTitleLabel->setToolTip(killSwitchHelp);
    ui->killSwitchOffButton->setText(t("Remove the block", "Снять блокировку"));
    ui->killSwitchOffButton->setToolTip(t(
        "Turns the block off even after a failed attempt to turn it on or restore it. Rules of other programs are not touched.",
        "Выключает блокировку даже после неудачного включения или восстановления. Правила других программ не затрагиваются."));
    ui->settingsButton->setToolTip(t("Application settings", "Настройки приложения"));
    ui->settingsButton->setAccessibleName(ui->settingsButton->toolTip());
    ui->assignedLabelText->setText(t("From the server", "От сервера"));
    ui->assignedLabelText->setToolTip(t(
        "What the server assigned to this connection. A setting left on \"auto\" takes its value from here.",
        "Что сервер назначил этому соединению. Настройка, оставленная в положении «авто», берёт значение отсюда."));
    ui->detailsToggle->setText(t("Connection details", "Сведения о соединении"));
    ui->ipV4LabelText->setText(QStringLiteral("IPv4"));
    ui->ipV6LabelText->setText(QStringLiteral("IPv6"));
    ui->dnsLabelText->setText(QStringLiteral("DNS"));
    ui->cipherCSTPLabelText->setText(t("Encryption", "Шифрование"));
    ui->cipherDTLSLabelText->setText(t("Fast channel", "Быстрый канал"));
    ui->downloadLabelText->setText(t("Received", "Получено"));
    ui->uploadLaberText->setText(t("Sent", "Отправлено"));

    if (m_trayIcon) {
        m_openWindowAction->setText(t("Open the window", "Открыть окно"));
        m_disconnectAction->setText(t("Disconnect", "Отключиться"));
        if (m_trayPanel) {
            m_trayPanel->killSwitchLabel->setText(ui->killSwitchTitleLabel->text());
            m_trayPanel->killSwitch->setAccessibleName(ui->killSwitchTitleLabel->text());
            m_trayPanel->killSwitch->setToolTip(killSwitchHelp);
            m_trayPanel->openWindow->setText(t("Open the window", "Открыть окно"));
            m_trayPanel->quit->setText(t("Quit", "Выйти"));
        }
    }
    // Captions that depend on the state.
    if (m_shownStatus == STATUS_DISCONNECTED)
        ui->connectionButton->setText(t("Connect", "Подключиться"));
    else if (m_shownStatus == STATUS_CONNECTED)
        ui->connectionButton->setText(t("Disconnect", "Отключиться"));
    else if (m_shownStatus == STATUS_CONNECTING)
        ui->connectionButton->setText(t("Cancel", "Отменить"));
    if (m_networkClient && !m_serviceStatus.isEmpty()) applyServiceStatus(m_serviceStatus);
    else if (qApp->property("previewMode").toBool()) {
        ui->killSwitchStatusLabel->setText(t("Preview — the network is not changed.", "Просмотр интерфейса — сеть не изменяется."));
        ui->vpnPhaseLabel->setText(t("Choose a server and connect.", "Выберите сервер и подключитесь."));
    }
    updateServiceIndicator();
    updateStatusHeader();
}

static void term_thread(MainWindow* m, SOCKET* fd)
{
    char cmd = OC_CMD_CANCEL;

    if (*fd != INVALID_SOCKET) {
        m->vpn_status_changed(STATUS_DISCONNECTING);
        int ret = pipe_write(*fd, &cmd, 1);
        if (ret < 0) {
            Logger::instance().addMessage(QObject::tr("term_thread: IPC error: %1").arg(net_errno));
        }
        *fd = INVALID_SOCKET;
        ms_sleep(200);
    } else {
        m->vpn_status_changed(STATUS_DISCONNECTED);
    }
}

MainWindow::~MainWindow()
{
    cancelDialogsQuietly();
    int counter = 10;
    if (this->timer->isActive()) {
        timer->stop();
    }

    if (this->futureWatcher.isRunning() == true) {
        term_thread(this, &this->cmd_fd);
    }
    while (this->futureWatcher.isRunning() == true && counter > 0) {
        ms_sleep(200);
        counter--;
    }
    if (m_killSwitch && this->futureWatcher.isRunning())
        this->futureWatcher.future().waitForFinished();
    if (m_killSwitchBusy)
        m_killSwitchOperation.waitForFinished();
    m_killSwitchVerification.waitForFinished();

    writeSettings();

    delete ui;
    delete timer;
    delete blink_timer;
    delete manager;
    delete m_trayPanel;
    delete m_killSwitch; // Deliberately does NOT disable protection.
}

void MainWindow::initializeNetworkClient(NetworkClient* client)
{
    m_networkClient = client ? client : new NetworkClient(this);
    m_networkClient->setParent(this);
    ui->killSwitchStatusLabel->setText(Lang::t("Contacting the system service…", "Подключение к системной службе…"));
    connect(ui->killSwitchCheckBox, &QCheckBox::toggled, this, &MainWindow::toggleKillSwitch);
    connect(m_networkClient, &NetworkClient::statusChanged, this, &MainWindow::applyServiceStatus);
    connect(m_networkClient, &NetworkClient::healthChanged, this, [this](bool responding, qint64 latency) {
        m_serviceResponding = responding; m_serviceLatency = latency;
        updateServiceIndicator();
    });
    connect(m_networkClient, &NetworkClient::unavailable, this, [this](const QString& error) {
        m_connectRequestPending = false;
        m_serviceResponding = false; updateServiceIndicator();
        ui->killSwitchStatusLabel->setText(error);
        // Keep the last confirmed indicator. Losing IPC never means OFF.
        {
            QSignalBlocker blocker(ui->killSwitchCheckBox);
            ui->killSwitchCheckBox->setChecked(m_confirmedArmed);
        }
        // The tunnel lives in the service. Without the service nothing
        // confirms a connection, and a pending question cannot be answered.
        cancelDialogsQuietly();
        if (m_remoteVpnState != STATUS_DISCONNECTED && m_remoteVpnState != -1) {
            m_remoteVpnState = STATUS_DISCONNECTED;
            // Losing the service is not the VPN dropping: it may still be up there.
            m_wasConnected = false; m_recovering = false; m_reconnectTimer->stop();
            changeStatus(STATUS_DISCONNECTED);
        }
        ui->vpnPhaseLabel->setText(Lang::t("State unknown — the service is not available",
            "Состояние неизвестно — служба недоступна"));
        updateStatusHeader();
    });
    connect(m_networkClient, &NetworkClient::notification, this, [this](const QJsonObject& event) {
        const auto kind = event.value("event").toString();
        if (kind == "error") {
            connectionError(event.value("message").toString());
        } else if (kind == "stats") {
            statsChanged(normalize_byte_size(event.value("tx").toString().toULongLong()),
                normalize_byte_size(event.value("rx").toString().toULongLong()), event.value("dtls").toString());
        } else if (kind == "auth") {
            auto dialog = new QInputDialog(this);
            dialog->setWindowTitle(event.value("title").toString());
            dialog->setWindowModality(Qt::NonModal);
            const auto label = event.value("label").toString();
            const auto message = event.value("message").toString();
            dialog->setLabelText((message.isEmpty() ? label : message + "\n\n" + label).toHtmlEscaped());
            QStringList choices;
            for (const auto& choice : event.value("choices").toArray()) choices << choice.toString();
            if (!choices.isEmpty()) {
                dialog->setComboBoxItems(choices); dialog->setComboBoxEditable(false);
            } else dialog->setTextEchoMode(event.value("secret").toBool() ? QLineEdit::Password : QLineEdit::Normal);
            connect(this, &MainWindow::cancelAuthDialogs, dialog, &QDialog::reject);
            connect(dialog, &QDialog::finished, this, [this, dialog, event](int result) {
                // Closing the sign-in window is the user's "no": do not ask again by ourselves.
                if (result != QDialog::Accepted && !m_dialogsCancelledByCode) m_userDisconnect = true;
                m_networkClient->request("auth", {{"challenge", event.value("challenge")},
                    {"accepted", result == QDialog::Accepted},
                    {"answer", result == QDialog::Accepted ? dialog->textValue() : QString()}});
                dialog->setTextValue({}); dialog->deleteLater();
            });
            dialog->show();
        } else if (kind == "progress") {
            Logger::instance().addMessage(event.value("message").toString());
        }
    });
    QTimer::singleShot(0, m_networkClient, &NetworkClient::start);
}

void MainWindow::applyServiceStatus(const QJsonObject& status)
{
    m_serviceStatus = status; updateServiceIndicator();
    const auto firewall = status.value("firewall").toObject();
    m_confirmedArmed = firewall.value("armed").toBool();
    const bool busy = firewall.value("busy").toBool();
    {
        QSignalBlocker blocker(ui->killSwitchCheckBox);
        ui->killSwitchCheckBox->setChecked(busy ? firewall.value("requested").toBool() : m_confirmedArmed);
    }
    QString text;
    if (busy) text = firewall.value("requested").toBool() ? Lang::t("Turning the block on…", "Включение блокировки…")
        : Lang::t("Turning the block off…", "Выключение блокировки…");
    else if (!firewall.value("error").toString().isEmpty()) {
        text = !m_confirmedArmed && firewall.value("verified").toBool()
            ? (firewall.value("errorAction").toString() == "disable"
                ? Lang::t("The block is off; its state could not be saved: %1", "Блокировка снята; ошибка сохранения состояния: %1")
                : Lang::t("The block is off. It could not be turned on: %1", "Блокировка выключена. Не удалось включить: %1"))
                .arg(serviceErrorText(firewall.value("error").toString()))
            : Lang::t("The state of protection is not confirmed: %1", "Состояние защиты не подтверждено: %1")
                .arg(serviceErrorText(firewall.value("error").toString()));
    }
    else if (!firewall.value("verified").toBool())
        text = Lang::t("Waiting for the system protection check…", "Ожидание проверки системной защиты…");
    else if (!m_confirmedArmed)
        text = Lang::t("Off — the internet works without VPN too.", "Выключено — интернет работает и без VPN.");
    else text = firewall.value("tunnel").toBool()
        ? Lang::t("On — the network is reachable only through this VPN.", "Включено — сеть доступна только через этот VPN.")
        : Lang::t("The internet is blocked. Connect to VPN or turn the block off.",
            "Интернет заблокирован. Подключите VPN или выключите блокировку.");
    ui->killSwitchStatusLabel->setText(text);
    ui->killSwitchStatusLabel->setToolTip(text);
    // The explicit OFF button is a way out when the switch could not do its job.
    // (Not while the state is merely being checked, or it would flash at every start.)
    ui->killSwitchOffButton->setVisible(!busy && !firewall.value("error").toString().isEmpty());
    const auto vpn = status.value("vpn").toObject();
    const auto state = vpn.value("state").toString();
    const auto phase = vpn.value("phase").toString();
    QString phaseText;
    if (state == "connected") {
        phaseText = ui->serverList->currentText();
        if (!vpn.value("ip").toString().isEmpty()) phaseText += QStringLiteral(" · ") + vpn.value("ip").toString();
    } else if (state == "disconnected") {
        phaseText = m_confirmedArmed
            ? Lang::t("The network opens once the VPN is connected.", "Сеть откроется после подключения к VPN.")
            : Lang::t("Choose a server and connect.", "Выберите сервер и подключитесь.");
    } else {
        phaseText = state == "disconnecting" ? Lang::t("Closing the connection", "Закрытие соединения")
            : phase == "credentials" ? Lang::t("Waiting for your login or password", "Ожидание логина или пароля")
            : phase == "authenticating" ? Lang::t("Waiting for the sign-in server", "Ожидание ответа сервера авторизации")
            : phase == "tunnel" ? Lang::t("Setting up the tunnel", "Создание туннеля")
            : phase == "login" ? Lang::t("Contacting the sign-in server", "Соединение с сервером входа")
            : Lang::t("Preparing", "Подготовка подключения");
        phaseText += Lang::t(" · %1 s", " · %1 с").arg(vpn.value("phaseElapsedMs").toString().toLongLong() / 1000);
    }
    ui->vpnPhaseLabel->setText(phaseText);
    const int next = state == "connected" ? STATUS_CONNECTED : state == "connecting" ? STATUS_CONNECTING
        : state == "disconnecting" ? STATUS_DISCONNECTING : STATUS_DISCONNECTED;
    {
        // Numbers the server assigned: what "auto" in the server settings resolves to.
        const auto assigned = vpn.value("server").toObject();
        QStringList parts;
        if (const int mtu = assigned.value("mtu").toInt(); mtu > 0) parts << QStringLiteral("MTU %1").arg(mtu);
        if (const int dpd = assigned.value("dpd").toInt(); dpd > 0)
            parts << Lang::t("link check every %1 s", "проверка связи каждые %1 с").arg(dpd);
        if (const int keepalive = assigned.value("keepalive").toInt(); keepalive > 0)
            parts << Lang::t("keepalive %1 s", "keepalive %1 с").arg(keepalive);
        if (const int idle = assigned.value("idleTimeout").toInt(); idle > 0)
            parts << Lang::t("disconnects after %1 min idle", "отключение через %1 мин простоя").arg(qMax(1, idle / 60));
        if (assigned.contains("routes")) {
            const int networks = assigned.value("routes").toInt();
            parts << (networks > 0 ? Lang::t("%1 networks through the VPN", "через VPN — сетей: %1").arg(networks)
                                   : Lang::t("all traffic through the VPN", "весь трафик через VPN"));
        }
        const auto text = state == "connected" ? parts.join(QStringLiteral(" · ")) : QString();
        if (text != ui->assignedLabel->text()) {
            ui->assignedLabel->setText(text);
            fitWindowHeight();
        }
    }
    dns = vpn.value("dns").toString(); ip = vpn.value("ip").toString(); ip6 = vpn.value("ip6").toString();
    cstp_cipher = vpn.value("cstp").toString(); dtls_cipher = vpn.value("dtls").toString();
    if (next != m_remoteVpnState) {
        // Connected may be the first snapshot after reopening the GUI.
        if (next == STATUS_CONNECTED && m_remoteVpnState != STATUS_CONNECTING) changeStatus(STATUS_CONNECTING);
        m_remoteVpnState = next;
        changeStatus(next);
    }
    updateStatusHeader();
}

void MainWindow::updateServiceIndicator()
{
    const auto service = m_serviceStatus.value("service").toObject();
    const auto version = service.value("version").toString();
    const bool mismatch = !version.isEmpty() && version != QStringLiteral(PROJECT_VERSION);
    const auto color = !m_serviceResponding ? "#c0392b" : mismatch ? "#b7791f" : "#22863a";
    const auto label = !m_serviceResponding ? Lang::t("Service: no reply — reconnecting…", "Служба: нет ответа — переподключение…")
        : mismatch ? Lang::t("Service: replies, update required", "Служба: отвечает, требуется обновление")
        : Lang::t("Service: replies", "Служба: отвечает");
    QString details;
    if (m_serviceResponding) {
        if (!version.isEmpty()) details += " · v" + version;
        if (m_serviceLatency >= 0) details += Lang::t(" · %1 ms", " · %1 мс").arg(m_serviceLatency);
    }
    ui->serviceStatusLabel->setText(QString("<span style='color:%1'>●</span> %2%3")
        .arg(color, label.toHtmlEscaped(), details.toHtmlEscaped()));
    ui->serviceStatusLabel->setAccessibleName(label + details);
    ui->serviceStatusLabel->setToolTip(Lang::t(
        "The background service that makes the VPN connection and blocks the network. Checked every 2 seconds. PID: %1. Running for %2 s. This line does not confirm that the block is on.",
        "Фоновая служба, которая устанавливает VPN-соединение и блокирует сеть. Проверяется каждые 2 секунды. PID: %1. Время работы: %2 с. Эта строка не подтверждает включение блокировки.")
        .arg(service.value("pid").toString()).arg(service.value("uptimeMs").toString().toLongLong() / 1000));
}

// Everything support may ask for, in one window: the log and the state of the
// background service. Nothing here changes the connection.
void MainWindow::showDiagnostics()
{
    if (m_diagnostics) {
        m_diagnostics->show(); m_diagnostics->raise(); m_diagnostics->activateWindow();
        return;
    }
    using Lang::t;
    auto dialog = new QDialog(this);
    m_diagnostics = dialog;
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setObjectName("diagnosticsDialog");
    dialog->setWindowTitle(t("Diagnostics", "Диагностика"));
    dialog->setWindowModality(Qt::NonModal);
    dialog->setStyleSheet(Appearance::styleSheet());
    dialog->resize(720, 480);
    auto layout = new QVBoxLayout(dialog);

    auto intro = new QLabel(t(
        "For finding the cause of a problem. Copy everything and send it to your administrator. Passwords are never written here.",
        "Для поиска причины сбоя. Скопируйте всё и отправьте администратору. Пароли сюда не записываются."), dialog);
    intro->setWordWrap(true);
    intro->setProperty("role", "muted");
    layout->addWidget(intro);

    auto tabs = new QTabWidget(dialog);
    auto log = new LogDialog(dialog);
    log->setWindowFlags(Qt::Widget);
    // The embedded log keeps its list; its own buttons give way to "Copy everything".
    if (auto side = log->findChild<QFrame*>("frame")) side->hide();
    tabs->addTab(log, t("Log", "Журнал"));
    auto text = new QPlainTextEdit(dialog);
    text->setReadOnly(true);
    text->setObjectName("serviceDiagnosticsText");
    text->setPlainText(QString::fromUtf8(QJsonDocument(m_serviceStatus).toJson(QJsonDocument::Indented)));
    tabs->addTab(text, t("Service", "Служба"));
    layout->addWidget(tabs, 1);

    auto detailed = new QCheckBox(dialog);
    detailed->setObjectName("detailedLogBox");
    detailed->setChecked(get_log_level() >= PRG_DEBUG);
    connect(detailed, &QCheckBox::toggled, this, [this](bool on) {
        (on ? ui->actionDebug : ui->actionInfo)->setChecked(true);
        OcSettings settings;
        settings.setValue("Settings/logLevel", get_log_level());
    });
    layout->addWidget(SettingRow::create(t("Detailed log", "Подробный журнал"),
        t("Records every step of the next connection. Turn on before reproducing a problem, turn off afterwards.",
          "Записывает каждый шаг следующего подключения. Включите перед повторением сбоя, потом выключите."),
        detailed, false, false, dialog));

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
    buttons->button(QDialogButtonBox::Close)->setText(t("Close", "Закрыть"));
    auto copy = buttons->addButton(t("Copy everything", "Скопировать всё"), QDialogButtonBox::ActionRole);
    QPointer<QPlainTextEdit> output(text);
    QPointer<LogDialog> logView(log);
    connect(copy, &QPushButton::clicked, dialog, [output, logView] {
        QStringList lines;
        lines << QStringLiteral("%1 %2").arg(QStringLiteral(APP_NAME), QStringLiteral(PROJECT_VERSION));
        if (logView) {
            if (auto list = logView->findChild<QListWidget*>("listWidget"))
                for (int row = 0; row < list->count(); ++row) lines << list->item(row)->text();
        }
        if (output) lines << QString() << output->toPlainText();
        QGuiApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
    });
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::close);
    layout->addWidget(buttons);
    dialog->show();
    if (!m_networkClient) return;
    m_networkClient->request("diagnostics", {}, [output](const QJsonObject& result, const QString& error) {
        if (!output) return;
        output->appendPlainText(error.isEmpty()
            ? QString::fromUtf8(QJsonDocument(result).toJson(QJsonDocument::Indented)) : serviceErrorText(error));
    });
}

// Application-wide settings, each with a sentence saying what it does.
void MainWindow::showPreferences()
{
    using Lang::t;
    QDialog dialog(this);
    dialog.setObjectName("preferencesDialog");
    dialog.setWindowTitle(t("Application settings", "Настройки приложения"));
    dialog.setStyleSheet(Appearance::styleSheet());
    dialog.setMinimumWidth(460);
    auto layout = new QVBoxLayout(&dialog);

    auto keepRunning = new QCheckBox(&dialog);
    keepRunning->setObjectName("keepRunningBox");
    keepRunning->setChecked(ui->actionMinimizeTheApplicationInsteadOfClosing->isChecked());
    layout->addWidget(SettingRow::create(t("Keep running when the window is closed", "Не завершать работу при закрытии окна"),
        t("The VPN stays connected and the icon stays next to the clock. Off: closing the window disconnects the VPN and quits.",
          "VPN остаётся подключённым, значок остаётся возле часов. Выключено: закрытие окна отключает VPN и завершает приложение."),
        keepRunning, false, false, &dialog));

#ifndef Q_OS_MACOS
    auto hideMinimized = new QCheckBox(&dialog);
    hideMinimized->setObjectName("hideMinimizedBox");
    hideMinimized->setChecked(ui->actionMinimizeToTheNotificationArea->isChecked());
    layout->addWidget(SettingRow::create(t("Hide the minimised window from the taskbar", "Убирать свёрнутое окно с панели задач"),
        t("A minimised window leaves only the icon next to the clock.",
          "От свёрнутого окна остаётся только значок возле часов."),
        hideMinimized, false, false, &dialog));
#endif

    auto startHidden = new QCheckBox(&dialog);
    startHidden->setObjectName("startHiddenBox");
    startHidden->setChecked(ui->actionStartMinimized->isChecked());
    layout->addWidget(SettingRow::create(t("Start without a window", "Запускаться без окна"),
        t("On launch only the icon next to the clock appears. Click it to connect or to open the window.",
          "При запуске появляется только значок возле часов. Щёлкните по нему, чтобы подключиться или открыть окно."),
        startHidden, false, false, &dialog));

    auto reconnect = new QCheckBox(&dialog);
    reconnect->setObjectName("autoReconnectBox");
    reconnect->setChecked(m_autoReconnect);
    layout->addWidget(SettingRow::create(t("Restore the VPN after it drops", "Восстанавливать VPN после обрыва"),
        t("When the connection ends by itself — after sleep, on another network, after a failure — the application connects again. "
          "You are asked for the password only if the server wants a new sign-in. A connection you ended yourself stays off.",
          "Если соединение прервалось само — после сна, в другой сети, из-за сбоя, — приложение подключается заново. "
          "Пароль спросит, только если сервер потребует войти снова. Соединение, которое вы отключили сами, не восстанавливается."),
        reconnect, false, false, &dialog));

    auto language = new QComboBox(&dialog);
    language->setObjectName("languageBox");
    language->addItem(t("As in the system", "Как в системе"), "system");
    language->addItem(QStringLiteral("Русский"), "ru");
    language->addItem(QStringLiteral("English"), "en");
    language->setCurrentIndex(qMax(0, language->findData(Lang::choiceStorage())));
    layout->addWidget(SettingRow::create(t("Language", "Язык"),
        t("The language of this application's windows and messages.",
          "Язык окон и сообщений этого приложения."),
        language, false, false, &dialog));

    // The rest of the menu, for those who came here through the gear.
    layout->addWidget(SettingRow::separator(&dialog));
    auto more = new QHBoxLayout;
    more->setSpacing(4);
    QAction* afterwards = nullptr;
    for (QAction* action : {ui->actionDiagnostics, ui->actionCheckForUpdates, ui->actionLicense, ui->actionAbout}) {
        auto link = new QPushButton(action->text().remove(QLatin1Char('&')), &dialog);
        link->setObjectName(QStringLiteral("link_") + action->objectName());
        link->setProperty("role", "link");
        link->setFlat(true);
        link->setCursor(Qt::PointingHandCursor);
        // Close the settings first: these windows belong to the main window.
        connect(link, &QPushButton::clicked, &dialog, [&dialog, &afterwards, action] {
            afterwards = action;
            dialog.reject();
        });
        more->addWidget(link);
    }
    more->addStretch(1);
    layout->addLayout(more);

    layout->addStretch(1);
    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    buttons->button(QDialogButtonBox::Ok)->setText(t("Save", "Сохранить"));
    buttons->button(QDialogButtonBox::Cancel)->setText(t("Cancel", "Отмена"));
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    if (dialog.exec() != QDialog::Accepted) {
        if (afterwards) QTimer::singleShot(0, afterwards, &QAction::trigger);
        return;
    }

    ui->actionMinimizeTheApplicationInsteadOfClosing->setChecked(keepRunning->isChecked());
#ifndef Q_OS_MACOS
    ui->actionMinimizeToTheNotificationArea->setChecked(hideMinimized->isChecked());
#endif
    ui->actionStartMinimized->setChecked(startHidden->isChecked());
    m_autoReconnect = reconnect->isChecked();
    if (!m_autoReconnect) { m_recovering = false; m_reconnectTimer->stop(); }
    const auto chosen = language->currentData().toString();
    const bool languageChanged = chosen != Lang::choiceStorage();
    Lang::setChoice(chosen);
    OcSettings settings;
    settings.setValue("Settings/language", chosen);
    writeSettings();
    if (languageChanged) retranslateUi();
}

void MainWindow::killSwitchError(const QString& error)
{
    emit killSwitchErrorChanged(error);
}

void MainWindow::connectionError(const QString& error)
{
    emit connectionErrorChanged(error);
}

void MainWindow::toggleKillSwitch(bool enabled)
{
    if (m_networkClient) {
        StoredServer profile;
        QString name = ui->serverList->currentText();
        QString gateway = enabled ? (profile.load(name) ? profile.get_server_gateway() : name) : QString();
        if (!gateway.isEmpty() && !gateway.contains("://")) gateway.prepend("https://");
        ui->killSwitchStatusLabel->setText(enabled ? Lang::t("Turning the block on…", "Включение блокировки…")
            : Lang::t("Turning the block off…", "Выключение блокировки…"));
        m_networkClient->request("firewall", {{"enabled", enabled}, {"gateway", gateway}},
            [this](const QJsonObject&, const QString& error) {
                if (!error.isEmpty()) {
                    QSignalBlocker blocker(ui->killSwitchCheckBox);
                    ui->killSwitchCheckBox->setChecked(m_confirmedArmed);
                    ui->killSwitchStatusLabel->setText(error);
                }
            });
        return;
    }
    if (!m_killSwitch)
        return;
    m_killSwitch->requestEnabled(enabled);
    if (m_killSwitchBusy)
        return; // Keep the latest checkbox value; finish applies it next.
    QString gateway;
    if (enabled) {
        StoredServer profile;
        QString profileName = ui->serverList->currentText();
        if (profile.load(profileName) != 0)
            gateway = profile.get_server_gateway();
        if (gateway.isEmpty())
            gateway = ui->serverList->currentText();
        if (!gateway.isEmpty() && !gateway.contains("://"))
            gateway.prepend("https://");
    }
    m_killSwitchBusy = true;
    ui->killSwitchStatusLabel->setText(enabled ? Lang::t("Enabling protection…", "Включение блокировки…") : Lang::t("Disabling protection…", "Выключение блокировки…"));
    auto watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, enabled] {
        const auto error = watcher->result();
        watcher->deleteLater();
        m_killSwitchBusy = false;
        m_killSwitchError = error;
        if (ui->killSwitchCheckBox->isChecked() != enabled) {
            toggleKillSwitch(ui->killSwitchCheckBox->isChecked());
            return;
        }
        const bool armed = m_killSwitch->isArmed();
        {
            QSignalBlocker blocker(ui->killSwitchCheckBox);
            ui->killSwitchCheckBox->setChecked(armed);
        }
        m_killSwitch->requestEnabled(armed);
        OcSettings settings;
        settings.setValue("Settings/killSwitch", armed);
        refreshKillSwitch();
        if (m_connectAfterKillSwitch) {
            m_connectAfterKillSwitch = false;
            on_connectClicked();
        }
    });
    m_killSwitchOperation = QtConcurrent::run([this, enabled, gateway] {
        QString error;
        if (enabled)
            m_killSwitch->arm(QUrl(gateway), error);
        else
            m_killSwitch->disable(error);
        return error;
    });
    watcher->setFuture(m_killSwitchOperation);
}

void MainWindow::refreshKillSwitch()
{
    if (!m_killSwitch || m_killSwitchBusy)
        return;
    if (qApp->property("previewMode").toBool()) {
        ui->killSwitchCheckBox->setEnabled(false);
        ui->killSwitchStatusLabel->setText(Lang::t("Preview — connection and firewall controls are disabled.", "Просмотр интерфейса — сеть не изменяется."));
        return;
    }
    ui->killSwitchCheckBox->setEnabled(true);
    QString text;
    QString detail = m_killSwitchError;
    if (m_killSwitch->isArmed()) {
        if (detail.isEmpty()) {
            text = m_killSwitch->hasTunnel()
                ? Lang::t("Protected — traffic outside this VPN is blocked.", "Включено — сеть доступна только через этот VPN.")
                : Lang::t("Internet blocked — connect to VPN or turn off Kill switch.", "Интернет заблокирован. Подключите VPN или выключите блокировку.");
        }
    } else if (detail.isEmpty()) {
        text = ui->killSwitchCheckBox->isChecked()
            ? Lang::t("Protection has not been armed. Re-enable Kill switch to retry.", "Блокировка не включилась. Переключите её ещё раз, чтобы повторить.")
            : Lang::t("Off — internet access is allowed without VPN.", "Выключено — интернет работает и без VPN.");
    }
    if (!detail.isEmpty())
        text = Lang::t("Protection not confirmed: %1", "Состояние защиты не подтверждено: %1").arg(detail);
    ui->killSwitchStatusLabel->setText(text);
    ui->killSwitchStatusLabel->setToolTip(text);
    ui->killSwitchStatusLabel->setAccessibleDescription(text);
}

void MainWindow::checkLatestVersion() const
{
    QNetworkRequest req(QUrl(GITLAB_LATEST_RELEASE_URL));

    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);

    connect(manager, &QNetworkAccessManager::finished,
            this, &MainWindow::gotLatestVersion);

    Logger::instance().addMessage(QObject::tr("Checking for current version"));
    manager->get(req);
}

void MainWindow::tryCheckLatestVersion()
{
    if (qApp->property("previewMode").toBool() || m_networkClient
        || (m_killSwitch && m_killSwitch->isArmed()))
        return;
    time_t now = time(0);

    // Check during start up only a time every a few days to avoid
    // overloading gitlab.
    if (last_check_time == 0) {
        OcSettings settings;
        last_check_time = settings.value("Settings/last-check-time").toLongLong();
    }

    if (now - last_check_time < 5*86400) {
        Logger::instance().addMessage(QObject::tr("Skipping automatic check for current version"));
        return;
    }

    checkLatestVersion();
}

void MainWindow::gotLatestVersion(QNetworkReply *reply)
{
    QString version;
    version = reply->rawHeader("Location");

    Logger::instance().addMessage(QObject::tr("Version location: %1").arg(version));

    if (version.isEmpty() != true) {
        qsizetype n=version.lastIndexOf("/");
        if (n != -1) {
            // skip '/v'
            this->latest_version = version.mid(n+2);
            Logger::instance().addMessage(QObject::tr("Latest available version is %1, current %2").arg(this->latest_version).arg(INTERNAL_PROJECT_VERSION));

            if (m_trayIcon && m_trayIcon->supportsMessages() && latest_version.compare(INTERNAL_PROJECT_VERSION) != 0) {
                m_trayIcon->showMessage(Lang::t("New version available", "Доступна новая версия"), Lang::t("%1 version %2 is available!", "Доступна версия %2 приложения %1.").arg(QLatin1String(PRODUCT_NAME_SHORT)).arg(this->latest_version));
            }
        } else {
            Logger::instance().addMessage(QObject::tr("Unable to identify current version from %1").arg(version));
        }
    } else {
        Logger::instance().addMessage(QObject::tr("Unable to identify current version: %1").arg(reply->errorString()));
    }

    emit version_download_completed_sig();
    reply->deleteLater();
}

void MainWindow::vpn_status_changed(int connected)
{
    emit vpn_status_changed_sig(connected);
}

void MainWindow::vpn_status_changed(int connected, QString& dns, QString& ip, QString& ip6, QString& cstp_cipher, QString& dtls_cipher)
{
    this->dns = dns;
    this->ip = ip;
    this->ip6 = ip6;
    this->dtls_cipher = dtls_cipher;
    this->cstp_cipher = cstp_cipher;

    emit vpn_status_changed_sig(connected);
}

QString MainWindow::normalize_byte_size(uint64_t bytes)
{
    const unsigned unit = 1024; // TODO: add support for SI units? (optional)
    if (bytes < unit) {
        return QString("%1 B").arg(QString::number(bytes));
    }
    const int exp = static_cast<int>(std::log(bytes) / std::log(unit));
    static const char suffixChar[] = "KMGTPE";
    return QString("%1 %2B").arg(QString::number(bytes / std::pow(unit, exp), 'f', 3)).arg(suffixChar[exp - 1]);
}

void MainWindow::statsChanged(QString tx, QString rx, QString dtls)
{
    ui->downloadLabel->setText(rx);
    ui->uploadLabel->setText(tx);
    ui->cipherDTLSLabel->setText(dtls);
}

void MainWindow::updateStats(const struct oc_stats* stats, QString dtls)
{
    emit stats_changed_sig(
        normalize_byte_size(stats->tx_bytes),
        normalize_byte_size(stats->rx_bytes),
        dtls);
}

#define PREFIX "server:" // LCA: remove this...
void MainWindow::reload_settings()
{
    ui->serverList->clear();
    if (m_trayIcon) {
        m_trayIconMenuConnections->clear();
    }

    OcSettings settings;
    for (const auto& key : settings.allKeys()) {
        if (key.startsWith(PREFIX) && key.endsWith("/server")) {
            QString str{ key };
            str.remove(0, sizeof(PREFIX) - 1); /* remove prefix */
            str.remove(str.size() - 7, 7); /* remove /server suffix */
            ui->serverList->addItem(str);

            if (m_trayIcon) {
                QAction* act = m_trayIconMenuConnections->addAction(str);
                connect(act, &QAction::triggered, [act, this]() {
                    int idx = ui->serverList->findText(act->text());
                    if (idx != -1) {
                        ui->serverList->setCurrentIndex(idx);
                        on_connectClicked();
                    }
                });
            }
        }
    }
}

void MainWindow::blink_ui()
{
    m_blinkDim = !m_blinkDim;
    updateStatusHeader();
}

void MainWindow::refreshConnectAvailability()
{
    // An editable gateway is a valid quick-connect entry even when the combo
    // has no saved item/current index. Do not disturb Cancel/Disconnect while
    // a service session or local worker is active.
    if (m_networkClient && (m_connectRequestPending || m_remoteVpnState == STATUS_CONNECTING
            || m_remoteVpnState == STATUS_CONNECTED || m_remoteVpnState == STATUS_DISCONNECTING))
        return;
    if (!m_networkClient && (cmd_fd != INVALID_SOCKET || futureWatcher.isRunning()))
        return;
    ui->connectionButton->setEnabled(!qApp->property("previewMode").toBool()
        && !ui->serverList->currentText().trimmed().isEmpty());
}

void MainWindow::changeStatus(int val)
{
    m_shownStatus = val;
    m_blinkDim = false;
    // Runs after the branch below has updated the controls.
    const auto refreshHeader = qScopeGuard([this] { updateStatusHeader(); });
    if (val == STATUS_CONNECTED) {
        if (m_recovering)
            notify(Lang::t("VPN is back", "VPN восстановлен"),
                Lang::t("Connected to %1", "Подключено к %1").arg(ui->serverList->currentText()), false);
        m_wasConnected = true;
        m_recovering = false;
        m_reconnectAttempts = 0;
        if (m_reconnectTimer) m_reconnectTimer->stop();

        blink_timer->stop();

        ui->serverList->setEnabled(false);

        if (m_trayIcon) {
            m_trayIconMenuConnections->setEnabled(false);
            m_disconnectAction->setEnabled(true);
        }

        ui->connectionButton->setText(Lang::t("Disconnect", "Отключиться"));

        QFileSelector selector;
        if (m_trayIcon) {
            QIcon icon(selector.select(QStringLiteral(":/images/network-connected.png")));
            icon.setIsMask(true);
            m_trayIcon->setIcon(icon);
        }

        this->ui->ipV4Label->setText(ip);
        this->ui->ipV6Label->setText(ip6);
        this->ui->dnsLabel->setText(dns);
        this->ui->cipherCSTPLabel->setText(cstp_cipher);
        this->ui->cipherDTLSLabel->setText(dtls_cipher);

        timer->start(UPDATE_TIMER);

        if (this->minimize_on_connect) {
            if (m_trayIcon) {
                hide();
                m_trayIcon->showMessage(Lang::t("Connected", "Подключено"),
                    Lang::t("You are connected to %1", "Вы подключены к %1").arg(ui->serverList->currentText()),
                    QSystemTrayIcon::Information,
                    10000);
            } else {
                this->setWindowState(Qt::WindowMinimized);
            }
        }

        if (m_trayIcon) {
            m_trayIcon->setToolTip(Lang::t("Connected to %1", "Подключено к %1").arg(ui->serverList->currentText()));
        }
    } else if (val == STATUS_CONNECTING) {

        if (m_trayIcon) {
            QFileSelector selector;
            QIcon icon(selector.select(QStringLiteral(":/images/network-disconnected.png")));
            icon.setIsMask(true);
            m_trayIcon->setIcon(icon);
            m_trayIcon->setToolTip(Lang::t("Connecting to %1", "Подключение к %1").arg(ui->serverList->currentText()));
        }

        ui->serverList->setEnabled(false);

        if (m_trayIcon) {
            m_trayIconMenuConnections->setEnabled(false);
            m_disconnectAction->setEnabled(true);
        }

        ui->connectionButton->setText(Lang::t("Cancel", "Отменить"));
        blink_timer->start(1500);

        disconnect(ui->connectionButton, &QPushButton::clicked,
            this, &MainWindow::on_connectClicked);
        connect(ui->connectionButton, &QPushButton::clicked,
            this, &MainWindow::on_disconnectClicked,
            Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));
    } else if (val == STATUS_DISCONNECTED) {
        blink_timer->stop();
        if (this->timer->isActive()) {
            timer->stop();
        }
        cmd_fd = INVALID_SOCKET;

        ui->ipV4Label->clear();
        ui->ipV6Label->clear();
        ui->dnsLabel->clear();
        ui->uploadLabel->clear();
        ui->downloadLabel->clear();
        ui->cipherCSTPLabel->clear();
        ui->cipherDTLSLabel->clear();
        Logger::instance().addMessage(QObject::tr("Disconnected"));

        ui->serverList->setEnabled(true);

        if (m_trayIcon) {
            m_trayIconMenuConnections->setEnabled(true);
            m_disconnectAction->setEnabled(false);
        }

        ui->connectionButton->setEnabled(true);
        ui->connectionButton->setText(Lang::t("Connect", "Подключиться"));

        if (m_trayIcon) {
            QFileSelector selector;
            QIcon icon(selector.select(QStringLiteral(":/images/network-disconnected.png")));
            icon.setIsMask(true);
            m_trayIcon->setIcon(icon);

            m_trayIcon->setToolTip(Lang::t("Not connected", "Не подключено"));
        }
        disconnect(ui->connectionButton, &QPushButton::clicked,
            this, &MainWindow::on_disconnectClicked);
        connect(ui->connectionButton, &QPushButton::clicked,
            this, &MainWindow::on_connectClicked,
            Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));

        refreshConnectAvailability();
        {
            // Ended by itself — after having been up, or during our own attempt
            // to bring it back — and not because the user said so.
            const bool dropped = (m_wasConnected || m_recovering) && !m_userDisconnect && !m_quitRequested;
            m_wasConnected = false;
            if (dropped) QTimer::singleShot(0, this, &MainWindow::connectionDropped);
            else if (m_userDisconnect) m_recovering = false;
        }
        emit readyToShutdown();
    } else if (val == STATUS_DISCONNECTING) {
        ui->connectionButton->setEnabled(false);
        blink_timer->start(1500);

        if (m_trayIcon)
            m_trayIcon->setToolTip(Lang::t("Disconnecting from %1", "Отключение от %1").arg(ui->serverList->currentText()));
    } else {
        qDebug() << "TODO: was is das?";
    }
}

static void main_loop(VpnInfo* vpninfo, MainWindow* m)
{
    m->vpn_status_changed(STATUS_CONNECTING);

    bool pass_was_empty;
    bool reset_password = false;
    pass_was_empty = vpninfo->ss->get_password().isEmpty();

    QString ip, ip6, dns, cstp, dtls;

    int ret = 0;
    bool retry = false;
    int retries = 2;
    do {
        retry = false;
        ret = vpninfo->connect();
        if (ret != 0) {
            if (vpninfo->killSwitchFailed)
                goto fail;
            if (retries-- <= 0)
                goto fail;

            QString oldpass, oldgroup;
            if (pass_was_empty != true) {
                /* authentication failed in batch mode? switch to non
                 * batch and retry */
                oldpass = vpninfo->ss->get_password();
                oldgroup = vpninfo->ss->get_groupname();
                vpninfo->ss->clear_password();
                vpninfo->ss->clear_groupname();
                retry = true;
                reset_password = true;
                Logger::instance().addMessage(QObject::tr("Authentication failed in batch mode, retrying with batch mode disabled"));
                vpninfo->reset_vpn();
                continue;
            }

            /* if we didn't manage to connect on a retry, the failure reason
             * may not have been a changed password, reset it */
            if (reset_password == true) {
                vpninfo->ss->set_password(oldpass);
                vpninfo->ss->set_groupname(oldgroup);
            }

            Logger::instance().addMessage(vpninfo->last_err);
            goto fail;
        }

    } while (retry == true);

    vpninfo->get_info(dns, ip, ip6);
    vpninfo->get_cipher_info(cstp, dtls);
    vpninfo->ss->save();
    vpninfo->mainloop();

fail: // LCA: drop this 'goto' and optimize values...
    if (ret != 0 && !vpninfo->last_err.isEmpty())
        m->connectionError(vpninfo->last_err);
    if (vpninfo->killSwitch) {
        QString error;
        if (!vpninfo->killSwitch->lockTunnel(error))
            m->killSwitchError(error);
    }
    m->vpn_status_changed(STATUS_DISCONNECTED);

    delete vpninfo;
}

// Quit must not depend on a disconnect that cannot be confirmed: when the
// service does not answer, the application still exits.
void MainWindow::quitAfterDisconnect()
{
    m_quitRequested = true;
    connect(this, &MainWindow::readyToShutdown, qApp, &QApplication::quit, Qt::UniqueConnection);
    on_disconnectClicked();
}

void MainWindow::cancelDialogsQuietly()
{
    const QScopedValueRollback<bool> byCode(m_dialogsCancelledByCode, true);
    emit cancelAuthDialogs();
}

void MainWindow::notify(const QString& title, const QString& text, bool warning)
{
    Logger::instance().addMessage(title + QStringLiteral(": ") + text);
    if (m_trayIcon && m_trayIcon->isVisible())
        m_trayIcon->showMessage(title, text, warning ? QSystemTrayIcon::Warning : QSystemTrayIcon::Information, 15000);
}

// The connection ended without the user asking for it.
void MainWindow::connectionDropped()
{
    bool blocked = false;
    if (m_networkClient) blocked = m_confirmedArmed;
    else if (m_killSwitch) blocked = m_killSwitch->isArmed();
    const bool first = !m_recovering;
    if (first) {
        m_recovering = true;
        m_reconnectAttempts = 0;
        m_dropTime = QDateTime::currentMSecsSinceEpoch();
        QString text = blocked
            ? Lang::t("The internet is blocked until the VPN is back.", "Интернет заблокирован, пока VPN не восстановится.")
            : Lang::t("Your traffic no longer goes through the VPN.", "Трафик больше не идёт через VPN.");
        if (m_autoReconnect) text += QLatin1Char(' ') + Lang::t("Reconnecting…", "Переподключение…");
        notify(Lang::t("VPN connection lost", "VPN-соединение прервано"), text, true);
        // A blocked network is not something to learn from a small banner that
        // the system may not even show: put the window in front.
        if (blocked && !qApp->property("previewMode").toBool()) showMainWindow();
    }
    if (m_autoReconnect) scheduleReconnect();
    else m_recovering = false;
}

void MainWindow::scheduleReconnect()
{
    // Quick at first (the network is usually back within seconds of waking),
    // then once a minute, and not for ever.
    static const int delays[] = {2, 5, 15, 30};
    const qint64 elapsed = QDateTime::currentMSecsSinceEpoch() - m_dropTime;
    if (elapsed > 30 * 60 * 1000) {
        m_recovering = false;
        notify(Lang::t("VPN was not restored", "VPN не восстановлен"),
            Lang::t("Automatic reconnection stopped after 30 minutes. Connect manually.",
                "Автоматическое переподключение остановлено через 30 минут. Подключитесь вручную."), true);
        return;
    }
    const int seconds = m_reconnectAttempts < 4 ? delays[m_reconnectAttempts] : 60;
    ++m_reconnectAttempts;
    m_reconnectTimer->start(seconds * 1000);
    if (ui->vpnPhaseLabel->text().isEmpty() || m_shownStatus == STATUS_DISCONNECTED)
        ui->vpnPhaseLabel->setText(Lang::t("Connection lost. Reconnecting in %1 s…",
            "Соединение прервано. Повтор через %1 с…").arg(seconds));
    syncTrayPanel();
}

void MainWindow::on_disconnectClicked()
{
    // The user's own decision: no notification and no reconnection.
    m_userDisconnect = true;
    m_recovering = false;
    if (m_reconnectTimer) m_reconnectTimer->stop();
    cancelDialogsQuietly();
    if (m_networkClient) {
        m_networkClient->request("disconnect", {}, [this](const QJsonObject&, const QString& error) {
            if (error.isEmpty()) return;
            if (m_quitRequested) qApp->quit(); else connectionError(error);
        });
        return;
    }
    if (this->timer->isActive()) {
        this->timer->stop();
    }
    Logger::instance().addMessage(QObject::tr("Disconnecting..."));
    term_thread(this, &this->cmd_fd);
}

void MainWindow::on_connectClicked()
{
    if (qApp->property("previewMode").toBool())
        return;
    // One Enter in the editable Server field reaches this slot twice (the line
    // edit and the combo box both handle the key), and the quick-connect dialog
    // runs a nested event loop: without this guard a second setup dialog opens
    // on top of the first.
    if (m_connectClickActive)
        return;
    const QScopedValueRollback<bool> active(m_connectClickActive, true);
    if (!m_automaticAttempt) {
        // The user took over: start counting from scratch.
        m_recovering = false;
        m_reconnectAttempts = 0;
        if (m_reconnectTimer) m_reconnectTimer->stop();
    }
    m_userDisconnect = false;
    // Queued clicks, Enter and tray actions share one request. Wait for the
    // service reply/status before accepting another attempt; authentication
    // belongs to the existing session and must never start a second one.
    if (m_networkClient && (m_connectRequestPending || m_remoteVpnState == STATUS_CONNECTING
            || m_remoteVpnState == STATUS_CONNECTED || m_remoteVpnState == STATUS_DISCONNECTING))
        return;
    ui->vpnErrorLabel->clear(); ui->vpnErrorLabel->hide();
    fitWindowHeight();
    if (m_killSwitch && m_killSwitchBusy) {
        m_connectAfterKillSwitch = true;
        ui->killSwitchStatusLabel->setText(Lang::t("Applying Kill switch — VPN connection will start next…", "Включается блокировка — после этого начнётся подключение к VPN…"));
        return;
    }
    VpnInfo* vpninfo = nullptr;
    StoredServer* ss = nullptr;
    QFuture<void> future;
    QString name, url;
    QList<QNetworkProxy> proxies;
    QUrl turl;
    QNetworkProxyQuery query;
    int rval;

    if (this->cmd_fd != INVALID_SOCKET) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("A previous VPN instance is still running (socket is active)", "Предыдущее VPN-соединение ещё не завершилось"));
        return;
    }

    if (this->futureWatcher.isRunning() == true) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("A previous VPN instance is still running", "Предыдущее VPN-соединение ещё не завершилось"));
        return;
    }

    if (ui->serverList->currentText().trimmed().isEmpty()) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("You need to specify a gateway. e.g. vpn.example.com:443", "Укажите адрес сервера, например vpn.example.com"));
        return;
    }

    ss = new StoredServer();

    name = ui->serverList->currentText();
    rval = ss->load(name);
    if (rval == 0) { // new entry
        // remove http?:// from string
        if (name.contains("/")) {
            turl = QUrl::fromUserInput(name);
            name = NewProfileDialog::urlToName(turl);
        } else {
            turl = QUrl::fromUserInput("https://" + name);
        }

        if (turl.isValid() == false) {
            delete ss;
            goto fail;
        }

        if (rval == 0) { // if a new server ask and set the protocol
            NewProfileDialog dialog(this);

            dialog.setUrl(turl);
            dialog.setQuickConnect();
            if (dialog.exec() != QDialog::Accepted) {
                delete ss;
                return;
            }
            //dialog saves the host, so we load again
            name = dialog.getNewProfileName();
            ss->load(name);
            // The address may have been corrected in the dialog: connect to
            // the gateway that was saved, not to the text typed before it.
            const auto saved = ss->get_server_gateway();
            const QUrl corrected(saved.contains("https://", Qt::CaseInsensitive) ? saved : "https://" + saved);
            if (!saved.isEmpty() && corrected.isValid()) turl = corrected;
            // Select the profile just saved by quick connect, including the
            // first profile on a fresh installation. setItemText(-1) cannot
            // add a missing combo item and would prompt again on each retry.
            int index = ui->serverList->findText(name);
            if (index < 0) {
                ui->serverList->addItem(name);
                index = ui->serverList->count() - 1;
            }
            ui->serverList->setCurrentIndex(index);
        }

        if (name.compare(ui->serverList->currentText()) != 0) {
            // user typed https:// to a new entry. Replace the text of it
            // with the actual name.
            ui->serverList->setItemText(ui->serverList->currentIndex(), name);
        }
    } else {
        name = ss->get_server_gateway();
        if (name.contains("https://", Qt::CaseInsensitive)) {
            turl.setUrl(ss->get_server_gateway());
        } else {
            turl.setUrl("https://" + ss->get_server_gateway());
        }
    }

    query.setUrl(turl);

    if (m_networkClient) {
        const QJsonObject profile{{"gateway", turl.toString()}, {"protocol", ss->get_protocol_name()},
            {"proxy", ss->get_proxy()}, {"username", ss->get_username()}, {"group", ss->get_groupname()},
            {"disableUdp", ss->get_disable_udp()}, {"reconnectTimeout", ss->get_reconnect_timeout()},
            {"tls12Only", ss->get_tls12_only()},
            {"legacyAuth", ss->get_legacy_auth()},
            {"dtlsPeriod", ss->get_dtls_reconnect_timeout()}};
        QJsonObject request = profile;
        // Sent only when something is set, so an untouched profile makes the
        // same request as before.
        if (const auto options = ss->service_options(); !options.isEmpty())
            request.insert("options", options);
        minimize_on_connect = ss->get_minimize();
        const bool unsupportedFiles = !ss->get_cert_file().isEmpty() || !ss->get_ca_cert_file().isEmpty()
            || !ss->get_vpnc_script_filename().isEmpty() || !ss->get_interface_name().isEmpty();
        delete ss;
        if (unsupportedFiles) {
            connectionError(Lang::t("This server was saved with a certificate, script or interface name. The service signs in by login and password only; open the server settings and save them again.",
                "Этот сервер сохранён с сертификатом, скриптом или именем интерфейса. Служба входит только по логину и паролю; откройте настройки сервера и сохраните их заново."));
            return;
        }
        m_connectRequestPending = true;
        m_networkClient->request("connect", request, [this](const QJsonObject&, const QString& error) {
            m_connectRequestPending = false;
            if (!error.isEmpty()) connectionError(error);
        });
        return;
    }

    /* ss is now deallocated by vpninfo */
    try {
        vpninfo = new VpnInfo(QStringLiteral("AnyConnect-compatible OpenConnect GUI VPN Agent"), ss, this);
    } catch (std::exception& ex) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("There was an issue initializing the VPN (%1).", "Не удалось подготовить VPN-соединение (%1).").arg(ex.what()));
        goto fail;
    }

    this->minimize_on_connect = vpninfo->get_minimize();

    vpninfo->setUrl(turl);

    vpninfo->killSwitch = m_killSwitch;

    this->cmd_fd = vpninfo->get_cmd_fd();
    if (this->cmd_fd == INVALID_SOCKET) {
        QMessageBox::information(this,
            qApp->applicationName(),
            Lang::t("There was an issue establishing IPC with openconnect; try restarting the application.", "Не удалось связаться с OpenConnect; перезапустите приложение."));
        goto fail;
    }

    if (ss->get_proxy()) {
        proxies = QNetworkProxyFactory::systemProxyForQuery(query);
        if (proxies.size() > 0 && proxies.at(0).type() != QNetworkProxy::NoProxy) {
            if (proxies.at(0).type() == QNetworkProxy::Socks5Proxy)
                url = "socks5://";
            else if (proxies.at(0).type() == QNetworkProxy::HttpCachingProxy
                || proxies.at(0).type() == QNetworkProxy::HttpProxy)
                url = "http://";

            if (url.isEmpty() == false) {

                QString str;
                if (proxies.at(0).user().isEmpty() != true) {
                    str = proxies.at(0).user() + ":" + proxies.at(0).password() + "@";
                }
                str += proxies.at(0).hostName();
                if (proxies.at(0).port() != 0) {
                    str += ":" + QString::number(proxies.at(0).port());
                }

                Logger::instance().addMessage(tr("Setting proxy to: %1").arg(str));

                int ret = openconnect_set_http_proxy(vpninfo->vpninfo, str.toUtf8().data());
                if (ret != 0) {
                    Logger::instance().addMessage(tr("Unexpected error setting proxy"));
                }
            }
        }
    }

    future = QtConcurrent::run(main_loop, vpninfo, this);

    this->futureWatcher.setFuture(future);

    return;
fail: // LCA: remote 'fail' label :/
    delete vpninfo;
}

void MainWindow::closeEvent(QCloseEvent* event)
{
    const bool keepRunning = m_trayIcon && m_trayIcon->isVisible()
        && ui->actionMinimizeTheApplicationInsteadOfClosing->isChecked();
    if (keepRunning && event->spontaneous()) {
        // The user closed the window with its close button: only hide it.
        // Minimising first and letting the close go through as well (the base
        // class accepted the event after this branch) left the window minimised
        // *and* closed; see showMainWindow().
        event->ignore();
#ifdef Q_OS_MACOS
        hideToTray();
#else
        this->showMinimized();
#endif
        return;
    }
    if (keepRunning) {
        // Not the close button: the application is quitting (Quit in the menu or
        // in the Dock, Cmd+Q, log-out). Refusing here would cancel the quit.
        event->accept();
        QMainWindow::closeEvent(event);
        return;
    }
    event->accept();
    if (m_trayIcon && m_disconnectAction->isEnabled()) {
        quitAfterDisconnect();
    } else {
        qApp->quit();
    }
    QMainWindow::closeEvent(event);
}

void MainWindow::request_update_stats()
{
    if (m_networkClient) return; // The service sends authenticated statistics events.
    char cmd = OC_CMD_STATS;
    if (this->cmd_fd != INVALID_SOCKET) {
        int ret = pipe_write(this->cmd_fd, &cmd, 1);
        if (ret < 0) {
            Logger::instance().addMessage(QObject::tr("update_stats: IPC error: %1").arg(net_errno));
            if (this->timer->isActive())
                this->timer->stop();
        }
    } else {
        Logger::instance().addMessage(QObject::tr("update_stats: invalid socket"));
        if (this->timer->isActive())
            this->timer->stop();
    }
}

void MainWindow::readSettings()
{
    OcSettings settings;
    settings.beginGroup("MainWindow");
    if (settings.contains("geometry")) {
        restoreGeometry(settings.value("geometry").toByteArray());
    }

    //remove old settings if they exist
    if (settings.contains("size")) {
        settings.remove("size");
    }
    if (settings.contains("pos")) {
        settings.remove("pos");
    }
    settings.endGroup();

    settings.beginGroup("Settings");
    ui->actionMinimizeToTheNotificationArea->setChecked(settings.value("minimizeToTheNotificationArea", true).toBool());
    ui->actionMinimizeTheApplicationInsteadOfClosing->setChecked(settings.value("minimizeTheApplicationInsteadOfClosing", true).toBool());
    ui->actionStartMinimized->setChecked(settings.value("startMinimized", false).toBool());
    m_autoReconnect = settings.value("autoReconnect", true).toBool();

    ui->actionSingleInstanceMode->setChecked(settings.value("singleInstanceMode", true).toBool());
    connect(ui->actionSingleInstanceMode, &QAction::toggled, [](bool checked) {
        OcSettings settings;
        settings.setValue("Settings/singleInstanceMode", checked);
    });

    int loglevel = settings.value("logLevel", PRG_INFO).toInt();
    int action_idx = app_loglevel_tab(loglevel);

    if (action_idx == -1 )
        action_idx = app_loglevel_tab(PRG_INFO); //fallback to default

    ui->LogLevelGroup->actions().at(action_idx)->setChecked(true);

    settings.endGroup();
}

void MainWindow::writeSettings()
{
    OcSettings settings;
    settings.beginGroup("MainWindow");
    settings.setValue("geometry", saveGeometry());
    settings.endGroup();

    settings.beginGroup("Settings");
    if (last_check_time > 0)
        settings.setValue("last-check-time", qint64(last_check_time));
    settings.setValue("minimizeToTheNotificationArea", ui->actionMinimizeToTheNotificationArea->isChecked());
    settings.setValue("minimizeTheApplicationInsteadOfClosing", ui->actionMinimizeTheApplicationInsteadOfClosing->isChecked());
    settings.setValue("startMinimized", ui->actionStartMinimized->isChecked());
    settings.setValue("autoReconnect", m_autoReconnect);
    settings.setValue("singleInstanceMode", ui->actionSingleInstanceMode->isChecked());
    settings.setValue("logLevel", this->get_log_level());
    settings.endGroup();

    settings.setValue("Profiles/currentIndex", ui->serverList->currentIndex());
}

void MainWindow::createTrayIcon()
{
    m_trayIconMenu = new QMenu(this);
    m_openWindowAction = new QAction(this);
    connect(m_openWindowAction, &QAction::triggered, this, &MainWindow::showMainWindow);
    m_trayIconMenu->addAction(m_openWindowAction);
    m_trayIconMenu->addSeparator();

    m_trayIconMenuConnections = new QMenu(this);
    m_trayIconMenu->addMenu(m_trayIconMenuConnections);
    m_disconnectAction = new QAction(this);
    m_trayIconMenu->addAction(m_disconnectAction);
    connect(m_disconnectAction, &QAction::triggered,
        this, &MainWindow::on_disconnectClicked);

    m_trayIconMenu->addSeparator();
    m_trayIconMenu->addAction(ui->actionPreferences);
    m_trayIconMenu->addAction(ui->actionDiagnostics);
    m_trayIconMenu->addSeparator();
    m_trayIconMenu->addAction(ui->actionQuit);

    m_trayIcon = new QSystemTrayIcon(this);
#ifndef Q_OS_MACOS
    // Windows shows the menu itself on a right click. On macOS a menu attached
    // to the status item would open on every click and leave no click for the
    // panel, so there the right click is handled in iconActivated().
    m_trayIcon->setContextMenu(m_trayIconMenu);
#endif
    m_trayIcon->setToolTip(Lang::t("Not connected", "Не подключено"));

    m_trayPanel = new TrayPanel;
    m_trayPanel->servers->setModel(ui->serverList->model());
    connect(m_trayPanel->servers, &QComboBox::activated, this, [this](int index) {
        if (ui->serverList->isEnabled()) ui->serverList->setCurrentIndex(index);
        syncTrayPanel();
    });
    connect(m_trayPanel->action, &QPushButton::clicked, this, [this] { ui->connectionButton->click(); });
    connect(m_trayPanel->killSwitch, &QCheckBox::clicked, this, [this] {
        ui->killSwitchCheckBox->click();
        syncTrayPanel();
    });
    connect(m_trayPanel->openWindow, &QPushButton::clicked, this, &MainWindow::showMainWindow);
    connect(m_trayPanel->quit, &QPushButton::clicked, this, [this] {
        m_trayPanel->hide();
        ui->actionQuit->trigger();
    });
    m_panelTimer = new QTimer(this);
    m_panelTimer->setInterval(400);
    connect(m_panelTimer, &QTimer::timeout, this, [this] {
        if (m_trayPanel->isVisible()) syncTrayPanel();
        else m_panelTimer->stop();
    });
    connect(m_trayPanel, &TrayPanel::shown, this, [this] { syncTrayPanel(); m_panelTimer->start(); });
}

void MainWindow::iconActivated(QSystemTrayIcon::ActivationReason reason)
{
    switch (reason) {
    case QSystemTrayIcon::Trigger:
    case QSystemTrayIcon::DoubleClick:
    case QSystemTrayIcon::MiddleClick:
        toggleTrayPanel();
        break;
    case QSystemTrayIcon::Context:
#ifdef Q_OS_MACOS
        if (m_trayPanel) m_trayPanel->hide();
        m_trayIconMenu->popup(QCursor::pos());
#endif
        break;
    default:
        break;
    }
}

void MainWindow::on_actionNewProfile_triggered()
{
    NewProfileDialog dialog(this);
    connect(&dialog, &NewProfileDialog::connect,
        this, &MainWindow::on_connectClicked,
        Qt::QueuedConnection);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    reload_settings();
    ui->serverList->setCurrentText(dialog.getNewProfileName());
}

void MainWindow::on_actionNewProfileAdvanced_triggered()
{
    ServerSettingsDialog dialog({}, this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    reload_settings();
    ui->serverList->setCurrentText(dialog.profileName());
}

void MainWindow::on_actionEditSelectedProfile_triggered()
{
    ServerSettingsDialog dialog(ui->serverList->currentText(), this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    reload_settings();
    ui->serverList->setCurrentText(dialog.profileName());
}

#define PREFIX "server:" // LCA: remote this...
void MainWindow::on_actionRemoveSelectedProfile_triggered()
{
    QMessageBox mbox;
    mbox.setText(Lang::t("Are you sure you want to remove '%1' host?", "Удалить сервер «%1» из списка?").arg(ui->serverList->currentText()));
    mbox.setStandardButtons(QMessageBox::Cancel);
    mbox.setDefaultButton(QMessageBox::Cancel);
    const auto remove = mbox.addButton(Lang::t("Remove", "Удалить"), QMessageBox::DestructiveRole);
    mbox.exec();

    if (mbox.clickedButton() == remove) {
        OcSettings settings;
        QString prefix = PREFIX;
        for (const auto& key : settings.allKeys()) {
            //qDebug() << key << ":" << QString(prefix + ui->serverList->currentText());
            if (key.startsWith(prefix + ui->serverList->currentText() + "/")) {
                settings.remove(key);
            }
        }

        reload_settings(); // LCA: remove this feature...
    }
}

void MainWindow::on_actionAbout_triggered()
{
    QString txt = QLatin1String("<h2>") + QLatin1String(PRODUCT_NAME_LONG) + QLatin1String("</h2>");

    if (QLatin1String(PROJECT_VERSION).contains(QLatin1String("-g"))) {
        txt += Lang::t("Development snapshot <i>%1</i> (%2 bit)<br>", "Тестовая сборка <i>%1</i> (%2 бит)<br>").arg(PROJECT_VERSION).arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
        txt += Lang::t("Built at <i>%1</i><br>", "Собрана <i>%1</i><br>").arg(QLatin1String(appBuildOn));
    } else {
        txt += Lang::t("Version <i>%1</i> (%2 bit)<br>", "Версия <i>%1</i> (%2 бит)<br>").arg(PROJECT_VERSION).arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
    }

    txt += Lang::t("<br><i>%1</i> is free software developed by the OpenConnect GUI project community. See the license for more information.<br>", "<br><i>%1</i> — свободная программа на основе проекта OpenConnect GUI. Условия — в разделе «Лицензии».<br>").arg(APP_NAME);

    txt += Lang::t("<br>Visit <a href=\"%1\">our community web site</a> for more information, to contribute, file a bug or suggest a new feature.<br>", "<br>Исходный код, новые версии и сообщения об ошибках — на <a href=\"%1\">странице проекта</a>.<br>").arg(CMAKE_PROJECT_HOMEPAGE_URL);

    QMessageBox::about(this, Lang::t("About", "О программе"), txt);
}

void MainWindow::checkForUpdatesDialog()
{
    if (downloadProgress != nullptr) {
        disconnect(this, &MainWindow::version_download_completed_sig,
                   this, &MainWindow::checkForUpdatesDialog);
        this->downloadProgress->setValue(100);
        downloadProgress->done(0);
        delete downloadProgress;
        downloadProgress = nullptr;
    }


    QMessageBox mbox;
    QUrl getUri;
    mbox.setStandardButtons(QMessageBox::Ok);
    mbox.setDefaultButton(QMessageBox::Ok);
    QString txt = QLatin1String("<h2>") + QLatin1String(PRODUCT_NAME_LONG) + QLatin1String("</h2>");

    txt += Lang::t("<h3>Current version</h3>", "<h3>Установленная версия</h3>");
    if (QLatin1String(PROJECT_VERSION).contains(QLatin1String("-g"))) {
        txt += Lang::t("Development snapshot <i>%1</i> (%2 bit)<br>", "Тестовая сборка <i>%1</i> (%2 бит)<br>").arg(PROJECT_VERSION).arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
        txt += Lang::t("Built at <i>%1</i><br>", "Собрана <i>%1</i><br>").arg(QLatin1String(appBuildOn));
    } else {
        txt += Lang::t("Version <i>%1</i> (%2 bit)<br>", "Версия <i>%1</i> (%2 бит)<br>").arg(PROJECT_VERSION).arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
    }

    txt += Lang::t("<h3>Latest version</h3>", "<h3>Последняя версия</h3>");
    if (latest_version.isEmpty()) {
        txt += Lang::t("N/A<br>", "нет данных<br>");
    } else {
        if (latest_version.compare(INTERNAL_PROJECT_VERSION) != 0) {
            txt += Lang::t("Latest version is <i>%1</i><br><br>", "Последняя версия — <i>%1</i><br><br>").arg(latest_version);
#ifdef Q_OS_WIN
            mbox.addButton(Lang::t("Download %1", "Скачать %1").arg(latest_version), QMessageBox::AcceptRole);
            getUri = QUrl(tr(APP_DOWNLOAD_WIN_URL).arg(latest_version));
#else
            mbox.addButton(Lang::t("Get %1", "Получить %1").arg(latest_version), QMessageBox::AcceptRole);
            getUri = QUrl(APP_RELEASES_URL);
#endif
        } else {
            txt += Lang::t("You are up to date. Latest version is %1.<br>", "У вас последняя версия: %1.<br>").arg(latest_version);
        }
    }

    mbox.setInformativeText(txt);
    mbox.setWindowTitle(QLatin1String("Check for updates"));

    if (mbox.exec() == QMessageBox::Ok) {
        return;
    } else { // Download
        QDesktopServices::openUrl(getUri);
    }
    mbox.close();
}

void MainWindow::on_actionCheckForUpdates_triggered()
{
    if (m_networkClient) {
        // A private fork's releases require the user's browser session. Never
        // embed GitLab credentials or offer an unrelated upstream installer.
        QDesktopServices::openUrl(QUrl(APP_RELEASES_URL));
        return;
    }
    // If we haven't checked the version already, force the check
    if (latest_version.isEmpty() && downloadProgress == nullptr) {
        const unsigned progress_max_value = 100;

        downloadProgress = new QProgressDialog("Checking for latest version...", "Abort", 0, progress_max_value, this);

        // ensure that this is called when download is complete
        connect(this, &MainWindow::version_download_completed_sig,
                this, &MainWindow::checkForUpdatesDialog,
                Qt::QueuedConnection);

        downloadProgress->setValue(25);
        checkLatestVersion();
        downloadProgress->show();
        downloadProgress->raise();
        downloadProgress->grabMouse();
        downloadProgress->grabKeyboard();
        return;
    }


    checkForUpdatesDialog();
}

void MainWindow::on_actionLicense_triggered()
{
    QString txt = QLatin1String("<h2>") + QLatin1String(PRODUCT_NAME_LONG) + QLatin1String("</h2>");

    txt += Lang::t("<br><br>Based on", "<br><br>В составе:");
    txt += tr("<br>- <a href=\"https://www.infradead.org/openconnect\">OpenConnect</a> ") + QLatin1String(openconnect_get_version());
    txt += tr("<br>- <a href=\"https://www.gnutls.org\">GnuTLS</a> v") + QLatin1String(gnutls_check_version(nullptr));
    txt += tr("<br>- <a href=\"https://github.com/gabime/spdlog\">spdlog</a> v%1.%2.%3").arg(QString::number(SPDLOG_VER_MAJOR)).arg(QString::number(SPDLOG_VER_MINOR)).arg(QString::number(SPDLOG_VER_PATCH));
    txt += tr("<br>- <a href=\"https://www.qt.io\">Qt</a> v%1").arg(QT_VERSION_STR);

    txt += tr("<br><br>%1<br>").arg(PRODUCT_NAME_COPYRIGHT_FULL);
    txt += tr("<br><i>%1</i> comes with ABSOLUTELY NO WARRANTY. This is free software, "
              "and you are welcome to redistribute it under the conditions "
              "of the GNU General Public License version 2.<br>")
               .arg(APP_NAME);

    QMessageBox::information(this, QLatin1String("License"), txt);
}

void MainWindow::on_actionWebSite_triggered()
{
    QDesktopServices::openUrl(QUrl(CMAKE_PROJECT_HOMEPAGE_URL));
}

void MainWindow::on_actionReport_an_issue_triggered()
{
    QDesktopServices::openUrl(QUrl(APP_ISSUES_URL));
}

int MainWindow::get_log_level()
{
    int ret = app_loglevel_tab(PRG_INFO);
    QAction* checked = ui->LogLevelGroup->checkedAction();

    if (checked != nullptr)
        ret = ui->LogLevelGroup->actions().indexOf(checked);

    return app_loglevel_rtab[ret];
}
