/*
 * Copyright (C) 2014 Red Hat
 * Copyright (C) 2016 by Lubomír Carik <Lubomir.Carik@gmail.com>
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

#include "common.h"
#include "config.h"
#include "dialog/Motion.h"
#include "dialog/MyInputDialog.h"
#include "dialog/mainwindow.h"
#include "openconnect-gui.h"

#include "FileLogger.h"
#include "logger.h"
#include "MacBootGuard.h"
#include "NetworkService.h"
#include "NetworkClient.h"
#include "SecretStore.h"
#ifdef Q_OS_WIN
#include "WindowsSystemService.h"
#endif

extern "C" {
#include <gnutls/pkcs11.h>
}

#include <QApplication>
#if !defined(_WIN32) && !defined(PROJ_GNUTLS_DEBUG)
#include <QMessageBox>
#endif
#include <QCommandLineParser>
#include <QStyleHints>
#include <QTemporaryDir>
#include <OcSettings.h>
#include <QtSingleApplication>
#ifdef Q_OS_WIN
#include <QWinEventNotifier>
#endif

#ifdef __MACH__
#include <Security/Security.h>
#include <mach-o/dyld.h>
#endif

#include <csignal>
#include <cstdio>

static void log_callback(int level, const char* str)
{
    Logger::instance().addMessage(QString(str).trimmed(),
        Logger::MessageType::DEBUG,
        Logger::ComponentType::GNUTLS);
}


int pin_callback(void* userdata, int attempt, const char* token_url,
    const char* token_label, unsigned flags, char* pin,
    size_t pin_max)
{
    QString type = QObject::tr("user");
    if (flags & GNUTLS_PIN_SO) {
        type = QObject::tr("security officer");
    }

    QString outtext = QObject::tr("Please enter the %1 PIN for %2.").arg(type).arg(token_label);
    if (flags & GNUTLS_PKCS11_PIN_FINAL_TRY) {
        outtext += QObject::tr(" This is the FINAL try!");
    }
    if (flags & GNUTLS_PKCS11_PIN_COUNT_LOW) {
        outtext += QObject::tr(" Only few tries before token lock!");
    }

    MainWindow* w = (MainWindow*)userdata;
    MyInputDialog dialog(w, QLatin1String(token_url), outtext, QLineEdit::Password);
    dialog.show();

    QString text;
    bool ok = dialog.result(text);
    if (ok == false) {
        return -1;
    }

    snprintf(pin, pin_max, "%s", text.toUtf8().data());
    return 0;
}

namespace {
// Pictures of the interface are made without putting a window on the screen:
// every top-level widget is laid out and painted as usual, only not mapped.
class KeepOffScreen : public QObject {
public:
    using QObject::QObject;
protected:
    bool eventFilter(QObject* object, QEvent* event) override
    {
        if (event->type() == QEvent::Polish)
            if (auto widget = qobject_cast<QWidget*>(object); widget && widget->isWindow())
                widget->setAttribute(Qt::WA_DontShowOnScreen);
        return false;
    }
};

// The preview never reaches the password store of the system: it runs as on a
// computer that has none. Nothing is kept, read or removed, and no system
// prompt can appear. The views that show a remembered password bring a sample
// store of their own (MainWindow::previewView).
class NoSecretStore : public SecretStore::Backend {
public:
    bool available() const override { return false; }
    QString confirmationName(bool) const override { return {}; }
    bool save(const QString&, const QString&, QString*) override { return false; }
    bool has(const QString&) const override { return false; }
    void remove(const QString&) override {}
    void read(const QString&, QWidget*, const QString&,
        std::function<void(SecretStore::Result, QString, QString)> done) override
    {
        done(SecretStore::Result::Unavailable, {}, {});
    }
};
}

int main(int argc, char* argv[])
{
#ifdef Q_OS_WIN
    WindowsSystemService::hardenLibrarySearch();
    for (int i = 1; i < argc; ++i) {
        const auto command = QString::fromLocal8Bit(argv[i]);
        if (command == "--install-service" || command == "--uninstall-service" || command == "--recover-killswitch"
            || command == "--stop-service" || command == "--check-interface-closed") {
            QCoreApplication app(argc, argv);
            return command == "--install-service" ? WindowsSystemService::install()
                : command == "--uninstall-service" ? WindowsSystemService::uninstall()
                : command == "--check-interface-closed" ? WindowsSystemService::checkInterfaceClosed()
                : command == "--stop-service" ? WindowsSystemService::stop() : WindowsSystemService::recover();
        }
    }
#endif
    // Headless launchd mode must not initialize AppKit, user settings, or the
    // single-instance GUI. Its only persistent data are public gateway IPs.
    for (int i = 1; i < argc; ++i) {
        const auto arg = QString::fromLocal8Bit(argv[i]);
        if (arg == "--service-status") return queryNetworkServiceStatus(argc, argv);
        if (arg == "--service-diagnostics") return queryNetworkServiceDiagnostics(argc, argv);
        if (arg == "--service-ready") return queryNetworkServiceStatus(argc, argv, false);
        if (arg == "--service-disable") return disableNetworkServiceProtection(argc, argv);
        if (arg == "--network-service") return runNetworkService(argc, argv);
#ifndef Q_OS_WIN
        if (arg == "--boot-guard" || arg == "--prepare-boot" || arg == "--check-boot"
            || arg == "--check-tun" || arg == "--verify-guard" || arg == "--check-storage" || arg == "--check-pf-abi"
            || arg == "--migrate-preferences")
            return runBootProtection(argc, argv);
#endif
    }
#ifdef Q_OS_MACOS
    if (::geteuid() == 0) {
        std::fprintf(stderr, "Run the GUI as the desktop user. The network service owns root operations.\n");
        return 1;
    }
#endif
    bool haveTray = false;
    bool preview = false;
    for (int i = 1; i < argc; ++i)
        preview |= QString::fromLocal8Bit(argv[i]) == "--preview";

    qputenv("LOG2FILE", "1");

    qRegisterMetaType<Logger::Message>();

    QCoreApplication::setApplicationName(APP_NAME);
    QCoreApplication::setApplicationVersion(PROJECT_VERSION);
    QCoreApplication::setOrganizationName(PRODUCT_NAME_COMPANY);
    QCoreApplication::setOrganizationDomain(PRODUCT_NAME_COMPANY_DOMAIN);

    QtSingleApplication app(argc, argv);
    app.setProperty("previewMode", preview);
    // Before anything of the interface exists, so that no call of the preview
    // can reach a saved password.
    if (preview) SecretStore::setBackendForTests(std::make_shared<NoSecretStore>());
    if (app.isRunning() && !preview) {
#ifdef Q_OS_MACOS
        app.sendMessage("Wake up!");
        return 0;
#else
        OcSettings settings;
        if (settings.value("Settings/singleInstanceMode", true).toBool()) {
            app.sendMessage("Wake up!");
            return 0;
        }
#endif
    }
    app.setApplicationDisplayName(APP_NAME);
    app.setQuitOnLastWindowClosed(false);

    if (QSystemTrayIcon::isSystemTrayAvailable()) {
        haveTray=true;
    }

    std::unique_ptr<FileLogger> fileLog;
    if (!preview) fileLog = std::make_unique<FileLogger>();
    Logger::instance().addMessage(QString("%1 (%2) logging started...").arg(app.applicationDisplayName()).arg(app.applicationVersion()));

    gnutls_global_init();
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    openconnect_init_ssl();

    QCommandLineParser parser;
    parser.setApplicationDescription(
        QObject::tr("OpenConnect is a VPN client, that utilizes TLS and DTLS "
                    "for secure session establishment, and is compatible "
                    "with many VPN protocols."));
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addOption({"preview", QObject::tr("Preview the interface without administrator access or network changes")});
    parser.addOption({"preview-screenshot", QObject::tr("Save a UI rendering in preview mode and exit"), "path"});
    parser.addOption({"preview-view", QObject::tr("Which view --preview-screenshot renders"), "name", "main"});
    parser.addOption({"preview-appearance", QObject::tr("Render the preview in light or dark appearance"), "light|dark"});
    parser.addOption({"preview-progress", QObject::tr("Freeze every animation of the preview at this position (0..1)"), "number"});
    parser.addOption({"preview-step", QObject::tr("The step (1..4) the \"connecting\" preview shows"), "number", "2"});
    parser.addOption({"preview-language", QObject::tr("Language of the preview"), "ru|en"});
    parser.addOption({"preview-size", QObject::tr("Size of the main window in the preview"), "WxH"});
    parser.addOption({"preview-server", QObject::tr("Which of the sample servers (0..2) the picture has chosen"), "number", "1"});
    parser.addOption({"preview-server-name", QObject::tr("A name for the chosen sample server (to try a long one)"), "text"});
    parser.addOption({"preview-error", QObject::tr("The message the error views show (to try a long one)"), "text"});
    parser.addOption({"preview-error-detail", QObject::tr("The detail the service sends with that message"), "text"});
    parser.addOption({ { "s", "server" },
        QObject::tr("auto-connect to existing profile <name>"),
        QObject::tr("name")

    });

    parser.process(app);
    const auto screenshotPath = parser.value("preview-screenshot");
    if (!screenshotPath.isEmpty() && !preview)
        parser.showHelp(1);
    QTemporaryDir previewSettings;
    if (preview) {
        const auto appearance = parser.value("preview-appearance");
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
        if (appearance == QLatin1String("dark") || appearance == QLatin1String("light")) {
            QGuiApplication::styleHints()->setColorScheme(appearance == QLatin1String("dark") ? Qt::ColorScheme::Dark
                                                                                             : Qt::ColorScheme::Light);
            QCoreApplication::processEvents(); // the palette follows the appearance
        }
#endif
        // A frozen frame: the same picture every time it is rendered.
        if (parser.isSet("preview-progress") || !screenshotPath.isEmpty())
            Motion::freeze(parser.isSet("preview-progress") ? parser.value("preview-progress").toDouble() : 0.35);
    }
    const bool previewOfView = preview && (!screenshotPath.isEmpty() || parser.isSet("preview-view"));
    if (!screenshotPath.isEmpty()) {
        // Nothing of a picture being made appears on the screen.
        app.setProperty("previewScreenshot", true);
        app.installEventFilter(new KeepOffScreen(&app));
    }
    if (previewOfView) {
        // A chosen view is shown with the same sample servers on every
        // machine, kept apart from any real settings.
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, previewSettings.path());
        OcSettings settings;
        const bool english = parser.value("preview-language") == QLatin1String("en");
        QStringList servers = english
            ? QStringList{"Moscow office", "Saint Petersburg office, reserve line", "Data centre"}
            : QStringList{QStringLiteral("Офис Москва"), QStringLiteral("Офис Санкт-Петербург, резервный канал"),
                  QStringLiteral("Дата-центр")};
        const QStringList gateways{"https://vpn.example.com", "https://spb.example.com:8443", "https://203.0.113.10"};
        // The list is sorted by name; by default the second sample server is the chosen one.
        const int chosen = qBound(0, parser.value("preview-server").toInt(), 2);
        if (const auto name = parser.value("preview-server-name").trimmed(); !name.isEmpty()) servers[chosen] = name;
        for (int index = 0; index < servers.size(); ++index) {
            settings.setValue("server:" + servers.at(index) + "/server", gateways.at(index));
            settings.setValue("server:" + servers.at(index) + "/protocol-name", "anyconnect");
        }
        settings.setValue("Settings/language", english ? "en" : "ru");
        settings.setValue("Profiles/currentIndex", chosen);
        // The chosen server is found by its name once the list is loaded: a
        // name given on the command line sorts to another place.
        app.setProperty("previewServerName", servers.at(chosen));
        settings.sync();
    }

    const QString profileName{ parser.value(QLatin1String("server")) };
    MainWindow mainWindow(nullptr, haveTray, profileName);
    app.setActivationWindow(&mainWindow);
#ifdef PROJ_PKCS11
    gnutls_pkcs11_set_pin_function(pin_callback, &mainWindow);
#endif
    gnutls_global_set_log_function(log_callback);
#ifdef PROJ_GNUTLS_DEBUG
    gnutls_global_set_log_level(3);
#endif

    if (!screenshotPath.isEmpty()) mainWindow.setAttribute(Qt::WA_DontShowOnScreen);
    if (const auto size = parser.value("preview-size").split(QLatin1Char('x')); preview && size.size() == 2)
        mainWindow.resize(size.at(0).toInt(), size.at(1).toInt());
    // "Start without a window" on macOS: never show it, rather than show and hide.
    if (!mainWindow.startsHidden() || preview)
        mainWindow.show();
    mainWindow.setWindowTitle(APP_NAME);
    if (preview)
        mainWindow.setWindowTitle(QStringLiteral(APP_NAME) + " (preview)");
    if (previewOfView) {
        const auto view = parser.value("preview-view");
        const int step = parser.value("preview-step").toInt();
        const auto errorText = parser.value("preview-error");
        const auto errorDetail = parser.value("preview-error-detail");
        if (!MainWindow::previewViews().contains(view)) {
            std::fprintf(stderr, "Unknown view. Known views: %s\n",
                qPrintable(MainWindow::previewViews().join(QLatin1Char(' '))));
            return 1;
        }
        // Without a picture to save, the view stays on screen and moves: this
        // is how the states and their animations are looked at by eye.
        if (screenshotPath.isEmpty()) QTimer::singleShot(200, &mainWindow, [&mainWindow, view, step, errorText, errorDetail] {
            if (view == QLatin1String("preferences")) {
                QMetaObject::invokeMethod(&mainWindow, "showPreferences", Qt::QueuedConnection);
                return;
            }
            if (QWidget* target = mainWindow.previewView(view, step, errorText, errorDetail); target && target != &mainWindow) target->show();
        });
        else QTimer::singleShot(200, &mainWindow, [&mainWindow, &app, screenshotPath, view, step, errorText, errorDetail] {
            // The settings window is modal: take its picture from inside its own loop.
            if (view == QLatin1String("preferences")) {
                QTimer::singleShot(250, &mainWindow, [&mainWindow, &app, screenshotPath] {
                    auto settings = mainWindow.findChild<QWidget*>("preferencesDialog");
                    const bool saved = settings && settings->grab().save(screenshotPath);
                    if (settings) settings->close();
                    app.exit(saved ? 0 : 1);
                });
                QMetaObject::invokeMethod(&mainWindow, "showPreferences", Qt::QueuedConnection);
                return;
            }
            QWidget* target = mainWindow.previewView(view, step, errorText, errorDetail);
            if (!target) { app.exit(1); return; }
            QTimer::singleShot(250, target, [target, &app, screenshotPath] {
                app.exit(target->grab().save(screenshotPath) ? 0 : 1);
            });
        });
    }

#ifdef Q_OS_WIN
    // The installer and the uninstaller close a running interface themselves
    // (nsis/close-interface.cpp). Asked this way, the interface leaves at once:
    // no question about the block, no Disconnect of the user's own, no change
    // to the block. The service keeps the block and its saved state as they are.
    std::unique_ptr<QWinEventNotifier> installerQuit;
    if (!preview) {
        if (const auto event = WindowsSystemService::interfaceQuitEvent()) {
            installerQuit = std::make_unique<QWinEventNotifier>(event);
            QObject::connect(installerQuit.get(), &QWinEventNotifier::activated, &app, [&app, &installerQuit] {
                installerQuit->setEnabled(false);
                Logger::instance().addMessage(QStringLiteral("Closed at the request of the installer"));
                app.exit(0);
            });
        }
    }
#endif
    // A second launch asks the running copy to come forward. The window may be
    // hidden rather than minimised, so it has to be shown explicitly.
    QObject::connect(&app, &QtSingleApplication::messageReceived, &mainWindow,
        [&mainWindow](const QString& message) {
            Logger::instance().addMessage(message);
            mainWindow.showMainWindow();
        });
    return app.exec();
}
