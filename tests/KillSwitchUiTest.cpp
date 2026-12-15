// SPDX-License-Identifier: GPL-2.0-or-later
#include "NetworkGuard.h"
#include "NetworkService.h"
#include "NetworkClient.h"
#include "dialog/mainwindow.h"
#include "dialog/MyInputDialog.h"
#include "dialog/ServerSettingsDialog.h"
#include "dialog/TrayPanel.h"
#include "VpnOptions.h"
#include "DefaultServers.h"
#include "Lang.h"
#include <QSpinBox>
#include "dialog/NewProfileDialog.h"
#include "FileLogger.h"
#include "server_storage.h"
#include "VpnProgress.h"
#include "vpninfo.h"
#include "VpnTunnelParameters.h"
#include <QCheckBox>
#include <QComboBox>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPromise>
#include <QPushButton>
#include <QSettings>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QToolButton>
#include <QMenu>
#include <QTcpServer>
#include <QTcpSocket>
#include <QElapsedTimer>
#include <QProcess>
#include <QMessageBox>
#include <QtConcurrent/QtConcurrentRun>
#include <QtTest>
#include <QWindow>
#include <unistd.h>

namespace {
struct Firewall {
    QString installed;
    QString root = "anchor \"com.apple/*\" all";
    bool enabled = false;
    NetworkGuard::Result operator()(const QStringList& args, const QByteArray& data)
    {
        if (args.contains("-n")) {
            QProcess p;
            p.start("/sbin/pfctl", args);
            if (!p.waitForStarted()) return {1, {}, p.errorString()};
            p.write(data);
            p.closeWriteChannel();
            p.waitForFinished();
            return {p.exitCode(), QString::fromUtf8(p.readAllStandardOutput()), QString::fromUtf8(p.readAllStandardError())};
        }
        if (args == QStringList{"-sr"}) return {0, root, {}};
        if (args == QStringList{"-a", "com.apple", "-s", "Anchors"}) return {0, {}, {}};
        if (args == QStringList{"-v", "-s", "Interfaces"}) return {0, "lo0 (skip)\nen0", {}};
        if (args == QStringList{"-s", "info"}) return {0, enabled ? "Status: Enabled" : "Status: Disabled", {}};
        if (args == QStringList{"-a", NetworkGuard::anchor(), "-sr"}) return {0, installed, {}};
        if (args == QStringList{"-a", NetworkGuard::anchor(), "-f", "-"}) {
            // PF parser's canonical form was passed through -n immediately
            // before loading. For these tests the textual parser output is
            // needed by verify(), so canonicalize without mutating live PF.
            const auto parsed = (*this)({"-n", "-v", "-a", NetworkGuard::anchor(), "-f", "-"}, data);
            installed = parsed.output.trimmed();
            return {parsed.exitCode, {}, parsed.error};
        }
        if (args == QStringList{"-E"}) { enabled = true; return {0, {}, "Token : 123456"}; }
        if (args == QStringList{"-X", "123456"}) { enabled = false; return {0, {}, {}}; }
        if (args == QStringList{":prune-states"}) return {0, {}, {}};
        return {1, {}, "unexpected invocation"};
    }
};
}

class KillSwitchUiTest : public QObject {
    Q_OBJECT
    QTemporaryDir settingsDirectory;
private slots:
    void initTestCase()
    {
        QCoreApplication::setApplicationName("OpenConnect UI test");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDirectory.path());
        OcSettings settings;
        QCOMPARE(settings.format(), QSettings::IniFormat);
        QVERIFY(settings.fileName().startsWith(settingsDirectory.path() + '/'));
        settings.setValue("server:Example VPN/server", "https://vpn.example.test");
        settings.setValue("server:Example VPN/protocol-name", "anyconnect");
        // The expected captions below are the Russian ones, whatever the
        // language of the machine that runs the tests.
        settings.setValue("Settings/language", "ru");
    }

    void switchCanTurnOffWhileVpnWorkerIsRunning()
    {
        QTemporaryDir directory;
        Firewall pf;
        auto guard = new NetworkGuard(std::ref(pf), directory.filePath("state.json"));
        MainWindow window(nullptr, false, {}, guard);
        window.show();
        auto checkbox = window.findChild<QCheckBox*>("killSwitchCheckBox");
        auto connectButton = window.findChild<QPushButton*>("connectionButton");
        QTRY_VERIFY(connectButton->isEnabled());
        // Mimic a VPN worker that remains active during authentication/session.
        QPromise<void> worker;
        worker.start();
        window.futureWatcher.setFuture(worker.future());
        window.changeStatus(STATUS_CONNECTING);
        window.refreshKillSwitch();
        QVERIFY(window.futureWatcher.isRunning());
        QVERIFY(checkbox->isEnabled());
        QSignalBlocker blocked(checkbox);
        checkbox->setChecked(true);
        blocked.unblock();
        guard->requestEnabled(true);
        QString error;
        QVERIFY(guard->arm(QUrl("https://203.0.113.10"), error));
        window.refreshKillSwitch();
        QVERIFY(connectButton->isEnabled());
        checkbox->click();
        QTRY_VERIFY(!window.m_killSwitchBusy);
        QVERIFY(!guard->isArmed());
        QVERIFY(pf.installed.isEmpty());
        QVERIFY(!checkbox->isChecked());
        QVERIFY(window.futureWatcher.isRunning());
        QVERIFY(connectButton->isEnabled());
        worker.finish();
        window.futureWatcher.waitForFinished();
    }

    void logFailureDoesNotPreventGuiStartupAndWritableLoggingWorks()
    {
        FileLogger unavailable(nullptr, "/dev/null/not-a-directory");
        QVERIFY(!unavailable.available());
        QTemporaryDir directory;
        const auto filename = QCoreApplication::applicationName() + ".log";
        QVERIFY(QDir(directory.path()).mkdir(filename));
        FileLogger cannotOpenFile(nullptr, directory.path());
        QVERIFY(!cannotOpenFile.available());
        QVERIFY(QDir(directory.filePath(filename)).removeRecursively());
        FileLogger available(nullptr, directory.path());
        QVERIFY(available.available());
        Logger::instance().addMessage("non-sensitive diagnostic test line");
        QFile file(directory.filePath(QCoreApplication::applicationName() + ".log"));
        QVERIFY(file.open(QIODevice::ReadOnly));
        QVERIFY(file.readAll().contains("non-sensitive diagnostic test line"));
    }

    void changingMindDuringEnableFinishesOff()
    {
        QTemporaryDir directory;
        Firewall pf;
        MainWindow window(nullptr, false, {}, new NetworkGuard(std::ref(pf), directory.filePath("state.json")));
        window.show();
        auto checkbox = window.findChild<QCheckBox*>("killSwitchCheckBox");
        QTRY_VERIFY(window.findChild<QPushButton*>("connectionButton")->isEnabled());
        checkbox->click();
        QVERIFY(window.m_killSwitchBusy);
        QVERIFY(checkbox->isEnabled());
        checkbox->click();
        QTRY_VERIFY(!window.m_killSwitchBusy);
        QVERIFY(!window.m_killSwitch->isArmed());
        QVERIFY(!checkbox->isChecked());
        QVERIFY(pf.installed.isEmpty());
    }

    void authenticationDialogLeavesSystemSwitchAccessible()
    {
        QTemporaryDir directory;
        Firewall pf;
        MainWindow window(nullptr, false, {}, new NetworkGuard(std::ref(pf), directory.filePath("state.json")));
        window.show();
        auto input = QtConcurrent::run([&] {
            MyInputDialog dialog(&window, "Test authentication", "Password", QLineEdit::Password);
            dialog.show();
            QString unused;
            return dialog.result(unused);
        });
        QTimer::singleShot(100, &window, [&] {
            auto prompt = window.findChild<QInputDialog*>();
            QVERIFY(prompt);
            QCOMPARE(prompt->windowModality(), Qt::NonModal);
            QVERIFY(window.findChild<QCheckBox*>("killSwitchCheckBox")->isEnabled());
            emit window.cancelAuthDialogs();
        });
        QTRY_VERIFY(input.isFinished());
        QVERIFY(!input.result());
    }

    void typedGatewayCanConnectWhenThereAreNoSavedProfiles()
    {
        OcSettings settings;
        QMap<QString, QVariant> original;
        for (const auto& key : settings.allKeys()) original.insert(key, settings.value(key));
        const auto restore = qScopeGuard([&] {
            settings.clear();
            for (auto it = original.cbegin(); it != original.cend(); ++it) settings.setValue(it.key(), it.value());
            settings.sync();
        });
        settings.clear(); settings.sync();
        QTemporaryDir directory; Firewall pf;
        MainWindow window(nullptr, false, {}, new NetworkGuard(std::ref(pf), directory.filePath("state.json")));
        window.show();
        auto profiles = window.findChild<QComboBox*>("serverList");
        auto button = window.findChild<QPushButton*>("connectionButton");
        QTRY_COMPARE(profiles->count(), 0);
        QTest::qWait(100); // Let the initial no-profile state enter.
        QVERIFY(!button->isEnabled());
        profiles->setEditText("https://vpn.example.test");
        QCOMPARE(profiles->currentIndex(), -1);
        QTRY_VERIFY2(button->isEnabled(), "A typed gateway must enable Connect on a fresh installation");
        bool dialogOpened = false;
        QTimer dismiss;
        connect(&dismiss, &QTimer::timeout, &window, [&] {
            if (auto dialog = window.findChild<NewProfileDialog*>()) {
                dialogOpened = true; dismiss.stop(); dialog->reject();
            }
        });
        dismiss.start(10);
        button->click();
        QTRY_VERIFY(dialogOpened);
        QVERIFY(button->isEnabled());
        profiles->clearEditText();
        QTRY_VERIFY(!button->isEnabled());
        QVERIFY(pf.installed.isEmpty());
    }

    void enterInTheServerFieldLeavesNoPhantomEntry()
    {
        OcSettings settings;
        QMap<QString, QVariant> original;
        for (const auto& key : settings.allKeys()) original.insert(key, settings.value(key));
        const auto restore = qScopeGuard([&] {
            settings.clear();
            for (auto it = original.cbegin(); it != original.cend(); ++it) settings.setValue(it.key(), it.value());
            settings.sync();
        });
        settings.clear(); settings.sync();
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY(service.start(error)); service.m_monitor.stop();
        service.m_busy = true; // Hold the request before any network worker starts.
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, false, {}, nullptr, client); window.show();
        auto profiles = window.findChild<QComboBox*>("serverList");
        QTRY_VERIFY(client->available());
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QTest::qWait(100);
        profiles->setEditText("https://vpn.example.test");
        QString savedName; int dialogs = 0;
        QTimer accept;
        connect(&accept, &QTimer::timeout, &window, [&] {
            if (auto dialog = window.findChild<NewProfileDialog*>()) {
                savedName = dialog->getNewProfileName(); ++dialogs; accept.stop();
                QMetaObject::invokeMethod(dialog, "on_buttonBox_accepted", Qt::DirectConnection);
            }
        });
        accept.start(10);
        // An editable combo box would insert the typed text as an item of its own.
        QTest::keyClick(profiles->lineEdit(), Qt::Key_Return);
        QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
        QCOMPARE(dialogs, 1);
        QCOMPARE(savedName, QString("vpn.example.test"));
        QCOMPARE(profiles->count(), 1);
        QCOMPARE(profiles->currentText(), savedName);
        QCOMPARE(profiles->findText("https://vpn.example.test"), -1);
        window.findChild<QPushButton*>("connectionButton")->click();
        QTRY_VERIFY(service.m_pendingProfile.isEmpty());
    }

    void quickConnectSelectsTheNewProfileAndRetriesWithoutAnotherSetupDialog()
    {
        OcSettings settings;
        QMap<QString, QVariant> original;
        for (const auto& key : settings.allKeys()) original.insert(key, settings.value(key));
        const auto restore = qScopeGuard([&] {
            settings.clear();
            for (auto it = original.cbegin(); it != original.cend(); ++it) settings.setValue(it.key(), it.value());
            settings.sync();
        });
        settings.clear(); settings.sync();
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY(service.start(error)); service.m_monitor.stop();
        service.m_busy = true; // Exercise the real IPC request without starting a network worker.
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, false, {}, nullptr, client); window.show();
        auto profiles = window.findChild<QComboBox*>("serverList");
        auto button = window.findChild<QPushButton*>("connectionButton");
        QTRY_VERIFY(client->available());
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QTest::qWait(100);
        profiles->setEditText("https://vpn.example.test");
        QTRY_VERIFY(button->isEnabled());
        QString savedName;
        QTimer accept;
        connect(&accept, &QTimer::timeout, &window, [&] {
            if (auto dialog = window.findChild<NewProfileDialog*>()) {
                savedName = dialog->getNewProfileName(); accept.stop();
                QMetaObject::invokeMethod(dialog, "on_buttonBox_accepted", Qt::DirectConnection);
            }
        });
        accept.start(10); button->click();
        QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
        QVERIFY(!savedName.isEmpty());
        QCOMPARE(profiles->count(), 1);
        QCOMPARE(profiles->currentText(), savedName);
        QCOMPARE(service.m_pendingProfile.value("gateway").toString(), QString("https://vpn.example.test"));
        QCOMPARE(service.m_pendingProfile.value("protocol").toString(), QString("anyconnect"));
        QTRY_COMPARE(button->text(), QString("Отменить"));
        button->click();
        QTRY_COMPARE(button->text(), QString("Подключиться"));
        button->click();
        QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
        QVERIFY(!window.findChild<NewProfileDialog*>());
        button->click();
        QTRY_VERIFY(service.m_pendingProfile.isEmpty());
        QVERIFY(pf.installed.isEmpty());
    }

    void firstConnectAndRetrySendOneCommandWithoutDuplicateSessionError()
    {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QString error;
        QVERIFY(service.start(error));
        service.m_monitor.stop();
        service.m_busy = true; // Hold the request before any real VPN worker starts.
        OcSettings settings;
        const auto profile = QString("First connection regression");
        settings.setValue("server:" + profile + "/server", "https://203.0.113.10");
        settings.setValue("server:" + profile + "/protocol-name", "anyconnect");
        settings.sync();
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, false, {}, nullptr, client);
        window.show();
        auto button = window.findChild<QPushButton*>("connectionButton");
        auto profiles = window.findChild<QComboBox*>("serverList");
        QTRY_VERIFY(client->available());
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QTRY_VERIFY(profiles->findText(profile) >= 0);
        profiles->setCurrentText(profile);
        QObject::disconnect(&window, &MainWindow::connectionErrorChanged, &window, nullptr);
        QSignalSpy failures(&window, &MainWindow::connectionErrorChanged);
        auto fence = [&] {
            // Drain queued button handlers, then request a reply on the same
            // socket so all preceding connect/cancel responses are consumed.
            QCoreApplication::sendPostedEvents(nullptr, QEvent::MetaCall);
            bool received = false;
            client->request("status", {}, [&](const QJsonObject&, const QString&) { received = true; });
            QTRY_VERIFY(received);
        };
        for (int attempt = 0; attempt < 3; ++attempt) {
            QTRY_COMPARE(button->text(), QString("Подключиться"));
            button->click();
            fence();
            QCOMPARE(failures.count(), 0);
            QCOMPARE(service.status().value("vpn").toObject().value("state").toString(), QString("connecting"));
            QCOMPARE(button->text(), QString("Отменить"));
            // Enter, a tray action or an already queued second click must not
            // start another session while the first is being authenticated.
            window.on_connectClicked();
            window.on_connectClicked();
            fence();
            QCOMPARE(failures.count(), 0);
            button->click();
            fence();
            QCOMPARE(failures.count(), 0);
            QTRY_COMPARE(service.status().value("vpn").toObject().value("state").toString(), QString("disconnected"));
        }
        settings.remove("server:" + profile);
    }

    void remoteSwitchAndDisconnectAreIndependentAndGuiCanReconnect()
    {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QString error;
        QVERIFY2(service.start(error), qPrintable(error));
        {
            auto client = new NetworkClient(nullptr, socket, getuid());
            MainWindow window(nullptr, false, {}, nullptr, client);
            window.show();
            window.findChild<QComboBox*>("serverList")->setCurrentText("https://203.0.113.10");
            QTRY_VERIFY(client->available());
            auto toggle = window.findChild<QCheckBox*>("killSwitchCheckBox");
            QTRY_VERIFY(window.findChild<QLabel*>("killSwitchStatusLabel")->text().startsWith("Выключено"));
            // Reloading profiles on startup may have replaced the editable text.
            window.findChild<QComboBox*>("serverList")->setCurrentText("https://203.0.113.10");
            toggle->click();
            QTRY_VERIFY(guard.isArmed());
            QTRY_VERIFY(service.status().value("firewall").toObject().value("verified").toBool());
            QVERIFY(window.findChild<QPushButton*>("connectionButton")->isEnabled());
            // The engine event is injected; no real VPN or credentials are used.
            service.sessionEvent({{"event", "connected"}, {"ip", "10.23.0.2"}});
            QTRY_COMPARE(window.findChild<QPushButton*>("connectionButton")->text(), QString("Отключиться"));
            window.findChild<QPushButton*>("connectionButton")->click();
            QTRY_COMPARE(service.status().value("vpn").toObject().value("state").toString(), QString("disconnected"));
            QVERIFY(guard.isArmed());
        }
        QVERIFY(guard.isArmed()); // Closing the GUI did not release the firewall.
        NetworkClient replacement(nullptr, socket, getuid());
        QSignalSpy snapshots(&replacement, &NetworkClient::statusChanged);
        replacement.start(); QTRY_VERIFY(!snapshots.isEmpty());
        QVERIFY(snapshots.last().at(0).toJsonObject().value("firewall").toObject().value("armed").toBool());
        replacement.request("firewall", {{"enabled", false}, {"gateway", "https://203.0.113.10"}});
        QTRY_VERIFY(!guard.isArmed());
        QVERIFY(pf.installed.isEmpty());
    }

    void ipcRejectsUnsafeParametersAndFakeServerIdentity()
    {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QString error;
        QVERIFY(service.start(error));
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        QString rejected;
        client.request("exec", {{"command", "must-never-run"}}, [&](const QJsonObject&, const QString& e) { rejected = e; });
        QTRY_VERIFY(!rejected.isEmpty());
        rejected.clear();
        client.request("firewall", {{"enabled", true}, {"gateway", "http://unsafe.invalid"}},
            [&](const QJsonObject&, const QString& e) { rejected = e; });
        QTRY_VERIFY(!rejected.isEmpty());
        QVERIFY(!guard.isArmed()); QVERIFY(pf.installed.isEmpty());
        for (const auto& params : {QJsonObject{{"gateway", "https://user:password@203.0.113.10"}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"vpncScript", "/tmp/do-not-execute"}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"protocol", "unknown-protocol"}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"tls12Only", "not-a-boolean"}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"legacyAuth", "not-a-boolean"}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"proxy", true}},
                // Per-server settings: an unknown name, a wrong type, a value
                // outside the limits and text that is not plain option text.
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", "not-an-object"}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"script", "/tmp/do-not-execute"}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"mtu", "1300"}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"mtu", 100}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"mtu", 1300.5}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"tcpKeepalive", 999999}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"pfs", 1}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"compression", "everything"}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"useragent", "x\" & calc"}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"localHostname", "host;rm -rf"}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"gnutlsPriority", "NORMAL\n$(id)"}}}},
                QJsonObject{{"gateway", "https://203.0.113.10"}, {"options", QJsonObject{{"sni", QString(300, 'a')}}}}}) {
            rejected.clear();
            client.request("connect", params, [&](const QJsonObject&, const QString& e) { rejected = e; });
            QTRY_VERIFY(!rejected.isEmpty());
            QCOMPARE(service.status().value("vpn").toObject().value("state").toString(), QString("disconnected"));
        }
        NetworkClient untrusted(nullptr, socket, getuid() + 1);
        QSignalSpy failure(&untrusted, &NetworkClient::unavailable);
        untrusted.start(); QTRY_VERIFY(!failure.isEmpty()); QVERIFY(!untrusted.available());
    }

    void enabledKillSwitchAcceptsDifferentGatewaysAndAllCompiledProtocols()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QVERIFY(guard.arm(QUrl(), error));
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY(service.start(error)); service.m_monitor.stop();
        service.m_busy = true; // No live worker, credentials or network used.
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        struct oc_vpn_proto* protocols = nullptr;
        QVERIFY(openconnect_get_supported_protocols(&protocols) > 0);
        QStringList supported;
        for (auto p = protocols; p->name; ++p) supported << QString::fromUtf8(p->name);
        openconnect_free_supported_protocols(protocols);
        for (const auto& protocol : supported) {
            bool replied = false; QString failure;
            client.request("connect", {{"gateway", "https://another.example.test:8443/group"}, {"protocol", protocol}, {"tls12Only", true}},
                [&](const QJsonObject&, const QString& e) { failure = e; replied = true; });
            QTRY_VERIFY(replied); QVERIFY2(failure.isEmpty(), qPrintable(failure));
            QCOMPARE(service.m_pendingProfile.value("protocol").toString(), protocol);
            QVERIFY(service.m_pendingProfile.value("tls12Only").toBool());
            QVERIFY(guard.isArmed());
            replied = false;
            client.request("disconnect", {}, [&](const QJsonObject&, const QString&) { replied = true; });
            QTRY_VERIFY(replied);
            QVERIFY(guard.isArmed());
        }
    }

    void recoveryFailureKeepsOffControlAvailableAndIgnoresInvalidProfile()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        const auto state = directory.filePath("state.json"), boot = directory.filePath("boot.json");
        {
            NetworkGuard previous(std::ref(pf), state, boot);
            QVERIFY(previous.arm(QUrl("https://203.0.113.10"), error));
        }
        // Another app changes PF while this client's protection was persisted ON.
        pf.root.prepend("pass quick all\n");
        NetworkGuard guard(std::ref(pf), state, boot);
        QVERIFY(!guard.restoreBootProtection(error));
        QVERIFY(!error.isEmpty());
        const auto recoveryError = error;
        NetworkService service(&guard, getuid(), directory.filePath("control.sock"));
        QVERIFY2(service.start(error, recoveryError), qPrintable(error));
        service.m_monitor.stop();
        auto client = new NetworkClient(nullptr, directory.filePath("control.sock"), getuid());
        MainWindow window(nullptr, false, {}, nullptr, client);
        window.show();
        QTRY_VERIFY(client->available());
        QTRY_VERIFY(!service.status().value("firewall").toObject().value("verified").toBool());
        window.findChild<QComboBox*>("serverList")->setCurrentText("http://invalid-for-connect");
        auto off = window.findChild<QPushButton*>("killSwitchOffButton");
        QVERIFY(off && off->isEnabled());
        off->click();
        QTRY_VERIFY(!guard.isArmed());
        QTRY_VERIFY(service.status().value("firewall").toObject().value("verified").toBool());
        QVERIFY(pf.installed.isEmpty());
        QVERIFY(service.status().value("firewall").toObject().value("error").toString().isEmpty());
        bool enabled = true; NetworkGuard::Policy policy;
        QVERIFY(NetworkGuard::readBootPolicy(boot, policy, enabled, error));
        QVERIFY(!enabled);
        // Recovery did not replace the other application's root policy.
        QVERIFY(pf.root.startsWith("pass quick all"));
    }

    void explicitOffWorksWithUncheckedToggleAfterFailedRecovery()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        NetworkService service(&guard, getuid(), directory.filePath("control.sock"));
        QVERIFY(service.start(error, "Injected recovery failure"));
        auto client = new NetworkClient(nullptr, directory.filePath("control.sock"), getuid());
        MainWindow window(nullptr, false, {}, nullptr, client);
        window.show(); QTRY_VERIFY(client->available());
        QTRY_VERIFY(!window.findChild<QCheckBox*>("killSwitchCheckBox")->isChecked());
        window.findChild<QPushButton*>("killSwitchOffButton")->click();
        QTRY_VERIFY(service.status().value("firewall").toObject().value("verified").toBool());
        QVERIFY(!guard.isArmed());
        QVERIFY(service.status().value("firewall").toObject().value("error").toString().isEmpty());
    }

    void monitorDoesNotHideAStartupRecoveryFailure()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QVERIFY(guard.arm(QUrl("https://203.0.113.10"), error));
        NetworkService service(&guard, getuid(), directory.filePath("control.sock"));
        QVERIFY(service.start(error, "Injected startup recovery failure"));
        QVERIFY(service.m_recoveryRequired);
        QVERIFY(QMetaObject::invokeMethod(&service.m_monitor, "timeout", Qt::DirectConnection));
        QVERIFY(!service.m_verification.isRunning());
        const auto state = service.status().value("firewall").toObject();
        QVERIFY(!state.value("verified").toBool());
        QVERIFY(!state.value("error").toString().isEmpty());
    }

    void malformedOrOversizedIpcMessagesCannotChangeFirewall()
    {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QString error;
        QVERIFY(service.start(error));
        for (const auto& data : {QByteArray("{broken-json}\n"), QByteArray(65537, 'x')}) {
            QLocalSocket client;
            client.connectToServer(socket);
            QTRY_COMPARE(client.state(), QLocalSocket::ConnectedState);
            client.write(data); client.flush();
            QTRY_COMPARE(client.state(), QLocalSocket::UnconnectedState);
            QVERIFY(pf.installed.isEmpty()); QVERIFY(!guard.isArmed());
        }
    }

    void authChallengeCanBeCancelledWithoutAnyVpnOrFirewallMutation()
    {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        ServiceVpnSession session(&guard, {});
        QSignalSpy challenges(&session, &ServiceVpnSession::notification);
        auto pending = QtConcurrent::run([&] {
            QString answer;
            return session.input("Пароль VPN", "Password", {}, true, {}, {}, answer);
        });
        QTRY_VERIFY(!challenges.isEmpty());
        const auto challenge = challenges.first().at(0).toJsonObject().value("challenge").toString();
        QVERIFY(!session.answer("wrong-challenge", true, "not-a-secret"));
        QVERIFY(session.answer(challenge, false, {}));
        QTRY_VERIFY(pending.isFinished()); QVERIFY(!pending.result());
        QVERIFY(pf.installed.isEmpty());
    }

    void ownerExitCancelsAnUnfinishedLoginButPreservesAnEstablishedVpn()
    {
        for (const bool connected : {false, true}) {
            QTemporaryDir directory; Firewall pf; QString error;
            NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
            const auto socket = directory.filePath("control.sock");
            NetworkService service(&guard, getuid(), socket);
            QVERIFY(service.start(error)); service.m_monitor.stop();
            auto owner = new NetworkClient(nullptr, socket, getuid());
            owner->start(); QTRY_VERIFY(owner->available());
            QTRY_COMPARE(service.m_clients.size(), 1);
            service.m_owner = service.m_clients.first();
            service.m_session = new ServiceVpnSession(&guard, {}, &service);
            service.m_vpnState = connected ? "connected" : "connecting";
            service.m_vpnDetails = {{"phase", connected ? "connected" : "authenticating"}};
            // No prompt is pending: this is the gap after credentials have
            // been submitted, before the remote server responds. No real VPN
            // worker, credentials or network connection is needed.
            QVERIFY(!service.m_session->awaitingInput());
            delete owner;
            QTRY_VERIFY(service.m_clients.isEmpty());
            QSignalSpy events(service.m_session, &ServiceVpnSession::notification);
            auto input = QtConcurrent::run([&] {
                QString unused;
                return service.m_session->input("Test", "Next form", {}, true, {}, {}, unused);
            });
            QTRY_VERIFY(input.isFinished() || service.m_session->awaitingInput());
            const bool rejectedAfterExit = input.isFinished();
            if (!rejectedAfterExit) {
                QTRY_VERIFY(!events.isEmpty());
                const auto challenge = events.first().first().toJsonObject().value("challenge").toString();
                QVERIFY(service.m_session->answer(challenge, false, {}));
            }
            QTRY_VERIFY(input.isFinished());
            QVERIFY(!input.result());
            QCOMPARE(rejectedAfterExit, !connected);
            QVERIFY(pf.installed.isEmpty());
        }
    }

    void openConnectCommandProducerRetainsItsNonblockingContract()
    {
        VpnInfo vpn("Command endpoint regression", new StoredServer,
            static_cast<VpnCallbacks*>(nullptr));
        const auto flags = ::fcntl(vpn.get_cmd_fd(), F_GETFL);
        QVERIFY(flags >= 0);
        QVERIFY2(flags & O_NONBLOCK,
            "A blocking command producer can freeze the system service and prevent OFF");
    }

    void fullCommandPipeKeepsControlResponsiveAndRetriesOneCancellation()
    {
        int descriptors[2];
        QVERIFY(::pipe(descriptors) == 0);
        const auto closePipe = qScopeGuard([&] { ::close(descriptors[0]); ::close(descriptors[1]); });
        for (const auto fd : descriptors)
            QVERIFY(::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        guard.requestEnabled(false);
        ServiceVpnSession session(&guard, {});
        session.m_fd = descriptors[1];
        const auto unbind = qScopeGuard([&] { session.m_fd = -1; });
        // Only one unacknowledged stats command is permitted, even if status
        // requests outpace a worker which is no longer reading commands.
        for (int i = 0; i < 10000; ++i) session.requestStats();
        char command;
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(1));
        QCOMPARE(command, char(OC_CMD_STATS));
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(-1));
        const char filler = OC_CMD_STATS;
        int filled = 0;
        while (::write(descriptors[1], &filler, 1) == 1) ++filled;
        QVERIFY(filled > 0);
        QVERIFY(errno == EAGAIN || errno == EWOULDBLOCK);

        NetworkService service(&guard, getuid(), directory.filePath("control.sock"));
        QVERIFY(service.start(error)); service.m_monitor.stop();
        service.m_session = &session; service.m_vpnState = "connecting";
        const auto detach = qScopeGuard([&] { service.m_session = nullptr; });
        NetworkClient client(nullptr, directory.filePath("control.sock"), getuid());
        client.start(); QTRY_VERIFY(client.available());
        QElapsedTimer elapsed; elapsed.start();
        for (int i = 0; i < 10000; ++i) { session.cancel(); session.requestStats(); }
        QVERIFY2(elapsed.elapsed() < 2000, "Full command pipe blocked the service control thread");
        bool replied = false;
        client.request("disconnect", {}, [&](const QJsonObject&, const QString& failure) {
            QVERIFY(failure.isEmpty()); replied = true;
        });
        QTRY_VERIFY(replied);
        replied = false;
        client.request("firewall", {{"enabled", false}}, [&](const QJsonObject&, const QString& failure) {
            QVERIFY(failure.isEmpty()); replied = true;
        });
        QTRY_VERIFY(replied);
        QTRY_VERIFY(!service.status().value("firewall").toObject().value("busy").toBool());
        QVERIFY(service.status().value("firewall").toObject().value("verified").toBool());

        char buffer[4096];
        while (::read(descriptors[0], buffer, sizeof(buffer)) > 0) {}
        // Cancel is retried by a timer, without another user command, once
        // the worker has space. Subsequent cancels never enqueue duplicates.
        ssize_t received = -1;
        auto cancellationArrived = [&] {
            if (received != 1) received = ::read(descriptors[0], &command, 1);
            return received == 1;
        };
        QTRY_VERIFY(cancellationArrived());
        QCOMPARE(command, char(OC_CMD_CANCEL));
        for (int i = 0; i < 10000; ++i) session.cancel();
        QCOMPARE(::read(descriptors[0], &command, 1), ssize_t(-1));
        QVERIFY(errno == EAGAIN || errno == EWOULDBLOCK);
    }

    void profileTlsCompatibilityIsOptionalAndStoredPerProfile()
    {
        StoredServer profile;
        QVERIFY(!profile.get_tls12_only());
        QVERIFY(!profile.get_legacy_auth());
        profile.set_label("TLS profile regression");
        profile.set_server_gateway("https://vpn.example.test");
        profile.set_protocol_name("anyconnect");
        profile.set_tls12_only(true); profile.set_legacy_auth(true); profile.save();
        QString name = "TLS profile regression";
        StoredServer loaded; QVERIFY(loaded.load(name));
        QVERIFY(loaded.get_tls12_only());
        QVERIFY(loaded.get_legacy_auth());
        StoredServer independent; QVERIFY(!independent.get_tls12_only());
    }

    void serverSettingsCollectNoLegacySecretsAndPreserveExistingSettings()
    {
        const auto name = QString("Service editor security regression");
        const auto prefix = "server:" + name + "/";
        OcSettings settings;
        settings.setValue(prefix + "server", "https://vpn.example.test");
        settings.setValue(prefix + "batch", true);
        settings.setValue(prefix + "password", QByteArray("old-test-password"));
        settings.setValue(prefix + "token-str", QByteArray("old-test-token"));
        settings.setValue(prefix + "token-type", int(OC_TOKEN_MODE_TOTP));
        settings.setValue(prefix + "client-key", QByteArray());
        settings.setValue(prefix + "proxy", true);
        settings.setValue(prefix + "vpnc-script", "/test/legacy-script");
        settings.setValue(prefix + "interface-name", "Legacy adapter");
        settings.sync();
        QMap<QString, QVariant> original;
        for (const auto& key : settings.allKeys())
            if (key.startsWith(prefix)) original.insert(key, settings.value(key));

        ServerSettingsDialog dialog(name);
        dialog.show();
        // The window has no control at all for what the service refuses.
        for (const auto& control : {"batchModeBox", "useProxyBox", "tokenEdit", "tokenBox",
                 "caCertEdit", "caCertButton", "userKeyEdit", "userKeyButton", "userCertEdit",
                 "userCertButton", "interfaceNameEdit", "vpncScriptEdit", "vpncScriptButton", "loglevelBox"})
            QVERIFY2(!dialog.findChild<QWidget*>(control), control);
        // Every OpenConnect setting of the table is on screen with its explanation.
        for (const auto& option : VpnOptions::all()) {
            auto control = dialog.findChild<QWidget*>(QStringLiteral("option_") + QLatin1String(option.key));
            QVERIFY2(control, option.key);
            QVERIFY2(control->accessibleDescription().contains(QString::fromUtf8(option.helpRu)), option.key);
            QVERIFY2(control->accessibleDescription().contains(QLatin1String(option.cli)), option.key);
        }
        dialog.findChild<QLineEdit*>("usernameEdit")->setText("changed-user");
        dialog.findChild<QCheckBox*>("tls12OnlyBox")->setChecked(true);
        dialog.findChild<QSpinBox*>("option_tcpKeepalive")->setValue(60);
        // Below the smallest real value: stored as that value, never as-is.
        dialog.findChild<QSpinBox*>("option_mtu")->setValue(200);
        dialog.findChild<QCheckBox*>("option_pfs")->setChecked(true);
        dialog.findChild<QLineEdit*>("option_localHostname")->setText("work-laptop");
        dialog.save();
        QCOMPARE(dialog.result(), int(QDialog::Accepted));
        settings.sync();
        for (auto value = original.cbegin(); value != original.cend(); ++value)
            QCOMPARE(settings.value(value.key()), value.value());
        QCOMPARE(settings.value(prefix + "username").toString(), QString("changed-user"));
        QVERIFY(settings.value(prefix + "tls12-only").toBool());
        QCOMPARE(settings.value(prefix + "option-tcpKeepalive").toInt(), 60);
        QCOMPARE(settings.value(prefix + "option-mtu").toInt(), 576);
        QVERIFY(settings.value(prefix + "option-pfs").toBool());
        QVERIFY(!settings.contains(prefix + "option-forceDpd")); // untouched settings are not written

        // What the profile sends is exactly what the service accepts.
        QString loadName = name;
        StoredServer loaded; QVERIFY(loaded.load(loadName) > 0);
        const auto options = loaded.service_options();
        QCOMPARE(options.value("tcpKeepalive").toInt(), 60);
        QCOMPARE(options.value("mtu").toInt(), 576);
        QCOMPARE(options.value("pfs").toBool(), true);
        QCOMPARE(options.value("localHostname").toString(), QString("work-laptop"));
        QCOMPARE(options.size(), 4);
        QString error;
        QVERIFY2(VpnOptions::validate(options, error), qPrintable(error));
        // A value the service would refuse cannot be stored in a profile at all.
        loaded.set_option("useragent", "bad\"agent`id`");
        loaded.set_option("mtu", 99999);
        loaded.set_option("not-an-option", "x");
        QVERIFY(!loaded.service_options().contains("useragent"));
        QVERIFY(!loaded.service_options().contains("mtu"));
        QCOMPARE(loaded.service_options().size(), 3);
        settings.remove("server:" + name);
    }

    void everyServerOptionIsDescribedInBothLanguagesAndHasSafeLimits()
    {
        QSet<QString> keys;
        for (const auto& option : VpnOptions::all()) {
            const auto key = QLatin1String(option.key);
            QVERIFY2(!keys.contains(key), option.key); keys.insert(key);
            QVERIFY2(QByteArray(option.cli).startsWith("--"), option.key);
            for (const char* text : {option.titleEn, option.titleRu, option.helpEn, option.helpRu})
                QVERIFY2(text && qstrlen(text) > 8, option.key);
            QVERIFY2(VpnOptions::valid(option, QJsonValue::fromVariant(VpnOptions::defaultValue(option))), option.key);
            if (option.kind == VpnOptions::Kind::Text) {
                QVERIFY2(option.maxLength > 0 && option.maxLength <= 512, option.key);
                // Nothing a shell, a path or a config file would treat specially.
                for (const auto& hostile : {"a\nb", "a\rb", "a|b", "a`b", "$(a)", "a\"b", "a'b", "a\\b", "a<b", "a&b"})
                    QVERIFY2(!VpnOptions::valid(option, QString::fromLatin1(hostile)), option.key);
                // A User-Agent is an HTTP header value and legitimately holds
                // "Mozilla/5.0 (X11; Linux)"; nothing else may carry these.
                if (qstrcmp(option.key, "useragent") != 0)
                    for (const auto& hostile : {"a;b", "../a"})
                        QVERIFY2(!VpnOptions::valid(option, QString::fromLatin1(hostile)), option.key);
            }
            if (option.kind == VpnOptions::Kind::Int) {
                QVERIFY2(option.min <= option.max, option.key);
                QVERIFY2(!VpnOptions::valid(option, option.max + 1), option.key);
                QVERIFY2(!VpnOptions::valid(option, -1), option.key);
            }
        }
        QVERIFY(keys.contains("tcpKeepalive"));
    }

    // The server accepts the connection and then says nothing. GnuTLS used to
    // wait inside the handshake for 40 seconds without looking at the command
    // pipe, so Cancel did nothing until that time ran out.
    void cancelEndsAnAttemptWhoseTlsHandshakeTheServerNeverAnswers()
    {
        QTcpServer silent;
        QVERIFY(silent.listen(QHostAddress::LocalHost));
        QList<QTcpSocket*> held;
        connect(&silent, &QTcpServer::newConnection, &silent, [&] {
            while (auto socket = silent.nextPendingConnection()) held << socket;
        });
        const auto url = QStringLiteral("https://127.0.0.1:%1").arg(silent.serverPort());
        auto profile = new StoredServer;
        profile->set_server_gateway(url);
        profile->set_protocol_name("anyconnect");
        VpnInfo vpn("OpenConnect UI test agent", profile, static_cast<VpnCallbacks*>(nullptr));
        vpn.setUrl(QUrl(url));
        auto attempt = QtConcurrent::run([&vpn] { return vpn.connect(); });
        // If a check below fails, the session must still outlive its worker.
        const auto finish = qScopeGuard([&attempt] { attempt.waitForFinished(); });
        QTRY_VERIFY(!held.isEmpty());
        QTest::qWait(1500); // well inside the handshake, nothing coming back
        QVERIFY(!attempt.isFinished());
        QElapsedTimer sinceCancel; sinceCancel.start();
        const char cancel = OC_CMD_CANCEL;
        QCOMPARE(::write(vpn.get_cmd_fd(), &cancel, 1), ssize_t(1));
        QTRY_VERIFY_WITH_TIMEOUT(attempt.isFinished(), 5000);
        QVERIFY2(sinceCancel.elapsed() < 2500, qPrintable(QString::number(sinceCancel.elapsed())));
        QVERIFY(attempt.result() != 0);
    }

    void everyServerOptionIsAcceptedByTheOpenConnectLibrary()
    {
        const QJsonObject options{{"tcpKeepalive", 60}, {"forceDpd", 30}, {"noHttpKeepalive", true},
            {"mtu", 1300}, {"baseMtu", 1400}, {"disableIpv6", true}, {"compression", "none"}, {"passTos", true},
            {"queueLen", 64}, {"dtlsLocalPort", 40000}, {"reportedOs", "win"},
            {"useragent", "AnyConnect Windows 4.10"}, {"versionString", "4.10.07061"},
            {"localHostname", "work-laptop"}, {"sni", "vpn.example.test"}, {"pfs", true},
            {"allowInsecureCrypto", true}, {"gnutlsPriority", "NORMAL:%COMPAT"},
            {"dtlsCiphers", "AES256-SHA"}, {"dtls12Ciphers", "ECDHE-RSA-AES256-GCM-SHA384"}};
        // One value for every entry of the table: a new setting cannot be
        // added without also being exercised against the library here.
        QCOMPARE(options.size(), VpnOptions::all().size());
        QString error;
        QVERIFY2(VpnOptions::validate(options, error), qPrintable(error));
        auto profile = new StoredServer;
        profile->set_server_gateway("https://vpn.example.test");
        profile->set_protocol_name("anyconnect");
        profile->set_service_options(options);
        QCOMPARE(profile->service_options(), options);
        VpnInfo vpn("OpenConnect UI test agent", profile, static_cast<MainWindow*>(nullptr));
        QVERIFY2(vpn.applyOptions(), qPrintable(vpn.last_err));
    }

    // The empty white window: the main window was minimised and, a moment
    // later, hidden; when the system put it back on screen the application
    // still treated it as hidden and painted nothing.
    void hiddenWindowIsNeverLeftMinimisedAndComesBackPainted()
    {
        MainWindow window(nullptr, true);
        window.show();
        QVERIFY(QTest::qWaitForWindowExposed(&window));
        QVERIFY(window.m_trayPanel);

        window.hideToTray();
        QVERIFY(!window.isVisible());
        QVERIFY(!window.isMinimized());
        QVERIFY(!(window.windowState() & Qt::WindowMinimized));

        window.showMainWindow();
        QVERIFY(window.isVisible());
        QVERIFY(!window.isMinimized());
        QVERIFY(QTest::qWaitForWindowExposed(&window));
        QVERIFY(!window.grab().toImage().isNull());

        // A window that is both minimised and hidden — the state the old code
        // produced on every close — still comes back whole and is drawn.
        window.showMinimized();
        QTest::qWait(20); // the old code hid it 10 ms into the minimise animation
        window.hide();
        QTest::qWait(700);
        window.showMainWindow();
        QVERIFY(window.isVisible());
        QTRY_VERIFY(!(window.windowState() & Qt::WindowMinimized));
        QTRY_VERIFY(window.windowHandle() && window.windowHandle()->isExposed());
        QVERIFY(!window.testAttribute(Qt::WA_WState_Hidden));

        // The close button hides the window; quitting the application (which
        // closes its windows from code) must not be refused by it.
        if (window.m_trayIcon && window.m_trayIcon->isVisible()) {
            QCloseEvent byUser;
            QSpontaneKeyEvent::setSpontaneous(&byUser); // as the window system sends it
            qApp->notify(&window, &byUser);
            QVERIFY(!byUser.isAccepted());
            QVERIFY(!window.isVisible());
            QVERIFY(!(window.windowState() & Qt::WindowMinimized));
            window.showMainWindow();
            QCloseEvent byQuit;
            QApplication::sendEvent(&window, &byQuit);
            QVERIFY(byQuit.isAccepted());
            window.showMainWindow();
        }

        // A second launch of the application asks the running one to come forward.
        window.hide();
        QVERIFY(QMetaObject::invokeMethod(&window, "showMainWindow", Qt::DirectConnection));
        QVERIFY(window.isVisible());
#ifdef Q_OS_MACOS
        // Clicking the Dock icon while no window is on screen.
        window.hide();
        window.m_startedAt = 0;
        window.applicationActivated();
        if (QGuiApplication::applicationState() == Qt::ApplicationActive)
            QVERIFY(window.isVisible());
        // ...but not right after launch, or "start without a window" would never work.
        window.hide();
        window.m_startedAt = QDateTime::currentMSecsSinceEpoch();
        window.applicationActivated();
        QVERIFY(!window.isVisible());
#endif
    }

    void trayPanelShowsAndDrivesTheSameStateAsTheMainWindow()
    {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QString error;
        QVERIFY(service.start(error));
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, true, {}, nullptr, client);
        window.show();
        QTRY_VERIFY(client->available());
        auto panel = window.m_trayPanel; QVERIFY(panel);
        auto toggle = window.findChild<QCheckBox*>("killSwitchCheckBox");
        auto button = window.findChild<QPushButton*>("connectionButton");
        QTRY_VERIFY(window.findChild<QLabel*>("killSwitchStatusLabel")->text().startsWith("Выключено"));
        window.findChild<QComboBox*>("serverList")->setCurrentText("https://203.0.113.10");

        window.syncTrayPanel();
        QCOMPARE(panel->action->text(), button->text());
        QCOMPARE(panel->action->isEnabled(), button->isEnabled());
        QCOMPARE(panel->title->text(), QString("Не подключено"));
        QCOMPARE(panel->killSwitch->isChecked(), toggle->isChecked());
        QVERIFY(!panel->killSwitch->isChecked());

        // The switch in the panel is the switch of the main window.
        panel->killSwitch->click();
        QTRY_VERIFY(guard.isArmed());
        QTRY_VERIFY(toggle->isChecked());
        window.syncTrayPanel();
        QVERIFY(panel->killSwitch->isChecked());
        QTRY_COMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), QString("Интернет заблокирован"));
        window.syncTrayPanel();
        QCOMPARE(panel->title->text(), QString("Интернет заблокирован"));

        panel->killSwitch->click();
        QTRY_VERIFY(!guard.isArmed());
        QTRY_VERIFY(!toggle->isChecked());
        window.syncTrayPanel();
        QVERIFY(!panel->killSwitch->isChecked());
        QVERIFY(pf.installed.isEmpty());

        // The panel has nothing that belongs to troubleshooting.
        for (auto child : panel->findChildren<QPushButton*>())
            QVERIFY2(QStringList({"panelAction", "panelOpenWindow", "panelQuit"}).contains(child->objectName()),
                qPrintable(child->objectName()));
    }

    void connectionDetailsShowWhatTheServerAssignedAndTheGearOpensSettings()
    {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QString error;
        QVERIFY(service.start(error));
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, false, {}, nullptr, client);
        window.show();
        QTRY_VERIFY(client->available());
        auto assigned = window.findChild<QLabel*>("assignedLabel"); QVERIFY(assigned);
        QVERIFY(assigned->text().isEmpty());
        service.m_vpnState = "connected";
        service.m_vpnDetails = {{"ip", "10.20.4.17"}, {"server", QJsonObject{{"mtu", 1406}, {"dpd", 60},
            {"keepalive", 300}, {"idleTimeout", 1800}, {"routes", 0}}}};
        service.broadcast();
        QTRY_VERIFY(assigned->text().contains("MTU 1406"));
        QVERIFY(assigned->text().contains("каждые 60 с"));
        QVERIFY(assigned->text().contains("keepalive 300 с"));
        QVERIFY(assigned->text().contains("30 мин"));
        QVERIFY(assigned->text().contains("весь трафик через VPN"));
        service.m_vpnState = "disconnected"; service.m_vpnDetails = {}; service.broadcast();
        QTRY_VERIFY(assigned->text().isEmpty());

        // The gear in the corner opens the application settings.
        auto gear = window.findChild<QToolButton*>("settingsButton"); QVERIFY(gear);
        QVERIFY(!gear->menu());
        QVERIFY(!gear->icon().isNull());
        bool opened = false;
        QTimer::singleShot(0, &window, [&] {
            auto settings = window.findChild<QDialog*>("preferencesDialog");
            opened = settings && settings->isVisible()
                && settings->findChild<QPushButton*>("link_actionDiagnostics")
                && settings->findChild<QPushButton*>("link_actionAbout");
            if (settings) settings->reject();
        });
        gear->click();
        QVERIFY(opened);
    }

    void aDroppedConnectionIsAnnouncedAndRestoredButAUserDisconnectIsNot()
    {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QString error;
        QVERIFY(service.start(error));
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, false, {}, nullptr, client);
        window.show();
        QTRY_VERIFY(client->available());
        auto timer = window.findChild<QTimer*>("vpnReconnectTimer"); QVERIFY(timer);
        const auto setState = [&](const char* state) {
            service.m_vpnState = state; service.m_vpnDetails = {}; service.broadcast();
        };
        QVERIFY(window.m_autoReconnect);

        // Up, then gone without anyone asking: announced, and a retry is scheduled.
        setState("connected");
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_CONNECTED));
        QVERIFY(window.m_wasConnected);
        setState("disconnected");
        QTRY_VERIFY(window.m_recovering);
        QTRY_VERIFY(timer->isActive());
        QCOMPARE(timer->interval(), 2000);
        QVERIFY(window.findChild<QLabel*>("vpnPhaseLabel")->text().contains("Повтор"));
        // A retry that fails again backs off instead of hammering the server.
        timer->stop();
        window.m_reconnectAttempts = 3;
        window.connectionDropped();
        QCOMPARE(timer->interval(), 30000);
        window.connectionDropped();
        QCOMPARE(timer->interval(), 60000);
        // Coming back ends the recovery.
        setState("connected");
        QTRY_VERIFY(!window.m_recovering);
        QVERIFY(!timer->isActive());
        QCOMPARE(window.m_reconnectAttempts, 0);

        // The user's own disconnect is final.
        window.on_disconnectClicked();
        QVERIFY(window.m_userDisconnect);
        setState("disconnected");
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QTest::qWait(50);
        QVERIFY(!window.m_recovering);
        QVERIFY(!timer->isActive());

        // Switched off in the settings: announced, not retried.
        window.m_userDisconnect = false;
        window.m_autoReconnect = false;
        setState("connected");
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_CONNECTED));
        setState("disconnected");
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QTest::qWait(50);
        QVERIFY(!window.m_recovering);
        QVERIFY(!timer->isActive());

        // Recovery gives up after half an hour rather than retrying for ever.
        window.m_autoReconnect = true;
        window.m_recovering = true;
        window.m_dropTime = QDateTime::currentMSecsSinceEpoch() - 31 * 60 * 1000;
        window.scheduleReconnect();
        QVERIFY(!window.m_recovering);
        QVERIFY(!timer->isActive());
    }

    void serversPreparedByTheAdministratorAreAddedOnceAndCheckedLikeTypedOnes()
    {
        QTemporaryDir directory;
        const auto path = directory.filePath("default-servers.json");
        const auto write = [&](const QByteArray& json) {
            QFile file(path); QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate)); file.write(json);
        };
        write(QByteArray(
            "{'selected': 'Office MSK', 'servers': ["
            "{'name': 'Office MSK', 'gateway': 'vpn.example.test', 'tls12Only': true,"
            "'options': {'tcpKeepalive': 60, 'mtu': 99999, 'script': '/tmp/x'}},"
            "{'name': 'Office SPB', 'gateway': 'https://spb.example.test:8443/staff', 'protocol': 'anyconnect'},"
            "{'name': 'With password', 'gateway': 'https://user:secret@vpn.example.test'},"
            "{'name': 'Plain http', 'gateway': 'http://vpn.example.test'},"
            "{'name': 'bad/name', 'gateway': 'vpn.example.test'},"
            "{'name': '', 'gateway': 'vpn.example.test'},"
            "{'name': 'Not an address', 'gateway': 'https://'}"
            "]}").replace('\'', '"'));
        OcSettings settings;
        int added = 0;
        QCOMPARE(DefaultServers::import(path, &added), QString("Office MSK"));
        QCOMPARE(added, 2);
        QCOMPARE(settings.value("server:Office MSK/server").toString(), QString("https://vpn.example.test"));
        QVERIFY(settings.value("server:Office MSK/tls12-only").toBool());
        QCOMPARE(settings.value("server:Office MSK/option-tcpKeepalive").toInt(), 60);
        QVERIFY(!settings.contains("server:Office MSK/option-mtu"));      // out of range
        QVERIFY(!settings.contains("server:Office MSK/option-script"));   // not a setting
        QCOMPARE(settings.value("server:Office SPB/server").toString(), QString("https://spb.example.test:8443/staff"));
        for (const auto& refused : {"With password", "Plain http", "bad/name", "Not an address"})
            QVERIFY2(!settings.contains(QString("server:%1/server").arg(refused)), refused);

        // The user removes one server and edits the other: neither comes back.
        settings.remove("server:Office SPB");
        settings.setValue("server:Office MSK/server", "https://changed.example.test");
        QCOMPARE(DefaultServers::import(path, &added), QString());
        QCOMPARE(added, 0);
        QVERIFY(!settings.contains("server:Office SPB/server"));
        QCOMPARE(settings.value("server:Office MSK/server").toString(), QString("https://changed.example.test"));

        // The administrator moves a server: only an untouched copy follows.
        settings.setValue("server:Office MSK/server", "https://vpn.example.test");
        write(QByteArray(
            "{'servers': [{'name': 'Office MSK', 'gateway': 'new.example.test'}]}").replace('\'', '"'));
        DefaultServers::import(path, &added);
        QCOMPARE(added, 0);
        QCOMPARE(settings.value("server:Office MSK/server").toString(), QString("https://new.example.test"));

        // Not JSON, too large, missing: nothing happens.
        write("not json");
        QCOMPARE(DefaultServers::import(path, &added), QString());
        write(QByteArray(70 * 1024, ' '));
        QCOMPARE(DefaultServers::import(path, &added), QString());
        QCOMPARE(DefaultServers::import(directory.filePath("absent.json"), &added), QString());
        settings.remove("server:Office MSK"); settings.remove("Provisioned");
    }

    void mainWindowHasNoTroubleshootingButtonsAndChangesLanguage()
    {
        MainWindow window(nullptr, false);
        window.show();
        for (const auto& name : {"viewLogButton", "serviceDiagnosticsButton"})
            QVERIFY2(!window.findChild<QWidget*>(name), name);
        // The explicit "remove the block" button appears only when the switch failed.
        QVERIFY(window.findChild<QPushButton*>("killSwitchOffButton")->isHidden());
        auto button = window.findChild<QPushButton*>("connectionButton");
        QCOMPARE(button->text(), QString("Подключиться"));
        Lang::setChoice("en");
        window.retranslateUi();
        QCOMPARE(button->text(), QString("Connect"));
        QCOMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), QString("Not connected"));
        QCOMPARE(window.findChild<QLabel*>("killSwitchTitleLabel")->text(), QString("Block the internet without VPN"));
        Lang::setChoice("ru");
        window.retranslateUi();
        QCOMPARE(button->text(), QString("Подключиться"));

        // macOS recognises "Quit", "About" and "Settings" menu items by their
        // English captions unless the role is stated. Without it Cmd+Q would
        // close the window to the tray instead of quitting, and "Server
        // settings…" would be moved to the application menu.
        QCOMPARE(window.findChild<QAction*>("actionQuit")->menuRole(), QAction::QuitRole);
        QCOMPARE(window.findChild<QAction*>("actionAbout")->menuRole(), QAction::AboutRole);
        QCOMPARE(window.findChild<QAction*>("actionPreferences")->menuRole(), QAction::PreferencesRole);
        for (const auto& name : {"actionNewProfile", "actionNewProfileAdvanced", "actionEditSelectedProfile",
                 "actionRemoveSelectedProfile", "actionDiagnostics", "actionCheckForUpdates", "actionLicense"})
            QVERIFY2(window.findChild<QAction*>(name)->menuRole() == QAction::NoRole, name);

        window.showDiagnostics();
        auto diagnostics = window.findChild<QDialog*>("diagnosticsDialog");
        QVERIFY(diagnostics && diagnostics->isVisible());
        QVERIFY(diagnostics->findChild<QPlainTextEdit*>("serviceDiagnosticsText"));
        QVERIFY(diagnostics->findChild<QCheckBox*>("detailedLogBox"));
        diagnostics->close();
    }

    void serviceProgressOmitsAuthenticationSecretsAndReachesGuiLog()
    {
        QTemporaryDir directory; Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        ServiceVpnSession session(&guard, {});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        for (const auto& value : {"Cookie: sensitive-test-value", "Authorization: Bearer sensitive-test-value", "Password=sensitive-test-value"})
            session.progress(PRG_INFO, value);
        QCOMPARE(events.count(), 0);
        session.progress(PRG_DEBUG, "not forwarded"); QCOMPARE(events.count(), 0);
        session.progress(PRG_INFO, "TLS negotiation in progress"); QCOMPARE(events.count(), 1);
        QCOMPARE(events.last().first().toJsonObject().value("message").toString(), QString("TLS negotiation in progress"));
        QVERIFY(!safeVpnProgress("https://vpn.example.test/?session=sensitive-test-value").contains("sensitive-test-value"));
        NetworkService service(&guard, getuid(), directory.filePath("control.sock"));
        QString error; QVERIFY(service.start(error));
        service.m_monitor.stop(); service.m_busy = true; // Hold before real worker/network.
        auto client = new NetworkClient(nullptr, directory.filePath("control.sock"), getuid());
        MainWindow window(nullptr, false, {}, nullptr, client);
        window.show(); QTRY_VERIFY(client->available());
        client->request("connect", {{"gateway", "https://vpn.example.test"}, {"protocol", "anyconnect"}});
        QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
        service.sessionEvent(events.last().first().toJsonObject());
        auto logged = [] {
            for (const auto& entry : Logger::instance().getMessages())
                if (entry.text == "TLS negotiation in progress") return true;
            return false;
        };
        QTRY_VERIFY(logged());
    }

    void stalledPreLoginConnectionProducesAnErrorInsteadOfInfiniteCancel()
    {
        QTemporaryDir directory; Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        ServiceVpnSession session(&guard, {});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        auto deadline = session.findChild<QTimer*>("vpnConnectDeadline"); QVERIFY(deadline);
        deadline->start(20);
        QTRY_VERIFY(!events.isEmpty());
        QCOMPARE(events.last().first().toJsonObject().value("event").toString(), QString("error"));
        QVERIFY(events.last().first().toJsonObject().value("message").toString().contains("timed out"));
    }

    void connectionDeadlineDoesNotCancelAnOpenPasswordPrompt()
    {
        QTemporaryDir directory; Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        ServiceVpnSession session(&guard, {});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        auto pending = QtConcurrent::run([&] { QString answer; return session.input("Password", "Password", {}, true, {}, {}, answer); });
        QTRY_VERIFY(session.awaitingInput());
        QTRY_VERIFY(!events.isEmpty());
        const auto challenge = events.first().first().toJsonObject().value("challenge").toString();
        auto deadline = session.findChild<QTimer*>("vpnConnectDeadline"); QVERIFY(deadline);
        deadline->start(20);
        QTest::qWait(50);
        QVERIFY(!pending.isFinished());
        for (const auto& event : events) QVERIFY(event.first().toJsonObject().value("event").toString() != "error");
        QVERIFY(session.answer(challenge, false, {}));
        QTRY_VERIFY(pending.isFinished()); QVERIFY(!pending.result());
    }

    void answeringPasswordAllowsSlowServerAndShowsAuthenticationPhase()
    {
        QTemporaryDir directory; Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        ServiceVpnSession session(&guard, {});
        QSignalSpy events(&session, &ServiceVpnSession::notification);
        auto pending = QtConcurrent::run([&] { QString answer; return session.input("Password", "Password", {}, true, {}, {}, answer); });
        QTRY_VERIFY(!events.isEmpty());
        const auto challenge = events.first().first().toJsonObject().value("challenge").toString();
        QVERIFY(session.answer(challenge, true, "non-secret-regression-value"));
        auto deadline = session.findChild<QTimer*>("vpnConnectDeadline"); QVERIFY(deadline);
        QCOMPARE(deadline->interval(), 90000);
        QVERIFY(deadline->isActive());
        QTRY_VERIFY(pending.isFinished()); QVERIFY(pending.result());
        session.phase("tunnel");
        QTRY_COMPARE(deadline->interval(), 60000);
        session.cancel(); QVERIFY(!deadline->isActive());
    }

    void serviceIndicatorPollsRecoversAndVpnErrorsLeaveControlsAccessible()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY(service.start(error)); service.m_monitor.stop();
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, false, {}, nullptr, client); window.show();
        auto indicator = window.findChild<QLabel*>("serviceStatusLabel"); QVERIFY(indicator);
        QTRY_VERIFY(window.m_serviceResponding);
        QVERIFY(indicator->text().contains("Служба: отвечает"));
        QVERIFY(indicator->text().contains(service.status().value("service").toObject().value("version").toString()));
        QSignalSpy snapshots(client, &NetworkClient::statusChanged);
        const auto before = snapshots.count();
        client->poll(); QTRY_VERIFY(snapshots.count() > before);
        service.m_vpnState = "connecting"; service.m_vpnDetails = {{"phase", "authenticating"}}; service.broadcast();
        QTRY_VERIFY(window.findChild<QLabel*>("vpnPhaseLabel")->text().contains("авторизации"));
        emit window.connectionErrorChanged("VPN server did not complete authentication within 90 seconds.");
        QTRY_VERIFY(window.findChild<QLabel*>("vpnErrorLabel")->isVisible());
        QVERIFY(!window.findChild<QMessageBox*>());
        QVERIFY(window.findChild<QCheckBox*>("killSwitchCheckBox")->isEnabled());
        QVERIFY(window.findChild<QPushButton*>("killSwitchOffButton")->isEnabled());
        // Simulate a live socket that has stopped answering its heartbeat.
        client->m_sent.insert(900001, -7000); client->m_heartbeat = 900001;
        client->poll();
        QVERIFY(!window.m_serviceResponding);
        QVERIFY(indicator->text().contains("нет ответа"));
        QTRY_VERIFY_WITH_TIMEOUT(window.m_serviceResponding, 4000);
        QVERIFY(indicator->text().contains("Служба: отвечает"));
    }

    void failedEnableLeavesVerifiedOffAndDiagnosticsCannotExecuteCommands()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        pf.root.prepend("pass quick all\n");
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket); QVERIFY(service.start(error));
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, false, {}, nullptr, client); window.show();
        QTRY_VERIFY(window.m_serviceResponding);
        client->request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10"}});
        QTRY_VERIFY(!service.status().value("firewall").toObject().value("error").toString().isEmpty());
        const auto state = service.status().value("firewall").toObject();
        QVERIFY(state.value("verified").toBool()); QVERIFY(!state.value("armed").toBool());
        QVERIFY(!state.value("recoveryRequired").toBool());
        QTRY_VERIFY(window.findChild<QLabel*>("killSwitchStatusLabel")->text().startsWith("Блокировка выключена"));
        QJsonObject diagnostic;
        client->request("diagnostics", {{"command", "not-executed"}}, [&](const QJsonObject& value, const QString&) { diagnostic = value; });
        QTRY_VERIFY(diagnostic.contains("rootRules"));
        QCOMPARE(diagnostic.value("rootRules").toString(), pf.root);
        QVERIFY(!QJsonDocument(diagnostic).toJson().contains("token"));
        QVERIFY(pf.installed.isEmpty());
    }

    void savedProtectionIsAppliedLaterWhenTheFirstRestoreFailed()
    {
        QTemporaryDir directory; Firewall pf; QString error, recovery;
        const auto boot = directory.filePath("boot.json");
        NetworkGuard::Policy policy;
        policy.host = "203.0.113.10"; policy.addresses = {"203.0.113.10"}; policy.udpPorts = {443};
        QVERIFY(NetworkGuard::writeBootPolicy(boot, policy, true, error));
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
        // The service started before the system loaded its PF ruleset.
        const auto systemRules = pf.root;
        pf.root.clear();
        QVERIFY(!guard.restoreBootProtection(recovery));
        QVERIFY(!recovery.isEmpty());
        NetworkService service(&guard, getuid(), directory.filePath("control.sock"));
        QVERIFY2(service.start(error, recovery), qPrintable(error));
        service.m_monitor.stop();
        QVERIFY(service.m_bootRestorePending);
        QVERIFY(service.status().value("firewall").toObject().value("recoveryRequired").toBool());
        service.retryBootRestore();
        QTRY_VERIFY(service.m_bootRestore.isFinished());
        QCoreApplication::processEvents();
        QVERIFY(!guard.isArmed()); QVERIFY(service.m_bootRestorePending);
        // Once the system rules exist, the monitor applies the saved ON.
        pf.root = systemRules;
        service.m_bootRestoreTicks = NetworkService::bootRestoreRetryTicks - 1;
        service.m_monitor.start(1);
        QTRY_VERIFY(guard.isArmed());
        QTRY_VERIFY(!service.m_bootRestorePending);
        service.m_monitor.stop();
        const auto state = service.status().value("firewall").toObject();
        QVERIFY(state.value("verified").toBool()); QVERIFY(state.value("requested").toBool());
        QVERIFY(!state.value("recoveryRequired").toBool());
        QVERIFY(state.value("error").toString().isEmpty());
        QVERIFY(pf.installed.contains("ocgui_ks_block"));
    }

    void explicitOffStopsRetryingTheSavedProtection()
    {
        QTemporaryDir directory; Firewall pf; QString error, recovery;
        const auto boot = directory.filePath("boot.json");
        NetworkGuard::Policy policy;
        policy.host = "203.0.113.10"; policy.addresses = {"203.0.113.10"}; policy.udpPorts = {443};
        QVERIFY(NetworkGuard::writeBootPolicy(boot, policy, true, error));
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"), boot);
        const auto systemRules = pf.root;
        pf.root.clear();
        QVERIFY(!guard.restoreBootProtection(recovery));
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY(service.start(error, recovery));
        service.m_monitor.stop();
        pf.root = systemRules;
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        client.request("firewall", {{"enabled", false}, {"gateway", ""}});
        QTRY_VERIFY(!service.m_bootRestorePending);
        QTRY_VERIFY(!service.status().value("firewall").toObject().value("busy").toBool());
        service.m_bootRestoreTicks = NetworkService::bootRestoreRetryTicks;
        service.m_monitor.start(1);
        QTest::qWait(50);
        service.m_monitor.stop();
        QVERIFY(!guard.isArmed());
        QVERIFY(pf.installed.isEmpty());
    }

    void protectionCanBeTurnedBackOnWhileTheVpnSessionLives()
    {
        QVERIFY(NetworkService::sameGateway("https://VPN.Example.test", "https://vpn.example.test:443"));
        QVERIFY(!NetworkService::sameGateway("https://vpn.example.test:8443", "https://vpn.example.test"));
        QVERIFY(!NetworkService::sameGateway("https://vpn.example.test", "https://other.example.test"));
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket, "https://203.0.113.10");
        QVERIFY(service.start(error));
        service.m_monitor.stop();
        // A live session without a real VPN worker: it is never started.
        auto session = new ServiceVpnSession(&guard, {}, &service);
        service.m_session = session;
        const auto release = qScopeGuard([&] { service.m_session = nullptr; delete session; });
        NetworkClient client(nullptr, socket, getuid());
        client.start(); QTRY_VERIFY(client.available());
        QString failure = "pending";
        const auto reply = [&](const QJsonObject&, const QString& message) { failure = message; };
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10"}}, reply);
        QTRY_VERIFY(guard.isArmed()); QCOMPARE(failure, QString());
        // The GUI sends no gateway with OFF.
        client.request("firewall", {{"enabled", false}, {"gateway", ""}}, reply);
        QTRY_VERIFY(!guard.isArmed());
        failure = "pending";
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10:443"}}, reply);
        QTRY_VERIFY(failure != "pending");
        QCOMPARE(failure, QString());
        QTRY_VERIFY(guard.isArmed());
        // Another gateway still requires disconnecting first.
        failure = "pending";
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.99"}}, reply);
        QTRY_VERIFY(failure.contains("Disconnect the current VPN"));
        QVERIFY(pf.installed.contains("203.0.113.10"));
    }

    void passedCheckClearsAnEarlierFirewallError()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        QVERIFY2(guard.arm(QUrl("https://203.0.113.10"), error), qPrintable(error));
        NetworkService service(&guard, getuid(), directory.filePath("control.sock"), "https://203.0.113.10");
        QVERIFY(service.start(error));
        service.m_monitor.stop();
        service.m_error = "PF could not be inspected"; service.m_verified = false;
        service.m_monitor.start(1);
        QTRY_VERIFY(service.status().value("firewall").toObject().value("verified").toBool());
        service.m_monitor.stop();
        QVERIFY(service.status().value("firewall").toObject().value("error").toString().isEmpty());
    }

    void serverNetworkParametersCannotCarryCommandText()
    {
        using VpnTunnelParameters::firstInvalid;
        oc_split_include route{"192.0.2.0/255.255.255.0", nullptr};
        oc_split_include route6{"2001:db8::/32", &route};
        oc_split_include searchDomain{"corp.example.test", nullptr};
        oc_ip_info good{};
        good.addr = "192.0.2.2"; good.netmask = "255.255.255.0";
        good.addr6 = "2001:db8::2"; good.netmask6 = "2001:db8::2/64";
        good.dns[0] = "192.0.2.53"; good.dns[1] = "2001:db8::53"; good.nbns[0] = "192.0.2.54";
        good.domain = "example.test, corp.example.test"; good.mtu = 1406;
        good.proxy_pac = "https://proxy.example.test/proxy.pac";
        good.split_includes = &route6; good.split_dns = &searchDomain;
        QCOMPARE(firstInvalid(good), QString());
        oc_ip_info empty{};
        QCOMPARE(firstInvalid(empty), QString());

        // The Windows script places these values into "cmd /C" command lines.
        auto bad = good; bad.dns[1] = "192.0.2.53&calc.exe";
        QCOMPARE(firstInvalid(bad), QString("DNS server"));
        bad = good; bad.dns[0] = "192.0.2.53|whoami";
        QCOMPARE(firstInvalid(bad), QString("DNS server"));
        bad = good; bad.nbns[2] = "192.0.2.54\"&x&\"";
        QCOMPARE(firstInvalid(bad), QString("WINS server"));
        bad = good; bad.addr6 = "2001:db8::2&x";
        QCOMPARE(firstInvalid(bad), QString("IPv6 address"));
        bad = good; bad.netmask6 = "2001:db8::2/64 store=active&x";
        QCOMPARE(firstInvalid(bad), QString("IPv6 prefix"));
        bad = good; bad.addr = "192.0.2.2 255.255.255.0&x";
        QCOMPARE(firstInvalid(bad), QString("address"));
        bad = good; bad.netmask = "255.255.255.0^x";
        QCOMPARE(firstInvalid(bad), QString("netmask"));
        bad = good; bad.domain = "example.test\nd.add evil";
        QCOMPARE(firstInvalid(bad), QString("default domain"));
        bad = good; bad.domain = "example.test;x";
        QCOMPARE(firstInvalid(bad), QString("default domain"));
        bad = good; bad.proxy_pac = "https://proxy.example.test/$(x)";
        QCOMPARE(firstInvalid(bad), QString("proxy configuration URL"));
        oc_split_include badRoute{"192.0.2.0/24&x", nullptr};
        bad = good; bad.split_includes = &badRoute;
        QCOMPARE(firstInvalid(bad), QString("included route"));
        bad = good; bad.split_excludes = &badRoute;
        QCOMPARE(firstInvalid(bad), QString("excluded route"));
        bad = good; bad.mtu = 70000;
        QCOMPARE(firstInvalid(bad), QString("MTU"));
    }

    void lostServiceIsNotShownAsConnectedAndQuitDoesNotWaitForIt()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        auto service = std::make_unique<NetworkService>(&guard, getuid(), socket, "https://203.0.113.10");
        QVERIFY(service->start(error));
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, false, {}, nullptr, client);
        window.show();
        QTRY_VERIFY(client->available());
        auto button = window.findChild<QPushButton*>("connectionButton");
        service->sessionEvent({{"event", "connected"}, {"ip", "10.23.0.2"}});
        QTRY_COMPARE(button->text(), QString("Отключиться"));
        QCOMPARE(window.m_remoteVpnState, int(STATUS_CONNECTED));
        // A question from the service must not outlive the service.
        service->sessionEvent({{"event", "auth"}, {"challenge", "c1"}, {"title", "VPN"}, {"label", "Password"}, {"secret", true}});
        service->m_owner = service->m_clients.value(0);
        service->sessionEvent({{"event", "auth"}, {"challenge", "c1"}, {"title", "VPN"}, {"label", "Password"}, {"secret", true}});
        QTRY_VERIFY(window.findChild<QInputDialog*>());
        service.reset(); // the service process is gone, and the tunnel with it
        QTRY_COMPARE(button->text(), QString("Подключиться"));
        QCOMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QVERIFY(window.findChild<QLabel*>("vpnPhaseLabel")->text().contains("неизвестно"));
        QTRY_VERIFY(!window.findChild<QInputDialog*>());
        // Quit asks to disconnect; an unreachable service must not turn that
        // into an error dialog that blocks leaving the application.
        QObject::disconnect(&window, &MainWindow::connectionErrorChanged, &window, nullptr);
        QSignalSpy failures(&window, &MainWindow::connectionErrorChanged);
        window.quitAfterDisconnect();
        QCoreApplication::processEvents();
        QVERIFY(window.m_quitRequested);
        QCOMPARE(failures.count(), 0);
    }
};

QTEST_MAIN(KillSwitchUiTest)
#include "KillSwitchUiTest.moc"
