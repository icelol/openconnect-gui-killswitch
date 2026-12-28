// SPDX-License-Identifier: GPL-2.0-or-later
#include "NetworkGuard.h"
#include "NetworkService.h"
#include "NetworkClient.h"
#include "dialog/mainwindow.h"
#include "dialog/MyInputDialog.h"
#include "dialog/ServerSettingsDialog.h"
#include "dialog/SavedPassword.h"
#include "dialog/SecretPrompt.h"
#include "SecretStore.h"
#include "dialog/TrayPanel.h"
#include "dialog/Motion.h"
#include "dialog/PowerButton.h"
#include "dialog/ServerListView.h"
#include "dialog/OtherAccount.h"
#include "dialog/StepIndicator.h"
#include "VpnOptions.h"
#include "DefaultServers.h"
#include "Lang.h"
#include <QSpinBox>
#include "dialog/NewProfileDialog.h"
#include "dialog/ConnectionWay.h"
#include "FileLogger.h"
#include "server_storage.h"
#include "VpnProgress.h"
#include "vpninfo.h"
#include "VpnTunnelParameters.h"
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QClipboard>
#include <QFontDatabase>
#include <QComboBox>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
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
#include <QHelpEvent>
#include <QToolTip>
#include <QVariantAnimation>
#include <unistd.h>
// The Windows SDK makes `small` a macro (rpcndr.h: #define small char). The
// header is compiled here the way such a build would see it.
#define small char
#include "dialog/RouteStrip.h"
#undef small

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

// A system store of passwords for the tests: it keeps what it is given in
// memory and "confirms the person" the way a test tells it to.
class FakeSecretStore : public SecretStore::Backend {
public:
    using Done = std::function<void(SecretStore::Result, QString, QString)>;
    bool ready = true;
    bool refuseSave = false;
    bool deferred = false;                               // read() answers when the test says so
    SecretStore::Result verdict = SecretStore::Result::Ok;
    QHash<QString, QString> entries;
    int reads = 0, saves = 0, cancels = 0;
    QStringList reasons, keysRead;
    std::function<void()> pending;
    Done waiting;                                        // the read the "system prompt" is up for

    bool available() const override { return ready; }
    QString confirmationName(bool russian) const override
    {
        return russian ? QStringLiteral("проверка для тестов") : QStringLiteral("a check for tests");
    }
    bool save(const QString& key, const QString& password, QString* detail) override
    {
        if (refuseSave) { if (detail) *detail = QStringLiteral("the test store is full"); return false; }
        ++saves;
        entries.insert(key, password);
        return true;
    }
    bool has(const QString& key) const override { return entries.contains(key); }
    void remove(const QString& key) override { entries.remove(key); }
    void read(const QString& key, QWidget*, const QString& reason, Done done) override
    {
        ++reads; reasons << reason; keysRead << key;
        const auto answer = [this, key, done] {
            if (verdict == SecretStore::Result::Ok && entries.contains(key)) done(verdict, entries.value(key), {});
            else if (verdict == SecretStore::Result::Ok) done(SecretStore::Result::NotFound, {}, {});
            else done(verdict, {}, QStringLiteral("test detail"));
        };
        if (deferred) { pending = answer; waiting = done; } else answer();
    }
    // As the platform stores do it: the prompt goes, and the read it was up
    // for is answered "not confirmed" then and there. What the test kept in
    // `pending` is the person answering a prompt that is no longer there.
    void cancelReads() override
    {
        ++cancels;
        const Done asked = std::move(waiting);
        waiting = nullptr;
        if (asked) asked(SecretStore::Result::Denied, {}, QStringLiteral("cancelled"));
    }
};

// What every test starts with: a computer that keeps no passwords. The store
// of the machine that runs the tests - its keychain, its Touch ID prompt - is
// never reached from here: a test that needs a store brings a FakeSecretStore
// and this one is put back when it is done. It counts what it is asked.
class ClosedSecretStore : public SecretStore::Backend {
public:
    mutable int asked = 0;
    bool available() const override { ++asked; return false; }
    QString confirmationName(bool) const override { ++asked; return {}; }
    bool save(const QString&, const QString&, QString*) override { ++asked; return false; }
    bool has(const QString&) const override { ++asked; return false; }
    void remove(const QString&) override { ++asked; }
    void read(const QString&, QWidget*, const QString&,
        std::function<void(SecretStore::Result, QString, QString)> done) override
    {
        ++asked;
        done(SecretStore::Result::Unavailable, {}, {});
    }
};

std::shared_ptr<ClosedSecretStore> closedStore()
{
    static const auto store = std::make_shared<ClosedSecretStore>();
    return store;
}

void useClosedStore() { SecretStore::setBackendForTests(closedStore()); }

// Everything Qt was asked to print while a test ran.
QStringList* printedMessages = nullptr;
QtMessageHandler previousHandler = nullptr;
void recordMessage(QtMsgType type, const QMessageLogContext& context, const QString& message)
{
    if (printedMessages) printedMessages->append(message);
    if (previousHandler) previousHandler(type, context, message);
}

QJsonObject merged(QJsonObject base, const QJsonObject& extra)
{
    for (auto it = extra.begin(); it != extra.end(); ++it) base.insert(it.key(), it.value());
    return base;
}

// A status as the service sends it, with some fields of its firewall and VPN
// parts replaced: the window is shown states the offline service cannot reach.
QJsonObject statusWith(QJsonObject status, const QJsonObject& firewall, const QJsonObject& vpn = {})
{
    status.insert("firewall", merged(status.value("firewall").toObject(), firewall));
    if (!vpn.isEmpty())
        status.insert("vpn", merged(QJsonObject{{"state", "disconnected"}, {"phaseElapsedMs", "0"}}, vpn));
    return status;
}

// The status of a service older than 1.3.3: none of the fields that version added.
QJsonObject legacy(QJsonObject status)
{
    auto firewall = status.value("firewall").toObject();
    for (const auto& key : {"gatewayHost", "gatewayPinned", "notice", "noticeDetail", "errorCode"}) firewall.remove(key);
    status.insert("firewall", firewall);
    return status;
}

// ...and of 1.3.3: every one of them present, whatever service the test runs against.
QJsonObject modern(QJsonObject status)
{
    auto firewall = status.value("firewall").toObject();
    for (const auto& key : {"gatewayHost", "notice", "noticeDetail", "errorCode"})
        if (!firewall.contains(key)) firewall.insert(key, QString());
    if (!firewall.contains("gatewayPinned")) firewall.insert("gatewayPinned", 0);
    status.insert("firewall", firewall);
    return status;
}
}

class KillSwitchUiTest : public QObject {
    Q_OBJECT
    QTemporaryDir settingsDirectory;

    // The real service on a private socket with the fake firewall, a client and
    // the main window. `held`: commands reach the service and stop there, so no
    // firewall worker and no VPN worker ever starts.
    struct ServiceRig {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard;
        QString socket;
        NetworkService service;
        NetworkClient* client = nullptr;
        std::unique_ptr<MainWindow> window;
        ServiceRig()
            : guard(std::ref(pf), directory.filePath("state.json")), socket(directory.filePath("control.sock")),
              service((guard.requestEnabled(false), &guard), getuid(), socket) { }
        bool start(bool held, bool tray = false)
        {
            QString error;
            if (!service.start(error)) return false;
            service.m_monitor.stop();
            service.m_busy = held;
            client = new NetworkClient(nullptr, socket, getuid());
            window = std::make_unique<MainWindow>(nullptr, tray, QString(), nullptr, client);
            window->show();
            return QTest::qWaitFor([this] {
                return client->available() && window->m_remoteVpnState == STATUS_DISCONNECTED;
            }, 5000);
        }
        // Everything the service has sent so far has been received.
        bool drain()
        {
            QCoreApplication::sendPostedEvents(nullptr, QEvent::MetaCall);
            bool received = false;
            client->request("status", {}, [&](const QJsonObject&, const QString&) { received = true; });
            return QTest::qWaitFor([&] { return received; }, 5000);
        }
        // No periodic status any more; the window is shown a quiet "everything
        // off", which is returned as the base for the states of a test.
        QJsonObject calm()
        {
            client->m_poll.stop();
            drain();
            const auto status = statusWith(service.status(), {{"requested", false}, {"armed", false},
                {"verified", true}, {"busy", false}, {"recoveryRequired", false}, {"tunnel", false},
                {"error", ""}, {"errorAction", ""}}, {{"state", "disconnected"}});
            window->applyServiceStatus(status);
            return status;
        }
    };

    // The same, with a system store of passwords and a sign-in the test leads
    // field by field: every question goes through the real service and its
    // socket to the window, and the answer of the window comes back the same
    // way to the session that asked.
    struct SignInRig : ServiceRig {
        using Answer = QPair<bool, QString>; // accepted, text
        std::shared_ptr<FakeSecretStore> store = std::make_shared<FakeSecretStore>();
        ServiceVpnSession* session = nullptr;
        QList<QFuture<Answer>> asked;
        QStringList servers;
        SignInRig() { SecretStore::setBackendForTests(store); }
        ~SignInRig()
        {
            dropSession();
            window.reset();
            useClosedStore(); // never the store of this machine
            OcSettings settings;
            for (const auto& name : servers) settings.remove("server:" + name);
        }
        // Before begin(): the window reads the list when it is made.
        void addServer(const QString& name, const QString& gateway, const QString& username = {})
        {
            OcSettings settings;
            settings.setValue("server:" + name + "/server", gateway);
            settings.setValue("server:" + name + "/protocol-name", "anyconnect");
            if (!username.isEmpty()) settings.setValue("server:" + name + "/username", username);
            settings.sync();
            servers << name;
        }
        bool begin()
        {
            if (!start(true)) return false;
            window->m_autoReconnect = false;
            return true;
        }
        void dropSession()
        {
            if (!session) return;
            session->cancel();
            for (auto& question : asked) question.waitForFinished();
            asked.clear();
            service.m_session = nullptr;
            delete session;
            session = nullptr;
        }
        // The session the service would have started for the Connect it has accepted.
        bool adoptSession()
        {
            dropSession();
            if (!QTest::qWaitFor([this] { return window->m_remoteVpnState == STATUS_CONNECTING; }, 5000)) return false;
            service.m_pendingProfile = {};
            session = new ServiceVpnSession(&guard, {});
            service.m_session = session;
            QObject::connect(session, &ServiceVpnSession::notification, &service, &NetworkService::sessionEvent);
            return true;
        }
        bool connectTo(const QString& name)
        {
            auto profiles = window->findChild<QComboBox*>("serverList");
            const int index = profiles->findText(name);
            if (index < 0) return false;
            profiles->setCurrentIndex(index);
            window->on_connectClicked();
            return adoptSession();
        }
        QFuture<Answer> ask(const QString& title, const QString& label, bool secret, const QStringList& choices = {})
        {
            auto asking = session;
            auto question = QtConcurrent::run([asking, title, label, secret, choices] {
                QString answer;
                const bool accepted = asking->input(title, label, choices, secret, {}, {}, answer);
                return qMakePair(accepted, answer);
            });
            asked << question;
            return question;
        }
        QFuture<Answer> askPassword(const QString& label = "Password:") { return ask("Пароль VPN", label, true); }
        QFuture<Answer> askLogin() { return ask("Логин VPN", "Username:", false); }
        SecretPrompt* secretPrompt() const
        {
            for (auto dialog : window->findChildren<QDialog*>("secretPrompt"))
                if (dialog->isVisible()) return static_cast<SecretPrompt*>(dialog);
            return nullptr;
        }
        QInputDialog* inputPrompt() const
        {
            for (auto dialog : window->findChildren<QInputDialog*>())
                if (dialog->isVisible()) return dialog;
            return nullptr;
        }
        bool waitSecretPrompt() { return QTest::qWaitFor([this] { return secretPrompt() != nullptr; }, 5000); }
        bool waitInputPrompt() { return QTest::qWaitFor([this] { return inputPrompt() != nullptr; }, 5000); }
        // Types into the question on screen and presses OK.
        bool typeSecret(const QString& text, bool remember = false)
        {
            if (!waitSecretPrompt()) return false;
            auto prompt = secretPrompt();
            if (remember && !prompt->remember) return false;
            if (remember) prompt->remember->setChecked(true);
            prompt->edit->setText(text);
            prompt->buttons->button(QDialogButtonBox::Ok)->click();
            return QTest::qWaitFor([this] { return secretPrompt() == nullptr; }, 5000);
        }
        bool typeLogin(const QString& text)
        {
            if (!waitInputPrompt()) return false;
            auto prompt = inputPrompt();
            prompt->setTextValue(text);
            prompt->accept();
            return QTest::qWaitFor([this] { return inputPrompt() == nullptr; }, 5000);
        }
        bool connected()
        {
            service.sessionEvent({{"event", "connected"}, {"ip", "10.23.0.2"}});
            return QTest::qWaitFor([this] { return window->m_remoteVpnState == STATUS_CONNECTED; }, 5000);
        }
        // The session is over; with a message, it failed with that message
        // (and with the code the service gave the failure, if it gave one).
        bool end(const QString& error = {}, const QString& code = {})
        {
            if (!error.isEmpty()) {
                QJsonObject event{{"event", "error"}, {"message", error}};
                if (!code.isEmpty()) event.insert("code", code);
                service.sessionEvent(event);
            }
            dropSession();
            service.m_pendingProfile = {};
            service.m_vpnState = "disconnected"; service.m_vpnDetails = {}; service.broadcast();
            return QTest::qWaitFor([this] { return window->m_remoteVpnState == STATUS_DISCONNECTED; }, 5000) && drain();
        }
        bool disconnect()
        {
            window->on_disconnectClicked();
            return drain() && end();
        }
        QString stored(const QString& host, int port, const QString& user) const
        {
            return store->entries.value(SecretStore::key(host, port, user));
        }
        QString setting(const QString& server, const QString& key) const
        {
            OcSettings settings;
            return settings.value("server:" + server + "/" + key).toString();
        }
        QString errorCard() const { return window->findChild<QLabel*>("vpnErrorLabel")->text(); }
    };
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
        // ...and animations run or rest by what the tests say, not by the
        // "reduce motion" setting of that machine.
        Motion::overrideSystem(0);
        // ...and no password store but the ones the tests bring.
        useClosedStore();
    }

    // A test may leave another store behind (a preview does): the next one
    // starts with the closed one again.
    void cleanup() { useClosedStore(); }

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

    // The person types an address and saves. The name is the program's business
    // until somebody wants another one.
    void aNewServerIsNamedAfterItsAddress()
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
        struct Form {
            NewProfileDialog dialog;
            QLineEdit* address = dialog.findChild<QLineEdit*>("lineEditGateway");
            QLineEdit* name = dialog.findChild<QLineEdit*>("lineEditName");
            QLabel* problem = dialog.findChild<QLabel*>("labelProblem");
            QPushButton* save = dialog.findChild<QDialogButtonBox*>("buttonBox")->button(QDialogButtonBox::Save);
            QPushButton* connect = dialog.findChild<QDialogButtonBox*>("buttonBox")->button(QDialogButtonBox::SaveAll);
            Form() { dialog.show(); }
            void type(QLineEdit* field, const QString& text) { field->selectAll(); QTest::keyClick(field, Qt::Key_Backspace); QTest::keyClicks(field, text); }
            bool ready() const { return save->isEnabled() && connect->isEnabled() && problem->isHidden(); }
            bool refused() const { return !save->isEnabled() && !connect->isEnabled() && problem->isVisible() && !problem->text().isEmpty(); }
        };
        {
            Form form;
            QVERIFY(!form.save->isEnabled() && form.problem->isHidden() && form.name->isEnabled());
            const QList<QPair<QString, QString>> typed{{"vpn.example.test", "vpn.example.test"}, {"https://vpn.example.test/", "vpn.example.test"},
                {"  VPN.Example.test  ", "vpn.example.test"}, {"vpn.example.test:8443/group", "vpn.example.test:8443"}, {"192.0.2.7", "192.0.2.7"}, {"[2001:db8::7]:444", "2001:db8::7:444"}};
            for (const auto& [address, name] : typed) {
                form.type(form.address, address);
                QCOMPARE(form.name->text(), name);
                QVERIFY2(form.ready(), qPrintable(address + ": " + form.problem->text()));
            }
            for (const auto wrong : {"http://vpn.example.test", "https://", "two words", "vpn.example.test:port"}) {
                form.type(form.address, wrong);
                QVERIFY2(form.name->text().isEmpty() && !form.save->isEnabled(), wrong);
                QCOMPARE(form.refused(), qstrcmp(wrong, "https://") != 0); // that one is only half typed
            }
            // A name of the person's own stays while the address changes ...
            form.type(form.address, "vpn.example.test");
            form.type(form.name, "Office");
            form.type(form.address, " other.example.test ");
            QCOMPARE(form.name->text(), QString("Office"));
            QVERIFY(form.ready());
            form.type(form.name, "a/b");
            QVERIFY(form.refused());
            // ... and an empty one is that of the address again.
            form.type(form.name, "");
            QVERIFY(form.ready());
            QCOMPARE(form.name->placeholderText(), QString("other.example.test"));
            form.save->click();
            QCOMPARE(form.dialog.result(), int(QDialog::Accepted));
            QCOMPARE(form.dialog.getNewProfileName(), QString("other.example.test"));
        }
        StoredServer stored; QString name = "other.example.test";
        QCOMPARE(stored.load(name), 1);
        QCOMPARE(stored.get_server_gateway(), QString("other.example.test"));
        {
            // The same address once more: another name, and a word about a taken one.
            Form form;
            form.type(form.address, "https://other.example.test");
            QCOMPARE(form.name->text(), QString("other.example.test (2)"));
            QVERIFY(form.ready());
            form.type(form.name, "other.example.test");
            QVERIFY(form.refused());
            form.type(form.name, "Second");
            QVERIFY(form.ready());
            if (const auto picture = qEnvironmentVariable("NEW_SERVER_PICTURE"); !picture.isEmpty()) {
                form.type(form.name, "other.example.test"); form.dialog.grab().save(picture);
            }
        }
        // The window with all settings does the same.
        ServerSettingsDialog all({});
        all.findChild<QLineEdit*>("gatewayEdit")->setText("other.example.test");
        QCOMPARE(all.findChild<QLineEdit*>("nameEdit")->placeholderText(), QString("other.example.test (2)"));
        QMetaObject::invokeMethod(all.findChild<QDialogButtonBox*>(), "accepted");
        QCOMPARE(all.profileName(), QString("other.example.test (2)"));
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
        QCOMPARE(service.m_pendingProfile.value("protocol").toString(), QString("auto"));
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
            // A setting is for OpenConnect, for IKEv2 or for both.
            QVERIFY2(option.cli ? QByteArray(option.cli).startsWith("--") : VpnOptions::forIkev2(option), option.key);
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
        const auto& all = VpnOptions::all();
        QCOMPARE(options.size(), std::count_if(all.cbegin(), all.cend(), VpnOptions::forOpenConnect));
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
        QTRY_COMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), QString("Сеть заблокирована"));
        window.syncTrayPanel();
        QCOMPARE(panel->title->text(), QString("Сеть заблокирована"));
        // The round button of the panel is the round button of the window.
        QCOMPARE(panel->action->state(), window.findChild<PowerButton*>("connectionButton")->state());
        QCOMPARE(panel->action->state(), PowerButton::State::Blocked);
        QCOMPARE(panel->action->accessibleName(), button->text());
        // The way out of the block is in the panel for as long as the block lasts.
        QVERIFY(!panel->blockOff->isHidden());
        QVERIFY(!panel->quitNote->isHidden());

        panel->killSwitch->click();
        QTRY_VERIFY(!guard.isArmed());
        QTRY_VERIFY(!toggle->isChecked());
        window.syncTrayPanel();
        QVERIFY(!panel->killSwitch->isChecked());
        QVERIFY(pf.installed.isEmpty());
        QTRY_VERIFY(window.findChild<QPushButton*>("killSwitchOffButton")->isHidden());
        window.syncTrayPanel();
        QVERIFY(panel->blockOff->isHidden());
        QVERIFY(panel->quitNote->isHidden());

        // The same through the button that removes the block.
        panel->killSwitch->click();
        QTRY_VERIFY(guard.isArmed());
        QTRY_VERIFY(!window.findChild<QPushButton*>("killSwitchOffButton")->isHidden());
        panel->blockOff->click();
        QTRY_VERIFY(!guard.isArmed());
        QVERIFY(pf.installed.isEmpty());

        // The question asked before a risky ON is answered in the panel too.
        window.askKillSwitchConfirmation("why");
        QVERIFY(!panel->confirm->isHidden());
        QVERIFY(panel->confirmText->text().contains("why"));
        panel->confirmCancel->click();
        QVERIFY(panel->confirm->isHidden());
        QVERIFY(window.findChild<QFrame*>("confirmCard")->isHidden());
        QVERIFY(!guard.isArmed());

        // The panel has nothing that belongs to troubleshooting.
        for (auto child : panel->findChildren<QPushButton*>())
            QVERIFY2(QStringList({"panelAction", "panelOpenWindow", "panelQuit", "panelBlockOff",
                "panelConfirmOn", "panelConfirmCancel"}).contains(child->objectName()),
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

    // Settings, diagnostics, and next to whatever has gone wrong: the same
    // button. It only opens the window that says what will be in the file.
    void theReportForSupportIsOnePressAway()
    {
        QTemporaryDir directory;
        Firewall pf;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json"));
        guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QString error; QVERIFY(service.start(error));
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, false, QString(), nullptr, client);
        window.show();
        QTRY_VERIFY(client->available());
        QTRY_VERIFY(!window.m_serviceStatus.isEmpty());
        QCoreApplication::processEvents(); // the settings folder of the test may hold servers of others
        const auto opensIt = [&](QPushButton* button) {
            if (!button || button->isHidden() || button->text() != QStringLiteral("Собрать отчёт…")) return false;
            button->click();
            auto dialog = window.findChild<QDialog*>("reportDialog");
            if (!dialog || !dialog->isVisible() || !dialog->isModal()) return false;
            const bool says = dialog->findChild<QLabel*>("reportText")->text().contains(QStringLiteral("адреса серверов"));
            dialog->close();
            return says && QTest::qWaitFor([&] { return !window.findChild<QDialog*>("reportDialog"); });
        };
        auto link = window.findChild<QPushButton*>("reportLink");
        auto card = window.findChild<QFrame*>("errorCard"), block = window.findChild<QFrame*>("killSwitchStatusFrame"), notice = window.findChild<QFrame*>("noticeCard");
        QVERIFY(link && link->isHidden()); // nothing has gone wrong
        // The VPN, then the block as well, then the block alone.
        window.showVpnError("Сервер не отвечает.");
        QVERIFY(link->parentWidget() == card && link->isVisible());
        QVERIFY(opensIt(link));
        window.setKillSwitchStatus("Блокировка не включена.", true);
        QVERIFY(link->parentWidget() == card);
        window.showVpnError({});
        QVERIFY(link->parentWidget() == block && link->isVisible());
        window.setKillSwitchStatus("Выключено.", false);
        QVERIFY(link->isHidden());
        // What was shown is remembered for the report, without repeating it.
        QCOMPARE(window.m_reportMemory.failures().size(), 1);
        QVERIFY(window.m_reportMemory.failures().first().endsWith("Сервер не отвечает."));

        bool inSettings = false;
        QTimer::singleShot(0, &window, [&] {
            auto settings = window.findChild<QDialog*>("preferencesDialog");
            inSettings = settings && opensIt(settings->findChild<QPushButton*>("preferencesReportButton"));
            if (settings) settings->reject();
        });
        window.showPreferences();
        QVERIFY(inSettings);
        window.showDiagnostics();
        auto diagnostics = window.findChild<QDialog*>("diagnosticsDialog"); QVERIFY(diagnostics);
        QVERIFY(opensIt(diagnostics->findChild<QPushButton*>("diagnosticsReportButton")));
        diagnostics->close();

        // The service is gone, and with it everything the window could say.
        service.m_server.close(); for (auto peer : service.m_clients) peer->abort();
        QTRY_VERIFY_WITH_TIMEOUT(!notice->isHidden(), 20000);
        QTRY_VERIFY(link->parentWidget() == notice && link->isVisible());
        QVERIFY(opensIt(link));
        Lang::setChoice("en"); window.retranslateUi();
        QCOMPARE(link->text(), QString("Make a report…"));
        Lang::setChoice("ru"); window.retranslateUi();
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

    // 1.7. Two people at one computer: the VPN of one in the window of the other.
    void theVpnOfAnotherAccountIsShownCanBeEndedAndIsNotFollowed()
    {
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        auto& service = rig.service;
        window.minimize_on_connect = true; // of a server of this person
        auto timer = window.findChild<QTimer*>("vpnReconnectTimer"); QVERIFY(timer);
        auto line = window.findChild<QLabel*>("vpnPhaseLabel");
        auto list = window.findChild<ServerListView*>("serverListView");
        auto profiles = window.findChild<QComboBox*>("serverList");
        QVERIFY(profiles->currentIndex() >= 0);
        const QString server = profiles->currentText();
        const auto setState = [&](const char* state, const QJsonObject& details) {
            service.m_vpnState = state; service.m_vpnDetails = details; service.broadcast();
        };
        const auto other = QString::number(getuid() + 1), own = QString::number(getuid());

        // This window is bringing its own VPN back when the other person connects.
        window.m_recovering = true; timer->start(60000);
        service.m_vpnAccount = other;
        setState("connecting", {{"phase", "credentials"}});
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_CONNECTING));
        QVERIFY(!window.m_recovering); QVERIFY(!timer->isActive());
        // The password is not asked for here, and the line does not say so.
        QVERIFY2(line->text().startsWith("VPN подключается из другой учётной записи"), qPrintable(line->text()));
        QCOMPARE(window.m_trayIcon->toolTip(), QString("VPN подключается из другой учётной записи"));
        setState("connected", {{"ip", "10.23.0.2"}});
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_CONNECTED));
        QCOMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), QString("Подключено"));
        QVERIFY2(line->text().startsWith("VPN подключён из другой учётной записи"), qPrintable(line->text()));
        QVERIFY(!line->text().contains(server));
        QCOMPARE(window.m_trayIcon->toolTip(), QString("VPN подключён из другой учётной записи"));
        QVERIFY(window.isVisible()); // it is hidden after a connection of its own only
        QVERIFY(!window.m_wasConnected);
        QCOMPARE(list->activeRow(), -1); // none of these servers is the one
        QVERIFY(profiles->itemData(profiles->currentIndex(), Qt::AccessibleDescriptionRole).toString().isEmpty());

        // The switch works here as well, for the server of that VPN and not for the chosen one.
        service.m_session = new ServiceVpnSession(&rig.guard, {}, &service);
        service.m_gateway = "https://elsewhere.example.test";
        QVERIFY(window.selectedGateway() != service.m_gateway);
        window.requestKillSwitch(true);
        QTRY_VERIFY(service.m_desired);
        QCOMPARE(service.m_gateway, QString("https://elsewhere.example.test"));
        QVERIFY2(window.m_requestError.isEmpty(), qPrintable(window.m_requestError));
        service.m_desired = false; rig.guard.requestEnabled(false); service.broadcast();
        QVERIFY(rig.drain());

        // Quitting ends no VPN of somebody else, with the block or without, and asks nothing.
        window.m_confirmedArmed = true;
        window.findChild<QAction*>("actionQuit")->trigger();
        QVERIFY(!window.m_quitRequested);
        QVERIFY(rig.drain());
        QVERIFY(!service.m_session->m_cancelled);
        QCOMPARE(service.m_vpnState, QString("connected"));

        // The button ends it. Nobody brings it back from here afterwards.
        window.m_userDisconnect = false;
        window.findChild<QPushButton*>("connectionButton")->click();
        QTRY_VERIFY(service.m_session->m_cancelled);
        delete service.m_session; service.m_session = nullptr;
        setState("disconnected", {});
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QTest::qWait(50);
        QVERIFY(!window.m_recovering); QVERIFY(!timer->isActive());
        // The other person ends it themselves: no loss for this window either.
        window.m_userDisconnect = false;
        setState("connected", {{"ip", "10.23.0.2"}});
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_CONNECTED));
        setState("disconnected", {});
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QTest::qWait(50);
        QVERIFY(!window.m_recovering); QVERIFY(!timer->isActive());

        // The other way round: the VPN of this window, ended by the other person.
        window.minimize_on_connect = false;
        service.m_vpnAccount = own;
        setState("connected", {{"ip", "10.23.0.2"}});
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_CONNECTED));
        QVERIFY(line->text().startsWith(server)); QVERIFY(window.m_wasConnected);
        QCOMPARE(list->activeRow(), profiles->currentIndex());
        service.m_session = new ServiceVpnSession(&rig.guard, {}, &service);
        NetworkClient neighbour(nullptr, rig.socket, getuid());
        neighbour.start(); QTRY_VERIFY(neighbour.available());
        QTRY_COMPARE(service.m_clients.size(), 2);
        service.m_clients.last()->setProperty("account", "0"); // let in at any time, as two people are at one Windows computer
        neighbour.request("disconnect");
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTING));
        QVERIFY(window.m_userDisconnect);
        delete service.m_session; service.m_session = nullptr;
        setState("disconnected", {});
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QTest::qWait(50);
        QVERIFY(!window.m_recovering); QVERIFY(!timer->isActive());
        QVERIFY(Lang::russian());
        QCOMPARE(OtherAccount::endedTitle(), QString("VPN отключён"));
        service.m_busy = false;
    }

    // The list of the installer is one file for the computer; what has been
    // taken from it is kept by every account for itself.
    void everyAccountGetsTheServersOfTheInstaller()
    {
        QTemporaryDir directory;
        const auto path = directory.filePath("default-servers.json");
        QFile file(path); QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("{\"selected\":\"Office\",\"servers\":[{\"name\":\"Office\",\"gateway\":\"vpn.example.test\"}]}"); file.close();
        const auto restore = qScopeGuard([this] { QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDirectory.path()); });
        for (const auto account : {"first", "second"}) {
            QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory.filePath(account));
            int added = 0;
            QCOMPARE(DefaultServers::import(path, &added), QString("Office"));
            QCOMPARE(added, 1);
            QCOMPARE(OcSettings().value("server:Office/server").toString(), QString("https://vpn.example.test"));
            // Removed by one person it stays removed for that one only.
            OcSettings().remove("server:Office");
            DefaultServers::import(path, &added);
            QCOMPARE(added, 0);
        }
    }

    void serversPreparedByTheAdministratorAreAddedOnceAndCheckedLikeTypedOnes()
    {
        QTemporaryDir directory;
        const auto path = directory.filePath("default-servers.json");
        const auto write = [&](const QByteArray& json) {
            QFile file(path); QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate)); file.write(json);
        };
        write(QByteArray(
            "{'selected': 'Main office', 'servers': ["
            "{'name': 'Main office', 'gateway': 'vpn.example.test', 'tls12Only': true,"
            "'options': {'tcpKeepalive': 60, 'mtu': 99999, 'script': '/tmp/x'}},"
            "{'name': 'Branch office', 'gateway': 'https://branch.example.test:8443/staff', 'protocol': 'anyconnect'},"
            "{'name': 'With password', 'gateway': 'https://user:secret@vpn.example.test'},"
            "{'name': 'Plain http', 'gateway': 'http://vpn.example.test'},"
            "{'name': 'bad/name', 'gateway': 'vpn.example.test'},"
            "{'name': '', 'gateway': 'vpn.example.test'},"
            "{'name': 'Not an address', 'gateway': 'https://'}"
            "]}").replace('\'', '"'));
        OcSettings settings;
        int added = 0;
        QCOMPARE(DefaultServers::import(path, &added), QString("Main office"));
        QCOMPARE(added, 2);
        QCOMPARE(settings.value("server:Main office/server").toString(), QString("https://vpn.example.test"));
        QVERIFY(settings.value("server:Main office/tls12-only").toBool());
        QCOMPARE(settings.value("server:Main office/option-tcpKeepalive").toInt(), 60);
        QVERIFY(!settings.contains("server:Main office/option-mtu"));      // out of range
        QVERIFY(!settings.contains("server:Main office/option-script"));   // not a setting
        QCOMPARE(settings.value("server:Branch office/server").toString(), QString("https://branch.example.test:8443/staff"));
        for (const auto& refused : {"With password", "Plain http", "bad/name", "Not an address"})
            QVERIFY2(!settings.contains(QString("server:%1/server").arg(refused)), refused);

        // The user removes one server and edits the other: neither comes back.
        settings.remove("server:Branch office");
        settings.setValue("server:Main office/server", "https://changed.example.test");
        QCOMPARE(DefaultServers::import(path, &added), QString());
        QCOMPARE(added, 0);
        QVERIFY(!settings.contains("server:Branch office/server"));
        QCOMPARE(settings.value("server:Main office/server").toString(), QString("https://changed.example.test"));

        // The administrator moves a server: only an untouched copy follows.
        // A password remembered for the old address is forgotten on the way:
        // once the address is rewritten nothing in the interface names it.
        settings.setValue("server:Main office/server", "https://vpn.example.test");
        settings.setValue("server:Main office/username", "ivanov");
        const auto store = std::make_shared<FakeSecretStore>();
        SecretStore::setBackendForTests(store);
        const auto closeStore = qScopeGuard([] { useClosedStore(); });
        const QString oldKey = SecretStore::key("vpn.example.test", 443, "ivanov");
        store->entries.insert(oldKey, "Zx81-stored-secret");
        StoredServer::set_password_remembered("Main office", true);
        QVERIFY(SavedPassword::stored(SavedPassword::ofProfile("Main office")));
        // The same file once more: nothing moved, nothing forgotten.
        DefaultServers::import(path, &added);
        QVERIFY(SavedPassword::stored(SavedPassword::ofProfile("Main office")));
        write(QByteArray(
            "{'servers': [{'name': 'Main office', 'gateway': 'new.example.test'}]}").replace('\'', '"'));
        DefaultServers::import(path, &added);
        QCOMPARE(added, 0);
        QCOMPARE(settings.value("server:Main office/server").toString(), QString("https://new.example.test"));
        QVERIFY2(store->entries.isEmpty(), qPrintable(store->entries.keys().join(' ').replace('\n', '/')));
        QVERIFY(!StoredServer::password_remembered("Main office"));
        settings.sync();
        QVERIFY(!settings.contains("server:Main office/password-remembered"));
        QCOMPARE(settings.value("server:Main office/username").toString(), QString("ivanov")); // the login stays
        // A password remembered at the new address is not touched by the next start.
        const QString newKey = SecretStore::key("new.example.test", 443, "ivanov");
        store->entries.insert(newKey, "Zx81-stored-secret");
        StoredServer::set_password_remembered("Main office", true);
        DefaultServers::import(path, &added);
        QVERIFY(store->entries.contains(newKey));
        QVERIFY(StoredServer::password_remembered("Main office"));

        // A server given before there was IKEv2 learns of it, once; what the
        // user has chosen stays, and so does a server with another address.
        const auto offer = [&](const char* type) {
            write(QByteArray("{'servers': [{'name': 'Main office', 'gateway': 'new.example.test', 'protocol': '").replace('\'', '"') + type
                + QByteArray("'}]}").replace('\'', '"'));
            DefaultServers::import(path, &added);
            return StoredServer::protocol_of("Main office");
        };
        settings.remove("ProvisionedType"); // as 1.5.0 has left it
        QCOMPARE(StoredServer::protocol_of("Main office"), QString("anyconnect"));
        QCOMPARE(offer("auto"), QString("auto"));
        QVERIFY(StoredServer::change_protocol("Main office", "anyconnect"));
        QCOMPARE(offer("auto"), QString("anyconnect"));
        QCOMPARE(offer("ikev2"), QString("anyconnect"));
        settings.remove("ProvisionedType");
        QVERIFY(StoredServer::change_protocol("Main office", "ikev2"));
        QCOMPARE(offer("auto"), QString("ikev2"));
        settings.remove("ProvisionedType");
        QVERIFY(StoredServer::change_protocol("Main office", "anyconnect"));
        settings.setValue("server:Main office/server", "https://changed.example.test");
        QCOMPARE(offer("auto"), QString("anyconnect"));

        // Not JSON, too large, missing: nothing happens.
        write("not json");
        QCOMPARE(DefaultServers::import(path, &added), QString());
        write(QByteArray(70 * 1024, ' '));
        QCOMPARE(DefaultServers::import(path, &added), QString());
        QCOMPARE(DefaultServers::import(directory.filePath("absent.json"), &added), QString());
        settings.remove("server:Main office"); settings.remove("Provisioned"); settings.remove("ProvisionedType");
    }

    void mainWindowHasNoTroubleshootingButtonsAndChangesLanguage()
    {
        MainWindow window(nullptr, false);
        window.show();
        for (const auto& name : {"viewLogButton", "serviceDiagnosticsButton"})
            QVERIFY2(!window.findChild<QWidget*>(name), name);
        // The explicit "turn the block off" button is there only while the
        // network is blocked or after the switch failed.
        QVERIFY(window.findChild<QPushButton*>("killSwitchOffButton")->isHidden());
        auto button = window.findChild<QPushButton*>("connectionButton");
        QCOMPARE(button->text(), QString("Подключиться"));
        Lang::setChoice("en");
        window.retranslateUi();
        QCOMPARE(button->text(), QString("Connect"));
        // The service has not answered yet, and the window does not pretend to know.
        QCOMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), QString("Contacting the service…"));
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
        // The guard calls itself armed (and not armed) before the rules are
        // there (and gone): only the end of the command says that they are.
        const auto settled = [&](bool armed) { return failure != "pending" && !service.m_busy && guard.isArmed() == armed; };
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10"}}, reply);
        QTRY_VERIFY(settled(true)); QCOMPARE(failure, QString());
        // The GUI sends no gateway with OFF.
        failure = "pending";
        client.request("firewall", {{"enabled", false}, {"gateway", ""}}, reply);
        QTRY_VERIFY(settled(false));
        failure = "pending";
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.10:443"}}, reply);
        QTRY_VERIFY(settled(true));
        QCOMPARE(failure, QString());
        // Another gateway still requires disconnecting first.
        failure = "pending";
        client.request("firewall", {{"enabled", true}, {"gateway", "https://203.0.113.99"}}, reply);
        QTRY_VERIFY(failure.contains("Disconnect the current VPN"));
        QVERIFY2(pf.installed.contains("203.0.113.10"), qPrintable("the rules are: " + pf.installed));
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
        // A secret is asked in the window that can offer to remember it; this
        // question is not part of a Connect of this window, so it does not.
        QTRY_VERIFY(window.findChild<QDialog*>("secretPrompt"));
        QVERIFY(!window.findChild<QCheckBox*>("secretRemember"));
        service.reset(); // the service process is gone, and the tunnel with it
        QTRY_COMPARE(button->text(), QString("Подключиться"));
        QCOMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        QVERIFY(window.findChild<QLabel*>("vpnPhaseLabel")->text().contains("неизвестно"));
        QTRY_VERIFY(!window.findChild<QDialog*>("secretPrompt"));
        // Quit asks to disconnect; an unreachable service must not turn that
        // into an error dialog that blocks leaving the application.
        QObject::disconnect(&window, &MainWindow::connectionErrorChanged, &window, nullptr);
        QSignalSpy failures(&window, &MainWindow::connectionErrorChanged);
        window.quitAfterDisconnect();
        QCoreApplication::processEvents();
        QVERIFY(window.m_quitRequested);
        QCOMPARE(failures.count(), 0);
    }

    // ---- 1.3.3: the two-pane window, its states, and what the kill switch says ----

    void turningTheBlockOnAsksFirstOnlyWhenNoServerIsChosen()
    {
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window; auto& service = rig.service;
        auto toggle = window.findChild<QCheckBox*>("killSwitchCheckBox");
        auto card = window.findChild<QFrame*>("confirmCard");
        auto text = window.findChild<QLabel*>("confirmLabel");
        auto on = window.findChild<QPushButton*>("killSwitchConfirmButton");
        auto cancel = window.findChild<QPushButton*>("killSwitchCancelButton");
        auto profiles = window.findChild<QComboBox*>("serverList");
        QVERIFY(toggle && card && text && on && cancel);
        QCOMPARE(on->text(), QString("Включить")); QCOMPARE(cancel->text(), QString("Отмена"));
        const auto base = rig.calm();
        const auto off = [&](const QJsonObject& fields) {
            QVERIFY(rig.drain()); // a status the last command produced must not arrive later
            service.m_desired = false;
            window.applyServiceStatus(statusWith(modern(base), fields));
            QVERIFY(!toggle->isChecked()); QVERIFY(card->isHidden());
        };
        const auto requested = [&] {
            // The command reached the service (held before any firewall work).
            QTRY_VERIFY(service.m_desired);
        };

        // No server chosen: the whole network would close, the way to the VPN included.
        off({});
        profiles->setCurrentIndex(-1); profiles->clearEditText();
        toggle->click();
        QVERIFY(!card->isHidden());
        QVERIFY(text->text().contains("Интернет отключится прямо сейчас"));
        QVERIFY(text->text().contains("пока не установится VPN-соединение"));
        QVERIFY(text->text().contains("Сервер VPN ещё не выбран"));
        QVERIFY(!toggle->isChecked());
        QTest::qWait(30); QVERIFY(!service.m_desired); // nothing was sent yet
        cancel->click();
        QVERIFY(card->isHidden()); QVERIFY(!toggle->isChecked());
        QTest::qWait(30); QVERIFY(!service.m_desired);
        toggle->click(); QVERIFY(!card->isHidden());
        // Choosing a server withdraws the question: it was about having none.
        profiles->setCurrentIndex(profiles->findText("Example VPN"));
        QVERIFY(profiles->currentIndex() >= 0);
        QVERIFY(card->isHidden());
        QTest::qWait(30); QVERIFY(!service.m_desired);
        profiles->setCurrentIndex(-1); profiles->clearEditText();
        toggle->click(); QVERIFY(!card->isHidden());
        on->click();
        QVERIFY(card->isHidden());
        requested();
        QCOMPARE(service.m_gateway, QString());

        // A server is chosen and its address has never been found from here.
        // Nothing is asked: the 1.3.3 service looks the address up first and
        // does not turn the block on without one, so the dead end the question
        // used to warn about cannot follow.
        off({{"gatewayHost", ""}, {"gatewayPinned", 0}});
        profiles->setCurrentIndex(profiles->findText("Example VPN"));
        QVERIFY(!window.killSwitchNeedsConfirmation());
        toggle->click();
        QVERIFY(card->isHidden());
        requested();
        QCOMPARE(service.m_gateway, QString("https://vpn.example.test"));
        // ...whatever else the service has pinned,
        off({{"gatewayHost", "other.example.test"}, {"gatewayPinned", 2}});
        profiles->setCurrentText("Example VPN");
        toggle->click();
        QVERIFY(card->isHidden());
        requested();
        // ...for an address typed instead of chosen,
        off({{"gatewayHost", ""}, {"gatewayPinned", 0}});
        profiles->setCurrentIndex(-1); profiles->setEditText("typed.example.test");
        toggle->click();
        QVERIFY(card->isHidden());
        requested();
        QCOMPARE(service.m_gateway, QString("https://typed.example.test"));
        // ...and with a service that does not report what it has pinned.
        QVERIFY(rig.drain());
        service.m_desired = false; window.applyServiceStatus(legacy(base));
        profiles->setCurrentText("Example VPN");
        toggle->click();
        QVERIFY(card->isHidden());
        requested();
        // The window keeps no list of gateways of its own any more.
        {
            OcSettings settings;
            QVERIFY(!settings.contains("Settings/knownGateways"));
        }

        // While the VPN is up nothing stops, so nothing is asked even with no server chosen.
        off({});
        profiles->setCurrentIndex(-1); profiles->clearEditText();
        QVERIFY(window.killSwitchNeedsConfirmation());
        window.m_shownStatus = STATUS_CONNECTED;
        QVERIFY(!window.killSwitchNeedsConfirmation());
        window.m_shownStatus = STATUS_DISCONNECTED;
        // Turning the block off never asks.
        window.applyServiceStatus(statusWith(modern(base), {{"armed", true}, {"requested", true}}));
        service.m_desired = true;
        toggle->click();
        QVERIFY(card->isHidden());
        QTRY_VERIFY(!service.m_desired);
    }

    void blockedStateKeepsTheWayOutOnScreenAndExplainsWhyTheVpnIsOutOfReach()
    {
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        auto title = window.findChild<QLabel*>("statusTitleLabel");
        auto subtitle = window.findChild<QLabel*>("vpnPhaseLabel");
        auto off = window.findChild<QPushButton*>("killSwitchOffButton");
        auto card = window.findChild<QFrame*>("noticeCard");
        auto notice = window.findChild<QLabel*>("noticeLabel");
        auto button = window.findChild<PowerButton*>("connectionButton");
        auto strip = window.findChild<RouteStrip*>("routeStrip");
        auto list = window.findChild<ServerListView*>("serverListView");
        QVERIFY(title && subtitle && off && card && notice && button && strip && list);
        const auto base = modern(rig.calm());
        window.findChild<QComboBox*>("serverList")->setCurrentIndex(window.findChild<QComboBox*>("serverList")->findText("Example VPN"));
        QVERIFY(off->isHidden()); QVERIFY(card->isHidden());
        QCOMPARE(strip->mode(), RouteStrip::Mode::Direct);
        QVERIFY(strip->vpnLabel().contains("без защиты"));
        QCOMPARE(window.m_trayIcon->toolTip(), QString("Не подключено"));
        QCOMPARE(window.m_trayIconKind, 0);

        // Blocked with a pinned gateway: no error anywhere, and the button is there.
        const QJsonObject armed{{"armed", true}, {"requested", true}, {"tunnel", false}};
        window.applyServiceStatus(statusWith(base, merged(armed, {{"gatewayHost", "vpn.example.test"}, {"gatewayPinned", 2}})));
        QCOMPARE(title->text(), QString("Сеть заблокирована"));
        QVERIFY(subtitle->text().contains("Сеть откроется после подключения к VPN"));
        QVERIFY(!off->isHidden()); QVERIFY(off->isEnabled());
        QCOMPARE(off->text(), QString("Снять блокировку"));
        QVERIFY(card->isHidden());
        QCOMPARE(button->state(), PowerButton::State::Blocked);
        QCOMPARE(strip->mode(), RouteStrip::Mode::Blocked);
        QCOMPARE(list->protectedHost(), QString("vpn.example.test"));
        QVERIFY(window.findChild<QLabel*>("vpnErrorLabel")->isHidden());
        // The icon next to the clock says so too: it is all that is on screen most of the time.
        QVERIFY(window.m_trayIcon->toolTip().startsWith("Сеть заблокирована"));
        QCOMPARE(window.m_trayIconKind, 2); // the plug with a lock in its corner
        QVERIFY(!window.m_trayIcon->icon().isNull());
        // What the row shows with a lock is said in words for a screen reader.
        {
            auto profiles = window.findChild<QComboBox*>("serverList");
            QVERIFY(profiles->itemData(profiles->currentIndex(), Qt::AccessibleDescriptionRole).toString()
                .contains("блокировка пропускает трафик только к этому серверу"));
        }
        // The panel offers the same way out.
        window.syncTrayPanel();
        QVERIFY(!window.m_trayPanel->blockOff->isHidden());
        QCOMPARE(window.m_trayPanel->blockOff->text(), off->text());
        // ...and it stays through later status messages.
        window.applyServiceStatus(statusWith(base, merged(armed, {{"gatewayHost", "vpn.example.test"}, {"gatewayPinned", 2}})));
        QVERIFY(!off->isHidden());

        // No gateway is let through yet: nothing can pass. A server is chosen
        // in the list, so the window does not say that none is.
        const auto noGateway = statusWith(base, merged(armed, {{"gatewayHost", ""}, {"gatewayPinned", 0},
            {"notice", "no-gateway"}, {"noticeDetail", "no gateway configured"}}));
        window.applyServiceStatus(noGateway);
        QVERIFY(!card->isHidden()); QVERIFY(!off->isHidden());
        QVERIFY(subtitle->text().contains("Путь к VPN ещё не открыт"));
        QVERIFY(subtitle->text().contains("закрыта вся сеть"));
        QVERIFY(!subtitle->text().contains("не выбран")); QVERIFY(!notice->text().contains("не выбран"));
        QVERIFY(notice->text().startsWith("Что сделать"));
        QVERIFY(notice->text().contains("кнопку подключения"));
        QVERIFY(notice->text().contains("путь к выбранному серверу"));
        QVERIFY(notice->text().contains("снимите блокировку"));
        // Short lines, one thing to do on each.
        QCOMPARE(notice->text().count(QChar(0x2022)), 2);
        QVERIFY(list->protectedHost().isEmpty());
        // With nothing chosen that is what it says.
        {
            auto profiles = window.findChild<QComboBox*>("serverList");
            const int chosen = profiles->currentIndex();
            profiles->setCurrentIndex(-1); profiles->clearEditText();
            window.applyServiceStatus(noGateway);
            QVERIFY(subtitle->text().contains("Сервер VPN ещё не выбран"));
            QVERIFY(notice->text().contains("выберите сервер в списке"));
            profiles->setCurrentIndex(chosen);
        }

        // The server is known, its address is not.
        window.applyServiceStatus(statusWith(base, merged(armed, {{"gatewayHost", "vpn.example.test"}, {"gatewayPinned", 0},
            {"notice", "gateway-unresolved"}, {"noticeDetail", "3 DNS servers asked, none answered"}})));
        QVERIFY(!card->isHidden()); QVERIFY(!off->isHidden());
        QVERIFY(subtitle->text().contains("Адрес VPN-сервера неизвестен"));
        QVERIFY(notice->text().startsWith("Не удалось узнать адрес сервера vpn.example.test"));
        QVERIFY(notice->text().contains("DNS"));
        QVERIFY(notice->text().contains("подключитесь ещё раз"));
        QVERIFY(notice->text().contains("снимите блокировку"));
        // Two ways out. Typing the IP address of the server is not offered: a
        // certificate issued to the name of the server does not match it.
        QCOMPARE(notice->text().count(QChar(0x2022)), 2);
        QVERIFY(!notice->text().contains("IP"));
        // None of the addresses of this server is let through: its row has no
        // lock, and a screen reader is not told that traffic passes to it.
        QVERIFY(list->protectedHost().isEmpty());
        {
            auto profiles = window.findChild<QComboBox*>("serverList");
            const auto row = list->model()->index(profiles->currentIndex(), list->modelColumn());
            QVERIFY(!list->isProtected(row));
            QVERIFY(!profiles->itemData(profiles->currentIndex(), Qt::AccessibleDescriptionRole).toString()
                .contains("блокировка пропускает"));
        }
        // No command to copy here: that belongs to the "no service" notice.
        QVERIFY(window.findChild<QLabel*>("noticeCommandLabel")->isHidden());
        QVERIFY(window.findChild<QPushButton*>("noticeCopyButton")->isHidden());
        // The technical detail belongs to the diagnostics, not to the main window.
        for (auto label : window.findChildren<QLabel*>())
            QVERIFY2(!label->text().contains("3 DNS servers"), qPrintable(label->objectName()));
        window.showDiagnostics();
        auto diagnostics = window.findChild<QDialog*>("diagnosticsDialog"); QVERIFY(diagnostics);
        QVERIFY(diagnostics->findChild<QPlainTextEdit*>("serviceDiagnosticsText")->toPlainText().contains("3 DNS servers asked"));
        diagnostics->close();

        // The same in English.
        Lang::setChoice("en"); window.retranslateUi();
        QCOMPARE(title->text(), QString("Network is blocked"));
        QCOMPARE(off->text(), QString("Turn the block off"));
        QVERIFY(notice->text().contains("could not be found by its name"));
        QVERIFY(notice->text().contains("connect again")); QVERIFY(notice->text().contains("turn the block off"));
        QCOMPARE(notice->text().count(QChar(0x2022)), 2);
        QVERIFY(!notice->text().contains("IP"));
        QVERIFY(subtitle->text().contains("the VPN cannot be reached"));
        Lang::setChoice("ru"); window.retranslateUi();
        QCOMPARE(title->text(), QString("Сеть заблокирована"));

        // The button turns the block off (the service is held: the command arriving is enough).
        rig.service.m_desired = true;
        off->click();
        QTRY_VERIFY(!rig.service.m_desired);

        // The notice goes with its cause; the tunnel coming up ends the blocked state.
        window.applyServiceStatus(statusWith(base, merged(armed, {{"gatewayHost", "vpn.example.test"}, {"gatewayPinned", 2}})));
        QVERIFY(card->isHidden()); QVERIFY(!off->isHidden());
        // A connection being made under the block: still nothing passes, and
        // the way out stays where it was, in the window and in the panel.
        window.m_autoReconnect = false;
        window.applyServiceStatus(statusWith(base, merged(armed, {{"gatewayHost", "vpn.example.test"}, {"gatewayPinned", 2}}),
            {{"state", "connecting"}, {"phase", "login"}}));
        QCOMPARE(title->text(), QString("Подключение…"));
        QVERIFY(!off->isHidden()); QVERIFY(off->isEnabled());
        window.syncTrayPanel();
        QVERIFY(!window.m_trayPanel->blockOff->isHidden());
        // ...and while it is being taken down. The route then shows what the
        // block will do, not "unprotected".
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}, {"tunnel", true},
            {"gatewayHost", "vpn.example.test"}, {"gatewayPinned", 2}}, {{"state", "disconnecting"}, {"phase", "cancelling"}}));
        QCOMPARE(title->text(), QString("Отключение…"));
        QVERIFY(!off->isHidden());
        QCOMPARE(strip->mode(), RouteStrip::Mode::Blocked);
        QCOMPARE(strip->vpnLabel(), QString("VPN отключается"));
        window.applyServiceStatus(statusWith(base, {}, {{"state", "disconnecting"}, {"phase", "cancelling"}}));
        QCOMPARE(strip->mode(), RouteStrip::Mode::Direct);
        QCOMPARE(strip->vpnLabel(), QString("VPN отключается"));
        QVERIFY(off->isHidden());
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}, {"tunnel", true},
            {"gatewayHost", "vpn.example.test"}, {"gatewayPinned", 2}}, {{"state", "connected"}, {"ip", "10.23.0.2"}}));
        QCOMPARE(title->text(), QString("Подключено"));
        QVERIFY(off->isHidden());
        QCOMPARE(button->state(), PowerButton::State::Connected);
        QCOMPARE(strip->mode(), RouteStrip::Mode::Protected);
        QCOMPARE(strip->vpnLabel(), QString("VPN"));
        QCOMPARE(window.m_trayIconKind, 1);
        // Every part of the route explains itself in one sentence.
        for (auto zone : {RouteStrip::LocalNode, RouteStrip::FirstSegment, RouteStrip::VpnNode,
                 RouteStrip::SecondSegment, RouteStrip::InternetNode})
            QVERIFY(!strip->help(zone).isEmpty());
        // The session timer and the address are in the line under the title.
        QVERIFY(subtitle->text().contains("10.23.0.2"));
        QVERIFY(QRegularExpression("\\d\\d:\\d\\d$").match(subtitle->text()).hasMatch());
    }

    void codesOfTheServiceAreShownInTheChosenLanguageAndUnknownOnesFallBackToTheText()
    {
        const QString notEnabled = "Kill switch was not enabled: the VPN gateway name could not be resolved. 3 DNS servers asked, none answered";
        const QString unresolved = "The VPN gateway name could not be resolved while the kill switch is on. No system DNS servers are available";
        const QString notActive = "Kill switch is requested but is not active: Another PF anchor runs before the kill switch";
        const QString exhausted = "None of the 3 VPN gateway addresses answered.";
        QVERIFY(Lang::russian());
        QVERIFY(MainWindow::codeText("gateway-unresolved-not-enabled", notEnabled).startsWith("Блокировка не включена"));
        QVERIFY(MainWindow::codeText("gateway-unresolved-not-enabled", notEnabled).contains("Сеть осталась открытой"));
        QVERIFY(MainWindow::codeText("gateway-unresolved-blocked", unresolved).contains("до VPN сейчас не добраться"));
        const auto reason = MainWindow::codeText("requested-not-active", notActive);
        QVERIFY(reason.contains("не действует")); QVERIFY(reason.contains("сеть открыта"));
        QVERIFY(reason.contains("Правила PF другой программы")); // the reason is translated too
        QVERIFY(MainWindow::codeText("gateway-addresses-exhausted", exhausted).contains("Ни один из адресов"));
        QVERIFY(MainWindow::codeText("gateway-addresses-exhausted", exhausted).contains("3"));
        // The same texts without a code are recognised by how they begin.
        for (const auto& text : {notEnabled, unresolved, notActive, exhausted}) {
            QVERIFY2(!MainWindow::codeOfMessage(text).isEmpty(), qPrintable(text));
            QVERIFY2(MainWindow::serviceErrorText(text) != text, qPrintable(text));
        }
        // The ways out of a name that does not resolve: the network and DNS, and
        // with the block on, removing it. Typing the IP address of the server is
        // not among them: a certificate issued to the name does not match it.
        QVERIFY(MainWindow::codeText("gateway-unresolved-not-enabled", notEnabled).endsWith("Проверьте сеть и DNS и включите блокировку ещё раз."));
        QVERIFY(MainWindow::codeText("gateway-unresolved-blocked", unresolved)
            .endsWith("Проверьте сеть и DNS и подключитесь ещё раз или снимите блокировку."));
        const QStringList unresolvedNames{notEnabled, unresolved, "The system resolver returned no address for the VPN host name",
            "VPN hostname could not be resolved using the system DNS servers"};
        for (const auto& text : unresolvedNames) {
            const auto shown = MainWindow::serviceErrorText(text);
            QVERIFY2(shown != text, qPrintable(text));
            QVERIFY2(!shown.contains("IP"), qPrintable(shown));
            QVERIFY2(shown.contains("DNS"), qPrintable(shown));
        }
        // A code this version does not know: the text decides, as before.
        QCOMPARE(MainWindow::codeText("some-future-code", "VPN connection timed out while contacting the login server."), QString());
        QCOMPARE(MainWindow::codeText({}, exhausted), QString());
        QVERIFY(MainWindow::serviceErrorText("VPN connection timed out while contacting the login server.").startsWith("Сервер VPN не ответил"));
        QCOMPARE(MainWindow::serviceErrorText("Something entirely new"), QString("Something entirely new"));

        // English has its own wording too: one name for the feature ("the
        // block") and a full stop, whatever the service calls it.
        Lang::setChoice("en");
        const auto back = qScopeGuard([] { Lang::setChoice("ru"); });
        QVERIFY(MainWindow::codeText("gateway-unresolved-not-enabled", notEnabled).startsWith("The block was not turned on"));
        QVERIFY(MainWindow::codeText("gateway-unresolved-blocked", unresolved).startsWith("The block is on"));
        QVERIFY(MainWindow::codeText("gateway-addresses-exhausted", exhausted).startsWith("None of the 3 addresses"));
        QVERIFY(MainWindow::codeText("requested-not-active", {}).startsWith("The block should be on"));
        QVERIFY(MainWindow::codeText("gateway-unresolved-not-enabled", notEnabled).endsWith("then turn the block on again."));
        QVERIFY(MainWindow::codeText("gateway-unresolved-blocked", unresolved).endsWith("and connect again, or turn the block off."));
        for (const auto& text : unresolvedNames)
            QVERIFY2(!MainWindow::serviceErrorText(text).contains("IP address"), qPrintable(text));
        QVERIFY(MainWindow::serviceErrorText(notActive).startsWith("The block should be on"));
        QVERIFY(MainWindow::serviceErrorText(notActive).endsWith("Reason: Another PF anchor runs before the kill switch"));
        for (const auto& text : {notEnabled, unresolved, exhausted}) {
            const auto shown = MainWindow::serviceErrorText(text);
            QVERIFY2(!shown.contains("kill switch", Qt::CaseInsensitive), qPrintable(shown));
            QVERIFY2(shown.endsWith('.'), qPrintable(shown));
            QVERIFY2(!shown.contains("DNS servers asked"), qPrintable(shown)); // the detail is for the diagnostics
        }
        QCOMPARE(MainWindow::serviceErrorText("Something entirely new"), QString("Something entirely new"));
        Lang::setChoice("ru");

        // In the window: a session error with a code, and a firewall error with a code.
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window;
        const auto base = rig.calm();
        auto error = window.findChild<QLabel*>("vpnErrorLabel");
        emit rig.client->notification({{"event", "error"}, {"message", exhausted}, {"code", "gateway-addresses-exhausted"}});
        QTRY_VERIFY(!error->isHidden());
        QVERIFY(error->text().contains("Ни один из адресов VPN-сервера не ответил"));
        QVERIFY(!window.findChild<QFrame*>("errorCard")->isHidden());
        // The line under the title says at a glance that the attempt failed.
        QCOMPARE(window.findChild<QLabel*>("vpnPhaseLabel")->text(), QString("Подключение завершилось ошибкой."));
        emit rig.client->notification({{"event", "error"}, {"message", "Something entirely new"}, {"code", "some-future-code"}});
        QTRY_COMPARE(error->text(), QString("Something entirely new"));
        auto state = window.findChild<QLabel*>("killSwitchStatusLabel");
        window.applyServiceStatus(statusWith(base, {{"error", notEnabled}, {"errorCode", "gateway-unresolved-not-enabled"},
            {"errorAction", "enable"}}));
        QVERIFY(state->text().startsWith("Блокировка не включена"));
        // An error of the kill switch is shown in the same kind of card as an error of the VPN.
        QCOMPARE(window.findChild<QFrame*>("killSwitchStatusFrame")->property("problem").toBool(), true);
        // The block was refused and the network is verifiably open: nothing to turn off.
        QVERIFY(window.findChild<QPushButton*>("killSwitchOffButton")->isHidden());
        // The saved ON could not be applied: the network is open and nothing confirms otherwise.
        window.applyServiceStatus(statusWith(base, {{"requested", true}, {"verified", false},
            {"error", notActive}, {"errorCode", "requested-not-active"}}));
        QVERIFY(state->text().contains("не действует"));
        QVERIFY(!window.findChild<QPushButton*>("killSwitchOffButton")->isHidden());
    }

    // Under the block the service reports one failure for all the addresses it
    // tried ("none answered") and sends what the last attempt really said as
    // `detail`. A server that presented a bad certificate did answer.
    void theReasonOfAFailedConnectUnderTheBlockIsShownAndKeptInTheLog()
    {
        const QString code = "gateway-addresses-exhausted";
        const QString one = "None of the 1 VPN gateway addresses answered.";
        const QString three = "None of the 3 VPN gateway addresses answered.";
        const QString certificate = "VPN server certificate validation failed: signer not found";
        const QString timeLimit = "VPN connection timed out while contacting the login server.";
        const QString noConnection = "Could not reach the VPN login form (TLS/network error).\nFailed to open HTTPS connection to vpn.example.test";
        const QString wrongPage = "Could not reach the VPN login form (TLS/network error).\nUnexpected 404 result from server";
        const QString nobody = "Ни один из адресов VPN-сервера не ответил (проверено: 3). Проверьте сеть; возможно, сервер недоступен.";
        QVERIFY(Lang::russian());
        // The server answered and was refused: that is the message. How many
        // addresses were tried is worth a word only when there were several.
        QCOMPARE(MainWindow::vpnEventText(code, one, certificate), QString("Сертификат VPN-сервера не прошёл проверку."));
        QCOMPARE(MainWindow::vpnEventText(code, three, certificate),
            QString("Сертификат VPN-сервера не прошёл проверку. (проверено адресов: 3)"));
        const auto page = MainWindow::vpnEventText(code, three, wrongPage);
        QVERIFY2(page.startsWith("Не удалось открыть страницу входа VPN-сервера"), qPrintable(page));
        QVERIFY(page.contains("404")); QVERIFY(page.endsWith("(проверено адресов: 3)"));
        QVERIFY(!page.contains("Ни один из адресов"));
        // Nothing answered (the time limit, no connection) or nothing is known: as before.
        QCOMPARE(MainWindow::vpnEventText(code, three, timeLimit), nobody);
        QCOMPARE(MainWindow::vpnEventText(code, three, noConnection), nobody);
        QCOMPARE(MainWindow::vpnEventText(code, three, {}), nobody);
        // The other detail: the cleanup between two attempts failed. It follows the message on a line of its own.
        QCOMPARE(MainWindow::vpnEventText({}, certificate, "pfctl timed out while unlocking the tunnel"),
            QString("Сертификат VPN-сервера не прошёл проверку.\nКоманда pfctl не ответила вовремя; состояние брандмауэра нужно проверить."));
        // The usual message of a failed attempt has two lines, and the second ends without a full stop.
        QCOMPARE(MainWindow::vpnEventText({}, noConnection, "pfctl timed out"),
            QString("Не удалось открыть страницу входа VPN-сервера (ошибка сети или TLS).\n"
                    "Failed to open HTTPS connection to vpn.example.test\n"
                    "Команда pfctl не ответила вовремя; состояние брандмауэра нужно проверить."));
        QCOMPARE(MainWindow::vpnEventText({}, "pfctl timed out", "pfctl timed out"),
            QString("Команда pfctl не ответила вовремя; состояние брандмауэра нужно проверить."));
        // No detail and no code: the text decides, as before 1.3.3.
        QCOMPARE(MainWindow::vpnEventText({}, certificate, {}), QString("Сертификат VPN-сервера не прошёл проверку."));
        QCOMPARE(MainWindow::vpnEventText("some-future-code", "Something entirely new", {}), QString("Something entirely new"));
        {
            Lang::setChoice("en");
            const auto back = qScopeGuard([] { Lang::setChoice("ru"); });
            QCOMPARE(MainWindow::vpnEventText(code, one, certificate), certificate);
            QCOMPARE(MainWindow::vpnEventText(code, three, certificate), certificate + " (addresses checked: 3)");
            QVERIFY(MainWindow::vpnEventText(code, three, timeLimit).startsWith("None of the 3 addresses of the VPN server answered."));
            QCOMPARE(MainWindow::vpnEventText({}, certificate, "pfctl timed out while unlocking the tunnel"),
                certificate + "\npfctl timed out while unlocking the tunnel");
        }

        // In the window and in the panel, as the service sends it.
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        rig.calm();
        auto error = window.findChild<QLabel*>("vpnErrorLabel");
        auto panel = window.m_trayPanel; QVERIFY(error && panel);
        const auto logged = [](const QString& text) {
            for (const auto& entry : Logger::instance().getMessages())
                if (entry.text == text) return true;
            return false;
        };
        emit rig.client->notification({{"event", "error"}, {"message", three}, {"code", code}, {"detail", certificate}});
        QTRY_COMPARE(error->text(), QString("Сертификат VPN-сервера не прошёл проверку. (проверено адресов: 3)"));
        QVERIFY(!error->isHidden()); QVERIFY(!window.findChild<QFrame*>("errorCard")->isHidden());
        window.syncTrayPanel();
        QVERIFY(!panel->errorCard->isHidden());
        QCOMPARE(panel->error->toolTip(), error->text());
        QCOMPARE(panel->error->text(), error->text()); // short enough to be shown whole
        // The log has what the service sent, word for word.
        QVERIFY(logged(certificate)); QVERIFY(logged(three));
        emit rig.client->notification({{"event", "error"}, {"message", one}, {"code", code}, {"detail", certificate}});
        QTRY_COMPARE(error->text(), QString("Сертификат VPN-сервера не прошёл проверку."));
        emit rig.client->notification({{"event", "error"}, {"message", three}, {"code", code}, {"detail", timeLimit}});
        QTRY_COMPARE(error->text(), nobody);
        window.syncTrayPanel();
        QCOMPARE(panel->error->toolTip(), nobody);
        QVERIFY(logged(timeLimit));
        emit rig.client->notification({{"event", "error"}, {"message", certificate},
            {"detail", "pfctl timed out while unlocking the tunnel"}});
        QTRY_VERIFY(error->text().startsWith("Сертификат VPN-сервера не прошёл проверку.\nКоманда pfctl"));
        window.syncTrayPanel();
        QCOMPARE(panel->error->toolTip(), error->text());
        QVERIFY2(panel->error->text().startsWith("Сертификат VPN-сервера не прошёл проверку.\nКоманда pfctl"), qPrintable(panel->error->text()));
        // A longer one is cut in the panel, and not in the middle of a run-on sentence.
        emit rig.client->notification({{"event", "error"}, {"message", noConnection}, {"detail", "pfctl timed out"}});
        QTRY_VERIFY(error->text().endsWith("vpn.example.test\nКоманда pfctl не ответила вовремя; состояние брандмауэра нужно проверить."));
        window.syncTrayPanel();
        QCOMPARE(panel->error->toolTip(), error->text());
        QVERIFY2(!panel->error->text().contains("vpn.example.test "), qPrintable(panel->error->text()));
        // The same in English: the text reaches the card as it was put together.
        Lang::setChoice("en"); window.retranslateUi();
        const auto back = qScopeGuard([] { Lang::setChoice("ru"); });
        emit rig.client->notification({{"event", "error"}, {"message", three}, {"code", code}, {"detail", certificate}});
        QTRY_COMPARE(error->text(), certificate + " (addresses checked: 3)");
        emit rig.client->notification({{"event", "error"}, {"message", three}, {"code", code}, {"detail", noConnection}});
        QTRY_VERIFY(error->text().startsWith("None of the 3 addresses of the VPN server answered."));
    }

    // A Connect can fail because of the block: it could not be turned on, it
    // should be on and is not, or it is on and the name of the server does not
    // resolve. What the block is doing is said by the kill switch card and the
    // notice, which follow the service. The card of the VPN stays until the
    // next Connect, so it speaks about the attempt only.
    void aConnectThatFailedBecauseOfTheBlockLeavesNoClaimAboutTheBlockInTheVpnCard()
    {
        const QString notEnabled = "Kill switch was not enabled: the VPN gateway name could not be resolved. 3 DNS servers asked, none answered";
        const QString unresolved = "The VPN gateway name could not be resolved while the kill switch is on. No system DNS servers are available";
        const QString notActive = "Kill switch is requested but is not active: Another PF anchor runs before the kill switch";
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        const auto base = modern(rig.calm());
        auto error = window.findChild<QLabel*>("vpnErrorLabel");
        auto state = window.findChild<QLabel*>("killSwitchStatusLabel");
        auto title = window.findChild<QLabel*>("statusTitleLabel");
        auto noticeCard = window.findChild<QFrame*>("noticeCard");
        auto notice = window.findChild<QLabel*>("noticeLabel");
        auto panel = window.m_trayPanel;
        auto profiles = window.findChild<QComboBox*>("serverList");
        QVERIFY(error && state && title && noticeCard && notice && panel);
        profiles->setCurrentIndex(profiles->findText("Example VPN"));
        // What the card of the VPN would be claiming about the block, if anything.
        const auto claim = [&]() -> QString {
            for (const auto& words : {"Блокировка не включена", "Сеть осталась открытой", "не действует", "сеть открыта",
                     "Блокировка включена", "сейчас", "снимите блокировку", "Сеть заблокирована"})
                if (error->text().contains(QString::fromUtf8(words), Qt::CaseInsensitive)) return QString::fromUtf8(words);
            return {};
        };
        const QJsonObject armed{{"armed", true}, {"requested", true}, {"gatewayHost", "vpn.example.test"}, {"gatewayPinned", 2}};

        // 1. ON was refused (the name did not resolve) and the Connect behind it was dropped.
        window.applyServiceStatus(statusWith(base, {{"error", notEnabled}, {"errorCode", "gateway-unresolved-not-enabled"},
            {"errorAction", "enable"}}));
        emit rig.client->notification({{"event", "error"}, {"message", notEnabled}, {"code", "gateway-unresolved-not-enabled"}});
        QTRY_COMPARE(error->text(), QString("Подключение не начато: блокировку включить не удалось."));
        QVERIFY(state->text().startsWith("Блокировка не включена")); // the state is said once, where it is taken back
        QCOMPARE(claim(), QString());
        // The panel has four lines: the state of the block (the network is open) is what they show.
        window.syncTrayPanel();
        QCOMPARE(panel->error->toolTip(), state->text() + '\n' + error->text());
        QCOMPARE(panel->error->toolTip().count("Блокировка не включена"), 1);
        QVERIFY2(panel->error->text().contains("Сеть осталась открытой"), qPrintable(panel->error->text()));
        // DNS is back and the user turns the block on: nothing on screen says it is off.
        window.applyServiceStatus(statusWith(base, armed));
        QCOMPARE(title->text(), QString("Сеть заблокирована"));
        QVERIFY(state->text().startsWith("Включено"));
        QCOMPARE(error->text(), QString("Подключение не начато: блокировку включить не удалось."));
        QCOMPARE(claim(), QString());
        window.syncTrayPanel();
        QCOMPARE(panel->error->toolTip(), error->text());

        // 2. A saved ON the service could not apply at its start; Connect is refused.
        window.applyServiceStatus(statusWith(base, {{"requested", true}, {"verified", false},
            {"error", notActive}, {"errorCode", "requested-not-active"}}));
        emit rig.client->notification({{"event", "error"}, {"message", notActive}, {"code", "requested-not-active"}});
        QTRY_COMPARE(error->text(), QString("Подключение не начато: блокировка должна быть включена, но в тот момент не действовала."));
        QVERIFY(state->text().contains("не действует")); QVERIFY(state->text().contains("Правила PF другой программы"));
        QCOMPARE(claim(), QString());
        window.syncTrayPanel();
        QCOMPARE(panel->error->toolTip(), state->text() + '\n' + error->text());
        QVERIFY2(panel->error->text().contains("сеть открыта"), qPrintable(panel->error->text()));
        QVERIFY2(panel->error->text().contains("Причина"), qPrintable(panel->error->text()));
        // Any other failure of the VPN keeps its place before the state of the block.
        window.showVpnError("Сертификат VPN-сервера не прошёл проверку.");
        QCOMPARE(panel->error->toolTip(), error->text() + '\n' + state->text());
        window.showVpnError(MainWindow::attemptText("requested-not-active"));
        // The service applies the saved ON by itself a little later.
        window.applyServiceStatus(statusWith(base, armed));
        QCOMPARE(title->text(), QString("Сеть заблокирована"));
        QVERIFY(state->text().startsWith("Включено"));
        QVERIFY(!error->isHidden());
        QCOMPARE(claim(), QString());

        // 3. The block is on and the name of the server does not resolve.
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}, {"gatewayHost", "vpn.example.test"},
            {"gatewayPinned", 0}, {"notice", "gateway-unresolved"}}));
        emit rig.client->notification({{"event", "error"}, {"message", unresolved}, {"code", "gateway-unresolved-blocked"}});
        QTRY_COMPARE(error->text(), QString("Подключение не удалось: адрес VPN-сервера по его имени не найден. Проверьте сеть и DNS."));
        QVERIFY(!noticeCard->isHidden()); QVERIFY(notice->text().contains("снимите блокировку")); // the advice is in the notice
        QCOMPARE(claim(), QString());
        // The user removes the block: nothing on screen says it is on.
        window.applyServiceStatus(statusWith(base, {}));
        QCOMPARE(title->text(), QString("Не подключено"));
        QVERIFY(state->text().startsWith("Выключено"));
        QVERIFY(noticeCard->isHidden());
        QCOMPARE(error->text(), QString("Подключение не удалось: адрес VPN-сервера по его имени не найден. Проверьте сеть и DNS."));
        QCOMPARE(claim(), QString());
        window.syncTrayPanel();
        QCOMPARE(panel->error->toolTip(), error->text());

        // 4. The block pins another server and the name of the chosen one does
        // not resolve: the block stays as it was and the service has no notice
        // for it. What to do is then said by the card of the VPN alone.
        window.showVpnError({});
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true},
            {"gatewayHost", "other.example.test"}, {"gatewayPinned", 2}}));
        emit rig.client->notification({{"event", "error"}, {"code", "gateway-unresolved-blocked"},
            {"message", unresolved + ". The kill switch still pins other.example.test."}});
        QTRY_COMPARE(error->text(), QString("Подключение не удалось: адрес VPN-сервера по его имени не найден. Проверьте сеть и DNS."));
        QCOMPARE(title->text(), QString("Сеть заблокирована"));
        QVERIFY(noticeCard->isHidden());
        QCOMPARE(claim(), QString());
        window.syncTrayPanel();
        QCOMPARE(panel->error->toolTip(), error->text());
        QVERIFY2(panel->error->text().contains("Проверьте сеть и DNS"), qPrintable(panel->error->text()));
        window.applyServiceStatus(statusWith(base, {}));
        QCOMPARE(claim(), QString());

        // The same texts arriving without a code (an older service, the answer to a command).
        for (const auto& text : {notEnabled, notActive, unresolved}) {
            window.showVpnError({});
            window.connectionError(text);
            QTRY_VERIFY(error->text().startsWith("Подключение не"));
            QCOMPARE(claim(), QString());
        }
        // The panel never says one thing twice, whatever put it into both cards.
        window.applyServiceStatus(statusWith(base, {{"error", notEnabled}, {"errorCode", "gateway-unresolved-not-enabled"},
            {"errorAction", "enable"}}));
        window.showVpnError(state->text());
        QCOMPARE(panel->error->toolTip(), state->text());
        window.showVpnError({});
        window.applyServiceStatus(statusWith(base, {}));

        // English: about the attempt as well, in the window's own words.
        Lang::setChoice("en");
        const auto back = qScopeGuard([] { Lang::setChoice("ru"); });
        for (const auto& code : {"gateway-unresolved-not-enabled", "requested-not-active", "gateway-unresolved-blocked"}) {
            const auto shown = MainWindow::attemptText(code);
            QVERIFY2(shown.startsWith("The connection "), code);
            QVERIFY2(!shown.contains("kill switch", Qt::CaseInsensitive), code);
            QVERIFY2(!shown.contains("block is", Qt::CaseInsensitive), code);
            QCOMPARE(MainWindow::vpnEventText(code, {}, {}), shown);
            QCOMPARE(MainWindow::serviceErrorText(shown), shown); // it passes through the card's own translation unchanged
        }
        QVERIFY(MainWindow::attemptText("gateway-unresolved-blocked").endsWith("Check the network and DNS."));
        QCOMPARE(MainWindow::attemptText("gateway-addresses-exhausted"), QString());
        QCOMPARE(MainWindow::attemptText({}), QString());
    }

    // The window of 1.3.2 was 440 px wide; this one is widened to 700 px where
    // it stood, and must not end up past the edge of the screen.
    void aNarrowWindowSavedByAnOlderVersionIsWidenedInsideItsScreen()
    {
        OcSettings settings;
        const QVariant before = settings.value("MainWindow/geometry");
        const auto restore = qScopeGuard([&] {
            if (before.isValid()) settings.setValue("MainWindow/geometry", before);
            else settings.remove("MainWindow/geometry");
            settings.sync();
        });
        const QRect area = QGuiApplication::primaryScreen()->availableGeometry();
        QVERIFY2(area.width() >= 700 && area.height() >= 480, "the test screen is too small for the window");
        const auto savedAt = [&](const QPoint& corner) {
            QMainWindow old;
            old.setGeometry(QRect(corner, QSize(440, 420)));
            settings.setValue("MainWindow/geometry", old.saveGeometry());
            settings.sync();
        };
        // In the lower right corner of the screen, fully on it.
        savedAt({area.right() - 450, area.bottom() - 430});
        {
            ServiceRig rig; QVERIFY(rig.start(true));
            auto& window = *rig.window;
            QVERIFY(window.width() >= 680);
            QVERIFY2(area.contains(window.frameGeometry()), qPrintable(QString("%1..%2 x %3..%4")
                .arg(window.frameGeometry().left()).arg(window.frameGeometry().right())
                .arg(window.frameGeometry().top()).arg(window.frameGeometry().bottom())));
            // The switch at the right of the content column is on the screen.
            auto toggle = window.findChild<QCheckBox*>("killSwitchCheckBox");
            QVERIFY(area.contains(QRect(toggle->mapToGlobal(QPoint(0, 0)), toggle->size())));
        }
        // With room to its right the window is widened where it stood.
        const QPoint corner(area.left() + 20, area.top() + 40);
        savedAt(corner);
        {
            ServiceRig rig; QVERIFY(rig.start(true));
            QVERIFY(rig.window->width() >= 680);
            QCOMPARE(rig.window->geometry().topLeft(), corner);
        }
    }

    // Firewall errors must not be shown in English in the Russian interface: every
    // message the service sources assign to an error has a Russian text.
    void everyFirewallMessageOfTheServiceHasARussianText()
    {
        QVERIFY(Lang::russian());
        const QString sources = QStringLiteral(OCGUI_SOURCE_DIR) + "/src/";
        const QRegularExpression assignment(
            "(?:[eE]rror|last_err)\\s*=\\s*(?:QStringLiteral\\(|QString\\(|QObject::tr\\()?\"((?:[^\"\\\\]|\\\\.)*)\"");
        int checked = 0;
        for (const auto& name : {"NetworkGuardMac.cpp", "MacDnsBootstrap.cpp", "MacBootGuard.cpp", "MacPfStates.cpp",
                 "NetworkGuardWin.cpp", "WindowsDnsBootstrap.cpp", "NetworkService.cpp", "vpninfo.cpp"}) {
            QFile file(sources + name);
            QVERIFY2(file.open(QIODevice::ReadOnly), qPrintable(file.fileName()));
            const auto text = QString::fromUtf8(file.readAll());
            auto match = assignment.globalMatch(text);
            while (match.hasNext()) {
                auto message = match.next().captured(1);
                if (message.size() < 8 || message == QLatin1String("Disconnected")) continue;
                message.replace("%1", "x").replace("%2", "y");
                // Messages about starting the service itself never reach the window.
                if (message.contains("service socket") || message.contains("service directory")
                    || message.contains("already running")) continue;
                QVERIFY2(MainWindow::serviceErrorText(message) != message, qPrintable(QString(name) + ": " + message));
                ++checked;
            }
        }
        QVERIFY2(checked > 80, qPrintable(QString::number(checked)));
        // A message with a detail keeps the detail.
        QVERIFY(MainWindow::serviceErrorText("PF rejected the kill switch rules: syntax error").endsWith("syntax error"));
        QVERIFY(MainWindow::serviceErrorText("Cannot write /var/run/x: No space left").contains("/var/run/x: No space left"));
    }

    void anErrorOfTheUsersOwnCommandStaysUntilTheUserActsAgain()
    {
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window; auto& service = rig.service;
        auto state = window.findChild<QLabel*>("killSwitchStatusLabel");
        auto toggle = window.findChild<QCheckBox*>("killSwitchCheckBox");
        // A service older than 1.3.3 dropped every firewall error at its next
        // check, so for such a service the window keeps the error of a command.
        const auto base = legacy(rig.calm());
        const auto clean = statusWith(base, {});
        window.m_autoReconnect = false; // this test walks through "connected" and back by hand
        window.findChild<QComboBox*>("serverList")->setCurrentIndex(-1);
        window.findChild<QComboBox*>("serverList")->setEditText("https://203.0.113.10");

        // The service reports the failed ON, and three seconds later a status without it.
        window.applyServiceStatus(statusWith(base, {{"error", "Another PF anchor runs before the kill switch"}, {"errorAction", "enable"}}));
        QVERIFY(state->text().startsWith("Блокировка выключена. Не удалось включить"));
        QVERIFY(state->text().contains("Правила PF другой программы"));
        const auto shown = state->text();
        QCOMPARE(state->property("role").toString(), QString("error"));
        for (int later = 0; later < 3; ++later) window.applyServiceStatus(clean);
        QCOMPARE(state->text(), shown);
        // The next firewall command replaces it.
        toggle->click();
        QTRY_VERIFY(service.m_desired);
        QVERIFY(rig.drain());
        service.m_desired = false;
        window.applyServiceStatus(clean);
        QVERIFY(state->text().startsWith("Выключено"));
        QCOMPARE(state->property("role").toString(), QString("muted"));

        // An error found by the periodic check goes when the check passes.
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}, {"verified", false},
            {"error", "PF protection could not be verified. Network protection is uncertain; reconnect or disable explicitly"}}));
        QVERIFY(state->text().startsWith("Состояние защиты не подтверждено"));
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}, {"tunnel", true}}));
        QVERIFY(state->text().startsWith("Включено"));
        window.applyServiceStatus(clean);

        // A failed ON is also answered by a successful connection.
        window.applyServiceStatus(statusWith(base, {{"error", "DNS lookup failed"}, {"errorAction", "enable"}}));
        window.applyServiceStatus(clean);
        QVERIFY(state->text().contains("DNS-запрос"));
        window.applyServiceStatus(statusWith(base, {}, {{"state", "connected"}, {"ip", "10.23.0.2"}}));
        QVERIFY(state->text().startsWith("Выключено"));
        window.applyServiceStatus(clean);
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));

        // The service refuses the command itself: that, too, stays through status messages.
        service.m_busy = false; // nothing is held here: the command is refused outright
        auto session = new ServiceVpnSession(&rig.guard, {}, &service);
        service.m_session = session; service.m_gateway = "https://203.0.113.99";
        const auto release = qScopeGuard([&] { service.m_session = nullptr; delete session; });
        toggle->click();
        QTRY_VERIFY(state->text().startsWith("Сначала отключите текущий VPN"));
        QVERIFY(!toggle->isChecked());
        // The regular poll of the status brings a clean one.
        QSignalSpy polls(rig.client, &NetworkClient::statusChanged);
        rig.client->poll();
        QTRY_VERIFY(!polls.isEmpty());
        QVERIFY(polls.last().first().toJsonObject().value("firewall").toObject().value("error").toString().isEmpty());
        QVERIFY(state->text().startsWith("Сначала отключите текущий VPN"));
        QCOMPARE(state->property("role").toString(), QString("error"));
    }

    void stepsAndTheAddressBeingTriedFollowWhatTheServiceReports()
    {
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window;
        auto steps = window.findChild<StepIndicator*>("stepIndicator");
        auto subtitle = window.findChild<QLabel*>("vpnPhaseLabel");
        auto button = window.findChild<PowerButton*>("connectionButton");
        auto strip = window.findChild<RouteStrip*>("routeStrip");
        QVERIFY(steps && subtitle && button && strip);
        QCOMPARE(steps->steps(), QStringList({"Шлюз", "Защищённый канал", "Вход", "Туннель"}));
        QVERIFY(steps->isHidden());
        const auto base = rig.calm();
        const auto connecting = [&](const QString& phase, QJsonObject extra = {}) {
            extra.insert("state", "connecting"); extra.insert("phase", phase); extra.insert("phaseElapsedMs", "4000");
            window.applyServiceStatus(statusWith(base, {}, extra));
        };
        connecting("preparing");
        QVERIFY(!steps->isHidden());
        QCOMPARE(steps->current(), 0);
        QCOMPARE(button->state(), PowerButton::State::Connecting);
        QCOMPARE(button->text(), QString("Отменить")); // pressing it now cancels
        QCOMPARE(button->accessibleName(), QString("Отменить"));
        QCOMPARE(strip->mode(), RouteStrip::Mode::Connecting);
        QCOMPARE(strip->progress(), 0.25);
        QVERIFY(!subtitle->text().contains("адрес"));
        QCOMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), QString("Подключение…"));

        connecting("login", {{"attempt", 2}, {"attempts", 3}});
        QCOMPARE(steps->current(), 1);
        QCOMPARE(strip->progress(), 0.5);
        QVERIFY(subtitle->text().contains("адрес 2 из 3"));
        QVERIFY(subtitle->text().contains("4 с"));
        // The event arrives before the next status does.
        emit rig.client->notification({{"event", "attempt"}, {"index", 3}, {"total", 3}});
        QVERIFY(subtitle->text().contains("адрес 3 из 3"));
        // One address only: nothing to count.
        connecting("login", {{"attempt", 1}, {"attempts", 1}});
        QVERIFY(!subtitle->text().contains("адрес"));

        connecting("credentials"); QCOMPARE(steps->current(), 2);
        connecting("authenticating"); QCOMPARE(steps->current(), 2);
        QVERIFY(subtitle->text().contains("авторизации"));
        connecting("tunnel"); QCOMPARE(steps->current(), 3);
        QCOMPARE(strip->progress(), 1.0);
        // A phase this version does not know leaves the steps where they were.
        connecting("something-new"); QCOMPARE(steps->current(), 3);
        QVERIFY(!steps->isHidden());
        QVERIFY(steps->accessibleName().contains("Туннель"));

        Lang::setChoice("en"); window.retranslateUi();
        QCOMPARE(steps->steps(), QStringList({"Gateway", "Secure channel", "Sign-in", "Tunnel"}));
        connecting("login", {{"attempt", 2}, {"attempts", 3}});
        QVERIFY(subtitle->text().contains("address 2 of 3"));
        Lang::setChoice("ru"); window.retranslateUi();

        // A service that reports no phase: no steps are invented.
        window.applyServiceStatus(statusWith(base, {}, {{"state", "connecting"}}));
        QVERIFY(steps->isHidden());
        // Disconnecting: the button is not a control for the moment, the steps are gone.
        window.applyServiceStatus(statusWith(base, {}, {{"state", "disconnecting"}, {"phase", "cancelling"}}));
        QCOMPARE(button->state(), PowerButton::State::Disconnecting);
        QVERIFY(steps->isHidden());
        window.applyServiceStatus(statusWith(base, {}));
        QCOMPARE(button->state(), PowerButton::State::Off);
        QCOMPARE(button->text(), QString("Подключиться"));
    }

    void nothingMovesInAHiddenWindowOrWithAnimationsOff()
    {
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        auto button = window.findChild<PowerButton*>("connectionButton");
        auto strip = window.findChild<RouteStrip*>("routeStrip");
        auto list = window.findChild<ServerListView*>("serverListView");
        auto steps = window.findChild<StepIndicator*>("stepIndicator");
        const auto base = rig.calm();
        const auto connecting = statusWith(base, {}, {{"state", "connecting"}, {"phase", "login"}});
        const auto connected = statusWith(base, {}, {{"state", "connected"}, {"ip", "10.23.0.2"}});
        QVERIFY(Motion::enabled());
        QVERIFY(QTest::qWaitForWindowExposed(&window));
        window.findChild<QComboBox*>("serverList")->setCurrentText("Example VPN");
        // The first answer of the service turned "unknown" into "off": a short
        // transition that ends by itself.
        QTRY_VERIFY(!button->animating());
        QVERIFY(!strip->animating()); QVERIFY(!list->animating());
        QVERIFY(!window.m_clock->isActive());

        // Connecting: the arc of the button and the dot of the server move.
        window.applyServiceStatus(connecting);
        QVERIFY(button->animating());
        QVERIFY(list->animating());
        QCOMPARE(list->activeDot(), ServerListView::Dot::Connecting);
        // Hidden to the tray: nothing runs.
        window.hideToTray();
        QVERIFY(!button->animating()); QVERIFY(!strip->animating()); QVERIFY(!list->animating());
        // A state that changes while hidden starts nothing either.
        window.applyServiceStatus(connected);
        QVERIFY(!button->animating()); QVERIFY(!strip->animating()); QVERIFY(!window.m_clock->isActive());
        window.showMainWindow();
        QCOMPARE(list->activeDot(), ServerListView::Dot::Connected);
        QVERIFY(strip->animating());           // the dots along the route
        QVERIFY(window.m_clock->isActive());   // the session clock
        QVERIFY(!list->animating());
        // The transition of the button ends by itself; nothing is left running on it.
        QTRY_VERIFY(!button->animating());
        // Minimised counts as hidden.
        window.showMinimized();
        QTRY_VERIFY(!strip->animating());
        QVERIFY(!window.m_clock->isActive());
        window.showMainWindow();
        QTRY_VERIFY(strip->animating());

        // The application left unused for long.
        window.m_idleLong = true; window.updateMotion();
        QVERIFY(!strip->animating());
        window.m_idleLong = false; window.updateMotion();
        QVERIFY(strip->animating());

        // Animations switched off in the settings: still, and still readable.
        Motion::setPreference(false); window.updateMotion();
        const auto restore = qScopeGuard([] { Motion::setPreference(true); Motion::overrideSystem(0); });
        QVERIFY(!strip->animating());
        window.applyServiceStatus(connecting);
        QVERIFY(!button->animating()); QVERIFY(!list->animating()); QVERIFY(!strip->animating());
        QCOMPARE(button->state(), PowerButton::State::Connecting);
        QVERIFY(!steps->isHidden()); QCOMPARE(steps->current(), 1);
        QCOMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), QString("Подключение…"));
        QVERIFY(!window.grab().toImage().isNull());
        // A click acts at once whatever the animations do.
        Motion::setPreference(true); window.updateMotion();
        QVERIFY(button->animating());
        // "Reduce motion" of the system does the same as the setting.
        Motion::overrideSystem(1); window.updateMotion();
        QVERIFY(!Motion::enabled());
        QVERIFY(!button->animating()); QVERIFY(!list->animating());
        Motion::overrideSystem(0); window.updateMotion();
        QVERIFY(button->animating());

        // The panel has its own button: it moves only while the panel is open.
        auto panel = window.m_trayPanel; QVERIFY(panel);
        QVERIFY(!panel->action->animating());
        QCOMPARE(panel->action->state(), PowerButton::State::Connecting);

        // The setting itself is in the application settings, on by default.
        bool found = false, checked = false;
        QTimer::singleShot(0, &window, [&] {
            auto settings = window.findChild<QDialog*>("preferencesDialog");
            if (auto box = settings ? settings->findChild<QCheckBox*>("animationsBox") : nullptr) {
                found = true; checked = box->isChecked();
                QVERIFY(box->accessibleName() == QString("Анимация"));
            }
            if (settings) settings->reject();
        });
        window.showPreferences();
        QVERIFY(found); QVERIFY(checked);
    }

    void thePowerButtonIsAnOrdinaryButtonForTheKeyboardAndForAssistiveTechnology()
    {
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window; auto& service = rig.service;
        auto button = window.findChild<PowerButton*>("connectionButton"); QVERIFY(button);
        QVERIFY(qobject_cast<QPushButton*>(button));
        rig.calm();
        window.findChild<QComboBox*>("serverList")->setCurrentText("Example VPN");
        QTRY_VERIFY(button->isEnabled());
        QCOMPARE(button->focusPolicy(), Qt::StrongFocus);
        QCOMPARE(button->text(), QString("Подключиться"));
        QCOMPARE(button->accessibleName(), button->text());
        QCOMPARE(button->toolTip(), button->text());
        QVERIFY(button->diameter() >= 120);
        // Only the disc is the button.
        QVERIFY(button->hitButton(button->rect().center()));
        QVERIFY(!button->hitButton(QPoint(1, 1)));

        // Return connects; the same key then cancels, without waiting for any animation.
        button->setFocus();
        QTest::keyClick(button, Qt::Key_Return);
        QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
        QCOMPARE(service.m_pendingProfile.value("gateway").toString(), QString("https://vpn.example.test"));
        QTRY_COMPARE(button->text(), QString("Отменить"));
        QTest::keyClick(button, Qt::Key_Space);
        QTRY_VERIFY(service.m_pendingProfile.isEmpty());
        QTRY_COMPARE(button->text(), QString("Подключиться"));
        QTest::keyClick(button, Qt::Key_Enter);
        QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
        QTRY_COMPARE(button->text(), QString("Отменить"));
        QTest::mouseClick(button, Qt::LeftButton, {}, button->rect().center());
        QTRY_VERIFY(service.m_pendingProfile.isEmpty());
        // A click in the corner of its square is not a click on the button.
        QTRY_COMPARE(button->text(), QString("Подключиться"));
        QTest::mouseClick(button, Qt::LeftButton, {}, QPoint(2, 2));
        QTest::qWait(50);
        QVERIFY(service.m_pendingProfile.isEmpty());
    }

    void theServerListShowsTheSavedServersAndOffersTheirActions()
    {
        OcSettings settings;
        QMap<QString, QVariant> original;
        for (const auto& key : settings.allKeys()) original.insert(key, settings.value(key));
        const auto restore = qScopeGuard([&] {
            settings.clear();
            for (auto it = original.cbegin(); it != original.cend(); ++it) settings.setValue(it.key(), it.value());
            settings.sync();
        });
        settings.setValue("server:Second VPN/server", "https://203.0.113.20");
        settings.setValue("server:Second VPN/protocol-name", "anyconnect");
        settings.sync();
        {
            ServiceRig rig; QVERIFY(rig.start(true));
            auto& window = *rig.window; auto& service = rig.service;
            auto list = window.findChild<ServerListView*>("serverListView");
            auto profiles = window.findChild<QComboBox*>("serverList");
            QVERIFY(list && profiles);
            rig.calm();
            // The old selector is no longer on screen; the list shows what it holds.
            QVERIFY(profiles->isHidden());
            QVERIFY(!window.findChild<QWidget*>("serverListControl"));
            QCOMPARE(list->model()->rowCount(), profiles->count());
            QVERIFY(profiles->count() >= 2);
            QCOMPARE(list->accessibleName(), QString("Серверы"));
            QVERIFY(window.findChild<QLabel*>("serversEmptyLabel")->isHidden());
            QVERIFY(window.findChild<QLineEdit*>("quickAddressEdit")->isHidden());
            const int first = profiles->findText("Example VPN"), second = profiles->findText("Second VPN");
            QVERIFY(first >= 0 && second >= 0);
            QCOMPARE(list->model()->index(second, 0).data(ServerListView::HostRole).toString(), QString("203.0.113.20"));
            QCOMPARE(list->model()->index(first, 0).data(ServerListView::HostRole).toString(), QString("vpn.example.test"));
            // The list and the selector choose together.
            profiles->setCurrentIndex(second);
            QCOMPARE(list->currentIndex().row(), second);
            list->setCurrentIndex(list->model()->index(first, 0));
            QCOMPARE(profiles->currentIndex(), first);
            // The keyboard moves through it.
            list->setFocus();
            profiles->setCurrentIndex(0);
            QTest::keyClick(list, Qt::Key_Down);
            QCOMPARE(profiles->currentIndex(), 1);

            // The menu of a row: what the old "⋯" button offered.
            std::unique_ptr<QMenu> menu(window.serverMenu(second));
            QStringList names;
            for (auto action : menu->actions()) if (!action->isSeparator()) names << action->objectName();
            QCOMPARE(names, QStringList({"serverMenuConnect", "serverMenuType", "serverMenuSettings", "serverMenuRemove",
                "actionNewProfile", "actionNewProfileAdvanced"}));
            for (auto action : menu->actions()) QVERIFY(action->isSeparator() || action->isEnabled());
            // On empty space only "add" makes sense.
            std::unique_ptr<QMenu> blank(window.serverMenu(-1));
            QCOMPARE(blank->actions().size(), 2);
            // "Server settings…" opens the settings of that row, which becomes the chosen one.
            QString edited;
            QTimer closeDialog;
            connect(&closeDialog, &QTimer::timeout, &window, [&] {
                if (auto dialog = window.findChild<ServerSettingsDialog*>()) {
                    edited = dialog->profileName(); closeDialog.stop(); dialog->reject();
                }
            });
            closeDialog.start(10);
            profiles->setCurrentIndex(first);
            menu->findChild<QAction*>("serverMenuSettings")->trigger();
            QCOMPARE(edited, QString("Second VPN"));
            QCOMPARE(profiles->currentIndex(), second);
            // "+ Add server" opens the same dialog as the menu bar.
            bool addOpened = false;
            QTimer closeAdd;
            connect(&closeAdd, &QTimer::timeout, &window, [&] {
                if (auto dialog = window.findChild<NewProfileDialog*>()) { addOpened = true; closeAdd.stop(); dialog->reject(); }
            });
            closeAdd.start(10);
            auto add = window.findChild<QPushButton*>("addServerButton"); QVERIFY(add);
            QCOMPARE(add->text(), QString("Добавить сервер"));
            add->click();
            QVERIFY(addOpened);
            QCOMPARE(window.findChild<QToolButton*>("settingsButton")->text(), QString("Настройки"));

            // A double click connects to that server.
            list->scrollTo(list->model()->index(first, 0));
            QTest::mouseDClick(list->viewport(), Qt::LeftButton, {}, list->visualRect(list->model()->index(first, 0)).center());
            QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
            QCOMPARE(service.m_pendingProfile.value("gateway").toString(), QString("https://vpn.example.test"));
            QCOMPARE(profiles->currentIndex(), first);
            QTRY_COMPARE(list->activeDot(), ServerListView::Dot::Connecting);
            QCOMPARE(list->activeRow(), first);
            // Under a session the choice is fixed, by the list and by the keyboard.
            QVERIFY(list->isLocked());
            list->setCurrentIndex(list->model()->index(second, 0));
            QCOMPARE(profiles->currentIndex(), first);
            QCOMPARE(list->currentIndex().row(), first);
            QTest::mouseDClick(list->viewport(), Qt::LeftButton, {}, list->visualRect(list->model()->index(second, 0)).center());
            QCOMPARE(profiles->currentIndex(), first);
            // Its menu now ends the session; other servers wait.
            std::unique_ptr<QMenu> running(window.serverMenu(first));
            QVERIFY(running->findChild<QAction*>("serverMenuDisconnect"));
            QVERIFY(!running->findChild<QAction*>("serverMenuConnect"));
            std::unique_ptr<QMenu> other(window.serverMenu(second));
            QVERIFY(!other->findChild<QAction*>("serverMenuConnect")->isEnabled());
            QVERIFY(!other->findChild<QAction*>("serverMenuSettings")->isEnabled());
            running->findChild<QAction*>("serverMenuDisconnect")->trigger();
            QTRY_VERIFY(service.m_pendingProfile.isEmpty());
            QTRY_COMPARE(list->activeDot(), ServerListView::Dot::Idle);
            QTRY_VERIFY(!list->isLocked());
            // Return on a row connects as a double click does.
            list->setFocus();
            list->setCurrentIndex(list->model()->index(second, 0));
            QTest::keyClick(list, Qt::Key_Return);
            QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
            QCOMPARE(service.m_pendingProfile.value("gateway").toString(), QString("https://203.0.113.20"));
            window.on_disconnectClicked();
            QTRY_VERIFY(service.m_pendingProfile.isEmpty());
            // The menu bar keeps every action.
            for (const auto& name : {"actionNewProfile", "actionNewProfileAdvanced", "actionEditSelectedProfile",
                     "actionRemoveSelectedProfile", "actionPreferences", "actionQuit", "actionDiagnostics"}) {
                auto action = window.findChild<QAction*>(name);
                QVERIFY2(action && !action->associatedObjects().isEmpty(), name);
            }
        }
        // No saved server at all: the pane on the right takes an address.
        settings.clear(); settings.setValue("Settings/language", "ru"); settings.sync();
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window;
        rig.calm();
        auto profiles = window.findChild<QComboBox*>("serverList");
        auto quick = window.findChild<QLineEdit*>("quickAddressEdit");
        auto button = window.findChild<QPushButton*>("connectionButton");
        QTRY_COMPARE(profiles->count(), 0);
        QTest::qWait(100);
        QVERIFY(!window.findChild<QLabel*>("serversEmptyLabel")->isHidden());
        QVERIFY(window.findChild<ServerListView*>("serverListView")->isHidden());
        QVERIFY(!quick->isHidden());
        QVERIFY(!button->isEnabled());
        QTest::keyClicks(quick, "vpn.example.test");
        QCOMPARE(profiles->currentText(), QString("vpn.example.test"));
        QTRY_VERIFY(button->isEnabled());
        // ...and what is typed into the selector (older habits, tests) shows there too.
        profiles->setEditText("other.example.test");
        QCOMPARE(quick->text(), QString("other.example.test"));
        quick->clear(); profiles->clearEditText();
        QTRY_VERIFY(!button->isEnabled());
    }

    void aLostServiceIsNamedAsSuchWithTheWayToRemoveABlock()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        auto service = std::make_unique<NetworkService>(&guard, getuid(), socket);
        QVERIFY(service->start(error)); service->m_monitor.stop();
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, true, {}, nullptr, client); window.show();
        QTRY_VERIFY(client->available());
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        auto title = window.findChild<QLabel*>("statusTitleLabel");
        auto notice = window.findChild<QLabel*>("noticeLabel");
        auto state = window.findChild<QLabel*>("killSwitchStatusLabel");
        auto button = window.findChild<PowerButton*>("connectionButton");
        QCOMPARE(title->text(), QString("Не подключено"));
        // The block was on when the service was last heard.
        auto armed = service->status(); auto firewall = armed.value("firewall").toObject();
        firewall.insert("armed", true); firewall.insert("requested", true); armed.insert("firewall", firewall);
        client->m_poll.stop();
        window.applyServiceStatus(armed);
        QCOMPARE(title->text(), QString("Сеть заблокирована"));

        service.reset();
        QTRY_COMPARE(title->text(), QString("Нет связи со службой"));
        QVERIFY(window.m_serviceLost);
        QCOMPARE(button->state(), PowerButton::State::Unknown);
        QCOMPARE(window.findChild<RouteStrip*>("routeStrip")->mode(), RouteStrip::Mode::Unknown);
        QVERIFY(window.findChild<QLabel*>("vpnPhaseLabel")->text().contains("неизвестно"));
        QVERIFY(state->text().contains("блокировка была включена"));
        QVERIFY(window.findChild<QCheckBox*>("killSwitchCheckBox")->isChecked()); // losing the service never means OFF
        // A reconnection within seconds needs no long explanation; a longer silence does.
        QVERIFY(window.findChild<QFrame*>("noticeCard")->isHidden());
        QVERIFY(window.m_serviceLostTimer->isActive());
        QVERIFY(QMetaObject::invokeMethod(window.m_serviceLostTimer, "timeout", Qt::DirectConnection));
        QVERIFY(!window.findChild<QFrame*>("noticeCard")->isHidden());
        QVERIFY(notice->text().contains("не получает ответа от своей системной службы"));
        QVERIFY(notice->text().contains("может действовать и сейчас"));
        // The command stands apart from the prose, in a fixed-width face, and one press copies it.
        auto command = window.findChild<QLabel*>("noticeCommandLabel");
        auto copy = window.findChild<QPushButton*>("noticeCopyButton");
        QVERIFY(command && copy);
        QVERIFY(!command->isHidden()); QVERIFY(!copy->isHidden());
        QVERIFY(!notice->text().contains("recover-killswitch"));
        QCOMPARE(command->text(), MainWindow::recoveryCommand());
        QVERIFY(command->text().contains("/Library/Application Support/OpenConnect-GUI-KillSwitch/recover-killswitch.sh"));
        QVERIFY(command->textInteractionFlags() & Qt::TextSelectableByMouse);
        QCOMPARE(command->font().family(), QFontDatabase::systemFont(QFontDatabase::FixedFont).family());
        QCOMPARE(copy->text(), QString("Скопировать команду"));
        QGuiApplication::clipboard()->clear();
        copy->click();
        QCOMPARE(QGuiApplication::clipboard()->text(), MainWindow::recoveryCommand());
        // Kept out by the choice of the administrator nothing is broken: not a
        // word about installing it again.
        emit client->unavailable("На этом компьютере программой управляют из другой учётной записи. Так настроил администратор.");
        QVERIFY2(notice->text().contains("из другой учётной записи") && !notice->text().contains("установите"), qPrintable(notice->text()));
        QVERIFY(command->isHidden() && copy->isHidden());
        emit client->unavailable("Системная служба недоступна. Установите обновление приложения.");
        QVERIFY(notice->text().contains("установите приложение заново") && !command->isHidden());
        // The switch works through the service; without it a click could only
        // fail, and nothing of that failure is left when the service is back.
        auto toggle = window.findChild<QCheckBox*>("killSwitchCheckBox");
        QVERIFY(!toggle->isEnabled());
        QVERIFY(window.findChild<QPushButton*>("killSwitchOffButton")->isHidden());
        window.requestKillSwitch(false);
        QVERIFY(window.m_requestError.isEmpty());
        window.syncTrayPanel();
        QCOMPARE(window.m_trayPanel->title->text(), title->text());
        QCOMPARE(window.m_trayPanel->action->state(), PowerButton::State::Unknown);

        // The service is back: what it says replaces the unknown.
        NetworkGuard replacementGuard(std::ref(pf), directory.filePath("state2.json")); replacementGuard.requestEnabled(false);
        NetworkService replacement(&replacementGuard, getuid(), socket);
        QVERIFY2(replacement.start(error), qPrintable(error)); replacement.m_monitor.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!window.m_serviceLost, 6000);
        QCOMPARE(title->text(), QString("Не подключено"));
        QVERIFY(window.findChild<QFrame*>("noticeCard")->isHidden());
        QVERIFY(state->text().startsWith("Выключено"));
        QCOMPARE(state->property("role").toString(), QString("muted"));
        QVERIFY(toggle->isEnabled());
        QCOMPARE(button->state(), PowerButton::State::Off);
    }

    void quittingWhileTheBlockIsOnSaysThatTheBlockStays()
    {
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        const auto base = rig.calm();
        auto quit = window.findChild<QAction*>("actionQuit");
        auto panel = window.m_trayPanel; QVERIFY(panel);
        window.syncTrayPanel();
        QCOMPARE(quit->text(), QString("&Выйти"));
        QVERIFY(panel->quitNote->isHidden());
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}}));
        QVERIFY(quit->text().contains("блокировка останется"));
        QCOMPARE(quit->menuRole(), QAction::QuitRole);
        QVERIFY(!panel->quitNote->isHidden());
        QVERIFY(panel->quitNote->text().contains("блокировка останется включённой"));
        // Also while the VPN is connected: the block outlives the application either way.
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}, {"tunnel", true}},
            {{"state", "connected"}, {"ip", "10.23.0.2"}}));
        QVERIFY(quit->text().contains("блокировка останется"));
        window.applyServiceStatus(statusWith(base, {}));
        QCOMPARE(quit->text(), QString("&Выйти"));
        QVERIFY(panel->quitNote->isHidden());
        Lang::setChoice("en"); window.retranslateUi();
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}}));
        QVERIFY(quit->text().contains("the block stays on"));
        Lang::setChoice("ru"); window.retranslateUi();
    }

    // ---- second pass of 1.3.3: what two reviews of the new window found ----

    // The 1.3.3 service keeps and retracts its firewall errors itself; the
    // window shows what it reports and does not bring back what was taken back.
    void aServiceThatKeepsItsOwnErrorsIsShownExactlyAsItReports()
    {
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window;
        auto state = window.findChild<QLabel*>("killSwitchStatusLabel");
        auto frame = window.findChild<QFrame*>("killSwitchStatusFrame");
        QVERIFY(state && frame);
        const auto base = modern(rig.calm());
        // ON succeeded, the read-back right after it timed out; the next check passed.
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}, {"verified", false},
            {"error", "pfctl timed out while reading the rules"}, {"errorAction", "enable"}, {"errorCode", ""}}));
        QVERIFY(state->text().startsWith("Состояние защиты не подтверждено"));
        QCOMPARE(state->property("role").toString(), QString("error"));
        QCOMPARE(frame->property("problem").toBool(), true);
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}, {"verified", true}}));
        QVERIFY2(state->text().startsWith("Включено"), qPrintable(state->text()));
        QCOMPARE(state->property("role").toString(), QString("muted"));
        QCOMPARE(frame->property("problem").toBool(), false);
        window.applyServiceStatus(statusWith(base, {}));

        // What the service keeps, stays; when the service drops it, it goes.
        const QJsonObject refused{{"error", "Kill switch was not enabled: the VPN gateway name could not be resolved. none answered"},
            {"errorCode", "gateway-unresolved-not-enabled"}, {"errorAction", "enable"}};
        for (int status = 0; status < 3; ++status) {
            window.applyServiceStatus(statusWith(base, refused));
            QVERIFY(state->text().startsWith("Блокировка не включена"));
        }
        window.applyServiceStatus(statusWith(base, {}));
        QVERIFY(state->text().startsWith("Выключено"));
        QCOMPARE(frame->property("problem").toBool(), false);
    }

    void beforeTheFirstAnswerOfTheServiceNothingIsClaimed()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        const auto socket = directory.filePath("control.sock");
        auto client = new NetworkClient(nullptr, socket, getuid()); // nobody listens there yet
        MainWindow window(nullptr, true, {}, nullptr, client);
        window.show();
        auto title = window.findChild<QLabel*>("statusTitleLabel");
        auto subtitle = window.findChild<QLabel*>("vpnPhaseLabel");
        auto button = window.findChild<PowerButton*>("connectionButton");
        auto strip = window.findChild<RouteStrip*>("routeStrip");
        // Neither "not connected" nor "unprotected": a block restored at boot may be in force.
        QCOMPARE(title->text(), QString("Связь со службой…"));
        QVERIFY(subtitle->text().contains("пока неизвестно"));
        QCOMPARE(button->state(), PowerButton::State::Unknown);
        QCOMPARE(strip->mode(), RouteStrip::Mode::Unknown);
        QCOMPARE(strip->vpnLabel(), QString("Состояние неизвестно"));
        QVERIFY(!strip->vpnLabel().contains("без защиты"));
        QVERIFY(window.findChild<QPushButton*>("killSwitchOffButton")->isHidden());
        window.syncTrayPanel();
        QCOMPARE(window.m_trayPanel->title->text(), title->text());
        // No service at all: said as such.
        QTRY_COMPARE(title->text(), QString("Нет связи со службой"));
        QVERIFY(window.m_trayIcon->toolTip().contains("Нет связи со службой"));
        QVERIFY(!window.findChild<QCheckBox*>("killSwitchCheckBox")->isEnabled());
        // The service appears: what it says replaces the unknown.
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        NetworkService service(&guard, getuid(), socket);
        QVERIFY2(service.start(error), qPrintable(error)); service.m_monitor.stop();
        QTRY_COMPARE_WITH_TIMEOUT(title->text(), QString("Не подключено"), 6000);
        QCOMPARE(strip->mode(), RouteStrip::Mode::Direct);
        QVERIFY(window.findChild<QCheckBox*>("killSwitchCheckBox")->isEnabled());
        QCOMPARE(window.m_trayIcon->toolTip(), QString("Не подключено"));
    }

    void aDoubleClickOnThePowerButtonIsOneCommand()
    {
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window; auto& service = rig.service;
        auto button = window.findChild<PowerButton*>("connectionButton");
        rig.calm();
        window.findChild<QComboBox*>("serverList")->setCurrentText("Example VPN");
        QTRY_VERIFY(button->isEnabled());
        // The service answers "connecting" within milliseconds; the second
        // press of the double click must not arrive as "cancel".
        // A widget gets a double click as press, release, double click, release.
        const QPointF centre(button->rect().center());
        const auto mouse = [&](QEvent::Type type, quint64 at) {
            QMouseEvent event(type, centre, button->mapToGlobal(centre), Qt::LeftButton,
                type == QEvent::MouseButtonRelease ? Qt::NoButton : Qt::LeftButton, Qt::NoModifier);
            event.setTimestamp(at);
            QApplication::sendEvent(button, &event);
        };
        mouse(QEvent::MouseButtonPress, 10000); mouse(QEvent::MouseButtonRelease, 10060);
        QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
        QTRY_COMPARE(button->text(), QString("Отменить"));
        mouse(QEvent::MouseButtonDblClick, 10250); mouse(QEvent::MouseButtonRelease, 10310);
        QTest::qWait(150);
        QVERIFY(!service.m_pendingProfile.isEmpty());
        QCOMPARE(button->text(), QString("Отменить"));
        QVERIFY(!window.m_userDisconnect);
        QVERIFY(!button->isDown());
        // A separate click still cancels at once.
        mouse(QEvent::MouseButtonPress, 20000); mouse(QEvent::MouseButtonRelease, 20060);
        QTRY_VERIFY(service.m_pendingProfile.isEmpty());
        QTRY_COMPARE(button->text(), QString("Подключиться"));
        // With a slow double-click speed set in the system a second click made
        // on purpose also arrives as a double click, seconds after the first.
        // Later than any real double click, it is a command: here Connect
        // again 450 ms after Cancel, then Cancel 2 s after that.
        mouse(QEvent::MouseButtonDblClick, 20450); mouse(QEvent::MouseButtonRelease, 20510);
        QTRY_VERIFY(!service.m_pendingProfile.isEmpty());
        QTRY_COMPARE(button->text(), QString("Отменить"));
        QVERIFY(!button->isDown());
        mouse(QEvent::MouseButtonDblClick, 22450); mouse(QEvent::MouseButtonRelease, 22510);
        QTRY_VERIFY(service.m_pendingProfile.isEmpty());
        QTRY_COMPARE(button->text(), QString("Подключиться"));
        // The small button of the panel is the same kind of button.
        auto panel = window.m_trayPanel->action;
        window.syncTrayPanel();
        QMouseEvent second(QEvent::MouseButtonDblClick, QPointF(panel->rect().center()),
            panel->mapToGlobal(QPointF(panel->rect().center())), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
        QApplication::sendEvent(panel, &second);
        QVERIFY(second.isAccepted()); QVERIFY(!panel->isDown());
    }

    void theWindowGrowsForItsContentAndKeepsTheHeightTheUserGaveIt()
    {
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window;
        auto scroll = window.findChild<QScrollArea*>("contentScroll");
        auto details = window.findChild<QToolButton*>("detailsToggle");
        QVERIFY(scroll && details);
        QCOMPARE(scroll->widget(), window.findChild<QWidget*>("contentPane"));
        QCOMPARE(scroll->horizontalScrollBarPolicy(), Qt::ScrollBarAlwaysOff);
        const auto base = modern(rig.calm());
        details->setChecked(false);
        const auto quiet = statusWith(base, {});
        const auto noticed = statusWith(base, {{"armed", true}, {"requested", true}, {"gatewayHost", "vpn.example.test"},
            {"gatewayPinned", 0}, {"notice", "gateway-unresolved"}});
        const auto settle = [] { QTest::qWait(60); };
        window.applyServiceStatus(quiet);
        window.resize(700, 460); settle();
        QCOMPARE(window.height(), 460);
        QCOMPARE(scroll->verticalScrollBar()->maximum(), 0); // everything fits

        // Content that needs more room gets it, and gives it back when it goes.
        window.applyServiceStatus(noticed);
        QTRY_VERIFY(window.height() > 460);
        settle();
        const int grown = window.height();
        QCOMPARE(scroll->verticalScrollBar()->maximum(), 0);
        window.applyServiceStatus(quiet);
        QTRY_COMPARE(window.height(), 460);
        // The details: open and closed once, and the window is as tall as before.
        details->setChecked(true);
        QTRY_VERIFY(window.height() >= 460);
        settle();
        details->setChecked(false);
        QTRY_COMPARE(window.height(), 460);

        // A height the user chooses while the window is grown is kept, then and afterwards.
        window.applyServiceStatus(noticed);
        QTRY_COMPARE(window.height(), grown);
        window.resize(700, grown + 90); settle();
        QCOMPARE(window.height(), grown + 90);
        window.applyServiceStatus(quiet); settle();
        QCOMPARE(window.height(), grown + 90);
        window.applyServiceStatus(noticed); settle();
        QCOMPARE(window.height(), grown + 90);

        // Made shorter than its content, the window scrolls and does not spring back...
        window.resize(700, 430); settle();
        QCOMPARE(window.height(), 430);
        QVERIFY(scroll->verticalScrollBar()->maximum() > 0);
        window.applyServiceStatus(noticed); settle();
        QCOMPARE(window.height(), 430);
        // ...until there is more to show than there was.
        window.showVpnError(QString("Не удалось установить VPN-соединение с сервером. ").repeated(6));
        QTRY_VERIFY(window.height() > 430);
        settle();

        // Never taller than the screen has room for: the rest scrolls.
        details->setChecked(true);
        window.showVpnError(QString("Не удалось установить VPN-соединение с сервером. ").repeated(40));
        settle(); settle();
        const int room = window.screen()->availableGeometry().height();
        QVERIFY2(window.height() <= room, qPrintable(QString::number(window.height())));
        QVERIFY(scroll->verticalScrollBar()->maximum() > 0);
        details->setChecked(false);
        window.showVpnError({});
    }

    // On Windows the application came up as nothing but an icon even when a
    // person opened it. The setting is about signing in to the computer only.
    void onlyTheStartAtSignInMayLeaveTheWindowClosed()
    {
        const auto forget = [] {
            OcSettings settings;
            settings.remove("Settings/iconOnlyAtSignIn"); settings.remove("Settings/startMinimized");
        };
        const auto store = [](const char* key, bool value) { OcSettings settings; settings.setValue(key, value); };
        const auto cleanUp = qScopeGuard(forget);
        const auto startsHidden = [](bool atSignIn, bool tray = true, bool iconOnly = false) {
            MainWindow window(nullptr, tray);
            return window.startsHidden(atSignIn, iconOnly);
        };

        store("Settings/iconOnlyAtSignIn", true);
        QVERIFY(startsHidden(true));
        QVERIFY(!startsHidden(false));       // opened by a person: always a window
        QVERIFY(!startsHidden(true, false)); // no icon to open it from
        store("Settings/iconOnlyAtSignIn", false);
        QVERIFY(!startsHidden(true)); QVERIFY(!startsHidden(false));
        // A silent update asks for the icon alone, whatever the setting says;
        // without an icon there is a window all the same.
        QVERIFY(startsHidden(false, true, true)); QVERIFY(!startsHidden(false, false, true));

        // The key of 1.4.1 and earlier. On macOS its value goes on for the
        // login item; it never keeps the window closed for a person any more.
        forget();
#ifdef Q_OS_MACOS
        QVERIFY(!startsHidden(true));
#else
        QVERIFY(startsHidden(true));
#endif
        // Every window stores the new key as it goes, so the old one counts once.
        forget(); store("Settings/startMinimized", true);
        QVERIFY(startsHidden(true)); QVERIFY(!startsHidden(false));

        // What the settings window says and saves is this very setting.
        forget(); store("Settings/iconOnlyAtSignIn", true);
        MainWindow window(nullptr, true);
        bool shown = false;
        QTimer::singleShot(0, &window, [&] {
            auto settings = window.findChild<QDialog*>("preferencesDialog");
            if (auto box = settings ? settings->findChild<QCheckBox*>("startHiddenBox") : nullptr) {
                shown = box->isChecked() && box->accessibleName() == QString("При входе в систему — только значок");
                box->setChecked(false);
            }
            if (settings) settings->accept();
        });
        window.showPreferences();
        QVERIFY(shown);
        QVERIFY(!window.startsHidden(true));
        window.writeSettings();
        OcSettings saved;
        QCOMPARE(saved.value("Settings/iconOnlyAtSignIn").toBool(), false);
    }

    // Started as the icon alone and closed again, the application stored the
    // place of a window that never existed: the top left corner of the screen.
    void thePlaceOfAWindowNobodySawIsNotStored()
    {
        const QString key = "MainWindow/geometry";
        const auto stored = [&key] { OcSettings settings; return settings.value(key).toByteArray(); };
        const auto before = stored();
        const auto restore = qScopeGuard([&] {
            OcSettings settings;
            if (before.isEmpty()) settings.remove(key); else settings.setValue(key, before);
        });
        { OcSettings settings; settings.remove(key); }
        { MainWindow hidden(nullptr, true); }
        QVERIFY(stored().isEmpty());
        {
            MainWindow shown(nullptr, true); shown.show();
            QVERIFY(QTest::qWaitForWindowExposed(&shown));
        }
        const auto place = stored();
        QVERIFY(!place.isEmpty());
        { MainWindow hidden(nullptr, true); }
        QCOMPARE(stored(), place);
    }

    void aWindowThatWasNeverShownIsNotSizedBeforeItsFirstShow()
    {
        QTemporaryDir directory; Firewall pf; QString error;
        NetworkGuard guard(std::ref(pf), directory.filePath("state.json")); guard.requestEnabled(false);
        const auto socket = directory.filePath("control.sock");
        NetworkService service(&guard, getuid(), socket);
        QVERIFY(service.start(error)); service.m_monitor.stop();
        auto client = new NetworkClient(nullptr, socket, getuid());
        MainWindow window(nullptr, true, {}, nullptr, client); // "start without a window": no show()
        QTRY_COMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        client->m_poll.stop();
        const int before = window.height();
        // A blocked state with its notice arrives while only the tray icon is there.
        window.applyServiceStatus(statusWith(modern(service.status()), {{"armed", true}, {"requested", true},
            {"gatewayHost", "vpn.example.test"}, {"gatewayPinned", 0}, {"notice", "gateway-unresolved"}}));
        QTest::qWait(80);
        QCOMPARE(window.height(), before); // not thousands of pixels for text wrapped at no width
        window.showMainWindow();
        QTest::qWait(80);
        const int room = window.screen()->availableGeometry().height();
        QVERIFY2(window.height() >= before && window.height() <= room, qPrintable(QString::number(window.height())));
        QVERIFY(!window.findChild<QFrame*>("noticeCard")->isHidden());
        QCOMPARE(window.findChild<QScrollArea*>("contentScroll")->verticalScrollBar()->maximum(), 0);
    }

    void theTrayPanelStaysOnTheScreenAndKeepsItsErrorsShort()
    {
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        const auto base = modern(rig.calm());
        auto panel = window.m_trayPanel; QVERIFY(panel);
        auto profiles = window.findChild<QComboBox*>("serverList");
        profiles->setCurrentIndex(profiles->findText("Example VPN"));
        // The layout of the panel is its own business, notch or no notch.
        QVERIFY(!panel->testAttribute(Qt::WA_ContentsMarginsRespectsSafeArea));
        const QRect area = QGuiApplication::primaryScreen()->availableGeometry();

        // Above a taskbar at the bottom of the screen the panel grows upwards.
        panel->showNear(QRect(area.right() - 80, area.bottom() - 12, 24, 12));
        QVERIFY(panel->isVisible());
        const QRect low = panel->geometry();
        QVERIFY(area.contains(low));
        window.askKillSwitchConfirmation("why");
        QVERIFY(!panel->confirm->isHidden());
        QVERIFY(panel->height() > low.height());
        QCOMPARE(panel->geometry().bottom(), low.bottom());
        QVERIFY2(area.contains(panel->geometry()), "the panel ran off the screen");
        window.closeKillSwitchConfirmation();
        QCOMPARE(panel->geometry().bottom(), low.bottom());
        panel->hide();
        // Under a menu bar at the top it grows downwards, from where it was put.
        panel->showNear(QRect(area.left() + 200, area.top(), 24, 12));
        const QRect high = panel->geometry();
        window.askKillSwitchConfirmation("why");
        QCOMPARE(panel->geometry().top(), high.top());
        QVERIFY(panel->height() > high.height());
        window.closeKillSwitchConfirmation();
        panel->hide();

        // An error is a card here as well, and a long one is cut to a few lines.
        const QString longError = QString("Сервер VPN не ответил на этапе соединения. Проверьте адрес сервера. ").repeated(12);
        window.showVpnError(longError);
        window.syncTrayPanel();
        QVERIFY(!panel->errorCard->isHidden());
        QVERIFY(panel->error->text().size() < longError.size() / 2);
        QVERIFY(panel->error->text().endsWith(QChar(0x2026)));
        QCOMPARE(panel->error->toolTip(), longError);
        const QFont font = panel->error->font();
        QCOMPARE(TrayPanel::clamped("Коротко.", font, 260, 4), QString("Коротко."));
        // The last line that fits does not run on into the next message.
        QCOMPARE(TrayPanel::clamped("Раз.\nДва\nТри\nстрока без точки\nКоманда pfctl не ответила", font, 260, 4),
            QString("Раз.\nДва\nТри\nстрока без точки") + QChar(0x2026));
        QCOMPARE(TrayPanel::clamped("Раз.\nДва\nТри\nЧетыре.\nПять.", font, 260, 4), QString("Раз.\nДва\nТри\nЧетыре") + QChar(0x2026));
        QCOMPARE(TrayPanel::clamped("Раз.\nДва\nТри\nЧетыре", font, 260, 4), QString("Раз.\nДва\nТри\nЧетыре"));
        window.showVpnError({});
        window.syncTrayPanel();
        QVERIFY(panel->errorCard->isHidden());
        // An error of the kill switch comes to the same card, not to the small print.
        window.applyServiceStatus(statusWith(base, {{"error", "Another PF anchor runs before the kill switch"},
            {"errorAction", "enable"}}));
        window.syncTrayPanel();
        QVERIFY(!panel->errorCard->isHidden());
        QVERIFY(panel->error->text().contains("Правила PF другой программы"));
        QVERIFY(panel->details->isHidden());
        window.applyServiceStatus(statusWith(base, {}));
        window.syncTrayPanel();
        QVERIFY(panel->errorCard->isHidden());
        QVERIFY(!panel->details->isHidden());

        // Under a session the server cannot be changed: the selector steps
        // aside (a disabled one was unreadable) and the name is in the subtitle.
        QVERIFY(!panel->servers->isHidden());
        window.m_autoReconnect = false;
        window.applyServiceStatus(statusWith(base, {}, {{"state", "connected"}, {"ip", "10.23.0.2"}}));
        window.syncTrayPanel();
        QVERIFY(panel->servers->isHidden());
        QVERIFY(panel->subtitle->text().startsWith("Example VPN"));
        window.applyServiceStatus(statusWith(base, {}));
        window.syncTrayPanel();
        QVERIFY(!panel->servers->isHidden());
        // A long name gives way in the panel; the address after it stays.
        const QString longName = "Центральный офис с очень длинным названием, резервный канал связи";
        profiles->setItemText(profiles->currentIndex(), longName);
        window.findChild<QLabel*>("vpnPhaseLabel")->setText(longName + " · 10.23.0.2 · 00:07");
        const QString shown = window.panelSubtitle();
        QVERIFY(shown.size() < longName.size());
        QVERIFY(shown.contains(QChar(0x2026)));
        QVERIFY(shown.endsWith("10.23.0.2 · 00:07"));
        profiles->setItemText(profiles->currentIndex(), "Example VPN");
    }

    void quittingWhileTheBlockIsOnAsksOnceAndSaysThatTheNetworkStaysClosed()
    {
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        const auto base = modern(rig.calm());
        // The block is off: Quit quits, nothing is asked.
        QVERIFY(window.confirmQuitWhileBlocked());
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}}));
        // Answers the question the way the user would; reports what it said.
        const auto answer = [&](const char* buttonName, QString& text) {
            QTimer::singleShot(0, &window, [&text, buttonName] {
                for (auto widget : QApplication::topLevelWidgets()) {
                    auto box = qobject_cast<QMessageBox*>(widget);
                    if (!box || box->objectName() != "quitWhileBlockedBox") continue;
                    text = box->text() + '\n' + box->informativeText();
                    box->findChild<QAbstractButton*>(buttonName)->click();
                }
            });
        };
        // The Quit command of the menu (Cmd+Q, the tray menu and the panel use the same action).
        QString said;
        answer("quitWhileBlockedCancel", said);
        window.findChild<QAction*>("actionQuit")->trigger();
        QVERIFY(said.contains("блокировка останется включённой"));
        QVERIFY(said.contains("сеть останется закрытой"));
        QVERIFY(said.contains("Снять блокировку") || said.contains("снимите блокировку"));
        QVERIFY(!window.m_quitRequested); // "Cancel": the application stays
        said.clear();
        answer("quitWhileBlockedQuit", said);
        QVERIFY(window.confirmQuitWhileBlocked());
        QVERIFY(!said.isEmpty());
        // Without the service nobody knows about the block; quitting is not held up by a question.
        window.m_serviceLost = true;
        QVERIFY(window.confirmQuitWhileBlocked());
        window.m_serviceLost = false;
    }

    void theChosenServerIsInViewAndTheListIsUsableFromTheKeyboardOfAMac()
    {
        OcSettings settings;
        QMap<QString, QVariant> original;
        for (const auto& key : settings.allKeys()) original.insert(key, settings.value(key));
        const auto restore = qScopeGuard([&] {
            settings.clear();
            for (auto it = original.cbegin(); it != original.cend(); ++it) settings.setValue(it.key(), it.value());
            settings.sync();
        });
        for (int number = 10; number < 40; ++number) {
            settings.setValue(QString("server:Server %1/server").arg(number), QString("https://203.0.113.%1").arg(number));
            settings.setValue(QString("server:Server %1/protocol-name").arg(number), "anyconnect");
        }
        settings.sync();
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window;
        const auto base = modern(rig.calm());
        auto list = window.findChild<ServerListView*>("serverListView");
        auto profiles = window.findChild<QComboBox*>("serverList");
        QVERIFY(profiles->count() > 30);
        QVERIFY(QTest::qWaitForWindowExposed(&window));
        // Chosen from code (a saved choice, the selector of the tray panel): the row comes into view.
        const auto inView = [&](int row) {
            return list->viewport()->rect().contains(list->visualRect(list->model()->index(row, 0)));
        };
        profiles->setCurrentIndex(profiles->count() - 2);
        QCOMPARE(list->currentIndex().row(), profiles->count() - 2);
        QVERIFY(inView(profiles->count() - 2));
        profiles->setCurrentIndex(0);
        QVERIFY(inView(0));

        // Control+Return opens the actions of the row: a Mac keyboard has no menu key.
        list->setFocus();
        QSignalSpy menus(list, &ServerListView::menuRequested);
        QSignalSpy activations(list, &ServerListView::serverActivated);
        QTest::keyClick(list, Qt::Key_Return, Qt::ControlModifier);
        QCOMPARE(menus.count(), 1); QCOMPARE(activations.count(), 0);
        QTRY_VERIFY(window.findChild<QMenu*>("serverMenu"));
        window.findChild<QMenu*>("serverMenu")->close();
        QTest::keyClick(list, Qt::Key_Return, Qt::MetaModifier);
        QCOMPARE(menus.count(), 2); QCOMPARE(activations.count(), 0);
        QTRY_VERIFY(window.findChild<QMenu*>("serverMenu"));
        for (auto menu : window.findChildren<QMenu*>("serverMenu")) menu->close();

        // What a row shows with its dot is also said in words.
        window.m_autoReconnect = false;
        window.applyServiceStatus(statusWith(base, {}, {{"state", "connecting"}, {"phase", "login"}}));
        QCOMPARE(profiles->itemData(0, Qt::AccessibleDescriptionRole).toString(), QString("подключается"));
        QVERIFY(profiles->itemData(1, Qt::AccessibleDescriptionRole).toString().isEmpty());
        window.applyServiceStatus(statusWith(base, {}, {{"state", "connected"}, {"ip", "10.23.0.2"}}));
        QCOMPARE(profiles->itemData(0, Qt::AccessibleDescriptionRole).toString(), QString("подключён"));
        window.applyServiceStatus(statusWith(base, {}));
        QVERIFY(profiles->itemData(0, Qt::AccessibleDescriptionRole).toString().isEmpty());
        // Saying it does not disturb an address being typed into the selector.
        profiles->setEditText("typed.example.test");
        window.applyServiceStatus(statusWith(base, {}, {{"state", "connecting"}, {"phase", "login"}}));
        QCOMPARE(profiles->currentText(), QString("typed.example.test"));
        window.applyServiceStatus(statusWith(base, {}));
    }

    void connectionDetailsShowOnlyTheRowsThatHaveSomethingToSay()
    {
        ServiceRig rig; QVERIFY(rig.start(true));
        auto& window = *rig.window;
        const auto base = modern(rig.calm());
        auto toggle = window.findChild<QToolButton*>("detailsToggle");
        auto none = window.findChild<QLabel*>("detailsEmptyLabel");
        QVERIFY(toggle && none);
        toggle->setChecked(true);
        // The mark of the line is a drawn one of the same size open and closed.
        QVERIFY(!toggle->icon().isNull());
        QCOMPARE(toggle->iconSize(), QSize(12, 12));
        QCOMPARE(toggle->arrowType(), Qt::NoArrow);
        // Not connected: one line saying so instead of eight captions with nothing beside them.
        QVERIFY(!none->isHidden());
        QCOMPARE(none->text(), QString("Нет активного соединения."));
        for (const auto& name : {"ipV4LabelText", "ipV6LabelText", "dnsLabelText", "cipherCSTPLabelText",
                 "cipherDTLSLabelText", "downloadLabelText", "uploadLaberText", "assignedLabelText"})
            QVERIFY2(window.findChild<QLabel*>(name)->isHidden(), name);
        // Connected over IPv4 only: the IPv6 row has nothing to show and stays away.
        window.m_autoReconnect = false;
        window.applyServiceStatus(statusWith(base, {}, {{"state", "connected"}, {"ip", "10.23.0.2"}, {"dns", "10.23.0.1"},
            {"cstp", "TLS 1.3"}, {"server", QJsonObject{{"mtu", 1406}}}}));
        QVERIFY(none->isHidden());
        QVERIFY(!window.findChild<QLabel*>("ipV4LabelText")->isHidden());
        QCOMPARE(window.findChild<QLabel*>("ipV4Label")->text(), QString("10.23.0.2"));
        QVERIFY(!window.findChild<QLabel*>("dnsLabelText")->isHidden());
        QVERIFY(!window.findChild<QLabel*>("assignedLabelText")->isHidden());
        QVERIFY(window.findChild<QLabel*>("ipV6LabelText")->isHidden());
        QVERIFY(window.findChild<QLabel*>("ipV6Label")->isHidden());
        QVERIFY(window.findChild<QLabel*>("downloadLabelText")->isHidden());
        window.statsChanged("1 KB", "2 KB", "DTLS 1.2");
        QVERIFY(!window.findChild<QLabel*>("downloadLabelText")->isHidden());
        QVERIFY(!window.findChild<QLabel*>("cipherDTLSLabelText")->isHidden());
        window.applyServiceStatus(statusWith(base, {}));
        QVERIFY(!none->isHidden());
        QVERIFY(window.findChild<QLabel*>("ipV4LabelText")->isHidden());
        toggle->setChecked(false);
    }

    // Secondary text and coloured captions must stay readable on a white pane.
    void secondaryAndColouredTextKeepsEnoughContrastInLightAppearance()
    {
        const auto luminance = [](const QColor& colour) {
            const auto channel = [](qreal value) {
                return value <= 0.03928 ? value / 12.92 : std::pow((value + 0.055) / 1.055, 2.4);
            };
            return 0.2126 * channel(colour.redF()) + 0.7152 * channel(colour.greenF()) + 0.0722 * channel(colour.blueF());
        };
        const auto contrast = [&](const QColor& text, const QColor& ground) {
            const qreal one = luminance(text), other = luminance(ground);
            return (qMax(one, other) + 0.05) / (qMin(one, other) + 0.05);
        };
        const QColor white("#ffffff"), black("#1e1e1e");
        for (const auto& colour : {Appearance::secondaryText(false), Appearance::amberText(false),
                 Appearance::greenText(false), Appearance::redText(false)})
            QVERIFY2(contrast(colour, white) >= 4.5, qPrintable(colour.name()));
        for (const auto& colour : {Appearance::secondaryText(true), Appearance::amberText(true),
                 Appearance::greenText(true), Appearance::redText(true)})
            QVERIFY2(contrast(colour, black) >= 4.5, qPrintable(colour.name()));
        // The idle dot of a server on the sidebar, and the sidebar apart from a dark pane.
        QVERIFY(contrast(Appearance::sidebarIdle(), Appearance::sidebarBackground(false)) >= 3.0);
        QVERIFY(Appearance::sidebarBackground(true) != Appearance::sidebarBackground(false));
        QVERIFY(luminance(Appearance::sidebarBackground(true)) < luminance(black));
        // The stylesheet uses them, not the placeholder colour of the system.
        const QString sheet = Appearance::styleSheet(false);
        QVERIFY(!sheet.contains("placeholder-text"));
        QVERIFY(sheet.contains(Appearance::secondaryText(false).name()));
        QVERIFY(sheet.contains(Appearance::redText(false).name()));
        QVERIFY(Appearance::styleSheet(true).contains(Appearance::sidebarBackground(true).name()));
    }

    void everyStateOfTheWindowHasAPreviewDrawnFromTheSameCodeAsTheRealOne()
    {
        qApp->setProperty("previewMode", true);
        const auto leave = qScopeGuard([] { qApp->setProperty("previewMode", false); Motion::thaw(); });
        {
            OcSettings preview; // the preview keeps its own settings, apart from the real ones
            QVERIFY(preview.fileName().startsWith(settingsDirectory.path() + '/'));
            QVERIFY(preview.fileName().contains("Preview"));
            preview.setValue("Settings/language", "ru");
        }
        Motion::freeze(0.4);
        QVERIFY(Motion::frozen()); QVERIFY(!Motion::enabled());
        const QHash<QString, QString> titles{{"off", "Не подключено"}, {"main", "Не подключено"},
            {"connecting", "Подключение…"}, {"connected", "Подключено"}, {"details", "Подключено"},
            {"blocked", "Сеть заблокирована"}, {"blocked-no-gateway", "Сеть заблокирована"},
            {"blocked-unresolved", "Сеть заблокирована"}, {"error", "Не подключено"},
            {"error-killswitch", "Не подключено"}, {"unreachable", "Нет связи со службой"},
            {"confirm", "Не подключено"}, {"empty", "Не подключено"}, {"panel", "Подключено"},
            {"panel-off", "Не подключено"}, {"panel-connecting", "Подключение…"},
            {"panel-blocked", "Сеть заблокирована"}, {"panel-confirm", "Не подключено"},
            {"disconnecting", "Отключение…"}, {"blocked-connecting", "Подключение…"},
            {"blocked-details", "Сеть заблокирована"}, {"starting", "Связь со службой…"},
            {"panel-error", "Не подключено"}, {"panel-unreachable", "Нет связи со службой"},
            {"connected-ikev2", "Подключено"}, {"connected-instead", "Подключено"}, {"reconnecting", "Переподключение…"},
            {"error-ikev2", "Не подключено"}, {"type-menu", "Не подключено"},
            {"other-account", "Подключено"}, {"panel-other-account", "Подключено"}};
        for (const auto& view : MainWindow::previewViews()) {
            // Windows of their own, not states of the main one: see thePasswordViewsOfThePreview...
            if (view == "server" || view == "preferences" || view == "diagnostics" || view == "report"
                || view == "server-password" || view.startsWith("password")) continue;
            QVERIFY2(titles.contains(view), qPrintable(view));
            MainWindow window(nullptr, true);
            window.show();
            QWidget* target = window.previewView(view, 2);
            QVERIFY2(target, qPrintable(view));
            QCOMPARE(target == window.m_trayPanel, view.startsWith("panel"));
            QCOMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), titles.value(view));
            QVERIFY2(!target->grab().toImage().isNull(), qPrintable(view));
            // A frozen frame: nothing is running that could make two pictures differ.
            QVERIFY(!window.findChild<PowerButton*>("connectionButton")->animating());
            QVERIFY(!window.findChild<RouteStrip*>("routeStrip")->animating());
            QVERIFY(!window.findChild<ServerListView*>("serverListView")->animating());
            if (view == "confirm") QVERIFY(!window.findChild<QFrame*>("confirmCard")->isHidden());
            if (view == "error") QVERIFY(!window.findChild<QFrame*>("errorCard")->isHidden());
            if (view == "panel-error") QVERIFY(!window.m_trayPanel->errorCard->isHidden());
            if (view == "unreachable") QVERIFY(!window.findChild<QLabel*>("noticeCommandLabel")->isHidden());
            if (view.startsWith("blocked")) QVERIFY(!window.findChild<QPushButton*>("killSwitchOffButton")->isHidden());
            if (view == "connecting") QVERIFY(window.findChild<QLabel*>("vpnPhaseLabel")->text().contains("адрес 2 из 3"));
            // The window makes itself tall enough for what the state shows. A
            // scroll bar that takes room (a mouse, or "always show scroll
            // bars") narrows the text while it is there, and a line may wrap
            // once more because of it: the window must not be left with that bar.
            if (target == &window) {
                auto scroll = window.findChild<QScrollArea*>("contentScroll");
                QTest::qWait(40);
                if (window.height() < window.screen()->availableGeometry().height() - 60)
                    QVERIFY2(scroll->verticalScrollBar()->maximum() == 0 && scroll->viewport()->width() == scroll->width(),
                        qPrintable(QString("%1: the window is %2 high and still scrolls by %3")
                            .arg(view).arg(window.height()).arg(scroll->verticalScrollBar()->maximum())));
            }
        }
    }

    // ---- 1.4: the icon next to the clock, the panel, the user name and the password ----

    void aClickOnTheIconOpensThePanelAtOnceAndADoubleClickOpensTheWindow()
    {
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        auto panel = window.m_trayPanel; QVERIFY(panel);
        const auto rest = [&] {
            panel->hide(); panel->hiddenAt = 0;
            window.m_trayClickAt = window.m_trayDoubleClickAt = 0;
            window.hide();
        };

        // One click: the panel, in the same call - nothing waits to see whether a second click follows.
        rest();
        window.iconActivated(QSystemTrayIcon::Trigger);
        QVERIFY(panel->isVisible());
        QVERIFY(!window.isVisible());
        // Windows reports a double click as that click followed by a double click.
        window.iconActivated(QSystemTrayIcon::DoubleClick);
        QVERIFY(window.isVisible());
        QVERIFY(!window.isMinimized());
        QVERIFY(!panel->isVisible());
        // A release reported after the double click does not bring the panel back over the window.
        panel->hiddenAt = 0;
        window.iconActivated(QSystemTrayIcon::Trigger);
        QVERIFY(!panel->isVisible());
        QVERIFY(window.isVisible());

        // The open panel may take the second click for itself; then two clicks arrive. Same end.
        rest();
        window.iconActivated(QSystemTrayIcon::Trigger);
        QVERIFY(panel->isVisible());
        panel->hide(); // the click outside the panel closes it, and then it is reported
        window.iconActivated(QSystemTrayIcon::Trigger);
        QVERIFY(window.isVisible());
        QVERIFY(!panel->isVisible());

        // A double click on its own (no click reported before it) opens the window too.
        rest();
        window.iconActivated(QSystemTrayIcon::DoubleClick);
        QVERIFY(window.isVisible());
        QVERIFY(!panel->isVisible());

        // Two unhurried clicks open the panel and close it; the window stays away.
        rest();
        window.iconActivated(QSystemTrayIcon::Trigger);
        QVERIFY(panel->isVisible());
        window.m_trayClickAt -= 2 * QApplication::doubleClickInterval();
        window.iconActivated(QSystemTrayIcon::Trigger);
        QVERIFY(!panel->isVisible());
        QVERIFY(!window.isVisible());
        // ...and the click that closed it by clicking outside does not open it again.
        window.m_trayClickAt -= 2 * QApplication::doubleClickInterval();
        window.iconActivated(QSystemTrayIcon::Trigger);
        QVERIFY(!panel->isVisible());

        // The right click keeps its menu: it neither opens the panel nor the window.
        rest();
        window.iconActivated(QSystemTrayIcon::Unknown);
        QVERIFY(!panel->isVisible());
        QVERIFY(!window.isVisible());
#ifndef Q_OS_MACOS
        QCOMPARE(window.m_trayIcon->contextMenu(), window.m_trayIconMenu);
#endif
        window.show();
    }

    void openTheWindowIsTheFirstAndTheDefaultButtonOfThePanel()
    {
        ServiceRig rig; QVERIFY(rig.start(true, true));
        auto& window = *rig.window;
        const auto base = modern(rig.calm());
        auto panel = window.m_trayPanel; QVERIFY(panel);
        auto open = panel->openWindow;
        QCOMPARE(open->objectName(), QString("panelOpenWindow"));
        QCOMPARE(open->text(), QString("Открыть окно"));
        // An ordinary push button of the system: not a flat caption, and not
        // one of the buttons the style sheet of the application draws.
        QVERIFY(!open->isFlat());
        QVERIFY(open->isDefault());
        QVERIFY(open->autoDefault());
        QVERIFY(!open->property("primary").toBool());
        QVERIFY(open->property("role").isNull());
        QVERIFY(open->focusPolicy() & Qt::TabFocus);

        const QRect area = QGuiApplication::primaryScreen()->availableGeometry();
        panel->showNear(QRect(area.left() + 200, area.top(), 24, 12));
        QVERIFY(panel->isVisible());
        // Where the eye lands first: above everything else in the panel, full width.
        for (QWidget* other : {static_cast<QWidget*>(panel->action), static_cast<QWidget*>(panel->title),
                 static_cast<QWidget*>(panel->servers), static_cast<QWidget*>(panel->killSwitch),
                 static_cast<QWidget*>(panel->quit)})
            QVERIFY2(open->geometry().bottom() < other->mapTo(open->parentWidget(), QPoint(0, 0)).y(),
                qPrintable(other->objectName()));
        QVERIFY(open->width() > panel->width() * 3 / 4);
        // Its caption fits, in both languages.
        for (const auto& caption : {QString("Открыть окно"), QString("Open the window")})
            QVERIFY(open->fontMetrics().horizontalAdvance(caption) + 16 < open->width());
        // The keyboard starts on it: Return or the space bar opens the window.
        QCOMPARE(panel->focusWidget(), open);
        window.hide();
        QTest::keyClick(open, Qt::Key_Return);
        QVERIFY(window.isVisible());
        QVERIFY(!panel->isVisible());
        window.hide();
        panel->hiddenAt = 0;
        panel->showNear(QRect(area.left() + 200, area.top(), 24, 12));
        QTest::keyClick(open, Qt::Key_Space);
        QVERIFY(window.isVisible());
        QVERIFY(!panel->isVisible());
        // Return on the panel itself presses its default button; Escape only closes the panel.
        window.hide();
        panel->showNear(QRect(area.left() + 200, area.top(), 24, 12));
        QTest::keyClick(panel, Qt::Key_Escape);
        QVERIFY(!panel->isVisible());
        QVERIFY(!window.isVisible());
        panel->showNear(QRect(area.left() + 200, area.top(), 24, 12));
        QTest::keyClick(panel, Qt::Key_Return);
        QVERIFY(window.isVisible());
        // On another push button Return presses that button, not the default one.
        window.hide();
        panel->hiddenAt = 0;
        panel->showNear(QRect(area.left() + 200, area.top(), 24, 12));
        window.askKillSwitchConfirmation("why");
        QVERIFY(!panel->confirm->isHidden());
        panel->confirmCancel->setFocus();
        QTest::keyClick(panel->confirmCancel, Qt::Key_Return);
        QVERIFY(panel->confirm->isHidden());
        QVERIFY(!window.isVisible());
        QVERIFY(panel->isVisible());
        // ...and on the switch it changes nothing by itself: the default button it is.
        panel->killSwitch->setFocus();
        const bool armed = panel->killSwitch->isChecked();
        QTest::keyClick(panel->killSwitch, Qt::Key_Return);
        QCOMPARE(panel->killSwitch->isChecked(), armed);
        QVERIFY(window.isVisible());

        // The panel keeps everything else it had, in every state.
        window.applyServiceStatus(statusWith(base, {{"armed", true}, {"requested", true}}));
        window.syncTrayPanel();
        QVERIFY(!panel->blockOff->isHidden());
        QVERIFY(!panel->quitNote->isHidden());
        QVERIFY(!panel->killSwitch->isHidden());
        QVERIFY(!panel->quit->isHidden());
        QVERIFY(!open->isHidden());
        panel->hide();
    }

    void thePasswordQuestionOffersToRememberOnlyWhenItMay()
    {
        SignInRig rig;
        rig.addServer("Remember A", "https://vpn-a.example.test", "ivanov");
        rig.addServer("Remember B", "https://vpn-b.example.test"); // no user name yet
        QVERIFY(rig.begin());
        auto& window = *rig.window;

        // A saved server, its user name known, a store on this computer: the
        // offer is there, not ticked, with its one line of explanation.
        QVERIFY(rig.connectTo("Remember A"));
        auto question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        auto prompt = rig.secretPrompt();
        QCOMPARE(prompt->windowModality(), Qt::NonModal);
        QCOMPARE(prompt->windowTitle(), QString("Пароль VPN"));
        QCOMPARE(prompt->label->text(), QString("Password:"));
        QCOMPARE(prompt->label->textFormat(), Qt::PlainText); // what the server wrote is never markup
        QCOMPARE(prompt->edit->echoMode(), QLineEdit::Password);
        QVERIFY(prompt->remember);
        QCOMPARE(prompt->remember->text(), QString("Запомнить пароль"));
        QVERIFY(!prompt->remember->isChecked());
        QVERIFY(prompt->hint->text().contains("связке ключей") || prompt->hint->text().contains("хранилище")
            || prompt->hint->text().contains("диспетчере"));
        QVERIFY(prompt->hint->text().contains("проверка для тестов"));
        QVERIFY(!prompt->noteLabel);
        // The switch of the block stays in reach under the question, as before.
        QVERIFY(window.findChild<QCheckBox*>("killSwitchCheckBox")->isEnabled());
        // A second secret of the same Connect is a one-time code or a retry: no offer.
        QVERIFY(rig.typeSecret("Zx81-first"));
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, QString("Zx81-first")));
        question = rig.ask("Пароль VPN", "One-time code:", true);
        QVERIFY(rig.waitSecretPrompt());
        QVERIFY(!rig.secretPrompt()->remember);
        QVERIFY(!rig.secretPrompt()->hint);
        // A choice and a plain text are asked in the plain window, as before.
        rig.secretPrompt()->edit->setText("123456");
        rig.secretPrompt()->accept();
        QTRY_VERIFY(question.isFinished());
        question = rig.ask("Группа доступа VPN", "Group:", false, {"staff", "guests"});
        QVERIFY(rig.waitInputPrompt());
        QVERIFY(!rig.secretPrompt());
        QCOMPARE(rig.inputPrompt()->comboBoxItems(), QStringList({"staff", "guests"}));
        // Its buttons are in the language of the interface, like those of
        // the password window before it.
        {
            auto box = rig.inputPrompt()->findChild<QDialogButtonBox*>(); QVERIFY(box);
            QCOMPARE(box->button(QDialogButtonBox::Ok)->text(), QString("OK"));
            QCOMPARE(box->button(QDialogButtonBox::Cancel)->text(), QString("Отмена"));
        }
        // Closing a question is the user's "no".
        rig.inputPrompt()->reject();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(!question.result().first);
        QVERIFY(window.m_userDisconnect);
        QVERIFY(rig.end());
        QVERIFY(!window.m_signIn.active);

        // No user name known for this Connect: whose password would it be?
        QVERIFY(rig.connectTo("Remember B"));
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QVERIFY(!rig.secretPrompt()->remember);
        rig.secretPrompt()->reject();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end());
        // ...typed during this Connect: known.
        QVERIFY(rig.connectTo("Remember B"));
        question = rig.askLogin();
        QVERIFY(rig.waitInputPrompt());
        {
            // The first window of a new server: "Отмена", not "Cancel".
            auto box = rig.inputPrompt()->findChild<QDialogButtonBox*>(); QVERIFY(box);
            QCOMPARE(box->button(QDialogButtonBox::Ok)->text(), QString("OK"));
            QCOMPARE(box->button(QDialogButtonBox::Cancel)->text(), QString("Отмена"));
            QCOMPARE(rig.inputPrompt()->cancelButtonText(), QString("Отмена"));
        }
        QVERIFY(rig.typeLogin("petrov"));
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, QString("petrov")));
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QVERIFY(rig.secretPrompt()->remember);
        QVERIFY(!rig.secretPrompt()->remember->isChecked());
        rig.secretPrompt()->reject();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end());

        // No store on this computer: nothing to offer.
        rig.store->ready = false;
        QVERIFY(rig.connectTo("Remember A"));
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QVERIFY(!rig.secretPrompt()->remember);
        rig.secretPrompt()->reject();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end());
        rig.store->ready = true;
        QCOMPARE(rig.store->saves, 0);
        QCOMPARE(rig.store->reads, 0);

        // In English the question and the offer are in English, whatever
        // language the service names its questions in.
        Lang::setChoice("en");
        const auto russianAgain = qScopeGuard([] { Lang::setChoice("ru"); });
        QVERIFY(rig.connectTo("Remember A"));
        question = rig.askLogin();
        QVERIFY(rig.waitInputPrompt());
        QCOMPARE(rig.inputPrompt()->windowTitle(), QString("VPN user name"));
        QCOMPARE(rig.inputPrompt()->okButtonText(), QString("OK"));
        QCOMPARE(rig.inputPrompt()->cancelButtonText(), QString("Cancel"));
        QVERIFY(rig.typeLogin("ivanov"));
        QTRY_VERIFY(question.isFinished());
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QCOMPARE(rig.secretPrompt()->windowTitle(), QString("VPN password"));
        QCOMPARE(rig.secretPrompt()->remember->text(), QString("Remember the password"));
        QVERIFY(rig.secretPrompt()->hint->text().contains("a check for tests"));
        rig.secretPrompt()->reject();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end());

        // The window tells the question for the user name and a refused
        // sign-in by the words of the service: they must still be its words.
        QFile source(QStringLiteral(OCGUI_SOURCE_DIR) + "/src/vpninfo.cpp");
        QVERIFY(source.open(QIODevice::ReadOnly));
        const auto code = QString::fromUtf8(source.readAll());
        QVERIFY(code.contains("\"Логин VPN\""));
        QVERIFY(code.contains("\"Пароль VPN\""));
        QVERIFY(code.contains("\"VPN authentication did not complete.\""));
        QVERIFY(MainWindow::isUsernamePrompt({{"title", "Логин VPN"}, {"secret", false}}));
        QVERIFY(MainWindow::isUsernamePrompt({{"title", "anything"}, {"field", "username"}}));
        QVERIFY(!MainWindow::isUsernamePrompt({{"title", "Логин VPN"}, {"secret", true}}));
        QVERIFY(!MainWindow::isUsernamePrompt({{"title", "Дополнительные данные VPN"}}));
    }

    void theUserNameAndThePasswordAreKeptOnlyAfterTheConnectionIsUp()
    {
        SignInRig rig;
        rig.addServer("Keep A", "https://vpn-a.example.test", "ivanov");
        rig.addServer("Keep B", "https://vpn-b.example.test:8443/staff");
        QVERIFY(rig.begin());
        auto& window = *rig.window;
        const QString secret = "Zx81-typed-secret";

        // Ticked, and the sign-in fails: nothing is saved, nothing is left in memory.
        QVERIFY(rig.connectTo("Keep A"));
        auto question = rig.askPassword();
        QVERIFY(rig.typeSecret(secret, true));
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, secret));
        QCOMPARE(window.m_signIn.pending, secret);        // held for this Connect only
        QVERIFY(rig.store->entries.isEmpty());            // and not saved before "connected"
        QVERIFY(rig.end("VPN authentication did not complete."));
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(window.m_signIn.pending.isEmpty());
        QVERIFY(!window.m_signIn.active);
        QVERIFY(!StoredServer::password_remembered("Keep A"));

        // Ticked, and the user cancels the Connect: the same.
        QVERIFY(rig.connectTo("Keep A"));
        question = rig.askPassword();
        QVERIFY(rig.typeSecret(secret, true));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.disconnect());
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(window.m_signIn.pending.isEmpty());

        // Not ticked, connected: nothing is saved.
        QVERIFY(rig.connectTo("Keep A"));
        question = rig.askPassword();
        QVERIFY(rig.typeSecret(secret));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.connected());
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(!StoredServer::password_remembered("Keep A"));
        QVERIFY(rig.disconnect());

        // Ticked, the server asks for the same field again (the password was
        // wrong): the first text is dropped at once, and the question that
        // repeats the field offers the box again, not ticked. Left alone:
        // nothing is saved.
        QVERIFY(rig.connectTo("Keep A"));
        question = rig.askPassword();
        QVERIFY(rig.typeSecret("Zx81-mistyped", true));
        QTRY_VERIFY(question.isFinished());
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QVERIFY(rig.secretPrompt()->remember);
        QVERIFY(!rig.secretPrompt()->remember->isChecked());
        QVERIFY(window.m_signIn.pending.isEmpty());
        QVERIFY(rig.typeSecret(secret));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.connected());
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(!StoredServer::password_remembered("Keep A"));
        QVERIFY(rig.disconnect());

        // Ticked again in that second question: the text that worked is the
        // one saved, never the mistyped one; a third try replaces the second.
        QVERIFY(rig.connectTo("Keep A"));
        question = rig.askPassword();
        QVERIFY(rig.typeSecret("Zx81-mistyped", true));
        QTRY_VERIFY(question.isFinished());
        question = rig.askPassword();
        QVERIFY(rig.typeSecret("Zx81-mistyped-again", true));
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(window.m_signIn.pending, QString("Zx81-mistyped-again"));
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QVERIFY(window.m_signIn.pending.isEmpty());
        QVERIFY(rig.typeSecret(secret, true));
        QTRY_VERIFY(question.isFinished());
        // A one-time code under another caption gets no offer and changes nothing.
        question = rig.ask("Пароль VPN", "One-time code:", true);
        QVERIFY(rig.waitSecretPrompt());
        QVERIFY(!rig.secretPrompt()->remember);
        QVERIFY(rig.typeSecret("123456"));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(rig.connected());
        QCOMPARE(rig.store->entries.size(), 1);
        QCOMPARE(rig.stored("vpn-a.example.test", 443, "ivanov"), secret);
        QVERIFY(StoredServer::password_remembered("Keep A"));
        QVERIFY(window.m_signIn.pending.isEmpty());
        QVERIFY(rig.disconnect());
        rig.store->entries.clear();
        StoredServer::set_password_remembered("Keep A", false);

        // Ticked, connected: saved under the gateway and the user name of this Connect.
        QVERIFY(rig.connectTo("Keep A"));
        question = rig.askPassword();
        QVERIFY(rig.typeSecret(secret, true));
        QTRY_VERIFY(question.isFinished());
        // A one-time code after it does not replace what is to be remembered.
        question = rig.ask("Пароль VPN", "One-time code:", true);
        QVERIFY(rig.typeSecret("123456"));
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, QString("123456")));
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(rig.connected());
        QCOMPARE(rig.store->entries.size(), 1);
        QCOMPARE(rig.stored("vpn-a.example.test", 443, "ivanov"), secret);
        QVERIFY(StoredServer::password_remembered("Keep A"));
        QVERIFY(window.m_signIn.pending.isEmpty());
        QVERIFY(!window.m_signIn.active);
        QVERIFY(rig.disconnect());

        // The user name typed for a Connect that failed is not kept...
        QVERIFY(rig.connectTo("Keep B"));
        question = rig.askLogin();
        QVERIFY(rig.waitInputPrompt());
        QVERIFY(rig.inputPrompt()->textValue().isEmpty());
        QVERIFY(rig.typeLogin("p.petrov"));
        QTRY_VERIFY(question.isFinished());
        question = rig.askPassword();
        QVERIFY(rig.typeSecret("Zx81-wrong", true));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end("VPN authentication did not complete."));
        QVERIFY(rig.setting("Keep B", "username").isEmpty());
        QCOMPARE(rig.store->entries.size(), 1);
        // ...and the one of a Connect that worked is, with nothing else of the profile touched.
        OcSettings settings;
        QMap<QString, QVariant> before;
        for (const auto& key : settings.allKeys())
            if (key.startsWith("server:Keep B/")) before.insert(key, settings.value(key));
        QVERIFY(rig.connectTo("Keep B"));
        question = rig.askLogin();
        QVERIFY(rig.typeLogin("p.petrov"));
        QTRY_VERIFY(question.isFinished());
        question = rig.askPassword();
        QVERIFY(rig.typeSecret("Zx81-second-secret", true));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.setting("Keep B", "username").isEmpty()); // not before "connected"
        QVERIFY(rig.connected());
        QCOMPARE(rig.setting("Keep B", "username"), QString("p.petrov"));
        settings.sync();
        for (auto value = before.cbegin(); value != before.cend(); ++value)
            QCOMPARE(settings.value(value.key()), value.value());
        // The port of the gateway is part of what the password is saved under.
        QCOMPARE(rig.stored("vpn-b.example.test", 8443, "p.petrov"), QString("Zx81-second-secret"));
        QCOMPARE(rig.store->entries.size(), 2);
        QVERIFY(rig.disconnect());
        // The next Connect sends the remembered name with the request, so the
        // service does not ask for it.
        QString loadName = "Keep B";
        StoredServer loaded; QVERIFY(loaded.load(loadName) > 0);
        QCOMPARE(loaded.get_username(), QString("p.petrov"));
        // A profile that is not there is not created by remembering a name.
        QVERIFY(!StoredServer::remember_username("No such server", "x"));
        QVERIFY(!settings.contains("server:No such server/username"));

        // The store refuses: said in so many words, and no mark is left.
        rig.store->entries.clear();
        StoredServer::set_password_remembered("Keep A", false);
        rig.store->refuseSave = true;
        QVERIFY(rig.connectTo("Keep A"));
        question = rig.askPassword();
        QVERIFY(rig.typeSecret(secret, true));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.connected());
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(!StoredServer::password_remembered("Keep A"));
        // The person is told in plain words that it was not remembered; what
        // the store said about it is a line of the log, not of that notice.
        bool said = false, logged = false;
        for (const auto& message : Logger::instance().getMessages()) {
            if (message.text.contains("Пароль не сохранён")) {
                said = true;
                QVERIFY(message.text.contains("При следующем подключении пароль спросят снова."));
                QVERIFY(!message.text.contains("the test store is full"));
            }
            logged |= message.text.contains("did not keep the VPN password: the test store is full");
        }
        QVERIFY(said);
        QVERIFY(logged);
        QVERIFY(rig.connected()); // not remembered, and nothing else: the connection is up
        QVERIFY(rig.disconnect());
    }

    void aSavedPasswordAnswersTheFirstQuestionOnlyAfterThePersonIsConfirmed()
    {
        SignInRig rig;
        rig.addServer("Saved A", "https://vpn-a.example.test", "ivanov");
        QVERIFY(rig.begin());
        const QString secret = "Zx81-stored-secret";
        const QString key = SecretStore::key("vpn-a.example.test", 443, "ivanov");
        const auto remember = [&] {
            rig.store->entries.insert(key, secret);
            StoredServer::set_password_remembered("Saved A", true);
        };

        // Confirmed: the question is answered without a window, once.
        remember();
        QVERIFY(rig.connectTo("Saved A"));
        auto question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, secret));
        QVERIFY(!rig.secretPrompt());
        QCOMPARE(rig.store->reads, 1);
        QCOMPARE(rig.store->keysRead.last(), key);
        QVERIFY(rig.store->reasons.last().contains("«Saved A»")); // the system prompt names the server
        QVERIFY(rig.store->reasons.last().startsWith("подключиться к"));
        QVERIFY(rig.connected());
        QCOMPARE(rig.store->entries.value(key), secret);
        QVERIFY(StoredServer::password_remembered("Saved A"));
        QVERIFY(rig.disconnect());

        // Not confirmed: the ordinary question, and what is stored stays.
        for (const auto verdict : {SecretStore::Result::Denied, SecretStore::Result::Unavailable,
                 SecretStore::Result::Failed}) {
            rig.store->verdict = verdict;
            const int reads = rig.store->reads;
            QVERIFY(rig.connectTo("Saved A"));
            question = rig.askPassword();
            QVERIFY(rig.waitSecretPrompt());
            QCOMPARE(rig.store->reads, reads + 1);
            QVERIFY(!question.isFinished());
            QVERIFY(rig.secretPrompt()->remember);
            QVERIFY(!rig.secretPrompt()->remember->isChecked());
            QVERIFY(!rig.secretPrompt()->noteLabel);
            QVERIFY(rig.typeSecret("Zx81-typed-instead"));
            QTRY_VERIFY(question.isFinished());
            QCOMPARE(question.result(), qMakePair(true, QString("Zx81-typed-instead")));
            QVERIFY(rig.connected());
            QCOMPARE(rig.store->entries.value(key), secret);
            QVERIFY(StoredServer::password_remembered("Saved A"));
            QVERIFY(rig.disconnect());
        }
        rig.store->verdict = SecretStore::Result::Ok;

        // The server asks for the same field again: the saved password was
        // not accepted. It is forgotten, said in one line, and never sent twice.
        int reads = rig.store->reads;
        QVERIFY(rig.connectTo("Saved A"));
        question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, secret));
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QCOMPARE(rig.store->reads, reads + 1);
        QVERIFY(!rig.store->entries.contains(key));
        QVERIFY(!StoredServer::password_remembered("Saved A"));
        QVERIFY(rig.secretPrompt()->noteLabel);
        QCOMPARE(rig.secretPrompt()->noteLabel->text(), QString("Сохранённый пароль не подошёл и забыт."));
        // The new password may be remembered in its place, in this same sign-in.
        QVERIFY(rig.secretPrompt()->remember);
        QVERIFY(!rig.secretPrompt()->remember->isChecked());
        QVERIFY(rig.typeSecret("Zx81-new"));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.connected());
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(rig.disconnect());
        // ...and with the box ticked it is.
        remember();
        QVERIFY(rig.connectTo("Saved A"));
        question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        question = rig.askPassword();
        QVERIFY(rig.typeSecret("Zx81-new", true));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(rig.connected());
        QCOMPARE(rig.store->entries.value(key), QString("Zx81-new"));
        QVERIFY(StoredServer::password_remembered("Saved A"));
        QVERIFY(rig.disconnect());

        // The form comes back with the user name first: the same, said in that question.
        remember();
        QVERIFY(rig.connectTo("Saved A"));
        question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        question = rig.askLogin();
        QVERIFY(rig.waitInputPrompt());
        QVERIFY(!rig.store->entries.contains(key));
        QVERIFY(rig.inputPrompt()->labelText().contains("Сохранённый пароль не подошёл и забыт."));
        QCOMPARE(rig.inputPrompt()->textValue(), QString("ivanov")); // the name that was sent, to keep or correct
        QVERIFY(rig.typeLogin("ivanov"));
        QTRY_VERIFY(question.isFinished());
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QVERIFY(!rig.secretPrompt()->noteLabel); // said once
        // The password field once more: what is typed now may be remembered.
        QVERIFY(rig.secretPrompt()->remember);
        QVERIFY(!rig.secretPrompt()->remember->isChecked());
        rig.secretPrompt()->reject();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end());

        // The sign-in fails after the saved password was sent: forgotten, and
        // the message of the failure says so.
        remember();
        QVERIFY(rig.connectTo("Saved A"));
        question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end("VPN authentication did not complete."));
        QVERIFY(!rig.store->entries.contains(key));
        QVERIFY(!StoredServer::password_remembered("Saved A"));
        QTRY_VERIFY(rig.errorCard().contains("Сохранённый пароль не подошёл и забыт."));
        QVERIFY(rig.errorCard().contains("Вход в VPN не завершён."));
        // The next Connect asks in the ordinary window, and the note is not repeated.
        QVERIFY(rig.connectTo("Saved A"));
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QVERIFY(!rig.secretPrompt()->noteLabel);
        QVERIFY(rig.secretPrompt()->remember);
        rig.secretPrompt()->reject();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end());

        // A failure that is not a refused sign-in leaves the saved password alone.
        remember();
        QVERIFY(rig.connectTo("Saved A"));
        question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end("Error establishing the CSTP channel"));
        QCOMPARE(rig.store->entries.value(key), secret);
        QVERIFY(StoredServer::password_remembered("Saved A"));
        QTRY_VERIFY(!rig.errorCard().isEmpty());
        QVERIFY(!rig.errorCard().contains("Сохранённый пароль"));

        // Another secret after it (a one-time code) is asked in the window,
        // is not answered from the store, and by itself forgets nothing...
        reads = rig.store->reads;
        QVERIFY(rig.connectTo("Saved A"));
        question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        question = rig.ask("Пароль VPN", "One-time code:", true);
        QVERIFY(rig.waitSecretPrompt());
        QCOMPARE(rig.store->reads, reads + 1);
        QVERIFY(!rig.secretPrompt()->remember);
        QVERIFY(!rig.secretPrompt()->noteLabel);
        QCOMPARE(rig.store->entries.value(key), secret);
        // ...and an unanswered question is not a refused password either.
        rig.service.sessionEvent({{"event", "error"}, {"message", "VPN authentication did not complete."}});
        QVERIFY(rig.drain());
        QTRY_VERIFY(!rig.secretPrompt());
        QCOMPARE(rig.store->entries.value(key), secret);
        QVERIFY(rig.end());
    }

    void aSavedPasswordGoesOnlyToTheGatewayAndTheUserItWasSavedFor()
    {
        SignInRig rig;
        rig.addServer("Own", "https://vpn-a.example.test", "ivanov");
        rig.addServer("Other gateway", "https://vpn-b.example.test", "ivanov");
        rig.addServer("Other port", "https://vpn-a.example.test:8443", "ivanov");
        rig.addServer("Other user", "https://vpn-a.example.test", "petrov");
        rig.addServer("Twin", "https://vpn-a.example.test", "ivanov"); // the same address and name, added again
        QVERIFY(rig.begin());
        const QString secret = "Zx81-stored-secret";
        const QString key = SecretStore::key("vpn-a.example.test", 443, "ivanov");
        rig.store->entries.insert(key, secret);
        // Even a profile that claims to have a remembered password gets only its own.
        for (const auto& name : {"Own", "Other gateway", "Other port", "Other user"})
            StoredServer::set_password_remembered(name, true);

        for (const auto& name : {"Other gateway", "Other port", "Other user", "Twin"}) {
            QVERIFY2(rig.connectTo(name), name);
            auto question = rig.askPassword();
            QVERIFY2(rig.waitSecretPrompt(), name);
            QCOMPARE(rig.store->reads, 0);
            QVERIFY(!question.isFinished());
            rig.secretPrompt()->reject();
            QTRY_VERIFY(question.isFinished());
            QVERIFY(!question.result().first);
            QVERIFY(rig.end());
        }
        QCOMPARE(rig.store->entries.value(key), secret);

        // What the server writes in its question chooses nothing: the entry
        // is looked up by the profile that was connected.
        QVERIFY(rig.connectTo("Other gateway"));
        rig.service.sessionEvent({{"event", "auth"}, {"challenge", "forged"}, {"title", "Пароль VPN"},
            {"label", "Password for ivanov at vpn-a.example.test:"}, {"secret", true}, {"choices", QJsonArray()},
            {"gateway", "https://vpn-a.example.test"}, {"host", "vpn-a.example.test"}, {"username", "ivanov"},
            {"server", "Own"}, {"message", "vpn-a.example.test"}});
        QVERIFY(rig.waitSecretPrompt());
        QCOMPARE(rig.store->reads, 0);
        rig.secretPrompt()->reject();
        QVERIFY(rig.end());

        // A user name typed for this Connect is the one that counts, not the profile's.
        QVERIFY(rig.connectTo("Own"));
        auto question = rig.askLogin();
        QVERIFY(rig.typeLogin("sidorov"));
        QTRY_VERIFY(question.isFinished());
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QCOMPARE(rig.store->reads, 0);
        rig.secretPrompt()->reject();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end());

        // Its own server does get it.
        QVERIFY(rig.connectTo("Own"));
        question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, secret));
        QCOMPARE(rig.store->reads, 1);
        QCOMPARE(rig.store->keysRead, QStringList{key});
        QVERIFY(rig.end());
    }

    void reconnectingAfterADropAsksForTheSameConfirmation()
    {
        SignInRig rig;
        rig.addServer("Drop A", "https://vpn-a.example.test", "ivanov");
        QVERIFY(rig.begin());
        auto& window = *rig.window;
        window.m_autoReconnect = true;
        const QString secret = "Zx81-stored-secret";
        const QString key = SecretStore::key("vpn-a.example.test", 443, "ivanov");
        rig.store->entries.insert(key, secret);
        StoredServer::set_password_remembered("Drop A", true);
        auto timer = window.findChild<QTimer*>("vpnReconnectTimer"); QVERIFY(timer);

        QVERIFY(rig.connectTo("Drop A"));
        auto question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.connected());
        QCOMPARE(rig.store->reads, 1);
        // The connection drops by itself; the application connects again on its own...
        QVERIFY(rig.end());
        QTRY_VERIFY(window.m_recovering);
        QTRY_VERIFY(timer->isActive());
        timer->start(0);
        QVERIFY(rig.adoptSession());
        // ...and the password is still not used without the person: the store
        // is asked to confirm them again, and when they do not, the window asks.
        rig.store->verdict = SecretStore::Result::Denied;
        question = rig.askPassword();
        QVERIFY(rig.waitSecretPrompt());
        QCOMPARE(rig.store->reads, 2);
        QVERIFY(rig.store->reasons.last().contains("«Drop A»"));
        QVERIFY(!question.isFinished());
        QCOMPARE(rig.store->entries.value(key), secret);
        rig.secretPrompt()->reject(); // the user's "no" ends the recovery
        QTRY_VERIFY(question.isFinished());
        QVERIFY(!question.result().first);
        QVERIFY(rig.end());
        QVERIFY(!window.m_recovering);
        // Confirmed: sent, once.
        rig.store->verdict = SecretStore::Result::Ok;
        window.m_userDisconnect = false; window.m_recovering = true; window.m_dropTime = QDateTime::currentMSecsSinceEpoch();
        timer->start(0);
        QVERIFY(rig.adoptSession());
        question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, secret));
        QCOMPARE(rig.store->reads, 3);
        QVERIFY(rig.connected());
        QVERIFY(rig.disconnect());
    }

    void cancelActsAtOnceWhileTheSystemAsksToConfirmThePerson()
    {
        SignInRig rig;
        rig.addServer("Wait A", "https://vpn-a.example.test", "ivanov");
        QVERIFY(rig.begin());
        auto& window = *rig.window;
        const QString secret = "Zx81-stored-secret";
        const QString key = SecretStore::key("vpn-a.example.test", 443, "ivanov");
        rig.store->entries.insert(key, secret);
        StoredServer::set_password_remembered("Wait A", true);
        rig.store->deferred = true; // the system prompt stays on screen until the test answers it
        auto button = window.findChild<QPushButton*>("connectionButton");

        QVERIFY(rig.connectTo("Wait A"));
        auto question = rig.askPassword();
        QTRY_VERIFY(rig.store->pending);
        QVERIFY(!question.isFinished());
        QVERIFY(!rig.secretPrompt());
        // The window is in use meanwhile: Cancel is there and works at once.
        QCOMPARE(button->text(), QString("Отменить"));
        QVERIFY(button->isEnabled());
        QVERIFY(window.findChild<QCheckBox*>("killSwitchCheckBox")->isEnabled());
        QElapsedTimer clock; clock.start();
        QCOMPARE(rig.store->cancels, 0);
        button->click();
        QTRY_VERIFY(question.isFinished());          // the session was told to stop...
        QVERIFY(!question.result().first);
        QVERIFY(question.result().second.isEmpty()); // ...and was sent no password
        QVERIFY(clock.elapsed() < 3000);
        QVERIFY(window.m_userDisconnect);
        // The prompt of the system was taken off the screen, once; its "not
        // confirmed" is not a reason to ask for the password in a window.
        QCOMPARE(rig.store->cancels, 1);
        QVERIFY(!rig.store->waiting);
        QVERIFY(!rig.secretPrompt());
        QVERIFY(rig.end());
        QCOMPARE(window.m_remoteVpnState, int(STATUS_DISCONNECTED));
        // The person confirms after all: too late, the password goes nowhere.
        const int before = rig.client->m_nextId;
        const auto late = rig.store->pending; rig.store->pending = nullptr;
        late();
        QVERIFY(rig.drain());
        QCOMPARE(rig.client->m_nextId, before + 1); // only the request drain() itself made
        QVERIFY(!rig.secretPrompt());
        QCOMPARE(rig.store->entries.value(key), secret); // what is stored stays

        // The questions are withdrawn while the Connect itself goes on (the
        // service has reported an error and is closing the session): the
        // session is told "no", and a confirmation that comes after that
        // sends nothing.
        QVERIFY(rig.connectTo("Wait A"));
        question = rig.askPassword();
        QTRY_VERIFY(rig.store->pending);
        window.cancelDialogsQuietly();
        QCOMPARE(rig.store->cancels, 2);             // the prompt does not outlive its question
        QVERIFY(!rig.secretPrompt());
        QTRY_VERIFY(question.isFinished());
        QVERIFY(!question.result().first);
        QVERIFY(rig.drain());
        const int quiet = rig.client->m_nextId;
        const auto withdrawn = rig.store->pending; rig.store->pending = nullptr;
        withdrawn();
        QCOMPARE(rig.client->m_nextId, quiet);
        QVERIFY(!window.m_signIn.storedSent);
        QVERIFY(!window.m_userDisconnect); // not the user's own "no"
        QVERIFY(rig.end());

        // The same when the answer comes during the next Connect: it is not
        // taken for the answer to that Connect's question.
        QVERIFY(rig.connectTo("Wait A"));
        question = rig.askPassword();
        QTRY_VERIFY(rig.store->pending);
        const auto stale = rig.store->pending; rig.store->pending = nullptr;
        QVERIFY(rig.disconnect());
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.connectTo("Wait A"));
        question = rig.askPassword();
        QTRY_VERIFY(rig.store->pending);
        stale();
        QTest::qWait(50);
        QVERIFY(!question.isFinished());
        QVERIFY(!rig.secretPrompt());
        // The answer to this Connect's own question is the one that is used.
        const auto current = rig.store->pending; rig.store->pending = nullptr;
        current();
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, secret));
        QVERIFY(rig.end());

        // The Connect ends by itself while the prompt is up (the service gave
        // up waiting): the prompt goes with it, and no window asks instead.
        QVERIFY(rig.connectTo("Wait A"));
        question = rig.askPassword();
        QTRY_VERIFY(rig.store->pending);
        rig.store->pending = nullptr;
        const int cancelled = rig.store->cancels;
        QVERIFY(rig.end());
        QCOMPARE(rig.store->cancels, cancelled + 1);
        QVERIFY(!rig.store->waiting);
        QVERIFY(!rig.secretPrompt());
        QCOMPARE(rig.store->entries.value(key), secret);
        QVERIFY(StoredServer::password_remembered("Wait A"));
    }

    void aServerThatIsRenamedMovedOrRemovedLosesItsRememberedPassword()
    {
        SignInRig rig;
        for (const auto& name : {"Edit name", "Edit address", "Edit login", "Edit other", "Edit removed"})
            rig.addServer(name, "https://vpn-a.example.test", "ivanov");
        QVERIFY(rig.begin());
        auto& window = *rig.window;
        const QString secret = "Zx81-stored-secret";
        const QString key = SecretStore::key("vpn-a.example.test", 443, "ivanov");
        const auto remember = [&](const QString& name) {
            rig.store->entries.insert(key, secret);
            StoredServer::set_password_remembered(name, true);
        };
        OcSettings settings;

        // Another setting changed: the password stays.
        remember("Edit other");
        {
            ServerSettingsDialog dialog("Edit other");
            dialog.findChild<QCheckBox*>("tls12OnlyBox")->setChecked(true);
            dialog.save();
            QCOMPARE(dialog.result(), int(QDialog::Accepted));
        }
        QVERIFY(rig.store->entries.contains(key));
        QVERIFY(StoredServer::password_remembered("Edit other"));
        StoredServer::set_password_remembered("Edit other", false);

        // Renamed: forgotten, and the new name starts without one.
        remember("Edit name");
        {
            ServerSettingsDialog dialog("Edit name");
            dialog.findChild<QLineEdit*>("nameEdit")->setText("Edit name 2");
            dialog.save();
            QCOMPARE(dialog.result(), int(QDialog::Accepted));
        }
        rig.servers << "Edit name 2";
        QVERIFY(!rig.store->entries.contains(key));
        QVERIFY(!StoredServer::password_remembered("Edit name"));
        QVERIFY(!StoredServer::password_remembered("Edit name 2"));
        settings.sync();
        QVERIFY(!settings.contains("server:Edit name 2/password-remembered"));
        QCOMPARE(settings.value("server:Edit name 2/username").toString(), QString("ivanov")); // the rest moved

        // The address edited: the entry of the old address goes.
        remember("Edit address");
        {
            ServerSettingsDialog dialog("Edit address");
            dialog.findChild<QLineEdit*>("gatewayEdit")->setText("https://vpn-c.example.test");
            dialog.save();
            QCOMPARE(dialog.result(), int(QDialog::Accepted));
        }
        QVERIFY(!rig.store->entries.contains(key));
        QVERIFY(!StoredServer::password_remembered("Edit address"));
        QVERIFY(rig.store->entries.isEmpty()); // and nothing appears under the new one

        // The login edited: the entry of the old login goes.
        remember("Edit login");
        {
            ServerSettingsDialog dialog("Edit login");
            dialog.findChild<QLineEdit*>("usernameEdit")->setText("petrov");
            dialog.save();
            QCOMPARE(dialog.result(), int(QDialog::Accepted));
        }
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(!StoredServer::password_remembered("Edit login"));

        // Removed from the list: its password goes with it.
        remember("Edit removed");
        window.reload_settings();
        auto profiles = window.findChild<QComboBox*>("serverList");
        profiles->setCurrentIndex(profiles->findText("Edit removed"));
        bool asked = false;
        QStringList buttons;
        QTimer::singleShot(0, &window, [&asked, &buttons] {
            for (auto widget : QApplication::topLevelWidgets()) {
                auto box = qobject_cast<QMessageBox*>(widget);
                if (!box || box->objectName() != "removeServerBox") continue;
                asked = true;
                buttons << box->button(QMessageBox::Cancel)->text() << box->findChild<QAbstractButton*>("removeServerConfirm")->text();
                box->findChild<QAbstractButton*>("removeServerConfirm")->click();
            }
        });
        window.on_actionRemoveSelectedProfile_triggered();
        QVERIFY(asked);
        QCOMPARE(buttons, QStringList({"Отмена", "Удалить"})); // both in the language of the interface
        QVERIFY(rig.store->entries.isEmpty());
        settings.sync();
        QVERIFY(!settings.contains("server:Edit removed/server"));
        QVERIFY(!settings.contains("server:Edit removed/password-remembered"));

        // A server added again with the same address and login starts without
        // a remembered password, whatever the first one has.
        remember("Edit other");
        rig.addServer("Edit other copy", "https://vpn-a.example.test", "ivanov");
        QVERIFY(!SavedPassword::stored(SavedPassword::ofProfile("Edit other copy")));
        QVERIFY(SavedPassword::stored(SavedPassword::ofProfile("Edit other")));
    }

    // The store has one entry for a gateway and a user name. Two servers of
    // the list with the same address and login share it: what is done to one
    // of them takes away its own mark, and the entry only when the other one
    // does not use it either.
    void aPasswordSharedByTwoServersOutlivesWhatIsDoneToOneOfThem()
    {
        SignInRig rig;
        for (const auto& name : {"Twin kept", "Twin renamed", "Twin moved", "Twin forgotten", "Twin removed", "Twin refused"})
            rig.addServer(name, "https://vpn-a.example.test", "ivanov");
        rig.addServer("Other login", "https://vpn-a.example.test", "petrov");
        rig.addServer("Other port", "https://vpn-a.example.test:8443", "ivanov");
        QVERIFY(rig.begin());
        auto& window = *rig.window;
        const QString secret = "Zx81-stored-secret";
        const QString key = SecretStore::key("vpn-a.example.test", 443, "ivanov");
        rig.store->entries.insert(key, secret);
        StoredServer::set_password_remembered("Twin kept", true);
        const auto remember = [&](const QString& name) { StoredServer::set_password_remembered(name, true); };
        const auto keptIsIntact = [&] {
            return rig.store->entries.value(key) == secret && StoredServer::password_remembered("Twin kept")
                && SavedPassword::stored(SavedPassword::ofProfile("Twin kept"));
        };

        // Renamed.
        remember("Twin renamed");
        {
            ServerSettingsDialog dialog("Twin renamed");
            dialog.findChild<QLineEdit*>("nameEdit")->setText("Twin renamed 2");
            dialog.save();
            QCOMPARE(dialog.result(), int(QDialog::Accepted));
        }
        rig.servers << "Twin renamed 2";
        QVERIFY(keptIsIntact());
        QVERIFY(!StoredServer::password_remembered("Twin renamed"));
        QVERIFY(!StoredServer::password_remembered("Twin renamed 2"));

        // The address edited.
        remember("Twin moved");
        {
            ServerSettingsDialog dialog("Twin moved");
            dialog.findChild<QLineEdit*>("gatewayEdit")->setText("https://vpn-c.example.test");
            dialog.save();
            QCOMPARE(dialog.result(), int(QDialog::Accepted));
        }
        QVERIFY(keptIsIntact());
        QVERIFY(!StoredServer::password_remembered("Twin moved"));

        // "Forget the password" in the settings of one of them.
        remember("Twin forgotten");
        {
            ServerSettingsDialog dialog("Twin forgotten");
            auto forget = dialog.findChild<QPushButton*>("forgetPasswordButton"); QVERIFY(forget);
            QVERIFY(forget->isEnabled());
            forget->click();
            QVERIFY(dialog.findChild<QLabel*>("savedPasswordState")->text().startsWith("Не сохранён."));
            QVERIFY(!forget->isEnabled());
        }
        QVERIFY(keptIsIntact());
        QVERIFY(!StoredServer::password_remembered("Twin forgotten"));
        QVERIFY(!SavedPassword::stored(SavedPassword::ofProfile("Twin forgotten")));
        {
            // The untouched server still says that its password is saved.
            ServerSettingsDialog dialog("Twin kept");
            QCOMPARE(dialog.findChild<QLabel*>("savedPasswordState")->text(), QString("Сохранён для логина «ivanov»."));
        }

        // Removed from the list.
        remember("Twin removed");
        window.reload_settings();
        auto profiles = window.findChild<QComboBox*>("serverList");
        profiles->setCurrentIndex(profiles->findText("Twin removed"));
        bool asked = false;
        QTimer::singleShot(0, &window, [&asked] {
            for (auto widget : QApplication::topLevelWidgets()) {
                auto box = qobject_cast<QMessageBox*>(widget);
                if (!box || box->objectName() != "removeServerBox") continue;
                asked = true;
                box->findChild<QAbstractButton*>("removeServerConfirm")->click();
            }
        });
        window.on_actionRemoveSelectedProfile_triggered();
        QVERIFY(asked);
        OcSettings settings;
        settings.sync();
        QVERIFY(!settings.contains("server:Twin removed/server"));
        QVERIFY(keptIsIntact());

        // A server with another login or another port does not hold the entry...
        remember("Other login");
        remember("Other port");
        // ...and a twin whose mark is not set does not either: the last
        // server that used the entry takes it away.
        SavedPassword::forget(SavedPassword::ofProfile("Twin kept"));
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(!StoredServer::password_remembered("Twin kept"));
        StoredServer::set_password_remembered("Other login", false);
        StoredServer::set_password_remembered("Other port", false);

        // A password the gateway refused is wrong for both: it goes at once,
        // and the other server is asked to type at its next connection.
        rig.store->entries.insert(key, secret);
        remember("Twin kept");
        remember("Twin refused");
        window.reload_settings();
        QVERIFY(rig.connectTo("Twin refused"));
        auto question = rig.askPassword();
        QTRY_VERIFY(question.isFinished());
        QCOMPARE(question.result(), qMakePair(true, secret));
        QVERIFY(rig.end("VPN authentication did not complete.\nLogin failed.", "auth-refused"));
        QVERIFY(rig.store->entries.isEmpty());
        QVERIFY(!StoredServer::password_remembered("Twin refused"));
        QVERIFY(!SavedPassword::stored(SavedPassword::ofProfile("Twin kept")));
        StoredServer::set_password_remembered("Twin kept", false);
    }

    void serverSettingsShowTheSavedPasswordAndForgetIt()
    {
        SignInRig rig;
        rig.addServer("Row A", "https://vpn-a.example.test:8443", "ivanov");
        const QString key = SecretStore::key("vpn-a.example.test", 8443, "ivanov");
        rig.store->entries.insert(key, "Zx81-stored-secret");
        StoredServer::set_password_remembered("Row A", true);
        {
            ServerSettingsDialog dialog("Row A");
            dialog.show();
            auto row = dialog.findChild<QWidget*>("savedPasswordRow"); QVERIFY(row);
            QVERIFY(!row->isHidden());
            auto state = dialog.findChild<QLabel*>("savedPasswordState"); QVERIFY(state);
            auto forget = dialog.findChild<QPushButton*>("forgetPasswordButton"); QVERIFY(forget);
            QCOMPARE(forget->text(), QString("Забыть пароль"));
            QCOMPARE(state->text(), QString("Сохранён для логина «ivanov»."));
            QVERIFY(forget->isEnabled());
            // The same one line as under "Remember the password".
            QCOMPARE(row->findChild<QLabel*>("settingHelp")->text(), SavedPassword::explanation());
            QVERIFY(SavedPassword::explanation().contains("проверка для тестов"));
            // Nowhere in the window is the password itself.
            for (auto label : dialog.findChildren<QLabel*>()) QVERIFY(!label->text().contains("Zx81"));
            for (auto edit : dialog.findChildren<QLineEdit*>()) QVERIFY(!edit->text().contains("Zx81"));
            // "Save" forgets the password when the name, the address or the
            // login is changed: the row says so while the field is edited,
            // and takes it back when the field is as it was.
            const QString saved = "Сохранён для логина «ivanov».";
            const QString warned = "Сохранён для логина «ivanov». При сохранении будет забыт: изменены название, адрес или логин.";
            for (const auto& field : {"nameEdit", "gatewayEdit", "usernameEdit"}) {
                auto edit = dialog.findChild<QLineEdit*>(field); QVERIFY2(edit, field);
                const QString before = edit->text();
                edit->setText(before + "x");
                QVERIFY2(state->text() == warned, qPrintable(QString(field) + ": " + state->text()));
                QVERIFY(forget->isEnabled());
                edit->setText(before);
                QVERIFY2(state->text() == saved, qPrintable(QString(field) + ": " + state->text()));
            }
            // A space typed around the name or the address changes nothing, as in save().
            dialog.findChild<QLineEdit*>("nameEdit")->setText(" Row A ");
            dialog.findChild<QLineEdit*>("gatewayEdit")->setText(" https://vpn-a.example.test:8443 ");
            QCOMPARE(state->text(), saved);
            dialog.findChild<QLineEdit*>("nameEdit")->setText("Row A");
            dialog.findChild<QLineEdit*>("gatewayEdit")->setText("https://vpn-a.example.test:8443");
            // Another field says nothing about the password.
            dialog.findChild<QLineEdit*>("groupnameEdit")->setText("staff");
            QCOMPARE(state->text(), saved);
            dialog.findChild<QLineEdit*>("groupnameEdit")->setText({});
            // What the row announced is what "Save" does.
            QVERIFY(rig.store->entries.contains(key));
            forget->click();
            QVERIFY(rig.store->entries.isEmpty());
            QVERIFY(!StoredServer::password_remembered("Row A"));
            QVERIFY(state->text().startsWith("Не сохранён."));
            QVERIFY(!forget->isEnabled());
            // Nothing is saved, so an edited name has nothing to warn about.
            dialog.findChild<QLineEdit*>("nameEdit")->setText("Row A renamed");
            QVERIFY(state->text().startsWith("Не сохранён."));
            QVERIFY(!state->text().contains("будет забыт"));
            dialog.findChild<QLineEdit*>("nameEdit")->setText("Row A");
            // The window no longer says that a password is never saved.
            for (auto label : dialog.findChildren<QLabel*>()) {
                QVERIFY2(!label->text().contains("не сохраняется никогда"), qPrintable(label->text()));
                QVERIFY2(!label->text().contains("Приложение не хранит секреты"), qPrintable(label->text()));
            }
        }
        // A mark without an entry in the store (or the other way round) is not "saved".
        StoredServer::set_password_remembered("Row A", true);
        {
            ServerSettingsDialog dialog("Row A");
            QVERIFY(dialog.findChild<QLabel*>("savedPasswordState")->text().startsWith("Не сохранён."));
            QVERIFY(!dialog.findChild<QPushButton*>("forgetPasswordButton")->isEnabled());
        }
        StoredServer::set_password_remembered("Row A", false);
        rig.store->entries.insert(key, "Zx81-stored-secret");
        {
            ServerSettingsDialog dialog("Row A");
            QVERIFY(dialog.findChild<QLabel*>("savedPasswordState")->text().startsWith("Не сохранён."));
        }
        // A new server has nothing to forget yet.
        {
            ServerSettingsDialog dialog{QString()};
            QVERIFY(dialog.findChild<QWidget*>("savedPasswordRow"));
            QVERIFY(!dialog.findChild<QPushButton*>("forgetPasswordButton")->isEnabled());
        }
        // No store on this computer: no row at all.
        rig.store->ready = false;
        {
            ServerSettingsDialog dialog("Row A");
            QVERIFY(!dialog.findChild<QWidget*>("savedPasswordRow"));
            QVERIFY(!dialog.findChild<QPushButton*>("forgetPasswordButton"));
        }
    }

    void noPasswordTextReachesTheLogTheSettingsOrTheDebugOutput()
    {
        QTemporaryDir logDirectory;
        FileLogger log(nullptr, logDirectory.path());
        QVERIFY(log.available());
        QStringList printed;
        printedMessages = &printed;
        previousHandler = qInstallMessageHandler(recordMessage);
        const auto restore = qScopeGuard([] { qInstallMessageHandler(previousHandler); printedMessages = nullptr; });
        const QStringList secrets{"Zx81-typed-secret", "Zx81-stored-secret", "Zx81-refused-secret", "Zx81-one-time"};
        const int firstMessage = Logger::instance().getMessages().size();
        {
            SignInRig rig;
            rig.addServer("Quiet A", "https://vpn-a.example.test", "ivanov");
            rig.addServer("Quiet B", "https://vpn-b.example.test", "ivanov");
            QVERIFY(rig.begin());
            // Typed, remembered and saved.
            QVERIFY(rig.connectTo("Quiet A"));
            auto question = rig.askPassword();
            QVERIFY(rig.typeSecret(secrets.at(0), true));
            QTRY_VERIFY(question.isFinished());
            question = rig.ask("Пароль VPN", "One-time code:", true);
            QVERIFY(rig.typeSecret(secrets.at(3)));
            QTRY_VERIFY(question.isFinished());
            QVERIFY(rig.connected());
            QCOMPARE(rig.stored("vpn-a.example.test", 443, "ivanov"), secrets.at(0));
            QVERIFY(rig.disconnect());
            // Read from the store and sent.
            rig.store->entries.insert(SecretStore::key("vpn-b.example.test", 443, "ivanov"), secrets.at(1));
            StoredServer::set_password_remembered("Quiet B", true);
            QVERIFY(rig.connectTo("Quiet B"));
            question = rig.askPassword();
            QTRY_VERIFY(question.isFinished());
            QCOMPARE(question.result().second, secrets.at(1));
            QVERIFY(rig.connected());
            QVERIFY(rig.disconnect());
            // Read, sent, refused and forgotten; then the store itself fails.
            QVERIFY(rig.connectTo("Quiet B"));
            question = rig.askPassword();
            QTRY_VERIFY(question.isFinished());
            QVERIFY(rig.end("VPN authentication did not complete."));
            rig.store->entries.insert(SecretStore::key("vpn-b.example.test", 443, "ivanov"), secrets.at(1));
            StoredServer::set_password_remembered("Quiet B", true);
            rig.store->verdict = SecretStore::Result::Failed;
            QVERIFY(rig.connectTo("Quiet B"));
            question = rig.askPassword();
            QVERIFY(rig.typeSecret(secrets.at(2), true));
            QTRY_VERIFY(question.isFinished());
            QVERIFY(rig.end("VPN authentication did not complete."));
            // What the window knows about the sign-in when it is over: nothing.
            QVERIFY(rig.window->m_signIn.pending.isEmpty());
            QVERIFY(!rig.window->m_signIn.active);

            // The settings hold the user name and the mark, and no password.
            OcSettings settings;
            settings.sync();
            QFile file(settings.fileName());
            QVERIFY(file.open(QIODevice::ReadOnly));
            const QString text = QString::fromUtf8(file.readAll());
            QVERIFY(text.contains("password-remembered"));
            for (const auto& key : settings.allKeys()) {
                const auto value = settings.value(key);
                for (const auto& secret : secrets) {
                    QVERIFY2(!value.toString().contains(secret), qPrintable(key));
                    QVERIFY2(!value.toByteArray().contains(secret.toUtf8()), qPrintable(key));
                }
                // The only thing a profile says about a password is the mark.
                if (key.startsWith("server:Quiet") && key.contains("password"))
                    QVERIFY2(key.endsWith("/password-remembered") && value.toString() == "true", qPrintable(key));
            }
            for (const auto& secret : secrets) QVERIFY2(!text.contains(secret), qPrintable(secret));
        }
        // The log of the application, on disk and in memory, and whatever was printed.
        QFile file(logDirectory.filePath(QCoreApplication::applicationName() + ".log"));
        QVERIFY(file.open(QIODevice::ReadOnly));
        const QString written = QString::fromUtf8(file.readAll());
        QVERIFY(written.contains("was not accepted")); // the log was being written, and says what happened
        QString remembered;
        const auto messages = Logger::instance().getMessages();
        for (int index = firstMessage; index < messages.size(); ++index) remembered += messages.at(index).text + '\n';
        QVERIFY(!remembered.isEmpty());
        for (const auto& secret : secrets) {
            QVERIFY2(!written.contains(secret), qPrintable(secret));
            QVERIFY2(!remembered.contains(secret), qPrintable(secret));
            QVERIFY2(!printed.join('\n').contains(secret), qPrintable(secret));
        }
    }

    // The service says how a failed sign-in ended. Only a refusal by the
    // server costs the remembered password; a connection lost on the way does not.
    void aSavedPasswordOutlivesASignInThatWasCutShortAndGoesWhenTheServerRefusesIt()
    {
        SignInRig rig;
        rig.addServer("Saved A", "https://vpn-a.example.test", "ivanov");
        QVERIFY(rig.begin());
        const QString secret = "Zx81-stored-secret";
        const QString key = SecretStore::key("vpn-a.example.test", 443, "ivanov");
        const QString failed = "VPN authentication did not complete.";
        const QString lost = failed + "\nFailed to open HTTPS connection to vpn-a.example.test";
        const auto sendStored = [&] {
            rig.store->entries.insert(key, secret);
            StoredServer::set_password_remembered("Saved A", true);
            if (!rig.connectTo("Saved A")) return false;
            auto question = rig.askPassword();
            return QTest::qWaitFor([&] { return question.isFinished(); }, 5000)
                && question.result() == qMakePair(true, secret);
        };

        // Cut short: the connection went away after the password was sent.
        // The password stays, and nobody is told that it was not accepted.
        QVERIFY(sendStored());
        QVERIFY(rig.end(lost, "auth-interrupted"));
        QCOMPARE(rig.store->entries.value(key), secret);
        QVERIFY(StoredServer::password_remembered("Saved A"));
        QTRY_VERIFY(rig.errorCard().contains("Вход в VPN не завершён."));
        QVERIFY(rig.errorCard().contains("Failed to open HTTPS connection"));
        QVERIFY(!rig.errorCard().contains("Сохранённый пароль"));
        // ...so the next Connect asks the person to confirm again, not to type.
        const int reads = rig.store->reads;
        QVERIFY(sendStored());
        QCOMPARE(rig.store->reads, reads + 1);
        QVERIFY(!rig.secretPrompt());
        // Any code but the one of a refusal keeps it, whatever the text says.
        QVERIFY(rig.end(failed, "some-code-of-a-later-service"));
        QCOMPARE(rig.store->entries.value(key), secret);
        QVERIFY(StoredServer::password_remembered("Saved A"));

        // Refused by the server: forgotten, and the message of the failure says so.
        QVERIFY(sendStored());
        QVERIFY(rig.end(failed + "\nLogin failed.", "auth-refused"));
        QVERIFY(!rig.store->entries.contains(key));
        QVERIFY(!StoredServer::password_remembered("Saved A"));
        QTRY_VERIFY(rig.errorCard().contains("Сохранённый пароль не подошёл и забыт."));
        // The code decides, not the wording of the message.
        QVERIFY(sendStored());
        QVERIFY(rig.end("The server said no.", "auth-refused"));
        QVERIFY(!rig.store->entries.contains(key));

        // A service that names no code (before 1.4) cannot tell the two
        // apart: there a password that may have been refused is not sent twice.
        QVERIFY(sendStored());
        QVERIFY(rig.end(lost));
        QVERIFY(!rig.store->entries.contains(key));
        QVERIFY(!StoredServer::password_remembered("Saved A"));

        // A refusal of a sign-in the remembered password took no part in
        // (it was typed) removes nothing.
        rig.store->entries.insert(key, secret);
        StoredServer::set_password_remembered("Saved A", true);
        rig.store->verdict = SecretStore::Result::Denied;
        QVERIFY(rig.connectTo("Saved A"));
        auto question = rig.askPassword();
        QVERIFY(rig.typeSecret("Zx81-typed-instead"));
        QTRY_VERIFY(question.isFinished());
        QVERIFY(rig.end(failed, "auth-refused"));
        QCOMPARE(rig.store->entries.value(key), secret);
        QVERIFY(StoredServer::password_remembered("Saved A"));
        QTRY_VERIFY(!rig.errorCard().isEmpty());
        QVERIFY(!rig.errorCard().contains("Сохранённый пароль"));

        QVERIFY(MainWindow::signInWasRefused("auth-refused", {}));
        QVERIFY(!MainWindow::signInWasRefused("auth-interrupted", failed));
        QVERIFY(MainWindow::signInWasRefused({}, failed));
        QVERIFY(!MainWindow::signInWasRefused({}, "Error establishing the CSTP channel"));
    }

    // The text of the question is the server's own: every character of it is shown.
    void thePasswordQuestionShowsTheTextOfTheServerAsItIs()
    {
        const QString text = "Please enter your AD password & token code.\n\nPassword & code:";
        SecretPrompt asked("VPN", text, true);
        asked.show();
        QCOMPARE(asked.label->text(), text);
        QCOMPARE(asked.label->textFormat(), Qt::PlainText);
        // A label with a buddy takes "&" for the mark of a shortcut and drops it.
        QVERIFY(!asked.label->buddy());
        QCOMPARE(asked.edit->accessibleName(), text); // the field is still named for a screen reader
        // Drawn: the same picture as a window whose text spells the sign the
        // way a label with a shortcut needs it ("&&"), and that has one.
        SecretPrompt spelled("VPN", QString(text).replace("&", "&&"), true);
        spelled.label->setBuddy(spelled.edit);
        spelled.show();
        QCOMPARE(asked.label->size(), spelled.label->size());
        QCOMPARE(asked.label->grab().toImage(), spelled.label->grab().toImage());
        // ...and not the one with the sign dropped.
        SecretPrompt dropped("VPN", text, true);
        dropped.label->setBuddy(dropped.edit);
        dropped.show();
        QVERIFY(asked.label->grab().toImage() != dropped.label->grab().toImage());
        // Tags of the server stay text too.
        SecretPrompt tagged("VPN", "<b>Password</b> &amp; code:", false);
        QCOMPARE(tagged.label->text(), QString("<b>Password</b> &amp; code:"));
        QCOMPARE(tagged.label->textFormat(), Qt::PlainText);
    }

    // What the system prompt is told: one phrase for every system, in the form
    // the store asks for (SecretStore.h). macOS completes "<application> is
    // trying to <reason>." with it; the Windows side makes its own sentence
    // around it. A capital letter or a full stop here would spoil both.
    void theSystemPromptIsToldWhatThePasswordIsForAsAPhraseWithoutAFullStop()
    {
        const QString chosen = Lang::choiceStorage();
        const auto back = qScopeGuard([chosen] { Lang::setChoice(chosen); });
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language);
            const QString phrase = SavedPassword::confirmationReason("Главный офис");
            QCOMPARE(phrase, QString(Lang::russian() ? "подключиться к «Главный офис»" : "connect to “Главный офис”"));
            QVERIFY2(phrase.at(0).isLower(), language);
            QVERIFY2(!phrase.endsWith('.'), language);
            QVERIFY2(!phrase.contains('\n'), language);
        }
    }

    // Whom the report must not name: also somebody who has typed a name at a
    // login that failed and was saved nowhere.
    void theReportKnowsWhoseNamesToTakeOut()
    {
        SignInRig rig;
        rig.addServer("Names A", "https://vpn-a.example.test", "ivanov");
        rig.addServer("Names B", "https://vpn-b.example.test");
        QVERIFY(rig.begin());
        QVERIFY(StoredServer::usernames().contains("ivanov"));
        rig.window->showInputPrompt({{"event", "auth"}, {"challenge", "1"}, {"title", "Логин VPN"}, {"secret", false}, {"field", "username"}}, true);
        QInputDialog* question = nullptr;
        QTRY_VERIFY((question = rig.window->findChild<QInputDialog*>()));
        question->setTextValue("p.sidorov"); question->accept();
        QCOMPARE(rig.window->m_reportMemory.vpnUsers(), QStringList{"p.sidorov"});
    }

    // No test and no picture of the preview reaches the password store of the
    // computer it runs on.
    void testsAndPicturesNeverUseThePasswordStoreOfThisComputer()
    {
        // A test with a store of its own puts the closed one back when it is done.
        {
            SignInRig rig;
            QVERIFY(rig.begin());
            QVERIFY(SecretStore::available()); // the store of the rig
        }
        int asked = closedStore()->asked;
        QVERIFY(!SecretStore::available());
        QCOMPARE(closedStore()->asked, asked + 1);

        // The preview has settings of its own and a sample store of its own,
        // from the moment its window is made and for every view it draws,
        // whether the view shows anything of a password or not.
        qApp->setProperty("previewMode", true);
        const auto leave = qScopeGuard([] { qApp->setProperty("previewMode", false); useClosedStore(); Motion::thaw(); });
        {
            OcSettings preview;
            QVERIFY(preview.fileName().contains("Preview"));
            preview.setValue("Settings/language", "ru");
        }
        Motion::freeze(0.4);
        asked = closedStore()->asked;
        for (const auto& view : {"main", "connected", "error", "panel", "panel-off"}) {
            useClosedStore();
            MainWindow window(nullptr, true);
            window.show();
            QVERIFY2(SecretStore::available(), view); // the window of a preview brings the sample store
            useClosedStore();
            QWidget* target = window.previewView(view, 2);
            QVERIFY2(target, view);
            QVERIFY2(SecretStore::available(), view);                           // the sample store answers...
            QVERIFY2(!SecretStore::has("vpn.example.com", 443, "a.ivanov"), view);
            bool answered = false;
            SecretStore::read("vpn.example.com", 443, "a.ivanov", &window, "test",
                [&](SecretStore::Result result, QString password, QString) {
                    answered = true;
                    QCOMPARE(result, SecretStore::Result::Unavailable);         // ...and has nothing to give
                    QVERIFY(password.isEmpty());
                });
            QVERIFY2(answered, view);
        }
        QCOMPARE(closedStore()->asked, asked); // ...and nothing else was asked meanwhile
        // A window that is not a preview leaves the store alone.
        qApp->setProperty("previewMode", false);
        useClosedStore();
        ServiceRig real;
        QVERIFY(real.start(true));
        asked = closedStore()->asked;
        QVERIFY(!SecretStore::available());
        QCOMPARE(closedStore()->asked, asked + 1);
    }

    void thePasswordViewsOfThePreviewAreDrawnFromTheSameWindows()
    {
        qApp->setProperty("previewMode", true);
        const auto leave = qScopeGuard([] {
            qApp->setProperty("previewMode", false);
            useClosedStore();
            Motion::thaw();
        });
        {
            OcSettings preview;
            QVERIFY(preview.fileName().contains("Preview"));
            preview.setValue("Settings/language", "ru");
            preview.setValue("server:Preview office/server", "https://vpn.example.com");
            preview.setValue("server:Preview office/protocol-name", "anyconnect");
        }
        for (const auto& view : {"password", "password-forgotten", "server", "server-password"})
            QVERIFY2(MainWindow::previewViews().contains(view), view);
        MainWindow window(nullptr, true);
        window.show();
        auto profiles = window.findChild<QComboBox*>("serverList");
        QTRY_VERIFY(profiles->findText("Preview office") >= 0);
        profiles->setCurrentIndex(profiles->findText("Preview office"));

        auto asked = window.previewView("password");
        QVERIFY(asked && asked != &window);
        QCOMPARE(asked->objectName(), QString("secretPrompt"));
        auto remember = asked->findChild<QCheckBox*>("secretRemember"); QVERIFY(remember);
        QVERIFY(!remember->isChecked());
        auto hint = asked->findChild<QLabel*>("secretRememberHint"); QVERIFY(hint);
        // Nothing is cut: every line of the window has the height its text needs at its width.
        for (auto label : asked->findChildren<QLabel*>())
            QVERIFY2(label->height() >= label->heightForWidth(label->width()), qPrintable(label->text()));
        QVERIFY(asked->findChild<QDialogButtonBox*>("secretButtons")->geometry().bottom() <= asked->height());
        QVERIFY(!asked->grab().toImage().isNull());

        auto forgotten = window.previewView("password-forgotten");
        QVERIFY(forgotten && forgotten != asked);
        QVERIFY(!forgotten->findChild<QCheckBox*>("secretRemember"));
        QCOMPARE(forgotten->findChild<QLabel*>("secretNote")->text(), QString("Сохранённый пароль не подошёл и забыт."));

        auto plain = window.previewView("server");
        QVERIFY(plain->findChild<QLabel*>("savedPasswordState")->text().startsWith("Не сохранён."));
        auto saved = window.previewView("server-password");
        QCOMPARE(saved->findChild<QLabel*>("savedPasswordState")->text(), QString("Сохранён для логина «a.ivanov»."));
        QVERIFY(saved->findChild<QPushButton*>("forgetPasswordButton")->isEnabled());
        QVERIFY(!saved->grab().toImage().isNull());
        OcSettings preview;
        preview.remove("server:Preview office");
    }

    // ---- 1.6: one server, two kinds of VPN ----

    void theTypeOfTheConnectionIsChosenUnderTheTitle()
    {
        SignInRig rig;
        rig.addServer("Both ways", "https://vpn.example.com");
        rig.addServer("From an old version", "https://old.example.com");
        rig.addServer("Other equipment", "https://gp.example.com");
        {
            OcSettings settings;
            settings.setValue("server:Both ways/protocol-name", "auto");
            settings.setValue("server:Both ways/option-mtu", 1300);
            settings.remove("server:From an old version/protocol-name");
            settings.setValue("server:Other equipment/protocol-name", "gp");
        }
        QVERIFY(rig.begin()); rig.calm();
        auto& window = *rig.window;
        auto servers = window.findChild<QComboBox*>("serverList");
        auto button = window.findChild<QToolButton*>("connectionTypeButton"); QVERIFY(button);
        const auto choose = [&](const char* name) { servers->setCurrentIndex(servers->findText(name)); };

        choose("Both ways");
        QCOMPARE(button->text(), QString("Тип подключения: автоматически"));
        QVERIFY(button->isVisible() && button->isEnabled() && !button->icon().isNull());
        QVERIFY(button->toolTip().contains("Сначала IKEv2"));
        choose("Other equipment");
        QVERIFY2(button->text().contains("GlobalProtect"), qPrintable(button->text()));
        // What an earlier version has saved stays what it was.
        choose("From an old version");
        QCOMPARE(button->text(), QString("Тип подключения: OpenConnect"));

        const auto opened = [&]() -> QMenu* {
            button->click();
            for (auto menu : window.findChildren<QMenu*>("connectionTypeMenu")) if (menu->isVisible()) return menu;
            return nullptr;
        };
        const auto names = [](const QMenu* menu) {
            QStringList result;
            for (auto action : menu->actions()) result << action->text() + (action->isChecked() ? "*" : "");
            return result;
        };
        auto menu = opened(); QVERIFY(menu);
        QCOMPARE(names(menu), (QStringList{"Автоматически", "IKEv2", "OpenConnect*"}));
        menu->close();
        choose("Both ways");
        menu = opened(); QVERIFY(menu);
        QCOMPARE(names(menu), (QStringList{"Автоматически*", "IKEv2", "OpenConnect"}));
        menu->findChild<QAction*>("connectionType_ikev2")->trigger();
        menu->close();
        QCOMPARE(button->text(), QString("Тип подключения: IKEv2"));
        // That one value of that one server has changed.
        QCOMPARE(rig.setting("Both ways", "protocol-name"), QString("ikev2"));
        QCOMPARE(rig.setting("Both ways", "option-mtu"), QString("1300"));
        QCOMPARE(rig.setting("From an old version", "protocol-name"), QString());
        QCOMPARE(rig.setting("Other equipment", "protocol-name"), QString("gp"));

        // The same in the menu of the server, for the row it is opened on.
        std::unique_ptr<QMenu> row(window.serverMenu(servers->findText("Other equipment")));
        auto types = row->findChild<QMenu*>("serverMenuType"); QVERIFY(types && types->isEnabled());
        QCOMPARE(names(types).size(), 4);
        QVERIFY(names(types).last().contains("GlobalProtect") && names(types).last().endsWith("*"));
        types->findChild<QAction*>("connectionType_auto")->trigger();
        QCOMPARE(rig.setting("Other equipment", "protocol-name"), QString("auto"));
        QCOMPARE(button->text(), QString("Тип подключения: IKEv2")); // of the chosen server

        // Connect asks the service for exactly that.
        window.on_connectClicked();
        QTRY_VERIFY(!rig.service.m_pendingProfile.isEmpty());
        QCOMPARE(rig.service.m_pendingProfile.value("protocol").toString(), QString("ikev2"));
    }

    void theTypeOfARunningSessionIsSaid()
    {
        ServiceRig rig; QVERIFY(rig.start(true));
        const auto calm = rig.calm();
        auto& window = *rig.window;
        auto button = window.findChild<QToolButton*>("connectionTypeButton");
        auto details = window.findChild<QLabel*>("connectionTypeLabel");
        auto title = window.findChild<QLabel*>("statusTitleLabel");
        const auto show = [&](const QString& state, const QJsonObject& more) {
            QJsonObject vpn{{"state", state}, {"phase", state == "connected" ? "connected" : "login"}, {"phaseElapsedMs", "1000"}};
            for (auto it = more.begin(); it != more.end(); ++it) vpn.insert(it.key(), it.value());
            auto status = calm; status.insert("vpn", vpn);
            window.applyServiceStatus(status);
        };
        show("connecting", {{"way", QJsonObject{{"type", "ikev2"}, {"automatic", true}}}});
        QCOMPARE(button->text(), QString("IKEv2, выбран автоматически"));
        QVERIFY(!button->isEnabled()); // the choice belongs to the next connection
        show("connecting", {{"way", QJsonObject{{"type", "openconnect"}, {"automatic", true}, {"instead", "silent"}}}});
        QCOMPARE(button->text(), QString("OpenConnect, выбран автоматически"));
        QVERIFY(button->toolTip().contains("не ответил"));
        show("connected", {{"ip", "10.20.4.17"}, {"cstp", "TLS 1.3"}, {"way", QJsonObject{{"type", "openconnect"}, {"automatic", true}, {"instead", "silent"}}}});
        QVERIFY(details->text().contains("IKEv2 не использован: сервер не ответил"));
        show("connected", {{"ip", "10.20.4.17"}, {"way", QJsonObject{{"type", "openconnect"}, {"automatic", true},
            {"instead", "gateway-not-trusted"}, {"detail", "authority: CN=vpn.example.com / CN=Example CA"}}}});
        QVERIFY2(details->text().endsWith("Кем выдан: CN=Example CA."), qPrintable(details->text()));
        show("disconnected", {});
        QVERIFY(details->text().isEmpty());

        const QJsonObject way{{"type", "ikev2"}, {"automatic", false}};
        show("connected", {{"ip", "10.20.4.17"}, {"cstp", "ESP:AES_GCM_16_256/NO_EXT_SEQ"}, {"way", way}});
        QCOMPARE(button->text(), QString("IKEv2"));
        QCOMPARE(details->text(), QString("IKEv2"));
        QCOMPARE(window.findChild<QLabel*>("cipherCSTPLabel")->text(), QString("IPsec · AES-256-GCM"));
        QCOMPARE(title->text(), QString("Подключено"));
        show("connected", {{"ip", "10.20.4.17"}, {"way", way}, {"lost", true}});
        QCOMPARE(title->text(), QString("Переподключение…"));
        QVERIFY(window.findChild<QLabel*>("vpnPhaseLabel")->text().contains("связь восстанавливается"));
        QCOMPARE(window.findChild<PowerButton*>("connectionButton")->toolTip(), QString("Отключиться"));
        show("connected", {{"ip", "10.20.4.17"}, {"way", way}});
        QCOMPARE(title->text(), QString("Подключено"));

        // It does not come back. OpenConnect logs in while the old tunnel still
        // stands; for the window all this is one connection.
        const auto subtitle = [&] { return window.findChild<QLabel*>("vpnPhaseLabel")->text(); };
        const QJsonObject trying{{"type", "ikev2"}, {"automatic", true}, {"trying", "openconnect"}};
        show("connected", {{"ip", "10.20.4.17"}, {"cstp", "ESP:AES_GCM_16_256/NO_EXT_SEQ"}, {"way", trying}, {"lost", true}});
        QCOMPARE(title->text(), QString("Переподключение…"));
        QVERIFY(subtitle().contains("подключаем OpenConnect"));
        QCOMPARE(button->text(), QString("IKEv2, выбран автоматически"));
        QCOMPARE(window.findChild<QLabel*>("cipherCSTPLabel")->text(), QString("IPsec · AES-256-GCM"));
        // It asks for something only a person knows. Nobody answers in time, and
        // the question is void.
        show("connected", {{"ip", "10.20.4.17"}, {"way", trying}, {"lost", true}, {"phase", "credentials"}});
        QVERIFY2(subtitle().startsWith("Ожидание логина или пароля"), qPrintable(subtitle()));
        // "No" is an answer to this question and not the end of the VPN.
        window.m_userDisconnect = false;
        window.handleAuthEvent({{"event", "auth"}, {"challenge", "c0de"}, {"title", "Код"}, {"label", "Code:"}, {"secret", true}});
        QTRY_VERIFY(window.findChild<QDialog*>("secretPrompt") || window.m_authOpen > 0);
        for (auto dialog : window.findChildren<QDialog*>()) if (dialog->isVisible()) dialog->reject();
        QTRY_COMPARE(window.m_authOpen, 0);
        QVERIFY(!window.m_userDisconnect);
        QSignalSpy closed(&window, &MainWindow::cancelAuthDialogs);
        show("connected", {{"ip", "10.20.4.17"}, {"way", QJsonObject{{"type", "ikev2"}, {"automatic", true}}}, {"lost", true}, {"phase", ""}});
        QCOMPARE(closed.size(), 1);
        QVERIFY(subtitle().contains("связь восстанавливается"));
        // It takes long: said once, for whoever has closed the window.
        QVERIFY(window.m_lostAt > 0);
        window.m_lostAt -= 60000;
        show("connected", {{"ip", "10.20.4.17"}, {"way", way}, {"lost", true}});
        QCOMPARE(window.m_lostAt, -1);
        show("connected", {{"ip", "10.20.4.17"}, {"way", way}, {"lost", true}});
        QCOMPARE(window.m_lostAt, -1);
        show("connected", {{"ip", "10.20.4.17"}, {"way", way}});
        QCOMPARE(window.m_lostAt, 0);
        QCOMPARE(closed.size(), 1);
        // It is let in: what belonged to the old tunnel is gone at once.
        const QJsonObject other{{"type", "openconnect"}, {"automatic", true}, {"instead", "lost"}};
        show("connected", {{"way", other}, {"lost", true}});
        QCOMPARE(title->text(), QString("Переподключение…"));
        QVERIFY(subtitle().contains("подключаем OpenConnect"));
        QCOMPARE(button->text(), QString("OpenConnect, выбран автоматически"));
        QCOMPARE(window.findChild<QLabel*>("ipV4Label")->text(), QString());
        QCOMPARE(window.findChild<QLabel*>("cipherCSTPLabel")->text(), QString());
        show("connected", {{"ip", "10.30.0.9"}, {"dns", "10.30.0.1"}, {"cstp", "TLS 1.3 · AES-256-GCM"}, {"dtls", "DTLS 1.2"}, {"way", other}});
        QCOMPARE(title->text(), QString("Подключено"));
        QCOMPARE(window.findChild<QLabel*>("ipV4Label")->text(), QString("10.30.0.9"));
        QCOMPARE(window.findChild<QLabel*>("dnsLabel")->text(), QString("10.30.0.1"));
        QCOMPARE(window.findChild<QLabel*>("cipherCSTPLabel")->text(), QString("TLS 1.3 · AES-256-GCM"));
        QCOMPARE(window.findChild<QLabel*>("cipherDTLSLabel")->text(), QString("DTLS 1.2"));
        QVERIFY2(details->text().contains("связь по нему оборвалась"), qPrintable(details->text()));
        // The fast channel went down: the counters say so, and the status that
        // still has the text of the beginning does not bring it back.
        window.statsChanged("1 MB", "2 MB", "");
        show("connected", {{"ip", "10.30.0.9"}, {"dns", "10.30.0.1"}, {"cstp", "TLS 1.3 · AES-256-GCM"}, {"dtls", "DTLS 1.2"}, {"way", other}});
        QCOMPARE(window.findChild<QLabel*>("cipherDTLSLabel")->text(), QString());

        // The gateway answers, and the network drops the data.
        show("connected", {{"ip", "10.20.4.17"}, {"way", way}, {"stalled", true}});
        QCOMPARE(title->text(), QString("Данные не проходят"));
        QVERIFY2(subtitle().contains("Данные по IKEv2 не приходят"), qPrintable(subtitle()));
        show("connected", {{"ip", "10.20.4.17"}, {"way", trying}, {"stalled", true}, {"lost", true}});
        QCOMPARE(title->text(), QString("Переподключение…"));
        QVERIFY2(subtitle().contains("Данные по IKEv2 не проходят, подключаем OpenConnect"), qPrintable(subtitle()));
        show("connected", {{"ip", "10.20.4.17"}, {"way", way}});
        QCOMPARE(title->text(), QString("Подключено"));

        // The engine is gone while it waited: a Connect like any other.
        show("connecting", {{"way", other}});
        QCOMPARE(title->text(), QString("Подключение…"));
        QCOMPARE(window.findChild<QLabel*>("ipV4Label")->text(), QString());
        QCOMPARE(window.findChild<QLabel*>("downloadLabel")->text(), QString());

        // A service that knows nothing of it: the window says nothing of it.
        show("connected", {{"ip", "10.20.4.17"}});
        QVERIFY(button->isHidden()); QVERIFY(details->text().isEmpty());
    }

    void everyFailureOfIkev2IsExplainedInBothLanguages()
    {
        // Every code the engine and its session can end with, from the sources.
        QSet<QString> codes;
        const auto collect = [&](const QString& name, const QString& pattern) {
            QFile file(QStringLiteral(OCGUI_SOURCE_DIR) + "/src/" + name); QVERIFY2(file.open(QIODevice::ReadOnly), qPrintable(name));
            const QRegularExpression expression(pattern);
            auto match = expression.globalMatch(QString::fromUtf8(file.readAll()));
            while (match.hasNext()) codes << match.next().captured(1);
        };
        collect("Ikev2Session.cpp", "\\{\"([a-z0-9-]+)\", \"[A-Z]");
        collect("Ikev2Session.cpp", "(?:code = |finish\\([^;]*, |impossible\\()\"([a-z0-9-]+)\"");
        collect("ikev2/engine.c", "(?:code = |problem\\(|strcpy\\(engine\\.code[^\"]*)\"([a-z0-9-]+)\"");
        collect("ikev2/engine.c", "\\? \"[a-z-]+\" : \"(not-connected|bad-networks|gateway-refused)\"");
        collect("ikev2/main.c", "finish\\(\"([a-z0-9-]+)\"");
        collect("NetworkService.cpp", "insert\\(\"instead\", \"([a-z-]+)\"");
        collect("NetworkService.cpp", "(?:failed|otherwise)\\(\"([a-z0-9-]+)\"");
        QVERIFY2(codes.size() >= 20 && codes.contains("not-connected"), qPrintable(QStringList(codes.values()).join(' ')));
        // A fault of this program, and nothing anybody else could do about it.
        const QSet<QString> ours{"internal", "no-authorities", "no-crypto", "bad-settings", "crashed", "not-started"};
        QVERIFY(codes.contains("silent") && codes.contains("crashed") && codes.contains("network-settings"));
        static const QRegularExpression russian("[А-Яа-я]");
        const auto restore = qScopeGuard([] { Lang::setChoice("ru"); });
        for (const auto& code : codes) {
            if (code.startsWith("auth-")) continue; // the words of OpenConnect for the same thing
            Lang::setChoice("ru");
            const auto said = MainWindow::vpnEventText("ikev2-" + code, "message", {}), why = ConnectionWay::reason(code);
            QVERIFY2(said.contains(russian) && said != "message", qPrintable(code));
            QVERIFY2(why.contains(russian), qPrintable(code));
            QVERIFY2(ours.contains(code) == why.contains("сбой в модуле приложения"), qPrintable(code + ": " + why));
            Lang::setChoice("en");
            QVERIFY2(!MainWindow::vpnEventText("ikev2-" + code, "message", {}).contains(russian), qPrintable(code));
            QVERIFY2(!ConnectionWay::reason(code).contains(russian), qPrintable(code));
        }
        Lang::setChoice("ru");
        // Whose certificate it was is said as well: that is what an administrator asks for.
        const auto refused = MainWindow::vpnEventText("ikev2-gateway-not-trusted", {}, "authority: CN=vpn.example.com / CN=Example CA");
        QVERIFY2(refused.contains("Пароль не отправлялся") && refused.contains("Кем выдан: CN=Example CA"), qPrintable(refused));
        QVERIFY(MainWindow::vpnEventText("auth-refused", "VPN authentication did not complete.", {}).contains("Вход в VPN не завершён"));
        QCOMPARE(ConnectionWay::cipher("ESP:AES_CBC_256/HMAC_SHA2_256_128/NO_EXT_SEQ"), QString("IPsec · AES-256-CBC · SHA-256"));
        QCOMPARE(ConnectionWay::cipher("ESP:CHACHA20_POLY1305/NO_EXT_SEQ"), QString("IPsec · ChaCha20-Poly1305"));
    }

    void aNewServerFindsTheWayByItself()
    {
        OcSettings settings;
        const auto remove = qScopeGuard([&] { settings.remove("server:new.example.com"); settings.remove("server:second.example.com"); });
        {
            NewProfileDialog dialog;
            auto types = dialog.findChild<QComboBox*>("protocolComboBox");
            QCOMPARE(types->currentText(), QString("Автоматически (рекомендуется)"));
            QCOMPARE(types->itemText(1), QString("IKEv2")); QVERIFY(types->itemText(2).startsWith("OpenConnect"));
            QVERIFY(types->findText("GlobalProtect", Qt::MatchContains) > 2);
            QCOMPARE(types->findText("AnyConnect", Qt::MatchContains), 2); // once, not under two names
            QCOMPARE(types->findText("AnyConnect or", Qt::MatchContains), -1);
            dialog.findChild<QLineEdit*>("lineEditGateway")->setText("new.example.com");
            QVERIFY(QMetaObject::invokeMethod(&dialog, "on_buttonBox_accepted"));
        }
        settings.sync();
        QCOMPARE(settings.value("server:new.example.com/protocol-name").toString(), QString("auto"));
        ServerSettingsDialog dialog({});
        dialog.findChild<QLineEdit*>("gatewayEdit")->setText("second.example.com");
        dialog.save();
        settings.sync();
        QCOMPARE(settings.value("server:second.example.com/protocol-name").toString(), QString("auto"));
        // A type nobody knows is read as before, not turned into another way.
        StoredServer odd; QString name = "new.example.com";
        settings.setValue("server:new.example.com/protocol-name", "no-such-type"); settings.sync();
        ServerSettingsDialog old(name);
        QVERIFY(old.findChild<QComboBox*>("protocolComboBox")->currentText().startsWith("OpenConnect"));
    }

    void onlyTheSettingsOfTheChosenTypeAreShown()
    {
        OcSettings settings;
        const auto remove = qScopeGuard([&] { settings.remove("server:Kinds"); });
        settings.setValue("server:Kinds/server", "https://vpn.example.com"); settings.setValue("server:Kinds/protocol-name", "auto");
        settings.setValue("server:Kinds/option-sni", "front.example.com"); settings.sync();
        ServerSettingsDialog dialog("Kinds");
        dialog.show();
        auto tabs = dialog.findChild<QTabWidget*>("serverSettingsTabs");
        auto type = dialog.findChild<QComboBox*>("protocolComboBox");
        const auto shown = [&] {
            QStringList pages;
            for (int i = 0; i < tabs->count(); ++i) if (tabs->isTabVisible(i)) pages << tabs->tabText(i);
            return pages;
        };
        const auto has = [&](const char* name) { return dialog.findChild<QWidget*>(name)->isVisibleTo(tabs->widget(tabs->currentIndex())); };
        const auto page = [&](const QString& name) { for (int i = 0; i < tabs->count(); ++i) if (tabs->tabText(i) == name) tabs->setCurrentIndex(i); };
        QCOMPARE(shown().size(), 6);
        page("Шифрование"); QVERIFY(has("option_ikev2Name")); QVERIFY(has("tls12OnlyBox")); QVERIFY(has("option_pfs"));
        type->setCurrentIndex(type->findText("IKEv2"));
        QCOMPARE(shown(), (QStringList{"Основное", "Сеть", "Шифрование"}));
        QVERIFY(has("option_ikev2Name")); QVERIFY(!has("tls12OnlyBox")); QVERIFY(!has("option_pfs"));
        page("Сеть"); QVERIFY(has("option_mtu")); QVERIFY(!has("option_baseMtu"));
        page("Основное"); QVERIFY(has("usernameEdit")); QVERIFY(!has("groupnameEdit"));
        type->setCurrentIndex(2);
        QCOMPARE(shown().size(), 6);
        page("Шифрование"); QVERIFY(!has("option_ikev2Name")); QVERIFY(has("tls12OnlyBox"));

        // Hidden is not forgotten.
        type->setCurrentIndex(type->findText("IKEv2"));
        dialog.findChild<QLineEdit*>("option_ikev2Name")->setText("gw.example.com");
        dialog.save();
        settings.sync();
        QCOMPARE(settings.value("server:Kinds/protocol-name").toString(), QString("ikev2"));
        QCOMPARE(settings.value("server:Kinds/option-ikev2Name").toString(), QString("gw.example.com"));
        QCOMPARE(settings.value("server:Kinds/option-sni").toString(), QString("front.example.com"));
    }

    // The question of IKEv2 names the server instead of "Password:"; the
    // remembered password answers it all the same, and a refusal forgets it.
    void aRememberedPasswordAnswersIkev2AsWell()
    {
        SignInRig rig;
        rig.addServer("Both ways", "https://vpn.example.com", "user-1");
        QVERIFY(StoredServer::change_protocol("Both ways", "auto"));
        QVERIFY(rig.begin());
        QVERIFY(rig.connectTo("Both ways"));
        auto first = rig.askPassword("vpn.example.com");
        QVERIFY(rig.typeSecret("secret-1", true));
        QTRY_VERIFY(first.isFinished()); QCOMPARE(first.result(), SignInRig::Answer(true, "secret-1"));
        QVERIFY(rig.connected());
        QTRY_COMPARE(rig.stored("vpn.example.com", 443, "user-1"), QString("secret-1"));
        QVERIFY(rig.disconnect());

        QVERIFY(rig.connectTo("Both ways"));
        auto second = rig.askPassword("vpn.example.com");
        QTRY_VERIFY(second.isFinished()); QCOMPARE(second.result(), SignInRig::Answer(true, "secret-1"));
        // It was not the one: the service asks for both again.
        auto name = rig.askLogin();
        QVERIFY(rig.typeLogin("user-1"));
        QTRY_VERIFY(name.isFinished());
        auto third = rig.askPassword("vpn.example.com");
        QVERIFY(rig.waitSecretPrompt());
        QTRY_COMPARE(rig.stored("vpn.example.com", 443, "user-1"), QString());
        QVERIFY(rig.typeSecret("secret-2"));
        QTRY_VERIFY(third.isFinished()); QCOMPARE(third.result(), SignInRig::Answer(true, "secret-2"));
    }
};

QTEST_MAIN(KillSwitchUiTest)
#include "KillSwitchUiTest.moc"
