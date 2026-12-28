// SPDX-License-Identifier: GPL-2.0-or-later
// What a person sees and does with the block outside the office. The service
// here is a made-up one: it says whatever state a test wants to see and writes
// down what the window asks it for. No firewall, no VPN and no network.
#include "Lang.h"
#include "NetworkClient.h"
#include "OcSettings.h"
#include "SecretStore.h"
#include "config.h"
#include "dialog/LocalSettings.h"
#include "dialog/Motion.h"
#include "dialog/OfficeChoice.h"
#include "dialog/OfficeJournal.h"
#include "dialog/OfficeOpenDialog.h"
#include "dialog/OfficeSettings.h"
#include "dialog/OfficeView.h"
#include "dialog/OutsidePanel.h"
#include "dialog/PortalCard.h"
#include "dialog/PowerButton.h"
#include "dialog/RouteStrip.h"
#include "dialog/ServerListView.h"
#include "dialog/TrayPanel.h"
#include "dialog/mainwindow.h"
#include "logger.h"
#include "openconnect-gui.h"

#include <ctime>
#include <QClipboard>
#include <QComboBox>
#include <QDesktopServices>
#include <QElapsedTimer>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QLocalServer>
#include <QLocalSocket>
#include <QMenu>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QScopeGuard>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QToolButton>
#include <QtTest>
#include <unistd.h>

namespace {

QJsonObject merged(QJsonObject base, const QJsonObject& extra)
{
    for (auto it = extra.begin(); it != extra.end(); ++it) base.insert(it.key(), it.value());
    return base;
}

qint64 now() { return QDateTime::currentSecsSinceEpoch(); }

qint64 at(int hour, int minute, int days = 0)
{
    return QDateTime(QDate::currentDate().addDays(days), QTime(hour, minute)).toSecsSinceEpoch();
}

class FakeService : public QObject {
public:
    struct Command { QString method; QJsonObject params; };
    QList<Command> commands;                      // everything but the regular question for the status
    QHash<QString, QString> refusals;             // the errors commands are answered with
    QHash<QString, QJsonObject> results;
    std::function<void(const Command&)> carryOut; // and everybody told, before the answer, as the real one does
    bool holdAnswers = false;
    QJsonObject firewall, vpn, office, local;

    FakeService()
    {
        blockBySwitch(false);
        session("disconnected");
        connect(&m_server, &QLocalServer::newConnection, this, [this] {
            m_peer = m_server.nextPendingConnection();
            connect(m_peer, &QLocalSocket::readyRead, this, &FakeService::read);
        });
    }
    bool listen(const QString& path) { m_path = path; return m_server.listen(path); }
    void stop()
    {
        m_server.close();
        if (m_peer) m_peer->abort();
    }
    bool startAgain() { return m_server.listen(m_path); }

    QJsonObject status() const
    {
        QJsonObject all{{"schema", 1}, {"service", QJsonObject{{"version", "9.9.9"}, {"pid", "412"}, {"uptimeMs", "1000"}}},
            {"firewall", firewall}, {"vpn", vpn}};
        if (!office.isEmpty()) all.insert("office", office);
        if (!local.isEmpty()) all.insert("local", local);
        return all;
    }
    void say(const QJsonObject& message)
    {
        if (!m_peer) return;
        m_peer->write(QJsonDocument(message).toJson(QJsonDocument::Compact) + '\n');
        m_peer->flush();
    }
    void broadcast() { say({{"event", "status"}, {"status", status()}}); }
    // The oldest command that has not been answered yet.
    void answerHeld(const QString& error = {})
    {
        if (!m_held.isEmpty()) say({{"id", m_held.takeFirst()}, {"result", QJsonObject{{"accepted", true}}}, {"error", error}});
    }

    // ---- states ----
    void blockBySwitch(bool armed)
    {
        firewall = {{"requested", armed}, {"armed", armed}, {"verified", true}, {"busy", false}, {"recoveryRequired", false},
            {"tunnel", false}, {"error", ""}, {"errorAction", ""}, {"errorCode", ""}, {"notice", ""}, {"noticeDetail", ""},
            {"gatewayHost", "vpn.example.com"}, {"gatewayPinned", 2}};
    }
    // Printers and other devices of the network the computer is in.
    // "network" tells it from others; the connection has a name macOS does not know, so it is shown as it is.
    void devices(bool here, bool canAdd, int networks, const QString& why = {}, bool available = true, const QString& network = QStringLiteral("5f2c19ab"))
    {
        local = {{"available", available}, {"why", why}, {"here", here}, {"canAdd", canAdd}, {"networks", networks},
            {"network", network}, {"link", network.isEmpty() ? "" : "Ethernet 2"}};
    }
    // One of the positions "never" and "always" on a computer that knows the office.
    void mode(const QString& mode, const QJsonObject& more = {})
    {
        blockBySwitch(mode == QLatin1String("always"));
        office = merged({{"available", true}, {"mode", mode}, {"method", "exception"}, {"observe", false}, {"locked", false},
            {"waiting", false}, {"place", ""}, {"why", ""}, {"link", ""}, {"closedLinks", QJsonArray()}, {"fromMemory", false},
            {"arrival", ""}, {"until", 0}, {"openReason", ""}, {"checkingMs", 0}, {"lastOffice", double(at(9, 12))},
            {"wouldClose", 0}, {"policyVersion", 3}, {"policyError", ""}}, more);
    }
    // The mode "outside the office" in force. Its rules are loaded everywhere,
    // in the office as well.
    void place(const QString& place, const QJsonObject& more = {})
    {
        const bool outside = place == QLatin1String("outside");
        mode("outside", merged({{"place", place}, {"link", "test0"}, {"why", outside ? "silent" : ""},
            {"arrival", outside ? "run-1" : ""}}, more));
        firewall.insert("requested", true);
        firewall.insert("armed", true);
        firewall.insert("tunnel", vpn.value("state").toString() == QLatin1String("connected"));
    }
    void opened(qint64 until, const QString& reason = "vpn")
    {
        place("opened", {{"until", double(until)}, {"openReason", reason}});
    }
    void session(const QString& state)
    {
        const bool up = state == QLatin1String("connected");
        vpn = {{"state", state}, {"phaseElapsedMs", "0"}};
        if (up) vpn.insert("ip", "10.20.4.17");
        firewall.insert("tunnel", up);
    }

private:
    void read()
    {
        while (m_peer && m_peer->canReadLine()) {
            const auto message = QJsonDocument::fromJson(m_peer->readLine()).object();
            const int id = message.value("id").toInt();
            const Command command{message.value("method").toString(), message.value("params").toObject()};
            if (command.method == QLatin1String("status")) {
                say({{"id", id}, {"result", status()}, {"error", ""}});
                continue;
            }
            commands << command;
            if (holdAnswers) { m_held << id; continue; }
            const auto refusal = refusals.value(command.method);
            if (refusal.isEmpty() && carryOut) { carryOut(command); broadcast(); }
            say({{"id", id}, {"result", results.value(command.method, {{"accepted", true}})}, {"error", refusal}});
        }
    }

    QLocalServer m_server;
    QPointer<QLocalSocket> m_peer;
    QString m_path;
    QList<int> m_held;
};

// No password store of the machine that runs the tests is ever asked.
class NoSecretStore : public SecretStore::Backend {
public:
    bool available() const override { return false; }
    QString confirmationName(bool) const override { return {}; }
    bool save(const QString&, const QString&, QString*) override { return false; }
    bool has(const QString&) const override { return false; }
    void remove(const QString&) override {}
    void read(const QString&, QWidget*, const QString&, std::function<void(SecretStore::Result, QString, QString)> done) override
    {
        done(SecretStore::Result::Unavailable, {}, {});
    }
};

// The page the service has asked for, and no other: see PortalCheck.
#ifdef Q_OS_WIN
constexpr auto signInPage = "http://www.msftconnecttest.com/connecttest.txt";
#else
constexpr auto signInPage = "http://captive.apple.com/hotspot-detect.html";
#endif

// Stands in for the browser.
class Browser : public QObject {
    Q_OBJECT
public:
    QList<QUrl> pages;
    Browser() { QDesktopServices::setUrlHandler("http", this, "open"); }
    ~Browser() override { QDesktopServices::unsetUrlHandler("http"); }
public slots:
    void open(const QUrl& page) { pages << page; }
};

// The texts of a window that do not fit into the place they have.
QStringList cutTexts(const QWidget* root)
{
    QStringList cut;
    for (const auto label : root->findChildren<QLabel*>()) {
        if (!label->isVisibleTo(root) || label->text().isEmpty() || label->width() <= 0) continue;
        const bool high = label->height() < (label->wordWrap() ? label->heightForWidth(label->width()) : label->sizeHint().height());
        const bool wide = !label->wordWrap() && label->width() < label->sizeHint().width();
        if (high || wide) cut << label->objectName() + ": " + label->text();
    }
    for (const auto button : root->findChildren<QAbstractButton*>()) {
        if (!button->isVisibleTo(root) || button->text().isEmpty()) continue;
        QFont heavy = button->font();
        heavy.setWeight(QFont::DemiBold); // the chosen one of the three positions
        const int needed = button->objectName().startsWith("officeMode_") ? QFontMetrics(heavy).horizontalAdvance(button->text()) + 4
            : qobject_cast<const QPushButton*>(button) ? button->sizeHint().width() : 0;
        if (button->width() < needed) cut << button->objectName() + ": " + button->text();
    }
    return cut;
}

} // namespace

class OfficeUiTest : public QObject {
    Q_OBJECT
    QTemporaryDir settingsDirectory;

    // The main window with its icon, connected to a made-up service.
    struct Rig {
        QTemporaryDir directory;
        FakeService service;
        QPointer<NetworkClient> client;
        std::unique_ptr<MainWindow> window;

        bool start(bool shown = true)
        {
            if (!service.listen(directory.filePath("s"))) return false;
            return open(shown);
        }
        // The application is started, for the first time or once more.
        bool open(bool shown)
        {
            window.reset();
            client = new NetworkClient(nullptr, directory.filePath("s"), getuid());
            window = std::make_unique<MainWindow>(nullptr, true, QString(), nullptr, client);
            if (shown) window->show();
            return QTest::qWaitFor([this] { return client->available() && !window->m_serviceStatus.isEmpty(); }, 5000);
        }
        // The service is back. The client would look for it once a second.
        bool serviceReturns()
        {
            if (!service.startAgain()) return false;
            client->start();
            return QTest::qWaitFor([this] { return !window->m_serviceLost; }, 5000);
        }
        // Everything the service has said so far has been received, and what
        // follows from it has been done.
        bool drain()
        {
            bool received = false;
            QEventLoop loop; // QTest::qWaitFor() sleeps between two looks, and this is asked for hundreds of times
            client->request("status", {}, [&](const QJsonObject&, const QString&) { received = true; loop.quit(); });
            QTimer::singleShot(5000, &loop, &QEventLoop::quit);
            if (!received) loop.exec();
            QCoreApplication::processEvents();
            return received;
        }
        // The service says how things are now.
        bool deliver() { service.broadcast(); return drain(); }

        QString text(const char* label) const { return window->findChild<QLabel*>(label)->text(); }
        QString title() const { return text("statusTitleLabel"); }
        QString subtitle() const { return text("vpnPhaseLabel"); }
        QString line() const { return text("killSwitchStatusLabel"); }
        QString errorCard() const { return text("vpnErrorLabel"); }
        QPushButton* button(const char* name) const { return window->findChild<QPushButton*>(name); }
        QPushButton* wayOut() const { return button("killSwitchOffButton"); }
        OfficeChoice* choice() const { return window->findChild<OfficeChoice*>("officeChoice"); }
        QAbstractButton* position(const QString& mode) const { return choice()->findChild<QAbstractButton*>("officeMode_" + mode); }
        TrayPanel* panel() const { return window->m_trayPanel; }
        OutsidePanel* outside() const { return window->m_outsidePanel; }
        bool explains() const { return outside() && outside()->isVisible(); }
        bool explains(OutsidePanel::Kind kind) const { return explains() && outside()->kind() == kind; }
        OfficeOpenDialog* question() const { return window->m_openDialog && window->m_openDialog->isVisible() ? window->m_openDialog.data() : nullptr; }
        QAction* menuItem() const { return window->findChild<QAction*>("openWithoutVpnAction"); }
        FakeService::Command last() const { return service.commands.isEmpty() ? FakeService::Command() : service.commands.last(); }
        // A session that was up ends by itself, told the way the service tells it.
        bool loseSession(const QString& error = "The VPN session timed out")
        {
            service.session("disconnecting");
            if (!deliver()) return false;
            service.say({{"event", "error"}, {"message", error}});
            service.session("disconnected");
            return deliver() && drain();
        }
    };

    static QString logged()
    {
        QString all;
        for (const auto& message : Logger::instance().getMessages()) all += message.text + '\n';
        return all;
    }
    static QStringList methods(const Rig& rig)
    {
        QStringList names;
        for (const auto& command : rig.service.commands) names << command.method;
        return names;
    }

private slots:
    void initTestCase()
    {
        QCoreApplication::setApplicationName("OpenConnect office UI test");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDirectory.path());
        QVERIFY(OcSettings().fileName().startsWith(settingsDirectory.path() + '/'));
        SecretStore::setBackendForTests(std::make_shared<NoSecretStore>());
        Motion::overrideSystem(0); // by what the tests say, not by a setting of this machine
    }

    // Every test starts on a computer that has explained nothing yet, with one server.
    void init()
    {
        OcSettings settings;
        settings.clear();
        settings.setValue("server:Example VPN/server", "https://vpn.example.com");
        settings.setValue("server:Example VPN/protocol-name", "anyconnect");
        settings.setValue("Profiles/currentIndex", 0);
        settings.setValue("Settings/language", "ru");
        settings.sync();
        Lang::setChoice("ru");
        OutsidePanel::overrideScreenTaken(0);
        Logger::instance().clear();
    }

    // ---- nothing new without the office ----

    void withoutTheOfficeEverythingIsAsBefore()
    {
        Rig rig; QVERIFY(rig.start(false));
        auto& window = *rig.window;
        const auto asBefore = [&] {
            return rig.choice()->isHidden() && window.findChild<QLabel*>("officeModeText")->isHidden()
                && !window.findChild<QWidget*>("killSwitchCheckBox")->isHidden()
                && rig.panel()->choice->isHidden() && rig.panel()->modeText->isHidden() && !rig.panel()->killSwitch->isHidden()
                && !rig.menuItem()->isVisible() && !rig.explains();
        };
        QVERIFY(asBefore());
        for (const bool armed : {true, false}) {
            rig.service.blockBySwitch(armed);
            QVERIFY(rig.deliver());
            QVERIFY(asBefore());
            QCOMPARE(rig.title(), armed ? QString("Сеть заблокирована") : QString("Не подключено"));
            QCOMPARE(rig.line(), armed ? QString("Включено — без VPN сеть закрыта.") : QString("Выключено — интернет работает и без VPN."));
            QCOMPARE(rig.wayOut()->isHidden(), !armed);
            QCOMPARE(rig.wayOut()->text(), QString("Снять блокировку"));
            QCOMPARE(rig.wayOut()->property("role").toString(), QString("danger"));
            QCOMPARE(rig.panel()->blockOff->text(), QString("Снять блокировку"));
        }
        // A file that was refused before it ever worked is no office either.
        rig.service.blockBySwitch(true);
        rig.service.office = {{"available", false}, {"mode", "outside"}, {"place", "outside"}, {"arrival", "run-1"},
            {"policyError", "office.json is not valid JSON"}};
        QVERIFY(rig.deliver());
        QVERIFY(asBefore());
        QCOMPARE(rig.title(), QString("Сеть заблокирована"));
        rig.wayOut()->click();
        QVERIFY(rig.drain());
        QCOMPARE(methods(rig), QStringList{"firewall"});
        QCOMPARE(rig.last().params.value("enabled"), QJsonValue(false));
        // The settings offer to set it up, and nothing else of it.
        bool looked = false;
        QTimer::singleShot(0, &window, [&] {
            auto settings = window.findChild<QDialog*>("preferencesDialog");
            auto change = settings ? settings->findChild<QPushButton*>("officeNetworkButton") : nullptr;
            looked = change && change->text() == QString("Настроить…") && !settings->findChild<QWidget*>("officeObserveBox")
                && !settings->findChild<QWidget*>("officeInfo") && settings->findChild<QTabWidget*>("preferencesTabs")->currentIndex() == 0;
            if (settings) settings->reject();
        });
        window.showPreferences();
        QVERIFY(looked);
        // The office is taken away again: back to the switch.
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QVERIFY(!asBefore());
        rig.service.blockBySwitch(true);
        rig.service.office = {};
        QVERIFY(rig.deliver());
        QVERIFY(asBefore());
        QCOMPARE(rig.title(), QString("Сеть заблокирована"));
        QCOMPARE(rig.line(), QString("Включено — без VPN сеть закрыта."));
    }

    // ---- what is said, in every state ----

    void everyStateIsSaidInTheWindowThePanelAndTheMenu()
    {
        const QString closed = "Сеть заблокирована", open = "Открыть без VPN…", shut = "Закрыть сейчас", off = "Снять блокировку";
        struct Row {
            const char* name;
            std::function<void(FakeService&)> state;
            QString title, subtitle, line, button; // no button: empty
            bool lock;                             // in the corner of the icon next to the clock
            QString menu;                          // the item of the menu, no item: empty
        };
        const QList<Row> rows{
            {"never", [](FakeService& s) { s.mode("never"); }, "Не подключено", "Выберите сервер и нажмите кнопку.",
                "Интернет работает и без VPN.", {}, false, {}},
            {"always", [](FakeService& s) { s.mode("always"); }, closed, "Включена блокировка. Сеть откроется после подключения к VPN.",
                "Интернет работает только через VPN, в офисе тоже.", off, true, {}},
            {"office", [](FakeService& s) { s.place("office"); }, "Офисная сеть", "Интернет открыт, VPN не нужен.",
                "Вы в офисной сети, интернет открыт.", {}, false, {}},
            {"office without rules", [](FakeService& s) { s.place("office", {{"method", "watch"}}); s.firewall.insert("armed", false); },
                "Офисная сеть", "Интернет открыт, VPN не нужен.", "Вы в офисной сети, интернет открыт.", {}, false, {}},
            {"outside", [](FakeService& s) { s.place("outside"); }, closed, "Это не офисная сеть. Подключитесь к VPN, и интернет откроется.",
                "Это не офисная сеть: без VPN интернет закрыт.", open, true, open},
            {"other connection", [](FakeService& s) { s.place("outside", {{"why", "other-connection"}, {"link", "Phone"}}); }, closed,
                "Компьютер выходит в интернет не через офисную сеть, а через «Phone». Отключите это подключение или подключитесь к VPN.",
                "Без VPN интернет закрыт.", open, true, open},
            {"second connection", [](FakeService& s) { s.place("outside", {{"why", "second-connection"}, {"link", "Phone"}}); }, closed,
                "Вместе с офисной сетью подключено «Phone», поэтому закрыто всё. Отключите это подключение или подключитесь к VPN.",
                "Без VPN интернет закрыт.", open, true, open},
            {"a login page", [](FakeService& s) { s.place("outside", {{"portal", "login"}}); }, closed,
                "Это не офисная сеть. Сначала войдите в Wi-Fi, потом подключитесь к VPN.",
                "Это не офисная сеть: без VPN интернет закрыт.", open, true, open},
            {"a login page over another connection", [](FakeService& s) { s.place("outside", {{"portal", "login"}, {"why", "other-connection"}, {"link", "Phone"}}); }, closed,
                "Компьютер выходит в интернет не через офисную сеть, а через «Phone». Отключите это подключение или подключитесь к VPN.",
                "Без VPN интернет закрыт.", open, true, open},
            {"signed in", [](FakeService& s) { s.opened(at(15, 40), "portal"); s.office.insert("portal", "done"); }, "Интернет открыт без VPN",
                "До 15:40. Закроется раньше, если сменится сеть или подключится VPN.",
                "Открыт вручную до 15:40 или до смены сети.", shut, false, "Закрыть интернет сейчас"},
            {"opened by hand", [](FakeService& s) { s.opened(at(15, 40)); }, "Интернет открыт без VPN",
                "До 15:40. Закроется раньше, если сменится сеть или подключится VPN.",
                "Открыт вручную до 15:40 или до смены сети.", shut, false, "Закрыть интернет сейчас"},
            {"opened for support", [](FakeService& s) { s.opened(at(14, 20, 1), "support"); }, "Интернет открыт без VPN",
                "Блокировка снята до 14:20 " + QDate::currentDate().addDays(1).toString("dd.MM") + ". Потом включится сама.",
                "Блокировка снята до 14:20 " + QDate::currentDate().addDays(1).toString("dd.MM") + ".", shut, false, "Закрыть интернет сейчас"},
            {"offline", [](FakeService& s) { s.place("offline"); }, "Нет сети", "Подключитесь к Wi-Fi или кабелю.", "Нет сети.", {}, false, {}},
            {"checking", [](FakeService& s) { s.place("checking", {{"checkingMs", 4000}}); }, "Проверяем сеть…",
                "До ответа интернет закрыт. Обычно это несколько секунд.", "Проверяем, офисная ли это сеть…", open, false, open},
            {"checking, but the block could not be loaded", [](FakeService& s) {
                    s.place("checking", {{"checkingMs", 4000}});
                    s.firewall = merged(s.firewall, {{"armed", false}, {"error", "pfctl timed out"}, {"errorAction", "enable"}});
                }, "Проверяем сеть…", "Обычно это несколько секунд.", {}, open, false, open},
            {"waiting", [](FakeService& s) { s.mode("never", {{"mode", "outside"}, {"waiting", true}}); }, "Не подключено",
                "Выберите сервер и нажмите кнопку.", "Включится сам, когда ноутбук первый раз окажется в офисной сети.", {}, false, {}},
            {"waiting, always before", [](FakeService& s) { s.mode("always", {{"mode", "outside"}, {"waiting", true}}); }, closed,
                "Включена блокировка. Сеть откроется после подключения к VPN.",
                "Включено — без VPN сеть закрыта. Включится сам, когда ноутбук первый раз окажется в офисной сети.", off, true, {}},
            {"locked", [](FakeService& s) { s.place("outside", {{"locked", true}}); }, closed,
                "Это не офисная сеть. Подключитесь к VPN, и интернет откроется.",
                "Это не офисная сеть: без VPN интернет закрыт. Режим задан администратором.", open, true, open},
            {"the office could not be opened", [](FakeService& s) {
                    s.place("office");
                    s.firewall.insert("error", "The office exceptions could not be applied: pfctl: syntax error");
                }, closed, "Это офисная сеть, но открыть её не удалось. Подключитесь к VPN, и интернет откроется.",
                "Не удалось открыть сеть в правилах блокировки: pfctl: syntax error", off, true, {}},
            {"...which is of no interest elsewhere", [](FakeService& s) {
                    s.place("outside");
                    s.firewall.insert("error", "The office exceptions could not be applied: pfctl: syntax error");
                }, closed, "Это не офисная сеть. Подключитесь к VPN, и интернет откроется.",
                "Это не офисная сеть: без VPN интернет закрыт.", open, true, open},
            {"the internet could not be opened by hand", [](FakeService& s) {
                    s.opened(at(15, 40), "portal");
                    s.firewall.insert("error", "The office exceptions could not be applied: pfctl: syntax error"); s.firewall.insert("errorAction", "enable");
                }, closed, "Открыть интернет не удалось. Подключитесь к VPN или снимите блокировку.",
                "Не удалось открыть сеть в правилах блокировки: pfctl: syntax error", off, true, {}},
            {"the rules could not be removed for support", [](FakeService& s) {
                    s.opened(at(14, 20, 1), "support");
                    s.office.insert("closedLinks", QJsonArray{"test0"});
                    s.firewall.insert("error", "pfctl timed out"); s.firewall.insert("errorAction", "disable");
                }, closed, "Открыть интернет не удалось. Подключитесь к VPN или снимите блокировку.", {}, off, true, {}},
            {"...while the office is open in them", [](FakeService& s) {
                    s.opened(at(14, 20, 1), "support");
                    s.firewall.insert("error", "pfctl timed out"); s.firewall.insert("errorAction", "disable");
                }, "Интернет открыт без VPN", "Блокировка снята до 14:20 " + QDate::currentDate().addDays(1).toString("dd.MM") + ". Потом включится сама.",
                {}, off, false, {}},
            {"the rules could not be removed in the office", [](FakeService& s) {
                    s.place("office", {{"method", "watch"}});
                    s.firewall.insert("error", "pfctl timed out"); s.firewall.insert("errorAction", "disable");
                }, closed, "Это офисная сеть, но открыть её не удалось. Подключитесь к VPN, и интернет откроется.", {}, off, true, {}},
            {"...but nobody has seen them since", [](FakeService& s) {
                    s.place("office", {{"method", "watch"}});
                    s.firewall.insert("error", "Cannot write boot.json: No space left on device"); s.firewall.insert("errorAction", "disable");
                    s.firewall.insert("verified", false);
                }, "Офисная сеть", "Интернет открыт, VPN не нужен.", {}, off, false, {}},
            {"the firewall failed", [](FakeService& s) {
                    s.place("outside");
                    s.firewall.insert("error", "pfctl timed out"); s.firewall.insert("errorAction", "enable");
                }, closed, "Это не офисная сеть. Подключитесь к VPN, и интернет откроется.", {}, off, true, {}},
        };
        Rig rig; QVERIFY(rig.start());
        auto& window = *rig.window;
        const auto type = window.findChild<QToolButton*>("connectionTypeButton"); QVERIFY(type);
        // Forwards and backwards: a state must not depend on the one before it.
        for (int step = 0; step < 2 * rows.size(); ++step) {
            const auto& row = step < rows.size() ? rows[step] : rows[2 * rows.size() - 1 - step];
            const auto where = QByteArray("state: ") + row.name;
            row.state(rig.service);
            QVERIFY(rig.deliver());
            window.syncTrayPanel();
            const auto panel = rig.panel();
            QVERIFY2(rig.title() == row.title, where + ", title: " + rig.title().toUtf8());
            QVERIFY2(rig.subtitle() == row.subtitle, where + ", subtitle: " + rig.subtitle().toUtf8());
            if (!row.line.isEmpty()) QVERIFY2(rig.line() == row.line, where + ", line: " + rig.line().toUtf8());
            QVERIFY2(rig.wayOut()->isHidden() == row.button.isEmpty(), where);
            if (!row.button.isEmpty()) QVERIFY2(rig.wayOut()->text() == row.button, where + ", button: " + rig.wayOut()->text().toUtf8());
            // The panel of the icon says the same.
            QVERIFY2(panel->title->text() == row.title, where);
            QVERIFY2(row.subtitle.startsWith(panel->subtitle->text().chopped(1)) || panel->subtitle->text() == row.subtitle,
                where + ", panel: " + panel->subtitle->text().toUtf8());
            QVERIFY2(panel->blockOff->isHidden() == row.button.isEmpty(), where);
            if (!row.button.isEmpty()) QVERIFY2(panel->blockOff->text() == row.button, where);
            QCOMPARE(panel->blockOff->property("role"), rig.wayOut()->property("role"));
            // The icon and its menu.
            QVERIFY2(window.m_trayIconKind == (row.lock ? 2 : 0), where);
            QVERIFY2(rig.menuItem()->isVisible() == !row.menu.isEmpty(), where);
            if (!row.menu.isEmpty()) QVERIFY2(rig.menuItem()->text() == row.menu, where + ", menu: " + rig.menuItem()->text().toUtf8());
            // The three positions, or the name of the mode somebody else has set.
            const bool locked = rig.service.office.value("locked").toBool();
            QVERIFY2(rig.choice()->isHidden() == locked && panel->choice->isHidden() == locked, where);
            QVERIFY2(window.findChild<QLabel*>("officeModeText")->isHidden() != locked && panel->modeText->isHidden() != locked, where);
            QCOMPARE(rig.choice()->mode(), rig.service.office.value("mode").toString());
            QCOMPARE(panel->choice->mode(), rig.choice()->mode());
            QVERIFY2(window.findChild<QWidget*>("killSwitchCheckBox")->isHidden() && panel->killSwitch->isHidden(), where);
            // How to connect can be chosen wherever the computer is.
            QVERIFY2(!type->isHidden() && type->isEnabled() && !type->text().isEmpty(), where + ", no type of connection");
        }
        QCOMPARE(window.findChild<QLabel*>("officeModeText")->text(), QString("Никогда")); // the last state is "never"

        // The same with a VPN: the way out of the block is not needed.
        rig.service.session("connected");
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        QCOMPARE(rig.title(), QString("Подключено"));
        QCOMPARE(rig.line(), QString("Это не офисная сеть: интернет идёт через VPN."));
        QVERIFY(rig.wayOut()->isHidden() && !rig.menuItem()->isVisible());
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QCOMPARE(rig.title(), QString("Подключено"));
        QCOMPARE(rig.line(), QString("Вы в офисной сети, интернет открыт."));
    }

    // Nobody notices the program in the office, although its
    // rules are loaded there.
    void theOfficeLooksAsCalmAsABlockThatIsOff()
    {
        Rig rig; QVERIFY(rig.start());
        auto& window = *rig.window;
        rig.service.mode("never");
        QVERIFY(rig.deliver());
        const auto settle = [&] {
            const auto button = window.findChild<PowerButton*>("connectionButton");
            const auto strip = window.findChild<RouteStrip*>("routeStrip");
            return QTest::qWaitFor([=] { return !button->animating() && !strip->animating(); }, 3000);
        };
        QVERIFY(settle());
        const auto icon = window.m_trayIcon->icon().cacheKey();
        const auto button = window.findChild<PowerButton*>("connectionButton")->grab().toImage();
        const auto quit = window.findChild<QAction*>("actionQuit")->text();

        rig.service.place("office");
        QVERIFY(rig.deliver());
        QVERIFY(rig.service.firewall.value("armed").toBool());
        QVERIFY(settle());
        QCOMPARE(window.m_trayIcon->icon().cacheKey(), icon);
        QCOMPARE(window.findChild<PowerButton*>("connectionButton")->grab().toImage(), button);
        QCOMPARE(window.findChild<RouteStrip*>("routeStrip")->mode(), RouteStrip::Mode::Direct);
        QCOMPARE(window.findChild<QAction*>("actionQuit")->text(), quit);
        QVERIFY(rig.panel()->quitNote->isHidden());
        bool asked = false;
        QTimer answer; answer.setSingleShot(true); // or a question would wait here for ever
        connect(&answer, &QTimer::timeout, this, [&] {
            if (auto box = QApplication::activeModalWidget()) { asked = true; box->close(); }
        });
        answer.start(0);
        QVERIFY(window.confirmQuitWhileBlocked() && !asked);
        answer.stop();
        QVERIFY(window.findChild<QWidget*>("noticeCard")->isHidden());
        QCOMPARE(window.m_trayIcon->toolTip(), QString("Офисная сеть, интернет открыт"));
        QVERIFY(!logged().contains("VPN-соединение прервано"));
        // No server carries a lock: none of them is the only way out.
        const auto servers = window.findChild<QComboBox*>("serverList");
        for (int row = 0; row < servers->count(); ++row)
            QVERIFY(!servers->itemData(row, Qt::AccessibleDescriptionRole).toString().contains("блокировк"));
    }

    // Closing asks no name server. That nobody has looked for the address of the
    // VPN server yet is no failure, and Connect looks for it.
    void anAddressNobodyAskedForIsNotMissing()
    {
        Rig rig; QVERIFY(rig.start());
        const auto card = rig.window->findChild<QWidget*>("noticeCard");
        const auto say = [&](const char* detail) {
            rig.service.firewall.insert("gatewayPinned", 0);
            rig.service.firewall.insert("notice", "gateway-unresolved"); rig.service.firewall.insert("noticeDetail", detail);
            return rig.deliver();
        };
        rig.service.place("outside");
        QVERIFY(say("the name has not been looked up yet"));
        QCOMPARE(rig.title(), QString("Сеть заблокирована"));
        QVERIFY2(card->isHidden(), qPrintable(rig.text("noticeLabel")));
        // Asked, and without an answer: that is said.
        QVERIFY(say("3 DNS servers asked, none answered"));
        QVERIFY(!card->isHidden());
        QVERIFY(rig.text("noticeLabel").startsWith("Не удалось узнать адрес сервера"));
        // The older switch says what it always said.
        rig.service.mode("always");
        QVERIFY(say("the name has not been looked up yet"));
        QVERIFY(!card->isHidden());
    }

    // Closed outside: as clear as the block is today.
    void outsideTheOfficeQuittingAsksAndSaysHowItOpensAgain()
    {
        Rig rig; QVERIFY(rig.start());
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        QVERIFY(rig.window->findChild<QAction*>("actionQuit")->text().contains("блокировка останется"));
        QVERIFY(!rig.panel()->quitNote->isHidden());
        const auto ask = [&] {
            QString said;
            QTimer::singleShot(0, rig.window.get(), [&said] {
                for (auto widget : QApplication::topLevelWidgets())
                    if (auto box = qobject_cast<QMessageBox*>(widget); box && box->objectName() == "quitWhileBlockedBox") {
                        said = box->informativeText();
                        box->findChild<QAbstractButton*>("quitWhileBlockedCancel")->click();
                    }
            });
            const bool quits = rig.window->confirmQuitWhileBlocked();
            return quits ? QString("quits") : said;
        };
        auto said = ask();
        QVERIFY2(said.contains("офисную сеть") && said.contains("«Открыть без VPN…»"), qPrintable(said));
        QVERIFY(!said.contains("снимите блокировку"));
        rig.service.session("connected");
        QVERIFY(rig.deliver());
        said = ask();
        QVERIFY2(said.contains("VPN отключится") && said.contains("офисную сеть"), qPrintable(said));
        QVERIFY(!said.contains("Открыть без VPN"));
        // With a firewall in trouble the button is another one, and so is the way it names.
        rig.service.session("disconnected");
        rig.service.place("outside");
        rig.service.firewall = merged(rig.service.firewall, {{"error", "pfctl timed out"}, {"errorAction", "enable"}});
        rig.window->m_wasConnected = false;
        QVERIFY(rig.deliver());
        QCOMPARE(rig.wayOut()->text(), QString("Снять блокировку"));
        said = ask();
        QVERIFY2(said.contains("сначала снимите блокировку") && !said.contains("Открыть без VPN"), qPrintable(said));
        // Without the mode the question is the one of before.
        rig.service.session("disconnected");
        rig.service.mode("always");
        QVERIFY(rig.deliver());
        QVERIFY(ask().contains("сначала снимите блокировку"));
    }

    void aShortCheckKeepsWhatWasThere()
    {
        Rig rig; QVERIFY(rig.start());
        const auto check = [&](int ms) {
            rig.service.place("checking", {{"checkingMs", ms}});
            return rig.deliver();
        };
        // From the office: calm for three seconds, then it says what it does.
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QVERIFY(check(100));
        QCOMPARE(rig.title(), QString("Офисная сеть"));
        QCOMPARE(rig.line(), QString("Вы в офисной сети, интернет открыт."));
        QCOMPARE(rig.window->m_trayIconKind, 0);
        QVERIFY(rig.wayOut()->isHidden());
        QVERIFY(check(3000));
        QCOMPARE(rig.title(), QString("Проверяем сеть…"));
        QCOMPARE(rig.window->m_trayIconKind, 0); // not known is no alarm
        QVERIFY(!rig.wayOut()->isHidden());      // but nobody waits before a closed door
        // From outside: closed until the office is found, no flicker in between.
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        QVERIFY(check(100));
        QCOMPARE(rig.title(), QString("Сеть заблокирована"));
        QCOMPARE(rig.window->m_trayIconKind, 2);
        QCOMPARE(rig.wayOut()->text(), QString("Открыть без VPN…"));
        // The three seconds pass between two answers of the service.
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        QVERIFY(check(2950));
        QCOMPARE(rig.title(), QString("Сеть заблокирована"));
        QTRY_COMPARE_WITH_TIMEOUT(rig.title(), QString("Проверяем сеть…"), 1000);
        // Known again before the time was up: nothing is left of the check.
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QVERIFY(check(2950));
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QTest::qWait(80);
        QCOMPARE(rig.title(), QString("Офисная сеть"));
        // The first thing the window ever hears: closed or not, no red.
        Rig fresh;
        fresh.service.place("checking", {{"checkingMs", 100}});
        QVERIFY(fresh.start());
        QCOMPARE(fresh.title(), QString("Проверяем сеть…"));
        QCOMPARE(fresh.window->m_trayIconKind, 0);
    }

    // ---- the choice ----

    void everyChoiceSendsItsCommand()
    {
        Rig rig; QVERIFY(rig.start());
        auto& window = *rig.window;
        rig.service.mode("never");
        QVERIFY(rig.deliver());
        // The service carries it out and says so before it answers.
        rig.service.carryOut = [&](const FakeService::Command& command) {
            const auto mode = command.params.value("mode").toString();
            if (mode == "outside") rig.service.place("office"); else rig.service.mode(mode);
        };
        rig.position("outside")->click();
        QCOMPARE(rig.choice()->mode(), QString("outside")); // at once, not when the answer comes
        QCOMPARE(rig.line(), QString("Включаем режим «Вне офиса»…"));
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().method, QString("office"));
        QCOMPARE(rig.last().params, (QJsonObject{{"mode", "outside"}, {"gateway", "https://vpn.example.com"}}));
        QCOMPARE(rig.title(), QString("Офисная сеть"));
        QVERIFY(!rig.explains()); // whoever has just chosen it needs no introduction
        rig.position("always")->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().params, (QJsonObject{{"mode", "always"}, {"gateway", "https://vpn.example.com"}}));
        QCOMPARE(rig.title(), QString("Сеть заблокирована"));
        // The position that is chosen already asks for nothing.
        const int sent = rig.service.commands.size();
        rig.position("always")->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.service.commands.size(), sent);

        // "Never" is asked about first, in the window and in the panel alike.
        rig.position("never")->click();
        auto card = window.findChild<QWidget*>("confirmCard");
        QVERIFY(!card->isHidden());
        QCOMPARE(rig.text("confirmLabel"), QString("Интернет будет открыт в любой сети, и без VPN тоже. Выключить блокировку?"));
        QCOMPARE(rig.button("killSwitchConfirmButton")->text(), QString("Выключить"));
        // Nothing has been decided, for a screen reader neither.
        QVERIFY(rig.position("always")->isChecked() && !rig.position("never")->isChecked());
        QVERIFY(!rig.panel()->confirm->isHidden());
        QCOMPARE(rig.panel()->confirmText->text(), rig.text("confirmLabel"));
        QCOMPARE(rig.panel()->confirmOn->text(), QString("Выключить"));
        QVERIFY(rig.drain());
        QVERIFY(!card->isHidden()); // the next status does not take the question away
        QCOMPARE(rig.choice()->mode(), QString("always"));
        rig.button("killSwitchCancelButton")->click();
        QVERIFY(card->isHidden());
        QVERIFY(rig.drain());
        QCOMPARE(rig.service.commands.size(), sent);
        rig.panel()->choice->findChild<QAbstractButton*>("officeMode_never")->click();
        QVERIFY(!card->isHidden());
        rig.panel()->confirmOn->click();
        QVERIFY(card->isHidden());
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().params, (QJsonObject{{"mode", "never"}}));
        QCOMPARE(rig.title(), QString("Не подключено"));
        // From the panel to the mode, and from there back to "never".
        rig.panel()->choice->findChild<QAbstractButton*>("officeMode_outside")->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().params.value("mode").toString(), QString("outside"));
        rig.position("never")->click();
        QVERIFY(!card->isHidden());
        // Decided elsewhere meanwhile: there is nothing left to ask.
        rig.service.mode("never");
        QVERIFY(rig.deliver());
        QVERIFY(card->isHidden());
    }

    // Turning the block on with no server to connect to would only lock out.
    void closingWithoutAServerIsAskedAboutFirst()
    {
        { OcSettings settings; settings.remove("server:Example VPN"); }
        Rig rig; QVERIFY(rig.start());
        rig.service.mode("never");
        QVERIFY(rig.deliver());
        for (const QString mode : {"outside", "always"}) {
            rig.position(mode)->click();
            QVERIFY(!rig.window->findChild<QWidget*>("confirmCard")->isHidden());
            QVERIFY(rig.text("confirmLabel").contains(mode == "outside" ? "Вне офиса интернет будет закрыт" : "Интернет отключится прямо сейчас"));
            QCOMPARE(rig.button("killSwitchConfirmButton")->text(), QString("Включить"));
            QVERIFY(rig.service.commands.isEmpty());
            rig.button("killSwitchConfirmButton")->click();
            QVERIFY(rig.drain());
            QCOMPARE(rig.last().params, (QJsonObject{{"mode", mode}}));
            rig.service.commands.clear();
        }
    }

    void aRefusedChoiceIsTakenBackAndSaid()
    {
        Rig rig; QVERIFY(rig.start());
        rig.service.mode("never");
        QVERIFY(rig.deliver());
        rig.service.refusals.insert("office", "The office settings could not be saved");
        rig.position("outside")->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.choice()->mode(), QString("never"));
        QCOMPARE(rig.line(), QString("Не удалось сохранить настройки режима «Вне офиса»."));
        QVERIFY(rig.window->findChild<QWidget*>("killSwitchStatusFrame")->property("problem").toBool());
        QVERIFY(rig.drain());
        QCOMPARE(rig.line(), QString("Не удалось сохранить настройки режима «Вне офиса».")); // the next status leaves it
        // Another network takes it away, and so does another try.
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        rig.service.refusals.insert("close", "The office settings could not be saved");
        rig.service.opened(now() + 3600);
        QVERIFY(rig.deliver());
        rig.wayOut()->click();
        QVERIFY(rig.drain() && rig.deliver());
        QCOMPARE(rig.line(), QString("Не удалось сохранить настройки режима «Вне офиса»."));
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QCOMPARE(rig.line(), QString("Вы в офисной сети, интернет открыт."));
        rig.service.mode("never");
        QVERIFY(rig.deliver());
        rig.position("outside")->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.line(), QString("Не удалось сохранить настройки режима «Вне офиса»."));
        rig.service.refusals.clear();
        rig.service.carryOut = [&](const FakeService::Command&) { rig.service.place("office"); };
        rig.position("outside")->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.line(), QString("Вы в офисной сети, интернет открыт."));
        // Accepted, but the block could not be loaded: the position follows the service back.
        rig.service.carryOut = [&](const FakeService::Command&) {
            rig.service.mode("never");
            rig.service.firewall = merged(rig.service.firewall, {{"error", "pfctl timed out"}, {"errorAction", "enable"}});
        };
        rig.position("always")->click();
        QVERIFY(rig.drain() && rig.deliver());
        QCOMPARE(rig.choice()->mode(), QString("never"));
        QVERIFY2(rig.line().startsWith("Блокировка выключена. Не удалось включить:"), qPrintable(rig.line()));
        // The same position may be chosen again after a failure.
        rig.service.commands.clear();
        rig.position("never")->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().params, (QJsonObject{{"mode", "never"}}));
    }

    // Two changes at once: the later one counts, whatever is said about the first.
    void theLaterOfTwoChoicesWins()
    {
        Rig rig; QVERIFY(rig.start());
        rig.service.mode("never");
        QVERIFY(rig.deliver());
        rig.service.holdAnswers = true;
        rig.position("always")->click();
        rig.position("outside")->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.service.commands.size(), 2);
        QCOMPARE(rig.choice()->mode(), QString("outside"));
        rig.service.answerHeld("The office settings could not be saved");
        rig.service.mode("always"); // a status on its way from the first command
        QVERIFY(rig.deliver());
        QCOMPARE(rig.choice()->mode(), QString("outside"));
        QCOMPARE(rig.line(), QString("Включаем режим «Вне офиса»…"));
        rig.service.place("office");
        rig.service.answerHeld();
        QVERIFY(rig.deliver());
        QCOMPARE(rig.choice()->mode(), QString("outside"));
        QCOMPARE(rig.line(), QString("Вы в офисной сети, интернет открыт."));
        // The service goes away before it has answered: what it said last stands.
        rig.position("always")->click();
        QCOMPARE(rig.choice()->mode(), QString("always"));
        rig.service.stop();
        QTRY_COMPARE(rig.choice()->mode(), QString("outside"));
        QVERIFY(!rig.choice()->isEnabled());
    }

    void theThreePositionsWorkWithTheKeyboardAndAScreenReader()
    {
        Rig rig; QVERIFY(rig.start());
        rig.service.mode("never");
        QVERIFY(rig.deliver());
        rig.window->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(rig.window.get()));
        QCOMPARE(rig.choice()->accessibleName(), QString("Блокировать интернет без VPN"));
        for (const auto& mode : OfficeChoice::modes()) {
            auto position = qobject_cast<QRadioButton*>(rig.position(mode));
            QVERIFY(position); // "one of three" for a screen reader
            QVERIFY(!position->text().isEmpty() && !position->accessibleDescription().isEmpty());
            QCOMPARE(position->isChecked(), mode == "never");
        }
        rig.position("never")->setFocus();
        // The arrows walk and choose nothing.
        QTest::keyClick(rig.position("never"), Qt::Key_Right);
        QCOMPARE(QApplication::focusWidget(), rig.position("outside"));
        QTest::keyClick(rig.position("outside"), Qt::Key_Right);
        QTest::keyClick(rig.position("always"), Qt::Key_Right);
        QCOMPARE(QApplication::focusWidget(), rig.position("always"));
        QTest::keyClick(rig.position("always"), Qt::Key_Left);
        QVERIFY(rig.drain());
        QVERIFY(rig.service.commands.isEmpty());
        QCOMPARE(rig.choice()->mode(), QString("never"));
        QTest::keyClick(rig.position("outside"), Qt::Key_Space);
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().params.value("mode").toString(), QString("outside"));
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QVERIFY(rig.position("outside")->isChecked() && !rig.position("never")->isChecked());
        QTest::keyClick(rig.position("always"), Qt::Key_Return);
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().params.value("mode").toString(), QString("always"));
        // Slides like the switch, and stands still where nothing may move.
        OfficeChoice choice;
        choice.setTexts("test");
        choice.resize(choice.sizeHint());
        choice.show();
        choice.setMode("always");
        QVERIFY(choice.animating());
        QTRY_VERIFY(!choice.animating());
        Motion::overrideSystem(1); Motion::refresh();
        choice.setMode("never");
        QVERIFY(!choice.animating());
        QCOMPARE(choice.mode(), QString("never"));
        Motion::overrideSystem(0); Motion::refresh();
    }

    // Before this user has ever connected the service knows no way to the VPN.
    // The window names the chosen server once, so that it is prepared in time.
    void theServiceIsToldTheServerOnce()
    {
        Rig rig;
        rig.service.place("office");
        rig.service.firewall.insert("gatewayHost", "");
        QVERIFY(rig.start(false));
        QVERIFY(rig.deliver() && rig.deliver());
        QCOMPARE(methods(rig), QStringList{"office"});
        QCOMPARE(rig.last().params, (QJsonObject{{"gateway", "https://vpn.example.com"}}));
        // Another run of the service has forgotten it.
        rig.service.stop();
        QTRY_VERIFY(rig.window->m_serviceLost);
        QVERIFY(rig.serviceReturns() && rig.drain());
        QCOMPARE(methods(rig), (QStringList{"office", "office"}));
        // Known, or not needed: nothing is sent.
        rig.service.commands.clear();
        rig.service.mode("never");
        rig.service.firewall.insert("gatewayHost", "");
        QVERIFY(rig.deliver() && rig.deliver());
        QVERIFY(rig.service.commands.isEmpty());
    }

    // ---- opening by hand ----

    void everyReasonOpensForItsTime()
    {
        Rig rig; QVERIFY(rig.start());
        const QHash<QString, int> expected{{"portal", 15}, {"vpn", 60}, {"client", 480}, {"other", 60}};
        for (const auto& reason : OfficeOpenDialog::reasons) {
            const QString name = reason.name;
            rig.service.place("outside");
            QVERIFY(rig.deliver());
            rig.wayOut()->click();
            auto dialog = rig.question();
            QVERIFY(dialog);
            QVERIFY(!dialog->open->isEnabled()); // nothing is chosen for the person
            dialog->findChild<QAbstractButton*>("openReason_" + name)->click();
            QVERIFY(dialog->open->isEnabled());
            rig.service.carryOut = [&](const FakeService::Command& command) {
                rig.service.opened(now() + command.params.value("minutes").toInt() * 60, command.params.value("reason").toString());
            };
            QPointer<OfficeOpenDialog> guard(dialog);
            dialog->open->click();
            QVERIFY(rig.drain());
            QCOMPARE(rig.last().method, QString("open"));
            QCOMPARE(rig.last().params, (QJsonObject{{"minutes", expected.value(name)}, {"reason", name}}));
            QCOMPARE(rig.title(), QString("Интернет открыт без VPN"));
            QTRY_VERIFY(!guard); // closed, and not kept
        }
        // "Close now" does what it says, without a question.
        QCOMPARE(rig.wayOut()->text(), QString("Закрыть сейчас"));
        rig.service.carryOut = [&](const FakeService::Command&) { rig.service.place("outside"); };
        rig.wayOut()->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().method, QString("close"));
        QCOMPARE(rig.title(), QString("Сеть заблокирована"));
    }

    void theQuestionStaysUntilTheServiceHasOpened()
    {
        Rig rig; QVERIFY(rig.start(false)); // the window is away, the icon is there
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        rig.menuItem()->trigger();
        QPointer<OfficeOpenDialog> dialog = rig.question();
        QVERIFY(dialog);
        QVERIFY(!dialog->parentWidget()); // it would not be seen as a child of a hidden window
        QVERIFY(!dialog->isModal());
        QVERIFY(!rig.window->isVisible());
        rig.menuItem()->trigger(); // twice: still one question
        QCOMPARE(rig.question(), dialog.data());
        rig.service.refusals.insert("open", "There is no network connection to open");
        dialog->findChild<QAbstractButton*>("openReason_other")->click();
        dialog->open->click();
        QVERIFY(!dialog->open->isEnabled()); // one command for one click
        QVERIFY(rig.drain());
        QVERIFY(dialog && dialog->isVisible());
        QCOMPARE(dialog->error->text(), QString("Сейчас нет сети, открывать нечего. Подключитесь к Wi-Fi или кабелю."));
        QVERIFY(!dialog->error->isHidden() && dialog->open->isEnabled());
        QCOMPARE(cutTexts(dialog), QStringList());
        // A look at the network does not take the question away, the office does.
        rig.service.place("checking", {{"checkingMs", 100}});
        QVERIFY(rig.deliver());
        rig.service.place("offline");
        QVERIFY(rig.deliver());
        QVERIFY(rig.question());
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QVERIFY(!rig.question());
        QTRY_VERIFY(!dialog);
        // The service goes away while it asks: said in the question, too.
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        rig.panel()->blockOff->click();
        dialog = rig.question();
        QVERIFY(dialog);
        rig.service.stop();
        QTRY_VERIFY(rig.window->m_serviceLost);
        dialog->findChild<QAbstractButton*>("openReason_vpn")->click();
        dialog->open->click();
        QVERIFY(!dialog->error->isHidden() && !dialog->error->text().isEmpty());
    }

    // The page of the Wi-Fi comes by itself, but only once something is open.
    void theSignInPageOfAWiFiOpensAfterTheOpening()
    {
        Browser browser;
        Rig opens, stays;
        for (auto rig : {&opens, &stays}) {
            rig->service.place("outside");
            QVERIFY(rig->start());
            rig->wayOut()->click();
            QVERIFY(rig->question());
            rig->question()->findChild<QAbstractButton*>("openReason_portal")->click();
        }
        // The one is opened. In the other the network has changed right after.
        opens.service.carryOut = [&](const FakeService::Command&) { opens.service.opened(now() + 900, "portal"); };
        QElapsedTimer sinceOpened; sinceOpened.start();
        for (auto rig : {&stays, &opens}) {
            rig->question()->open->click();
            QVERIFY(rig->drain());
        }
        QVERIFY(browser.pages.isEmpty());
        QTRY_VERIFY_WITH_TIMEOUT(!browser.pages.isEmpty(), 3000);
        QVERIFY(sinceOpened.elapsed() >= 1400); // the rules are loaded after the answer
        QCoreApplication::processEvents();
        QCOMPARE(browser.pages.size(), 1);
        QCOMPARE(browser.pages.first(), QUrl(signInPage));
    }

    // ---- a network that wants a login first ----

    // One click opens the network and the page, the next one brings the VPN.
    void theWindowLeadsThroughTheLoginOfAWiFi()
    {
        Browser browser;
        Rig rig; QVERIFY(rig.start());
        const auto card = rig.window->findChild<PortalCard*>("portalCard");
        QVERIFY(card);
        // Nothing of it in all other states, and nothing an older service says.
        const std::function<void()> without[] = {[&] { rig.service.mode("never"); }, [&] { rig.service.mode("always", {{"portal", "login"}}); },
            [&] { rig.service.place("office", {{"portal", "login"}}); }, [&] { rig.service.place("outside"); }, [&] { rig.service.place("outside", {{"portal", "done"}}); },
            [&] { rig.service.opened(now() + 900, "vpn"); rig.service.office.insert("portal", "login"); }, [&] { rig.service.opened(now() + 900, "portal"); },
            [&] { rig.service.place("outside", {{"portal", "something newer"}}); }};
        for (const auto& state : without) {
            state();
            QVERIFY(rig.deliver());
            QVERIFY(card->isHidden());
        }
        rig.service.place("outside", {{"portal", "login"}});
        QVERIFY(rig.deliver());
        QVERIFY(!card->isHidden());
        QCOMPARE(card->text->text(), QString("Эта сеть просит сначала войти в Wi\u2011Fi."));
        QCOMPARE(card->button->text(), QString("Открыть на 15 минут и войти"));
        // A short look at the network leaves it there.
        rig.service.place("checking", {{"checkingMs", 100}});
        QVERIFY(rig.deliver());
        QVERIFY(!card->isHidden());
        rig.service.place("outside", {{"portal", "login"}});
        QVERIFY(rig.deliver());
        // Refused: said where the state of the block stands, and no page opens.
        rig.service.commands.clear();
        rig.service.refusals.insert("open", "There is no network connection to open");
        card->button->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.window->findChild<QWidget*>("killSwitchStatusFrame")->property("problem"), QVariant(true));
        rig.service.refusals.clear();
        rig.service.carryOut = [&](const FakeService::Command& command) {
            if (command.method == "open") { rig.service.opened(now() + 900, "portal"); rig.service.office.insert("portal", "login"); }
            if (command.method == "close") rig.service.place("outside", {{"arrival", "run-1"}});
        };
        card->button->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().method, QString("open"));
        QCOMPARE(rig.last().params, (QJsonObject{{"minutes", 15}, {"reason", "portal"}}));
        QVERIFY(!rig.question()); // no question in between
        QTRY_COMPARE_WITH_TIMEOUT(browser.pages, QList<QUrl>{QUrl(signInPage)}, 3000);
        // The page can be opened once more.
        QCOMPARE(card->button->text(), QString("Открыть страницу входа"));
        card->button->click();
        QCOMPARE(browser.pages.size(), 2);
        QCOMPARE(browser.pages.last(), QUrl(signInPage));
        // Signed in: connect, and the opening ends with that.
        rig.service.office.insert("portal", "done");
        QVERIFY(rig.deliver());
        QCOMPARE(card->text->text(), QString("Вход выполнен, подключите VPN."));
        QCOMPARE(card->button->text(), QString("Подключиться"));
        rig.service.commands.clear();
        card->button->click();
        QTRY_COMPARE(methods(rig), (QStringList{"close", "connect"}));
        QVERIFY(rig.deliver());
        QVERIFY(card->isHidden());
        // With a VPN there is nothing to sign in to.
        rig.service.session("connected");
        rig.service.place("outside", {{"portal", "login"}});
        QVERIFY(rig.deliver());
        QVERIFY(card->isHidden());
    }

    void thePanelLeadsThroughTheLoginOfAWiFi()
    {
        using Kind = OutsidePanel::Kind;
        Browser browser;
        Rig rig; QVERIFY(rig.start(false));
        // First it is only another network, a second later it is known what it wants.
        rig.service.place("outside", {{"arrival", "run-1"}, {"portal", ""}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(Kind::Closed));
        rig.service.place("outside", {{"arrival", "run-1"}, {"portal", "login"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(Kind::Login));
        QCOMPARE(rig.outside()->title->text(), QString("Эта сеть просит сначала войти в Wi\u2011Fi"));
        QCOMPARE(rig.outside()->primary->text(), QString("Открыть на 15 минут и войти"));
        QVERIFY(rig.outside()->secondary->isHidden());
        // Closed by the person: not said again, also when it is asked again.
        rig.outside()->closeButton->click();
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        rig.service.place("outside", {{"arrival", "run-1"}, {"portal", ""}});
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        // In the next hotel it is, but not over a film; then after it.
        OutsidePanel::overrideScreenTaken(1);
        rig.service.place("outside", {{"arrival", "run-2"}, {"portal", "login"}});
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        OutsidePanel::overrideScreenTaken(0);
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(Kind::Login));
        rig.service.carryOut = [&](const FakeService::Command& command) {
            if (command.method == "open") { rig.service.opened(now() + 900, "portal"); rig.service.office.insert("portal", "login"); }
            if (command.method == "close") rig.service.place("outside", {{"arrival", "run-2"}});
        };
        rig.outside()->primary->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().params, (QJsonObject{{"minutes", 15}, {"reason", "portal"}}));
        QVERIFY(!rig.explains() && !rig.window->isVisible()); // the browser comes, not the window
        QTRY_COMPARE_WITH_TIMEOUT(browser.pages.size(), 1, 3000);
        // Signed in: said once, with what is to be done.
        rig.service.office.insert("portal", "done");
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(Kind::Done));
        QCOMPARE(rig.outside()->title->text(), QString("Вход выполнен, подключите VPN"));
        QVERIFY(rig.outside()->text->text().contains("Открыт вручную до"));
        QCOMPARE(rig.outside()->primary->text(), QString("Подключиться"));
        QVERIFY(rig.outside()->secondary->isHidden());
        rig.outside()->closeButton->click();
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        // Made longer: the end is another one, and it is said once more.
        rig.service.office.insert("until", double(now() + 1800));
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(Kind::Done));
        rig.service.commands.clear();
        rig.outside()->primary->click();
        QTRY_COMPARE(methods(rig), (QStringList{"close", "connect"}));
        QVERIFY(rig.window->isVisible());
        QVERIFY(!rig.explains());
    }

    // Woken up in a hotel: the window tries to bring the VPN back, and cannot.
    void theLoginIsOfferedBetweenTheAttemptsToo()
    {
        Rig rig;
        rig.service.session("connected");
        rig.service.place("outside", {{"arrival", "run-1"}});
        QVERIFY(rig.start(false));
        rig.service.place("outside", {{"arrival", "run-2"}});
        QVERIFY(rig.loseSession());
        QVERIFY(rig.window->m_recovering);
        rig.window->hide();
        rig.window->m_reconnectTimer->start(60000);
        rig.service.office.insert("portal", "login");
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(OutsidePanel::Kind::Login));
        // Signed in: no word is needed, the next attempt comes at once.
        rig.service.opened(now() + 900, "portal");
        rig.service.office.insert("portal", "login");
        QVERIFY(rig.deliver());
        QVERIFY(rig.window->m_recovering && rig.window->m_reconnectTimer->remainingTime() > 30000);
        rig.service.commands.clear();
        rig.service.office.insert("portal", "done");
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        QVERIFY(rig.window->m_reconnectTimer->remainingTime() < 2000);
        QTRY_COMPARE(methods(rig), QStringList{"connect"});
    }

    // A firewall that fails needs the stronger way out, also in this mode.
    void aFailingFirewallCanStillBeTurnedOff()
    {
        Rig rig; QVERIFY(rig.start());
        rig.service.place("outside");
        rig.service.firewall = merged(rig.service.firewall, {{"error", "pfctl timed out"}, {"errorAction", "enable"}});
        QVERIFY(rig.deliver());
        QCOMPARE(rig.wayOut()->text(), QString("Снять блокировку"));
        rig.wayOut()->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().method, QString("firewall"));
        QCOMPARE(rig.last().params.value("enabled"), QJsonValue(false));
        // With "always" the same button is the end of the mode.
        rig.service.mode("always");
        QVERIFY(rig.deliver());
        rig.wayOut()->click();
        QVERIFY(rig.drain());
        QCOMPARE(rig.last().method, QString("office"));
        QCOMPARE(rig.last().params, (QJsonObject{{"mode", "never"}}));
    }

    // ---- the small panel ----

    void thePanelExplainsEveryArrivalOnce()
    {
        Rig rig; QVERIFY(rig.start(false));
        rig.service.place("outside", {{"arrival", "run-1"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(OutsidePanel::Kind::Closed));
        QCOMPARE(rig.outside()->title->text(), QString("Это не офисная сеть: без VPN интернет закрыт"));
        QVERIFY(rig.outside()->text->isHidden());
        QCOMPARE(rig.outside()->primary->text(), QString("Подключиться"));
        QCOMPARE(rig.outside()->secondary->text(), QString("Открыть без VPN…"));
        QVERIFY(!rig.window->isVisible()); // the panel instead of the window, not both
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains()); // stays until somebody does something
        rig.outside()->closeButton->click();
        QVERIFY(!rig.explains());
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains()); // once is enough
        // Another network, and the same one after a while in the office.
        for (const QString arrival : {"run-2", "run-3"}) {
            rig.service.place("outside", {{"arrival", arrival}});
            QVERIFY(rig.deliver());
            QVERIFY(rig.explains());
            rig.service.place("office");
            QVERIFY(rig.deliver());
            QVERIFY(!rig.explains()); // goes away by itself
        }
        // The application starts again in the same network, and in another one.
        rig.service.place("outside", {{"arrival", "run-3"}});
        QVERIFY(rig.open(false));
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        rig.service.place("outside", {{"arrival", "run-4"}});
        QVERIFY(rig.open(false));
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        // It goes when the VPN is on its way, and does not come back with it.
        rig.service.session("connecting");
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        rig.service.session("connected");
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        // A short look at the network does not make it flicker, a long one ends it.
        rig.service.session("disconnected");
        rig.window->m_wasConnected = false;
        rig.service.place("outside", {{"arrival", "run-4b"}});
        QVERIFY(rig.deliver());
        rig.service.place("checking", {{"checkingMs", 100}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        rig.service.place("checking", {{"checkingMs", 3000}});
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        // An opening ends it as well.
        rig.service.place("outside", {{"arrival", "run-5"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        rig.service.opened(now() + 3600);
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
    }

    void thePanelStaysAwayWhenItIsNotNeeded()
    {
        Rig rig; QVERIFY(rig.start(false));
        const auto quiet = [&] { return rig.deliver() && !rig.explains(); };
        rig.window->rememberExplained({}); // the introduction is another matter
        rig.service.place("office");
        QVERIFY(quiet());
        rig.service.place("offline");
        QVERIFY(quiet());
        rig.service.place("checking", {{"checkingMs", 9000}});
        QVERIFY(quiet());
        // Only writing down, waiting for the office, or another mode.
        rig.service.mode("never", {{"observe", true}, {"place", "outside"}, {"why", "silent"}, {"arrival", "run-1"}, {"wouldClose", 1}});
        QVERIFY(quiet());
        QCOMPARE(rig.title(), QString("Не подключено")); // and the window says nothing of a block either
        rig.service.mode("never", {{"mode", "outside"}, {"waiting", true}, {"place", "outside"}, {"arrival", "run-1"}});
        QVERIFY(quiet());
        rig.service.mode("always", {{"place", "outside"}, {"arrival", "run-1"}});
        QVERIFY(quiet());
        // With a VPN, or on the way to one.
        for (const QString session : {"connecting", "connected"}) {
            rig.service.session(session);
            rig.service.place("outside");
            QVERIFY(quiet());
        }
        rig.window->m_wasConnected = false;
        rig.service.session("disconnected");
        // Not armed yet: nothing is closed, so nothing is said.
        rig.service.place("outside");
        rig.service.firewall.insert("armed", false);
        QVERIFY(quiet());
        // A film, a presentation: it waits until that is over.
        OutsidePanel::overrideScreenTaken(1);
        rig.service.place("outside");
        QVERIFY(quiet());
        OutsidePanel::overrideScreenTaken(0);
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        OutsidePanel::overrideScreenTaken(1);
        QVERIFY(quiet());
    }

    // The window in front says the same, and so does the panel of the icon.
    void whoeverReadsItElsewhereIsNotToldAgain()
    {
        Rig rig; QVERIFY(rig.start());
        rig.window->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(rig.window.get()));
        rig.service.place("outside", {{"arrival", "run-1"}});
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        rig.window->hide();
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        rig.panel()->show();
        rig.service.place("outside", {{"arrival", "run-2"}});
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        rig.panel()->hide();
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        // On screen already: opening the window or the panel takes it away.
        rig.service.place("outside", {{"arrival", "run-3"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        rig.window->showMainWindow();
        QVERIFY(!rig.explains());
        rig.window->hide();
        rig.service.place("outside", {{"arrival", "run-4"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        rig.panel()->show();
        QVERIFY(!rig.explains());
        rig.panel()->hide();
        // A window that is open behind the others counts as nothing.
        rig.window->show();
        QLineEdit elsewhere; elsewhere.show(); elsewhere.activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(&elsewhere));
        rig.service.place("outside", {{"arrival", "run-5"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        // It comes to the front, by whatever way: that is enough.
        rig.window->activateWindow();
        QTRY_VERIFY(!rig.explains());
    }

    // It comes up by itself while somebody types something else.
    void thePanelTakesNoFocusAndNoPlaceAmongTheWindows()
    {
        OutsidePanel panel;
        QCOMPARE(panel.windowType(), Qt::Tool); // no task switcher, no task bar
        QVERIFY(panel.windowFlags().testFlags(Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint | Qt::WindowDoesNotAcceptFocus));
        QVERIFY(panel.testAttribute(Qt::WA_ShowWithoutActivating));
        QVERIFY(panel.testAttribute(Qt::WA_MacAlwaysShowToolWindow));
        QCOMPARE(panel.focusPolicy(), Qt::NoFocus);
        for (const auto child : panel.findChildren<QWidget*>())
            QVERIFY2(child->focusPolicy() == Qt::NoFocus, qPrintable(child->objectName()));
        QCOMPARE(panel.closeButton->accessibleName(), QString("Закрыть"));
        // Its height follows what it says, in both directions.
        panel.setContent(OutsidePanel::Kind::Closed);
        const int low = panel.height();
        panel.setContent(OutsidePanel::Kind::Intro);
        QVERIFY(panel.height() > low);
        panel.setContent(OutsidePanel::Kind::Closed);
        QCOMPARE(panel.height(), low);
        // The buttons: gone first, then the wish. "Got it" wishes nothing.
        QStringList heard;
        connect(&panel, &OutsidePanel::closedByPerson, this, [&] { heard << (panel.isVisible() ? "still there" : "closed"); });
        connect(&panel, &OutsidePanel::connectWanted, this, [&] { heard << "connect"; });
        connect(&panel, &OutsidePanel::openWanted, this, [&] { heard << "open"; });
        panel.appear(); panel.primary->click();
        panel.appear(); panel.secondary->click();
        panel.appear(); panel.closeButton->click();
        panel.setContent(OutsidePanel::Kind::Intro);
        QVERIFY(panel.secondary->isHidden());
        panel.appear(); panel.primary->click();
        QCOMPARE(heard, (QStringList{"closed", "connect", "closed", "open", "closed", "closed"}));
        // For a login page and after it there is one button.
        heard.clear();
        connect(&panel, &OutsidePanel::loginWanted, this, [&] { heard << "login"; });
        for (const auto kind : {OutsidePanel::Kind::Login, OutsidePanel::Kind::Done}) {
            panel.setContent(kind);
            QVERIFY(panel.secondary->isHidden());
            panel.appear(); panel.primary->click();
        }
        QCOMPARE(heard, (QStringList{"closed", "login", "closed", "connect"}));
    }

    // The program that is in front is asked about the application, and the
    // panel is no window to come back to.
    void theDockIconBringsTheWindowNotThePanel()
    {
        Rig rig; QVERIFY(rig.start(false));
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        rig.outside()->move(200, 200);
        rig.window->m_startedAt = 0;
        // The mouse is over the panel: this activation is a click on it.
        QCursor::setPos(rig.outside()->geometry().center());
        QTRY_VERIFY(rig.outside()->geometry().contains(QCursor::pos()));
        QTRY_COMPARE(QGuiApplication::applicationState(), Qt::ApplicationActive);
        rig.window->applicationActivated();
        QVERIFY(!rig.window->isVisible());
        // The same click has closed it before the application heard of it.
        rig.outside()->closeButton->click();
        rig.window->applicationActivated();
        QVERIFY(!rig.window->isVisible());
        // Clicked somewhere else: the Dock icon.
        rig.service.place("outside", {{"arrival", "run-2"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        rig.window->m_outsideClosedAt = 0;
        QCursor::setPos(5, 5);
        QTRY_VERIFY(!rig.outside()->geometry().contains(QCursor::pos()));
        rig.window->applicationActivated();
        QVERIFY(rig.window->isVisible());
    }

    void theButtonsOfThePanelLeadOn()
    {
        Rig rig; QVERIFY(rig.start(false));
        rig.service.place("outside", {{"arrival", "run-1"}});
        QVERIFY(rig.deliver());
        rig.outside()->secondary->click();
        QVERIFY(!rig.explains());
        QVERIFY(rig.question());
        QVERIFY(!rig.window->isVisible());
        rig.question()->reject();
        rig.service.place("outside", {{"arrival", "run-2"}});
        QVERIFY(rig.deliver());
        rig.outside()->primary->click();
        QVERIFY(!rig.explains());
        QVERIFY(rig.window->isVisible()); // shows how it goes, and asks for the password
        QTRY_COMPARE(rig.last().method, QString("connect"));
        QCOMPARE(rig.last().params.value("gateway").toString(), QString("https://vpn.example.com"));
        QCOMPARE(methods(rig).count("connect"), 1);
        // Without a server the window opens and says what to do; nothing is
        // tried, and no message box comes up.
        const auto servers = rig.window->findChild<QComboBox*>("serverList");
        rig.window->hide();
        rig.service.commands.clear();
        servers->setCurrentIndex(-1);
        servers->setEditText({});
        rig.service.place("outside", {{"arrival", "run-2b"}});
        QVERIFY(rig.deliver());
        rig.outside()->primary->click();
        QVERIFY(rig.window->isVisible());
        QVERIFY(rig.drain() && rig.drain());
        QCOMPARE(methods(rig), QStringList());
        QVERIFY(!QApplication::activeModalWidget());
        servers->setCurrentIndex(0);
        // Why the office is closed as well: the connection is named.
        rig.window->hide();
        rig.service.place("outside", {{"arrival", "run-3"}, {"why", "second-connection"}, {"link", "Phone"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        QCOMPARE(rig.outside()->title->text(), QString("Без VPN интернет закрыт"));
        QVERIFY(rig.outside()->text->text().contains("«Phone»"));
        QVERIFY(!rig.outside()->text->isHidden());
    }

    void theEndOfAnOpeningIsAnnounced()
    {
        Rig rig; QVERIFY(rig.start(false));
        const auto deliverOpened = [&](qint64 until, const QString& reason = "client") {
            rig.service.opened(until, reason);
            return rig.deliver();
        };
        QVERIFY(deliverOpened(now() + 150));
        QVERIFY(!rig.explains());
        const qint64 until = now() + 118;
        QVERIFY(deliverOpened(until));
        QVERIFY(rig.explains(OutsidePanel::Kind::Ending));
        QCOMPARE(rig.outside()->title->text(), QString("Через 2 минуты интернет закроется"));
        QCOMPARE(rig.outside()->text->text(), QString("Подключитесь к VPN или продлите."));
        // Also with the window open: that one says only until when.
        rig.window->showMainWindow();
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        rig.window->hide();
        // "Extend" asks what for, with the reason of before.
        QCOMPARE(rig.outside()->secondary->text(), QString("Продлить"));
        rig.outside()->secondary->click();
        QVERIFY(rig.question());
        QVERIFY(rig.question()->findChild<QAbstractButton*>("openReason_client")->isChecked());
        rig.question()->reject();
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains()); // heard
        // A new end is announced again, in time or late.
        QVERIFY(deliverOpened(now() + 3600));
        QVERIFY(!rig.explains());
        QVERIFY(deliverOpened(now() + 45));
        QVERIFY(rig.explains(OutsidePanel::Kind::Ending));
        QCOMPARE(rig.outside()->title->text(), QString("Через минуту интернет закроется"));
        // Extended from elsewhere, or over.
        QVERIFY(deliverOpened(now() + 3600));
        QVERIFY(!rig.explains());
        QVERIFY(deliverOpened(now() + 100));
        QVERIFY(rig.explains());
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains(OutsidePanel::Kind::Ending));
        // The day an OFF command opens for ends without a word: it is no opening by hand.
        QVERIFY(deliverOpened(now() + 100, "support"));
        QVERIFY(!rig.explains(OutsidePanel::Kind::Ending));
    }

    // Nothing announces the end of that day, so what is closed after it is
    // explained again, although the computer has not moved.
    void theEndOfTheDayForSupportIsExplained()
    {
        Rig rig; QVERIFY(rig.start(false));
        rig.service.place("outside", {{"arrival", "run-1"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        rig.outside()->closeButton->click();
        rig.service.opened(now() + 24 * 3600, "support");
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        rig.service.place("outside", {{"arrival", "run-1"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(OutsidePanel::Kind::Closed));
        rig.outside()->closeButton->click();
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
        // An opening by hand has announced its end, and once is enough.
        rig.service.opened(now() + 100);
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(OutsidePanel::Kind::Ending));
        rig.service.place("outside", {{"arrival", "run-1"}});
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
    }

    void theModeIsIntroducedOnce()
    {
        {
            Rig rig;
            rig.service.mode("never", {{"mode", "outside"}, {"waiting", true}, {"locked", true}});
            QVERIFY(rig.start(false));
            QVERIFY(!rig.explains());
            rig.service.place("office", {{"locked", true}});
            QVERIFY(rig.deliver());
            QVERIFY(rig.explains(OutsidePanel::Kind::Intro));
            QCOMPARE(rig.outside()->title->text(), QString("Теперь блокировка включается сама"));
            QCOMPARE(rig.outside()->text->text(), QString("В офисной сети ничего не меняется. В другой сети интернет закроется, пока вы не подключитесь к VPN."));
            QVERIFY(rig.deliver());
            QVERIFY(rig.explains()); // it stays for whoever is not at the desk
            rig.outside()->primary->click();
            QVERIFY(rig.deliver());
            QVERIFY(!rig.explains());
            QVERIFY(rig.open(false));
            QVERIFY(rig.deliver());
            QVERIFY(!rig.explains());
        }
        // Whoever met the mode outside first has been told there.
        init();
        Rig rig; QVERIFY(rig.start(false));
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains(OutsidePanel::Kind::Closed));
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QVERIFY(!rig.explains());
    }

    void thePanelFindsItsPlaceOnEveryDesk()
    {
        using Area = OutsidePanel::Area;
        const QSize size(340, 100);
        const auto whole = [&](const QPoint& at, const QRect& free) { return free.contains(QRect(at, size)); };
        // The menu bar of a Mac, and a second screen to the left of it.
        const Area mac{QRect(0, 0, 1440, 900), QRect(0, 25, 1440, 800)}, left{QRect(-1920, 0, 1920, 1080), QRect(-1920, 25, 1920, 1055)};
        auto place = OutsidePanel::placeFor(QRect(1000, 0, 24, 24), size, {mac, left}, true);
        QCOMPARE(place, QPoint(1011 - 170, 25 + 6));
        // At the edge it stays whole.
        place = OutsidePanel::placeFor(QRect(1410, 0, 24, 24), size, {mac, left}, true);
        QCOMPARE(place, QPoint(1440 - 340 - 8, 31));
        // The icon of the screen it is on counts.
        place = OutsidePanel::placeFor(QRect(-500, 0, 24, 24), size, {mac, left}, true);
        QVERIFY(whole(place, left.free) && place.x() < 0);
        // The task bar of Windows at the bottom, at the top, at the right and at the left.
        const QRect full(0, 0, 1536, 864); // 1920 x 1080 at 125 %
        const auto beside = [&](const QRect& free, const QRect& icon) { return OutsidePanel::placeFor(icon, size, {{full, free}}, false); };
        place = beside(QRect(0, 0, 1536, 816), QRect(1300, 828, 24, 24));
        QCOMPARE(place, QPoint(1311 - 170, 816 - 100 - 6));
        place = beside(QRect(0, 48, 1536, 816), QRect(1300, 12, 24, 24));
        QCOMPARE(place, QPoint(1141, 48 + 6));
        for (const auto& bar : {QRect(0, 0, 1476, 864), QRect(60, 0, 1476, 864)}) {
            place = beside(bar, QRect(bar.left() ? 18 : 1494, 800, 24, 24));
            QVERIFY(whole(place, bar));
        }
        // A bar that hides itself leaves the whole screen free; the icon is at the edge.
        place = beside(full, QRect(1300, 832, 24, 24));
        QCOMPARE(place, QPoint(1141, 832 - 100 - 6));
        // No place known, one in the middle of nowhere or in the middle of the
        // screen (the drawer of hidden icons, another scaling): the corner.
        const QRect free(0, 0, 1536, 816);
        for (const auto& icon : {QRect(), QRect(5000, 5000, 24, 24), QRect(1300, 700, 24, 24), QRect(0, 0, 0, 0)}) {
            place = beside(free, icon);
            QCOMPARE(place, QPoint(1536 - 340 - 8, 816 - 100 - 8));
        }
        QCOMPARE(OutsidePanel::placeFor(QRect(), size, {mac, left}, true), QPoint(1440 - 340 - 8, 25 + 8));
        // A second screen above, with its own scaling, and one that is smaller than the panel.
        const Area above{QRect(0, -1080, 1920, 1080), QRect(0, -1080, 1920, 1032)};
        place = OutsidePanel::placeFor(QRect(1700, -36, 24, 24), size, {{full, free}, above}, false);
        QVERIFY(whole(place, above.free));
        const Area tiny{QRect(0, 0, 320, 90), QRect(0, 0, 320, 90)};
        QCOMPARE(OutsidePanel::placeFor(QRect(), size, {tiny}, false), QPoint(8, 0));
        QCOMPARE(OutsidePanel::placeFor(QRect(), size, {}, false), QPoint());
    }

    // ---- a session that ends ----

    void aSessionThatEndsInTheOfficeIsNoAccident()
    {
        Rig rig;
        rig.service.session("connected");
        rig.service.place("office");
        QVERIFY(rig.start(false));
        rig.window->rememberExplained({});
        Logger::instance().clear();
        QVERIFY(rig.loseSession());
        QCOMPARE(rig.title(), QString("Офисная сеть"));
        QCOMPARE(rig.subtitle(), QString("Интернет открыт, VPN не нужен."));
        QVERIFY(!rig.window->m_recovering && !rig.window->m_reconnectTimer->isActive());
        QVERIFY(!rig.window->isVisible());
        QVERIFY(!rig.explains());
        QCOMPARE(rig.errorCard(), QString());
        QVERIFY(!logged().contains("VPN-соединение прервано"));
        QVERIFY(logged().contains("The VPN session timed out")); // for whoever reads the log
        QVERIFY(rig.service.commands.isEmpty());
        // An attempt somebody makes there by hand is told how it ended.
        rig.service.session("connecting");
        QVERIFY(rig.deliver());
        rig.service.say({{"event", "error"}, {"message", "Wrong password"}});
        rig.service.session("disconnected");
        QVERIFY(rig.deliver() && rig.drain());
        QVERIFY(!rig.errorCard().isEmpty());
    }

    void outsideTheOfficeItIsOne()
    {
        Rig rig;
        rig.service.session("connected");
        rig.service.place("outside");
        QVERIFY(rig.start(false));
        QVERIFY(rig.loseSession());
        QCOMPARE(rig.title(), QString("Сеть заблокирована"));
        QVERIFY(rig.window->isVisible()); // in front, as the block does it today
        QVERIFY(rig.window->m_recovering && rig.window->m_reconnectTimer->isActive());
        QVERIFY(rig.subtitle().startsWith("Соединение прервано. Повтор через"));
        QVERIFY(!rig.errorCard().isEmpty());
        QVERIFY(logged().contains("VPN-соединение прервано"));
        QVERIFY(!rig.explains()); // the window has said it
        // The next network between two attempts: they go on, nobody is asked to connect by hand.
        rig.window->hide();
        rig.service.place("outside", {{"arrival", "run-2"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.window->m_recovering && !rig.explains());
        // Arrived in the office before it was back: the attempts end, and so does the message.
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QVERIFY(!rig.window->m_recovering && !rig.window->m_reconnectTimer->isActive());
        QCOMPARE(rig.subtitle(), QString("Интернет открыт, VPN не нужен."));
        QCOMPARE(rig.errorCard(), QString());
        QVERIFY(!rig.service.commands.size());
    }

    // The lid was closed at home and opened somewhere else: the session is
    // dead before anybody knows where the computer is.
    void aSessionThatEndsBetweenTwoNetworksWaitsForTheAnswer()
    {
        for (const QString arrived : {"office", "outside"}) {
            init();
            Rig rig;
            rig.service.session("connected");
            rig.service.place("outside");
            QVERIFY(rig.start(false));
            rig.window->rememberExplained({});
            Logger::instance().clear();
            rig.service.place("offline");
            QVERIFY(rig.loseSession());
            QVERIFY(!rig.window->isVisible() && !rig.window->m_recovering);
            QCOMPARE(rig.title(), QString("Нет сети"));
            QCOMPARE(rig.errorCard(), QString());
            rig.service.place("checking", {{"checkingMs", 200}});
            QVERIFY(rig.deliver());
            QVERIFY(!rig.window->isVisible() && !rig.window->m_recovering);
            QVERIFY(!logged().contains("VPN-соединение прервано"));
            QVERIFY(!rig.explains());
            rig.service.place(arrived, {{"arrival", arrived == "outside" ? "run-9" : ""}});
            QVERIFY(rig.deliver() && rig.drain());
            const bool lost = arrived == "outside";
            QCOMPARE(rig.window->isVisible(), lost);
            QCOMPARE(rig.window->m_recovering, lost);
            QCOMPARE(logged().contains("VPN-соединение прервано"), lost);
            QCOMPARE(rig.errorCard().isEmpty(), !lost);
            QVERIFY(!rig.explains());
        }
    }

    // While the end of a session waits to be judged, the person goes on by hand.
    void whatIsDoneByHandNeedsNoJudgement()
    {
        for (const QString act : {"connect", "disconnect", "connected elsewhere"}) {
            Rig rig;
            rig.service.session("connected");
            rig.service.place("outside");
            QVERIFY(rig.start(false));
            rig.service.place("offline");
            QVERIFY(rig.loseSession());
            QVERIFY(rig.window->m_dropHeld);
            if (act == "connect") rig.window->on_connectClicked();
            else if (act == "disconnect") rig.window->on_disconnectClicked();
            else { rig.service.session("connected"); QVERIFY(rig.deliver()); }
            QVERIFY(rig.drain());
            Logger::instance().clear();
            rig.service.place("outside", {{"arrival", "run-9"}});
            QVERIFY(rig.deliver() && rig.drain());
            QVERIFY2(!logged().contains("VPN-соединение прервано"), qPrintable(act));
            QVERIFY(!rig.window->m_recovering);
        }
    }

    void anAttemptOfItsOwnIsTakenBackInTheOffice()
    {
        Rig rig;
        rig.service.session("connected");
        rig.service.place("outside");
        QVERIFY(rig.start());
        QVERIFY(rig.loseSession());
        rig.window->m_reconnectTimer->start(0);
        QTRY_COMPARE(rig.last().method, QString("connect"));
        rig.service.session("connecting");
        QVERIFY(rig.deliver());
        QVERIFY(rig.window->m_recovering);
        rig.service.commands.clear();
        rig.service.place("office");
        QVERIFY(rig.deliver());
        QCOMPARE(rig.last().method, QString("disconnect"));
        QVERIFY(!rig.window->m_recovering);
        rig.service.session("disconnected");
        QVERIFY(rig.deliver() && rig.drain());
        QVERIFY(!rig.window->m_recovering && !rig.window->m_reconnectTimer->isActive());
        QCOMPARE(rig.title(), QString("Офисная сеть"));
        // One that the person has started stays.
        rig.service.commands.clear();
        rig.window->on_connectClicked();
        QVERIFY(rig.drain());
        rig.service.session("connecting");
        QVERIFY(rig.deliver() && rig.drain());
        QCOMPARE(methods(rig), QStringList{"connect"});
    }

    void outsideTheOfficeTheReconnectionHasNoEnd()
    {
        Rig rig; QVERIFY(rig.start());
        auto& window = *rig.window;
        const auto stillTries = [&](qint64 minutes) {
            window.m_recovering = true;
            window.m_reconnectAttempts = 40;
            window.m_dropTime = QDateTime::currentMSecsSinceEpoch() - minutes * 60 * 1000;
            window.m_reconnectTimer->stop();
            window.scheduleReconnect();
            return window.m_recovering && window.m_reconnectTimer->isActive();
        };
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        QVERIFY(stillTries(45));
        QVERIFY(stillTries(20 * 60));
        QCOMPARE(window.m_reconnectTimer->interval(), 60000);
        // Everywhere else half an hour is enough, as before.
        for (const auto& state : {std::function<void()>([&] { rig.service.mode("always"); }),
                 std::function<void()>([&] { rig.service.blockBySwitch(true); rig.service.office = {}; })}) {
            window.m_recovering = false;
            state();
            QVERIFY(rig.deliver());
            QVERIFY(stillTries(29));
            QVERIFY(!stillTries(31));
        }
        // Without a network an attempt could only fail: it waits, and goes on where there is one.
        window.m_recovering = false;
        rig.service.place("offline");
        QVERIFY(rig.deliver());
        rig.service.commands.clear();
        window.m_recovering = true;
        window.m_reconnectTimer->start(0);
        QTRY_VERIFY(window.m_reconnectTimer->remainingTime() > 1000);
        QCOMPARE(rig.subtitle(), QString("Подключитесь к Wi-Fi или кабелю."));
        rig.service.place("outside");
        QVERIFY(rig.deliver());
        window.m_reconnectTimer->start(0);
        QTRY_COMPARE(methods(rig), QStringList{"connect"});
    }

    // Opened to get the VPN going: the attempts go on. Opened for something else: they end.
    void anOpeningEndsTheAttemptsUnlessItIsForTheVpn()
    {
        for (const QString reason : {"portal", "vpn", "client", "other"}) {
            const bool forVpn = reason == "portal" || reason == "vpn";
            Rig rig;
            rig.service.session("connected");
            rig.service.place("outside");
            QVERIFY(rig.start());
            QVERIFY(rig.loseSession());
            QVERIFY(rig.window->m_recovering);
            rig.service.opened(now() + 3600, reason);
            QVERIFY(rig.deliver());
            QCOMPARE(rig.window->m_recovering, forVpn);
            QCOMPARE(rig.window->m_reconnectTimer->isActive(), forVpn);
            QCOMPARE(rig.title(), QString("Интернет открыт без VPN"));
            QCOMPARE(rig.subtitle().startsWith("Соединение прервано."), forVpn);
            QCOMPARE(rig.wayOut()->text(), QString("Закрыть сейчас"));
            // Its end is announced all the same.
            rig.service.opened(now() + 100, reason);
            QVERIFY(rig.deliver());
            QVERIFY(rig.explains(OutsidePanel::Kind::Ending));
        }
    }

    // ---- the service goes and comes ----

    void aLostServiceIsNoArrival()
    {
        Rig rig; QVERIFY(rig.start(false));
        rig.service.place("outside", {{"arrival", "run-1"}});
        QVERIFY(rig.deliver());
        QVERIFY(rig.explains());
        rig.service.stop();
        QTRY_VERIFY(rig.window->m_serviceLost);
        QVERIFY(!rig.explains()); // nobody knows any more whether it is still so
        QVERIFY(!rig.choice()->isEnabled() && !rig.panel()->choice->isEnabled());
        QVERIFY(rig.wayOut()->isHidden() && !rig.menuItem()->isVisible());
        QVERIFY(rig.serviceReturns() && rig.deliver());
        QVERIFY(!rig.explains()); // the same stay in the same network
        QVERIFY(rig.choice()->isEnabled() && rig.panel()->choice->isEnabled());
        QCOMPARE(rig.title(), QString("Сеть заблокирована"));
        QCOMPARE(rig.wayOut()->text(), QString("Открыть без VPN…"));
    }

    // ---- settings and journal ----

    void theSettingsOfTheOfficeHaveTheirOwnPage()
    {
        Rig rig; QVERIFY(rig.start());
        auto& window = *rig.window;
        // Opens the settings, does something in them and closes them.
        const auto inSettings = [&](const std::function<void(QDialog*, OfficeSettings*)>& act, bool save) {
            bool found = false;
            QTimer::singleShot(0, &window, [&] {
                auto dialog = window.findChild<QDialog*>("preferencesDialog");
                auto tabs = dialog ? dialog->findChild<QTabWidget*>("preferencesTabs") : nullptr;
                auto page = tabs ? dynamic_cast<OfficeSettings*>(tabs->widget(1)) : nullptr;
                found = page && tabs->currentIndex() == 0;
                if (page) { tabs->setCurrentIndex(1); act(dialog, page); }
                if (dialog) { if (save) dialog->accept(); else dialog->reject(); }
            });
            window.showPreferences();
            return found && rig.drain();
        };
        rig.service.mode("never", {{"wouldClose", 4}, {"observe", true}, {"policyError", "office.json: \"version\" is older than 3"}});
        QVERIFY(rig.deliver());
        QStringList cut;
        QVERIFY(inSettings([&](QDialog* dialog, OfficeSettings* page) {
            QVERIFY(page->exception->isChecked() && !page->watch->isChecked() && page->observe->isChecked());
            QVERIFY(page->exception->isEnabled() && page->watch->isEnabled() && page->observe->isEnabled());
            QCOMPARE(dialog->findChild<QLabel*>("officeInfo")->text(), QString("Настройки офиса: версия 3. Последний раз офис узнан: 09:12."));
            QVERIFY(page->change && !page->findChild<QLabel*>("officeNetworkSummary")->text().isEmpty());
            QCOMPARE(dialog->findChild<QLabel*>("officePolicyError")->text(),
                QString("Файл с настройками офиса не принят: office.json: \"version\" is older than 3. Действуют прежние настройки."));
            QVERIFY(!dialog->findChild<QLabel*>("officeLockedNote"));
            bool counted = false;
            for (auto help : page->findChildren<QLabel*>("settingHelp")) counted |= help->text().contains("Записано случаев: 4.");
            QVERIFY(counted);
            QCoreApplication::processEvents();
            cut = cutTexts(dialog);
        }, true));
        QCOMPARE(cut, QStringList());
        QVERIFY(rig.service.commands.isEmpty()); // saved, but nothing was changed
        QVERIFY(inSettings([](QDialog*, OfficeSettings* page) { page->watch->click(); page->observe->click(); }, false));
        QVERIFY(rig.service.commands.isEmpty()); // changed, but not saved
        QVERIFY(inSettings([](QDialog*, OfficeSettings* page) { page->watch->click(); }, true));
        QCOMPARE(rig.last().params, (QJsonObject{{"method", "watch"}}));
        QVERIFY(inSettings([](QDialog*, OfficeSettings* page) { page->observe->click(); }, true));
        QCOMPARE(rig.last().params, (QJsonObject{{"observe", false}}));
        QCOMPARE(methods(rig), (QStringList{"office", "office"}));
        // What the service refuses is said.
        rig.service.refusals.insert("office", "The office settings could not be saved");
        QVERIFY(inSettings([](QDialog*, OfficeSettings* page) { page->watch->click(); }, true));
        QCOMPARE(rig.line(), QString("Не удалось сохранить настройки режима «Вне офиса»."));
        rig.service.refusals.clear();

        // The trial and the mode itself exclude each other.
        rig.service.place("office", {{"method", "watch"}});
        QVERIFY(rig.deliver());
        rig.service.commands.clear();
        QVERIFY(inSettings([](QDialog*, OfficeSettings* page) {
            QVERIFY(page->watch->isChecked() && page->watch->isEnabled());
            QVERIFY(!page->observe->isEnabled() && !page->observe->isChecked());
            page->exception->click();
        }, true));
        QCOMPARE(rig.last().params, (QJsonObject{{"method", "exception"}}));
        // Set by the administrator: to be read, not to be changed.
        rig.service.commands.clear();
        rig.service.place("office", {{"locked", true}, {"lastOffice", 0},
            {"policyError", "office.json is missing; the settings read last stay in force"}});
        QVERIFY(rig.deliver());
        QVERIFY(inSettings([](QDialog* dialog, OfficeSettings* page) {
            QVERIFY(!page->exception->isEnabled() && !page->watch->isEnabled() && !page->observe->isEnabled());
            QVERIFY(page->journal->isEnabled());
            QCOMPARE(dialog->findChild<QLabel*>("officeLockedNote")->text(), QString("Эти настройки задаёт администратор."));
            QVERIFY(dialog->findChild<QLabel*>("officeInfo")->text().contains("ещё ни разу не узнан"));
            QCOMPARE(dialog->findChild<QLabel*>("officePolicyError")->text(), QString("Файла с настройками офиса нет. Действуют прежние настройки."));
            page->watch->click();
        }, true));
        QVERIFY(rig.service.commands.isEmpty());
    }

    // The longest page decides how tall the window is: on none of them, in
    // neither language, is a line cut.
    void everyPageOfTheSettingsHasRoom()
    {
        const auto back = qScopeGuard([] { Lang::setChoice("ru"); });
        Rig rig; QVERIFY(rig.start());
        auto& window = *rig.window;
        rig.service.mode("never", {{"wouldClose", 4}, {"observe", true}, {"policyError", "office.json is missing"}});
        rig.service.devices(false, false, 3, "made-up-router"); // the longest of the reasons
        QVERIFY(rig.deliver());
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language); window.retranslateUi();
            int pages = 0;
            QStringList cut;
            QTimer::singleShot(0, &window, [&] {
                auto dialog = window.findChild<QDialog*>("preferencesDialog");
                auto tabs = dialog ? dialog->findChild<QTabWidget*>("preferencesTabs") : nullptr;
                for (; tabs && pages < tabs->count(); ++pages) {
                    tabs->setCurrentIndex(pages);
                    QCoreApplication::processEvents();
                    cut += cutTexts(dialog);
                }
                if (dialog) dialog->reject();
            });
            window.showPreferences();
            QCOMPARE(pages, 3);
            QCOMPARE(cut, QStringList());
        }
    }

    void printersAtHomeHaveTheirOwnPage()
    {
        for (const bool office : {false, true}) {
            Rig rig; QVERIFY(rig.start());
            auto& window = *rig.window;
            if (office) rig.service.place("outside"); else rig.service.blockBySwitch(true);
            const auto inSettings = [&](const std::function<void(QDialog*, LocalSettings*)>& act, bool save) {
                bool found = false;
                QTimer::singleShot(0, &window, [&] {
                    auto dialog = window.findChild<QDialog*>("preferencesDialog");
                    auto tabs = dialog ? dialog->findChild<QTabWidget*>("preferencesTabs") : nullptr;
                    auto page = tabs ? dynamic_cast<LocalSettings*>(tabs->widget(2)) : nullptr;
                    found = page && tabs->currentIndex() == 0 && tabs->tabText(tabs->indexOf(page)) == "Локальная сеть";
                    // Nobody has looked at it: the service is not asked to look at the network.
                    if (page) { found &= rig.drain() && rig.service.commands.isEmpty(); tabs->setCurrentWidget(page); found &= rig.drain(); act(dialog, page); }
                    if (dialog) { if (save) dialog->accept(); else dialog->reject(); }
                });
                window.showPreferences();
                return found && rig.drain();
            };
            const QJsonObject look{{"look", true}};

            // It is not known yet, and then it is.
            rig.service.devices(false, false, 0);
            QVERIFY(rig.deliver());
            QStringList cut;
            QVERIFY(inSettings([&](QDialog* dialog, LocalSettings* page) {
                QCOMPARE(rig.last().method, QString("local-network")); QCOMPARE(rig.last().params, look);
                QVERIFY(!page->box->isChecked() && !page->box->isEnabled() && !page->forget->isEnabled());
                rig.service.devices(false, false, 0, "looking"); QVERIFY(rig.deliver());
                QCOMPARE(page->note->text(), QString("Смотрим, что это за сеть…"));
                rig.service.devices(false, true, 0); QVERIFY(rig.deliver());
                QVERIFY(page->box->isEnabled() && !page->box->isChecked() && page->note->isHidden());
                QCOMPARE(page->count->text(), QString("Пока нет."));
                QStringList said;
                for (const QString why : {"looking", "offline", "no-router", "shared-router", "made-up-router", "not-private", "too-wide", "company", "vpn", "full", "something new"}) {
                    rig.service.devices(false, false, 3, why); QVERIFY(rig.deliver());
                    QVERIFY(!page->box->isEnabled() && !page->note->isHidden());
                    QVERIFY2(!page->note->text().isEmpty() && !page->note->text().contains(why), qPrintable(why));
                    // Each reason has words of its own; one that is not known here is still being looked at.
                    QCOMPARE(said.contains(page->note->text()), why == "something new");
                    said << page->note->text();
                    QCoreApplication::processEvents();
                    cut += cutTexts(dialog);
                }
                QCOMPARE(page->count->text(), QString("Разрешено: 3."));
                rig.service.devices(false, true, 0); QVERIFY(rig.deliver());
            }, true));
            QCOMPARE(cut, QStringList());
            QCOMPARE(methods(rig), QStringList{"local-network"}); // only the look: nothing was changed

            // Ticked, but not saved; then saved. The state that comes every
            // two seconds does not take the tick away.
            rig.service.commands.clear();
            const auto tick = [&](QDialog*, LocalSettings* page) { page->box->click(); QVERIFY(rig.deliver()); QVERIFY(page->box->isChecked()); };
            QVERIFY(inSettings(tick, false)); QCOMPARE(rig.last().params, look);
            rig.service.commands.clear();
            QVERIFY(inSettings(tick, true));
            QCOMPARE(rig.last().params, (QJsonObject{{"here", true}, {"network", "5f2c19ab"}}));
            // Allowed here: it is taken back in the same place.
            rig.service.devices(true, false, 2); QVERIFY(rig.deliver());
            rig.service.commands.clear();
            QVERIFY(inSettings([&](QDialog*, LocalSettings* page) { QVERIFY(page->box->isChecked() && page->box->isEnabled()); }, true));
            QCOMPARE(rig.last().params, look);
            rig.service.commands.clear();
            QVERIFY(inSettings([&](QDialog*, LocalSettings* page) { page->box->click(); }, true));
            QCOMPARE(rig.last().params, (QJsonObject{{"here", false}, {"network", "5f2c19ab"}}));
            // Another network while the page is open: the tick was for the one before.
            rig.service.devices(false, true, 2); QVERIFY(rig.deliver());
            rig.service.commands.clear();
            QVERIFY(inSettings([&](QDialog*, LocalSettings* page) {
                page->box->click();
                rig.service.devices(false, false, 2, "offline"); QVERIFY(rig.deliver());
                rig.service.devices(false, true, 2); QVERIFY(rig.deliver());
                QVERIFY(!page->box->isChecked());
            }, true));
            QCOMPARE(rig.last().params, look);
            // All of them are forgotten at once, without "Save".
            rig.service.devices(true, false, 2); QVERIFY(rig.deliver());
            rig.service.commands.clear();
            QVERIFY(inSettings([&](QDialog*, LocalSettings* page) {
                page->forget->click(); QVERIFY(rig.drain());
                QCOMPARE(rig.last().params, (QJsonObject{{"forget", true}}));
                rig.service.devices(false, true, 0); QVERIFY(rig.deliver());
                QVERIFY(!page->box->isChecked() && !page->forget->isEnabled());
            }, false));
            // With an open network there is nothing to allow, and it is said.
            if (office) rig.service.place("office"); else rig.service.blockBySwitch(false);
            QVERIFY(rig.deliver());
            rig.service.commands.clear();
            QVERIFY(inSettings([&](QDialog*, LocalSettings* page) {
                QVERIFY(page->box->isEnabled());
                QCOMPARE(page->note->text(), QString("Сейчас интернет открыт, эти устройства доступны и так."));
            }, false));
            if (office) rig.service.place("outside"); else rig.service.blockBySwitch(true);
            // What the service refuses is said, but not that it could not look.
            rig.service.refusals.insert("local-network", "The list of allowed networks could not be saved");
            QVERIFY(rig.deliver());
            rig.service.commands.clear();
            const auto before = rig.line();
            QVERIFY(inSettings([](QDialog*, LocalSettings*) {}, true)); QCOMPARE(rig.line(), before);
            rig.service.commands.clear();
            QVERIFY(inSettings([](QDialog*, LocalSettings* page) { page->box->click(); }, true));
            QCOMPARE(rig.line(), QString("Не удалось сохранить список разрешённых сетей."));
        }
    }

    // The laptop goes from one network that can be allowed straight to the
    // next while the settings are open: the tick was for the first one.
    void theTickIsForTheNetworkThatIsShown()
    {
        Rig rig; QVERIFY(rig.start());
        auto& window = *rig.window;
        rig.service.blockBySwitch(true);
        const auto inSettings = [&](const std::function<void(QDialog*, LocalSettings*)>& act) {
            bool looked = false;
            QTimer::singleShot(0, &window, [&] {
                auto dialog = window.findChild<QDialog*>("preferencesDialog");
                auto tabs = dialog ? dialog->findChild<QTabWidget*>("preferencesTabs") : nullptr;
                auto page = tabs ? dynamic_cast<LocalSettings*>(tabs->widget(2)) : nullptr;
                const auto leave = qScopeGuard([&] { if (dialog) dialog->accept(); });
                QVERIFY(page);
                tabs->setCurrentWidget(page); QVERIFY(rig.drain());
                act(dialog, page);
                looked = !QTest::currentTestFailed();
            });
            window.showPreferences();
            return looked && rig.drain();
        };
        const QJsonObject first{{"here", true}, {"network", "5f2c19ab"}}, second{{"here", true}, {"network", "77aa0312"}};
        for (const auto language : {"ru", "en"}) {
            const bool russian = language == QLatin1String("ru");
            Lang::setChoice(language); window.retranslateUi();
            rig.service.refusals.clear();
            rig.service.devices(false, true, 1); QVERIFY(rig.deliver());
            rig.service.commands.clear();
            QVERIFY(inSettings([&](QDialog* dialog, LocalSettings* page) {
                // Which network "this network" is: the connection is named.
                const auto where = page->findChild<QLabel*>("localNetworkWhere");
                QVERIFY(where && !where->isHidden());
                QCOMPARE(where->text(), russian ? QString("Сейчас это сеть подключения «Ethernet 2».") : QString("Now this is the network of the connection “Ethernet 2”."));
                page->box->click(); QVERIFY(page->box->isChecked());
                QCOMPARE(page->changes(), first);
                // The same one, told again every two seconds: the tick stays.
                rig.service.devices(false, true, 1); QVERIFY(rig.deliver());
                QVERIFY(page->box->isChecked() && page->note->isHidden());
                // Another one, which could be allowed just as well.
                rig.service.devices(false, true, 1, {}, true, "77aa0312"); QVERIFY(rig.deliver());
                QVERIFY(!page->box->isChecked() && page->box->isEnabled() && page->changes().isEmpty());
                QCOMPARE(page->note->text(), russian ? QString("Сеть сменилась: флажок был для прежней.") : QString("The network has changed: the tick was for the one before."));
                QCoreApplication::processEvents();
                QCOMPARE(cutTexts(dialog), QStringList());
                // It is said until the person has decided again, and then the tick is for this one.
                rig.service.devices(false, true, 1, {}, true, "77aa0312"); QVERIFY(rig.deliver());
                QVERIFY(!page->note->isHidden());
                page->box->click();
                QVERIFY(page->box->isChecked() && page->note->isHidden());
                QCOMPARE(page->changes(), second);
            }));
            QCOMPARE(rig.last().method, QString("local-network")); QCOMPARE(rig.last().params, second);
            // No network between the two: no connection is named, and the tick is gone as well.
            rig.service.devices(false, true, 1); QVERIFY(rig.deliver());
            rig.service.commands.clear();
            QVERIFY(inSettings([&](QDialog*, LocalSettings* page) {
                page->box->click();
                rig.service.devices(false, false, 1, "offline", true, {}); QVERIFY(rig.deliver());
                const auto where = page->findChild<QLabel*>("localNetworkWhere");
                QVERIFY(where && where->isHidden() && !page->box->isEnabled());
                rig.service.devices(false, true, 1, {}, true, "77aa0312"); QVERIFY(rig.deliver());
                QVERIFY(!page->box->isChecked() && page->changes().isEmpty() && !where->isHidden());
            }));
            for (const auto& command : rig.service.commands) QCOMPARE(command.params, (QJsonObject{{"look", true}}));
            // The service saw the change before the window did: it changes nothing and says so.
            rig.service.devices(false, true, 1); QVERIFY(rig.deliver());
            rig.service.refusals.insert("local-network", "The network is another one now: nothing was changed");
            QVERIFY(inSettings([](QDialog*, LocalSettings* page) { page->box->click(); }));
            QCOMPARE(rig.last().params, first);
            QCOMPARE(rig.line(), russian ? QString("Сеть уже другая: ничего не изменено.") : QString("The network is another one now: nothing was changed"));
        }
        Lang::setChoice("ru"); window.retranslateUi();
    }

    // An older service does not know it, and an administrator may not want it.
    void printersAreNotOfferedWhereTheyCannotBe()
    {
        Rig rig; QVERIFY(rig.start());
        auto& window = *rig.window;
        for (const bool known : {false, true}) {
            if (known) rig.service.devices(false, false, 1, "policy", false);
            for (const bool office : {false, true}) {
                if (office) rig.service.place("outside"); else { rig.service.blockBySwitch(true); rig.service.office = {}; }
                QVERIFY(rig.deliver());
                bool looked = false;
                QTimer::singleShot(0, &window, [&] {
                    auto dialog = window.findChild<QDialog*>("preferencesDialog");
                    auto tabs = dialog ? dialog->findChild<QTabWidget*>("preferencesTabs") : nullptr;
                    looked = tabs && tabs->count() == 2 && !dialog->findChild<QWidget*>("localNetworkBox");
                    if (dialog) dialog->accept();
                });
                window.showPreferences();
                QVERIFY(looked && rig.drain());
                QVERIFY(rig.service.commands.isEmpty());
            }
        }
    }

    // Behind a phone that shares its connection the place changes without a new
    // network, perhaps every few seconds. It is still the same stay: the window
    // follows, the small panel says each thing once, and what somebody is about
    // to save in the settings stays as it is.
    void aPlaceThatChangesEveryFewSecondsIsFollowedCalmly()
    {
        using Kind = OutsidePanel::Kind;
        const QJsonObject silent{{"arrival", "run-7"}, {"portal", ""}}, wants{{"arrival", "run-7"}, {"portal", "login"}};
        {
            Rig rig; QVERIFY(rig.start(false));
            rig.service.place("outside", silent); QVERIFY(rig.deliver()); QVERIFY(rig.explains(Kind::Closed));
            rig.service.place("outside", wants); QVERIFY(rig.deliver()); QVERIFY(rig.explains(Kind::Login));
            for (int round = 0; round < 5; ++round) {
                rig.service.place("office"); QVERIFY(rig.deliver()); QVERIFY(!rig.explains());
                rig.service.place("outside", silent); QVERIFY(rig.deliver()); QVERIFY(!rig.explains());
                rig.service.place("outside", wants); QVERIFY(rig.deliver()); QVERIFY(!rig.explains());
            }
            // Another stay is another matter.
            rig.service.place("outside", {{"arrival", "run-8"}, {"portal", "login"}}); QVERIFY(rig.deliver());
            QVERIFY(rig.explains(Kind::Login));
        }
        Rig rig; QVERIFY(rig.start());
        const auto card = rig.window->findChild<PortalCard*>("portalCard");
        QVERIFY(card);
        for (int round = 0; round < 5; ++round) {
            rig.service.place("outside", wants); QVERIFY(rig.deliver());
            QVERIFY(!card->isHidden()); QCOMPARE(card->button->text(), QString("Открыть на 15 минут и войти"));
            rig.service.place("office"); QVERIFY(rig.deliver()); QVERIFY(card->isHidden());
            rig.service.place("outside", silent); QVERIFY(rig.deliver()); QVERIFY(card->isHidden());
            QVERIFY(!rig.explains()); // the window says it all
        }
        // The devices at home, in a network that is watched as closely: a home, where the file names the networks of the company.
        rig.service.devices(false, true, 1); QVERIFY(rig.deliver());
        rig.service.commands.clear();
        bool looked = false;
        QTimer::singleShot(0, rig.window.get(), [&] {
            auto dialog = rig.window->findChild<QDialog*>("preferencesDialog");
            auto tabs = dialog ? dialog->findChild<QTabWidget*>("preferencesTabs") : nullptr;
            auto page = tabs ? dynamic_cast<LocalSettings*>(tabs->widget(2)) : nullptr;
            const auto leave = qScopeGuard([&] { if (dialog) dialog->accept(); });
            QVERIFY(page);
            tabs->setCurrentWidget(page); QVERIFY(rig.drain());
            page->box->click();
            for (int round = 0; round < 5; ++round) {
                rig.service.place("office"); QVERIFY(rig.deliver());
                QVERIFY(page->box->isChecked() && page->box->isEnabled());
                QCOMPARE(page->note->text(), QString("Сейчас интернет открыт, эти устройства доступны и так."));
                rig.service.place("outside", round % 2 ? wants : silent); QVERIFY(rig.deliver());
                QVERIFY(page->box->isChecked() && page->box->isEnabled() && page->note->isHidden());
            }
            QCOMPARE(page->changes(), (QJsonObject{{"here", true}, {"network", "5f2c19ab"}}));
            looked = true;
        });
        rig.window->showPreferences();
        QVERIFY(looked && rig.drain());
        QCOMPARE(rig.last().method, QString("local-network")); QCOMPARE(rig.last().params, (QJsonObject{{"here", true}, {"network", "5f2c19ab"}}));
        // And behind the phone itself: nothing to tick, the same reason in every place.
        rig.service.devices(false, false, 1, "made-up-router"); QVERIFY(rig.deliver());
        rig.service.commands.clear();
        looked = false;
        QTimer::singleShot(0, rig.window.get(), [&] {
            auto dialog = rig.window->findChild<QDialog*>("preferencesDialog");
            auto tabs = dialog ? dialog->findChild<QTabWidget*>("preferencesTabs") : nullptr;
            auto page = tabs ? dynamic_cast<LocalSettings*>(tabs->widget(2)) : nullptr;
            const auto leave = qScopeGuard([&] { if (dialog) dialog->accept(); });
            QVERIFY(page);
            tabs->setCurrentWidget(page); QVERIFY(rig.drain());
            QString reason;
            for (const QString place : {"outside", "office", "outside", "checking", "office"}) {
                rig.service.place(place, place == "outside" ? wants : QJsonObject()); QVERIFY(rig.deliver());
                QVERIFY(!page->box->isEnabled() && !page->box->isChecked() && !page->note->isHidden());
                if (reason.isEmpty()) reason = page->note->text();
                QCOMPARE(page->note->text(), reason);
            }
            QVERIFY(reason.contains("телефон") && page->changes().isEmpty());
            looked = true;
        });
        rig.window->showPreferences();
        QVERIFY(looked && rig.drain());
        for (const auto& command : rig.service.commands) QCOMPARE(command.params, (QJsonObject{{"look", true}}));
    }

    void theJournalIsReadAndCopied()
    {
        const auto entry = [](int minutes, QJsonObject what) { what.insert("t", double(at(12, 0) + minutes * 60)); return what; };
        const QJsonArray entries{
            entry(0, {{"event", "start"}}),
            entry(1, {{"event", "policy"}, {"version", 3}}),
            entry(2, {{"event", "policy"}, {"error", "office.json is not valid JSON"}}),
            entry(3, {{"event", "mode"}, {"mode", "outside"}, {"method", "exception"}, {"by", "administrator"}}),
            entry(4, {{"event", "proof"}, {"server", "10.20.0.10:8443"}, {"ms", 14}, {"link", "test0"}, {"network", "5f2c19ab"}}),
            entry(5, {{"event", "place"}, {"place", "office"}, {"link", "test0"}, {"network", "5f2c19ab"}}),
            entry(6, {{"event", "place"}, {"place", "outside"}, {"why", "silent"}, {"link", "test1"}, {"network", "c01d77e4"}, {"block", true}}),
            entry(7, {{"event", "opened"}, {"minutes", 60}, {"reason", "vpn"}}),
            entry(7, {{"event", "place"}, {"place", "opened"}}),
            entry(8, {{"event", "closed"}, {"by", "hand"}}),
            entry(9, {{"event", "vpn"}, {"seconds", 214}}),
            entry(10, {{"event", "place"}, {"place", "outside"}, {"why", "other-key"}, {"observe", true}}),
            entry(11, {{"event", "error"}, {"text", "pfctl timed out"}}),
            entry(12, {{"event", "something new"}, {"value", 5}})};
        Rig rig; QVERIFY(rig.start());
        rig.service.place("office");
        QVERIFY(rig.deliver());
        rig.service.holdAnswers = true;
        rig.window->showOfficeJournal(rig.window.get());
        auto journal = dynamic_cast<OfficeJournal*>(rig.window->findChild<QDialog*>("officeJournalDialog"));
        QVERIFY(journal && journal->isVisible());
        QVERIFY(journal->table->isHidden() && !journal->note->isHidden() && !journal->copy->isEnabled());
        QTRY_COMPARE(methods(rig), QStringList{"office-journal"});
        journal->close();
        QVERIFY(rig.drain());
        rig.service.answerHeld(); // the window it was for is gone
        rig.service.holdAnswers = false;
        QVERIFY(rig.drain());

        rig.service.results.insert("office-journal", {{"entries", entries}});
        rig.window->showOfficeJournal(rig.window.get());
        QTRY_VERIFY((journal = dynamic_cast<OfficeJournal*>(rig.window->findChild<QDialog*>("officeJournalDialog"))));
        QTRY_VERIFY(!journal->table->isHidden());
        // The newest first; the opening is told once, not twice.
        QStringList said;
        for (int row = 0; row < journal->table->rowCount(); ++row) said << journal->table->item(row, 1)->text();
        QCOMPARE(said, (QStringList{"{\"event\":\"something new\",\"t\":" + QString::number(at(12, 12)) + ",\"value\":5}",
            "Сбой: pfctl timed out",
            "Не офисная сеть: интернет был бы закрыт (ответ пришёл с чужим ключом)",
            "VPN подключён через 214 с после входа в эту сеть",
            "Открытие вручную закончилось: закрыто вручную",
            "Открыт вручную на 1 час: VPN не подключается",
            "Не офисная сеть: интернет закрыт (офисные серверы не дали верного ответа)",
            "Офисная сеть: интернет открыт",
            "Офис подтвердил сервер 10.20.0.10:8443 за 14 мс",
            "Режим «Вне офиса», офис — исключение (задано администратором)",
            "Файл с настройками офиса не принят: office.json is not valid JSON",
            "Прочитаны настройки офиса, версия 3",
            "Служба запущена"}));
        QCOMPARE(journal->table->item(6, 2)->text(), QString("test1"));
        QCOMPARE(journal->table->item(6, 0)->text(), QDateTime::fromSecsSinceEpoch(at(12, 6)).toString("dd.MM HH:mm:ss"));
        QGuiApplication::clipboard()->clear();
        journal->copy->click();
        const auto copied = QGuiApplication::clipboard()->text().split('\n');
        QCOMPARE(copied.size(), 1 + said.size());
        QVERIFY(copied.first().contains(QStringLiteral(PROJECT_VERSION))); // which version wrote it
        QVERIFY(copied.at(1).endsWith("Служба запущена"));                 // for reading: the oldest first
        QVERIFY(copied.at(7).contains("test1") && copied.at(7).contains("c01d77e4"));
        journal->close();
        QTRY_VERIFY(!rig.window->findChild<QDialog*>("officeJournalDialog"));

        // Nothing yet, and an answer that is none.
        rig.service.results.insert("office-journal", {{"entries", QJsonArray()}});
        rig.window->showOfficeJournal(rig.window.get());
        journal = dynamic_cast<OfficeJournal*>(rig.window->findChild<QDialog*>("officeJournalDialog"));
        QTRY_COMPARE(journal->note->text(), QString("Записей пока нет."));
        QVERIFY(!journal->note->isHidden() && journal->table->isHidden() && !journal->copy->isEnabled());
        journal->close();
        QTRY_VERIFY(!rig.window->findChild<QDialog*>("officeJournalDialog"));
        rig.service.refusals.insert("office-journal", "The office is not set up on this computer");
        rig.window->showOfficeJournal(rig.window.get());
        journal = dynamic_cast<OfficeJournal*>(rig.window->findChild<QDialog*>("officeJournalDialog"));
        QTRY_COMPARE(journal->note->text(), QString("Офис на этом компьютере не настроен. Обратитесь к администратору."));

        // As long as it gets: read at once, every line whole.
        QJsonArray many;
        for (int index = 0; index < 300; ++index) many.append(entries.at(index % entries.size()));
        OfficeJournal full("test");
        // What this program needs, not what else the computer is busy with.
        const auto begun = std::clock();
        full.setEntries(many);
        full.show();
        QCoreApplication::processEvents();
        const auto needed = double(std::clock() - begun) / CLOCKS_PER_SEC;
        QVERIFY2(needed < 1.5, qPrintable(QString::number(needed)));
        QVERIFY(full.table->rowCount() > 270);
    }

    // ---- words ----

    void everyErrorOfTheServiceHasARussianText()
    {
        const QHash<QString, QString> expected{
            {"This setting is managed by the administrator", "Эту настройку задаёт администратор."},
            {"The office is not set up on this computer", "Офис на этом компьютере не настроен. Обратитесь к администратору."},
            {"There is no network connection to open", "Сейчас нет сети, открывать нечего. Подключитесь к Wi-Fi или кабелю."},
            {"Opening by hand is available only in the mode \"outside the office\"", "Открыть вручную можно только в режиме «Вне офиса»."},
            {"The office settings could not be saved", "Не удалось сохранить настройки режима «Вне офиса»."},
            {"This network cannot be allowed: full", "Эту сеть разрешить нельзя."},
            {"The list of allowed networks could not be saved", "Не удалось сохранить список разрешённых сетей."},
            {"Unsupported local network parameter", "Служба не поняла команду. Обновите приложение."},
            {"The office exceptions could not be applied: pfctl timed out", "Не удалось открыть сеть в правилах блокировки: "},
            {"An office exception is not valid: 10.20.0.0/33", "Правило для офисной сети неверно: 10.20.0.0/33"}};
        for (auto it = expected.begin(); it != expected.end(); ++it) {
            Lang::setChoice("ru");
            const auto text = MainWindow::serviceErrorText(it.key());
            QVERIFY2(text.startsWith(it.value()), qPrintable(text));
            Lang::setChoice("en");
            QCOMPARE(MainWindow::serviceErrorText(it.key()), it.key());
        }
        Lang::setChoice("ru");
    }

    void theWordsAreWhole()
    {
        struct State { const char* name; std::function<void(FakeService&)> set; };
        const QList<State> states{
            {"never", [](FakeService& s) { s.mode("never"); }}, {"always", [](FakeService& s) { s.mode("always"); }},
            {"office", [](FakeService& s) { s.place("office"); }}, {"outside", [](FakeService& s) { s.place("outside"); }},
            {"other", [](FakeService& s) { s.place("outside", {{"why", "other-connection"}, {"link", "Thunderbolt Ethernet Slot 1, Port 2"}}); }},
            {"second", [](FakeService& s) { s.place("outside", {{"why", "second-connection"}, {"link", "Thunderbolt Ethernet Slot 1, Port 2"}}); }},
            {"login page", [](FakeService& s) { s.place("outside", {{"portal", "login"}}); }},
            {"signing in", [](FakeService& s) { s.opened(at(15, 40), "portal"); s.office.insert("portal", "login"); }},
            {"signed in", [](FakeService& s) { s.opened(at(15, 40), "portal"); s.office.insert("portal", "done"); }},
            {"opened", [](FakeService& s) { s.opened(at(15, 40)); }}, {"support", [](FakeService& s) { s.opened(at(14, 20, 1), "support"); }},
            {"offline", [](FakeService& s) { s.place("offline"); }},
            {"checking", [](FakeService& s) { s.place("checking", {{"checkingMs", 4000}}); }},
            {"waiting", [](FakeService& s) { s.mode("always", {{"mode", "outside"}, {"waiting", true}}); }},
            {"locked", [](FakeService& s) { s.place("outside", {{"locked", true}}); }},
            {"refused", [](FakeService& s) { s.place("office"); s.firewall.insert("error", "The office exceptions could not be applied: pfctl timed out"); }}};
        Rig rig; QVERIFY(rig.start());
        auto& window = *rig.window;
        QSet<QString> english;
        for (const QString language : {"en", "ru"}) {
            Lang::setChoice(language);
            window.retranslateUi();
            window.resize(window.minimumWidth(), window.height());
            for (const auto& state : states) {
                state.set(rig.service);
                QVERIFY(rig.deliver());
                const auto where = [&](const QStringList& cut) { return qPrintable(language + ", " + state.name + ": " + cut.join(" | ")); };
                auto cut = cutTexts(&window);
                QVERIFY2(cut.isEmpty(), where(cut));
                rig.panel()->show();
                QCoreApplication::processEvents();
                cut = cutTexts(rig.panel());
                QVERIFY2(cut.isEmpty(), where(cut));
                rig.panel()->hide();
                // No sentence is left in the other language.
                const auto words = rig.title() + rig.subtitle() + rig.line() + rig.wayOut()->text() + rig.menuItem()->text()
                    + rig.window->m_portalCard->text->text() + rig.window->m_portalCard->button->text()
                    + rig.panel()->modeText->text() + rig.position("outside")->text() + rig.position("outside")->toolTip();
                const bool cyrillic = words.contains(QRegularExpression("[А-Яа-яЁё]"));
                QVERIFY2(cyrillic == (language == "ru"), qPrintable(words));
            }
            // The question about "never", the small panel in all its forms, the dialog.
            rig.service.place("outside");
            QVERIFY(rig.deliver());
            rig.position("never")->click();
            QCoreApplication::processEvents();
            QCOMPARE(cutTexts(&window), QStringList());
            window.closeKillSwitchConfirmation();
            OutsidePanel panel;
            for (const auto kind : {OutsidePanel::Kind::Closed, OutsidePanel::Kind::Ending, OutsidePanel::Kind::Intro,
                     OutsidePanel::Kind::Login, OutsidePanel::Kind::Done}) {
                for (const auto& detail : {QString(), OfficeView::subtitle(OfficeView::State::of(merged(rig.service.status(),
                         {{"office", merged(rig.service.office, {{"why", "other-connection"}, {"link", "Thunderbolt Ethernet Slot 1, Port 2"}})}})))}) {
                    panel.setContent(kind, detail, 1);
                    panel.appear();
                    QCoreApplication::processEvents();
                    QCOMPARE(cutTexts(&panel), QStringList());
                    QVERIFY(panel.height() < 200);
                }
            }
            OfficeOpenDialog dialog;
            dialog.show();
            QCoreApplication::processEvents();
            QCOMPARE(cutTexts(&dialog), QStringList());
        }
    }

    void aTimeOfAnotherDayCarriesItsDate()
    {
        const auto tomorrow = QDate::currentDate().addDays(1);
        QCOMPARE(OfficeView::moment(at(15, 40)), QString("15:40"));
        QCOMPARE(OfficeView::moment(at(0, 5, 1)), QString("00:05 ") + tomorrow.toString("dd.MM"));
        Lang::setChoice("en");
        QCOMPARE(OfficeView::moment(at(0, 5, 1)), QString("00:05, ") + QLocale::c().toString(tomorrow, "d MMM"));
        QCOMPARE(OfficeView::duration(15), QString("15 minutes"));
        QCOMPARE(OfficeView::duration(480), QString("8 hours"));
        Lang::setChoice("ru");
        QCOMPARE(OfficeView::duration(1), QString("1 минуту"));
        QCOMPARE(OfficeView::duration(22), QString("22 минуты"));
        QCOMPARE(OfficeView::duration(15), QString("15 минут"));
        QCOMPARE(OfficeView::duration(60), QString("1 час"));
        QCOMPARE(OfficeView::duration(1440), QString("24 часа"));
        QCOMPARE(OfficeView::duration(480), QString("8 часов"));
    }

    // Every picture of the feature can be made without a service.
    void everyViewHasAPicture()
    {
        qApp->setProperty("previewMode", true);
        qApp->setProperty("previewScreenshot", true);
        const auto leave = qScopeGuard([] { qApp->setProperty("previewMode", QVariant()); qApp->setProperty("previewScreenshot", QVariant()); Motion::thaw(); });
        const auto views = MainWindow::officePreviewViews();
        for (const QString needed : {"office-inside", "office-outside", "office-other-connection", "office-opened", "office-waiting",
                 "office-locked", "office-panel", "office-panel-ending", "office-portal", "office-portal-page",
                 "office-portal-done", "office-panel-portal", "office-panel-portal-done", "office-open-dialog", "office-journal",
                 "office-settings", "office-network", "office-devices", "office-tray"})
            QVERIFY2(views.contains(needed), qPrintable(needed));
        for (const auto& name : MainWindow::previewViews()) QVERIFY(!views.contains(name));
        MainWindow window(nullptr, true);
        window.show();
        for (const auto& name : views) {
            auto picture = window.previewView(name);
            QVERIFY2(picture && picture->size().isValid() && !picture->grab().isNull(), qPrintable(name));
            if (picture != &window && picture != window.m_trayPanel) picture->close();
        }
        window.previewView("office-outside");
        QCOMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), QString("Сеть заблокирована"));
        window.previewView("disconnected");
        QCOMPARE(window.findChild<QLabel*>("statusTitleLabel")->text(), QString("Не подключено"));
        QVERIFY(window.findChild<OfficeChoice*>("officeChoice")->isHidden());
    }
};

QTEST_MAIN(OfficeUiTest)
#include "OfficeUiTest.moc"
