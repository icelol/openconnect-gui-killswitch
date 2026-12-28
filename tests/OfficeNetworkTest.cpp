// SPDX-License-Identifier: GPL-2.0-or-later
// "Office network" in the settings as a person meets it. The files, the
// servers and the administrator are made up: nothing of this computer is read,
// asked or changed.
#include "dialog/Appearance.h"
#include "dialog/LocalSettings.h"
#include "dialog/OfficeSettings.h"

#include <QComboBox>
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QSemaphore>
#include <QSpinBox>
#include <QTemporaryDir>
#include <QtTest>

using AdministratorCommand::Result;
using Office::Answer;

namespace {

const QByteArray company = "{\"schema\":1,\"version\":7,\"dns\":[\"10.20.0.2\",\"10.30.0.2\"],"
    "\"records\":[\"office.example.com TXT <b>first</b> floor\",\"intranet.example.com A 10.20.0.80\"],"
    "\"networks\":[\"10.20.0.0/16\"],\"mode\":\"outside\",\"checkAddress\":false}";

QByteArray numbered(int version, const char* extra = "")
{
    return QByteArray("{\"schema\":1,\"version\":" + QByteArray::number(version)
        + ",\"dns\":[\"10.20.0.9\"],\"records\":[\"office.example.com TXT nine\"]" + extra + "}");
}

QJsonObject object(const QByteArray& file) { return QJsonDocument::fromJson(file).object(); }

QByteArray digest(const QByteArray& contents) { return QCryptographicHash::hash(contents, QCryptographicHash::Sha256); }

// The computer and its administrator.
struct Computer {
    std::optional<QByteArray> installed, brought;
    QList<QStringList> commands;
    QByteArray handed;             // the file of the last installation
    QString folder;                // where it was
    bool priv = false;             // and nobody else could read it
    Result answer{Result::Done, {}};
    std::function<void()> meanwhile; // while the system asks for the rights
    bool keeps = false;              // a newer file is in place: the command says yes and leaves it
    QSemaphore* consent = nullptr; // the person at the dialog of the system
    QList<OfficeTool::Asked> asked;
    std::optional<Office::Policy> policy;
    Qt::HANDLE thread = nullptr;
    std::shared_ptr<bool> cancelled = std::make_shared<bool>(false);

    Computer()
    {
        OfficeNetwork::Backend backend;
        backend.installed = [this] { return installed; };
        backend.brought = [this] { return brought; };
        backend.ask = [this](const Office::Policy& wanted, const std::atomic<bool>*) {
            thread = QThread::currentThreadId();
            policy = wanted;
            if (consent) consent->acquire();
            return asked;
        };
        backend.command = [this](const QStringList& arguments, quintptr, const std::atomic<bool>* cancelled) {
            thread = QThread::currentThreadId();
            commands << arguments;
            if (consent) while (!consent->tryAcquire(1, 10)) if (*cancelled) { *this->cancelled = true; return Result{Result::Cancelled, {}}; }
            if (meanwhile) meanwhile();
            if (answer.kind != Result::Done) return answer;
            // The line is taken apart, and the number compared, as the command does (OfficeToolTest).
            const auto wanted = OfficeTool::request(arguments);
            const auto same = [&wanted](const QByteArray& contents) { return wanted.digest.isEmpty() || digest(contents) == wanted.digest; };
            if (wanted.kind == OfficeTool::Request::Kind::Reset) {
                if (!brought || !same(*brought)) return Result{Result::Refused, "office.json was not put back. The file of the installer is not the one that was shown: its SHA-256 is another."};
                if (!keeps) installed = brought;
                return answer;
            }
            if (wanted.kind != OfficeTool::Request::Kind::Install) return Result{Result::Failed, {}};
            QFile file(wanted.file);
            if (!file.open(QIODevice::ReadOnly)) return Result{Result::Refused, "There is no file"};
            handed = file.readAll();
            folder = QFileInfo(file).absolutePath();
#ifdef Q_OS_WIN
            // The bits say nothing there: the person's own temporary folder is closed to others, and it is in that one.
            priv = QFileInfo(QFileInfo(folder).absolutePath()).canonicalFilePath() == QFileInfo(QDir::tempPath()).canonicalFilePath();
#else
            priv = !(QFileInfo(folder).permissions() & (QFile::ReadGroup | QFile::ReadOther | QFile::ExeOther | QFile::ExeGroup));
#endif
            if (!same(handed)) return Result{Result::Refused, "office.json was not installed. The file is not the one that was handed over: its SHA-256 is another."};
            if (!keeps) installed = handed;
            return answer;
        };
        OfficeNetwork::setBackendForTests(backend);
    }
    ~Computer() { OfficeNetwork::setBackendForTests({}); }
};

OfficeView::State known(bool locked = false)
{
    return OfficeView::State::of({{"office", QJsonObject{{"available", true}, {"mode", "outside"}, {"method", "exception"},
        {"place", "office"}, {"policyVersion", 7}, {"locked", locked}}}});
}

// The office is set up, and the mode is another one, or still waits for its first proof.
OfficeView::State chosen(const char* mode, bool trial = false, bool waiting = false)
{
    const bool outside = mode == QByteArray("outside");
    return OfficeView::State::of({{"office", QJsonObject{{"available", true}, {"mode", outside ? "outside" : ""}, {"method", "exception"},
        {"observe", trial}, {"waiting", waiting}, {"policyVersion", 7}}}, {"firewall", QJsonObject{{"requested", mode == QByteArray("always")}}}});
}

Office::CheckResult result(Answer answer, bool reached, const char* detail = "")
{
    Office::CheckResult result;
    result.answer = answer; result.reached = reached; result.elapsedMs = 12; result.detail = QString::fromLatin1(detail);
    return result;
}

} // namespace

class OfficeNetworkTest : public QObject {
    Q_OBJECT

    template <typename T> static T* find(const QWidget* window, const char* name) { return window->findChild<T*>(QLatin1String(name)); }
    static QString text(const QWidget* window, const char* name)
    {
        const auto label = find<QLabel>(window, name);
        return label && !label->isHidden() ? label->text() : QString();
    }
    static QList<QLineEdit*> names(const QWidget* window) { return visible(window->findChildren<QLineEdit*>("officeRecordName")); }
    static QList<QLineEdit*> values(const QWidget* window) { return visible(window->findChildren<QLineEdit*>("officeRecordValue")); }
    static QList<QLineEdit*> visible(QList<QLineEdit*> all)
    {
        all.removeIf([](const QLineEdit* edit) { return edit->parentWidget()->isHidden(); });
        return all;
    }
    static void click(const QWidget* window, const char* name) { find<QPushButton>(window, name)->click(); }
    // Every line has the place it needs.
    static QStringList cut(QWidget* window)
    {
        QStringList found;
        for (const auto label : window->findChildren<QLabel*>())
            if (label->isVisibleTo(window) && !label->text().isEmpty()
                && label->height() < (label->wordWrap() ? label->heightForWidth(label->width()) : label->sizeHint().height())) found << label->text();
        for (const auto button : window->findChildren<QPushButton*>())
            if (button->isVisibleTo(window) && button->width() < button->sizeHint().width()) found << button->text();
        return found;
    }

private slots:
    void init() { Lang::setChoice("ru"); }

    // That the log of the service leaves the computer, and where to, a person can read.
    void thePageSaysWhereTheLogOfTheServiceGoes()
    {
        Computer computer;
        computer.installed = numbered(3, ",\"logs\":{\"url\":\"https://logs.example.com:8443/upload\"}");
        const QString sent = "Журнал службы отправляется на logs.example.com:8443 через VPN, раз в 2 ч, вместе с логином VPN";
        QCOMPARE(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text(), QString("DNS-серверы: 10.20.0.9\nЗаписи: office.example.com TXT nine\n"
            "Режим выбирает человек за компьютером\n" + sent));
        QCOMPARE(text(std::make_unique<OfficeNetworkDialog>(false).get(), "officeRest"), QString(sent + '.'));
        computer.installed = numbered(3, ",\"logs\":{\"url\":\"https://10.20.0.9/\",\"everyHours\":6,\"user\":false}");
        QVERIFY(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().endsWith("\nЖурнал службы отправляется на 10.20.0.9 через VPN, раз в 6 ч, без логина VPN"));
        computer.installed = numbered(3);
        QVERIFY(!find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().contains("Журнал"));
        Lang::setChoice("en");
        computer.installed = numbered(3, ",\"logs\":{\"url\":\"https://10.20.0.9/\",\"everyHours\":6,\"user\":false}");
        QVERIFY(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().endsWith("\nThe log of the service is sent to 10.20.0.9 through the VPN, every 6 h, without the VPN login"));
        QCOMPARE(text(std::make_unique<OfficeNetworkDialog>(false).get(), "officeRest"), QString("The log of the service is sent to 10.20.0.9 through the VPN, every 6 h, without the VPN login."));
        // Next to everything else a file can say, the line still has its place.
        computer.installed = numbered(3, ",\"networks\":[\"10.20.0.0/16\"],\"portalCheck\":false,\"localNetwork\":false,"
            "\"logs\":{\"url\":\"https://logs-of-the-whole-company.example.com:8443/upload\",\"everyHours\":24}");
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language);
            OfficeSettings page(known());
            page.setStyleSheet(Appearance::styleSheet());
            page.resize(440, page.heightForWidth(440));
            page.show();
            OfficeNetworkDialog window(false);
            window.show();
            QTest::qWait(50);
            QVERIFY(find<QLabel>(&page, "officeNetworkSummary")->text().contains("logs-of-the-whole-company.example.com:8443"));
            QCOMPARE(cut(&page), QStringList());
            QCOMPARE(cut(&window), QStringList());
        }
    }

    void thePageSaysWhatTheFileSays()
    {
        Computer computer;
        computer.installed = company;
        computer.brought = company;
        OfficeSettings page(known());
        const auto summary = find<QLabel>(&page, "officeNetworkSummary");
        QCOMPARE(summary->text(), QString("DNS-серверы: 10.20.0.2, 10.30.0.2\n"
            "Записи: office.example.com TXT <b>first</b> floor, intranet.example.com A 10.20.0.80\n"
            "Сети компании: 10.20.0.0/16\nРежим «Вне офиса» задан этим файлом"));
        QCOMPARE(summary->textFormat(), Qt::PlainText);
        QCOMPARE(page.change->text(), QString("Изменить…"));

        computer.brought = numbered(3);
        computer.installed = numbered(9, ",\"servers\":[\"10.20.0.5:8443\"],\"keys\":[\"sha256/YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=\"],"
            "\"networks\":[\"10.1.0.0/16\",\"10.2.0.0/16\",\"10.3.0.0/16\",\"10.4.0.0/16\",\"10.5.0.0/16\"]");
        QCOMPARE(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text(), QString("DNS-серверы: 10.20.0.9\n"
            "Записи: office.example.com TXT nine\nСерверы проверки с ключом: 1\n"
            "Сети компании: 10.1.0.0/16, 10.2.0.0/16, 10.3.0.0/16 и ещё 2\nРежим выбирает человек за компьютером\n"
            "Изменено на этом компьютере: установщик принёс другой файл"));
        // The same with another number was not changed by anybody.
        computer.brought = numbered(3); computer.installed = numbered(4);
        QVERIFY(!find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().contains("Изменено"));

        // What the file takes away is said here and in the window that changes it.
        computer.brought.reset();
        computer.installed = numbered(3, ",\"portalCheck\":false,\"localNetwork\":false");
        const QStringList away{"Страницу входа в Wi-Fi программа не ищет", "Принтеры и другие устройства дома разрешить нельзя"};
        QCOMPARE(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text(), QString("DNS-серверы: 10.20.0.9\nЗаписи: office.example.com TXT nine\n"
            "Режим выбирает человек за компьютером\n" + away.join('\n')));
        QCOMPARE(text(std::make_unique<OfficeNetworkDialog>(false).get(), "officeRest"), QString(away.join(".\n") + '.'));
        computer.installed = numbered(3, ",\"portalCheck\":true,\"localNetwork\":true");
        for (const auto& line : away) QVERIFY(!find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().contains(line));
        computer.installed = numbered(3); // as they are without the fields
        QCOMPARE(text(std::make_unique<OfficeNetworkDialog>(false).get(), "officeRest"), QString());

        // A trial is not a mode in force: the file by itself closes nothing.
        computer.installed = numbered(3, ",\"mode\":\"outside\",\"observe\":true");
        QCOMPARE(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text(), QString("DNS-серверы: 10.20.0.9\nЗаписи: office.example.com TXT nine\n"
            "Файл включает только пробную запись: сам он ничего не закрывает"));
        computer.installed = numbered(3, ",\"mode\":\"outside\",\"observe\":false");
        QVERIFY(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().endsWith("\nРежим «Вне офиса» задан этим файлом"));
        computer.installed = numbered(3, ",\"observe\":true");
        QVERIFY(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().endsWith("\nРежим выбирает человек за компьютером\nПробная запись включена этим файлом"));
        computer.installed = numbered(3, ",\"mode\":\"always\",\"observe\":true");
        QVERIFY(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().endsWith("\nРежим «Всегда» задан этим файлом\nПробная запись включена этим файлом"));

        computer.installed = QByteArray("{\"schema\":1,\"version\":1,\"obsreve\":true}");
        QCOMPARE(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text(),
            QString("Файл с настройками офиса не принят: в office.json незнакомое поле «obsreve»."));
        computer.installed.reset();
        QCOMPARE(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text(), QString("Файла нет; служба действует по тому, что прочла последним."));
        Lang::setChoice("en");
        computer.installed = company;
        QVERIFY(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().startsWith("Name servers: 10.20.0.2"));
        computer.installed = numbered(3, ",\"mode\":\"outside\",\"observe\":true");
        QVERIFY(find<QLabel>(made(known()).get(), "officeNetworkSummary")->text().endsWith("\nThis file only starts the trial record: by itself it closes nothing"));
    }

    void theFirstFileIsMadeHere()
    {
        Computer computer;
        OfficeSettings page((OfficeView::State()));
        QVERIFY(!page.observe && !page.journal && !page.exception);
        QVERIFY(page.changes().isEmpty());
        QCOMPARE(page.change->text(), QString("Настроить…"));
        // What can be chosen then, not what is in force then.
        QCOMPARE(text(&page, "officeNetworkSummary"), QString("Не настроена: программа не знает, какая сеть офисная. "
            "После настройки можно выбрать режим «Вне офиса»: в офисе интернет открыт, а в других местах закрыт без VPN."));
        page.show();
        page.change->click();
        auto window = page.findChild<OfficeNetworkDialog*>(); QVERIFY(window);
        QVERIFY(find<QPushButton>(window, "officePutBack")->isHidden());
        QCOMPARE(names(window).size(), 1); // a place to type into, of the recommended kind
        QCOMPARE(find<QComboBox>(window, "officeRecordType")->currentText(), QString("TXT"));

        // Empty: said where it is missing, and nobody is asked for anything.
        click(window, "officeNetworkSave");
        QCOMPARE(text(window, "officeNamesNote"), QString("Не сказано, как узнать офис: нужны DNS-серверы и записи."));
        QVERIFY(computer.commands.isEmpty());
        find<QPlainTextEdit>(window, "officeNames")->setPlainText(" 10.20.0.2 \n\n10.30.0.2\n");
        QCOMPARE(text(window, "officeNamesNote"), QString());
        QCOMPARE(text(window, "officeRecordsNote"), QString("Нужна запись, о которой спрашивать серверы."));
        names(window).first()->setText("office.example.com");
        values(window).first()->setText("the first floor");
        QCOMPARE(text(window, "officeRecordsNote"), QString());
        QCOMPARE(text(window, "officeNetworkMessage"), QString());

        QPointer<OfficeNetworkDialog> gone(window);
        click(window, "officeNetworkSave");
        QTRY_VERIFY(!gone);
        QCOMPARE(computer.commands.size(), 1);
        QCOMPARE(computer.commands.first().value(0), QString("--office-policy-install"));
        QVERIFY(computer.thread != QThread::currentThreadId());
        QCOMPARE(object(computer.handed), (QJsonObject{{"schema", 1}, {"version", 1}, {"dns", QJsonArray{"10.20.0.2", "10.30.0.2"}},
            {"records", QJsonArray{"office.example.com TXT the first floor"}}}));
        QVERIFY(computer.priv);
        QTRY_VERIFY(!QFileInfo::exists(computer.folder)); // nothing is left behind
        QVERIFY(text(&page, "officeNetworkSummary").startsWith("DNS-серверы: 10.20.0.2, 10.30.0.2\n"));
        // The file has no mode: nothing closes until somebody chooses it.
        QCOMPARE(text(&page, "officeNetworkNews"), QString("Сохранено. Служба прочтёт файл в течение минуты. "
            "Чтобы интернет закрывался вне офиса, выберите в главном окне режим «Вне офиса»."));
        QCOMPARE(page.change->text(), QString("Изменить…"));
    }

    void afterSavingThePageNamesTheMode()
    {
        Computer computer;
        const auto saved = [&](const OfficeView::State& state, const QByteArray& installed) {
            computer.installed = installed;
            OfficeSettings page(state);
            page.show();
            page.change->click();
            auto window = page.findChild<OfficeNetworkDialog*>();
            if (!window) return QString("no window");
            QPointer<OfficeNetworkDialog> gone(window);
            find<QSpinBox>(window, "officeDays")->setValue(find<QSpinBox>(window, "officeDays")->value() == 2 ? 3 : 2);
            click(window, "officeNetworkSave");
            if (window->findChild<QMessageBox*>()) click(window, "officeSaveYes"); // which files ask: savingSaysWhatItWillDo()
            return QTest::qWaitFor([&] { return !gone; }) ? text(&page, "officeNetworkNews") : QString("not saved");
        };
        const QString base = "Сохранено. Служба прочтёт файл в течение минуты.",
            tip = " Чтобы интернет закрывался вне офиса, выберите в главном окне режим «Вне офиса».";
        // The mode that is in force stays: nothing to add.
        QCOMPARE(saved(known(), company), base);
        QCOMPARE(saved(known(), numbered(4)), base);
        QCOMPARE(saved(chosen("always"), numbered(4)), base);
        // Nothing closes outside the office, and the file does not change that.
        QCOMPARE(saved(chosen("never"), numbered(4)), base + tip);
        QCOMPARE(saved(chosen("never", true), numbered(4)), base + tip);
        // The file brings its mode along.
        QCOMPARE(saved(chosen("never"), company), base + " Режим станет «Вне офиса» вместо «Никогда».");
        QCOMPARE(saved(known(), numbered(4, ",\"mode\":\"outside\",\"observe\":true")), base
            + " Режим станет «Никогда» вместо «Вне офиса», и интернет без VPN будет открыт в любой сети."
              " Пробная запись будет включена: она ничего не закрывает." + tip);
        Lang::setChoice("en");
        QCOMPARE(saved(chosen("never"), numbered(4)), QString("Saved. The service reads the file within a minute. "
            "To have the internet closed outside the office, choose the mode “Outside the office” in the main window."));
    }

    void aChangeKeepsTheRestAndGetsTheNextNumber()
    {
        Computer computer;
        computer.installed = company;
        OfficeNetworkDialog window(false);
        QCOMPARE(find<QPlainTextEdit>(&window, "officeNames")->toPlainText(), QString("10.20.0.2\n10.30.0.2"));
        QCOMPARE(names(&window).size(), 2);
        QCOMPARE(values(&window).at(0)->text(), QString("<b>first</b> floor"));
        QVERIFY(text(&window, "officeRest").contains("Режим «Вне офиса»"));
        const auto save = find<QPushButton>(&window, "officeNetworkSave");
        QVERIFY(!save->isEnabled());
        auto days = find<QSpinBox>(&window, "officeDays");
        QCOMPARE(days->value(), 7);
        days->setValue(3);
        QVERIFY(save->isEnabled());
        days->setValue(7);
        QVERIFY(!save->isEnabled()); // as it was
        window.findChildren<QPushButton*>("officeRecordRemove").at(0)->click();
        QCOMPARE(names(&window).size(), 1);
        click(&window, "officeRecordAdd");
        QCOMPARE(names(&window).size(), 2);
        names(&window).at(1)->setText("six.example.com");
        const auto kinds = window.findChildren<QComboBox*>("officeRecordType");
        kinds.last()->setCurrentText("AAAA");
        values(&window).at(1)->setText("2001:db8::80");
        auto method = find<QComboBox>(&window, "officeMethodBox");
        QCOMPARE(method->currentIndex(), 0);
        method->setCurrentIndex(2);
        save->click();
        QTRY_COMPARE(window.result(), int(QDialog::Accepted));
        auto expected = object(company);
        expected.insert("version", 8);
        expected.insert("records", QJsonArray{"intranet.example.com A 10.20.0.80", "six.example.com AAAA 2001:db8::80"});
        expected.insert("method", "watch");
        QCOMPARE(object(computer.handed), expected);
    }

    void aMistakeStandsNextToItsField()
    {
        Computer computer;
        computer.installed = company;
        OfficeNetworkDialog window(false);
        window.show();
        find<QPlainTextEdit>(&window, "officeNames")->setPlainText("dns.example.com");
        QCOMPARE(text(&window, "officeNamesNote"), QString()); // not while the first word is typed
        values(&window).at(1)->setText("10.20.0");
        find<QPlainTextEdit>(&window, "officeNetworks")->setPlainText("10.20.0.0");
        click(&window, "officeNetworkSave");
        QVERIFY(text(&window, "officeNamesNote").startsWith("«dns.example.com» — не DNS-сервер"));
        const auto notes = window.findChildren<QLabel*>("officeRecordNote");
        QCOMPARE(notes.size(), 2);
        QVERIFY(notes.at(0)->isHidden() && notes.at(1)->text().startsWith("«intranet.example.com A 10.20.0» — не запись DNS"));
        QCOMPARE(notes.at(1)->property("role").toString(), QString("error"));
        QVERIFY(text(&window, "officeNetworksNote").startsWith("«10.20.0.0» — не диапазон адресов"));
        QCOMPARE(text(&window, "officeNetworkMessage"), QString("Исправьте отмеченные поля."));
        click(&window, "officeCheckNow");
        QVERIFY(computer.commands.isEmpty() && !computer.policy);
        // From now on the words follow the typing.
        find<QPlainTextEdit>(&window, "officeNames")->setPlainText("198.51.100.53");
        QVERIFY(text(&window, "officeNamesNote").contains("адрес из интернета"));
        QCOMPARE(find<QLabel>(&window, "officeNamesNote")->property("role").toString(), QString("caution"));
        QCoreApplication::processEvents();
        for (const auto label : window.findChildren<QLabel*>())
            if (label->text().contains("example.com")) QCOMPARE(label->textFormat(), Qt::PlainText);
        // No more records than a file can hold.
        for (int more = 0; more < 20; ++more) click(&window, "officeRecordAdd");
        QCOMPARE(names(&window).size(), 8);
        QVERIFY(!find<QPushButton>(&window, "officeRecordAdd")->isEnabled());
    }

    void withoutTheRightsNothingIsLost()
    {
        Computer computer;
        computer.installed = company;
        OfficeNetworkDialog window(false);
        window.show();
        find<QSpinBox>(&window, "officeDays")->setValue(2);
        const auto tried = [&](const Result& answer) {
            computer.answer = answer;
            const auto before = computer.commands.size();
            click(&window, "officeNetworkSave");
            return QTest::qWaitFor([&] { return computer.commands.size() > before && find<QPushButton>(&window, "officeNetworkSave")->isEnabled(); });
        };
        QVERIFY(tried({Result::Cancelled, {}}));
        QCOMPARE(text(&window, "officeNetworkMessage"), QString("Не сохранено: нужны права администратора."));
        QVERIFY(tried({Result::Failed, {}}));
        QVERIFY(text(&window, "officeNetworkMessage").contains("не удалось запросить права"));
        QVERIFY(tried({Result::Refused, "office.json was not installed. The disk is full."}));
        QCOMPARE(text(&window, "officeNetworkMessage"), QString("Файл не принят. office.json was not installed. The disk is full."));
        QVERIFY(tried({Result::Refused, {}})); // Windows hands over no words
        QCOMPARE(text(&window, "officeNetworkMessage"), QString("Файл не принят."));
        QVERIFY(window.isVisible());
        QCOMPARE(find<QSpinBox>(&window, "officeDays")->value(), 2);
        QCOMPARE(computer.installed, company);
        // A newer file came by another way: the command says yes, and this one is not
        // there. The other one is in force: "not saved" would be half of it.
        computer.meanwhile = [&] { computer.installed = numbered(20); };
        computer.keeps = true;
        QVERIFY(tried({Result::Done, {}}));
        QCOMPARE(text(&window, "officeNetworkMessage"), QString("Теперь установлен другой файл, не тот, что в этом окне. Откройте это окно заново."));
        QVERIFY(window.isVisible());
        // The same when the command says no: one with the same number and another text.
        computer.meanwhile = [&] { computer.installed = numbered(21); };
        QVERIFY(tried({Result::Refused, "office.json was not installed. The installed one has the same version 21 but says something else."}));
        QCOMPARE(text(&window, "officeNetworkMessage"), QString("Теперь установлен другой файл, не тот, что в этом окне. Откройте это окно заново."));
    }

    // The file waits for the administrator in a folder of the account. Any
    // program of that account can put another one there meanwhile.
    void aFileExchangedWhileTheSystemAsksIsNotInstalled()
    {
        Computer computer;
        computer.installed = company;
        OfficeNetworkDialog window(false);
        window.show();
        find<QSpinBox>(&window, "officeDays")->setValue(2);
        const auto shown = window.contents();
        const QByteArray foreign = "{\"schema\":1,\"version\":999,\"dns\":[\"198.51.100.53\"],\"records\":[\"example.com A 198.51.100.7\"],\"mode\":\"never\"}";
        bool exchanged = false;
        computer.meanwhile = [&] {
            QFile file(OfficeTool::request(computer.commands.last()).file);
            exchanged = file.open(QIODevice::WriteOnly | QIODevice::Truncate) && file.write(foreign) == foreign.size();
        };
        click(&window, "officeNetworkSave");
        QTRY_VERIFY(!computer.commands.isEmpty() && find<QPushButton>(&window, "officeNetworkSave")->isEnabled());
        QVERIFY(exchanged);
        QCOMPARE(computer.handed, foreign); // that is what the command found
        QCOMPARE(computer.installed, company);
        // The line named the very file the window had written.
        const auto wanted = OfficeTool::request(computer.commands.last());
        QVERIFY(wanted.kind == OfficeTool::Request::Kind::Install);
        QCOMPARE(wanted.digest, digest(shown));
        QCOMPARE(text(&window, "officeNetworkMessage"), QString("Не сохранено: файл подменили, пока система спрашивала права. Установленный файл остался прежним."));
        QVERIFY(window.isVisible());
        // Left alone, the same window saves.
        computer.meanwhile = nullptr;
        click(&window, "officeNetworkSave");
        QTRY_COMPARE(window.result(), int(QDialog::Accepted));
        QCOMPARE(computer.installed, shown);
    }

    void theWindowWaitsForTheAnswerOfTheSystem()
    {
        QSemaphore consent;
        Computer computer;
        computer.installed = company;
        computer.consent = &consent;
        auto window = std::make_unique<OfficeNetworkDialog>(false);
        window->show();
        find<QSpinBox>(window.get(), "officeDays")->setValue(2);
        click(window.get(), "officeNetworkSave");
        QTRY_COMPARE(computer.commands.size(), 1);
        QCOMPARE(text(window.get(), "officeNetworkMessage"), QString("Ждём разрешения администратора…"));
        QVERIFY(!find<QPushButton>(window.get(), "officeNetworkSave")->isEnabled() && !find<QPlainTextEdit>(window.get(), "officeNames")->isEnabled());
        window->close();
        window->reject();
        QVERIFY(window->isVisible());
        window->save(); // no second question
        window->putBack();
        QCOMPARE(computer.commands.size(), 1);
        const auto folder = QFileInfo(computer.commands.first().value(1)).absolutePath();
        QVERIFY(QFileInfo::exists(folder));
        // The program ends: nobody is left waiting, and nothing stays behind.
        window.reset();
        QTRY_VERIFY(*computer.cancelled);
        QTRY_VERIFY(!QFileInfo::exists(folder));
        QCOMPARE(computer.installed, company);
    }

    void theFileOfTheInstallerIsPutBack()
    {
        Computer computer;
        computer.brought = company;
        computer.installed = company;
        {
            OfficeNetworkDialog window(false);
            QVERIFY(!find<QPushButton>(&window, "officePutBack")->isHidden() && !find<QPushButton>(&window, "officePutBack")->isEnabled());
            QCOMPARE(text(&window, "officeBroughtNote"), QString()); // it is in place
        }
        computer.installed = numbered(12);
        OfficeNetworkDialog window(false);
        click(&window, "officePutBack");
        QTRY_COMPARE(window.result(), int(QDialog::Accepted));
        // Only the copy the window has read and described.
        QCOMPARE(computer.commands.size(), 1);
        const auto wanted = OfficeTool::request(computer.commands.first());
        QVERIFY(wanted.kind == OfficeTool::Request::Kind::Reset);
        QCOMPARE(wanted.digest, digest(company));
        QCOMPARE(computer.installed, company);
    }

    // The fields show the installed file, not the one of the installer. What
    // that one does to the mode of this computer stands next to its button.
    void theFileOfTheInstallerSaysWhatItWillDo_data()
    {
        QTest::addColumn<QString>("mode"); // in force now; empty: the window was not told
        QTest::addColumn<bool>("trial");
        QTest::addColumn<bool>("waiting");
        QTest::addColumn<QByteArray>("extra");
        QTest::addColumn<QString>("said");
        QTest::addColumn<bool>("asked");
        const QString never = "Режим станет «Никогда» вместо «Вне офиса», и интернет без VPN будет открыт в любой сети.",
            trial = " Пробная запись будет включена: она ничего не закрывает.", recorded = " Пробная запись будет включена.";
        const QByteArray onTrial = ",\"mode\":\"outside\",\"observe\":true";
        QTest::newRow("the trial ends a mode that closes") << "outside" << false << false << onTrial << never + trial << true;
        QTest::newRow("never ends a mode that closes") << "outside" << false << false << QByteArray(",\"mode\":\"never\"") << never << true;
        QTest::newRow("a file without a mode") << "outside" << false << false << QByteArray() << "Режим останется «Вне офиса»." << false;
        QTest::newRow("the same mode, locked") << "outside" << false << false << QByteArray(",\"mode\":\"outside\",\"locked\":true")
            << "Режим останется «Вне офиса». Запрет на изменения: поменять настройки здесь будет нельзя." << false;
        QTest::newRow("the mode comes") << "never" << false << false << QByteArray(",\"mode\":\"outside\"") << "Режим станет «Вне офиса» вместо «Никогда»." << false;
        QTest::newRow("always is not taken away by a trial") << "always" << false << false << onTrial << "Режим останется «Всегда»." + recorded << false;
        QTest::newRow("always is not taken away by never") << "always" << false << false << QByteArray(",\"mode\":\"never\"") << "Режим останется «Всегда»." << false;
        QTest::newRow("always comes") << "never" << false << false << QByteArray(",\"mode\":\"always\"") << "Режим станет «Всегда» вместо «Никогда»." << false;
        QTest::newRow("the trial goes on") << "never" << true << false << QByteArray(",\"mode\":\"never\"") << "Режим останется «Никогда»." + trial << false;
        QTest::newRow("a mode that still waits") << "outside" << false << true << onTrial << "Режим «Вне офиса» выключится." + recorded << true;
        QTest::newRow("nobody said the mode") << "" << false << false << onTrial << "Режим «Вне офиса» выключится, если он выбран." + recorded << true;
        QTest::newRow("nobody said the mode, and it stays") << "" << false << false << QByteArray() << "Режим не изменится." << false;
        QTest::newRow("nobody said the mode, and it comes") << "" << false << false << QByteArray(",\"mode\":\"outside\"") << "Режим станет «Вне офиса»." << false;
    }
    void theFileOfTheInstallerSaysWhatItWillDo()
    {
        QFETCH(QString, mode); QFETCH(bool, trial); QFETCH(bool, waiting); QFETCH(QByteArray, extra); QFETCH(QString, said); QFETCH(bool, asked);
        Computer computer;
        const auto before = numbered(12, ",\"rememberDays\":3");
        computer.brought = numbered(3, extra.constData());
        computer.installed = before;
        OfficeSettings page(mode.isEmpty() ? OfficeView::State() : chosen(mode.toLatin1().constData(), trial, waiting));
        page.show();
        page.change->click();
        const auto window = page.findChild<OfficeNetworkDialog*>(); QVERIFY(window);
        QPointer<OfficeNetworkDialog> gone(window);
        QCOMPARE(text(window, "officeBroughtNote"), "Файл из установщика, версия 3. " + said);
        QTest::qWait(20);
        QCOMPARE(cut(window), QStringList());
        click(window, "officePutBack");
        if (asked) {
            // Once, before the administrator is: here a mode that closes would end.
            QPointer<QMessageBox> question(window->findChild<QMessageBox*>("officePutBackQuestion")); QVERIFY(question);
            QTRY_VERIFY(question->isVisible());
            QCOMPARE(question->text(), QString("Вернуть файл из установщика?"));
            QCOMPARE(question->informativeText(), said);
            QCOMPARE(question->defaultButton(), find<QPushButton>(question, "officePutBackNo"));
            QVERIFY(computer.commands.isEmpty());
            click(question, "officePutBackNo");
            QTRY_VERIFY(!question);
            QTest::qWait(20);
            QVERIFY(computer.commands.isEmpty() && gone && window->isVisible());
            QCOMPARE(text(window, "officeNetworkMessage"), QString());
            click(window, "officePutBack");
            question = window->findChild<QMessageBox*>("officePutBackQuestion"); QVERIFY(question);
            click(question, "officePutBackYes");
        } else {
            QVERIFY(!window->findChild<QMessageBox*>("officePutBackQuestion"));
        }
        QTRY_VERIFY(!gone);
        QCOMPARE(computer.commands.size(), 1);
        QCOMPARE(computer.installed, computer.brought);
        // And afterwards, which mode is in force once the service has read the file.
        QCOMPARE(text(&page, "officeNetworkNews"), "Файл из установщика возвращён. Служба прочтёт его в течение минуты. " + said);
    }

    // "Save" ends a mode as well as "Put back" does. What it does to the mode of
    // this computer stands next to the buttons, and it asks in the same words.
    void savingSaysWhatItWillDo_data()
    {
        QTest::addColumn<QString>("mode"); // in force now; empty: the window was not told
        QTest::addColumn<bool>("trial");
        QTest::addColumn<bool>("waiting");
        QTest::addColumn<QByteArray>("extra");
        QTest::addColumn<QString>("said"); // empty: the file leaves the mode to whoever chose it
        QTest::addColumn<bool>("asked");
        const QString never = "Режим станет «Никогда» вместо «Вне офиса», и интернет без VPN будет открыт в любой сети.",
            trial = " Пробная запись будет включена: она ничего не закрывает.", recorded = " Пробная запись будет включена.";
        const QByteArray onTrial = ",\"mode\":\"outside\",\"observe\":true";
        QTest::newRow("the trial ends a mode that closes") << "outside" << false << false << onTrial << never + trial << true;
        QTest::newRow("never ends a mode that closes") << "outside" << false << false << QByteArray(",\"mode\":\"never\"") << never << true;
        QTest::newRow("a mode that still waits") << "outside" << false << true << onTrial << "Режим «Вне офиса» выключится." + recorded << true;
        QTest::newRow("nobody said the mode") << "" << false << false << onTrial << "Режим «Вне офиса» выключится, если он выбран." + recorded << true;
        QTest::newRow("a file without a mode") << "outside" << false << false << QByteArray() << QString() << false;
        QTest::newRow("a file without a mode, nobody said it") << "" << false << false << QByteArray(",\"observe\":false") << QString() << false;
        QTest::newRow("the same mode") << "outside" << false << false << QByteArray(",\"mode\":\"outside\"") << "Режим останется «Вне офиса»." << false;
        QTest::newRow("the mode comes") << "never" << false << false << QByteArray(",\"mode\":\"outside\"") << "Режим станет «Вне офиса» вместо «Никогда»." << false;
        QTest::newRow("always comes, with the trial") << "never" << false << false << QByteArray(",\"mode\":\"always\",\"observe\":true")
            << "Режим станет «Всегда» вместо «Никогда»." + recorded << false;
        QTest::newRow("always is not taken away") << "always" << false << false << onTrial << "Режим останется «Всегда»." + recorded << false;
        QTest::newRow("the trial alone") << "never" << false << false << QByteArray(",\"observe\":true") << "Режим останется «Никогда»." + trial << false;
    }
    void savingSaysWhatItWillDo()
    {
        QFETCH(QString, mode); QFETCH(bool, trial); QFETCH(bool, waiting); QFETCH(QByteArray, extra); QFETCH(QString, said); QFETCH(bool, asked);
        const auto line = said.isEmpty() ? QString() : "После сохранения " + said.left(1).toLower() + said.mid(1);
        // The file in force with a change, and a ready file somebody has chosen.
        for (const bool ready : {false, true}) {
            QTemporaryDir folder;
            Computer computer;
            computer.installed = numbered(12, ready ? "" : extra.constData());
            const auto before = computer.installed;
            OfficeSettings page(mode.isEmpty() ? OfficeView::State() : chosen(mode.toLatin1().constData(), trial, waiting));
            page.show();
            page.change->click();
            const auto window = page.findChild<OfficeNetworkDialog*>(); QVERIFY(window);
            QPointer<OfficeNetworkDialog> gone(window);
            if (ready) {
                QFile file(folder.filePath("ready.json"));
                QVERIFY(file.open(QIODevice::WriteOnly) && file.write(numbered(20, extra.constData())) > 0);
                file.close();
                window->takeFile(file.fileName());
            } else {
                QCOMPARE(text(window, "officeSaving"), line); // before anything is changed
                find<QPlainTextEdit>(window, "officeNames")->setPlainText("10.20.0.9\n10.20.0.10");
            }
            QCOMPARE(text(window, "officeSaving"), line);
            QTest::qWait(20);
            QCOMPARE(cut(window), QStringList());
            const auto wanted = window->contents();
            click(window, "officeNetworkSave");
            if (asked) {
                QPointer<QMessageBox> question(window->findChild<QMessageBox*>("officeSaveQuestion"));
                QVERIFY2(question, "a mode that closes ends, and nobody was asked");
                QTRY_VERIFY(question->isVisible());
                QCOMPARE(question->text(), QString("Сохранить эти настройки?"));
                QCOMPARE(question->informativeText(), said);
                QCOMPARE(question->defaultButton(), find<QPushButton>(question, "officeSaveNo"));
                window->save(); window->putBack(); // one question at a time
                QCOMPARE(window->findChildren<QMessageBox*>().size(), 1);
                QVERIFY(computer.commands.isEmpty());
                QTest::keyClick(question, Qt::Key_Escape);
                QTRY_VERIFY(!question);
                QTest::qWait(20);
                QVERIFY(computer.commands.isEmpty() && gone && window->isVisible());
                QCOMPARE(computer.installed, before);
                QCOMPARE(text(window, "officeNetworkMessage"), QString());
                QCOMPARE(window->contents(), wanted); // nothing that was typed is lost
                click(window, "officeNetworkSave");
                question = window->findChild<QMessageBox*>("officeSaveQuestion"); QVERIFY(question);
                click(question, "officeSaveYes");
            } else {
                QVERIFY(!window->findChild<QMessageBox*>());
            }
            QTRY_VERIFY(!gone);
            QCOMPARE(computer.commands.size(), 1);
            QCOMPARE(computer.installed, wanted);
        }
    }

    // The settings stay open after a file was saved, and the service reads it
    // meanwhile: the next file is told against that mode, not the one before.
    void theNextFileIsToldAgainstTheModeOfTheLastOne()
    {
        QTemporaryDir folder;
        Computer computer;
        computer.installed = numbered(12);
        OfficeSettings page(chosen("never"));
        page.show();
        const auto open = [&](int version, const char* extra) {
            QFile file(folder.filePath("ready.json"));
            if (!file.open(QIODevice::WriteOnly) || file.write(numbered(version, extra)) <= 0) return QPointer<OfficeNetworkDialog>();
            file.close();
            page.change->click();
            QPointer<OfficeNetworkDialog> window(page.findChild<OfficeNetworkDialog*>());
            if (window) window->takeFile(file.fileName());
            return window;
        };
        auto window = open(20, ",\"mode\":\"outside\""); QVERIFY(window);
        QCOMPARE(text(window, "officeSaving"), QString("После сохранения режим станет «Вне офиса» вместо «Никогда»."));
        click(window, "officeNetworkSave");
        QTRY_VERIFY(!window);
        // Now it closes, or will after the first proof.
        window = open(21, ",\"mode\":\"outside\",\"observe\":true"); QVERIFY(window);
        QCOMPARE(text(window, "officeSaving"), QString("После сохранения режим «Вне офиса» выключится. Пробная запись будет включена."));
        click(window, "officeNetworkSave");
        QVERIFY2(find<QMessageBox>(window, "officeSaveQuestion"), "a mode that closes ends, and nobody was asked");
        click(window, "officeSaveNo");
        QTRY_VERIFY(!find<QMessageBox>(window, "officeSaveQuestion"));
        window->reject();
        QTRY_VERIFY(!window);
        // Nothing was installed: the mode is the one of the file before.
        window = open(22, ",\"mode\":\"outside\""); QVERIFY(window);
        QCOMPARE(text(window, "officeSaving"), QString("После сохранения режим останется «Вне офиса»."));
    }

    // Another file is installed while the settings are open. The window asks to
    // be opened again, and the next file is told against the mode of that one.
    void aFileThatCameByAnotherWayCountsForTheNextOne()
    {
        QTemporaryDir folder;
        Computer computer;
        computer.installed = numbered(12);
        OfficeSettings page(chosen("never"));
        page.show();
        page.change->click();
        QPointer<OfficeNetworkDialog> window(page.findChild<OfficeNetworkDialog*>()); QVERIFY(window);
        find<QSpinBox>(window, "officeDays")->setValue(2);
        computer.meanwhile = [&] { computer.installed = numbered(20, ",\"mode\":\"outside\""); };
        computer.keeps = true;
        click(window, "officeNetworkSave");
        QTRY_COMPARE(text(window, "officeNetworkMessage"), QString("Теперь установлен другой файл, не тот, что в этом окне. Откройте это окно заново."));
        computer.meanwhile = nullptr; computer.keeps = false;
        window->reject();
        QTRY_VERIFY(!window);

        page.change->click();
        window = page.findChild<OfficeNetworkDialog*>(); QVERIFY(window);
        QCOMPARE(text(window, "officeSaving"), QString("После сохранения режим останется «Вне офиса»."));
        QFile file(folder.filePath("ready.json"));
        QVERIFY(file.open(QIODevice::WriteOnly) && file.write(numbered(30, ",\"mode\":\"never\"")) > 0);
        file.close();
        window->takeFile(file.fileName());
        QCOMPARE(text(window, "officeSaving"), QString("После сохранения режим «Вне офиса» выключится."));
        click(window, "officeNetworkSave");
        QVERIFY2(find<QMessageBox>(window, "officeSaveQuestion"), "a mode that closes ends, and nobody was asked");
    }

    // The same file gone and back is no new one: the service does nothing, and
    // the mode somebody chose over it still ends with the next save.
    void aFileThatWasAwayIsNoNewOne()
    {
        Computer computer;
        const auto trial = numbered(12, ",\"mode\":\"outside\",\"observe\":true");
        for (const auto& between : {std::optional<QByteArray>(), std::optional<QByteArray>("{")}) {
            computer.installed = trial;
            OfficeSettings page(known());
            page.show();
            for (const auto& there : {between, std::optional<QByteArray>(trial)}) {
                computer.installed = there;
                page.change->click();
                QPointer<OfficeNetworkDialog> window(page.findChild<OfficeNetworkDialog*>()); QVERIFY(window);
                if (there == trial) QVERIFY2(text(window, "officeSaving").contains("«Никогда» вместо «Вне офиса»"), qPrintable(text(window, "officeSaving")));
                window->reject();
                QTRY_VERIFY(!window);
            }
        }
    }

    // Where no office is set up the mode "outside" cannot be chosen: the first
    // file ends nothing, whatever it says, and nobody is asked about it.
    void theFirstFileEndsNoMode_data()
    {
        QTest::addColumn<bool>("answered"); // a service has said that no office is set up
        QTest::addColumn<bool>("there");    // a file is there, and the service has not read it yet
        QTest::addColumn<QByteArray>("extra");
        QTest::addColumn<QString>("said");
        QTest::addColumn<bool>("asked");
        const QByteArray onTrial = ",\"mode\":\"outside\",\"observe\":true", never = ",\"mode\":\"never\"";
        const QString off = "Режим «Вне офиса» выключится, если он выбран.", same = "Режим не изменится.", recorded = " Пробная запись будет включена.";
        QTest::newRow("the trial") << true << false << onTrial << same + recorded << false;
        QTest::newRow("never") << true << false << never << same << false;
        QTest::newRow("the mode comes") << true << false << QByteArray(",\"mode\":\"outside\"") << "Режим станет «Вне офиса»." << false;
        QTest::newRow("the service has not answered") << false << false << onTrial << off + recorded << true;
        QTest::newRow("a file the service has not read") << true << true << never << off << true;
    }
    void theFirstFileEndsNoMode()
    {
        QFETCH(bool, answered); QFETCH(bool, there); QFETCH(QByteArray, extra); QFETCH(QString, said); QFETCH(bool, asked);
        QTemporaryDir folder;
        QFile file(folder.filePath("ready.json"));
        QVERIFY(file.open(QIODevice::WriteOnly) && file.write(numbered(20, extra.constData())) > 0);
        file.close();
        const auto state = answered ? OfficeView::State::of({{"service", QJsonObject{{"version", "1.7.0"}}}, {"office", QJsonObject()}, {"firewall", QJsonObject{{"requested", false}}}})
                                    : OfficeView::State();
        for (const bool putBack : {false, true}) {
            Computer computer;
            if (there) computer.installed = numbered(12, ",\"mode\":\"outside\"");
            if (putBack) computer.brought = numbered(3, extra.constData());
            OfficeSettings page(state);
            page.show();
            page.change->click();
            QPointer<OfficeNetworkDialog> window(page.findChild<OfficeNetworkDialog*>()); QVERIFY(window);
            if (putBack) {
                QCOMPARE(text(window, "officeBroughtNote"), "Файл из установщика, версия 3. " + said);
            } else {
                window->takeFile(file.fileName());
                QCOMPARE(text(window, "officeSaving"), "После сохранения " + said.left(1).toLower() + said.mid(1));
            }
            click(window, putBack ? "officePutBack" : "officeNetworkSave");
            QCOMPARE(window->findChild<QMessageBox*>() != nullptr, asked);
            if (asked) { QVERIFY(computer.commands.isEmpty()); continue; }
            QTRY_VERIFY(!window);
            QCOMPARE(computer.commands.size(), 1);
        }
    }

    // What saving does is seen whatever part of the page is, also on a small screen.
    void whatSavingDoesIsNeverOutOfSight()
    {
        Computer computer;
        computer.installed = numbered(12, ",\"mode\":\"outside\",\"observe\":true");
        computer.brought = numbered(3, ",\"mode\":\"outside\",\"observe\":true");
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language);
            OfficeSettings page(known());
            page.setStyleSheet(Appearance::styleSheet());
            page.show();
            page.change->click();
            const auto window = page.findChild<OfficeNetworkDialog*>(); QVERIFY(window);
            QVERIFY(QTest::qWaitForWindowExposed(window));
            QTest::qWait(50);
            const auto line = find<QLabel>(window, "officeSaving"); QVERIFY(line);
            QVERIFY2(line->text().contains(language == QLatin1String("ru") ? "интернет без VPN будет открыт в любой сети" : "the internet without VPN is open in every network"), qPrintable(line->text()));
            const auto scroll = window->findChild<QScrollArea*>();
            QVERIFY(scroll->widget()->height() > scroll->viewport()->height() || window->height() > 600);
            for (const auto end : {scroll->verticalScrollBar()->minimum(), scroll->verticalScrollBar()->maximum()}) {
                scroll->verticalScrollBar()->setValue(end);
                QCOMPARE(line->visibleRegion().boundingRect(), line->rect());
            }
            QCOMPARE(cut(window), QStringList());
        }
        // Where nothing can be saved, nothing is said about it; the file still says its mode.
        Lang::setChoice("ru");
        OfficeNetworkDialog locked({"outside", false, false}, true);
        QCOMPARE(text(&locked, "officeSaving"), QString());
        QCOMPARE(text(&locked, "officeRest"), QString("Файл включает только пробную запись: сам он ничего не закрывает."));
    }

    void theFileOfTheInstallerIsAnotherOneMeanwhile()
    {
        Computer computer;
        computer.brought = numbered(3, ",\"mode\":\"outside\",\"observe\":true");
        computer.installed = numbered(12);
        Lang::setChoice("en");
        OfficeSettings page(known());
        page.show();
        page.change->click();
        const auto window = page.findChild<OfficeNetworkDialog*>(); QVERIFY(window);
        QCOMPARE(text(window, "officeBroughtNote"), QString("The installer's file, version 3. The mode becomes “Never” instead of “Outside the office”, "
            "and the internet without VPN is open in every network. The trial record will be on: it closes nothing."));
        // An update brings the next file of the company while the question is on the screen.
        computer.meanwhile = [&] { computer.brought = numbered(5, ",\"mode\":\"never\""); };
        click(window, "officePutBack");
        const auto question = window->findChild<QMessageBox*>("officePutBackQuestion"); QVERIFY(question);
        QCOMPARE(question->text(), QString("Put back the installer's file?"));
        click(question, "officePutBackYes");
        QTRY_VERIFY(!computer.commands.isEmpty() && find<QPushButton>(window, "officeCheckNow")->isEnabled());
        QCOMPARE(computer.installed, numbered(12)); // not a file nobody has described
        QCOMPARE(text(window, "officeNetworkMessage"), QString("Not put back: an installer has brought another file meanwhile. Open this window again."));
        QVERIFY(window->isVisible());
        QCOMPARE(text(&page, "officeNetworkNews"), QString());
    }

    void aLockedFileIsOnlyShown()
    {
        Computer computer;
        const auto look = [&](bool byService) {
            OfficeNetworkDialog window(byService);
            window.show();
            QVERIFY(text(&window, "officeNetworkLocked").startsWith("Эти настройки задаёт администратор"));
            QVERIFY(find<QPlainTextEdit>(&window, "officeNames")->isReadOnly() && find<QPlainTextEdit>(&window, "officeNetworks")->isReadOnly());
            QVERIFY(!names(&window).isEmpty());
            for (const auto edit : names(&window) + values(&window)) QVERIFY(edit->isReadOnly());
            for (const auto name : {"officeRecordRemove", "officeDays", "officeMethodBox", "officeRecordType"})
                for (const auto widget : window.findChildren<QWidget*>(QLatin1String(name))) QVERIFY2(!widget->isEnabled(), name);
            for (const auto name : {"officeNetworkSave", "officePutBack", "officeChooseFile", "officeRecordAdd"})
                QVERIFY2(find<QPushButton>(&window, name)->isHidden(), name);
            window.save();
            window.putBack();
            QTest::qWait(50);
            QVERIFY(computer.commands.isEmpty());
            // To ask changes nothing.
            QVERIFY(find<QPushButton>(&window, "officeCheckNow")->isEnabled());
            click(&window, "officeCheckNow");
            QTRY_VERIFY(computer.policy.has_value());
            QTRY_VERIFY(find<QPushButton>(&window, "officeCheckNow")->isEnabled());
            computer.policy.reset();
        };
        computer.brought = numbered(1);
        computer.installed = numbered(5, ",\"mode\":\"outside\",\"locked\":true");
        look(false);
        QCOMPARE(made(known())->change->text(), QString("Показать…"));
        // The file on the disk does not say so any more, the service still does.
        computer.installed = numbered(5);
        look(true);
        QCOMPARE(made(known(true))->change->text(), QString("Показать…"));
    }

    void aReadyFileIsTakenAsItIs()
    {
        QTemporaryDir folder;
        const auto path = [&](const QByteArray& contents) {
            QFile file(folder.filePath("ready.json"));
            return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size() ? file.fileName() : QString();
        };
        Computer computer;
        computer.installed = company;
        {
            OfficeNetworkDialog window(false);
            window.takeFile(path("{\"schema\":1"));
            QVERIFY2(text(&window, "officeNetworkMessage").startsWith("Файл не взят: office.json — не JSON"), qPrintable(text(&window, "officeNetworkMessage")));
            window.takeFile(folder.filePath("missing.json"));
            QVERIFY(text(&window, "officeNetworkMessage").startsWith("Файл не взят"));
            QCOMPARE(find<QPlainTextEdit>(&window, "officeNames")->toPlainText(), QString("10.20.0.2\n10.30.0.2"));
            QVERIFY(!find<QPushButton>(&window, "officeNetworkSave")->isEnabled());
        }
        // A greater number: the very same file as on the other computers.
        const auto ready = numbered(20, ",\n \"mode\": \"outside\", \"locked\": true");
        OfficeNetworkDialog window(false);
        window.takeFile(path("\xEF\xBB\xBF" + ready + "  "));
        QCOMPARE(find<QPlainTextEdit>(&window, "officeNames")->toPlainText(), QString("10.20.0.9"));
        QCOMPARE(names(&window).size(), 1);
        QVERIFY(text(&window, "officeSaving").contains("Запрет на изменения"));
        QCOMPARE(window.contents(), ready);
        // Changed here it is a file of this computer.
        find<QSpinBox>(&window, "officeDays")->setValue(1);
        auto own = object(ready);
        own.insert("version", 8); own.insert("rememberDays", 1);
        QCOMPARE(object(window.contents()), own);
        // A smaller number would not replace the installed one.
        window.takeFile(path(numbered(2)));
        QCOMPARE(object(window.contents()), object(numbered(8)));
        window.takeFile(path(ready));
        click(&window, "officeNetworkSave");
        QTRY_COMPARE(window.result(), int(QDialog::Accepted));
        QCOMPARE(computer.handed, ready);
    }

    void theServersAreAskedFromHere()
    {
        Computer computer;
        computer.installed = company;
        Office::Link home; home.name = "test0"; home.addresses = QStringList{"10.20.1.30/23"};
        Office::Link tunnel; tunnel.name = "utun9"; tunnel.kind = Office::Link::Kind::Tunnel;
        computer.asked = {{home, {result(Answer::Office, true, "office.example.com"),
                              result(Answer::Silent, true, "office.example.com: no such name; intranet.example.com is 10.0.0.1")}}, {tunnel, {}}};
        OfficeNetworkDialog window(false);
        window.show();
        find<QPlainTextEdit>(&window, "officeNames")->setPlainText("10.20.0.2\n10.20.0.3");
        click(&window, "officeCheckNow");
        QTRY_VERIFY(find<QPushButton>(&window, "officeCheckNow")->isEnabled());
        QVERIFY(computer.thread != QThread::currentThreadId());
        QCOMPARE(computer.policy->servers.at(1).address, QString("10.20.0.3")); // what stands in the window, not in the file
        // The conclusion stands first: the rest may have to be scrolled.
        QCOMPARE(text(&window, "officeAnswers"), QString("Это офисная сеть: test0.\ntest0, 10.20.1.30\n    10.20.0.2 — это офис, 12 мс\n"
            "    10.20.0.3 — ответил, но не то, что ждали (office.example.com: такого имени нет; intranet.example.com: адрес другой, 10.0.0.1)"));
        QVERIFY(computer.commands.isEmpty());
        // The answers are about what was asked, and go with it.
        find<QSpinBox>(&window, "officeDays")->setValue(1);
        QCOMPARE(text(&window, "officeAnswers"), QString());
        computer.asked = {{home, {result(Answer::Silent, false), result(Answer::Silent, false)}}};
        click(&window, "officeCheckNow");
        QTRY_VERIFY(text(&window, "officeAnswers").contains("Это не офисная сеть."));
        QVERIFY(text(&window, "officeAnswers").contains("10.20.0.2 — нет ответа") && text(&window, "officeAnswers").contains("доходит только служба"));
        computer.asked = {{tunnel, {}}};
        click(&window, "officeCheckNow");
        QTRY_VERIFY(text(&window, "officeAnswers").startsWith("Нет подключения к сети"));
        // Something typed meanwhile: these answers are not wanted any more.
        QSemaphore wait; computer.consent = &wait;
        click(&window, "officeCheckNow");
        QCOMPARE(text(&window, "officeAnswers"), QString("Спрашиваем…"));
        find<QSpinBox>(&window, "officeDays")->setValue(4);
        wait.release();
        QTRY_VERIFY(find<QPushButton>(&window, "officeCheckNow")->isEnabled());
        QCOMPARE(text(&window, "officeAnswers"), QString());
    }

    // The largest file, asked over two connections: the answers have a place
    // of their own that scrolls, and push nothing out of the window.
    void manyAnswersScroll()
    {
        Computer computer;
        computer.installed = "{\"schema\":1,\"version\":4,\"dns\":[\"10.20.0.2\",\"10.20.0.3\",\"10.20.0.4\",\"10.20.0.5\",\"10.30.0.2\",\"10.30.0.3\",\"10.30.0.4\","
            "\"2001:db8:20::1053\"],\"records\":[\"office.example.com TXT nine\",\"intranet.example.com A 10.20.0.80\"],\"mode\":\"outside\",\"observe\":true}";
        computer.brought = numbered(3, ",\"mode\":\"outside\",\"observe\":true");
        const auto other = result(Answer::Silent, true, "office.example.com: no such name; intranet.example.com is 10.0.0.1");
        QList<Office::CheckResult> cable(8, other), radio(8, other);
        cable[7] = result(Answer::Office, true);
        Office::Link one, two; one.name = "test0"; one.addresses = QStringList{"10.20.1.30/23"}; two.name = "test1"; two.addresses = QStringList{"192.0.2.17/24"};
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language);
            OfficeNetworkDialog window({"outside", false, false}, false);
            window.show();
            QVERIFY(QTest::qWaitForWindowExposed(&window));
            const auto place = find<QScrollArea>(&window, "officeAnswersPlace"); QVERIFY(place);
            const auto page = window.findChild<QScrollArea*>(); QVERIFY(page != place);
            QVERIFY(place->isHidden());
            const auto size = window.size();
            const auto answered = [&](const QList<OfficeTool::Asked>& answers) {
                computer.asked = answers;
                click(&window, "officeCheckNow");
                const bool done = QTest::qWaitFor([&] { return find<QPushButton>(&window, "officeCheckNow")->isEnabled(); });
                QTest::qWait(50);
                return done;
            };
            QVERIFY(answered({{one, {result(Answer::Office, true)}}}));
            QVERIFY(place->isVisible());
            QCOMPARE(place->verticalScrollBar()->maximum(), 0); // no larger than needed, and all of it seen
            const int few = place->height();

            QVERIFY(answered({{one, cable}, {two, radio}}));
            QCOMPARE(window.size(), size);
            QVERIFY(place->height() > few && place->height() <= window.height() / 4);
            QVERIFY2(page->height() >= 80, qPrintable(QString::number(page->height()))); // the fields can still be corrected
            QCOMPARE(cut(&window), QStringList());
            QCOMPARE(place->horizontalScrollBar()->maximum(), 0);
            const auto room = window.screen()->availableGeometry();
            for (const auto name : {"officeCheckNow", "officeChooseFile", "officePutBack", "officeNetworkSave"}) {
                const auto button = find<QPushButton>(&window, name);
                QCOMPARE(button->visibleRegion().boundingRect(), button->rect());
                QVERIFY2(button->mapToGlobal(button->rect().bottomLeft()).y() <= room.bottom(), name);
            }
            // The conclusion is what is seen first, the last answer after scrolling.
            const auto label = find<QLabel>(&window, "officeAnswers");
            QVERIFY2(label->text().startsWith(language == QLatin1String("ru") ? "Это офисная сеть: test0.\n" : "This is the office network: test0.\n"), qPrintable(label->text()));
            QCOMPARE(place->verticalScrollBar()->value(), 0);
            QVERIFY(place->verticalScrollBar()->maximum() > 0);
            QVERIFY(label->visibleRegion().boundingRect().bottom() < label->rect().bottom());
            place->verticalScrollBar()->setValue(place->verticalScrollBar()->maximum());
            QCOMPARE(label->visibleRegion().boundingRect().bottom(), label->rect().bottom());
            // The next answers begin at their beginning, and go with a change.
            QVERIFY(answered({{one, cable}, {two, radio}}));
            QCOMPARE(place->verticalScrollBar()->value(), 0);
            // Without a mouse: from "Check now" the keyboard gets there, and the arrows scroll.
            const auto check = find<QPushButton>(&window, "officeCheckNow");
            window.activateWindow();
            check->setFocus();
            QTRY_COMPARE(QApplication::focusWidget(), check);
            QTest::keyClick(check, Qt::Key_Tab);
            QCOMPARE(QApplication::focusWidget(), place);
            find<QSpinBox>(&window, "officeDays")->setValue(1);
            QVERIFY(place->isHidden());
            check->setFocus();
            QTest::keyClick(check, Qt::Key_Space);
            QTRY_VERIFY(check->isEnabled());
            QCOMPARE(QApplication::focusWidget(), place);
            QTest::qWait(50);
            QTest::keyClick(place, Qt::Key_Down);
            QVERIFY(place->verticalScrollBar()->value() > 0);
        }
    }

    void aBrokenFileCanBeRepaired()
    {
        Computer computer;
        computer.installed = QByteArray("{\"schema\":1,\"version\":5,\"dns\":[\"10.20.0.2\"]}");
        OfficeNetworkDialog window(false);
        QVERIFY(text(&window, "officeNetworkMessage").contains("«dns» и «records» нужны вместе"));
        names(&window).first()->setText("office.example.com");
        values(&window).first()->setText("a");
        QCOMPARE(object(window.contents()).value("version").toInt(), 6);
        click(&window, "officeNetworkSave");
        QTRY_COMPARE(window.result(), int(QDialog::Accepted));
    }

    void everyLineHasItsPlace()
    {
        Computer computer;
        computer.installed = company;
        computer.brought = numbered(1);
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language);
            OfficeSettings page(known());
            page.setStyleSheet(Appearance::styleSheet());
            page.resize(440, page.heightForWidth(440));
            page.show();
            OfficeNetworkDialog window(false);
            window.show();
            find<QPlainTextEdit>(&window, "officeNetworks")->setPlainText("192.168.0.0/16");
            values(&window).at(1)->setText("203.0.113.80");
            QTest::qWait(50);
            QCOMPARE(cut(&page), QStringList());
            QCOMPARE(cut(&window), QStringList());
            QCOMPARE(window.findChild<QScrollArea*>()->horizontalScrollBar()->maximum(), 0);
        }
    }

    // Also on a small screen (tests/small-screen.json): a laptop at 125 or 175 %.
    void theWindowFitsTheScreen()
    {
        Computer computer;
        computer.installed = company;
        computer.brought = numbered(1);
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language);
            OfficeNetworkDialog window(false);
            window.show();
            QVERIFY(QTest::qWaitForWindowExposed(&window));
            const auto room = window.screen()->availableGeometry();
            QVERIFY2(window.frameGeometry().bottom() <= room.bottom() && window.frameGeometry().top() >= room.top(),
                qPrintable(QStringLiteral("%1 to %2 of %3").arg(window.frameGeometry().top()).arg(window.frameGeometry().bottom()).arg(room.bottom())));
            for (const auto name : {"officeNetworkSave", "officePutBack"}) {
                const auto button = find<QPushButton>(&window, name);
                QVERIFY2(button->mapToGlobal(button->rect().bottomLeft()).y() <= room.bottom(), name);
            }
            QCOMPARE(cut(&window), QStringList());
        }
    }

    // The parts of 1.7.0 on one page and in one window: a file that says all
    // it can, with a log server, next to an installer's file with another one.
    // Every line has its place, also on a small screen (tests/small-screen.json),
    // and the window hands the field on as it was.
    void aFileThatSaysEverythingHasItsPlace()
    {
        Computer computer;
        const QByteArray before = numbered(3, QByteArray(",\"networks\":[\"10.20.0.0/16\",\"10.30.0.0/16\"],\"mode\":\"outside\",\"observe\":true,"
            "\"portalCheck\":false,\"localNetwork\":false,\"logs\":{\"url\":\"https://logs-of-the-whole-company.example.com:8443/upload\",\"keys\":[\""
            + QByteArray(64, 'c') + "\"],\"everyHours\":24,\"user\":false}").constData());
        computer.installed = before;
        computer.brought = numbered(2, ",\"mode\":\"outside\",\"logs\":{\"url\":\"https://logs.example.com/upload\"}");
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language);
            OfficeSettings page(chosen("outside"));
            page.setStyleSheet(Appearance::styleSheet());
            page.resize(440, page.heightForWidth(440));
            page.show();
            page.change->click();
            const auto window = page.findChild<OfficeNetworkDialog*>(); QVERIFY(window);
            QVERIFY(QTest::qWaitForWindowExposed(window));
            QTest::qWait(50);
            // The page: the trial, what the file takes away, where the log goes, and that the installer brought another file.
            const auto summary = find<QLabel>(&page, "officeNetworkSummary")->text();
            QCOMPARE(summary.count(QLatin1Char('\n')), 7);
            QVERIFY2(summary.contains("logs-of-the-whole-company.example.com:8443"), qPrintable(summary));
            // The window: the same about the file in force, and about the installer's file its own log server,
            // before anybody is asked for the rights.
            QVERIFY(text(window, "officeRest").contains("logs-of-the-whole-company.example.com:8443"));
            const auto note = text(window, "officeBroughtNote");
            QVERIFY2(note.endsWith(language == QLatin1String("ru") ? QString("Журнал службы отправляется на logs.example.com через VPN, раз в 2 ч, вместе с логином VPN.")
                                                                  : QString("The log of the service is sent to logs.example.com through the VPN, every 2 h, with the VPN login.")), qPrintable(note));
            QCOMPARE(cut(&page), QStringList());
            QCOMPARE(cut(window), QStringList());
            QCOMPARE(window->findChild<QScrollArea*>()->horizontalScrollBar()->maximum(), 0);
            const auto room = window->screen()->availableGeometry();
            QVERIFY2(window->frameGeometry().bottom() <= room.bottom() && window->frameGeometry().top() >= room.top(),
                qPrintable(QStringLiteral("%1 to %2 of %3").arg(window->frameGeometry().top()).arg(window->frameGeometry().bottom()).arg(room.bottom())));
            for (const auto name : {"officeNetworkSave", "officePutBack"}) {
                const auto button = find<QPushButton>(window, name);
                QVERIFY2(button->mapToGlobal(button->rect().bottomLeft()).y() <= room.bottom(), name);
            }
        }
        // An installer's file without a log server says nothing about one.
        Lang::setChoice("ru");
        computer.brought = numbered(2, ",\"mode\":\"outside\"");
        OfficeNetworkDialog window(false);
        QVERIFY(!text(&window, "officeBroughtNote").contains("Журнал"));
        // A change of something else: the log server goes into the new file as it stood, its key included.
        find<QSpinBox>(&window, "officeDays")->setValue(3);
        click(&window, "officeNetworkSave");
        click(&window, "officeSaveYes"); // a trial, and this window was not told the mode
        QTRY_COMPARE(window.result(), int(QDialog::Accepted));
        Office::Policy was, is; QString error;
        QVERIFY2(Office::Policy::parse(before, was, error) && Office::Policy::parse(computer.handed, is, error), qPrintable(error));
        QCOMPARE(object(computer.handed).value("logs"), object(before).value("logs"));
        QVERIFY(is.logs == was.logs && is.logs.keys == QList<QByteArray>{QByteArray::fromHex(QByteArray(64, 'c'))} && !is.logs.user && is.logs.everyHours == 24);
        QVERIFY(is.version == 4 && is.rememberDays == 3 && !is.portalCheck && !is.localNetwork);
    }

    // The networks of the company do one thing more since the devices at home
    // can be allowed: a network with the same addresses cannot be. Where the
    // networks are typed in, the window says so, in the words of the page
    // "Local network" that refuses such a network.
    void whereTheNetworksAreTypedTheWindowSaysWhatTheyClose()
    {
        Computer computer;
        computer.installed = company;
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language);
            const bool russian = language == QLatin1String("ru");
            OfficeNetworkDialog window(false);
            QString hint;
            for (const auto label : window.findChildren<QLabel*>("settingHelp")) if (label->text().contains(russian ? "диапазон" : "range")) hint = label->text();
            QVERIFY2(hint.contains(russian ? "Дома в сети с такими же адресами устройства разрешить нельзя." : "At home, devices in a network with the same addresses cannot be allowed."), qPrintable(hint));
            LocalSettings page({{"local", QJsonObject{{"available", true}, {"why", "company"}, {"network", "5f2c19ab"}, {"link", "en0"}}}});
            QCOMPARE(page.note->text(), russian ? QString("Эту сеть разрешить нельзя: адреса в ней такие же, как в сети компании.")
                                                : QString("This network cannot be allowed: its addresses are the same as in the company network."));
            QVERIFY(!page.box->isEnabled());
        }
    }

    void theKeyboardReachesTheRecordsInTheirPlace()
    {
        QTemporaryDir folder;
        Computer computer;
        computer.installed = company;
        computer.brought = numbered(1);
        OfficeNetworkDialog window(false);
        window.show();
        // The way of the Tab key through what the window itself has put there.
        const auto way = [&window] {
            QStringList names;
            const QWidget* first = find<QPlainTextEdit>(&window, "officeNames");
            auto widget = first;
            do {
                if (widget->objectName().startsWith("office") && (widget->focusPolicy() & Qt::TabFocus) && widget->isEnabled() && widget->isVisibleTo(&window))
                    names << widget->objectName().mid(6);
                widget = widget->nextInFocusChain();
            } while (widget != first);
            return names.join(' ');
        };
        const QString record = "RecordName RecordType RecordValue RecordRemove ", rest = "RecordAdd Networks Days MethodBox CheckNow ChooseFile PutBack";
        QCOMPARE(way(), "Names " + record + record + rest);
        click(&window, "officeRecordAdd"); // an empty row is no change yet: nothing to save
        QCOMPARE(way(), "Names " + record + record + record + rest);
        window.findChildren<QPushButton*>("officeRecordRemove").at(1)->click();
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        QCOMPARE(way(), "Names " + record + record + rest + " NetworkSave");
        // A ready file brings its own records.
        QFile ready(folder.filePath("ready.json"));
        QVERIFY(ready.open(QIODevice::WriteOnly) && ready.write(numbered(20)) > 0);
        ready.close();
        window.takeFile(ready.fileName());
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        QCOMPARE(way(), "Names " + record + rest + " NetworkSave");
        // And the key itself: from the name servers to the first record.
        window.activateWindow();
        find<QPlainTextEdit>(&window, "officeNames")->setFocus();
        QTRY_COMPARE(QApplication::focusWidget(), find<QPlainTextEdit>(&window, "officeNames"));
        QTest::keyClick(QApplication::focusWidget(), Qt::Key_Tab);
        QCOMPARE(QApplication::focusWidget(), names(&window).first());
    }

private:
    static std::unique_ptr<OfficeSettings> made(const OfficeView::State& state) { return std::make_unique<OfficeSettings>(state); }
};

QTEST_MAIN(OfficeNetworkTest)
#include "OfficeNetworkTest.moc"
