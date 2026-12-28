// SPDX-License-Identifier: GPL-2.0-or-later
// office.json as the settings change it: what is kept, what is said about it,
// and how the program asks for the rights to install it. Nothing here asks for
// them: osascript runs the same script without the last words.
#include "AdministratorCommand.h"
#include "Lang.h"
#include "OfficeDraft.h"

#include <QFile>
#include <QJsonDocument>
#include <QProcess>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QTest>

using Office::Draft;
using Field = Office::Draft::Field;

namespace {

const QByteArray full = "{\"schema\":1,\"version\":41,\"dns\":[\"10.20.0.2\",\"10.30.0.2\"],"
    "\"records\":[\"intranet.example.com A 10.20.0.80\",\"office.example.com TXT \\\"the first floor\\\"\"],"
    "\"servers\":[\"10.20.0.5:8443\"],\"keys\":[\"sha256/YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=\"],\"checkAddress\":false,"
    "\"networks\":[\"10.20.0.0/16\"],\"rememberDays\":7,\"mode\":\"outside\",\"method\":\"watch\",\"observe\":false,\"locked\":true,\"portalCheck\":false,\"localNetwork\":false,"
    "\"logs\":{\"url\":\"https://logs.example.com/upload\",\"everyHours\":4,\"user\":false}}";

QJsonObject object(const QByteArray& file) { return QJsonDocument::fromJson(file).object(); }

Office::Policy parsed(const QByteArray& file)
{
    Office::Policy policy; QString error;
    if (!Office::Policy::parse(file, policy, error)) qWarning() << error << file;
    return policy;
}

QStringList at(const QList<Draft::Remark>& all, Field field, int index = -1)
{
    QStringList texts;
    for (const auto& remark : all) if (remark.field == field && remark.index == index) texts << remark.text;
    return texts;
}

Draft simple()
{
    Draft draft;
    draft.names = QStringList{"10.20.0.2"};
    draft.records = {{"office.example.com", "TXT", "the first floor"}};
    return draft;
}

} // namespace

class OfficeDraftTest : public QObject {
    Q_OBJECT
private slots:
    void init() { Lang::setChoice("ru"); }

    void whatIsNotShownIsKept()
    {
        auto draft = Draft::of(full);
        QCOMPARE(draft.names, (QStringList{"10.20.0.2", "10.30.0.2"}));
        QCOMPARE(draft.records.size(), 2);
        QVERIFY(draft.records.at(0) == (Draft::Line{"intranet.example.com", "A", "10.20.0.80"}));
        QVERIFY(draft.records.at(1) == (Draft::Line{"office.example.com", "TXT", "\"the first floor\""}));
        QCOMPARE(draft.networks, QStringList{"10.20.0.0/16"});
        QCOMPARE(draft.method, QString("watch"));
        // Not touched: the same file with another number.
        auto expected = object(full);
        expected.insert("version", 42);
        QCOMPARE(object(draft.file(Office::nextVersion(full))), expected);
        QVERIFY(draft.sameAs(Draft::of(full)));

        draft.names.removeLast();
        draft.records << Draft::Line{" more.example.com ", "AAAA", " 2001:db8::80 "} << Draft::Line{"", "TXT", " "};
        draft.networks.clear();
        draft.rememberDays = 0;
        draft.method.clear();
        QVERIFY(!draft.sameAs(Draft::of(full)));
        QVERIFY(draft.problems().isEmpty());
        const auto policy = parsed(draft.file(42));
        QCOMPARE(policy.version, 42);
        QCOMPARE(policy.servers.size(), 2);
        QCOMPARE(policy.proofs.records.size(), 3);
        QCOMPARE(policy.proofs.records.last().value, QString("2001:db8::80"));
        QCOMPARE(policy.proofs.keys, parsed(full).proofs.keys);
        QVERIFY(!policy.proofs.checkAddress && policy.locked && policy.mode == QString("outside") && !policy.method);
        QVERIFY(policy.observe == false && policy.networks.isEmpty() && policy.rememberDays == 0);
        QVERIFY(!policy.portalCheck && !policy.localNetwork);
        QVERIFY(policy.logs.wanted() && policy.logs.everyHours == 4 && !policy.logs.user);
        QCOMPARE(policy.logs.url(), QString("https://logs.example.com/upload"));
        QVERIFY(!object(draft.file(42)).contains("networks"));
    }

    // People read this file: every field of the documents stands where the example has it.
    void theFieldsStandAsInTheExample()
    {
        QFile file(QStringLiteral(OCGUI_SOURCE_DIR) + "/docs/office.example.json");
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto example = file.readAll();
        const auto fields = [](const QByteArray& text) {
            static const QRegularExpression field("^  \"(\\w+)\":", QRegularExpression::MultilineOption);
            QStringList names;
            for (auto match = field.globalMatch(QString::fromUtf8(text)); match.hasNext();) names << match.next().captured(1);
            return names;
        };
        QVERIFY(parsed(example).valid());
        QCOMPARE(fields(example).size(), object(example).size());
        QCOMPARE(fields(Draft::of(example).file(1)), fields(example));
    }

    void aFirstFileSaysOnlyWhatIsNeeded()
    {
        const auto file = simple().file(Office::nextVersion({}));
        QCOMPARE(QString::fromUtf8(file), QString("{\n  \"schema\": 1,\n  \"version\": 1,\n  \"dns\": [\"10.20.0.2\"],\n"
            "  \"records\": [\"office.example.com TXT the first floor\"]\n}\n"));
        QVERIFY(parsed(file).valid());
    }

    void theNumberIsTheNextOne()
    {
        QCOMPARE(Office::nextVersion(full), 42);
        for (const auto broken : {"", "{", "{\"version\":\"3\"}", "{\"version\":0}", "{\"version\":-4}", "[]"})
            QCOMPARE(Office::nextVersion(broken), 1);
        QCOMPARE(Office::nextVersion("{\"version\":999999999}"), 1000000000);
        QCOMPARE(Office::nextVersion("{\"version\":1000000000}"), 1000000000); // the installation says that this is no newer one
    }

    void everyMistakeIsToldAtItsField()
    {
        auto draft = simple();
        QVERIFY(draft.problems().isEmpty() && draft.remarks().isEmpty());
        draft.names << "dns.example.com" << "10.20.0.2:53";
        draft.records << Draft::Line{"short", "TXT", "a"} << Draft::Line{} << Draft::Line{"intranet.example.com", "AAAA", "10.20.0.80"}
                      << Draft::Line{"x.example.com", "TXT", ""};
        draft.networks = QStringList{"10.20.0.0/16", "10.20.0.0"};
        const auto problems = draft.problems();
        QCOMPARE(problems.size(), 6);
        QCOMPARE(at(problems, Field::Names), (QStringList{
            "«dns.example.com» — не DNS-сервер: нужен адрес без порта, например 10.20.0.2",
            "«10.20.0.2:53» — не DNS-сервер: нужен адрес без порта, например 10.20.0.2"}));
        QCOMPARE(at(problems, Field::Records, 1), QStringList{
            "«short TXT a» — не запись DNS: нужны полное имя, вид и значение, например intranet.example.com A 10.20.0.80"});
        QVERIFY(at(problems, Field::Records, 0).isEmpty() && at(problems, Field::Records, 2).isEmpty());
        QCOMPARE(at(problems, Field::Records, 3).size(), 1);
        QCOMPARE(at(problems, Field::Records, 4).size(), 1);
        QCOMPARE(at(problems, Field::Networks), QStringList{"«10.20.0.0» — не диапазон адресов, например 10.20.0.0/16"});
        Lang::setChoice("en");
        QVERIFY(at(draft.problems(), Field::Networks).first().startsWith("\"10.20.0.0\" is not an address range"));
    }

    void aNameCannotSmuggleInAnotherKind()
    {
        // Read as a file this is a text record, and the window shows an address.
        auto draft = simple();
        draft.records = {{"office.example.com TXT", "A", "10.20.0.80"}};
        QVERIFY(parsed(draft.file(1)).proofs.records.first().text);
        QCOMPARE(at(draft.problems(), Field::Records, 0).size(), 1);
    }

    void theHalfThatIsMissingIsNamed()
    {
        auto draft = simple();
        draft.records.clear();
        QCOMPARE(at(draft.problems(), Field::Records), QStringList{"нужна запись, о которой спрашивать серверы"});
        draft = simple();
        draft.names.clear();
        QCOMPARE(at(draft.problems(), Field::Names), QStringList{"к записям нужен DNS-сервер, который их знает"});
        draft.records.clear();
        QCOMPARE(at(draft.problems(), Field::Names), QStringList{"не сказано, как узнать офис: нужны DNS-серверы и записи"});
        // Check servers with a key are enough by themselves.
        draft = Draft::of(full);
        draft.names.clear(); draft.records.clear();
        QVERIFY(draft.problems().isEmpty());
        draft = simple();
        for (int number = 1; number <= 9; ++number) draft.names << QString("10.20.0.%1").arg(100 + number);
        QCOMPARE(at(draft.problems(), Field::Names), QStringList{"«dns»: нужно от 1 до 8 строк"});
        draft = Draft::of("{\"obsreve\":true}");
        draft.names = simple().names; draft.records = simple().records;
        QCOMPARE(at(draft.problems(), Field::File), QStringList{"в office.json незнакомое поле «obsreve»"});
    }

    void aSignThatIsSeenEverywhereIsRemarkedOn()
    {
        auto draft = simple();
        draft.names << "198.51.100.53";
        draft.records << Draft::Line{"wiki.example.com", "A", "203.0.113.80"};
        draft.networks = QStringList{"192.168.1.0/24", "10.20.0.0/16"};
        QVERIFY(draft.problems().isEmpty());
        const auto remarks = draft.remarks();
        QCOMPARE(remarks.size(), 3);
        QVERIFY(at(remarks, Field::Names).value(0).startsWith("198.51.100.53 — адрес из интернета"));
        QVERIFY(at(remarks, Field::Records, 1).value(0).contains("из интернета"));
        QVERIFY(at(remarks, Field::Networks).value(0).startsWith("192.168.1.0/24 "));
    }

    void somethingBrokenCanBeShown()
    {
        for (const auto broken : {"", "nonsense", "[1,2]", "{\"dns\":7,\"records\":[1,\"what is this\"],\"networks\":{},\"rememberDays\":\"a\",\"method\":4}"}) {
            const auto draft = Draft::of(broken);
            QVERIFY(draft.names.isEmpty() && draft.networks.isEmpty() && draft.method.isEmpty());
            QVERIFY(draft.rememberDays >= 0 && draft.rememberDays <= 30);
            QVERIFY(!draft.problems().isEmpty());
        }
    }

    // Every "error = ..." of Policy has Russian words.
    void everyReasonHasRussianWords()
    {
        QFile file(QStringLiteral(OCGUI_SOURCE_DIR) + "/src/OfficePolicy.cpp");
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto source = QString::fromUtf8(file.readAll());
        const QRegularExpression text("error = QStringLiteral\\(\"((?:[^\"\\\\]|\\\\.)*)\"\\)");
        static const QRegularExpression cyrillic("[а-яё]");
        int checked = 0;
        for (auto match = text.globalMatch(source); match.hasNext(); ++checked) {
            auto reason = match.next().captured(1);
            reason.replace("\\\"", "\"").replace("%1", "a %2 b").replace("%2", "two").replace("%3", "3");
            QVERIFY2(Office::policyErrorInWords(reason).contains(cyrillic), qPrintable(reason));
        }
        QCOMPARE(checked, int(source.count("error = QStringLiteral(")));
        QVERIFY2(checked >= 20, qPrintable(QString::number(checked)));
        // What was typed is repeated as it is.
        QCOMPARE(Office::policyErrorInWords("\"%2 %1\" is not an address range like 10.20.0.0/16"), QString("«%2 %1» — не диапазон адресов, например 10.20.0.0/16"));
        QCOMPARE(Office::policyErrorInWords("something new"), QString("something new"));
    }

    // --- the rights of an administrator ------------------------------------
    void aWindowsCommandLineIsTakenApartAsItWasMeant()
    {
        using AdministratorCommand::windowsCommandLine;
        QCOMPARE(windowsCommandLine({"--office-policy-install", "C:\\Users\\A B\\office.json"}),
            QString("\"--office-policy-install\" \"C:\\Users\\A B\\office.json\""));
        QCOMPARE(windowsCommandLine({"C:\\end\\", "a\"b", "a\\\"b", ""}), QString("\"C:\\end\\\\\" \"a\\\"b\" \"a\\\\\\\"b\" \"\""));
    }

    void theAnswerOfTheScriptIsUnderstood()
    {
        using AdministratorCommand::Result;
        using AdministratorCommand::osascriptResult;
        auto result = osascriptResult(0, "office.json version 4 is installed.\rIt takes the place of version 3.\rOPENCONNECT_EXIT=0\n", {});
        QCOMPARE(result.kind, Result::Done);
        QCOMPARE(result.output, QString("office.json version 4 is installed.\nIt takes the place of version 3."));
        result = osascriptResult(0, "office.json was not installed. OPENCONNECT_EXIT=0 is a trap\rOPENCONNECT_EXIT=1", {});
        QCOMPARE(result.kind, Result::Refused);
        QVERIFY(result.output.contains("a trap"));
        QCOMPARE(osascriptResult(1, {}, "0:5: execution error: User canceled. (-128)").kind, Result::Cancelled);
        QCOMPARE(osascriptResult(1, {}, "0:5: execution error: something else (-60007)").kind, Result::Failed);
        QCOMPARE(osascriptResult(0, "sh: no such file\rOPENCONNECT_EXIT=127", {}).kind, Result::Failed);
        QCOMPARE(osascriptResult(0, "", {}).kind, Result::Failed);
        QCOMPARE(osascriptResult(0, "OPENCONNECT_EXIT=", {}).kind, Result::Failed);
    }

#ifdef Q_OS_MACOS
    void nothingInAPathBecomesACommand()
    {
        QTemporaryDir folder;
        const auto program = folder.filePath("a 'program' $(touch bad1)");
        QFile script(program);
        QVERIFY(script.open(QIODevice::WriteOnly));
        script.write("#!/bin/sh\nfor part; do printf '<%s>\\n' \"$part\"; done\necho to-stderr >&2\nexit 3\n");
        script.close();
        QVERIFY(script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        const QStringList arguments{"--office-policy-install", "/a b/'; touch bad2; '", "\" & (do shell script \"touch bad3\") & \"", "`touch bad4`", "-e", "ж\\n"};
        QProcess osascript;
        osascript.setWorkingDirectory(folder.path());
        osascript.start("/usr/bin/osascript", AdministratorCommand::osascriptArguments("why \" & x", QStringList{program} + arguments, false));
        QVERIFY(osascript.waitForFinished(60000));
        const auto result = AdministratorCommand::osascriptResult(osascript.exitCode(), osascript.readAllStandardOutput(), osascript.readAllStandardError());
        QCOMPARE(result.kind, AdministratorCommand::Result::Refused);
        QCOMPARE(result.output, "<" + arguments.join(">\n<") + ">\nto-stderr");
        QCOMPARE(QDir(folder.path()).entryList(QDir::Files).size(), 1);
        // The script that asks for the rights differs in its last words only.
        auto with = AdministratorCommand::osascriptArguments("why", {"p"}), without = AdministratorCommand::osascriptArguments("why", {"p"}, false);
        QCOMPARE(with.size(), without.size());
        int different = 0;
        for (qsizetype index = 0; index < with.size(); ++index) if (with.at(index) != without.at(index)) {
            ++different;
            QCOMPARE(with.at(index), without.at(index) + " with prompt (item 1 of argv) with administrator privileges");
        }
        QCOMPARE(different, 1);
        // And it is AppleScript: compiled, not run.
        QStringList lines;
        for (qsizetype index = 0; index + 1 < with.size() && with.at(index) == "-e"; index += 2) lines << with.at(index + 1);
        QCOMPARE(QProcess::execute("/usr/bin/osacompile", {"-o", folder.filePath("asked.scpt"), "-e", lines.join('\n')}), 0);
    }
#endif
};

QTEST_GUILESS_MAIN(OfficeDraftTest)
#include "OfficeDraftTest.moc"
