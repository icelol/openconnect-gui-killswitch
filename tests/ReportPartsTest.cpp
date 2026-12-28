// SPDX-License-Identifier: GPL-2.0-or-later
// The report for support, piece by piece: the archive as another program reads
// it, what is taken out of the texts and what stays, the lines of the installer
// log of macOS, the tools of the system. Nothing here is written outside a
// temporary folder.
#include "Lang.h"
#include "SupportReport.h"
#include "ZipWriter.h"

#include <QBuffer>
#include <QJsonDocument>
#include <QProcess>
#include <QRandomGenerator>
#include <QTemporaryDir>
#include <QtTest>

using namespace SupportReport;

namespace {
Names person()
{
    return {{"OFFICE\\p.sidorov", "anna@example.com", "x"}, {"i.ivanov"}, {"ivanov-laptop.example.com"}};
}
QString cleaned(const QString& text) { return Cleaner(person()).text(text); }
}

class ReportPartsTest : public QObject {
    Q_OBJECT
private slots:
    void init() { Lang::setChoice("ru"); }

    void anotherProgramReadsTheArchive()
    {
        const QString python = OCGUI_PYTHON;
        if (python.isEmpty()) QSKIP("No Python on this computer");
        QCOMPARE(ZipWriter::crc32("123456789"), 0xcbf43926u);
        QTemporaryDir directory;
        QByteArray noise(100000, 0);
        QRandomGenerator(7).fillRange(reinterpret_cast<quint32*>(noise.data()), noise.size() / 4);
        const QList<Part> parts{{"summary.txt", QByteArray("the same line\n").repeated(20000)}, {QStringLiteral("Отчёт службы.txt"), "утро\n"},
            {"empty.log", {}}, {"noise.bin", noise}};
        const QDateTime made(QDate(2026, 12, 25), QTime(10, 15, 42));
        QString error;
        const auto data = archive(parts, made, error);
        QCOMPARE(error, QString());
        QVERIFY2(data.size() < noise.size() + 5000, "nothing was compressed");
        QFile file(directory.filePath("r.zip"));
        QVERIFY(file.open(QIODevice::WriteOnly) && file.write(data) == data.size());
        file.close();
        QFile script(directory.filePath("read.py"));
        QVERIFY(script.open(QIODevice::WriteOnly));
        script.write("import sys, json, zipfile, hashlib\n"
                     "z = zipfile.ZipFile(sys.argv[1])\n"
                     "assert z.testzip() is None\n"
                     "print(json.dumps([[i.filename, i.file_size, i.compress_type, list(i.date_time), i.external_attr >> 16, i.flag_bits,\n"
                     "    hashlib.sha256(z.read(i)).hexdigest()] for i in z.infolist()]))\n");
        script.close();
        QProcess reader;
        reader.start(python, {"-I", script.fileName(), file.fileName()});
        QVERIFY(reader.waitForFinished(30000));
        QVERIFY2(reader.exitCode() == 0, reader.readAllStandardError().constData());
        const auto entries = QJsonDocument::fromJson(reader.readAllStandardOutput()).array();
        QCOMPARE(entries.size(), parts.size());
        for (qsizetype index = 0; index < parts.size(); ++index) {
            const auto entry = entries.at(index).toArray();
            QCOMPARE(entry.at(0).toString(), parts.at(index).name);
            QCOMPARE(entry.at(1).toInteger(), parts.at(index).data.size());
            QCOMPARE(entry.at(2).toInt(), index < 1 ? 8 : 0); // a few bytes and noise are only stored
            QCOMPARE(entry.at(3).toArray(), (QJsonArray{2026, 12, 25, 10, 15, 42}));
            QCOMPARE(entry.at(4).toInt(), 0100644);
            QCOMPARE(entry.at(5).toInt(), 0x800);
            QCOMPARE(entry.at(6).toString().toLatin1(), QCryptographicHash::hash(parts.at(index).data, QCryptographicHash::Sha256).toHex());
        }
    }

    void theArchiveTakesOnlyPlainNames()
    {
        for (const auto name : {"", ".", "..", "../up", "a/b", "a\\b", "c:x"}) {
            QBuffer out; QVERIFY(out.open(QIODevice::WriteOnly));
            ZipWriter zip(&out);
            QVERIFY2(!zip.add(QLatin1String(name), "x"), name);
            QVERIFY(!zip.error().isEmpty());
            QVERIFY(!zip.finish()); // an archive with a hole in it is not finished
        }
        QBuffer out; QVERIFY(out.open(QIODevice::WriteOnly));
        ZipWriter zip(&out);
        QVERIFY(zip.add("a.txt", "x"));
        QVERIFY(!zip.add("A.TXT", "y")); // one file on Windows and on the Mac
        QBuffer closed;
        ZipWriter nowhere(&closed);
        QTest::ignoreMessage(QtWarningMsg, "QIODevice::write (QBuffer): device not open");
        QVERIFY(!nowhere.add("a.txt", "x"));
        QCOMPARE(fileName(QDateTime(QDate(2026, 12, 25), QTime(9, 5, 7))), QString("OpenConnect-report-2026-12-25_09-05-07.zip"));
    }

    void namesAreTakenOut_data()
    {
        QTest::addColumn<QString>("text");
        QTest::addColumn<QString>("shown");
        const auto row = [](const char* name, const QString& text, const QString& shown) { QTest::newRow(name) << text << shown; };
        // The VPN user, whole and without the domain.
        row("domain", "for OFFICE\\p.sidorov now", "for <user> now");
        row("domain-json", "\"OFFICE\\\\p.sidorov\"", "\"OFFICE\\\\<user>\"");
        row("no-domain", "P.Sidorov@example.net", "<user>@example.net");
        row("mail", "anna@example.com, anna", "<user>, <user>");
        row("longer-word", "annabel p.sidorova hanna", "annabel p.sidorova hanna");
        row("one-letter", "x = 1", "x = 1");
        // The account of the computer.
        row("folder", "/Users/i.ivanov/Library/Logs", "/Users/<user>/Library/Logs");
        row("folder-end", "home /Users/i.ivanov", "home /Users/<user>");
        row("other-folder", "/Users/petrov/x and /Users/olga", "/Users/<user>/x and /Users/<user>");
        row("shared", "/Users/Shared/x C:\\Users\\Public\\y", "/Users/Shared/x C:\\Users\\Public\\y");
        row("windows", "C:\\Users\\i.ivanov\\AppData", "C:\\Users\\<user>\\AppData");
        row("windows-short", "C:\\Users\\IIVANO~1.OFF\\AppData\\Local\\Temp", "C:\\Users\\<user>\\AppData\\Local\\Temp");
        row("windows-spaces", "C:\\Users\\Pyotr Petrov\\AppData", "C:\\Users\\<user>\\AppData");
        row("windows-json", "\"C:\\\\Users\\\\Pyotr Petrov\\\\AppData\"", "\"C:\\\\Users\\\\<user>\\\\AppData\"");
        row("windows-qt", "C:/Users/Pyotr Petrov/AppData", "C:/Users/<user>/AppData");
        row("windows-russian", QStringLiteral("C:\\Users\\Пётр\\Desktop"), "C:\\Users\\<user>\\Desktop");
        row("url", "file:///Users/i.ivanov/a.pkg", "file:///Users/<user>/a.pkg");
        row("sid", "S-1-5-21-1-22-333-1001:(RX) S-1-5-18", "<user>:(RX) S-1-5-18");
        row("computer", "10:00:00 ivanov-laptop installer[1]: ivanov-laptop.example.com", "10:00:00 <computer> installer[1]: <computer>");
        row("named", "user: somebody, username=\"other\"", "user: <user>, username=\"<user>\"");
        // What support needs stays.
        row("network", "10.20.0.2 vpn.example.com:8443 fe80::1%en0 192.0.2.7", "10.20.0.2 vpn.example.com:8443 fe80::1%en0 192.0.2.7");
        row("tilde", "utun4: flags=8051<UP,POINTOPOINT> mtu 1406", "utun4: flags=8051<UP,POINTOPOINT> mtu 1406");
    }
    void namesAreTakenOut()
    {
        QFETCH(QString, text);
        QTEST(cleaned(text), "shown");
    }

    void secretsAreTakenOut_data()
    {
        QTest::addColumn<QString>("text");
        QTest::addColumn<QString>("shown");
        const auto row = [](const char* name, const QString& text, const QString& shown) { QTest::newRow(name) << text << shown; };
        row("password", "Password: hunter2 and more\nnext", "Password: <removed>\nnext");
        row("json", "{\"password\":\"hunter2\"}", "{\"password\":<removed>");
        row("russian", QStringLiteral("Пароль: секрет"), QStringLiteral("Пароль: <removed>"));
        row("cookie", "Set-Cookie: webvpn=1234", "Set-Cookie: <removed>");
        row("bearer", "sent bearer abc.def", "sent Bearer <removed>");
        row("url-query", "https://vpn.example.com/login?token=1#x done", "https://vpn.example.com/login?<removed> done");
        row("url-login", "http://me:pw@proxy.example.com:3128", "http://<user>@proxy.example.com:3128");
        row("certificate", "Using client certificate 'Ivan Ivanov'", "Using client certificate <removed>");
        // In two pieces: no file here may look as if it held a key.
        row("key", "a\n-----BEGIN " "PRIVATE KEY-----\nMIIB\nAAAA\n-----END " "PRIVATE KEY-----\nb", "a\n<removed>\nb");
        row("key-cut", "a\n-----BEGIN " "PRIVATE KEY-----\nMIIB\nAAAA", "a\n<removed>");
        // Words about a password are no password.
        row("words", "The saved VPN password was not accepted", "The saved VPN password was not accepted");
        row("form", "Password form: passcode", "Password form: passcode");
        row("store", "The system store did not keep the VPN password: -25300", "The system store did not keep the VPN password: -25300");
    }
    void secretsAreTakenOut()
    {
        QFETCH(QString, text);
        QTEST(cleaned(text), "shown");
    }

    void aDocumentKeepsItsForm()
    {
        const auto shown = Cleaner(person()).json(QJsonObject{{"office", QJsonObject{{"mode", "outside"}, {"until", 12.5}}},
            {"list", QJsonArray{"anna", 1, true, QJsonValue()}}, {"password", "hunter2"}, {"username", "somebody"},
            {"path", "/Users/i.ivanov/x"}, {"anna", "kept key"}}).toObject();
        QCOMPARE(shown, (QJsonObject{{"office", QJsonObject{{"mode", "outside"}, {"until", 12.5}}},
            {"list", QJsonArray{"<user>", 1, true, QJsonValue()}}, {"password", "<removed>"}, {"username", "<removed>"},
            {"path", "/Users/<user>/x"}, {"anna", "kept key"}}));
    }

    // Whatever the names are, what stands for them stays readable.
    void unusualNamesDoNotSpoilTheText()
    {
        const Cleaner odd(Names{{"user", "removed", "a(b", ".*", "%1", QStringLiteral("Анна"), " "}, {"computer"}, {"Mac"}});
        QCOMPARE(odd.text("/Users/computer/x Password: 1\nuser a(b .* %1 axb"), QString("/Users/<user>/x Password: <removed>\n<user> <user> <user> <user> axb"));
        QCOMPARE(odd.text(QStringLiteral("анна, Анна-2, Mac")), QStringLiteral("<user>, <user>-2, Mac"));
        QCOMPARE(Cleaner(Names()).text("nothing known: /Users/x/y"), QString("nothing known: /Users/<user>/y"));
        // A log of a megabyte is done in a moment.
        const auto line = QStringLiteral("2026-12-25T10:00:00.000+03:00 VPN attempt 1/2: gateway=vpn.example.com address=192.0.2.7 for anna in /Users/i.ivanov/x\n");
        QElapsedTimer clock; clock.start();
        const auto shown = cleaned(line.repeated(1024 * 1024 / int(line.size())));
        QVERIFY2(clock.elapsed() < 3000, qPrintable(QString::number(clock.elapsed())));
        QVERIFY(!shown.contains("anna") && !shown.contains("ivanov") && shown.contains("192.0.2.7"));
    }

    // A Mac has three names: for the network, for other Apple devices ("Ivan's
    // MacBook Pro") and for the devices next to it. Each may name its person.
    void everyNameOfTheComputerIsTakenOut()
    {
        const Cleaner cleaner(Names{{}, {"i.ivanov"}, {"dhcp-17.office.example.com", QStringLiteral("Olga\u2019s MacBook Pro"), "Olgas-MacBook-Pro", "Mac"}});
        QCOMPARE(cleaner.text(QStringLiteral("ComputerName: Olga\u2019s MacBook Pro\nLocalHostName: Olgas-MacBook-Pro (olgas-macbook-pro.local)\nHostName: dhcp-17.office.example.com, dhcp-17")),
            QString("ComputerName: <computer>\nLocalHostName: <computer> (<computer>.local)\nHostName: <computer>, <computer>"));
        // The kind of the Mac is no name, and a name is not taken out of a longer word.
        QCOMPARE(cleaner.text("a MacBook Pro, a Mac, Olgas-MacBook-Pro2, dhcp-170"), QString("a MacBook Pro, a Mac, Olgas-MacBook-Pro2, dhcp-170"));
    }

#ifndef Q_OS_WIN
    // Asked for real: every name the system has for this Mac is among those to take out.
    void theNamesOfThisMacAreKnown()
    {
        const auto known = Names::ofThisComputer().computers;
        QVERIFY(known.contains(QSysInfo::machineHostName()));
        for (const auto kind : {"ComputerName", "LocalHostName"}) {
            QProcess scutil;
            scutil.start("/usr/sbin/scutil", {"--get", kind});
            QVERIFY(scutil.waitForFinished(20000));
            const auto name = QString::fromUtf8(scutil.readAllStandardOutput()).trimmed();
            if (scutil.exitCode() != 0 || name.isEmpty()) continue; // this Mac has none
            QVERIFY2(known.contains(name), kind);
        }
    }
#endif

    void theSummarySaysWhereTheLogOfTheServiceGoes()
    {
        Facts facts;
        facts.program = "OpenConnect 1.7.0"; facts.made = QDateTime(QDate(2026, 12, 25), QTime(10, 15));
        facts.status = {{"service", QJsonObject{{"version", "1.7.0"}, {"uptimeMs", "1000"}}}, {"firewall", QJsonObject{}}, {"vpn", QJsonObject{{"state", "disconnected"}}}};
        // Without the field in office.json the service says nothing, and neither does the report.
        QVERIFY(!summary(facts).contains(QString::fromUtf8("Журнал для компании")));
        facts.status.insert("logs", QJsonObject{{"server", "logs.example.com:8443"}, {"last", 0}, {"error", ""}});
        auto text = summary(facts);
        QVERIFY2(text.contains(QString::fromUtf8("Журнал для компании:")) && text.contains(QString::fromUtf8("отправляется на logs.example.com:8443 через VPN; последний раз: ни разу\n")), qPrintable(text));
        const auto now = QDateTime::currentDateTime();
        facts.status.insert("logs", QJsonObject{{"server", "logs.example.com"}, {"last", double(now.toSecsSinceEpoch())}, {"error", "key"}});
        text = summary(facts);
        QVERIFY2(text.contains(QString::fromUtf8("отправляется на logs.example.com через VPN; последний раз: ") + now.toString("HH:mm")
            + QString::fromUtf8("; последняя попытка не удалась: ключ сервера не совпал ни с одним из office.json\n")), qPrintable(text));
        // Every reason the service can give has words in both languages.
        static const QRegularExpression cyrillic(QString::fromUtf8("не удалась: [^\n]*[а-яё]")), latin("the last attempt failed: [^\n]*[a-z] [a-z]");
        for (const auto language : {"ru", "en"}) {
            Lang::setChoice(language);
            for (const auto code : {"no-address", "no-name-server", "name", "connect", "tls", "certificate", "key", "timeout", "answer", "http-503"}) {
                facts.status.insert("logs", QJsonObject{{"server", "logs.example.com"}, {"last", 0}, {"error", code}});
                text = summary(facts);
                QVERIFY2(text.contains(language == QLatin1String("ru") ? cyrillic : latin), qPrintable(text));
                QVERIFY2(!text.contains(QStringLiteral(": ") + QLatin1String(code) + QLatin1Char('\n')), code);
            }
        }
        QVERIFY(text.contains("Log for the company:") && text.contains("sent to logs.example.com through the VPN; last time: never; the last attempt failed: the server answered 503\n"));
    }

    void theSummarySaysWhatSupportAsksFirst()
    {
        Facts facts;
        facts.program = "OpenConnect 1.7.0"; facts.system = "macOS 26"; facts.server = "https://vpn.example.com (auto)";
        facts.made = QDateTime(QDate(2026, 12, 25), QTime(10, 15));
        facts.systemUptime = 3 * 86400 + 4 * 3600 + 5 * 60; facts.programUptime = 61; facts.administrator = true;
        facts.failures = {"2026-12-25 10:01:02  Server did not answer"};
        facts.missing = {"installer.log: no such file"};
        facts.status = {{"service", QJsonObject{{"version", "1.7.0"}, {"uptimeMs", "7500000"}}},
            {"firewall", QJsonObject{{"requested", true}, {"armed", true}, {"verified", true}, {"gatewayHost", "vpn.example.com"}, {"gatewayPinned", 2},
                {"error", "PF could not be inspected"}, {"errorCode", "x-code"}}},
            {"vpn", QJsonObject{{"state", "connected"}, {"phaseElapsedMs", "65000"},
                {"way", QJsonObject{{"type", "openconnect"}, {"automatic", true}, {"instead", "silent"}}}}},
            {"office", QJsonObject{{"available", true}, {"mode", "outside"}, {"method", "exception"}, {"place", "outside"}, {"why", "silent"}, {"link", "en0"},
                {"policyVersion", 3}}}};
        const auto russian = summary(facts);
        for (const auto expected : {"OpenConnect 1.7.0, работает 1 мин", "macOS 26, работает 3 д 4 ч 5 мин", "администратор", "https://vpn.example.com (auto)",
                 "отвечает, версия 1.7.0, работает 2 ч 5 мин", "Вне офиса (outside, exception)", "Сеть заблокирована (place=outside, why=silent, link=en0)",
                 "версия 3, офис узнан последний раз: ни разу", "включена, состояние подтверждено, пропускает vpn.example.com (адресов: 2)",
                 "подключён 1 мин, OpenConnect (выбран автоматически), не IKEv2: silent", "Server did not answer", "PF could not be inspected [x-code]",
                 "installer.log: no such file", "2026-12-25T10:15:00"})
            QVERIFY2(russian.contains(QString::fromUtf8(expected)), qPrintable(QString::fromUtf8(expected) + '\n' + russian));

        // What the other parts of 1.7 say about this computer.
        QVERIFY(!russian.contains("Устройства дома") && !russian.contains("portal")); // an older service
        auto vpn = facts.status.value("vpn").toObject(), office = facts.status.value("office").toObject();
        vpn.insert("other", true); office.insert("portal", "login");
        const auto before = facts.status;
        facts.status.insert("vpn", vpn); facts.status.insert("office", office);
        facts.status.insert("local", QJsonObject{{"available", true}, {"why", ""}, {"here", true}, {"canAdd", false}, {"networks", 2}});
        auto more = summary(facts);
        for (const auto expected : {"подключён 1 мин, из другой учётной записи, OpenConnect", "link=en0, portal=login)", "разрешено сетей: 2, эта тоже"})
            QVERIFY2(more.contains(QString::fromUtf8(expected)), qPrintable(QString::fromUtf8(expected) + '\n' + more));
        facts.status.insert("local", QJsonObject{{"available", false}, {"why", "policy"}, {"here", false}, {"canAdd", false}, {"networks", 1}});
        more = summary(facts);
        QVERIFY2(more.contains("разрешено сетей: 1 (why=policy)"), qPrintable(more));
        facts.status = before;

        Lang::setChoice("en");
        const auto english = summary(facts);
        QVERIFY2(english.contains("connected for 1 min, OpenConnect (chosen automatically), not IKEv2: silent"), qPrintable(english));
        QVERIFY(!QRegularExpression(QStringLiteral("[а-яА-Я]")).match(english).hasMatch());

        // A silent service: no state is made up.
        facts.status = {}; facts.serviceSilent = "no connection"; facts.failures = {}; facts.missing = {}; facts.administrator = false;
        const auto silent = summary(facts);
        QVERIFY2(silent.contains("DOES NOT ANSWER: no connection") && silent.contains("no administrator rights"), qPrintable(silent));
        for (const auto unknown : {"VPN:", "Block:", "Place:"}) QVERIFY2(!silent.contains(QLatin1String(unknown)), unknown);
        QVERIFY(silent.contains("none since the program was started"));
    }

    void theWindowRemembersTheLastFailures()
    {
        Memory memory;
        for (int index = 0; index < 15; ++index) memory.failure(QStringLiteral("failure\n %1").arg(index));
        memory.failure(" ");
        QCOMPARE(memory.failures().size(), 10);
        QVERIFY(memory.failures().first().endsWith("failure 5") && memory.failures().last().endsWith("failure 14"));
        memory.vpnUser("anna"); memory.vpnUser("anna"); memory.vpnUser("");
        QCOMPARE(memory.vpnUsers(), QStringList{"anna"});
        QVERIFY(memory.seconds() >= 0);
    }

    void theInstallerLogIsAboutThisProgramOnly()
    {
        const QByteArray ours("2026-12-24 12:01:52+00 mac package_script_service[4100]: PackageKit: Executing script \"postinstall\" in /tmp/x/net.openconnect-vpn.gui.killswitch.8\n"
                              "2026-12-24 12:01:54+00 mac package_script_service[4100]: ./postinstall: PASS: protected settings\n");
        const QByteArray others("2026-12-24 12:01:54+00 mac package_script_service[70000]: ./postinstall: of another program\n"
                                "2026-12-24 12:01:55+00 mac installd[4200]: PackageKit: Writing receipt for com.example.other to /\n");
        const QByteArray after("2026-12-24 12:02:00+00 mac package_script_service[4100]: PackageKit: Executing script \"postinstall\" in /tmp/x/com.example.other.8\n"
                               "2026-12-24 12:02:01+00 mac package_script_service[4100]: ./postinstall: no longer ours\n");
        // Each line names the Mac as it was called then: under an earlier name of
        // it, which nobody knows any more, it may still be the name of its person.
        const QByteArray earlier("2026-11-02 09:00:00+00 MacBook-Pro-Olga-Petrova installd[966]: Installed \"OpenConnect v1.6.0\" ()\n"
                                 "2026-11-02 09:00:01+00 MacBook-Pro-Olga-Petrova package_script_service[70]: PackageKit: Executing script \"postinstall\" in /tmp/y/net.openconnect-vpn.gui.killswitch.3\n"
                                 "2026-11-02 09:00:02+00 MacBook-Pro-Olga-Petrova package_script_service[70]: ./postinstall: PASS: protected settings\n"
                                 "\tOpenConnect: a line that goes on, without a time\n");
        QByteArray text = earlier + others + ours + others + after + "2026-12-24 12:03:00+00 mac Installer[1]: OpenConnect v1.5.0\n";
        QBuffer log(&text); QVERIFY(log.open(QIODevice::ReadOnly));
        const auto lines = installLines(log);
        QCOMPARE(lines, QString::fromUtf8(earlier + ours).replace(" MacBook-Pro-Olga-Petrova ", " <computer> ").replace(" mac ", " <computer> ")
            + "2026-12-24 12:03:00+00 <computer> Installer[1]: OpenConnect v1.5.0\n");
        QVERIFY(!lines.contains("Olga") && lines.contains("\tOpenConnect: a line that goes on, without a time\n"));
        // Years of it: the newest lines, whole ones.
        QByteArray many;
        for (int index = 0; index < 5000; ++index) many += "2026-12-24 12:03:00+00 mac Installer[1]: OpenConnect line " + QByteArray::number(index) + '\n';
        QBuffer old(&many); QVERIFY(old.open(QIODevice::ReadOnly));
        const auto end = installLines(old, 10000);
        QVERIFY(end.size() <= 10000 && end.size() > 9000 && end.startsWith("2026-12-24 12:03:00+00 <computer> Installer[1]: ") && end.endsWith("line 4999\n"));
    }

    void theEndOfAFileBeginsWithAWholeLine()
    {
        QTemporaryDir directory;
        QFile file(directory.filePath("a.log")); QVERIFY(file.open(QIODevice::WriteOnly));
        for (int index = 0; index < 100; ++index) file.write(QStringLiteral("строка %1\n").arg(index).toUtf8());
        file.close();
        QByteArray data; QString error;
        QVERIFY(fileEnd(file.fileName(), 100, data, error));
        QVERIFY(data.size() <= 100 && decoded(data).startsWith(QStringLiteral("строка ")) && data.endsWith("99\n"));
        QVERIFY(fileEnd(file.fileName(), 100000, data, error) && decoded(data).startsWith(QStringLiteral("строка 0\n")));
        QVERIFY(!fileEnd(directory.filePath("none"), 100, data, error) && !error.isEmpty());
    }

    void theJournalSaysMoreThanTheWindow()
    {
        const auto text = journal({QJsonObject{{"t", 1766646000}, {"event", "place"}, {"place", "office"}, {"link", "en0"}, {"network", "0123"}},
            QJsonObject{{"t", 1766646060}, {"event", "opened"}, {"minutes", 15}, {"reason", "portal"}},
            QJsonObject{{"t", 1766646060}, {"event", "place"}, {"place", "opened"}}, QJsonObject{{"t", 1766646061}, {"event", "new"}, {"a", 1}}});
        const auto lines = text.split('\n', Qt::SkipEmptyParts);
        QCOMPARE(lines.size(), 4); // also the entry the window leaves out
        QVERIFY2(lines.at(0).contains(QStringLiteral("Офисная сеть: интернет открыт  {")) && lines.at(0).contains("\"network\":\"0123\""), qPrintable(text));
        QCOMPARE(lines.at(3).count("\"event\":\"new\""), 1);
    }

    void aToolThatHangsIsNotWaitedFor()
    {
#ifdef Q_OS_WIN
        const QList<Command> commands{{"hello", "cmd.exe", {"/c", "echo hello"}}, {"slow", "ping.exe", {"-n", "20", "127.0.0.1"}}, {"none", "no-such-program.exe", {}}};
#else
        const QList<Command> commands{{"hello", "/bin/echo", {"hello"}}, {"slow", "/bin/sh", {"-c", "echo first; exec sleep 20"}}, {"none", "/no/such/program", {}}};
#endif
        QElapsedTimer clock; clock.start();
        const auto text = run(commands, 1500);
        QVERIFY2(clock.elapsed() < 5000, qPrintable(QString::number(clock.elapsed())));
        QVERIFY2(text.startsWith("=== hello ===\nhello\n"), qPrintable(text));
        QVERIFY2(text.contains(QStringLiteral("(не успела закончить)")) && text.contains(QStringLiteral("(не запустилась: ")), qPrintable(text));
        // The window was closed meanwhile.
        const auto cancelled = std::make_shared<std::atomic<bool>>(true);
        clock.restart();
        run(commands, 60000, cancelled);
        QVERIFY(clock.elapsed() < 5000);
    }

    // The tools of this very computer, which every account may start.
    void theNetworkIsDescribedWithoutRights()
    {
        const auto commands = networkCommands();
        QVERIFY(commands.size() >= 4);
        const auto text = run(commands, 20000);
        for (const auto& command : commands) QVERIFY2(text.contains("=== " + command.title + " ==="), qPrintable(command.title));
        QVERIFY2(text.contains("127.0.0.1"), qPrintable(text.left(500)));
        QVERIFY(!text.contains(QStringLiteral("(не запустилась")));
        QVERIFY(!systemName().isEmpty());
        QVERIFY(systemUptime() > 0);
        accountIsAdministrator(); // either is right here
        QVERIFY(!Names::ofThisComputer().accounts.contains(QString()));
    }
};

QTEST_GUILESS_MAIN(ReportPartsTest)
#include "ReportPartsTest.moc"
