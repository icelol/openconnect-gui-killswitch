// SPDX-License-Identifier: GPL-2.0-or-later
// The report for support from the button to the file: the log the service gives
// away, a made-up service that answers, is silent or stops halfway, and the
// window. Every file here is one of the test; nothing of the installed
// application is read, and no folder is opened.
#include "Lang.h"
#include "NetworkClient.h"
#include "ReportDialog.h"
#include "ReportMaker.h"
#include "ServiceLog.h"
#include "ServiceLogReader.h"

#include <QDir>
#include <QJsonDocument>
#include <QLabel>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>
#include <atomic>
#include <fcntl.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

// NetworkClient.cpp wants the socket of the installed service; no test uses it.
QString networkServiceSocket() { return QStringLiteral("/nonexistent/control.sock"); }

namespace {
void put(const QString& path, const QByteArray& data, mode_t mode = 0644)
{
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly) && file.write(data) == data.size());
    file.close();
    QCOMPARE(::chmod(QFile::encodeName(path).constData(), mode), 0);
}

// Everything in it, as another program unpacks it.
QMap<QString, QString> unpacked(const QByteArray& archive)
{
    QTemporaryDir directory;
    put(directory.filePath("r.zip"), archive);
    if (QProcess::execute(OCGUI_PYTHON, {"-I", "-m", "zipfile", "-e", directory.filePath("r.zip"), directory.filePath("out")})) return {};
    QMap<QString, QString> files;
    for (const auto& name : QDir(directory.filePath("out")).entryList(QDir::Files)) {
        QFile file(directory.filePath("out/" + name));
        if (file.open(QIODevice::ReadOnly)) files.insert(name, QString::fromUtf8(file.readAll()));
    }
    return files;
}

class FakeService : public QObject {
public:
    QJsonObject status{{"schema", 1}, {"service", QJsonObject{{"version", "1.7.0"}, {"uptimeMs", "61000"}}},
        {"firewall", QJsonObject{{"requested", true}, {"armed", true}, {"verified", true}, {"error", "refused for anna"}}},
        {"vpn", QJsonObject{{"state", "disconnected"}}}, {"office", QJsonObject{{"available", true}, {"mode", "outside"}, {"place", "outside"}, {"why", "silent"}}}};
    QHash<QString, std::function<QPair<QJsonObject, QString>(const QJsonObject& params)>> answers;
    QStringList asked;
    QString silentAt; // this command is never answered

    explicit FakeService(const QString& path)
    {
        connect(&m_server, &QLocalServer::newConnection, this, [this] {
            auto peer = m_server.nextPendingConnection();
            connect(peer, &QLocalSocket::readyRead, this, [this, peer] {
                while (peer->canReadLine()) {
                    const auto message = QJsonDocument::fromJson(peer->readLine()).object();
                    const auto method = message.value("method").toString();
                    if (method != "status") asked << method;
                    if (method == silentAt) continue;
                    QPair<QJsonObject, QString> answer{status, {}};
                    if (method != "status")
                        answer = answers.contains(method) ? answers.value(method)(message.value("params").toObject())
                                                          : QPair<QJsonObject, QString>{{}, "Unsupported service command"};
                    peer->write(QJsonDocument(QJsonObject{{"id", message.value("id")}, {"result", answer.first}, {"error", answer.second}})
                        .toJson(QJsonDocument::Compact) + '\n');
                    peer->flush();
                }
            });
        });
        m_server.listen(path);
    }
private:
    QLocalServer m_server;
};
}

class SupportReportTest : public QObject {
    Q_OBJECT

    // A computer with one secret of every kind in every place.
    struct Rig {
        QTemporaryDir directory;
        QString file(const QString& name) const { return directory.filePath(name); }
        FakeService service{directory.filePath("s")};
        NetworkClient client{nullptr, directory.filePath("s"), getuid()};
        ServiceLogReader log{{directory.filePath("older.log"), directory.filePath("service.log")}, getuid()};
        ReportMaker::Places places;
        ReportMaker::Window window;
        static inline const QByteArray secrets = "Password: hunter2\nfor anna in /Users/i.ivanov/x on ivanov-laptop\n";

        Rig()
        {
            put(file("older.log"), "older words\n");
            put(file("service.log"), "service words\n" + secrets);
            put(file("window.log"), "window words\n" + secrets);
            put(file("window.1.log"), "window words before\n" + secrets);
            put(file("office.json"), "{\"schema\": 1, \"dns\": [\"10.20.0.2\"], \"x\": \"anna\"}\n");
            put(file("install.log"), "2026-11-02 09:00:00+00 MacBook-Pro-Olga installd[966]: Installed \"OpenConnect v1.6.0\" ()\n" // it had another name then
                                     "2026-12-24 12:01:52+00 ivanov-laptop Installer[1]: OpenConnect /Users/i.ivanov/a.pkg\n"
                                     "2026-12-24 12:01:53+00 ivanov-laptop Installer[2]: another program\n");
            service.answers = {
                {"service-log", [this](const QJsonObject& params) {
                    QString error;
                    const auto part = log.answer(&service, params, error);
                    return QPair{part, error};
                }},
                {"diagnostics", [](const QJsonObject&) { return QPair{QJsonObject{{"rootRules", "block for anna"}, {"officeJournal", QJsonArray{1}}}, QString()}; }},
                {"office-journal", [](const QJsonObject&) {
                    return QPair{QJsonObject{{"entries", QJsonArray{QJsonObject{{"t", 1766646000}, {"event", "error"}, {"text", "failed for anna"}}}}}, QString()};
                }}};
            places.windowLogs = {file("window.1.log"), file("window.log")};
            put(file("office.default.json"), "{\"schema\": 1, \"dns\": [\"10.30.0.2\"], \"x\": \"anna\"}\n");
            places.officeFile = file("office.json");
            places.officeBrought = file("office.default.json");
            places.installLog = file("install.log");
            places.network = {{"tool", "/bin/echo", {"192.0.2.7 anna"}}};
            places.names = {{}, {"i.ivanov"}, {"ivanov-laptop"}};
            window.program = "OpenConnect 1.7.0";
            window.vpnUsers = QStringList{"anna"};
            window.failures = QStringList{"10:00:00  refused for anna"};
        }
        bool connected()
        {
            client.start();
            return QTest::qWaitFor([this] { return client.available(); }, 5000);
        }
        QMap<QString, QString> make(int deadline = 0)
        {
            ReportMaker maker(&client, window, places);
            if (deadline) maker.m_deadline.setInterval(deadline);
            QSignalSpy done(&maker, &ReportMaker::finished);
            maker.start();
            if (!done.wait(20000)) return {};
            answered = maker.serviceAnswered();
            return unpacked(maker.archive());
        }
        bool answered = false;
    };

    static QByteArray whole(ServiceLogReader& log, QObject* client, int* parts = nullptr)
    {
        QByteArray text;
        double from = 0;
        for (int count = 1; count < 100; ++count) {
            QString error;
            const auto part = log.answer(client, {{"from", from}}, error);
            if (!error.isEmpty()) return error.toUtf8();
            // What the window gets fits into one message, whatever is in it.
            if (QJsonDocument(QJsonObject{{"id", 1000000}, {"result", part}, {"error", ""}}).toJson(QJsonDocument::Compact).size() > 50 * 1024) return "too large";
            text += part.value("text").toString().toUtf8();
            from = part.value("next").toDouble();
            if (parts) *parts = count;
            if (part.value("end").toBool()) return text;
        }
        return "no end";
    }

private slots:
    void initTestCase() { Lang::setChoice("ru"); }

    void theServiceLogComesInParts()
    {
        QTemporaryDir directory; QObject client, second;
        const auto older = directory.filePath("service.log.previous"), newer = directory.filePath("service.log");
        QByteArray before, now;
        for (int index = 0; index < 20000; ++index) before += "before " + QByteArray::number(index) + '\n';
        for (int index = 0; now.size() < 300000; ++index)
            now += "2026-12-25T10:00:00.000+03:00 \"quoted\" C:\\\\path\t" + QStringLiteral("строка").toUtf8() + ' ' + QByteArray::number(index) + "\r\n";
        put(older, before); put(newer, now);
        ServiceLogReader log({older, newer}, getuid());
        int parts = 0;
        const auto text = whole(log, &client, &parts);
        QVERIFY2(parts >= 9 && parts < 25, qPrintable(QString::number(parts)));
        now.replace("\r", "");
        QCOMPARE(text, "=== service.log.previous ===\n" + before + "=== service.log ===\n" + now);
        // Each part is made of whole lines.
        QString error;
        QVERIFY(log.answer(&client, {{"from", 0}}, error).value("text").toString().endsWith('\n'));
        // What is written meanwhile does not shift the rest, and another
        // client has a text of its own.
        const auto first = log.answer(&client, {{"from", 0}}, error);
        put(newer, "all new\n");
        QVERIFY(whole(log, &second).endsWith("=== service.log ===\nall new\n"));
        const auto next = log.answer(&client, {{"from", first.value("next")}}, error);
        QCOMPARE(error, QString());
        QVERIFY(text.contains((first.value("text").toString() + next.value("text").toString()).toUtf8()));
    }

    void onlyTheEndOfALongLogIsGiven()
    {
        QTemporaryDir directory; QObject client;
        const auto older = directory.filePath("a.log"), newer = directory.filePath("b.log");
        QByteArray lines;
        for (int index = 0; lines.size() < 3 * 1024 * 1024; ++index) lines += "line " + QByteArray::number(index) + '\n';
        put(older, lines); put(newer, lines + "the last one\n");
        ServiceLogReader log({older, newer}, getuid());
        const auto text = whole(log, &client);
        QVERIFY2(text.size() <= ServiceLogReader::whole && text.size() > ServiceLogReader::whole - 1024, qPrintable(QString::number(text.size())));
        QVERIFY(text.startsWith("=== a.log (the end of it) ===\nline ") && text.endsWith("the last one\n"));
        QVERIFY(text.contains("\n=== b.log (the end of it) ===\nline "));
        QVERIFY(text.indexOf("=== b.log") < 140 * 1024); // the newer one has the larger part
        // Whatever the file holds, an answer stays an answer.
        for (const QByteArray& odd : {QByteArray(200000, '"'), QByteArray(200000, '\\'), QByteArray(200000, '\1'), QByteArray(200000, '\xff'), QByteArray(200000, '\n'),
                 QByteArray("\xd0\xb9").repeated(100000), QByteArray("\xf0\x9f\x98\x80").repeated(50001), QByteArray()}) {
            put(newer, odd); put(older, {});
            const auto shown = whole(log, &client);
            QCOMPARE(shown.isEmpty(), odd.isEmpty());
            QVERIFY2(odd.isEmpty() || (shown.startsWith("=== b.log ===\n") && shown.size() >= odd.size()), shown.left(40).constData());
        }
        QVERIFY(QFile::remove(newer) && QFile::remove(older));
        QCOMPARE(whole(log, &client), QByteArray());
    }

    // macOS has three: what other programs print, the log before and the log of now.
    void everyOlderFileKeepsItsPart()
    {
        QTemporaryDir directory; QObject client;
        const auto script = directory.filePath("a.log"), before = directory.filePath("b.log.previous"), now = directory.filePath("b.log");
        const auto lines = [](const QByteArray& word, qsizetype size) {
            QByteArray text;
            for (int index = 0; text.size() < size; ++index) text += word + ' ' + QByteArray::number(index) + '\n';
            return text;
        };
        put(script, lines("script", 300 * 1024)); put(before, lines("before", 1100 * 1024));
        ServiceLogReader log({script, before, now}, getuid());
        // Right after the service has begun a new file, and when that one is full as well.
        for (const qsizetype size : {200, 1000 * 1024}) {
            const auto newest = lines("now", size);
            put(now, newest);
            const auto text = whole(log, &client);
            QVERIFY2(text.size() <= ServiceLogReader::whole && text.size() > ServiceLogReader::whole - 1024, qPrintable(QString::number(text.size())));
            const auto second = text.indexOf("\n=== b.log.previous (the end of it) ===\nbefore "), third = text.indexOf("\n=== b.log ");
            QVERIFY2(text.startsWith("=== a.log (the end of it) ===\nscript ") && second > 0 && third > second, text.left(60).constData());
            QVERIFY2(second >= 128 * 1024, qPrintable(QString::number(second)));
            QVERIFY2(third - second >= 128 * 1024, qPrintable(QString::number(third - second)));
            QVERIFY(text.endsWith(newest.right(100)));
            if (size < 1024) QVERIFY(text.endsWith("\n=== b.log ===\n" + newest)); // all of it, and the rest is for the one before
            else QVERIFY2(text.size() - third > 700 * 1024, qPrintable(QString::number(text.size() - third)));
        }
        // An older one that is short is not cut for that.
        const auto few = lines("script", 2000);
        put(script, few);
        QVERIFY(whole(log, &client).startsWith("=== a.log ===\n" + few + "=== b.log.previous (the end of it) ===\n"));
    }

    // The service changes its file while it runs (ServiceLog). Whenever the
    // window asks, it gets the lines up to the last one and none is missing.
    void theLogIsWholeWhileItsFileChanges()
    {
        QTemporaryDir directory;
        const auto path = directory.filePath("service.log");
        std::atomic<int> file{::open(QFile::encodeName(path).constData(), O_WRONLY | O_CREAT | O_APPEND, 0644)};
        QVERIFY(file >= 0);
        ServiceLog::follow(path, &file, 20000);
        std::atomic<bool> stop{false};
        std::atomic<int> written{-1}, refused{0};
        std::thread writer([&] {
            for (int line = 0; !stop; ++line) {
                const auto text = "line " + QByteArray::number(line) + '\n';
                if (::write(file.load(), text.constData(), size_t(text.size())) != text.size()) ++refused;
                written = line;
                ServiceLog::written();
            }
        });
        const ServiceLogReader log({ServiceLog::previous(path), path}, getuid());
        QString problem;
        QSet<int> beginnings; // of the file before: another one after every change
        for (int look = 0; look < 1500 && problem.isEmpty(); ++look) {
            const int atLeast = written;
            const auto text = log.collect();
            int first = -1, last = -1;
            for (const auto& line : text.split('\n')) {
                if (line.startsWith("(not read")) problem = QString::fromUtf8(line);
                if (!line.startsWith("line ")) continue;
                const int number = line.mid(5).toInt();
                if (last >= 0 && number != last + 1) problem = QStringLiteral("after line %1 comes line %2").arg(last).arg(number);
                if (first < 0) first = number;
                last = number;
            }
            if (last < atLeast) problem = QStringLiteral("line %1 was written, the last one read is %2").arg(atLeast).arg(last);
            if (text.contains("=== service.log.previous ===\n")) beginnings << first;
        }
        stop = true; writer.join();
        ServiceLog::follow({}, nullptr);
        ::close(file);
        QVERIFY2(problem.isEmpty(), qPrintable(problem));
        QCOMPARE(refused.load(), 0);
        QVERIFY2(beginnings.size() > 10, qPrintable(QString::number(beginnings.size()))); // the file really was another one, again and again
    }

    void onlyFilesOfTheServiceAreRead()
    {
        QTemporaryDir directory; QObject client;
        const auto file = directory.filePath("b.log"), secret = directory.filePath("secret");
        put(secret, "secret words\n", 0600);
        const auto refused = [&](const char* why, uint owner = getuid()) {
            ServiceLogReader log({file}, owner);
            const auto text = whole(log, &client);
            return text.startsWith("=== b.log ===\n(not read: ") && !text.contains("secret words") && text.contains(why);
        };
        QCOMPARE(::symlink(QFile::encodeName(secret).constData(), QFile::encodeName(file).constData()), 0);
        QVERIFY(refused("a link"));
        QVERIFY(QFile::remove(file));
        QCOMPARE(::link(QFile::encodeName(secret).constData(), QFile::encodeName(file).constData()), 0);
        QVERIFY(refused("not a plain file"));
        QVERIFY(QFile::remove(file));
        QCOMPARE(::mkfifo(QFile::encodeName(file).constData(), 0644), 0); // nobody writes into it: must not wait
        QVERIFY(refused("not a plain file"));
        QVERIFY(QFile::remove(file));
        put(file, "secret words\n", 0664);
        QVERIFY(refused("not a file of the administrator"));
        put(file, "secret words\n", 0644);
        QVERIFY(refused("not a file of the administrator", getuid() + 1));
        QVERIFY(!refused(""));
        for (const auto& path : ServiceLogReader::systemFiles()) QVERIFY(path.startsWith("/var/log/openconnect-network-service"));
    }

    void aQuestionThatMakesNoSenseIsRefused()
    {
        QTemporaryDir directory; QString error;
        const auto file = directory.filePath("b.log");
        put(file, QStringLiteral("йй").toUtf8().repeated(40000));
        ServiceLogReader log({file}, getuid());
        auto client = std::make_unique<QObject>();
        const auto refused = [&](const QJsonObject& params) { error.clear(); return log.answer(client.get(), params, error).isEmpty() && !error.isEmpty(); };
        QVERIFY(refused({{"from", 10}})); // nothing was read yet
        for (const auto& params : {QJsonObject{}, QJsonObject{{"from", "0"}}, QJsonObject{{"from", -1}}, QJsonObject{{"from", 0.5}}, QJsonObject{{"from", 1e18}},
                 QJsonObject{{"from", true}}, QJsonObject{{"from", 0}, {"file", "/etc/passwd"}}}) QVERIFY(refused(params));
        error.clear();
        const auto next = log.answer(client.get(), {{"from", 0}}, error).value("next").toDouble();
        QVERIFY(error.isEmpty() && next > 40000);
        QVERIFY(refused({{"from", next + 1}}));      // inside a letter
        QVERIFY(refused({{"from", 1024 * 1024}}));   // behind the end
        QCOMPARE(log.m_reading.size(), 1);
        client.reset(); // a client that leaves halfway keeps nothing
        QCOMPARE(log.m_reading.size(), 0);
    }

    void everythingIsInTheReportAndNoSecret()
    {
        Rig rig; QVERIFY(rig.connected());
        const auto files = rig.make();
        QVERIFY(rig.answered);
        QCOMPARE(files.keys(), (QStringList{"installer.log", "network.txt", "office-journal.txt", "office.default.json", "office.json", "service-diagnostics.json", "service-status.json",
            "service.log", "summary.txt", "window-before.log", "window.log"}));
        for (auto it = files.begin(); it != files.end(); ++it)
            for (const auto word : {"hunter2", "anna", "ivanov", "Olga"}) QVERIFY2(!it->contains(QLatin1String(word)), qPrintable(it.key() + ": " + *it));
        QVERIFY(files["window.log"].startsWith("window words\nPassword: <removed>\nfor <user> in /Users/<user>/x on <computer>\n"));
        QVERIFY(files["window-before.log"].startsWith("window words before\n"));
        QVERIFY(files["service.log"].startsWith("=== older.log ===\nolder words\n=== service.log ===\nservice words\n"));
        QCOMPARE(files["installer.log"], QString("2026-11-02 09:00:00+00 <computer> installd[966]: Installed \"OpenConnect v1.6.0\" ()\n"
                                                 "2026-12-24 12:01:52+00 <computer> Installer[1]: OpenConnect /Users/<user>/a.pkg\n"));
        QCOMPARE(files["network.txt"], QString("=== tool ===\n192.0.2.7 <user>\n\n"));
        QVERIFY(files["office.json"].contains("10.20.0.2") && files["office.default.json"].contains("10.30.0.2"));
        QVERIFY(files["office-journal.txt"].contains("failed for <user>"));
        const auto status = QJsonDocument::fromJson(files["service-status.json"].toUtf8()).object();
        QCOMPARE(status.value("firewall").toObject().value("error").toString(), QString("refused for <user>"));
        const auto diagnostics = QJsonDocument::fromJson(files["service-diagnostics.json"].toUtf8()).object();
        QCOMPARE(diagnostics, (QJsonObject{{"rootRules", "block for <user>"}}));
        QVERIFY2(files["summary.txt"].contains(QStringLiteral("отвечает, версия 1.7.0")) && files["summary.txt"].contains("10:00:00  refused for <user>")
            && !files["summary.txt"].contains(QStringLiteral("Нет в отчёте")), qPrintable(files["summary.txt"]));
    }

    void aSilentServiceEndsNothing()
    {
        Rig rig; // never connected
        rig.window.errorText = [](const QString&) { return QStringLiteral("связи нет"); };
        auto files = rig.make();
        QVERIFY(!rig.answered);
        QVERIFY(files["summary.txt"].contains(QStringLiteral("НЕ ОТВЕЧАЕТ: связи нет")));
        QVERIFY(files["summary.txt"].contains(QStringLiteral("service.log: прочитать его может только служба"))); // as on Windows
        QVERIFY(files.contains("window.log") && files.contains("network.txt") && files.contains("office.json"));
        for (const auto name : {"service.log", "service-status.json", "service-diagnostics.json", "office-journal.txt"}) QVERIFY2(!files.contains(name), name);
        QVERIFY(rig.service.asked.isEmpty());
        // On the Mac everybody may read the files of its log.
        rig.places.serviceLogs = {rig.file("older.log"), rig.file("service.log")}; rig.places.serviceLogOwner = getuid();
        files = rig.make();
        QVERIFY2(files["service.log"].startsWith("(The service did not answer: read from its files.)\n=== older.log ==="), qPrintable(files["service.log"]));
        QVERIFY(!files["service.log"].contains("hunter2"));
    }

    void whatIsMissingIsNamed()
    {
        Rig rig; QVERIFY(rig.connected());
        // An older service, during an update.
        rig.service.answers.remove("service-log");
        rig.service.status.remove("office");
        QVERIFY(QFile::remove(rig.file("office.json")) && QFile::remove(rig.file("office.default.json")) && QFile::remove(rig.file("install.log")) && QFile::remove(rig.file("window.log")));
        const auto files = rig.make();
        QVERIFY(rig.answered);
        QCOMPARE(rig.service.asked, (QStringList{"service-log", "diagnostics"})); // no journal without the mode
        QVERIFY2(files["summary.txt"].contains("service.log: Unsupported service command") && files["summary.txt"].contains("installer.log: "),
            qPrintable(files["summary.txt"]));
        QVERIFY(!files.contains("office.json") && !files.contains("office.default.json") && !files.contains("service.log"));
        QVERIFY(files.contains("window.log")); // from memory
    }

    void aServiceThatStopsHalfwayIsNotWaitedForForever()
    {
        for (const QString silent : {"diagnostics", "service-log", "status"}) {
            Rig rig; QVERIFY(rig.connected());
            QTRY_VERIFY(rig.client.available());
            QTest::qWait(50); // the first look of the client is answered
            rig.service.silentAt = silent;
            const auto files = rig.make(700);
            QCOMPARE(rig.answered, silent != "status");
            QVERIFY2(files["summary.txt"].contains(QStringLiteral("служба не ответила вовремя")), qPrintable(files["summary.txt"]));
            QCOMPARE(files.contains("service.log"), silent == "diagnostics");
            QCOMPARE(files.contains("service-status.json"), silent != "status");
        }
    }

    // The window "Diagnostics" has asked for the same a moment before.
    void diagnosticsThatAreRunningAreWaitedFor()
    {
        Rig rig; QVERIFY(rig.connected());
        int calls = 0;
        rig.service.answers.insert("diagnostics", [&](const QJsonObject&) {
            return ++calls < 3 ? QPair{QJsonObject(), QString("Diagnostics are already running")} : QPair{QJsonObject{{"rootRules", "x"}}, QString()};
        });
        QVERIFY(rig.make().contains("service-diagnostics.json"));
        QCOMPARE(calls, 3);
    }

    // The service says "go on" for ever, or sends the window round in circles.
    void aLogWithoutAnEndIsLeft()
    {
        for (const int step : {0, 100000}) {
            Rig rig; QVERIFY(rig.connected());
            double at = 0;
            rig.service.answers.insert("service-log", [&](const QJsonObject&) { at += step; return QPair{QJsonObject{{"text", "x\n"}, {"next", at}, {"end", false}}, QString()}; });
            const auto files = rig.make();
            QVERIFY(files["summary.txt"].contains(QStringLiteral("service.log: продолжение не распознано")));
            QVERIFY(rig.service.asked.count("service-log") <= 12);
        }
    }

    void theWindowSavesOneFileAndShowsIt()
    {
        Rig rig; QVERIFY(rig.connected());
        const auto desktop = rig.file("Desktop"); QVERIFY(QDir().mkpath(desktop));
        QPointer<ReportDialog> dialog = new ReportDialog(&rig.client, rig.window);
        QStringList shown;
        dialog->places = rig.places; dialog->folder = desktop;
        dialog->reveal = [&](const QString& file) { shown << file; };
        dialog->askWhere = [&](const QString&) { qFatal("the desktop can be written"); return QString(); };
        dialog->show();
        // Said before anything is collected.
        QVERIFY(dialog->text->text().contains(QStringLiteral("адреса серверов и сетей там видны")));
        QVERIFY(dialog->note->text().contains(QStringLiteral("Паролей, ключей и сертификатов в нём нет")));
        QVERIFY(rig.service.asked.isEmpty() && QDir(desktop).isEmpty());
        dialog->saveButton->click();
        QVERIFY(!dialog->saveButton->isEnabled() && dialog->progress->isVisible());
        QTRY_COMPARE_WITH_TIMEOUT(shown.size(), 1, 15000);
        const auto files = QDir(desktop).entryList(QDir::Files | QDir::Hidden);
        QCOMPARE(files.size(), 1);
        QVERIFY2(QRegularExpression("^OpenConnect-report-\\d{4}-\\d\\d-\\d\\d_\\d\\d-\\d\\d-\\d\\d\\.zip$").match(files.first()).hasMatch(), qPrintable(files.first()));
        QCOMPARE(shown.first(), QDir(desktop).filePath(files.first()));
        QFile saved(shown.first()); QVERIFY(saved.open(QIODevice::ReadOnly));
        QVERIFY(unpacked(saved.readAll()).contains("summary.txt"));
        QVERIFY(dialog->text->text().contains(files.first()) && !dialog->note->text().contains(QStringLiteral("не ответила")));
        QVERIFY(!dialog->progress->isVisible());
        // The button now shows the same file and makes no second one.
        dialog->saveButton->click();
        QCOMPARE(shown.size(), 2); QCOMPARE(QDir(desktop).entryList(QDir::Files).size(), 1);
        dialog->closeButton->click();
        QTRY_VERIFY(dialog.isNull());
    }

    // macOS asks the person about the desktop, Windows can protect it.
    void aDesktopThatCannotBeWrittenIsNoEnd()
    {
        Rig rig; // without a service
        auto dialog = std::make_unique<ReportDialog>(&rig.client, rig.window);
        QStringList shown, asked;
        QString where;
        dialog->places = rig.places; dialog->folder = rig.file("no/such/folder");
        dialog->reveal = [&](const QString& file) { shown << file; };
        dialog->askWhere = [&](const QString& name) { asked << name; return where; };
        dialog->show();
        dialog->saveButton->click();
        QTRY_COMPARE_WITH_TIMEOUT(asked.size(), 1, 15000);
        QVERIFY(shown.isEmpty() && dialog->text->text().contains(QStringLiteral("не сохранён")) && dialog->saveButton->isEnabled());
        where = rig.file("chosen.zip");
        dialog->saveButton->click();
        QTRY_COMPARE_WITH_TIMEOUT(shown.size(), 1, 15000);
        QCOMPARE(shown.first(), where); QVERIFY(QFile::exists(where));
        QVERIFY(dialog->text->text().contains("chosen.zip") && dialog->note->text().contains(QStringLiteral("служба не ответила")));
    }

    void aWindowThatIsClosedLeavesNothing()
    {
        Rig rig; QVERIFY(rig.connected());
        const auto desktop = rig.file("Desktop"); QVERIFY(QDir().mkpath(desktop));
        rig.places.network = {{"slow", "/bin/sleep", {"20"}}};
        QElapsedTimer clock; clock.start();
        QPointer<ReportDialog> dialog = new ReportDialog(&rig.client, rig.window);
        dialog->places = rig.places; dialog->folder = desktop; dialog->reveal = [](const QString&) { qFatal("nothing to show"); };
        dialog->show();
        dialog->saveButton->click();
        QTRY_VERIFY(rig.service.asked.contains("diagnostics"));
        QTest::qWait(300);
        dialog->closeButton->click();
        QTRY_VERIFY(dialog.isNull());
        QVERIFY(QThreadPool::globalInstance()->waitForDone(5000)); // the tools are ended with it
        QCoreApplication::processEvents();
        QVERIFY(QDir(desktop).isEmpty());
        QVERIFY(clock.elapsed() < 10000);
    }
};

QTEST_MAIN(SupportReportTest)
#include "ReportTest.moc"
