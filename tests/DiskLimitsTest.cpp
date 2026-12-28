// SPDX-License-Identifier: GPL-2.0-or-later
// Every file is filled past its limit here, the way its writer fills it. The
// log of the service, the journal of the office and the allowed networks have
// such a test next to their own code (ServiceLogTest, OfficeModeTest,
// LocalNetworksTest); the table of all of them is docs/disk-usage.md.
#include "DiskLimits.h"
#include "FileLogger.h"
#include "logger.h"

#include <QTemporaryDir>
#include <QTest>

#ifndef Q_OS_WIN
#include <sys/time.h>
#endif

class DiskLimitsTest : public QObject {
    Q_OBJECT

    static void write(const QString& path, const QByteArray& text)
    {
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly));
        QCOMPARE(file.write(text), text.size());
    }
    static QByteArray read(const QString& path)
    {
        QFile file(path);
        return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
    }
    static void age(const QString& path, int days)
    {
#ifdef Q_OS_WIN
        QFile file(path);
        QVERIFY(file.open(QIODevice::ReadWrite));
        QVERIFY(file.setFileTime(QDateTime::currentDateTime().addDays(-days), QFileDevice::FileModificationTime));
#else
        // Folders as well, and a link itself and not what it points to.
        struct timeval times[2] {};
        times[0].tv_sec = times[1].tv_sec = time_t(QDateTime::currentSecsSinceEpoch() - qint64(days) * 86400 - 60);
        QCOMPARE(::lutimes(QFile::encodeName(path).constData(), times), 0);
#endif
    }
    // "17 text" in every line, the numbers without a gap up to "last".
    static void wholeLinesUpTo(const QByteArray& text, int last)
    {
        QVERIFY(text.endsWith('\n') && !text.contains('\0'));
        const auto lines = text.chopped(1).split('\n');
        int expected = lines.first().left(lines.first().indexOf(' ')).toInt();
        for (const auto& line : lines) {
            QVERIFY2(line.startsWith(QByteArray::number(expected) + ' ') && line.trimmed().endsWith("metric 1"), line.constData());
            ++expected;
        }
        QCOMPARE(expected - 1, last);
    }

private slots:
#ifndef Q_OS_WIN
    void aFileThatLaunchdOpenedKeepsItsLastLines_data()
    {
        QTest::addColumn<bool>("atTheEnd");
        QTest::newRow("opened for writing at its end") << true;
        QTest::newRow("opened for writing where it stands") << false;
    }
    void aFileThatLaunchdOpenedKeepsItsLastLines()
    {
        QFETCH(bool, atTheEnd);
        QTemporaryDir directory;
        const auto log = directory.filePath("script.log");
        const int file = ::open(QFile::encodeName(log).constData(), O_WRONLY | O_CREAT | (atTheEnd ? O_APPEND : 0), 0644);
        QVERIFY(file >= 0);
        constexpr qint64 most = 20000;
        qint64 largest = 0;
        int cuts = 0;
        // As the stamper of the service does it: a line, then a look.
        for (int line = 0; line < 5000; ++line) {
            const auto text = QByteArray::number(line) + " add net 10.20.0.0: gateway 192.0.2.1 metric 1\n";
            QCOMPARE(::write(file, text.constData(), size_t(text.size())), ssize_t(text.size()));
            QVERIFY(QFileInfo(log).size() <= most + text.size());
            if (Disk::longer(file, most)) { QVERIFY(Disk::keepEnd(file, log, most)); ++cuts; }
            largest = qMax(largest, QFileInfo(log).size());
        }
        ::close(file);
        QVERIFY2(cuts > 10 && largest <= most, qPrintable(QString::number(largest)));
        const auto text = read(log);
        QVERIFY2(text.size() >= most / 2 - 100, qPrintable(QString::number(text.size())));
        wholeLinesUpTo(text, 4999);
        QCOMPARE(QDir(directory.path()).entryList(QDir::Files | QDir::Hidden), QStringList{"script.log"});
        QVERIFY(QFileInfo(log).permission(QFileDevice::ReadOther) && !QFileInfo(log).permission(QFileDevice::WriteOther));
    }
    void onlyTheFileOfThatNameIsCut()
    {
        QTemporaryDir directory;
        const auto log = directory.filePath("boot.log"), other = directory.filePath("other.log"), link = directory.filePath("link.log");
        const QByteArray text(5000, 'x');
        write(log, text); write(other, text);
        QVERIFY(QFile::link(other, link));
        const int file = ::open(QFile::encodeName(other).constData(), O_WRONLY | O_APPEND);
        QVERIFY(file >= 0);
        QVERIFY(!Disk::keepEnd(file, log, 1000));  // started by hand, with a file somebody chose
        QVERIFY(!Disk::keepEnd(file, link, 1000)); // a name that only points there
        QVERIFY(!Disk::keepEnd(file, directory.filePath("missing.log"), 1000));
        QVERIFY(!Disk::keepEnd(file, other, 5000)); // not longer than it may be
        QCOMPARE(read(log), text); QCOMPARE(read(other), text);
        QVERIFY(Disk::keepEnd(file, other, 4999));
        QCOMPARE(QFileInfo(other).size(), 2499); // no line in it: the end as it is
        ::close(file);
        int ends[2];
        QCOMPARE(::pipe(ends), 0);
        QVERIFY(!Disk::longer(ends[1], 0) && !Disk::keepEnd(ends[1], log, 0));
        ::close(ends[0]); ::close(ends[1]);
        QCOMPARE(read(log), text);
    }
    void aLogThatWasDeletedTakesNoRoom()
    {
        QTemporaryDir directory;
        const auto log = directory.filePath("script.log");
        const int file = ::open(QFile::encodeName(log).constData(), O_WRONLY | O_CREAT, 0644);
        const QByteArray text(5000, 'x');
        QCOMPARE(::write(file, text.constData(), size_t(text.size())), ssize_t(text.size()));
        QVERIFY(QFile::remove(log));
        write(log, "another file of that name\n");
        QVERIFY(Disk::keepEnd(file, log, 1000));
        struct stat info {};
        QCOMPARE(::fstat(file, &info), 0);
        QCOMPARE(qint64(info.st_size), 0);
        QCOMPARE(::write(file, "next\n", 5), ssize_t(5));
        QCOMPARE(::fstat(file, &info), 0);
        QCOMPARE(qint64(info.st_size), 5); // and no hole before it
        ::close(file);
        QCOMPARE(read(log), QByteArray("another file of that name\n"));
    }
#endif
    void theLogOfTheNetworkScriptOfWindowsStaysShort()
    {
        QTemporaryDir directory;
        const auto log = directory.filePath("vpnc.log");
        for (int run = 0; run < 400; ++run) {
            QFile file(log); // as the script does: opens it, adds to it, closes it
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Append));
            for (int line = 0; line < 30; ++line)
                file.write(QByteArray::number(run * 30 + line) + " route add 10.20.0.0 mask 255.255.0.0 192.0.2.1 metric 1\r\n");
            const auto added = file.size();
            file.close();
            Disk::tidyServiceTemporary(directory.path(), false);
            QVERIFY2(QFileInfo(log).size() <= qMin(added, Disk::vpncLog), qPrintable(QString::number(QFileInfo(log).size())));
        }
        const auto text = read(log);
        QVERIFY2(text.size() >= Disk::vpncLog / 2 - 100, qPrintable(QString::number(text.size())));
        wholeLinesUpTo(text, 400 * 30 - 1);
        QCOMPARE(QDir(directory.path()).entryList(QDir::Files | QDir::Hidden), QStringList{"vpnc.log"}); // nothing is left beside it
#ifndef Q_OS_WIN
        // Not through a name that points somewhere else.
        QTemporaryDir elsewhere;
        const auto target = elsewhere.filePath("target");
        write(target, QByteArray(int(Disk::vpncLog) + 1000, 'x'));
        QVERIFY(QFile::remove(log) && QFile::link(target, log));
        Disk::tidyServiceTemporary(directory.path(), true);
        QCOMPARE(QFileInfo(target).size(), Disk::vpncLog + 1000);
#endif
    }
    void whatAnEarlierRunOfTheServiceLeftGoesAtItsStart()
    {
        QTemporaryDir directory, elsewhere;
        const QDir folder(directory.path());
        const auto old = folder.filePath("tmp-certAbCdEf"), fresh = folder.filePath("tmp-keyGhIjKl"), log = folder.filePath("vpnc.log"),
                   hidden = folder.filePath(".state.json.XyZ123"), below = folder.filePath("below/kept"), target = elsewhere.filePath("target");
        QVERIFY(folder.mkdir("below"));
        for (const auto& path : {old, fresh, log, hidden, below, target}) write(path, "text");
        for (const auto& path : {old, log, hidden, below, target}) age(path, 3);
#ifndef Q_OS_WIN
        QVERIFY(QFile::link(target, folder.filePath("link")));
        age(folder.filePath("link"), 3);
        age(folder.filePath("below"), 3);
#endif
        // While the service runs a connection may be using what lies there.
        Disk::tidyServiceTemporary(directory.path(), false);
        QVERIFY(QFile::exists(old) && QFile::exists(hidden));
        Disk::tidyServiceTemporary(directory.path(), true);
        QVERIFY(!QFile::exists(old) && !QFile::exists(hidden));
        QVERIFY(QFile::exists(fresh)); // of this day: whoever wrote it may still be there
        QVERIFY(QFile::exists(log) && QFile::exists(below) && QFile::exists(target));
#ifndef Q_OS_WIN
        QVERIFY(QFileInfo(folder.filePath("link")).isSymLink());
#endif
    }
    void ofAFileDamagedAgainAndAgainThreeCopiesStay()
    {
        QTemporaryDir directory;
        const QDir folder(directory.path());
        const auto name = [&](int number) { return folder.filePath(QStringLiteral("boot.json.corrupt.%1").arg(number, 6, 10, QLatin1Char('0'))); };
        write(folder.filePath("boot.json"), "{}");
        write(folder.filePath("state.json.corrupt.000000"), "of another file");
        for (int copy = 6; copy >= 1; --copy) { // the names say nothing about the order
            write(name(copy), QByteArray::number(copy));
            QTest::qSleep(20);
        }
#ifndef Q_OS_WIN
        // Nor does the day the damaged file was written: the last one set
        // aside may be the one that was written longest ago.
        age(name(1), 400);
        QVERIFY(QFile::link(name(1), folder.filePath("boot.json.corrupt.link")));
#endif
        Disk::keepNewest(folder.filePath("boot.json.corrupt."), Disk::damagedCopies);
        QStringList kept = folder.entryList({"*.corrupt.*"}, QDir::Files | QDir::NoSymLinks);
        QCOMPARE(kept, (QStringList{"boot.json.corrupt.000001", "boot.json.corrupt.000002", "boot.json.corrupt.000003", "state.json.corrupt.000000"}));
        QCOMPARE(read(folder.filePath("boot.json")), QByteArray("{}"));
    }
    void aFolderLeftByTheWindowOfTheOfficeGoesWithItsFile()
    {
        QTemporaryDir directory, elsewhere;
        const QDir temporary(directory.path());
        const auto folder = [&](const char* name) { return temporary.filePath(Disk::handoverPrefix() + QLatin1String(name)); };
        for (const auto name : {"old", "fresh", "more", "empty"}) QVERIFY(QDir().mkdir(folder(name)));
        for (const auto name : {"old", "fresh", "more"}) write(folder(name) + "/office.json", "{}");
        write(folder("more") + "/something else", "text");
        QVERIFY(temporary.mkdir("another-program-old"));
        write(temporary.filePath("another-program-old/office.json"), "{}");
        write(elsewhere.filePath("office.json"), "{}");
        for (const auto& path : {folder("old"), folder("more"), temporary.filePath("another-program-old"), elsewhere.path()}) age(path + "/office.json", 3);
#ifndef Q_OS_WIN
        QVERIFY(QFile::link(elsewhere.path(), folder("link")));
        age(folder("link"), 3);
        age(folder("fresh"), 3); // the day of the file counts, not that of the folder
        QVERIFY(QDir().mkdir(folder("empty-old")));
        age(folder("empty-old"), 3);
#endif
        Disk::removeOldHandovers(directory.path());
        QVERIFY(!QFileInfo::exists(folder("old")) && !QFileInfo::exists(folder("empty-old")));
        QVERIFY(QFile::exists(folder("fresh") + "/office.json")); // a window may be waiting for the administrator
        QVERIFY(QFileInfo(folder("empty")).isDir());              // or is about to write its file
        QVERIFY(QFile::exists(folder("more") + "/something else") && !QFile::exists(folder("more") + "/office.json"));
        QVERIFY(QFile::exists(temporary.filePath("another-program-old/office.json")));
        QVERIFY(QFile::exists(elsewhere.filePath("office.json")));
    }
    void theLogOfTheWindowKeepsThreeFiles()
    {
        QTemporaryDir directory;
        const QDir folder(directory.path());
        const auto name = QCoreApplication::applicationName();
        constexpr qint64 most = 20000;
        // Left by a version that kept more of them.
        write(folder.filePath(name + ".7.log"), "old\n");
        write(folder.filePath("of another program.7.log"), "old\n");
        {
            FileLogger log(nullptr, directory.path(), most, 2);
            QVERIFY(log.available());
            const QString text(90, 'x');
            for (int line = 0; line < 3000; ++line) {
                Logger::instance().addMessage(QString::number(line) + ' ' + text);
                if (line % 100) continue;
                qint64 all = 0;
                for (const auto& file : folder.entryInfoList({name + "*.log"}, QDir::Files)) all += file.size();
                QVERIFY2(all <= 3 * most, qPrintable(QString::number(all)));
            }
        }
        QCOMPARE(folder.entryList({name + "*.log"}, QDir::Files), (QStringList{name + ".1.log", name + ".2.log", name + ".log"}));
        for (const auto& file : folder.entryInfoList({name + "*.log"}, QDir::Files)) QVERIFY2(file.size() <= most, qPrintable(file.fileName()));
        QVERIFY(QFile::exists(folder.filePath("of another program.7.log")));
        // The newest lines, and the files in the order FileLogger::newestFiles() names.
        const auto files = FileLogger::newestFiles(directory.path());
        QCOMPARE(files, (QStringList{folder.filePath(name + ".1.log"), folder.filePath(name + ".log")}));
        QVERIFY(read(files.at(1)).contains("| 2999 xxx") && read(files.at(0)).contains(" xxx") && !read(files.at(0)).contains("| 2999 xxx"));
        // What the program is built with, and what the documents say.
        QCOMPARE(Disk::scriptLog, qint64(1024 * 1024)); QCOMPARE(Disk::bootLog, qint64(256 * 1024)); QCOMPARE(Disk::vpncLog, qint64(256 * 1024));
        QCOMPARE(Disk::damagedCopies, 3);
    }
};

QTEST_GUILESS_MAIN(DiskLimitsTest)
#include "DiskLimitsTest.moc"
