// SPDX-License-Identifier: GPL-2.0-or-later
#include "ServiceLog.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>
#include <QTest>

#include <thread>
#include <vector>

#ifndef Q_OS_WIN
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

class ServiceLogTest : public QObject {
    Q_OBJECT

    static void write(const QString& path, const QByteArray& text)
    {
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write(text);
    }
    static QByteArray read(const QString& path)
    {
        QFile file(path);
        return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
    }
#ifndef Q_OS_WIN
    static void line(const std::atomic<int>& file, int number)
    {
        const auto text = QByteArray::number(number) + " something happened\n";
        QCOMPARE(::write(file.load(), text.constData(), size_t(text.size())), ssize_t(text.size()));
        ServiceLog::written();
    }
#endif

private slots:
    void onlyWhatIsOldGoes()
    {
        QTemporaryDir directory;
        const auto age = [](const QString& path, int days) {
            QFile file(path);
            QVERIFY(file.open(QIODevice::ReadWrite));
            QVERIFY(file.setFileTime(QDateTime::currentDateTime().addDays(-days), QFileDevice::FileModificationTime));
        };
        const auto log = directory.filePath("service.log.previous");
        write(log, "text\n");
        age(log, 29);
        ServiceLog::removeOld(log);
        QVERIFY(QFile::exists(log));
        age(log, 32);
        ServiceLog::removeOld(log);
        QVERIFY(!QFile::exists(log));
#ifndef Q_OS_WIN
        const auto other = directory.filePath("other"), link = directory.filePath("link");
        write(other, "text\n");
        age(other, 90);
        QVERIFY(QFile::link(other, link));
        ServiceLog::removeOld(link);
        QVERIFY(QFile::exists(other) && QFileInfo(link).isSymLink());
#endif
    }
#ifndef Q_OS_WIN // there it is the stderr of this program; see tests/windows_smoke.py
    void aLogNeverGrowsBeyondTwoFiles()
    {
        QTemporaryDir directory;
        const auto log = directory.filePath("service.log");
        std::atomic<int> file = ::open(QFile::encodeName(log).constData(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        QVERIFY(file >= 0);
        std::atomic<int> refused { 0 };
        constexpr qint64 most = 20000;
        ServiceLog::follow(log, &file, most);
        std::vector<std::thread> threads;
        for (int thread = 0; thread < 4; ++thread) threads.emplace_back([&file, &refused, thread] {
            for (int line = 0; line < 5000; ++line) {
                const auto text = QByteArray::number(thread) + ':' + QByteArray::number(line) + " something happened\n";
                if (::write(file.load(), text.constData(), size_t(text.size())) != text.size()) ++refused;
                ServiceLog::written();
            }
        });
        for (auto& thread : threads) thread.join();
        ServiceLog::follow({}, nullptr);
        ::close(file);
        QCOMPARE(refused.load(), 0); // not one line is lost while the file is exchanged
        const auto before = ServiceLog::previous(log);
        QCOMPARE(QDir(directory.path()).entryList(QDir::Files), (QStringList{"service.log", "service.log.previous"}));
        QVERIFY2(QFileInfo(log).size() <= 2 * most, qPrintable(QString::number(QFileInfo(log).size())));
        QVERIFY(QFileInfo(before).size() > most && QFileInfo(before).size() <= 2 * most);
        // The latest lines, whole ones, and every one of them.
        const auto lines = (read(before) + read(log)).split('\n');
        int last[4] = {-1, -1, -1, -1};
        for (const auto& line : lines) {
            if (line.isEmpty()) continue;
            QVERIFY2(line.endsWith(" something happened"), line.constData());
            const int thread = line.left(1).toInt(), number = line.mid(2, line.indexOf(' ') - 2).toInt();
            // Two writes may change places while the file is exchanged.
            QVERIFY2(last[thread] < 0 || qAbs(number - last[thread]) <= 2, line.constData());
            last[thread] = std::max(last[thread], number);
        }
        for (const auto number : last) QVERIFY2(number == -1 || number == 4999, qPrintable(QString::number(number)));
        QVERIFY(QFileInfo(log).permission(QFileDevice::ReadOther) && !QFileInfo(log).permission(QFileDevice::WriteOther));
    }
    void aTerminalOrAnotherFileIsLeftAlone()
    {
        QTemporaryDir directory;
        const auto log = directory.filePath("service.log"), other = directory.filePath("other.log");
        write(log, QByteArray(5000, 'x'));
        std::atomic<int> file = ::open(QFile::encodeName(other).constData(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        ServiceLog::follow(log, &file, 1000);
        QCOMPARE(QFileInfo(log).size(), 5000);
        QVERIFY(!QFile::exists(ServiceLog::previous(log)));
        ServiceLog::follow({}, nullptr);
        ::close(file);
    }
    void aLogThatWasDeletedIsBegunAnew()
    {
        QTemporaryDir directory;
        const auto log = directory.filePath("service.log");
        std::atomic<int> file = ::open(QFile::encodeName(log).constData(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        QVERIFY(file >= 0);
        const int deleted = ::dup(file); // to see what nobody can read by its name any more
        ServiceLog::follow(log, &file, 20000);
        for (int number = 0; number < 100; ++number) line(file, number);
        QVERIFY(QFile::remove(log));
        for (int number = 100; number < 300; ++number) line(file, number);
        ServiceLog::follow({}, nullptr);
        ::close(file);
        struct stat info {};
        QCOMPARE(::fstat(deleted, &info), 0);
        QCOMPARE(qint64(info.st_size), 0); // and it takes no room
        ::close(deleted);
        const auto text = read(log);
        QVERIFY2(text.endsWith("\n298 something happened\n299 something happened\n"), text.right(60).constData());
        QVERIFY(!QFile::exists(ServiceLog::previous(log)));
        QVERIFY(QFileInfo(log).permission(QFileDevice::ReadOther) && !QFileInfo(log).permission(QFileDevice::WriteOther));
    }
    void aNameInTheWayDoesNotLetTheLogGrowForEver()
    {
        QTemporaryDir directory;
        const auto log = directory.filePath("service.log"), before = ServiceLog::previous(log);
        QVERIFY(QDir().mkpath(before + "/something")); // no file gets the name of a folder
        std::atomic<int> file = ::open(QFile::encodeName(log).constData(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        QVERIFY(file >= 0);
        constexpr qint64 most = 5000;
        ServiceLog::follow(log, &file, most);
        qint64 largest = 0;
        for (int number = 0; number < 20000; ++number) {
            line(file, number);
            largest = qMax(largest, QFileInfo(log).size());
        }
        QVERIFY2(largest > 2 * most && largest <= ServiceLog::utmost * most + 64 * 30, qPrintable(QString::number(largest)));
        QVERIFY(read(log).endsWith("\n19999 something happened\n") && !read(log).contains('\0'));
        QVERIFY(QFileInfo(before).isDir());
        // With the name free again it is as ever.
        QVERIFY(QDir(before).removeRecursively());
        for (int number = 20000; number < 21000; ++number) line(file, number);
        ServiceLog::follow({}, nullptr);
        ::close(file);
        QCOMPARE(QDir(directory.path()).entryList(QDir::AllEntries | QDir::NoDotAndDotDot), (QStringList{"service.log", "service.log.previous"}));
        QVERIFY(QFileInfo(before).isFile() && QFileInfo(log).size() <= 2 * most);
        QVERIFY((read(before) + read(log)).endsWith("\n20999 something happened\n"));
    }
#endif
    void whereNoNewFileCanBeBegunTheOldOneIsOnceItIsEightTimesAsLong()
    {
        // On Windows somebody who reads the log keeps it from getting a new name.
        QVERIFY(!ServiceLog::beginsAnew(8 * ServiceLog::limit, ServiceLog::limit));
        QVERIFY(ServiceLog::beginsAnew(8 * ServiceLog::limit + 1, ServiceLog::limit));
    }
};

QTEST_GUILESS_MAIN(ServiceLogTest)
#include "ServiceLogTest.moc"
