// SPDX-License-Identifier: GPL-2.0-or-later
// Nothing this program writes grows without end. The limits that had no home
// of their own are here: the files launchd opens for the service and for the
// early start, the log of the network script on Windows, copies of damaged
// files, and what a run that was cut off has left behind. Every file with its
// limit is in docs/disk-usage.md.
#pragma once

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QString>
#include <QTimer>

#include <algorithm>

#ifndef Q_OS_WIN
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace Disk {

constexpr qint64 scriptLog = 1024 * 1024; // what the network script prints (macOS)
constexpr qint64 bootLog = 256 * 1024;    // each of the two of the early start (macOS)
constexpr qint64 vpncLog = 256 * 1024;    // the log of the network script (Windows)
constexpr int damagedCopies = 3;          // of one file
constexpr int leftoverDays = 1;

// As in the property lists of the service and of the early start.
inline QString scriptLogFile() { return QStringLiteral("/var/log/openconnect-network-service.log"); }
inline QString bootLogFile() { return QStringLiteral("/var/log/openconnect-killswitch-boot.log"); }
inline QString bootErrorFile() { return QStringLiteral("/var/log/openconnect-killswitch-boot-error.log"); }

inline bool olderThan(const QFileInfo& file, int days)
{
    return file.lastModified().secsTo(QDateTime::currentDateTime()) >= qint64(days) * 86400;
}

// The whole lines in the last "most" bytes.
inline QByteArray lastLines(QFile& file, qint64 most)
{
    if (file.size() > most && !file.seek(file.size() - most)) return {};
    auto end = file.read(most);
    if (file.size() > most) end.remove(0, end.indexOf('\n') + 1);
    return end;
}

#ifndef Q_OS_WIN
inline bool longer(int file, qint64 most)
{
    struct stat info {};
    return ::fstat(file, &info) == 0 && S_ISREG(info.st_mode) && info.st_size > most;
}

// launchd opens a log before the program runs, and nobody can give the program
// another one while it does. So a file that is longer than "most" keeps the
// half of that with its last lines, in place. Only for whoever writes it alone.
inline bool keepEnd(int file, const QString& path, qint64 most)
{
    struct stat written {}, named {};
    if (::fstat(file, &written) != 0 || !S_ISREG(written.st_mode) || written.st_size <= most) return false;
    // Deleted while it is written: nobody reads it any more, and it takes room all the same.
    if (written.st_nlink == 0) return ::ftruncate(file, 0) == 0 && ::lseek(file, 0, SEEK_END) == 0;
    // Only the file of that name: a terminal, a pipe or a file somebody chose is left alone.
    const int whole = ::open(QFile::encodeName(path).constData(), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (whole < 0) return false;
    bool done = false;
    if (::fstat(whole, &named) == 0 && named.st_dev == written.st_dev && named.st_ino == written.st_ino) {
        QByteArray end(qsizetype(most / 2), Qt::Uninitialized);
        const auto size = ::pread(whole, end.data(), size_t(end.size()), named.st_size - end.size());
        end.truncate(qMax<qsizetype>(0, qsizetype(size)));
        end.remove(0, end.indexOf('\n') + 1);
        // The lines go to the beginning first and the rest away after that: at
        // no moment is the file without them.
        done = ::pwrite(whole, end.constData(), size_t(end.size()), 0) == ssize_t(end.size()) && ::ftruncate(whole, end.size()) == 0;
        // Not everybody opens a log for writing at its end.
        if (done) ::lseek(file, 0, SEEK_END);
    }
    ::close(whole);
    return done;
}
#endif

// The same for a file that nobody has open between two writes: the network
// script of Windows adds to its log and closes it. A new file takes its place.
inline bool keepEndOf(const QString& path, qint64 most)
{
    const QFileInfo info(path);
    if (info.isSymLink() || !info.isFile() || info.size() <= most) return false;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return false;
    const auto end = lastLines(file, most / 2);
    file.close();
    QSaveFile fresh(path);
    return fresh.open(QIODevice::WriteOnly) && fresh.write(end) == end.size() && fresh.commit();
}

// Of the files whose names begin like this the "count" that were set aside
// last stay. A copy keeps the day its file was written, which says nothing
// about that; the day its name or rights changed does.
inline void keepNewest(const QString& beginning, int count)
{
    const QFileInfo first(beginning);
    auto files = first.dir().entryInfoList({first.fileName() + QLatin1Char('*')}, QDir::Files | QDir::Hidden | QDir::NoSymLinks);
    std::stable_sort(files.begin(), files.end(), [](const QFileInfo& one, const QFileInfo& other) { return one.metadataChangeTime() > other.metadataChangeTime(); });
    for (qsizetype index = count; index < files.size(); ++index) QFile::remove(files.at(index).filePath());
}

// Plain files of this folder that nobody has touched for "days", except those
// named. Nothing below the folder, and no link is followed.
inline void removeOld(const QString& folder, const QStringList& names, int days, const QStringList& except = {})
{
    for (const auto& file : QDir(folder).entryInfoList(names, QDir::Files | QDir::Hidden | QDir::NoSymLinks))
        if (!except.contains(file.fileName(), Qt::CaseInsensitive) && olderThan(file, days)) QFile::remove(file.filePath());
}

// The temporary folder of the service on Windows belongs to the service alone.
// At its start nothing in there is in use, and what an earlier run has left
// goes. Not later: a connection may need for days what it has put there.
inline void tidyServiceTemporary(const QString& folder, bool atStart)
{
    keepEndOf(QDir(folder).filePath(QStringLiteral("vpnc.log")), vpncLog);
    if (atStart) removeOld(folder, {}, leftoverDays, {QStringLiteral("vpnc.log")});
}

// The script writes at every connection and at every one that comes back,
// for as long as the service runs: looked at now and once an hour.
inline void keepServiceTemporaryTidy(QObject* owner, const QString& folder)
{
    tidyServiceTemporary(folder, true);
    auto timer = new QTimer(owner);
    QObject::connect(timer, &QTimer::timeout, owner, [folder] { tidyServiceTemporary(folder, false); });
    timer->start(60 * 60 * 1000);
}

// The window of the office network hands its file to the administrator in a
// folder of its own (OfficeNetworkDialog.cpp) and takes it away afterwards.
// A window that was ended in between has left one: only that file in it.
inline QString handoverPrefix() { return QStringLiteral("openconnect-office-"); }
inline void removeOldHandovers(const QString& temporary, int days = leftoverDays)
{
    for (const auto& folder : QDir(temporary).entryInfoList({handoverPrefix() + QLatin1Char('*')}, QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks)) {
        const QFileInfo file(QDir(folder.filePath()).filePath(QStringLiteral("office.json")));
        // By the day of the file: another window may be waiting for the administrator.
        if (folder.isJunction() || !olderThan(file.exists() ? file : folder, days)) continue;
        QFile::remove(file.filePath());
        QDir().rmdir(folder.filePath()); // not when anything else is in it
    }
}

} // namespace Disk
