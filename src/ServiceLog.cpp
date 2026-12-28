// SPDX-License-Identifier: GPL-2.0-or-later
#include "ServiceLog.h"

#include <QDateTime>
#include <QFile>
#include <QFileInfo>

#include <cstdio>
#include <mutex>

#ifdef Q_OS_WIN
#include <QDir>
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ServiceLog {
namespace {

std::mutex mutex; // guards the five below
QString followed;
std::atomic<int>* behind = nullptr;
[[maybe_unused]] int retired = -1; // the file before, for whoever still writes a line into it
qint64 longest = limit;
QDate looked;
std::atomic<int> lines { 0 };

bool regular(const QString& path)
{
    const QFileInfo info(path);
    return info.exists() && info.isFile() && !info.isSymLink();
}

#ifdef Q_OS_WIN
// The line of another thread that falls into this moment is lost: an open
// file cannot be renamed.
void exchange(const QString& path, qint64 size)
{
    const auto before = previous(path);
    const bool anew = beginsAnew(size, longest);
    const bool inTheWay = QFileInfo::exists(before) && !regular(before);
    if (inTheWay && !anew) return;
    if (!std::freopen("NUL", "a", stderr)) return;
    if (!inTheWay) QFile::remove(before);
    // Somebody may have it open: then it goes on, and grows until the next
    // time, or until it is begun anew where it is.
    const bool moved = !inTheWay && QFile::rename(path, before);
    if (_wfreopen(QDir::toNativeSeparators(path).toStdWString().c_str(), !moved && anew ? L"w" : L"a", stderr)) {
        SetHandleInformation(reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stderr))), HANDLE_FLAG_INHERIT, 0);
        std::setvbuf(stderr, nullptr, _IONBF, 0);
    }
}
#else
bool same(const struct stat& one, const struct stat& other) { return one.st_dev == other.st_dev && one.st_ino == other.st_ino; }
void empty(int file) { if (::ftruncate(file, 0) == 0) ::lseek(file, 0, SEEK_SET); }

// The line of another thread that falls into this moment goes to the old file.
void exchange(const QString& path)
{
    const auto now = QFile::encodeName(path), before = QFile::encodeName(previous(path));
    struct stat named {}, written {}, older {};
    if (::fstat(behind->load(), &written) != 0 || !S_ISREG(written.st_mode)) return; // started by hand it is a terminal
    bool deleted = false;
    if (::lstat(now.constData(), &named) == 0) {
        // Only the file that is really written.
        if (!same(named, written) || written.st_size <= longest) return;
        if (::rename(now.constData(), before.constData()) != 0) {
            // A name in the way must not let it grow for ever.
            if (beginsAnew(written.st_size, longest)) empty(behind->load());
            return;
        }
    } else {
        // Deleted under the service: nobody can read what is written now, and
        // it takes room all the same. Or it has the name of the one before,
        // because no new one could be made then.
        deleted = written.st_nlink == 0;
        if (!deleted && (::lstat(before.constData(), &older) != 0 || !same(older, written))) return;
    }
    const int file = ::open(now.constData(), O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC, 0644);
    if (file < 0) { // the old one goes on under its new name
        if (beginsAnew(written.st_size, longest)) empty(behind->load());
        return;
    }
    if (retired >= 0) ::close(retired);
    retired = behind->exchange(file);
    if (deleted) empty(retired);
}
#endif

} // namespace

QString previous(const QString& path) { return path + QStringLiteral(".previous"); }

void removeOld(const QString& path, int days)
{
    const QFileInfo info(path);
    if (regular(path) && info.lastModified().daysTo(QDateTime::currentDateTime()) > days) QFile::remove(path);
}

void follow(const QString& path, std::atomic<int>* file, qint64 most)
{
    {
        const std::lock_guard lock(mutex);
#ifndef Q_OS_WIN
        if (!file && retired >= 0) { ::close(retired); retired = -1; }
#endif
        followed = path;
        behind = file;
        longest = most;
        looked = {};
    }
    trim();
}

void trim()
{
    const std::lock_guard lock(mutex);
    if (followed.isEmpty()) return;
#ifdef Q_OS_WIN
    if (!regular(followed)) return;
    if (const auto size = QFileInfo(followed).size(); size > longest) exchange(followed, size);
#else
    if (!behind) return;
    exchange(followed);
#endif
    if (const auto today = QDate::currentDate(); looked != today) {
        looked = today;
        removeOld(previous(followed));
    }
}

void written()
{
    if (lines.fetch_add(1) % 64 == 63) trim();
}

void undisturbed(const std::function<void()>& read)
{
    const std::lock_guard lock(mutex);
    read();
}

} // namespace ServiceLog
