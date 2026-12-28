// SPDX-License-Identifier: GPL-2.0-or-later
// What the service writes down for itself, in its own directory. Read only
// when nobody but the service or an administrator could have changed it.
#pragma once

#include <QFile>
#include <QSaveFile>
#include <QString>

#include <optional>

#ifdef Q_OS_WIN
#include "WindowsSystemService.h"
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ServiceFile {

inline std::optional<QByteArray> read(const QString& path, qint64 limit)
{
#ifdef Q_OS_WIN
    if (!QFile::exists(path) || !WindowsSystemService::trustedFile(path)) return {};
#else
    struct stat info{};
    if (::lstat(QFile::encodeName(path).constData(), &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_uid != ::geteuid() || (info.st_mode & 0022)) return {};
#endif
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > limit) return {};
    return file.readAll();
}

inline bool write(const QString& path, const QByteArray& contents)
{
    // The directory belongs to the service, and on Windows so do new files in it.
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) return false;
    file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    return file.write(contents) == contents.size() && file.commit();
}

} // namespace ServiceFile
