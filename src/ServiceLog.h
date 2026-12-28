// SPDX-License-Identifier: GPL-2.0-or-later
// The log of the service is its stderr, written into a file by whoever starts
// it (launchd, or the service itself on Windows). It runs for months, so the
// file is changed for a new one while it runs: at most two of them, each a
// little over the limit, and the one before is deleted when it is old.
// Where it cannot get a new name, because somebody holds it or a name is in
// the way, it is begun anew in place once it is "utmost" times the limit.
#pragma once

#include <QString>

#include <atomic>
#include <functional>

namespace ServiceLog {

constexpr qint64 limit = 1024 * 1024;
constexpr int keptDays = 30;
constexpr int utmost = 8;
constexpr bool beginsAnew(qint64 size, qint64 most) { return size > utmost * most; }

QString previous(const QString& path); // the file before it

// From now on "path" is the file behind the descriptor in "file" (macOS) or
// behind stderr (Windows, where "file" is not looked at). An empty path ends it.
// The descriptor is another number after a change, so whoever writes takes it
// from "file" for every line. dup2() onto the old number would not do: on macOS
// a write() of another thread fails with EBADF while that goes on.
// After a line written() looks at the size now and then.
void follow(const QString& path, std::atomic<int>* file, qint64 most = limit);
void written();
void trim(); // looks at once
// No file is changed for a new one while "read" runs: whoever reads the two of
// them gets one text without a gap. "read" must not write a line itself.
void undisturbed(const std::function<void()>& read);
void removeOld(const QString& path, int days = keptDays);

} // namespace ServiceLog
