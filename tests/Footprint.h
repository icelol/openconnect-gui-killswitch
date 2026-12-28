// SPDX-License-Identifier: GPL-2.0-or-later
// What a test that looks for growth measures: the memory of this process and
// the time it has worked.
#pragma once

#include <QtGlobal>

#ifdef Q_OS_WIN
#include <windows.h>
#include <psapi.h> // link psapi
#else
#include <mach/mach.h>
#include <time.h>
#endif

// What the system counts as the memory of this process, in KB.
inline qint64 footprint()
{
#ifdef Q_OS_WIN
    PROCESS_MEMORY_COUNTERS_EX info{};
    info.cb = sizeof(info);
    GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&info), sizeof(info));
    return qint64(info.PrivateUsage / 1024);
#else
    task_vm_info_data_t info{};
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    task_info(mach_task_self(), TASK_VM_INFO, reinterpret_cast<task_info_t>(&info), &count);
    return qint64(info.phys_footprint / 1024);
#endif
}

// Not the time that went by: what other programs do does not count.
inline double workedMs()
{
#ifdef Q_OS_WIN
    FILETIME begun, ended, kernel, user;
    GetProcessTimes(GetCurrentProcess(), &begun, &ended, &kernel, &user);
    const auto value = [](const FILETIME& time) { return double(quint64(time.dwHighDateTime) << 32 | time.dwLowDateTime) / 1e4; };
    return value(kernel) + value(user);
#else
    timespec time{};
    ::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &time);
    return double(time.tv_sec) * 1e3 + double(time.tv_nsec) / 1e6;
#endif
}
