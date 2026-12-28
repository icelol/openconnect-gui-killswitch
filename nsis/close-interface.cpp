// SPDX-License-Identifier: GPL-2.0-or-later
//
// close-interface.exe: used by the installer and the uninstaller only.
//
//   close-interface.exe "<folder>\openconnect-gui.exe"
//       Ends every running interface of exactly that program, in every session
//       and account: asks it to leave (a version that knows the request exits
//       by itself, with no question and no change to the block), waits a
//       bounded time, then ends what is still running. The service is never
//       touched, nor a program of the same name installed somewhere else.
//       Exit code: 0 nothing was running; 10 closed, one of them on this
//       desktop; 11 closed, all of them on other desktops; 1 an interface could
//       not be ended or its state could not be verified (nothing else changed).
//
//   close-interface.exe --start "<folder>\openconnect-gui.exe" [--tray]
//       Starts the interface for the user of this desktop, without the
//       installer's administrator rights. Exit code: 0 started, 1 not started.
//
//   close-interface.exe --forget-user
//       Runs "--forget" for the user of this desktop and waits for it. Exit
//       code: 0 done, 1 not done (nobody is at a desktop here, or it failed).
//   close-interface.exe --forget
//       Deletes what the interface keeps for the account it runs under: the
//       servers and settings, the remembered VPN passwords, the log.
//
// A separate program without the Qt runtime on purpose: an update has to close
// the interface of the version installed now, which may be older than this
// command, so the installer brings its own copy and runs it first.
// It only ever acts on the openconnect-gui.exe that lies next to it.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
// clang-format off
#include <windows.h>
#include <winsvc.h>
#include <tlhelp32.h>
#include <wincred.h>
#include <shlobj.h>
#include <shellapi.h>
// clang-format on

#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "WindowsInterfaceQuit.h"

namespace {

constexpr wchar_t serviceName[] = L"OpenConnectKillSwitch";
constexpr wchar_t interfaceFile[] = L"openconnect-gui.exe";
constexpr DWORD askMs = 10000; // an interface that was asked may take this long to leave
constexpr DWORD endMs = 5000;  // Windows may take this long to end one

struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    explicit Handle(HANDLE handle)
        : value(handle)
    {
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept
        : value(other.value)
    {
        other.value = nullptr;
    }
    ~Handle()
    {
        if (valid())
            CloseHandle(value);
    }
    bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
};

struct Interface {
    DWORD pid = 0;
    DWORD session = 0;
    Handle process;
    bool asked = false;
    bool left = false;
};

// Plain ASCII on purpose: the installer writes this line to its log.
int fail(const char* text)
{
    std::printf("interface: %s (Windows error %lu)\n", text, static_cast<unsigned long>(GetLastError()));
    std::fflush(stdout);
    return 1;
}

std::wstring normalized(std::wstring path)
{
    if (path.compare(0, 4, L"\\\\?\\") == 0)
        path.erase(0, 4);
    std::vector<wchar_t> buffer(32768);
    DWORD length = GetFullPathNameW(path.c_str(), static_cast<DWORD>(buffer.size()), buffer.data(), nullptr);
    if (length && length < buffer.size())
        path.assign(buffer.data(), length);
    length = GetLongPathNameW(path.c_str(), buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length && length < buffer.size())
        path.assign(buffer.data(), length);
    return path;
}

bool same(const std::wstring& left, const std::wstring& right)
{
    return CompareStringOrdinal(left.c_str(), static_cast<int>(left.size()), right.c_str(),
               static_cast<int>(right.size()), TRUE)
        == CSTR_EQUAL;
}

std::wstring folderOf(const std::wstring& path)
{
    const auto slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

std::wstring fileOf(const std::wstring& path)
{
    const auto slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

// The only program this helper acts on: openconnect-gui.exe in its own folder.
bool installedInterface(const std::wstring& program)
{
    std::vector<wchar_t> buffer(32768);
    const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (!length || length >= buffer.size())
        return false;
    const auto own = normalized(std::wstring(buffer.data(), length));
    return same(fileOf(program), interfaceFile) && same(folderOf(program), folderOf(own));
}

// False when the state of the service cannot be read: then nothing is ended.
bool servicePid(DWORD& pid)
{
    pid = 0;
    const SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        return false;
    bool known = false;
    if (const SC_HANDLE service = OpenServiceW(manager, serviceName, SERVICE_QUERY_STATUS)) {
        SERVICE_STATUS_PROCESS state{};
        DWORD bytes = 0;
        known = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&state),
            sizeof(state), &bytes);
        if (known)
            pid = state.dwProcessId;
        CloseServiceHandle(service);
    } else
        known = GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
    CloseServiceHandle(manager);
    return known;
}

// The service is the same program started by the Service Control Manager in
// session 0. It is never ended here, even if its process number has just changed.
bool startedByServiceManager(const PROCESSENTRY32W& process, const std::vector<PROCESSENTRY32W>& all)
{
    DWORD session = 0;
    if (!ProcessIdToSessionId(process.th32ProcessID, &session) || session != 0)
        return false;
    for (const auto& parent : all)
        if (parent.th32ProcessID == process.th32ParentProcessID)
            return lstrcmpiW(parent.szExeFile, L"services.exe") == 0;
    return false;
}

// Lets an administrator end the interface of another account of this computer.
void enableDebugPrivilege()
{
    Handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token.value))
        return;
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &privileges.Privileges[0].Luid))
        AdjustTokenPrivileges(token.value, FALSE, &privileges, 0, nullptr, nullptr);
}

bool imagePath(HANDLE process, std::wstring& path)
{
    std::vector<wchar_t> buffer(32768);
    DWORD length = static_cast<DWORD>(buffer.size());
    if (!QueryFullProcessImageNameW(process, 0, buffer.data(), &length))
        return false;
    path.assign(buffer.data(), length);
    return true;
}

bool exited(HANDLE process)
{
    DWORD code = STILL_ACTIVE;
    return GetExitCodeProcess(process, &code) && code != STILL_ACTIVE;
}

bool gone(const Interface& item, DWORD milliseconds)
{
    return WaitForSingleObject(item.process.value, milliseconds) == WAIT_OBJECT_0;
}

// Finds the running interfaces of `program`. False: something of that name is
// running and it cannot be told whether it is ours, or it is ours and cannot
// be ended. Nothing has been changed in either case.
bool findInterfaces(const std::wstring& program, std::vector<Interface>& found)
{
    found.clear();
    DWORD service = 0;
    if (!servicePid(service))
        return false;
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot.valid())
        return false;
    std::vector<PROCESSENTRY32W> all;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snapshot.value, &entry))
        return false;
    do
        all.push_back(entry);
    while (Process32NextW(snapshot.value, &entry));

    for (const auto& process : all) {
        const DWORD pid = process.th32ProcessID;
        if (pid == GetCurrentProcessId() || pid == service || lstrcmpiW(process.szExeFile, interfaceFile) != 0
            || startedByServiceManager(process, all))
            continue;
        bool canEnd = true;
        Handle handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid));
        if (!handle.valid()) {
            if (GetLastError() == ERROR_INVALID_PARAMETER)
                continue; // it exited while the list was read
            // Perhaps a program of the same name from another folder, which is
            // none of our business: look at its path only.
            canEnd = false;
            handle.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (!handle.valid()) {
                if (GetLastError() == ERROR_INVALID_PARAMETER)
                    continue;
                return false;
            }
        }
        std::wstring path;
        if (!imagePath(handle.value, path)) {
            if (exited(handle.value))
                continue;
            return false;
        }
        if (!same(normalized(path), program))
            continue;
        if (!canEnd)
            return false;
        Interface item;
        item.pid = pid;
        if (!ProcessIdToSessionId(pid, &item.session))
            item.session = 0xffffffff;
        item.process.value = handle.value;
        handle.value = nullptr;
        found.push_back(std::move(item));
    }
    return true;
}

int closeInterfaces(const std::wstring& program)
{
    enableDebugPrivilege();
    DWORD here = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &here);
    int found = 0, onRequest = 0, ended = 0;
    bool onThisDesktop = false;
    // An interface can be started again while the others are being closed
    // (a login item, an impatient click): look again until none is left.
    for (int round = 0; round < 4; ++round) {
        std::vector<Interface> interfaces;
        if (!findInterfaces(program, interfaces))
            return fail("cannot verify or end a running interface; nothing was changed");
        if (interfaces.empty()) {
            if (found)
                Sleep(300); // Windows releases the files of an ended program a moment later
            std::printf("interface: found=%d left-on-request=%d ended=%d\n", found, onRequest, ended);
            std::fflush(stdout);
            return !found ? 0 : onThisDesktop ? 10 : 11;
        }
        if (round == 3)
            break;
        found += static_cast<int>(interfaces.size());
        for (auto& item : interfaces) {
            const std::wstring name = OCGUI_INTERFACE_QUIT_EVENT_PREFIX + std::to_wstring(item.pid);
            Handle event(OpenEventW(EVENT_MODIFY_STATE, FALSE, name.c_str()));
            item.asked = event.valid() && SetEvent(event.value);
        }
        const ULONGLONG deadline = GetTickCount64() + askMs;
        for (auto& item : interfaces) {
            if (!item.asked)
                continue; // an older version: it has nothing to be asked through
            const ULONGLONG now = GetTickCount64();
            item.left = gone(item, now < deadline ? static_cast<DWORD>(deadline - now) : 0);
        }
        for (auto& item : interfaces) {
            onThisDesktop = onThisDesktop || item.session == here;
            if (item.left) {
                ++onRequest;
                continue;
            }
            // The last look before ending a process: it must not be the service.
            DWORD service = 0;
            if (!servicePid(service) || service == item.pid)
                return fail("cannot verify a running interface; nothing was changed");
            // The answer of TerminateProcess is not the test (it also refuses
            // a process that is already on its way out): the process ending is.
            TerminateProcess(item.process.value, 1);
            if (!gone(item, endMs))
                return fail("a running interface could not be ended");
            ++ended;
        }
    }
    SetLastError(NO_ERROR);
    return fail("the interface keeps being started again");
}

// The process runs with the rights of the person at this desktop; nullptr and a
// message if there is none.
HANDLE runForDesktopUser(const std::wstring& program, const std::wstring& arguments)
{
    // The owner of the desktop shell is the person at this desktop; the
    // installer itself runs with administrator rights, possibly as someone else.
    const HWND shell = GetShellWindow();
    DWORD pid = 0;
    if (!shell || !GetWindowThreadProcessId(shell, &pid) || !pid) {
        SetLastError(NO_ERROR);
        fail("not started: there is no desktop shell in this session");
        return nullptr;
    }
    Handle process(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid));
    Handle token, primary;
    if (!process.valid() || !OpenProcessToken(process.value, TOKEN_DUPLICATE, &token.value)
        || !DuplicateTokenEx(token.value,
            TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
            nullptr, SecurityImpersonation, TokenPrimary, &primary.value)) {
        fail("not started: the desktop user's identity is not available");
        return nullptr;
    }
    std::wstring command = L"\"" + program + L"\"" + arguments;
    const std::wstring folder = folderOf(program);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION started{};
    if (!CreateProcessWithTokenW(primary.value, 0, program.c_str(), &command[0], 0, nullptr,
            folder.empty() ? nullptr : folder.c_str(), &startup, &started)) {
        fail("not started: Windows refused to start it for the desktop user");
        return nullptr;
    }
    CloseHandle(started.hThread);
    return started.hProcess;
}

// `quietly`: as the icon next to the clock, without a window, whatever the user
// has chosen for the sign-in.
int startForDesktopUser(const std::wstring& program, bool quietly)
{
    const Handle process(runForDesktopUser(program, quietly ? L" --tray" : L""));
    if (!process.valid())
        return 1;
    std::printf("interface: started for the desktop user\n");
    std::fflush(stdout);
    return 0;
}

int forgetForDesktopUser()
{
    wchar_t self[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, self, MAX_PATH))
        return fail("the user data were not deleted");
    const Handle process(runForDesktopUser(self, L" --forget"));
    DWORD result = 1;
    if (!process.valid() || WaitForSingleObject(process.value, 20000) != WAIT_OBJECT_0
        || !GetExitCodeProcess(process.value, &result) || result)
        return fail("the user data were not deleted");
    std::printf("interface: the data of the desktop user are deleted\n");
    std::fflush(stdout);
    return 0;
}

// The names are those of src/OcSettings.h, src/SecretStoreWin.cpp and
// src/FileLogger.cpp (tests/installer_scripts_test.py compares them).
int forget()
{
    bool done = true;
    DWORD count = 0;
    PCREDENTIALW* entries = nullptr;
    if (CredEnumerateW(L"OpenConnect-GUI-KillSwitch/vpn-password*", 0, &count, &entries)) {
        for (DWORD i = 0; i < count; ++i)
            done &= CredDeleteW(entries[i]->TargetName, entries[i]->Type, 0) != FALSE;
        CredFree(entries);
    } else if (GetLastError() != ERROR_NOT_FOUND) {
        done = false;
    }
    const LSTATUS settings = RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\OpenConnect-GUI Team\\OpenConnect-GUI-KillSwitch");
    done &= settings == ERROR_SUCCESS || settings == ERROR_FILE_NOT_FOUND;
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\OpenConnect-GUI Team"); // only if nothing else is in it
    PWSTR local = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local))) {
        // The list of files ends with two zeros.
        std::wstring folder = std::wstring(local) + L"\\OpenConnect-GUI Team\\OpenConnect VPN + Kill Switch";
        if (GetFileAttributesW(folder.c_str()) != INVALID_FILE_ATTRIBUTES) {
            folder.push_back(L'\0');
            SHFILEOPSTRUCTW files{};
            files.wFunc = FO_DELETE;
            files.pFrom = folder.c_str();
            files.fFlags = FOF_NO_UI;
            done &= SHFileOperationW(&files) == 0;
        }
    }
    CoTaskMemFree(local);
    return done ? 0 : 1;
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (argc == 2 && lstrcmpW(argv[1], L"--forget-user") == 0)
        return forgetForDesktopUser();
    if (argc == 2 && lstrcmpW(argv[1], L"--forget") == 0)
        return forget();
    const bool start = argc > 2 && lstrcmpW(argv[1], L"--start") == 0;
    const bool quietly = start && argc == 4 && lstrcmpW(argv[3], L"--tray") == 0;
    if (argc != (quietly ? 4 : start ? 3 : 2)) {
        std::printf("usage: close-interface.exe <path of the installed openconnect-gui.exe>\n"
                    "       close-interface.exe --start <path of the installed openconnect-gui.exe> [--tray]\n"
                    "       close-interface.exe --forget-user | --forget\n");
        return 2;
    }
    const auto program = normalized(argv[start ? 2 : 1]);
    if (!installedInterface(program)) {
        std::printf("interface: only the openconnect-gui.exe next to this program can be named\n");
        return 2;
    }
    return start ? startForDesktopUser(program, quietly) : closeInterfaces(program);
}
