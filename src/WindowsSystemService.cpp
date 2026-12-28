// SPDX-License-Identifier: GPL-2.0-or-later
#include "WindowsSystemService.h"
#include "ServiceLog.h"
#include "NetworkGuard.h"
#include "OfficePolicy.h"
#include "WindowsInterfaceQuit.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QSaveFile>
#include <QStandardPaths>
#include <QThread>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <atomic>
#include <cstdio>
#include <io.h>
// clang-format off
#include <windows.h>
#include <aclapi.h>
#include <ntsecapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <tlhelp32.h>
// clang-format on
#include <vector>

namespace {
constexpr wchar_t name[] = L"OpenConnectKillSwitch";
SERVICE_STATUS_HANDLE statusHandle = nullptr;
std::atomic<bool> stopRequested{ false };
std::function<int()> serviceLoop;
int serviceResult = 1;

struct Handle {
    HANDLE value = nullptr;
    ~Handle()
    {
        if (value && value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
    }
};
QString tokenSid(HANDLE token)
{
    DWORD length = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &length);
    std::vector<unsigned char> data(length);
    if (!length || !GetTokenInformation(token, TokenUser, data.data(), length, &length))
        return {};
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid, &text))
        return {};
    const auto result = QString::fromWCharArray(text);
    LocalFree(text);
    return result;
}
QString currentSid()
{
    Handle token;
    return OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value) ? tokenSid(token.value) : QString();
}
QString desktopSid()
{
    DWORD pid = 0;
    if (const auto shell = GetShellWindow())
        GetWindowThreadProcessId(shell, &pid);
    if (!pid)
        return currentSid();
    Handle process{ OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) }, token;
    return process.value && OpenProcessToken(process.value, TOKEN_QUERY, &token.value) ? tokenSid(token.value) : QString();
}
void report(DWORD state, DWORD error = NO_ERROR)
{
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwWin32ExitCode = error;
    status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWaitHint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING ? 30000 : 0;
    if (statusHandle)
        SetServiceStatus(statusHandle, &status);
}
DWORD WINAPI control(DWORD command, DWORD, void*, void*)
{
    if (command == SERVICE_CONTROL_STOP || command == SERVICE_CONTROL_SHUTDOWN) {
        stopRequested = true;
        report(SERVICE_STOP_PENDING);
    }
    return NO_ERROR;
}
void WINAPI serviceMain(DWORD, LPWSTR*)
{
    statusHandle = RegisterServiceCtrlHandlerExW(name, control, nullptr);
    if (!statusHandle)
        return;
    report(SERVICE_START_PENDING);
    report(SERVICE_RUNNING);
    serviceResult = serviceLoop();
    report(SERVICE_STOPPED, serviceResult ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR);
}
// The processes of the service belong to the system: an administrator has to
// claim the right to debug before one of them can be waited for or ended.
void claimDebugging()
{
    Handle token;
    TOKEN_PRIVILEGES wanted{};
    wanted.PrivilegeCount = 1;
    wanted.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token.value)
        && LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &wanted.Privileges[0].Luid))
        AdjustTokenPrivileges(token.value, FALSE, &wanted, 0, nullptr, nullptr);
}
// The process of the service, to wait for its end. Null when there is none.
HANDLE serviceProcess(SC_HANDLE service)
{
    SERVICE_STATUS_PROCESS state{};
    DWORD size = 0;
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&state), sizeof(state), &size) || !state.dwProcessId)
        return nullptr;
    claimDebugging();
    return OpenProcess(SYNCHRONIZE, FALSE, state.dwProcessId);
}
bool stopService(SC_HANDLE service)
{
    // "Stopped" is said by a process that still runs and still holds the files
    // of the program: an installer that writes them right away finds them in use.
    Handle process{ serviceProcess(service) };
    SERVICE_STATUS state{};
    ControlService(service, SERVICE_CONTROL_STOP, &state);
    for (int i = 0; i < 150; ++i) {
        if (!QueryServiceStatus(service, &state))
            return false;
        if (state.dwCurrentState == SERVICE_STOPPED) {
            if (process.value)
                WaitForSingleObject(process.value, 10000);
            return true;
        }
        QThread::msleep(100);
    }
    return false;
}
// The way out of a blocked network must not depend on a process that hangs.
bool endProcess(DWORD pid)
{
    claimDebugging();
    Handle process{ OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid) };
    return process.value && TerminateProcess(process.value, 1) && WaitForSingleObject(process.value, 3000) == WAIT_OBJECT_0;
}
// Stops the service even if it does not listen any more.
bool endService(SC_HANDLE service)
{
    if (stopService(service))
        return true;
    SERVICE_STATUS_PROCESS state{};
    const auto look = [&] {
        DWORD size = 0;
        return QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&state), sizeof(state), &size) != FALSE;
    };
    if (!look())
        return false;
    std::fprintf(stderr, "The service does not stop and is ended.\n");
    const DWORD stuck = state.dwProcessId;
    if (stuck && !endProcess(stuck))
        return false;
    // Windows starts it again, after a second as a rule (see install()). That
    // one is told to stop like any other, or it would load the block anew.
    for (int i = 0; i < 60 && look() && (!state.dwProcessId || state.dwProcessId == stuck || state.dwCurrentState == SERVICE_START_PENDING); ++i)
        QThread::msleep(100);
    return stopService(service);
}
QFileInfo ikev2Engine() { return QFileInfo(QCoreApplication::applicationDirPath() + "/ocgui-ikev2.exe"); }
// What speaks IKEv2 for the service (src/ikev2) ends by itself when the service
// is gone. One that hangs is ended.
void endIkev2()
{
    const auto engine = ikev2Engine();
    if (!engine.exists())
        return;
    const auto running = [&] {
        std::vector<DWORD> found;
        Handle all{ CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        PROCESSENTRY32W one{};
        one.dwSize = sizeof(one);
        if (all.value == INVALID_HANDLE_VALUE || !Process32FirstW(all.value, &one))
            return found;
        do {
            if (engine.fileName().compare(QString::fromWCharArray(one.szExeFile), Qt::CaseInsensitive))
                continue;
            Handle process{ OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, one.th32ProcessID) };
            std::vector<wchar_t> path(32768);
            DWORD length = DWORD(path.size());
            if (process.value && QueryFullProcessImageNameW(process.value, 0, path.data(), &length)
                && QFileInfo(QString::fromWCharArray(path.data(), int(length))) == engine)
                found.push_back(one.th32ProcessID);
        } while (Process32NextW(all.value, &one));
        return found;
    };
    for (int i = 0; i < 50 && !running().empty(); ++i)
        QThread::msleep(100);
    for (const auto pid : running())
        if (!endProcess(pid))
            std::fprintf(stderr, "ocgui-ikev2.exe (%lu) cannot be ended. Restart the computer.\n", pid);
}
// Nothing stays led into the tunnel of an engine that is gone or hangs.
void cleanUpAfterIkev2()
{
    const auto engine = ikev2Engine();
    if (!engine.exists())
        return;
    auto clean = new QProcess;
    clean->start(engine.absoluteFilePath(), { "--clean", "--left" });
    bool ended = clean->waitForFinished(5000);
    if (!ended) {
        clean->kill();
        ended = clean->waitForFinished(1000);
    }
    if (ended)
        delete clean; // otherwise its destructor would wait half a minute more
}
// The mode "block outside the office" would close the network again a moment
// after a recovery. This note holds it back for a day: OfficeMode reads it when
// the service starts.
bool suspendOfficeMode(QString& error)
{
    const QDir directory(WindowsSystemService::directory());
    if (!directory.exists("office-state.json") && !QFile::exists(Office::Policy::systemFile()))
        return true;
    QSaveFile note(directory.filePath("office-suspended"));
    const auto text = QByteArray::number(QDateTime::currentSecsSinceEpoch() + 24 * 60 * 60) + '\n';
    if (!note.open(QIODevice::WriteOnly) || note.write(text) != text.size() || !note.commit()) {
        error = note.errorString();
        return false;
    }
    return WindowsSystemService::protectFile(note.fileName(), error);
}
}

QString WindowsSystemService::directory()
{
    wchar_t path[MAX_PATH]{};
    if (FAILED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, SHGFP_TYPE_CURRENT, path)))
        return {};
    return QDir(QString::fromWCharArray(path)).filePath("OpenConnect-GUI-KillSwitch");
}

void WindowsSystemService::hardenLibrarySearch()
{
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    SetDllDirectoryW(L"");
}

bool WindowsSystemService::isSystem() { return currentSid() == "S-1-5-18"; }

bool WindowsSystemService::trustedFile(const QString& path)
{
    const auto native = QDir::toNativeSeparators(path).toStdWString();
    const auto attrs = GetFileAttributesW(native.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
        return false;
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const auto result = GetNamedSecurityInfoW(const_cast<wchar_t*>(native.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &acl, nullptr, &descriptor);
    if (result != ERROR_SUCCESS || !descriptor || !acl) {
        if (descriptor)
            LocalFree(descriptor);
        return false;
    }
    PSID system = nullptr, admins = nullptr;
    ConvertStringSidToSidW(L"S-1-5-18", &system);
    ConvertStringSidToSidW(L"S-1-5-32-544", &admins);
    bool safe = owner && system && admins && (EqualSid(owner, system) || EqualSid(owner, admins));
    for (DWORD i = 0; safe && i < acl->AceCount; ++i) {
        void* raw = nullptr;
        if (!GetAce(acl, i, &raw)) {
            safe = false;
            break;
        }
        const auto header = static_cast<ACE_HEADER*>(raw);
        if (header->AceFlags & INHERIT_ONLY_ACE)
            continue; // Does not grant access to this object itself.
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE)
            continue;
        const auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        const auto sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&ace->SidStart));
        const DWORD mutation = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES
            | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE;
        if ((ace->Mask & mutation) && !EqualSid(sid, system) && !EqualSid(sid, admins))
            safe = false;
    }
    if (system)
        LocalFree(system);
    if (admins)
        LocalFree(admins);
    LocalFree(descriptor);
    return safe;
}

bool WindowsSystemService::protectDirectory(QString& error)
{
    const auto path = QDir::toNativeSeparators(directory()).toStdWString();
    if (path.empty()) {
        error = "Cannot locate ProgramData";
        return false;
    }
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES && !trustedFile(QString::fromStdWString(path))) {
        error = "The service directory has unsafe ownership or permissions";
        return false;
    }
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            SDDL_REVISION_1, &sd, nullptr))
        return false;
    SECURITY_ATTRIBUTES attributes{ sizeof(attributes), sd, FALSE };
    const bool created = CreateDirectoryW(path.c_str(), &attributes) || GetLastError() == ERROR_ALREADY_EXISTS;
    LocalFree(sd);
    if (!created || !trustedFile(QString::fromStdWString(path))) {
        error = "Cannot create a protected service directory";
        return false;
    }
    return true;
}

bool WindowsSystemService::protectFile(const QString& path, QString& error)
{
    if (!trustedFile(QFileInfo(path).absolutePath())) {
        error = "Unsafe parent directory for service data";
        return false;
    }
    const auto native = QDir::toNativeSeparators(path).toStdWString();
    const auto attributes = GetFileAttributesW(native.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
        error = "Invalid service data file";
        return false;
    }
    // An elevated token can still use the individual account as default owner.
    // Persisted data must remain trusted after SCM switches to LocalSystem.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            SDDL_REVISION_1, &descriptor, nullptr))
        return false;
    PSID admins = nullptr;
    PACL acl = nullptr;
    BOOL defaulted = FALSE, present = FALSE;
    if (!GetSecurityDescriptorOwner(descriptor, &admins, &defaulted)
        || !GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) || !present || !acl) {
        LocalFree(descriptor);
        return false;
    }
    const auto result = SetNamedSecurityInfoW(const_cast<wchar_t*>(native.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        admins, nullptr, acl, nullptr);
    LocalFree(descriptor);
    if (result != ERROR_SUCCESS || !trustedFile(path)) {
        error = QString("Cannot protect service data ownership (%1)").arg(result);
        return false;
    }
    return true;
}

bool WindowsSystemService::prepareEnvironment(QString& error)
{
    const auto temporary = QDir(directory()).filePath("tmp");
    if (!isSystem() || !QDir().mkpath(temporary) || !trustedFile(temporary)) {
        error = "Cannot prepare protected service temporary storage";
        return false;
    }
    const auto path = QDir::toNativeSeparators(temporary).toStdWString();
    wchar_t system[MAX_PATH]{};
    if (!GetSystemDirectoryW(system, MAX_PATH)
        || !SetEnvironmentVariableW(L"TEMP", path.c_str()) || !SetEnvironmentVariableW(L"TMP", path.c_str())
        || !SetEnvironmentVariableW(L"PATH", system)
        || !SetEnvironmentVariableW(L"COMSPEC", (std::wstring(system) + L"\\cmd.exe").c_str())
        || !SetEnvironmentVariableW(L"LOG2FILE", L"1") || !SetEnvironmentVariableW(L"LOG_LEVEL", L"1")) {
        error = "Cannot set the protected service environment";
        return false;
    }
    return true;
}

QString ServiceUsers::file()
{
    return QDir(WindowsSystemService::directory()).filePath("service.json");
}

bool ServiceUsers::read(const QString& path, ServiceUsers& users, QJsonObject* fields)
{
    QFile config(path);
    return WindowsSystemService::trustedFile(path) && config.open(QIODevice::ReadOnly) && config.size() <= 4096
        && parse(config.readAll(), users, fields);
}

bool ServiceUsers::write(const QString& path, const QJsonObject& fields, QString& error) const
{
    QSaveFile config(path);
    const auto json = toJson(fields);
    if (!config.open(QIODevice::WriteOnly) || config.write(json) != json.size() || !config.commit()) {
        error = QString("%1 cannot be written").arg(path);
        return false;
    }
    return WindowsSystemService::protectFile(path, error);
}

QString ServiceUsers::personHere()
{
    // Without a desktop it is the account of the installer, and the system
    // account, which management systems use, is nobody.
    const auto sid = desktopSid();
    return person(sid) ? sid : QString();
}

bool WindowsSystemService::trustedClient(qintptr descriptor, const ServiceUsers& users, QString& account)
{
    const auto pipe = reinterpret_cast<HANDLE>(descriptor);
    // Reading precedes impersonation: Windows impersonates the last message's
    // authenticated token, not a claimed process ID supplied by the client.
    if (!ImpersonateNamedPipeClient(pipe))
        return false;
    Handle token;
    bool known = false;
    BOOL administrator = FALSE;
    DWORD session = 0, logon = 0;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value)) {
        account = tokenSid(token.value);
        PSID admins = nullptr;
        if (ConvertStringSidToSidW(L"S-1-5-32-544", &admins)) {
            CheckTokenMembership(token.value, admins, &administrator);
            LocalFree(admins);
        }
        TOKEN_STATISTICS statistics{};
        DWORD bytes = 0;
        if (!account.isEmpty() && GetTokenInformation(token.value, TokenStatistics, &statistics, sizeof(statistics), &bytes)
            && GetTokenInformation(token.value, TokenSessionId, &session, sizeof(session), &bytes)) {
            PSECURITY_LOGON_SESSION_DATA data = nullptr;
            if (LsaGetLogonSessionData(&statistics.AuthenticationId, &data) == 0 && data) {
                logon = data->LogonType;
                known = true;
                LsaFreeReturnBuffer(data);
            }
        }
    }
    if (!RevertToSelf())
        TerminateProcess(GetCurrentProcess(), ERROR_ACCESS_DENIED);
    return known && users.admitsToken(account, administrator, int(logon), session);
}

// QLocalServer can only choose between "the service account alone" and
// "Everyone, full control". The second lets any local account open the pipe,
// create its own instances of it and rewrite its access list. Every request is
// still checked against the caller's token (trustedClient), but the pipe itself
// should not be open to accounts that will be refused anyway. The descriptor of
// a named pipe belongs to the pipe, not to one instance, so setting it once
// right after the first instance exists covers the instances created later.
bool WindowsSystemService::restrictControlPipe(const QString& name, const ServiceUsers& users, QString& error)
{
    const auto sddl = users.pipeAccess();
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(reinterpret_cast<LPCWSTR>(sddl.utf16()),
            SDDL_REVISION_1, &descriptor, nullptr)) {
        error = "Cannot build the control pipe access list"; return false;
    }
    BOOL present = FALSE, defaulted = FALSE;
    PACL list = nullptr;
    bool applied = false;
    if (GetSecurityDescriptorDacl(descriptor, &present, &list, &defaulted) && present && list) {
        const auto path = QStringLiteral("\\\\.\\pipe\\") + name;
        Handle pipe;
        pipe.value = CreateFileW(reinterpret_cast<LPCWSTR>(path.utf16()), READ_CONTROL | WRITE_DAC, 0, nullptr,
            OPEN_EXISTING, 0, nullptr);
        if (pipe.value != INVALID_HANDLE_VALUE)
            applied = SetSecurityInfo(pipe.value, SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, list, nullptr) == ERROR_SUCCESS;
    }
    LocalFree(descriptor);
    if (!applied) error = "Cannot restrict access to the control pipe";
    return applied;
}

bool WindowsSystemService::trustedServer(qintptr descriptor)
{
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(reinterpret_cast<HANDLE>(descriptor), &pid))
        return false;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        return false;
    SC_HANDLE service = OpenServiceW(manager, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    SERVICE_STATUS_PROCESS status{};
    DWORD bytes = 0;
    bool matches = service && QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status), &bytes) && status.dwProcessId == pid;
    // SCM configuration and the pipe's kernel-reported PID are authoritative.
    // Ordinary users need not gain TOKEN_QUERY access to a SYSTEM process.
    DWORD size = 0;
    if (matches) {
        QueryServiceConfigW(service, nullptr, 0, &size);
        std::vector<unsigned char> config(size);
        auto settings = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data());
        matches = size && QueryServiceConfigW(service, settings, size, &size)
            && _wcsicmp(settings->lpServiceStartName, L"LocalSystem") == 0;
    }
    if (service)
        CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return matches;
}

bool WindowsSystemService::stopping() { return stopRequested; }
int WindowsSystemService::dispatch(const std::function<int()>& run)
{
    if (!isSystem())
        return 1;
    // SCM has no terminal. Keep bounded, administrator-only startup diagnostics;
    // credentials and VPN forms are never written here.
    QString error;
    if (!protectDirectory(error))
        return 1;
    const auto log = QDir(directory()).filePath("service.log");
    if (QFile::exists(log) && !trustedFile(log))
        return 1;
    if (QFile(log).size() > ServiceLog::limit) {
        const auto previous = ServiceLog::previous(log);
        if (QFile::exists(previous) && !trustedFile(previous))
            return 1;
        QFile::remove(previous);
        // Somebody may have it open. A log that is too long keeps nobody from
        // a VPN, a service that does not start does.
        QFile::rename(log, previous);
    }
    if (!_wfreopen(QDir::toNativeSeparators(log).toStdWString().c_str(), L"a", stderr))
        return 1;
    // A child that outlives the service must not keep the file from being removed.
    SetHandleInformation(reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stderr))), HANDLE_FLAG_INHERIT, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);
    ServiceLog::follow(log, nullptr);
    hardenLibrarySearch();
    serviceLoop = run;
    SERVICE_TABLE_ENTRYW table[]{ { const_cast<LPWSTR>(name), serviceMain }, { nullptr, nullptr } };
    if (!StartServiceCtrlDispatcherW(table))
        return 1;
    return serviceResult;
}

int WindowsSystemService::stop()
{
    if (!IsUserAnAdmin())
        return 1;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        return 1;
    SC_HANDLE service = OpenServiceW(manager, name, SERVICE_STOP | SERVICE_QUERY_STATUS);
    const bool ok = service ? stopService(service) : GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
    if (service)
        CloseServiceHandle(service);
    CloseServiceHandle(manager);
    // Or an update could not replace its files.
    if (ok)
        endIkev2();
    // Persistent filters and the user's saved ON/OFF intent are retained.
    return ok ? 0 : 1;
}

bool WindowsSystemService::restart()
{
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        return false;
    SC_HANDLE service = OpenServiceW(manager, name, SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS);
    const bool stopped = service && stopService(service);
    if (stopped)
        endIkev2(); // the old one still holds its tunnel
    const bool started = stopped && StartServiceW(service, 0, nullptr);
    if (service)
        CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return started;
}

int WindowsSystemService::checkInterfaceClosed()
{
    if (!IsUserAnAdmin())
        return 1;
    // This is a read-only installer preflight. Never stop a process or change
    // networking when the interface might still hold the installed DLLs open.
    const auto normalized = [](const QString& path) {
        auto result = QDir::fromNativeSeparators(path);
        if (result.startsWith("//?/"))
            result.remove(0, 4);
        const auto native = QDir::toNativeSeparators(result).toStdWString();
        std::vector<wchar_t> expanded(32768);
        const auto length = GetLongPathNameW(native.c_str(), expanded.data(), DWORD(expanded.size()));
        if (length && length < expanded.size())
            result = QDir::fromNativeSeparators(QString::fromWCharArray(expanded.data(), int(length)));
        return QDir::cleanPath(result);
    };
    const auto executable = normalized(QCoreApplication::applicationFilePath());
    const auto filename = QFileInfo(executable).fileName();
    DWORD servicePid = 0;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        return 1;
    SC_HANDLE service = OpenServiceW(manager, name, SERVICE_QUERY_STATUS);
    bool serviceKnown = false;
    if (service) {
        SERVICE_STATUS_PROCESS state{};
        DWORD bytes = 0;
        serviceKnown = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
            reinterpret_cast<BYTE*>(&state), sizeof(state), &bytes);
        if (serviceKnown)
            servicePid = state.dwProcessId;
        CloseServiceHandle(service);
    } else
        serviceKnown = GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
    CloseServiceHandle(manager);
    if (!serviceKnown)
        return 1;

    Handle snapshot{ CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if (snapshot.value == INVALID_HANDLE_VALUE)
        return 1;
    PROCESSENTRY32W process{};
    process.dwSize = sizeof(process);
    if (!Process32FirstW(snapshot.value, &process))
        return 1;
    do {
        if (process.th32ProcessID == GetCurrentProcessId() || process.th32ProcessID == servicePid
            || filename.compare(QString::fromWCharArray(process.szExeFile), Qt::CaseInsensitive))
            continue;
        Handle handle{ OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process.th32ProcessID) };
        if (!handle.value) {
            if (GetLastError() == ERROR_INVALID_PARAMETER)
                continue; // The matching process exited during enumeration.
            std::fprintf(stderr, "Cannot verify the OpenConnect interface is closed. Close it and retry.\n");
            return 1;
        }
        std::vector<wchar_t> path(32768);
        DWORD length = DWORD(path.size());
        if (!QueryFullProcessImageNameW(handle.value, 0, path.data(), &length)) {
            DWORD exitCode = STILL_ACTIVE;
            if (GetExitCodeProcess(handle.value, &exitCode) && exitCode != STILL_ACTIVE)
                continue;
            std::fprintf(stderr, "Cannot verify the OpenConnect interface is closed. Close it and retry.\n");
            return 1;
        }
        if (executable.compare(normalized(QString::fromWCharArray(path.data(), int(length))), Qt::CaseInsensitive) == 0) {
            std::fprintf(stderr, "Close the OpenConnect interface and retry. The service and protection were not changed.\n");
            return 1;
        }
    } while (Process32NextW(snapshot.value, &process));
    return GetLastError() == ERROR_NO_MORE_FILES ? 0 : 1;
}

void* WindowsSystemService::interfaceQuitEvent()
{
    // Only SYSTEM and administrators may signal it: the installer always runs
    // with administrator rights, also when another account started it. The
    // interface itself only waits on the handle it gets here.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)",
            SDDL_REVISION_1, &descriptor, nullptr))
        return nullptr;
    SECURITY_ATTRIBUTES attributes{ sizeof(attributes), descriptor, FALSE };
    const auto name = QString::fromWCharArray(OCGUI_INTERFACE_QUIT_EVENT_PREFIX) + QString::number(GetCurrentProcessId());
    SetLastError(NO_ERROR);
    HANDLE event = CreateEventW(&attributes, FALSE, FALSE, reinterpret_cast<LPCWSTR>(name.utf16()));
    const bool foreign = event && GetLastError() == ERROR_ALREADY_EXISTS;
    LocalFree(descriptor);
    if (foreign) {
        // Somebody else made an event of this name first: it is not ours to trust.
        CloseHandle(event);
        return nullptr;
    }
    return event;
}

int WindowsSystemService::install()
{
    if (!IsUserAnAdmin())
        return 1;
    wchar_t programFiles[MAX_PATH]{};
    if (FAILED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr, SHGFP_TYPE_CURRENT, programFiles)))
        return 1;
    const auto expected = QDir(QString::fromWCharArray(programFiles)).filePath("OpenConnect-GUI-KillSwitch");
    if (QDir::cleanPath(QCoreApplication::applicationDirPath()).compare(QDir::cleanPath(expected), Qt::CaseInsensitive)
        || !trustedFile(expected) || !trustedFile(QCoreApplication::applicationFilePath())) {
        std::fprintf(stderr, "Install the protected runtime in Program Files before registering the service\n");
        return 1;
    }
    QString error;
    if (!protectDirectory(error)) {
        std::fprintf(stderr, "%s\n", qPrintable(error));
        return 1;
    }
    ServiceUsers before;
    QJsonObject fields;
    const bool known = ServiceUsers::read(ServiceUsers::file(), before, &fields);
    const auto users = ServiceUsers::installed(known ? std::optional(before) : std::nullopt, ServiceUsers::personHere());
    if (!users.write(ServiceUsers::file(), fields, error)) {
        std::fprintf(stderr, "%s\n", qPrintable(error));
        return 1;
    }
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!manager)
        return 1;
    const auto command = (QString('"') + QDir::toNativeSeparators(QCoreApplication::applicationFilePath())
        + "\" --network-service")
                             .toStdWString();
    SC_HANDLE service = OpenServiceW(manager, name, SERVICE_ALL_ACCESS);
    if (service) {
        if (!stopService(service) || !ChangeServiceConfigW(service, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.c_str(), nullptr, nullptr, L"BFE\0Tcpip\0", L"LocalSystem", nullptr, nullptr)) {
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
            return 1;
        }
    } else
        service = CreateServiceW(manager, name, L"OpenConnect VPN and Kill Switch", SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.c_str(), nullptr, nullptr,
            L"BFE\0Tcpip\0", L"LocalSystem", nullptr);
    if (!service) {
        CloseServiceHandle(manager);
        return 1;
    }
    SC_ACTION actions[]{ { SC_ACTION_RESTART, 1000 }, { SC_ACTION_RESTART, 5000 }, { SC_ACTION_RESTART, 15000 } };
    SERVICE_FAILURE_ACTIONSW failure{ 86400, nullptr, nullptr, 3, actions };
    ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &failure);
    const bool started = StartServiceW(service, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return started ? 0 : 1;
}

int WindowsSystemService::recover()
{
    if (!IsUserAnAdmin())
        return 1;
    QString error;
    // An unusable state directory is reported, but recovery still removes the
    // filters: this command is the way out of a blocked network.
    const bool storage = protectDirectory(error);
    if (!storage)
        std::fprintf(stderr, "Recovery storage: %s\n", qPrintable(error));
    // Without the note the service would close the network again at once.
    const bool suspended = suspendOfficeMode(error);
    if (!suspended)
        std::fprintf(stderr, "Blocking outside the office could not be paused, so the service is not started again: %s\n", qPrintable(error));
    // The network first: nothing that hangs may stand before it. OFF is saved
    // with it, so a service that is started meanwhile does not load the block.
    NetworkGuard guard({}, QDir(directory()).filePath("state.json"));
    // A service that is alive keeps the permits of its session until it is
    // stopped, so this one is not judged.
    guard.disable(error);
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE service = manager ? OpenServiceW(manager, name, SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_START) : nullptr;
    SERVICE_STATUS state{};
    const bool restart = service && QueryServiceStatus(service, &state) && state.dwCurrentState != SERVICE_STOPPED;
    const bool stopped = !service || endService(service);
    if (!stopped)
        std::fprintf(stderr, "The service could not be stopped. If the network closes again, restart the computer.\n");
    // Once more: until now a service that was alive could put its filters back.
    const bool ok = guard.disable(error) && guard.verify(error);
    if (!ok)
        std::fprintf(stderr, "Recovery failed: %s\n", qPrintable(error));
    endIkev2();
    cleanUpAfterIkev2();
    if (service) {
        if (restart && suspended && stopped)
            StartServiceW(service, 0, nullptr);
        CloseServiceHandle(service);
    }
    if (manager)
        CloseServiceHandle(manager);
    return ok && storage && suspended && stopped ? 0 : 1;
}

int WindowsSystemService::uninstall()
{
    if (!IsUserAnAdmin())
        return 1;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        return 1;
    SC_HANDLE service = OpenServiceW(manager, name, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    bool ok = true;
    if (service) {
        // The filters go even if the service cannot be ended.
        const bool ended = endService(service);
        ok = recover() == 0 && ended && DeleteService(service);
        CloseServiceHandle(service);
    } else
        ok = GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
    CloseServiceHandle(manager);
    if (!ok || recover() != 0)
        return 1;
    // What the mode "block outside the office" has written down, the networks
    // whose printers were allowed, and how far the log was sent. The office.json
    // lies next to the program and goes with it.
    for (const auto file : { "office-state.json", "office-confirmed.json", "office-journal.jsonl", "office-journal.1.jsonl", "office-suspended",
             "local-networks.json", "log-upload.json" })
        QFile::remove(QDir(directory()).filePath(file));
    return 0;
}
