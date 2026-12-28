// SPDX-License-Identifier: GPL-2.0-or-later
// The service believes only files that nobody but an administrator can change.
// On macOS that is a matter of the owner and the mode, and a test owns what it
// writes. On Windows a test makes its directory look like the one of the
// service; that takes the rights of an administrator.
#pragma once

#include <QDir>
#include <QString>

#ifdef Q_OS_WIN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

inline bool trustedDirectory(const QString& path)
{
    // New files belong to the administrators, not to the account of the test.
    static const bool owner = [] {
        HANDLE token = nullptr;
        PSID admins = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &token)) return false;
        bool done = false;
        if (ConvertStringSidToSidW(L"S-1-5-32-544", &admins)) {
            TOKEN_OWNER value{admins};
            done = SetTokenInformation(token, TokenOwner, &value, sizeof(value));
            LocalFree(admins);
        }
        CloseHandle(token);
        return done;
    }();
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!owner || !ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            SDDL_REVISION_1, &descriptor, nullptr)) return false;
    PSID admins = nullptr;
    PACL acl = nullptr;
    BOOL defaulted = FALSE, present = FALSE;
    auto native = QDir::toNativeSeparators(path).toStdWString();
    const bool done = GetSecurityDescriptorOwner(descriptor, &admins, &defaulted)
        && GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) && present
        && SetNamedSecurityInfoW(native.data(), SE_FILE_OBJECT,
               OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
               admins, nullptr, acl, nullptr) == ERROR_SUCCESS;
    LocalFree(descriptor);
    return done;
}
#else
inline bool trustedDirectory(const QString&) { return true; }
#endif
