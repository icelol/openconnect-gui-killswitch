// SPDX-License-Identifier: GPL-2.0-or-later
#include "crypto.h"
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#endif

// Where the modules of the library are, as UTF-8.
static bool modules_folder(char* path, size_t size)
{
#if defined(OCGUI_OPENSSL_MODULES) // the tests, which are not installed
    const char* moved = getenv("OCGUI_OPENSSL_MODULES");
    return snprintf(path, size, "%s", moved ? moved : OCGUI_OPENSSL_MODULES) < (int)size;
#elif defined(_WIN32)
    wchar_t folder[MAX_PATH];
    const DWORD length = GetModuleFileNameW(NULL, folder, MAX_PATH);
    if (!length || length >= MAX_PATH - 16)
        return false;
    wcscpy(wcsrchr(folder, L'\\') + 1, L"ossl-modules");
    return WideCharToMultiByte(CP_UTF8, 0, folder, -1, path, (int)size, NULL, NULL);
#elif defined(__APPLE__)
    // Contents/MacOS/ocgui-ikev2 -> Contents/Frameworks/ossl-modules
    char program[PATH_MAX], real[PATH_MAX];
    uint32_t length = sizeof(program);
    if (_NSGetExecutablePath(program, &length) || !realpath(program, real))
        return false;
    for (int i = 0; i < 2; ++i) {
        char* slash = strrchr(real, '/');
        if (!slash)
            return false;
        *slash = 0;
    }
    return snprintf(path, size, "%s/Frameworks/ossl-modules", real) < (int)size;
#else
    (void)path; (void)size;
    return true;
#endif
}

bool crypto_confine(void)
{
    char path[4096] = "";
    // The first call decides: a later request to load the file does nothing.
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) || !modules_folder(path, sizeof(path))
        || (*path && !OSSL_PROVIDER_set_default_search_path(NULL, path)))
        return false;
    // Loaded here to know at once whether it is there, not at the first login.
    return OSSL_PROVIDER_load(NULL, "legacy") && OSSL_PROVIDER_load(NULL, "default");
}
