// SPDX-License-Identifier: GPL-2.0-or-later
#include "names.h"
#include <string.h>

static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

static bool same(const char* a, const char* b, size_t length)
{
    for (size_t i = 0; i < length; ++i)
        if (lower(a[i]) != lower(b[i]))
            return false;
    return true;
}

bool name_usable(const char* name, size_t length)
{
    if (!length || length > 253)
        return false;
    size_t label = 0;
    for (size_t i = 0; i < length; ++i) {
        const char c = lower(name[i]);
        if (c == '.') {
            if (!label)
                return false;
            label = 0;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') || ++label > 63)
            return false;
    }
    return label > 0;
}

// Four numbers are an address, not a name; "*" never stands for a part of it.
static bool is_address(const char* host)
{
    return strspn(host, "0123456789.") == strlen(host);
}

bool name_covers(const char* name, size_t length, const char* host)
{
    size_t wanted = strlen(host);
    if (wanted && host[wanted - 1] == '.')
        --wanted;
    if (length && name[length - 1] == '.')
        --length;
    if (!name_usable(host, wanted))
        return false;
    if (length > 2 && name[0] == '*' && name[1] == '.') {
        // One whole label, and never a whole domain of a registry: "*.com".
        const char *rest = name + 1, *dot = memchr(host, '.', wanted);
        const size_t rest_length = length - 1;
        if (!dot || dot == host || is_address(host) || !name_usable(rest + 1, rest_length - 1)
            || !memchr(rest + 1, '.', rest_length - 1))
            return false;
        const size_t host_rest = wanted - (size_t)(dot - host);
        return host_rest == rest_length && same(dot, rest, rest_length);
    }
    return length == wanted && name_usable(name, length) && same(name, host, wanted);
}
