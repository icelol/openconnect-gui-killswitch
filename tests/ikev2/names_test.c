// SPDX-License-Identifier: GPL-2.0-or-later
#include "gateway.h"
#include "names.h"
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(condition) \
    do { if (!(condition)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); ++failures; } } while (0)

static bool covers(const char* name, const char* host) { return name_covers(name, strlen(name), host); }

int main(void)
{
    CHECK(covers("vpn.example.com", "vpn.example.com") && covers("VPN.Example.COM", "vpn.example.com"));
    CHECK(covers("vpn.example.com.", "vpn.example.com") && covers("vpn.example.com", "vpn.example.com."));
    CHECK(!covers("vpn.example.com", "vpn.example.org") && !covers("vpn.example.com", "other.vpn.example.com"));
    CHECK(!covers("vpn.example.co", "vpn.example.com") && !covers("", "vpn.example.com") && !covers("vpn.example.com", ""));
    // One label, whole, and the first one.
    CHECK(covers("*.example.com", "vpn.example.com") && covers("*.vpn.example.com", "eu.vpn.example.com"));
    CHECK(!covers("*.example.com", "eu.vpn.example.com") && !covers("*.example.com", "example.com"));
    CHECK(!covers("*.example.com", ".example.com") && !covers("*", "vpn") && !covers("*.", "vpn."));
    CHECK(!covers("v*.example.com", "vpn.example.com") && !covers("vpn.*.com", "vpn.example.com"));
    CHECK(!covers("*.com", "example.com") && !covers("*.*.com", "a.b.com"));
    // An address is not a name with a star.
    CHECK(!covers("*.0.2.10", "192.0.2.10") && covers("192.0.2.10", "192.0.2.10"));
    // A zero in a name must not hide the rest of it.
    CHECK(!name_covers("vpn.example.com\0.evil.example", 29, "vpn.example.com"));
    CHECK(!name_usable("a..b", 4) && !name_usable(".a", 2) && !name_usable("a.", 2) && !name_usable("a b", 3) && !name_usable("a&b", 3));
    CHECK(name_usable("corp.example.com", 16) && name_usable("_sip.example.com", 16));

    const uint8_t cookie[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t question[GATEWAY_QUESTION], answer[36] = { 0 };
    CHECK(gateway_question(question, cookie, 500) == 28 && !memcmp(question, cookie, 8) && question[17] == 0x30 && question[27] == 28);
    CHECK(gateway_question(question, cookie, 4500) == 32 && !memcmp(question, "\0\0\0\0", 4) && !memcmp(question + 4, cookie, 8));
    CHECK(!gateway_answered(question, 32, cookie)); // our own message, come back
    memcpy(answer, cookie, 8);
    answer[17] = 0x20;
    answer[19] = 0x20;
    CHECK(gateway_answered(answer, 36, cookie) && !gateway_answered(answer, 27, cookie));
    memmove(answer + 4, answer, 32);
    memset(answer, 0, 4);
    CHECK(gateway_answered(answer, 36, cookie));
    answer[4] ^= 1;
    CHECK(!gateway_answered(answer, 36, cookie));
    puts(failures ? "names: FAILED" : "names: ok");
    return failures != 0;
}
