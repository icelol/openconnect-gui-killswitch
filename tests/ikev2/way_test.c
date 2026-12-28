// SPDX-License-Identifier: GPL-2.0-or-later
// What macOS itself says about the way of a socket that is bound to a
// connection. Only asks; changes nothing and needs no rights.
#include "platform.h"
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failed;
#define CHECK(good) ((good) ? (void)0 : (void)(++failed, printf("line %d: %s\n", __LINE__, #good)))

// An interface without any IPv4 address: nothing can leave through it.
static unsigned without_address(void)
{
    struct if_nameindex* names = if_nameindex();
    struct ifaddrs* all = NULL;
    unsigned found = 0;
    getifaddrs(&all);
    for (struct if_nameindex* name = names; name && name->if_index && !found; ++name) {
        bool has = false;
        for (struct ifaddrs* one = all; one; one = one->ifa_next)
            has |= one->ifa_addr && one->ifa_addr->sa_family == AF_INET && !strcmp(one->ifa_name, name->if_name);
        if (!has && strncmp(name->if_name, "lo", 2))
            found = name->if_index;
    }
    if (all)
        freeifaddrs(all);
    if_freenameindex(names);
    return found;
}

int main(void)
{
    // Of the documentation: nobody has a route of its own for it.
    const uint8_t far[4] = { 198, 51, 100, 7 }, own[4] = { 127, 0, 0, 1 };
    way_t way;
    CHECK(platform_spares_zero());
    if (!platform_way(far, &way)) {
        puts("this computer has no network: nothing to ask");
        return failed != 0;
    }
    // Where a program may not ask, platform_reaches() says yes to everything.
    const int routes = socket(PF_ROUTE, SOCK_RAW, 0);
    if (routes < 0) {
        puts("the system may not be asked here");
        return failed != 0;
    }
    close(routes);
    // Through the connection that leads out, the system has a way out.
    CHECK(way.index && platform_reaches(far, way.index));
    // This computer itself is reached whatever a socket is bound to.
    CHECK(platform_reaches(own, way.index));
    const unsigned dead = without_address();
    if (dead) {
        CHECK(!platform_reaches(far, dead));
        CHECK(platform_reaches(own, dead));
    } else {
        puts("every interface has an address: the refusal was not seen");
    }
    printf("%s\n", failed ? "failed" : "ok");
    return failed != 0;
}
