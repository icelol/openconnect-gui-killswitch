// SPDX-License-Identifier: GPL-2.0-or-later
// No tunnel at all: for compiling and exercising the engine without rights.
#include "platform.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static bool woken;

bool platform_start(void) { return true; }
int64_t platform_clock(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}
bool platform_random(uint8_t* bytes, size_t length)
{
    arc4random_buf(bytes, length);
    return true;
}
void platform_authorities(void (*add)(const uint8_t* der, size_t length, bool own, void* context), void* context) { (void)add; (void)context; }
// Whatever the system would use; there is no tunnel to leave out.
bool platform_way(const uint8_t destination[4], way_t* way)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(9) }, own;
    socklen_t size = sizeof(own);
    memcpy(&to.sin_addr, destination, 4);
    memset(way, 0, sizeof(*way));
    const int probe = socket(AF_INET, SOCK_DGRAM, 0);
    const bool good = probe >= 0 && !connect(probe, (struct sockaddr*)&to, sizeof(to)) && !getsockname(probe, (struct sockaddr*)&own, &size);
    if (probe >= 0)
        close(probe);
    if (good) {
        memcpy(way->source, &own.sin_addr, 4);
        strcpy(way->name, "none");
    }
    return good;
}
int platform_addresses(way_t* list, int capacity)
{
    struct ifaddrs *all, *one;
    int count = 0;
    if (getifaddrs(&all))
        return 0;
    for (one = all; one && count < capacity; one = one->ifa_next)
        // Without loopback, as the real ones: the tests run there, and the
        // engine has to do without knowing its own address.
        if (one->ifa_addr && one->ifa_addr->sa_family == AF_INET && !(one->ifa_flags & IFF_LOOPBACK)) {
            memset(&list[count], 0, sizeof(*list));
            memcpy(list[count].source, &((struct sockaddr_in*)one->ifa_addr)->sin_addr, 4);
            snprintf(list[count++].name, PLATFORM_NAME, "%s", one->ifa_name);
        }
    freeifaddrs(all);
    return count;
}
// As on macOS, so that what is tested here is what runs there.
bool platform_spares_zero(void) { return true; }
bool platform_reaches(const uint8_t destination[4], uint32_t index)
{
    (void)destination; (void)index;
    return true;
}
bool platform_send_through(intptr_t socket, uint32_t index) { (void)socket; (void)index; return true; }
bool platform_watch(void (*callback)(void)) { (void)callback; return true; }
void platform_unwatch(void) { }
bool platform_open(char error[PLATFORM_ERROR]) { error[0] = 0; return true; }
bool platform_configure(const tunnel_settings_t* settings, char error[PLATFORM_ERROR])
{
    fprintf(stderr, "none: address %u.%u.%u.%u, %d name servers, %d domains\n", settings->address[0], settings->address[1],
        settings->address[2], settings->address[3], settings->dns_count, settings->domain_count);
    error[0] = 0;
    return true;
}
bool platform_route(const network_t* network, bool add, char error[PLATFORM_ERROR])
{
    char text[NETWORK_TEXT];
    network_text(network, text);
    fprintf(stderr, "none: %s %s\n", add ? "add" : "remove", text);
    error[0] = 0;
    return true;
}
// Nobody uses this computer, unless a test wants a packet every 100 ms from the
// address its gateway gives.
int platform_read(uint8_t* packet, int capacity)
{
    static const uint8_t one[28] = { 0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 77, 0, 7, 192, 0, 2, 1, 1, 1, 0, 9, 0, 8 };
    const bool busy = getenv("OCGUI_DRY_TRAFFIC") && capacity >= (int)sizeof(one);
    pthread_mutex_lock(&lock);
    while (!woken) {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_nsec += 100000000;
        until.tv_sec += until.tv_nsec / 1000000000;
        until.tv_nsec %= 1000000000;
        if (!busy)
            pthread_cond_wait(&changed, &lock);
        else if (pthread_cond_timedwait(&changed, &lock, &until))
            break;
    }
    const bool over = woken;
    pthread_mutex_unlock(&lock);
    if (over)
        return 0;
    static uint8_t turn;
    memcpy(packet, one, sizeof(one));
    packet[19] = (uint8_t)(1 + (++turn & 1));
    return sizeof(one);
}
bool platform_write(const uint8_t* packet, int length) { (void)packet; (void)length; return true; }
void platform_wake(void)
{
    pthread_mutex_lock(&lock);
    woken = true;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
}
void platform_close(void) { }
const char* platform_interface(void) { return "none"; }
bool platform_alone(int milliseconds) { (void)milliseconds; return true; }
void platform_limit(int milliseconds) { alarm((unsigned)(milliseconds + 999) / 1000); }
void platform_clean(void) { }
