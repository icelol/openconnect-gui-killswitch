// SPDX-License-Identifier: GPL-2.0-or-later
// utun, the routing socket and the configuration store of macOS.
#include "platform.h"
#include <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_utun.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int device = -1, wake[2] = { -1, -1 };
static volatile bool leaving; // the same for a reader that never has to wait
static char device_name[IFNAMSIZ];
static _Atomic uint32_t device_index; // zero while there is none
static uint8_t device_address[4];
static pthread_rwlock_t writing = PTHREAD_RWLOCK_INITIALIZER;
static SCDynamicStoreRef store;

static bool fail(char* error, const char* what)
{
    snprintf(error, PLATFORM_ERROR, "%s: %s", what, strerror(errno));
    return false;
}

bool platform_start(void) { return true; }
int64_t platform_clock(void) { return (int64_t)(clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1000000); }
bool platform_random(uint8_t* bytes, size_t length)
{
    arc4random_buf(bytes, length);
    return true;
}
// Those of the program are all there is: OpenConnect trusts no others here
// either.
void platform_authorities(void (*add)(const uint8_t* der, size_t length, bool own, void* context), void* context) { (void)add; (void)context; }
// Each has an interface of its own, and nothing outlives the process.
bool platform_alone(int milliseconds) { (void)milliseconds; return true; }
void platform_limit(int milliseconds) { alarm((unsigned)(milliseconds + 999) / 1000); }
void platform_clean(void) { } // everything below ends with the process

static struct sockaddr_in ipv4(const uint8_t address[4])
{
    struct sockaddr_in result = { .sin_len = sizeof(result), .sin_family = AF_INET };
    memcpy(&result.sin_addr, address, 4);
    return result;
}

// ------------------------------------------------- the way past the tunnel

bool platform_spares_zero(void) { return true; }

// What "route get -ifscope" asks. Anybody may ask it.
bool platform_reaches(const uint8_t destination[4], uint32_t index)
{
    static int sequence;
    struct {
        struct rt_msghdr header;
        struct sockaddr_in destination;
    } message;
    memset(&message, 0, sizeof(message));
    message.header.rtm_msglen = sizeof(message);
    message.header.rtm_version = RTM_VERSION;
    message.header.rtm_type = RTM_GET;
    message.header.rtm_flags = RTF_UP | RTF_HOST | RTF_IFSCOPE;
    message.header.rtm_index = (unsigned short)index;
    message.header.rtm_addrs = RTA_DST;
    message.header.rtm_pid = getpid();
    message.header.rtm_seq = ++sequence;
    message.destination = ipv4(destination);
    const int routes = socket(PF_ROUTE, SOCK_RAW, 0);
    if (routes < 0)
        return true; // nobody to ask: what happens will tell
    const bool found = write(routes, &message, sizeof(message)) == sizeof(message) || errno != ESRCH;
    close(routes);
    return found;
}

static uint32_t interface_address(uint32_t index, uint32_t next_hop)
{
    struct ifaddrs *all, *one;
    char name[IF_NAMESIZE];
    uint32_t result = 0;
    if (!if_indextoname(index, name) || getifaddrs(&all))
        return 0;
    for (one = all; one; one = one->ifa_next) {
        if (!one->ifa_addr || one->ifa_addr->sa_family != AF_INET || strcmp(one->ifa_name, name))
            continue;
        const uint32_t address = ((struct sockaddr_in*)one->ifa_addr)->sin_addr.s_addr;
        const uint32_t mask = one->ifa_netmask ? ((struct sockaddr_in*)one->ifa_netmask)->sin_addr.s_addr : 0;
        // Of several the one in the network of the router.
        if (!result || (next_hop && (address & mask) == (next_hop & mask)))
            result = address;
    }
    freeifaddrs(all);
    return result;
}

static const struct sockaddr* next_part(const struct sockaddr* part)
{
    const size_t length = part->sa_len ? 1 + ((part->sa_len - 1) | 3) : 4;
    return (const struct sockaddr*)((const char*)part + length);
}

bool platform_way(const uint8_t destination[4], way_t* way)
{
    int name[] = { CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0 };
    size_t size = 0;
    char* table = NULL;
    uint32_t wanted, best_index = 0, best_hop = 0;
    int best = -1;
    memset(way, 0, sizeof(*way));
    memcpy(&wanted, destination, 4);
    // The table may grow between the two calls.
    for (int i = 0; i < 5; ++i) {
        if (sysctl(name, 6, NULL, &size, NULL, 0))
            break;
        size += 8192;
        free(table);
        table = malloc(size);
        if (table && !sysctl(name, 6, table, &size, NULL, 0))
            goto dumped;
    }
    free(table);
    return false;
dumped:
    for (char* next = table; next + sizeof(struct rt_msghdr) <= table + size;) {
        const struct rt_msghdr* route = (const struct rt_msghdr*)next;
        if (!route->rtm_msglen)
            break;
        next += route->rtm_msglen;
        if (!(route->rtm_flags & RTF_UP) || (route->rtm_flags & (RTF_REJECT | RTF_BLACKHOLE))
            || (device_index && route->rtm_index == device_index) || !(route->rtm_addrs & RTA_DST))
            continue;
        const struct sockaddr *part = (const struct sockaddr*)(route + 1), *parts[RTAX_MAX] = { 0 };
        for (int i = 0; i < RTAX_MAX; ++i)
            if (route->rtm_addrs & (1 << i)) {
                parts[i] = part;
                part = next_part(part);
            }
        const uint32_t network = parts[RTAX_DST]->sa_len >= 8 ? ((const struct sockaddr_in*)parts[RTAX_DST])->sin_addr.s_addr : 0;
        int length = 32;
        if (!(route->rtm_flags & RTF_HOST)) {
            // A mask is cut off after its last byte that is not zero.
            uint8_t mask[4] = { 0 };
            const struct sockaddr* netmask = parts[RTAX_NETMASK];
            for (int i = 0; netmask && i < 4 && 4 + i < netmask->sa_len; ++i)
                mask[i] = ((const uint8_t*)netmask)[4 + i];
            for (length = 0; length < 32 && (mask[length / 8] & (0x80 >> (length % 8))); ++length) { }
            if (!netmask && network)
                length = 32;
        }
        const uint32_t mask = length ? htonl(0xffffffffu << (32 - length)) : 0;
        if ((network & mask) != (wanted & mask))
            continue;
        // The routes of the other connections are marked as theirs only.
        const int rank = length * 2 + !(route->rtm_flags & RTF_IFSCOPE);
        if (rank <= best)
            continue;
        const struct sockaddr* gateway = parts[RTAX_GATEWAY];
        best = rank;
        best_index = route->rtm_index;
        best_hop = gateway && gateway->sa_family == AF_INET ? ((const struct sockaddr_in*)gateway)->sin_addr.s_addr : 0;
    }
    free(table);
    const uint32_t source = best >= 0 ? interface_address(best_index, best_hop) : 0;
    if (!source || !if_indextoname(best_index, way->name))
        return false;
    way->index = best_index;
    memcpy(way->source, &source, 4);
    memcpy(way->next_hop, &best_hop, 4);
    return true;
}

int platform_addresses(way_t* list, int capacity)
{
    struct ifaddrs *all, *one;
    int count = 0;
    if (getifaddrs(&all))
        return 0;
    for (one = all; one && count < capacity; one = one->ifa_next) {
        if (!one->ifa_addr || one->ifa_addr->sa_family != AF_INET || !(one->ifa_flags & IFF_UP) || (one->ifa_flags & IFF_LOOPBACK)
            || !strcmp(one->ifa_name, device_name))
            continue;
        memset(&list[count], 0, sizeof(*list));
        list[count].index = if_nametoindex(one->ifa_name);
        memcpy(list[count].source, &((struct sockaddr_in*)one->ifa_addr)->sin_addr, 4);
        snprintf(list[count++].name, PLATFORM_NAME, "%s", one->ifa_name);
    }
    freeifaddrs(all);
    return count;
}

bool platform_send_through(intptr_t socket, uint32_t index)
{
    // There is one socket for each family, and only the first carries anything.
    struct sockaddr_storage own;
    socklen_t size = sizeof(own);
    if (getsockname((int)socket, (struct sockaddr*)&own, &size) || own.ss_family != AF_INET)
        return true;
    return !setsockopt((int)socket, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index));
}

static pthread_t watcher;
static int watch_wake[2] = { -1, -1 }, watch_socket = -1;
static void (*network_changed)(void);

static void* watch(void* unused)
{
    char message[4096];
    struct pollfd ready[] = { { watch_socket, POLLIN, 0 }, { watch_wake[0], POLLIN, 0 } };
    (void)unused;
    while (poll(ready, 2, -1) >= 0 || errno == EINTR) {
        if (ready[1].revents)
            break;
        if (!(ready[0].revents & POLLIN))
            continue;
        const ssize_t length = read(watch_socket, message, sizeof(message));
        const struct rt_msghdr* header = (const struct rt_msghdr*)message;
        if (length < 6)
            continue;
        uint32_t index = 0;
        switch (header->rtm_type) {
        case RTM_NEWADDR:
        case RTM_DELADDR: index = ((const struct ifa_msghdr*)message)->ifam_index; break;
        case RTM_IFINFO: index = ((const struct if_msghdr*)message)->ifm_index; break;
        case RTM_ADD:
        case RTM_DELETE:
        case RTM_CHANGE:
            // The system makes a route for every computer it speaks to.
            if (header->rtm_flags & (RTF_HOST | RTF_WASCLONED | RTF_LLINFO))
                continue;
            index = header->rtm_index;
            break;
        default: continue;
        }
        if (index != device_index || !index)
            network_changed();
    }
    return NULL;
}

bool platform_watch(void (*changed)(void))
{
    network_changed = changed;
    watch_socket = socket(PF_ROUTE, SOCK_RAW, 0);
    return watch_socket >= 0 && !pipe(watch_wake) && !pthread_create(&watcher, NULL, watch, NULL);
}

void platform_unwatch(void)
{
    if (!watcher)
        return;
    (void)!write(watch_wake[1], "", 1);
    pthread_join(watcher, NULL);
    watcher = NULL;
    close(watch_socket);
}

// ------------------------------------------------------------- the tunnel

bool platform_open(char error[PLATFORM_ERROR])
{
    struct ctl_info info = { 0 };
    struct sockaddr_ctl address = { .sc_len = sizeof(address), .sc_family = AF_SYSTEM, .ss_sysaddr = AF_SYS_CONTROL };
    socklen_t size = sizeof(device_name);
    error[0] = 0;
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name));
    device = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (device < 0 || ioctl(device, CTLIOCGINFO, &info))
        return fail(error, "opening the tunnel interface");
    address.sc_id = info.ctl_id;
    address.sc_unit = 0; // the next free one
    if (connect(device, (struct sockaddr*)&address, sizeof(address)))
        return fail(error, "creating the tunnel interface");
    if (getsockopt(device, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, device_name, &size) || pipe(wake)
        || fcntl(device, F_SETFL, O_NONBLOCK) || fcntl(device, F_SETFD, FD_CLOEXEC))
        return fail(error, "setting up the tunnel interface");
    device_index = if_nametoindex(device_name);
    return true;
}


static CFArrayRef texts(const char* (*text)(const tunnel_settings_t*, int, char*), const tunnel_settings_t* settings, int count)
{
    CFMutableArrayRef list = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    for (int i = 0; i < count; ++i) {
        char buffer[PLATFORM_DOMAIN];
        CFStringRef value = CFStringCreateWithCString(NULL, text(settings, i, buffer), kCFStringEncodingUTF8);
        if (value) {
            CFArrayAppendValue(list, value);
            CFRelease(value);
        }
    }
    return list;
}
static const char* address_text(const tunnel_settings_t* settings, int index, char* buffer)
{
    (void)index;
    return inet_ntop(AF_INET, settings->address, buffer, PLATFORM_DOMAIN);
}
static const char* server_text(const tunnel_settings_t* settings, int index, char* buffer)
{
    return inet_ntop(AF_INET, settings->dns[index], buffer, PLATFORM_DOMAIN);
}
static const char* domain_text(const tunnel_settings_t* settings, int index, char* buffer)
{
    (void)buffer;
    // The empty name is the end of every name: all of them.
    return settings->domain_count ? settings->domains[index] : "";
}

static bool put(const char* entity, CFDictionaryRef value)
{
    CFStringRef key = CFStringCreateWithFormat(NULL, NULL, CFSTR("State:/Network/Service/ocgui-ikev2-%s/%s"), device_name, entity);
    bool good;
    if (value)
        good = SCDynamicStoreSetValue(store, key, value);
    else
        good = SCDynamicStoreRemoveValue(store, key) || SCError() == kSCStatusNoKey;
    CFRelease(key);
    return good;
}

// Names: the servers of the VPN answer for its domains, or for everything.
// The keys belong to this session with the store and vanish with it, also
// when the process is killed.
static bool set_names(const tunnel_settings_t* settings)
{
    if (!store) {
        const void *keys[] = { kSCDynamicStoreUseSessionKeys }, *values[] = { kCFBooleanTrue };
        CFDictionaryRef options = CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        store = SCDynamicStoreCreateWithOptions(NULL, CFSTR("ocgui-ikev2"), options, NULL, NULL);
        CFRelease(options);
        if (!store)
            return false;
    }
    if (!settings->dns_count)
        return put("DNS", NULL) && put("IPv4", NULL);
    CFStringRef name = CFStringCreateWithCString(NULL, device_name, kCFStringEncodingUTF8);
    CFArrayRef own = texts(address_text, settings, 1), servers = texts(server_text, settings, settings->dns_count),
        domains = texts(domain_text, settings, settings->domain_count ? settings->domain_count : 1);
    // Without a router: it does not become the main connection of this Mac,
    // which would take the routes and the name servers of the others away.
    const void *link_keys[] = { kSCPropNetIPv4Addresses, kSCPropNetIPv4DestAddresses, kSCPropInterfaceName }, *link_values[] = { own, own, name };
    const void *name_keys[] = { kSCPropNetDNSServerAddresses, kSCPropNetDNSSupplementalMatchDomains, kSCPropInterfaceName },
               *name_values[] = { servers, domains, name };
    CFDictionaryRef link = CFDictionaryCreate(NULL, link_keys, link_values, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionaryRef names = CFDictionaryCreate(NULL, name_keys, name_values, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    const bool good = put("IPv4", link) && put("DNS", names);
    CFRelease(link); CFRelease(names); CFRelease(own); CFRelease(servers); CFRelease(domains); CFRelease(name);
    return good;
}

bool platform_configure(const tunnel_settings_t* settings, char error[PLATFORM_ERROR])
{
    error[0] = 0;
    const int control = socket(AF_INET, SOCK_DGRAM, 0);
    if (control < 0)
        return fail(error, "configuring the interface");
    bool good = true;
    if (memcmp(device_address, settings->address, 4)) {
        const uint8_t none[4] = { 0 }, all[4] = { 255, 255, 255, 255 };
        if (memcmp(device_address, none, 4)) {
            struct ifreq old = { 0 };
            strlcpy(old.ifr_name, device_name, sizeof(old.ifr_name));
            *(struct sockaddr_in*)&old.ifr_addr = ipv4(device_address);
            ioctl(control, SIOCDIFADDR, &old);
        }
        struct ifaliasreq alias = { 0 };
        strlcpy(alias.ifra_name, device_name, sizeof(alias.ifra_name));
        *(struct sockaddr_in*)&alias.ifra_addr = ipv4(settings->address);
        *(struct sockaddr_in*)&alias.ifra_broadaddr = ipv4(settings->address); // the other end
        *(struct sockaddr_in*)&alias.ifra_mask = ipv4(all);
        good = !ioctl(control, SIOCAIFADDR, &alias) || fail(error, "setting the address");
        if (good)
            memcpy(device_address, settings->address, 4);
    }
    struct ifreq request = { 0 };
    strlcpy(request.ifr_name, device_name, sizeof(request.ifr_name));
    request.ifr_mtu = settings->mtu;
    good = good && (!ioctl(control, SIOCSIFMTU, &request) || fail(error, "setting the MTU"));
    memset(&request, 0, sizeof(request));
    strlcpy(request.ifr_name, device_name, sizeof(request.ifr_name));
    good = good && (!ioctl(control, SIOCGIFFLAGS, &request) || fail(error, "reading the interface"));
    request.ifr_flags |= IFF_UP | IFF_RUNNING;
    good = good && (!ioctl(control, SIOCSIFFLAGS, &request) || fail(error, "starting the interface"));
    close(control);
    if (good && !set_names(settings)) {
        snprintf(error, PLATFORM_ERROR, "setting the name servers: %s", SCErrorString(SCError()));
        good = false;
    }
    return good;
}

bool platform_route(const network_t* network, bool add, char error[PLATFORM_ERROR])
{
    static int sequence;
    struct {
        struct rt_msghdr header;
        struct sockaddr_in destination;
        struct sockaddr_dl gateway;
        struct sockaddr_in netmask;
    } message;
    error[0] = 0;
    if (network->family != 4) {
        strlcpy(error, "IPv6 is not supported", PLATFORM_ERROR);
        return false;
    }
    const uint32_t mask = network->length ? htonl(0xffffffffu << (32 - network->length)) : 0;
    memset(&message, 0, sizeof(message));
    message.header.rtm_msglen = sizeof(message);
    message.header.rtm_version = RTM_VERSION;
    message.header.rtm_type = add ? RTM_ADD : RTM_DELETE;
    message.header.rtm_index = (unsigned short)device_index;
    message.header.rtm_flags = RTF_UP | RTF_STATIC;
    message.header.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
    message.header.rtm_pid = getpid();
    message.header.rtm_seq = ++sequence;
    message.destination = ipv4(network->address);
    message.gateway.sdl_len = sizeof(message.gateway);
    message.gateway.sdl_family = AF_LINK;
    message.gateway.sdl_index = (unsigned short)device_index;
    message.netmask.sin_len = sizeof(message.netmask);
    message.netmask.sin_family = AF_INET;
    message.netmask.sin_addr.s_addr = mask;
    const int routes = socket(PF_ROUTE, SOCK_RAW, 0);
    if (routes < 0)
        return fail(error, "opening the routing table");
    const bool good = write(routes, &message, sizeof(message)) == sizeof(message) || (!add && errno == ESRCH);
    if (!good && !(add && errno == EEXIST))
        fail(error, add ? "adding a route" : "removing a route");
    close(routes);
    return good;
}

int platform_read(uint8_t* packet, int capacity)
{
    struct pollfd ready[] = { { device, POLLIN, 0 }, { wake[0], POLLIN, 0 } };
    while (!leaving) {
        uint32_t family;
        struct iovec parts[] = { { &family, sizeof(family) }, { packet, (size_t)capacity } };
        const ssize_t length = readv(device, parts, 2);
        if (length > (ssize_t)sizeof(family) && ntohl(family) == AF_INET)
            return (int)(length - (ssize_t)sizeof(family));
        if (length < 0 && errno != EAGAIN && errno != EINTR) {
            fprintf(stderr, "reading the tunnel interface: %s; nothing more is sent through it\n", strerror(errno));
            return 0;
        }
        if (length < 0 && poll(ready, 2, -1) >= 0 && ready[1].revents)
            return 0;
    }
    return 0;
}

bool platform_write(const uint8_t* packet, int length)
{
    uint32_t family = htonl(AF_INET);
    struct iovec parts[] = { { &family, sizeof(family) }, { (void*)packet, (size_t)length } };
    pthread_rwlock_rdlock(&writing);
    const bool good = device >= 0 && writev(device, parts, 2) > 0;
    pthread_rwlock_unlock(&writing);
    return good;
}

void platform_wake(void)
{
    leaving = true;
    if (wake[1] >= 0)
        (void)!write(wake[1], "", 1);
}

void platform_close(void)
{
    if (store) {
        put("DNS", NULL);
        put("IPv4", NULL);
        CFRelease(store);
        store = NULL;
    }
    // With the last descriptor the interface goes, and its routes with it.
    pthread_rwlock_wrlock(&writing);
    if (device >= 0)
        close(device);
    device = -1;
    device_index = 0;
    pthread_rwlock_unlock(&writing);
}

const char* platform_interface(void) { return device_name; }
