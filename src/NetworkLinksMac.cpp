// SPDX-License-Identifier: GPL-2.0-or-later
// The connections of a Mac: addresses and hardware addresses from the kernel,
// the rest from the dynamic store of configd. Everybody may read both, and
// nothing is sent for it: configd looks for a router by itself.
#include "NetworkLinks.h"
#include "NetworkLinksNews.h"
#include "NetworkLinksRules.h"

#include <QElapsedTimer>
#include <QThread>
#include <SystemConfiguration/SystemConfiguration.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dispatch/dispatch.h>
#include <ifaddrs.h>
#include <iterator>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

namespace {

// An object of the system that has to be given back.
template <typename Type> struct Owned {
    explicit Owned(Type object) : value(object) {}
    ~Owned() { if (value) CFRelease(value); }
    Owned(const Owned&) = delete;
    Owned& operator=(const Owned&) = delete;
    const Type value;
};

CFArrayRef listOf(std::initializer_list<CFStringRef> entries)
{
    return CFArrayCreate(nullptr, reinterpret_cast<const void**>(const_cast<CFStringRef*>(std::data(entries))),
        CFIndex(entries.size()), &kCFTypeArrayCallBacks);
}

// The kinds of values that the dictionaries of configd consist of.
QVariant fromSystem(CFTypeRef value)
{
    const auto type = value ? CFGetTypeID(value) : 0;
    if (type == CFStringGetTypeID()) return QString::fromCFString(CFStringRef(value));
    if (type == CFBooleanGetTypeID()) return bool(CFBooleanGetValue(CFBooleanRef(value)));
    if (type == CFNumberGetTypeID()) {
        qint64 number = 0;
        CFNumberGetValue(CFNumberRef(value), kCFNumberSInt64Type, &number);
        return number;
    }
    if (type == CFArrayGetTypeID()) {
        QVariantList list;
        const auto array = CFArrayRef(value);
        for (CFIndex i = 0; i < CFArrayGetCount(array); ++i) list << fromSystem(CFArrayGetValueAtIndex(array, i));
        return list;
    }
    if (type == CFDictionaryGetTypeID()) {
        QVariantMap map;
        CFDictionaryApplyFunction(CFDictionaryRef(value), [](const void* key, const void* entry, void* into) {
            if (CFGetTypeID(key) == CFStringGetTypeID())
                static_cast<QVariantMap*>(into)->insert(QString::fromCFString(CFStringRef(key)), fromSystem(entry));
        }, &map);
        return map;
    }
    return {};
}

QVariantMap readStore(SCDynamicStoreRef store)
{
    // Without the store the kernel still tells which connections have a router.
    if (!store) return {};
    const Owned<CFArrayRef> keys(listOf({ CFSTR("State:/Network/Global/IPv4"), CFSTR("Setup:/Network/Global/IPv4") }));
    const Owned<CFArrayRef> patterns(listOf({ CFSTR("State:/Network/Service/[^/]+/(IPv4|IPv6)"),
        CFSTR("Setup:/Network/Service/[^/]+/(IPv4|IPv6|Interface)"), CFSTR("State:/Network/Interface/[^/]+/Link") }));
    const Owned<CFDictionaryRef> values(SCDynamicStoreCopyMultiple(store, keys.value, patterns.value));
    return fromSystem(values.value).toMap();
}

// The system shortens addresses and masks: only the first "sa_len" bytes are there.
sockaddr_storage whole(const void* address, qsizetype available)
{
    sockaddr_storage storage {};
    const auto length = std::min({ qsizetype(*static_cast<const quint8*>(address)), available, qsizetype(sizeof(storage)) });
    std::memcpy(&storage, address, size_t(length));
    return storage;
}

QHostAddress addressFrom(const sockaddr_storage& storage)
{
    if (storage.ss_family == AF_INET) return QHostAddress(ntohl(reinterpret_cast<const sockaddr_in&>(storage).sin_addr.s_addr));
    if (storage.ss_family != AF_INET6) return {};
    auto bytes = reinterpret_cast<const sockaddr_in6&>(storage).sin6_addr;
    // The kernel keeps the interface of a link-local address inside of it.
    if (IN6_IS_ADDR_LINKLOCAL(&bytes)) bytes.s6_addr[2] = bytes.s6_addr[3] = 0;
    return QHostAddress(bytes.s6_addr);
}

// A mask has no kind of its own: it is read like the address it belongs to.
int prefixLength(const sockaddr_storage& mask, bool version6)
{
    const auto bytes = reinterpret_cast<const quint8*>(&mask) + (version6 ? offsetof(sockaddr_in6, sin6_addr) : offsetof(sockaddr_in, sin_addr));
    int bits = 0;
    for (int i = 0; i < (version6 ? 16 : 4); ++i) bits += int(qPopulationCount(bytes[i]));
    return bits;
}

QList<LinkRules::MacInterface> readInterfaces()
{
    QList<LinkRules::MacInterface> result;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0) return result;
    for (auto entry = list; entry; entry = entry->ifa_next) {
        if (!entry->ifa_addr) continue;
        const auto name = QString::fromLatin1(entry->ifa_name);
        auto one = std::find_if(result.begin(), result.end(), [&](const auto& known) { return known.name == name; });
        if (one == result.end()) {
            LinkRules::MacInterface fresh;
            fresh.name = name;
            fresh.up = entry->ifa_flags & IFF_UP;
            fresh.loopback = entry->ifa_flags & IFF_LOOPBACK;
            fresh.pointToPoint = entry->ifa_flags & IFF_POINTOPOINT;
            one = result.insert(result.end(), fresh);
        }
        if (entry->ifa_addr->sa_family == AF_LINK) one->index = reinterpret_cast<const sockaddr_dl*>(entry->ifa_addr)->sdl_index;
        const auto address = addressFrom(whole(entry->ifa_addr, sizeof(sockaddr_storage)));
        if (address.isNull()) continue;
        const bool version6 = address.protocol() == QHostAddress::IPv6Protocol;
        const int prefix = entry->ifa_netmask ? prefixLength(whole(entry->ifa_netmask, sizeof(sockaddr_storage)), version6) : version6 ? 128 : 32;
        one->addresses << address.toString() + QLatin1Char('/') + QString::number(prefix);
    }
    ::freeifaddrs(list);
    return result;
}

// The ways through a router and the neighbours with a hardware address.
QByteArray readRoutes()
{
    int question[] = { CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_FLAGS, RTF_GATEWAY | RTF_LLINFO };
    // The table can grow between the two calls.
    for (int attempt = 0; attempt < 5; ++attempt) {
        size_t size = 0;
        if (::sysctl(question, std::size(question), nullptr, &size, nullptr, 0) != 0) return {};
        size += size / 4 + 1024;
        QByteArray table(qsizetype(size), '\0');
        if (::sysctl(question, std::size(question), table.data(), &size, nullptr, 0) == 0) return table.left(qsizetype(size));
        if (errno != ENOMEM) return {};
    }
    return {};
}

} // namespace

QList<LinkRules::MacRoute> LinkRules::parseRoutes(const QByteArray& table)
{
    QList<MacRoute> result;
    rt_msghdr header;
    for (qsizetype at = 0; at + qsizetype(sizeof(header)) <= table.size(); at += header.rtm_msglen) {
        std::memcpy(&header, table.constData() + at, sizeof(header));
        const auto end = at + header.rtm_msglen;
        if (header.rtm_msglen < sizeof(header) || end > table.size()) break;
        if (header.rtm_version != RTM_VERSION) continue;
        // Behind the header, always in the same order, the addresses that are there.
        sockaddr_storage parts[RTAX_MAX] {};
        auto next = at + qsizetype(sizeof(header));
        for (int i = 0; i < RTAX_MAX && next < end; ++i) {
            if (!(header.rtm_addrs & (1 << i))) continue;
            parts[i] = whole(table.constData() + next, end - next);
            // In steps of four bytes; an empty one takes four as well.
            next += std::max<qsizetype>(4, (qsizetype(quint8(table.at(next))) + 3) & ~qsizetype(3));
        }
        MacRoute route;
        route.index = header.rtm_index;
        route.destination = addressFrom(parts[RTAX_DST]);
        const auto& gateway = parts[RTAX_GATEWAY];
        if (gateway.ss_family == AF_LINK) {
            const auto& device = reinterpret_cast<const sockaddr_dl&>(gateway);
            const qsizetype before = offsetof(sockaddr_dl, sdl_data) + device.sdl_nlen;
            if (before + device.sdl_alen <= qsizetype(sizeof(gateway)))
                route.hardware = hardwareAddress(QByteArray(reinterpret_cast<const char*>(&gateway) + before, device.sdl_alen));
            if (!route.destination.isNull() && !route.hardware.isEmpty()) result << route;
            continue;
        }
        // Not "0.0.0.0/1", which VPNs like: it has the same address as the default route.
        const bool version6 = route.destination.protocol() == QHostAddress::IPv6Protocol;
        const bool everything = route.destination == QHostAddress(version6 ? QHostAddress::AnyIPv6 : QHostAddress::AnyIPv4)
            && prefixLength(parts[RTAX_NETMASK], version6) == 0;
        route.router = addressFrom(gateway);
        route.destination.clear();
        if (everything && !route.router.isNull()) result << route;
    }
    return result;
}

QList<Office::Link> LinkRules::readLinks(const QString& ownTunnel, int waitMs)
{
    QElapsedTimer clock;
    clock.start();
    const Owned<SCDynamicStoreRef> store(SCDynamicStoreCreate(nullptr, CFSTR("OpenConnect-GUI-KillSwitch"), nullptr, nullptr));
    for (;;) {
        MacState state;
        state.interfaces = readInterfaces();
        state.routes = parseRoutes(readRoutes());
        state.store = readStore(store.value);
        bool incomplete = false;
        const auto found = links(state, ownTunnel, &incomplete);
        if (!incomplete || clock.elapsed() >= waitMs) return found;
        QThread::msleep(25);
    }
}

struct NetworkLinks::Watch {
    explicit Watch(NetworkLinks* links) : news(links, [links] { emit links->changed(); }) {}
    ~Watch()
    {
        if (store) SCDynamicStoreSetDispatchQueue(store, nullptr);
        if (store) CFRelease(store);
        if (queue) dispatch_release(queue);
    }
    Watch(const Watch&) = delete;
    Watch& operator=(const Watch&) = delete;

    bool start()
    {
        SCDynamicStoreContext context { 0, news.context(), nullptr, nullptr, nullptr };
        store = SCDynamicStoreCreate(nullptr, CFSTR("OpenConnect-GUI-KillSwitch"),
            [](SCDynamicStoreRef, CFArrayRef, void* whom) { NetworkNews::ring(whom); }, &context);
        queue = dispatch_queue_create("network-links", DISPATCH_QUEUE_SERIAL);
        const Owned<CFArrayRef> patterns(listOf({ CFSTR("State:/Network/Interface"), CFSTR("State:/Network/Interface/[^/]+/(Link|IPv4|IPv6)"),
            CFSTR("State:/Network/Service/[^/]+/(IPv4|IPv6)"), CFSTR("State:/Network/Global/(IPv4|IPv6)"),
            CFSTR("Setup:/Network/Service/[^/]+/(IPv4|IPv6|Interface)"), CFSTR("Setup:/Network/Global/IPv4"),
            CFSTR("State:/IOKit/SystemPowerCapabilities") })); // falling asleep and waking up
        return store && queue && SCDynamicStoreSetNotificationKeys(store, nullptr, patterns.value) && SCDynamicStoreSetDispatchQueue(store, queue);
    }

    NetworkNews news;
    SCDynamicStoreRef store = nullptr;
    dispatch_queue_t queue = nullptr;
};

NetworkLinks::NetworkLinks(QObject* parent) : QObject(parent) {}
NetworkLinks::~NetworkLinks() = default;

bool NetworkLinks::start(QString& error)
{
    if (m_watch) return true;
    auto watch = std::make_unique<Watch>(this);
    if (!watch->start()) {
        error = QStringLiteral("macOS does not tell about changes of the network: %1").arg(QString::fromUtf8(SCErrorString(SCError())));
        return false;
    }
    m_watch = std::move(watch);
    return true;
}

QList<Office::Link> NetworkLinks::read(const QString& ownTunnel, bool patient)
{
    return LinkRules::readLinks(ownTunnel, patient ? 1000 : 0);
}
