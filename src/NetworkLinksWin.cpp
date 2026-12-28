// SPDX-License-Identifier: GPL-2.0-or-later
// The connections of a Windows computer, from the IP Helper of the system.
#include "NetworkLinks.h"
#include "NetworkLinksNews.h"
#include "NetworkLinksRules.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <algorithm>
#include <iterator>
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
// clang-format on
#include <vector>

namespace {

QHostAddress addressFrom(const SOCKADDR_INET& from)
{
    if (from.si_family == AF_INET) return QHostAddress(ntohl(from.Ipv4.sin_addr.s_addr));
    if (from.si_family == AF_INET6) return QHostAddress(from.Ipv6.sin6_addr.s6_addr);
    return {};
}

QString hardwareOf(const MIB_IPNET_ROW2& row)
{
    return LinkRules::hardwareAddress(QByteArray(reinterpret_cast<const char*>(row.PhysicalAddress),
        qsizetype(std::min<size_t>(row.PhysicalAddressLength, sizeof(row.PhysicalAddress)))));
}

LinkRules::WindowsState readState()
{
    LinkRules::WindowsState state;
    std::vector<BYTE> buffer;
    ULONG size = 32 * 1024, result = ERROR_BUFFER_OVERFLOW;
    // The list can grow between two calls.
    for (int attempt = 0; attempt < 5 && result == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buffer.resize(size);
        result = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
    }
    if (result != NO_ERROR) return state;
    QHash<quint64, const IP_ADAPTER_ADDRESSES*> adapters;
    for (auto entry = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data()); entry; entry = entry->Next) {
        LinkRules::WindowsAdapter adapter;
        adapter.name = QString::fromWCharArray(entry->FriendlyName);
        adapter.description = QString::fromWCharArray(entry->Description);
        adapter.luid = entry->Luid.Value;
        adapter.index = entry->IfIndex ? entry->IfIndex : entry->Ipv6IfIndex;
        adapter.type = entry->IfType;
        adapter.up = entry->OperStatus == IfOperStatusUp;
        for (auto own = entry->FirstUnicastAddress; own; own = own->Next) {
            // The system still looks whether somebody else has a new address, and
            // nothing can be sent from it before. There is news afterwards.
            if (own->DadState != IpDadStatePreferred && own->DadState != IpDadStateDeprecated) continue;
            const auto address = addressFrom(*reinterpret_cast<const SOCKADDR_INET*>(own->Address.lpSockaddr));
            if (address.isNull() || address.isLinkLocal()) continue;
            adapter.addresses << address.toString() + QLatin1Char('/') + QString::number(own->OnLinkPrefixLength);
            adapter.automatic &= own->PrefixOrigin == IpPrefixOriginDhcp || own->PrefixOrigin == IpPrefixOriginRouterAdvertisement;
        }
        MIB_IF_ROW2 row {};
        row.InterfaceLuid = entry->Luid;
        // A phone over Bluetooth is a device as well (NdisPhysicalMediumBluetooth).
        // An adapter that is just going away counts as one, too: closed.
        adapter.hardware = GetIfEntry2(&row) != NO_ERROR || row.InterfaceAndOperStatusFlags.HardwareInterface || int(row.PhysicalMediumType) == 10;
        adapters.insert(adapter.luid, entry);
        state.adapters << adapter;
    }

    MIB_IPFORWARD_TABLE2* table = nullptr;
    if (GetIpForwardTable2(AF_UNSPEC, &table) != NO_ERROR) return state;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        const auto adapter = adapters.value(row.InterfaceLuid.Value);
        const auto router = addressFrom(row.NextHop);
        const bool version6 = row.DestinationPrefix.Prefix.si_family == AF_INET6;
        LinkRules::WindowsRoute route;
        if (router != QHostAddress(version6 ? QHostAddress::AnyIPv6 : QHostAddress::AnyIPv4)) route.router = router;
        route.prefix = row.DestinationPrefix.PrefixLength;
        const bool single = route.prefix == (version6 ? 128 : 32) && !route.router.isNull();
        if (!adapter || (route.prefix != 0 && !single)) continue;
        route.luid = row.InterfaceLuid.Value;
        route.destination = addressFrom(row.DestinationPrefix.Prefix);
        route.metric = row.Metric + (version6 ? adapter->Ipv6Metric : adapter->Ipv4Metric);
        route.age = row.Age;
        state.routes << route;
    }
    FreeMibTable(table);

    MIB_IPNET_TABLE2* neighbours = nullptr;
    if (GetIpNetTable2(AF_UNSPEC, &neighbours) != NO_ERROR) return state;
    for (ULONG i = 0; i < neighbours->NumEntries; ++i) {
        const auto& row = neighbours->Table[i];
        const auto hardware = row.State > NlnsIncomplete ? hardwareOf(row) : QString();
        if (hardware.isEmpty()) continue;
        // One that was typed in is never heard.
        state.neighbours << LinkRules::WindowsNeighbour { row.InterfaceLuid.Value, addressFrom(row.Address), hardware,
            row.State == NlnsPermanent ? 0 : quint32(row.ReachabilityTime.LastReachable) };
    }
    FreeMibTable(neighbours);
    return state;
}

SOCKADDR_INET systemAddress(const QHostAddress& address)
{
    SOCKADDR_INET result {};
    if (address.protocol() == QHostAddress::IPv4Protocol) {
        result.Ipv4.sin_family = AF_INET;
        result.Ipv4.sin_addr.s_addr = htonl(address.toIPv4Address());
    } else {
        const auto bytes = address.toIPv6Address();
        result.Ipv6.sin6_family = AF_INET6;
        std::copy(std::begin(bytes.c), std::end(bytes.c), result.Ipv6.sin6_addr.s6_addr);
    }
    return result;
}

// Lets Windows look for the router now, whatever it knows already. That costs
// one packet which never leaves the own network.
QString lookFor(const Office::Link& link)
{
    MIB_IPNET_ROW2 row {};
    row.InterfaceLuid.Value = link.id;
    row.Address = systemAddress(QHostAddress(link.router));
    return ResolveIpNetEntry2(&row, nullptr) == NO_ERROR ? hardwareOf(row) : QString();
}

template <typename Row> VOID NETIOAPI_API_ told(PVOID whom, Row*, MIB_NOTIFICATION_TYPE) { NetworkNews::ring(whom); }

// DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS and DEVICE_NOTIFY_CALLBACK, which the
// headers of MinGW do not have.
struct PowerSubscription {
    ULONG(CALLBACK* callback)(PVOID whom, ULONG event, PVOID setting);
    PVOID whom;
};
constexpr DWORD powerCallback = 2;
ULONG CALLBACK power(PVOID whom, ULONG, PVOID)
{
    NetworkNews::ring(whom);
    return ERROR_SUCCESS;
}

} // namespace

QList<Office::Link> LinkRules::readLinks(const QString& ownTunnel, int waitMs)
{
    auto found = links(readState(), ownTunnel);
    for (auto& link : found)
        if (waitMs > 0 && link.hardware.isEmpty() && routerIsDevice(link)) link.hardware = lookFor(link);
    return found;
}

struct NetworkLinks::Watch {
    explicit Watch(NetworkLinks* links) : news(links, [links] { emit links->changed(); }), subscription { power, news.context() } {}
    ~Watch()
    {
        // Each call waits for a callback that is running at the moment.
        for (const auto handle : handles) if (handle) CancelMibChangeNotify2(handle);
        if (sleep) UnregisterSuspendResumeNotification(sleep);
    }
    Watch(const Watch&) = delete;
    Watch& operator=(const Watch&) = delete;

    DWORD start()
    {
        auto result = NotifyUnicastIpAddressChange(AF_UNSPEC, told<MIB_UNICASTIPADDRESS_ROW>, news.context(), FALSE, &handles[0]);
        if (result == NO_ERROR) result = NotifyIpInterfaceChange(AF_UNSPEC, told<MIB_IPINTERFACE_ROW>, news.context(), FALSE, &handles[1]);
        if (result == NO_ERROR) result = NotifyRouteChange2(AF_UNSPEC, told<MIB_IPFORWARD_ROW2>, news.context(), FALSE, &handles[2]);
        // Falling asleep and waking up. The connections change then anyway, so
        // nothing is lost when Windows refuses this one.
        if (result == NO_ERROR) sleep = RegisterSuspendResumeNotification(&subscription, powerCallback);
        return result;
    }

    NetworkNews news;
    PowerSubscription subscription;
    HANDLE handles[3] {};
    HPOWERNOTIFY sleep = nullptr;
};

NetworkLinks::NetworkLinks(QObject* parent) : QObject(parent) {}
NetworkLinks::~NetworkLinks() = default;

bool NetworkLinks::start(QString& error)
{
    if (m_watch) return true;
    auto watch = std::make_unique<Watch>(this);
    if (const auto result = watch->start(); result != NO_ERROR) {
        error = QStringLiteral("Windows does not tell about changes of the network: error %1").arg(result);
        return false;
    }
    m_watch = std::move(watch);
    return true;
}

QList<Office::Link> NetworkLinks::read(const QString& ownTunnel, bool patient)
{
    return LinkRules::readLinks(ownTunnel, patient ? 1000 : 0);
}

QString NetworkLinks::leadTo(const QString& vpnServer, const Office::Link& link)
{
    const QHostAddress server(vpnServer);
    const auto way = LinkRules::wayToServer(readState().routes, server, link);
    const auto row = [&](quint64 adapter, const QHostAddress& router) {
        MIB_IPFORWARD_ROW2 result;
        InitializeIpForwardEntry(&result);
        result.InterfaceLuid.Value = adapter;
        result.DestinationPrefix.Prefix = systemAddress(server);
        result.DestinationPrefix.PrefixLength = server.protocol() == QHostAddress::IPv4Protocol ? 32 : 128;
        result.NextHop = systemAddress(router);
        result.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
        return result;
    };
    if (way.wrong.isEmpty() && !way.missing) return {};
    // The new one first: without any the next packet would go into the tunnel.
    const auto fresh = row(link.id, QHostAddress(link.router));
    const auto added = way.missing ? CreateIpForwardEntry2(&fresh) : DWORD(NO_ERROR);
    int removed = 0;
    if (added == NO_ERROR || added == ERROR_OBJECT_ALREADY_EXISTS)
        for (const auto& wrong : way.wrong) {
            const auto old = row(wrong.luid, wrong.router);
            removed += DeleteIpForwardEntry2(&old) == NO_ERROR;
        }
    return added != NO_ERROR && added != ERROR_OBJECT_ALREADY_EXISTS
        ? QStringLiteral("Another network: the way to the VPN server could not be changed (error %1)").arg(added)
        : QStringLiteral("Another network: the way to the VPN server leads through its router now (added %1, removed %2)").arg(int(way.missing)).arg(removed);
}
