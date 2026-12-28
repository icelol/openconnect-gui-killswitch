// SPDX-License-Identifier: GPL-2.0-or-later
// Two mistakes are bad here. Something that leads nowhere taken for a way out
// is an unknown network, and closes the office for everybody who has it. A way
// out that is not noticed leaves a second connection open.
#include "NetworkLinksRules.h"

#include <QHash>
#include <algorithm>
#include <climits>

namespace LinkRules {
using Office::Link;

namespace {

// The firewall refuses a longer list as a whole.
constexpr int neighbourLimit = 32;
// Windows counts the silence of a neighbour in steps of this length.
constexpr quint32 silenceStepMs = 500;

bool version4(const QHostAddress& address) { return address.protocol() == QHostAddress::IPv4Protocol; }
QHostAddress addressOf(const QString& entry) { return QHostAddress(entry.section(QLatin1Char('/'), 0, 0)); }

// The addresses that lead further than the own cable: IPv4 first, apart from
// that in the order of the system.
QStringList named(const QStringList& all)
{
    QStringList result;
    for (const bool first : { true, false })
        for (const auto& entry : all) {
            const auto address = addressOf(entry);
            if (!address.isLinkLocal() && version4(address) == first) result << entry;
        }
    return result;
}

bool hasKind(const QStringList& addresses, bool wanted4)
{
    return std::any_of(addresses.begin(), addresses.end(), [&](const QString& entry) { return version4(addressOf(entry)) == wanted4; });
}

bool hasUplink(const QList<Link>& links)
{
    return std::any_of(links.begin(), links.end(), [](const Link& link) { return link.kind == Link::Kind::Uplink; });
}

// The same order every time, and not more than the firewall takes: what has no
// address goes first, then what came last.
QList<Link> finished(QList<Link> links)
{
    std::sort(links.begin(), links.end(), [](const Link& a, const Link& b) { return a.id < b.id; });
    auto spare = std::count_if(links.begin(), links.end(), [](const Link& link) { return link.kind != Link::Kind::Uplink; }) - neighbourLimit;
    for (const bool withoutAddress : { true, false })
        for (auto i = links.size() - 1; i >= 0 && spare > 0; --i)
            if (links.at(i).kind != Link::Kind::Uplink && links.at(i).addresses.isEmpty() == withoutAddress) { links.removeAt(i); --spare; }
    return links;
}

// --- macOS -------------------------------------------------------------------

// One line of the network settings, and what became of it.
struct Service {
    QString id;
    int rank = INT_MAX;
    QVariantMap port, setup4, setup6; // as it was set up
    QVariantMap now4, now6;           // as it works now

    QString interfaceName() const
    {
        for (const auto& now : { now4, now6 }) if (now.contains("InterfaceName")) return now.value("InterfaceName").toString();
        // The device of a dial-up connection is the one below it (PPPoE over "en5").
        return port.value("Type").toString() == QLatin1String("PPP") ? QString() : port.value("DeviceName").toString();
    }
    // The other kinds of PPP are VPNs.
    bool dialUp() const { const auto kind = port.value("SubType").toString(); return kind == QLatin1String("PPPoE") || kind == QLatin1String("PPPSerial"); }
    bool typedIn() const
    {
        for (const auto& setup : { setup4, setup6 }) {
            const auto method = setup.value("ConfigMethod").toString();
            if (method == QLatin1String("Manual") || method == QLatin1String("INFORM")) return true;
        }
        return false;
    }
};

// In the order in which the system prefers them.
QList<Service> servicesOf(const QVariantMap& store)
{
    QHash<QString, Service> found;
    for (auto entry = store.begin(); entry != store.end(); ++entry) {
        const auto part = entry.key().split(QLatin1Char('/')); // "State:/Network/Service/<id>/IPv4"
        if (part.size() != 5 || part.at(2) != QLatin1String("Service")) continue;
        const bool now = part.at(0) == QLatin1String("State:");
        const auto values = entry.value().toMap();
        auto& service = found[part.at(3)];
        service.id = part.at(3);
        if (part.at(4) == QLatin1String("IPv4")) (now ? service.now4 : service.setup4) = values;
        else if (part.at(4) == QLatin1String("IPv6")) (now ? service.now6 : service.setup6) = values;
        else if (part.at(4) == QLatin1String("Interface") && !now) service.port = values;
    }
    const auto order = store.value("Setup:/Network/Global/IPv4").toMap().value("ServiceOrder").toStringList();
    auto services = found.values();
    for (auto& service : services) if (const auto rank = order.indexOf(service.id); rank >= 0) service.rank = int(rank);
    std::sort(services.begin(), services.end(), [](const Service& a, const Service& b) { return a.rank != b.rank ? a.rank < b.rank : a.id < b.id; });
    return services;
}

QHostAddress routerOf(const QVariantMap& now)
{
    // IPv4 wrapped into the IPv6 of a network that has nothing else: its router
    // is made up, the real one is with IPv6.
    if (now.value("CLAT46").toBool()) return {};
    QHostAddress router(now.value("Router").toString());
    router.setScopeId({});
    return router;
}

QString hardwareText(const QString& text)
{
    QByteArray bytes;
    for (const auto& part : text.split(QLatin1Char(':'))) { // digits may be missing: "a:b:c:d:e:f"
        bool fine = false;
        const auto value = part.toUInt(&fine, 16);
        if (!fine || value > 0xff) return {};
        bytes += char(value);
    }
    return hardwareAddress(bytes);
}

void choosePrimary(QList<Link>& links, const QVariantMap& store, const QList<Service>& services)
{
    // The system's own choice, unless a tunnel has it at the moment. Then the
    // one it would choose without: the first in the order of the services.
    QStringList order { store.value("State:/Network/Global/IPv4").toMap().value("PrimaryInterface").toString() };
    for (const auto& service : services) order << service.interfaceName();
    Link* best = nullptr;
    qsizetype place = 0;
    for (auto& link : links) {
        if (link.kind != Link::Kind::Uplink) continue;
        const auto found = order.indexOf(link.name), its = found < 0 ? order.size() : found;
        if (!best || its < place || (its == place && link.id < best->id)) { best = &link; place = its; }
    }
    if (best) best->primary = true;
}

// --- Windows -----------------------------------------------------------------

enum : quint32 { Ethernet = 6, Ppp = 23, Loopback = 24, Virtual = 53, Wireless = 71, TunnelType = 131, Mobile = 243, Mobile2 = 244 };

// The switch of Hyper-V and WSL and the networks of other virtual machines. The
// switch may be the way out itself, when the cable was handed over to it.
bool forMachines(const WindowsAdapter& adapter)
{
    if (adapter.name.startsWith(QLatin1String("vEthernet"), Qt::CaseInsensitive)) return true;
    for (const auto maker : { "Hyper-V", "VMware", "VirtualBox" })
        if (adapter.description.contains(QLatin1String(maker), Qt::CaseInsensitive)) return true;
    return false;
}

bool isTunnel(const WindowsAdapter& adapter)
{
    switch (adapter.type) {
    case Ppp: case Virtual: case TunnelType: return true;
    case Wireless: case Mobile: case Mobile2: return false; // also the hotspot of this computer
    default: return !adapter.hardware && !forMachines(adapter);
    }
}

} // namespace

QString hardwareAddress(const QByteArray& bytes)
{
    // The last one is what macOS shows to a program that must not know the real one.
    for (const auto nobody : { "000000000000", "ffffffffffff", "020000000000" }) if (bytes == QByteArray::fromHex(nobody)) return {};
    if (bytes.size() != 6) return {};
    return QString::fromLatin1(bytes.toHex(':'));
}

bool routerIsDevice(const Link& link)
{
    return !link.router.isEmpty()
        && std::none_of(link.addresses.begin(), link.addresses.end(), [&](const QString& entry) { return addressOf(entry) == QHostAddress(link.router); });
}

QList<Link> links(const MacState& state, const QString& ownTunnel, bool* incomplete)
{
    static const QStringList tunnels { "utun", "ipsec", "ppp", "tun", "tap", "gif", "stf" };
    static const QStringList cables { "en", "bond", "vlan" }; // and radio
    if (incomplete) *incomplete = false;
    const auto services = servicesOf(state.store);
    QList<Link> result;
    for (const auto& port : state.interfaces) {
        if (!port.up || port.loopback || !port.index || port.addresses.isEmpty() || port.name == ownTunnel) continue;
        auto kind = port.name;
        while (!kind.isEmpty() && kind.back().isDigit()) kind.chop(1);
        Link link;
        link.name = port.name;
        link.id = link.index = port.index;
        link.addresses = named(port.addresses);

        QList<Service> own;
        bool dialUp = kind == QLatin1String("pdp_ip"); // a built-in modem
        for (const auto& service : services) if (service.interfaceName() == port.name) { own << service; dialUp |= service.dialUp(); }
        if (!dialUp && (port.pointToPoint || tunnels.contains(kind))) {
            link.kind = Link::Kind::Tunnel;
            result << link;
            continue;
        }
        // The cable was pulled or the radio lost the network; the address stays
        // for a few seconds longer.
        const auto carrier = state.store.value("State:/Network/Interface/" + port.name + "/Link").toMap().value("Active");
        if (cables.contains(kind) && carrier.isValid() && !carrier.toBool()) continue;
        if (dialUp && link.addresses.isEmpty()) continue; // still dialling

        const bool has4 = hasKind(link.addresses, true), has6 = hasKind(link.addresses, false);
        QHostAddress router;
        for (const auto& service : std::as_const(own)) {
            if (!has4 || !router.isNull()) break;
            router = routerOf(service.now4);
            if (!router.isNull() && QHostAddress(service.now4.value("ARPResolvedIPAddress").toString()) == router)
                link.hardware = hardwareText(service.now4.value("ARPResolvedHardwareAddress").toString());
        }
        for (const auto& service : std::as_const(own)) if (has6 && router.isNull()) router = routerOf(service.now6);
        // Set up past the settings of the system: only the kernel knows the router.
        if (cables.contains(kind))
            for (const bool wanted4 : { true, false })
                for (const auto& route : state.routes)
                    if (router.isNull() && route.index == port.index && (wanted4 ? has4 : has6) && version4(route.router) == wanted4) router = route.router;

        if (!router.isNull() || dialUp) {
            link.router = router.toString();
            const bool device = !port.pointToPoint && routerIsDevice(link);
            if (!device) link.hardware.clear();
            for (const auto& route : state.routes)
                if (device && link.hardware.isEmpty() && route.index == port.index && route.destination == router) link.hardware = route.hardware;
            if (incomplete) *incomplete |= device && link.hardware.isEmpty();
            // Nobody knows where the address of a connection without settings came from.
            link.automatic = false;
            for (const auto& service : std::as_const(own)) link.automatic |= !service.port.isEmpty();
            for (const auto& service : std::as_const(own)) link.automatic &= !service.typedIn();
        } else {
            link.kind = Link::Kind::Neighbour;
            // While the system still looks for an address, nobody knows what this
            // will be. Left out it stays closed until there is news.
            bool settled = own.isEmpty() || !link.addresses.isEmpty();
            for (const auto& service : std::as_const(own)) settled &= service.setup4.isEmpty() || !service.now4.isEmpty();
            if (!settled) continue;
        }
        result << link;
    }
    choosePrimary(result, state.store, services);
    return finished(result);
}

QList<Link> links(const WindowsState& state, const QString& ownTunnel)
{
    // The default route of an adapter that the system would take: IPv4 first, then the cheapest.
    const auto before = [](const WindowsRoute& a, const WindowsRoute& b) {
        return version4(a.destination) != version4(b.destination) ? version4(a.destination) : a.metric < b.metric;
    };
    const auto wayOut = [&](const WindowsAdapter& adapter, const QStringList& addresses) {
        const WindowsRoute* best = nullptr;
        for (const auto& route : state.routes)
            if (route.luid == adapter.luid && route.prefix == 0 && hasKind(addresses, version4(route.destination)) && (!best || before(route, *best))) best = &route;
        return best;
    };

    QList<Link> result;
    QHash<quint64, WindowsAdapter> adapters;
    QHash<quint64, WindowsRoute> ways;
    bool cable = false; // a real adapter that has an address
    for (const auto& adapter : state.adapters) {
        if (!adapter.up || adapter.type == Loopback) continue;
        if (!ownTunnel.isEmpty() && (!adapter.name.compare(ownTunnel, Qt::CaseInsensitive) || !adapter.description.compare(ownTunnel, Qt::CaseInsensitive))) continue;
        Link link;
        link.name = adapter.name;
        link.id = adapter.luid;
        link.index = adapter.index;
        link.addresses = named(adapter.addresses);
        link.automatic = adapter.automatic;
        if (link.addresses.isEmpty()) continue;
        const auto way = wayOut(adapter, link.addresses);
        if (way) ways.insert(link.id, *way);
        link.kind = isTunnel(adapter) ? Link::Kind::Tunnel : way ? Link::Kind::Uplink : Link::Kind::Neighbour;
        cable |= adapter.hardware;
        adapters.insert(link.id, adapter);
        result << link;
    }

    // Some VPNs take the default route away from the real adapter and leave it
    // only the way to their own server.
    const bool taken = std::any_of(state.routes.begin(), state.routes.end(), [](const WindowsRoute& route) { return route.prefix == 0; });
    if (!hasUplink(result) && taken)
        for (auto& link : result)
            for (const auto& route : state.routes) {
                if (link.kind != Link::Kind::Neighbour || !adapters.value(link.id).hardware || route.luid != link.id) continue;
                const bool near = std::any_of(link.addresses.begin(), link.addresses.end(),
                    [&](const QString& entry) { return route.router.isInSubnet(QHostAddress::parseSubnet(entry)); });
                if (near) { ways.insert(link.id, route); link.kind = Link::Kind::Uplink; }
            }
    // PPPoE looks like a VPN here, and so do a network bridge, a team of
    // adapters and a driver that does not say what it drives. When nothing else
    // can be the way out, they are: such a computer could not be opened at all.
    if (!hasUplink(result))
        for (auto& link : result) {
            const auto type = adapters.value(link.id).type;
            if (ways.contains(link.id) && (type == Ppp || (type == Ethernet && !cable))) link.kind = Link::Kind::Uplink;
        }

    Link* best = nullptr;
    for (auto& link : result) {
        if (link.kind != Link::Kind::Uplink) continue;
        const auto way = ways.value(link.id);
        link.router = way.router.toString();
        if (routerIsDevice(link))
            for (const auto& neighbour : state.neighbours) {
                // An older entry can be left from another network whose router had the same address.
                const bool heardHere = neighbour.silence + quint64(silenceStepMs) <= quint64(way.age) * 1000;
                if (neighbour.luid == link.id && neighbour.address == way.router && heardHere) link.hardware = neighbour.hardware;
            }
        if (!best || before(way, ways.value(best->id)) || (!before(ways.value(best->id), way) && link.id < best->id)) best = &link;
    }
    if (best) best->primary = true;
    return finished(result);
}

WayToServer wayToServer(const QList<WindowsRoute>& routes, const QHostAddress& server, const Link& link)
{
    const QHostAddress router(link.router);
    WayToServer result;
    if (server.isNull() || router.isNull() || server.protocol() != router.protocol()) return result;
    result.missing = true;
    for (const auto& route : routes) {
        // One without a router belongs to an address of this computer.
        if (route.destination != server || route.prefix != (version4(server) ? 32 : 128) || route.router.isNull()) continue;
        if (route.luid == link.id && route.router == router) result.missing = false;
        else result.wrong << route;
    }
    return result;
}

} // namespace LinkRules
