// SPDX-License-Identifier: GPL-2.0-or-later
// What counts as a way out, a neighbour or a tunnel, with made-up computers of
// both systems; the news of changes; and one look at the real computer.
#include "NetworkLinks.h"
#include "NetworkLinksNews.h"
#include "NetworkLinksRules.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QSet>
#include <QSignalSpy>
#include <QTest>
#include <QThread>
#include <algorithm>
#include <atomic>
#include <functional>
#include <memory>
#include <thread>
#include <vector>
#ifdef Q_OS_MACOS
#include <cstring>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#else
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
// clang-format on
#endif

using namespace LinkRules;
using Office::Link;

namespace {

// One line for each connection, with everything that is not as usual.
QString say(const QList<Link>& links)
{
    QStringList lines;
    for (const auto& link : links) {
        QStringList words { link.name };
        words << (link.kind == Link::Kind::Uplink ? "uplink" : link.kind == Link::Kind::Tunnel ? "tunnel" : "neighbour");
        if (link.primary) words << "primary";
        words << link.addresses;
        if (!link.router.isEmpty()) words << "via" << link.router;
        if (!link.hardware.isEmpty()) words << "at" << link.hardware;
        if (link.kind == Link::Kind::Uplink && !link.automatic) words << "by-hand";
        lines << words.join(' ');
    }
    return lines.join('\n');
}

const QString routerDevice = QStringLiteral("00:00:5e:00:53:01");

// A Mac: what the kernel and configd say about it.
struct Mac {
    MacState state;
    QStringList order;

    Mac& port(const QString& name, const QStringList& addresses = {}, bool pointToPoint = false)
    {
        MacInterface one;
        one.name = name;
        one.index = quint32(state.interfaces.size() + 1);
        one.up = true;
        one.pointToPoint = pointToPoint;
        one.addresses = addresses;
        state.interfaces << one;
        return *this;
    }
    quint32 indexOf(const QString& name) const
    {
        for (const auto& one : state.interfaces) if (one.name == name) return one.index;
        return 0;
    }
    // A line of the network settings. "dialUp": the kind of a PPP connection.
    Mac& setUp(const QString& id, const QString& device, const QString& method = "DHCP", const QString& dialUp = {})
    {
        QVariantMap port { { "DeviceName", device }, { "Type", dialUp.isEmpty() ? "Ethernet" : "PPP" } };
        if (!dialUp.isEmpty()) port.insert("SubType", dialUp);
        state.store.insert("Setup:/Network/Service/" + id + "/Interface", port);
        state.store.insert("Setup:/Network/Service/" + id + "/IPv4", QVariantMap { { "ConfigMethod", method } });
        state.store.insert("Setup:/Network/Service/" + id + "/IPv6", QVariantMap { { "ConfigMethod", "Automatic" } });
        order << id;
        state.store.insert("Setup:/Network/Global/IPv4", QVariantMap { { "ServiceOrder", order } });
        return *this;
    }
    // What came out of it.
    Mac& now(const QString& id, const QString& device, const QString& address, const QString& router = {}, const QString& hardware = {})
    {
        const bool version6 = address.contains(':');
        QVariantMap values { { "InterfaceName", device }, { "Addresses", QStringList { address } } };
        if (!router.isEmpty()) values.insert("Router", router);
        if (!hardware.isEmpty()) { values.insert("ARPResolvedIPAddress", router); values.insert("ARPResolvedHardwareAddress", hardware); }
        state.store.insert("State:/Network/Service/" + id + (version6 ? "/IPv6" : "/IPv4"), values);
        return *this;
    }
    Mac& primary(const QString& device, bool version6 = false)
    {
        state.store.insert(version6 ? "State:/Network/Global/IPv6" : "State:/Network/Global/IPv4", QVariantMap { { "PrimaryInterface", device } });
        return *this;
    }
    Mac& carrier(const QString& device, bool active)
    {
        state.store.insert("State:/Network/Interface/" + device + "/Link", QVariantMap { { "Active", active } });
        return *this;
    }
    Mac& route(const QString& device, const QString& router)
    {
        state.routes << MacRoute { indexOf(device), {}, QHostAddress(router), {} };
        return *this;
    }
    Mac& neighbour(const QString& device, const QString& address, const QString& hardware)
    {
        state.routes << MacRoute { indexOf(device), QHostAddress(address), {}, hardware };
        return *this;
    }
    QString seen(const QString& ownTunnel = {}) const { return say(links(state, ownTunnel)); }
    bool incomplete() const
    {
        bool result = false;
        links(state, {}, &result);
        return result;
    }

    // Wi-Fi with a router, and what every Mac has besides.
    static Mac laptop()
    {
        Mac mac;
        mac.port("lo0", { "127.0.0.1/8", "::1/128", "fe80::1/64" }).port("gif0").port("en1").port("bridge0");
        mac.state.interfaces.first().loopback = true;
        mac.port("en0", { "fe80::10/64", "10.20.1.30/23" }).port("awdl0", { "fe80::11/64" }).port("llw0", { "fe80::11/64" });
        mac.port("utun0", { "fe80::12/64" }, true);
        mac.setUp("wifi", "en0").setUp("bridge", "bridge0").carrier("en0", true).carrier("en1", false);
        mac.now("wifi", "en0", "10.20.1.30", "10.20.0.1", routerDevice).primary("en0").route("en0", "10.20.0.1").route("utun0", "fe80::");
        return mac;
    }
};
const QString wifi = QStringLiteral("en0 uplink primary 10.20.1.30/23 via 10.20.0.1 at 00:00:5e:00:53:01");
const QString always = QStringLiteral("awdl0 neighbour\nllw0 neighbour\nutun0 tunnel");

// A Windows computer.
struct Pc {
    WindowsState state;
    enum Type : quint32 { Ethernet = 6, Ppp = 23, Loopback = 24, Virtual = 53, Wireless = 71, Tunnel = 131, Mobile = 243 };

    Pc& adapter(const QString& name, quint32 type, bool hardware, const QStringList& addresses, const QString& description = {})
    {
        WindowsAdapter one;
        one.name = name;
        one.description = description;
        one.luid = quint64(state.adapters.size() + 1);
        one.index = quint32(one.luid + 100);
        one.type = type;
        one.up = true;
        one.hardware = hardware;
        one.addresses = addresses;
        state.adapters << one;
        return *this;
    }
    // For the adapter that came last. "to": a single address, or everything.
    Pc& route(const QString& router, quint32 metric, const QString& to = {})
    {
        const bool version6 = (to.isEmpty() ? router : to).contains(':');
        const QHostAddress everything(version6 ? QHostAddress::AnyIPv6 : QHostAddress::AnyIPv4);
        state.routes << WindowsRoute { state.adapters.last().luid, to.isEmpty() ? everything : QHostAddress(to), to.isEmpty() ? 0 : version6 ? 128 : 32,
            QHostAddress(router), metric, 600 };
        return *this;
    }
    // Next to the adapter that came last.
    Pc& neighbour(const QString& address, const QString& hardware, quint32 silence = 0)
    {
        state.neighbours << WindowsNeighbour { state.adapters.last().luid, QHostAddress(address), hardware, silence };
        return *this;
    }
    QString seen(const QString& ownTunnel = {}) const { return say(links(state, ownTunnel)); }

    static Pc laptop()
    {
        Pc pc;
        pc.adapter("Loopback Pseudo-Interface 1", Loopback, false, { "127.0.0.1/8", "::1/128" }, "Software Loopback Interface 1");
        pc.adapter("Wi-Fi", Wireless, true, { "fe80::10/64", "10.20.1.30/23" }, "Wireless Adapter").route("10.20.0.1", 50);
        pc.adapter("Local Area Connection* 1", Wireless, false, { "169.254.3.4/16" }, "Microsoft Wi-Fi Direct Virtual Adapter");
        return pc;
    }
};
const QString wifiPc = QStringLiteral("Wi-Fi uplink primary 10.20.1.30/23 via 10.20.0.1");

// Threads of the system: each does "work" again and again until the end of the
// test, also of one that fails.
class System {
public:
    System(int threads, const std::function<void()>& work)
    {
        for (int i = 0; i < threads; ++i) m_threads.emplace_back([this, work] { while (!m_stop) work(); });
    }
    ~System()
    {
        m_stop = true;
        for (auto& one : m_threads) one.join();
    }
    System(const System&) = delete;
    System& operator=(const System&) = delete;

private:
    std::atomic<bool> m_stop { false };
    std::vector<std::thread> m_threads;
};
void rest(int microseconds) { std::this_thread::sleep_for(std::chrono::microseconds(microseconds)); }

} // namespace

class NetworkLinksTest : public QObject {
    Q_OBJECT
private slots:

    // --- macOS -----------------------------------------------------------------

    void anOrdinaryMac()
    {
        const auto mac = Mac::laptop();
        QCOMPARE(mac.seen(), wifi + '\n' + always);
        QVERIFY(!mac.incomplete());
        const auto link = links(mac.state, {}).first();
        QCOMPARE(link.index, mac.indexOf("en0"));
        QCOMPARE(link.id, quint64(link.index));
        QVERIFY(links(MacState {}, {}).isEmpty());
    }

    void aMacWithItsOwnTunnel()
    {
        // Our VPN has the default route and is the primary connection of the
        // system. It is left out, and Wi-Fi stays what it was.
        auto mac = Mac::laptop();
        mac.port("utun7", { "192.0.2.77/32" }, true).now("utun7", "utun7", "192.0.2.77", "192.0.2.77").primary("utun7");
        QCOMPARE(mac.seen("utun7"), wifi + '\n' + always);
        // Without its name it is somebody's tunnel, not a way out.
        QCOMPARE(mac.seen(), wifi + '\n' + always + "\nutun7 tunnel 192.0.2.77/32");
        QCOMPARE(mac.seen("utun70"), mac.seen());
    }

    void aMacWithOtherVpns()
    {
        auto mac = Mac::laptop();
        mac.port("utun4", { "198.51.100.9/32", "2001:db8:9::9/64" }, true).now("mesh", "utun4", "198.51.100.9", "198.51.100.9");
        mac.port("ipsec0", { "198.51.100.10/32" }, true).setUp("work", "ipsec0", "Automatic").now("work", "ipsec0", "198.51.100.10", "198.51.100.10");
        mac.port("ppp0", { "198.51.100.11/32" }, true).setUp("old", "en0", "PPP", "L2TP").now("old", "ppp0", "198.51.100.11", "198.51.100.1");
        mac.port("tap0", { "198.51.100.12/24" }).route("tap0", "198.51.100.1");
        mac.port("vpn0", { "198.51.100.13/32" }, true).route("vpn0", "198.51.100.1"); // a name of its own
        mac.primary("utun4");
        // One of them took the default route away from Wi-Fi in the kernel as well.
        mac.state.routes.removeIf([&](const MacRoute& route) { return route.index == mac.indexOf("en0"); });
        QCOMPARE(mac.seen(), wifi + '\n' + always + "\nutun4 tunnel 198.51.100.9/32 2001:db8:9::9/64\nipsec0 tunnel 198.51.100.10/32"
                                                    "\nppp0 tunnel 198.51.100.11/32\ntap0 tunnel 198.51.100.12/24\nvpn0 tunnel 198.51.100.13/32");
    }

    void severalWaysOutOfAMac()
    {
        // A docking station with two sockets and a phone over USB.
        auto mac = Mac::laptop();
        mac.port("en7", { "10.20.8.30/24" }).setUp("dock 1", "en7").now("dock 1", "en7", "10.20.8.30", "10.20.8.1");
        mac.port("en8", { "203.0.113.4/24" }).setUp("dock 2", "en8").now("dock 2", "en8", "203.0.113.4", "203.0.113.1");
        mac.port("en9", { "192.0.2.2/28" }).setUp("phone", "en9").now("phone", "en9", "192.0.2.2", "192.0.2.1");
        mac.primary("en7");
        const auto text = [](const char* first, const char* second) {
            return QStringLiteral("en0 uplink 10.20.1.30/23 via 10.20.0.1 at 00:00:5e:00:53:01\n") + always
                + "\nen7 uplink" + first + " 10.20.8.30/24 via 10.20.8.1\nen8 uplink" + second + " 203.0.113.4/24 via 203.0.113.1\nen9 uplink 192.0.2.2/28 via 192.0.2.1";
        };
        QCOMPARE(mac.seen(), text(" primary", ""));
        QVERIFY(mac.incomplete());
        // A tunnel is in front: then the order of the settings counts.
        mac.primary("utun0");
        mac.state.store.insert("Setup:/Network/Global/IPv4", QVariantMap { { "ServiceOrder", QStringList { "gone", "dock 2", "wifi", "dock 1", "phone" } } });
        QCOMPARE(mac.seen(), text("", " primary"));
    }

    void neighboursOfAMac()
    {
        // Internet Sharing and virtual machines (UTM, Parallels, VMware, Docker)
        // have an address and lead nowhere by themselves.
        auto mac = Mac::laptop();
        mac.port("bridge100", { "192.0.2.1/24", "fe80::64/64" }).port("vmenet0").port("vmnet8", { "198.51.100.1/24" });
        mac.port("vnic0", { "198.51.100.129/25" }).setUp("machines", "vnic0", "Manual").now("machines", "vnic0", "198.51.100.129");
        mac.port("feth0", { "203.0.113.200/24" });
        // A phone or a watch in Xcode, which is no line of the settings.
        mac.port("en9", { "fe80::99/64" });
        QCOMPARE(mac.seen(), wifi + '\n' + always + "\nbridge100 neighbour 192.0.2.1/24\nvmnet8 neighbour 198.51.100.1/24"
                                                    "\nvnic0 neighbour 198.51.100.129/25\nfeth0 neighbour 203.0.113.200/24\nen9 neighbour");
    }

    void aBridgeCanBeTheWayOut()
    {
        // The other Mac at the end of a Thunderbolt cable shares its internet.
        auto mac = Mac::laptop();
        mac.state.interfaces[3].addresses = QStringList { "192.0.2.5/24" };
        mac.now("bridge", "bridge0", "192.0.2.5", "192.0.2.1", routerDevice);
        QCOMPARE(mac.seen().section('\n', 0, 0), QStringLiteral("bridge0 uplink 192.0.2.5/24 via 192.0.2.1 at 00:00:5e:00:53:01"));
        mac.port("vlan0", { "198.51.100.5/24" }).setUp("tagged", "vlan0").now("tagged", "vlan0", "198.51.100.5", "198.51.100.1", routerDevice);
        QCOMPARE(mac.seen().section('\n', -1), QStringLiteral("vlan0 uplink 198.51.100.5/24 via 198.51.100.1 at 00:00:5e:00:53:01"));
    }

    void aConnectionThatIsNotReady()
    {
        // The kernel has an address already, configd says nothing yet: it could
        // become anything, so it is not let through as a neighbour meanwhile.
        auto mac = Mac::laptop();
        mac.port("en5", { "fe80::5/64", "192.0.2.5/24" }).setUp("cable", "en5");
        const auto ready = mac;
        QCOMPARE(mac.seen(), wifi + '\n' + always);
        // IPv6 is there before IPv4 is, and without a router.
        mac.now("cable", "en5", "2001:db8:5::5");
        QCOMPARE(mac.seen(), wifi + '\n' + always);
        mac = ready;
        mac.now("cable", "en5", "192.0.2.5", "192.0.2.1", routerDevice);
        QCOMPARE(mac.seen(), wifi + '\n' + always + "\nen5 uplink 192.0.2.5/24 via 192.0.2.1 at 00:00:5e:00:53:01");
        // Nobody gave an address: the system took one of its own.
        mac = Mac::laptop();
        mac.port("en5", { "169.254.7.7/16", "fe80::5/64" }).setUp("cable", "en5").now("cable", "en5", "169.254.7.7");
        QCOMPARE(mac.seen(), wifi + '\n' + always);
        // The address is gone from the kernel already, configd still has a router.
        mac = Mac::laptop();
        mac.now("wifi", "en0", "2001:db8:1::30", "fe80::1");
        mac.state.interfaces[mac.indexOf("en0") - 1].addresses = QStringList { "fe80::10/64" };
        QCOMPARE(mac.seen(), always);
    }

    void aCableWithoutARouter()
    {
        // A test board: an address, typed in or given, and nowhere to go.
        for (const auto method : { "Manual", "DHCP" }) {
            auto mac = Mac::laptop();
            mac.port("en5", { "192.0.2.5/24" }).setUp("board", "en5", method).now("board", "en5", "192.0.2.5");
            QCOMPARE(mac.seen(), wifi + '\n' + always + "\nen5 neighbour 192.0.2.5/24");
        }
        // IPv4 is switched off, so there is nothing to wait for.
        auto mac = Mac::laptop();
        mac.port("en5", { "2001:db8:5::5/64" }).setUp("board", "en5").now("board", "en5", "2001:db8:5::5");
        mac.state.store.remove("Setup:/Network/Service/board/IPv4");
        QCOMPARE(mac.seen(), wifi + '\n' + always + "\nen5 neighbour 2001:db8:5::5/64");
    }

    void aPulledCableIsGoneAtOnce()
    {
        // The address and the router stay for some seconds, the carrier does not.
        auto mac = Mac::laptop();
        mac.carrier("en0", false);
        QCOMPARE(mac.seen(), always);
        mac = Mac::laptop();
        mac.state.store.remove("State:/Network/Interface/en0/Link"); // an adapter that does not say
        QCOMPARE(mac.seen(), wifi + '\n' + always);
        mac.state.interfaces[mac.indexOf("en0") - 1].up = false; // switched off
        QCOMPARE(mac.seen(), always);
    }

    void aMacWithIPv6Only()
    {
        auto mac = Mac::laptop();
        mac.state.interfaces[mac.indexOf("en0") - 1].addresses = QStringList { "fe80::10/64", "2001:db8:1::30/64", "2001:db8:1::ab/64" };
        mac.state.store.remove("State:/Network/Service/wifi/IPv4");
        mac.state.store.remove("State:/Network/Global/IPv4");
        mac.now("wifi", "en0", "2001:db8:1::30", "fe80::1%en0").primary("en0", true);
        const QString expected = "en0 uplink primary 2001:db8:1::30/64 2001:db8:1::ab/64 via fe80::1";
        QCOMPARE(mac.seen(), expected + '\n' + always);
        QVERIFY(mac.incomplete());
        // Only the kernel knows the device of such a router; the same address on another cable is another device.
        mac.neighbour("awdl0", "fe80::1", "00:00:5e:00:53:99").neighbour("en0", "fe80::1", routerDevice);
        QCOMPARE(mac.seen(), expected + " at 00:00:5e:00:53:01\n" + always);
        QVERIFY(!mac.incomplete());
        // IPv4 through IPv6: a made-up address, which programs do use, and a made-up router.
        mac.state.interfaces[mac.indexOf("en0") - 1].addresses << "192.0.0.2/32";
        mac.now("wifi", "en0", "192.0.0.2", "192.0.0.1");
        auto wrapped = mac.state.store.value("State:/Network/Service/wifi/IPv4").toMap();
        wrapped.insert("CLAT46", true);
        mac.state.store.insert("State:/Network/Service/wifi/IPv4", wrapped);
        QCOMPARE(mac.seen().section('\n', 0, 0), QStringLiteral("en0 uplink primary 192.0.0.2/32 2001:db8:1::30/64 2001:db8:1::ab/64 via fe80::1 at 00:00:5e:00:53:01"));
    }

    void bothKindsOfRouters()
    {
        // IPv4 names the network where there is one.
        auto mac = Mac::laptop();
        mac.state.interfaces[mac.indexOf("en0") - 1].addresses.prepend("2001:db8:1::30/64");
        mac.now("wifi", "en0", "2001:db8:1::30", "fe80::1");
        QCOMPARE(mac.seen().section('\n', 0, 0), QStringLiteral("en0 uplink primary 10.20.1.30/23 2001:db8:1::30/64 via 10.20.0.1 at 00:00:5e:00:53:01"));
    }

    void theDeviceOfARouter()
    {
        auto mac = Mac::laptop();
        const auto line = [&] { return mac.seen().section('\n', 0, 0); };
        const QString without = "en0 uplink primary 10.20.1.30/23 via 10.20.0.1";
        // What configd found out belongs to the router of another network.
        auto values = mac.state.store.value("State:/Network/Service/wifi/IPv4").toMap();
        values.insert("ARPResolvedIPAddress", "10.20.0.2");
        mac.state.store.insert("State:/Network/Service/wifi/IPv4", values);
        QCOMPARE(line(), without);
        QVERIFY(mac.incomplete());
        mac.neighbour("en0", "10.20.0.1", "00:00:5e:00:53:02").neighbour("en0", "10.20.0.2", "00:00:5e:00:53:03");
        QCOMPARE(line(), without + " at 00:00:5e:00:53:02");
        // Another way of writing it, and what is no address of a device.
        mac.state.routes.clear();
        const auto shown = [&](const char* text) {
            mac.now("wifi", "en0", "10.20.1.30", "10.20.0.1", text);
            return line().section(" at ", 1);
        };
        QCOMPARE(shown("0:0:5E:0:53:A"), QStringLiteral("00:00:5e:00:53:0a"));
        for (const auto wrong : { "", "0:0:5e", "00:00:5e:00:53:01:02", "00:00:5e:00:53:xx", "00:00:5e:00:53:1ff", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "02:00:00:00:00:00" })
            QCOMPARE(shown(wrong), QString());
    }

    void aRouterThatIsTheComputerItself()
    {
        // "Everything is on this cable": nothing there could be recognised later.
        auto mac = Mac::laptop();
        mac.now("wifi", "en0", "10.20.1.30", "10.20.1.30", routerDevice);
        QCOMPARE(mac.seen().section('\n', 0, 0), QStringLiteral("en0 uplink primary 10.20.1.30/23 via 10.20.1.30"));
        QVERIFY(!mac.incomplete()); // and nobody waits for it
    }

    void dialUpConnectionsOfAMac()
    {
        for (const auto kind : { "PPPoE", "PPPSerial" }) {
            Mac mac;
            mac.port("en5", { "fe80::5/64" }).port("ppp0", { "203.0.113.50/32" }, true).setUp("line", "en5", "PPP", kind);
            QCOMPARE(mac.seen(), QStringLiteral("en5 neighbour\nppp0 tunnel 203.0.113.50/32"));
            mac.now("line", "ppp0", "203.0.113.50", "203.0.113.1").primary("ppp0");
            QCOMPARE(mac.seen(), QStringLiteral("en5 neighbour\nppp0 uplink primary 203.0.113.50/32 via 203.0.113.1"));
            QVERIFY(!mac.incomplete());
        }
        // A modem inside the computer has no router at all.
        Mac modem;
        modem.port("pdp_ip0", { "203.0.113.60/32" }, true).port("pdp_ip1", { "fe80::61/64" }, true);
        QCOMPARE(modem.seen(), QStringLiteral("pdp_ip0 uplink primary 203.0.113.60/32 by-hand"));
    }

    void addressesThatWereTypedIn()
    {
        for (const auto method : { "Manual", "INFORM" }) {
            auto mac = Mac::laptop();
            mac.setUp("wifi", "en0", method);
            QCOMPARE(mac.seen().section('\n', 0, 0), wifi + " by-hand");
        }
        auto mac = Mac::laptop();
        mac.state.store.insert("Setup:/Network/Service/wifi/IPv6", QVariantMap { { "ConfigMethod", "Manual" } });
        QCOMPARE(mac.seen().section('\n', 0, 0), wifi + " by-hand");
    }

    void aConnectionThatOnlyTheKernelKnows()
    {
        // Set up with "ifconfig", or configd does not answer.
        auto mac = Mac::laptop();
        mac.state.store.clear();
        mac.neighbour("en0", "10.20.0.1", routerDevice);
        QCOMPARE(mac.seen(), wifi + " by-hand\n" + always);
        // A default route does not make a way out of a virtual network.
        mac.port("bridge100", { "192.0.2.1/24" }).route("bridge100", "192.0.2.2").port("en5", { "2001:db8:5::5/64" }).route("en5", "198.51.100.1").route("en5", "fe80::1");
        QCOMPARE(mac.seen(), wifi + " by-hand\n" + always + "\nbridge100 neighbour 192.0.2.1/24\nen5 uplink 2001:db8:5::5/64 via fe80::1 by-hand");
        mac.state.interfaces.last().addresses << "198.51.100.5/24";
        mac.state.routes.move(mac.state.routes.size() - 1, 0);
        QCOMPARE(mac.seen().section('\n', -1), QStringLiteral("en5 uplink 198.51.100.5/24 2001:db8:5::5/64 via 198.51.100.1 by-hand"));
        // Some program told configd about a connection that is in no settings.
        mac = Mac::laptop();
        mac.port("en5", { "192.0.2.5/24" }).now("strange", "en5", "192.0.2.5", "192.0.2.1");
        QCOMPARE(mac.seen().section('\n', -1), QStringLiteral("en5 uplink 192.0.2.5/24 via 192.0.2.1 by-hand"));
    }

    void theFirewallTakesThirtyTwoNeighbours()
    {
        auto mac = Mac::laptop();
        for (int i = 1; i <= 40; ++i) mac.port("utun" + QString::number(i), i == 39 ? QStringList { "198.51.100.9/32" } : QStringList { "fe80::1/64" }, true);
        const auto all = links(mac.state, {});
        QCOMPARE(all.size(), 33);
        QCOMPARE(say(all).section('\n', 0, 0), wifi);
        QCOMPARE(say(all).section('\n', -1), QStringLiteral("utun39 tunnel 198.51.100.9/32"));
        for (int i = 1; i < all.size(); ++i) QVERIFY(all.at(i - 1).id < all.at(i).id);
    }

#ifdef Q_OS_MACOS
    void theKernelsTableIsRead()
    {
        // Messages as the kernel writes them: a header and shortened addresses.
        const auto pad = [](QByteArray bytes) { while (bytes.size() % 4) bytes += '\0'; return bytes; };
        const auto address = [&](const char* text, quint8 scope = 0) {
            const QHostAddress host(QString::fromLatin1(text));
            QByteArray bytes;
            if (host.protocol() == QHostAddress::IPv4Protocol) {
                sockaddr_in name {};
                name.sin_len = sizeof(name); name.sin_family = AF_INET; name.sin_addr.s_addr = htonl(host.toIPv4Address());
                bytes = QByteArray(reinterpret_cast<const char*>(&name), sizeof(name));
            } else {
                sockaddr_in6 name {};
                const auto value = host.toIPv6Address();
                name.sin6_len = sizeof(name); name.sin6_family = AF_INET6;
                std::memcpy(&name.sin6_addr, value.c, 16);
                name.sin6_addr.s6_addr[3] |= scope;
                bytes = QByteArray(reinterpret_cast<const char*>(&name), sizeof(name));
            }
            return pad(bytes);
        };
        const auto device = [&](const QByteArray& hardware) {
            sockaddr_dl name {};
            name.sdl_len = sizeof(name); name.sdl_family = AF_LINK; name.sdl_alen = quint8(hardware.size());
            std::memcpy(name.sdl_data, hardware.constData(), size_t(hardware.size()));
            return pad(QByteArray(reinterpret_cast<const char*>(&name), sizeof(name)));
        };
        const QByteArray empty(4, '\0');
        const auto message = [](int index, int flags, const QByteArray& to, const QByteArray& through, const QByteArray& mask = {}, int version = RTM_VERSION) {
            rt_msghdr header {};
            header.rtm_msglen = quint16(sizeof(header) + size_t(to.size() + through.size() + mask.size()));
            header.rtm_version = quint8(version);
            header.rtm_index = quint16(index);
            header.rtm_flags = flags;
            header.rtm_addrs = RTA_DST | RTA_GATEWAY | (mask.isEmpty() ? 0 : RTA_NETMASK);
            return QByteArray(reinterpret_cast<const char*>(&header), sizeof(header)) + to + through + mask;
        };
        const auto hardware = QByteArray::fromHex("00005e005301");
        auto damagedName = device(hardware); // longer than the whole address
        damagedName[qsizetype(offsetof(sockaddr_dl, sdl_nlen))] = 120;
        const auto table = message(4, RTF_UP | RTF_GATEWAY, address("0.0.0.0"), address("10.20.0.1"), empty)
            + message(9, RTF_UP | RTF_GATEWAY, address("0.0.0.0"), address("192.0.2.1"), QByteArray("\x05\0\0\0\x80\0\0\0", 8)) // 0.0.0.0/1
            + message(4, RTF_UP | RTF_GATEWAY, address("198.51.100.0"), address("10.20.0.2"), QByteArray("\x07\0\0\0\xff\xff\xff\0", 8))
            + message(4, RTF_UP | RTF_GATEWAY, address("::"), address("fe80::1", 4), empty)
            + message(4, RTF_UP | RTF_HOST | RTF_LLINFO, address("10.20.0.1"), device(hardware))
            + message(4, RTF_UP | RTF_HOST | RTF_LLINFO, address("10.20.0.9"), device({})) // does not answer
            + message(4, RTF_UP | RTF_HOST | RTF_LLINFO, address("10.20.0.8"), damagedName, QByteArray("\x08\x11\x22\x33\x44\x55\x66\x77", 8))
            + message(4, RTF_UP | RTF_GATEWAY, address("0.0.0.0"), address("10.20.0.3"), empty, RTM_VERSION + 1)
            + message(5, RTF_UP | RTF_HOST | RTF_LLINFO, address("fe80::1", 5), device(hardware));
        const auto text = [](const QList<MacRoute>& routes) {
            QStringList lines;
            for (const auto& route : routes) lines << QString::number(route.index) + ' ' + route.destination.toString() + '>' + route.router.toString() + route.hardware;
            return lines.join(' ');
        };
        QCOMPARE(text(parseRoutes(table)), QStringLiteral("4 >10.20.0.1 4 >fe80::1 4 10.20.0.1>00:00:5e:00:53:01 5 fe80::1>00:00:5e:00:53:01"));
        // Whatever is missing at the end or wrong in between, nothing is read past it.
        for (qsizetype size = 0; size < table.size(); ++size) QVERIFY(parseRoutes(QByteArray(table.constData(), size)).size() <= 4);
        for (qsizetype at = 0; at < table.size(); ++at) {
            auto damaged = table;
            damaged[at] = char(0xff);
            parseRoutes(damaged);
            damaged[at] = 0;
            parseRoutes(damaged);
        }
    }
#endif

    // --- Windows ---------------------------------------------------------------

    void anOrdinaryPc()
    {
        const auto pc = Pc::laptop();
        QCOMPARE(pc.seen(), wifiPc);
        const auto link = links(pc.state, {}).first();
        QCOMPARE(link.id, quint64(2));
        QCOMPARE(link.index, quint32(102));
        QVERIFY(links(WindowsState {}, {}).isEmpty());
        auto off = pc;
        off.state.adapters[1].up = false;
        QCOMPARE(off.seen(), QString());
        auto typed = pc;
        typed.state.adapters[1].automatic = false;
        QCOMPARE(typed.seen(), wifiPc + " by-hand");
    }

    void aPcWithItsOwnTunnel()
    {
        auto pc = Pc::laptop();
        pc.adapter("vpn.example.com", Pc::Virtual, false, { "192.0.2.77/32" }, "Wintun Userspace Tunnel").route("", 5);
        QCOMPARE(pc.seen("VPN.example.com"), wifiPc);
        QCOMPARE(pc.seen("Wintun Userspace Tunnel"), wifiPc);
        QCOMPARE(pc.seen(), wifiPc + "\nvpn.example.com tunnel 192.0.2.77/32");
    }

    void aPcWithOtherVpns()
    {
        // Their default routes are cheaper than the one of Wi-Fi.
        auto pc = Pc::laptop();
        pc.adapter("wg0", Pc::Virtual, false, { "198.51.100.9/32" }, "WireGuard Tunnel").route("", 0);
        pc.adapter("Ethernet 3", Pc::Ethernet, false, { "198.51.100.10/24" }, "TAP-Windows Adapter V9").route("198.51.100.1", 1);
        pc.adapter("Work", Pc::Ppp, false, { "198.51.100.11/32" }, "Work").route("", 1);
        pc.adapter("Teredo", Pc::Tunnel, false, { "2001:db8:7::7/32" }, "Teredo Tunneling Pseudo-Interface").route("::", 1);
        const QString seen = wifiPc + "\nwg0 tunnel 198.51.100.9/32\nEthernet 3 tunnel 198.51.100.10/24\nWork tunnel 198.51.100.11/32\nTeredo tunnel 2001:db8:7::7/32";
        QCOMPARE(pc.seen(), seen);
        // Whatever such a driver says about itself.
        for (auto& adapter : pc.state.adapters) adapter.hardware |= adapter.type != Pc::Ethernet;
        QCOMPARE(pc.seen(), seen);
    }

    void severalWaysOutOfAPc()
    {
        auto pc = Pc::laptop();
        pc.adapter("Ethernet", Pc::Ethernet, true, { "10.20.8.30/24" }, "Dock").route("10.20.8.1", 25);
        pc.adapter("Ethernet 2", Pc::Ethernet, true, { "192.0.2.2/28" }, "Remote NDIS based Internet Sharing Device").route("192.0.2.1", 25);
        pc.adapter("Cellular", Pc::Mobile, false, { "203.0.113.60/32" }, "Mobile Broadband").route("", 55);
        pc.adapter("Cellular 2", Pc::Mobile + 1, false, { "203.0.113.61/32" }, "Mobile Broadband").route("", 55);
        pc.adapter("Ethernet 4", Pc::Ethernet, true, { "2001:db8:1::4/64" }, "Dock").route("fe80::1", 1);
        QCOMPARE(pc.seen(), QStringLiteral("Wi-Fi uplink 10.20.1.30/23 via 10.20.0.1\nEthernet uplink primary 10.20.8.30/24 via 10.20.8.1\nEthernet 2 uplink 192.0.2.2/28 via 192.0.2.1\n"
                                           "Cellular uplink 203.0.113.60/32\nCellular 2 uplink 203.0.113.61/32\nEthernet 4 uplink 2001:db8:1::4/64 via fe80::1"));
        // Who has a router that can be looked for.
        QStringList routers;
        for (const auto& link : links(pc.state, {})) if (routerIsDevice(link)) routers << link.name;
        QCOMPARE(routers, (QStringList { "Wi-Fi", "Ethernet", "Ethernet 2", "Ethernet 4" }));
    }

    void neighboursOfAPc()
    {
        auto pc = Pc::laptop();
        pc.adapter("vEthernet (Default Switch)", Pc::Ethernet, false, { "192.0.2.1/20" }, "Hyper-V Virtual Ethernet Adapter");
        pc.adapter("vEthernet (WSL)", Pc::Ethernet, false, { "192.0.2.17/28" }, "Ethernet adapter in another language");
        pc.adapter("Machines", Pc::Ethernet, false, { "192.0.2.33/28" }, "Hyper-V Virtual Ethernet Adapter #3");
        pc.adapter("VMware Network Adapter VMnet8", Pc::Ethernet, false, { "198.51.100.1/24" }, "VMware Virtual Ethernet Adapter for VMnet8");
        pc.adapter("Ethernet 5", Pc::Ethernet, false, { "198.51.100.129/25" }, "VirtualBox Host-Only Ethernet Adapter");
        pc.adapter("Local Area Connection* 2", Pc::Wireless, false, { "203.0.113.1/24" }, "Microsoft Wi-Fi Direct Virtual Adapter #2"); // this computer is a hotspot
        pc.adapter("Ethernet 6", Pc::Ethernet, true, { "203.0.113.130/25" }, "Test board");
        // A way to one address behind the board does not make it a way out.
        pc.route("203.0.113.129", 1, "198.51.100.77");
        QCOMPARE(pc.seen(), wifiPc + "\nvEthernet (Default Switch) neighbour 192.0.2.1/20\nvEthernet (WSL) neighbour 192.0.2.17/28\nMachines neighbour 192.0.2.33/28\nVMware Network Adapter VMnet8 neighbour 198.51.100.1/24"
                                     "\nEthernet 5 neighbour 198.51.100.129/25\nLocal Area Connection* 2 neighbour 203.0.113.1/24\nEthernet 6 neighbour 203.0.113.130/25");
    }

    void theSwitchOfTheMachinesCanBeTheWayOut()
    {
        // Hyper-V took the cable over: the adapter itself has no address any more.
        Pc pc;
        pc.adapter("Ethernet", Pc::Ethernet, true, {}, "Dock");
        pc.adapter("vEthernet (External)", Pc::Ethernet, false, { "10.20.8.30/24" }, "Hyper-V Virtual Ethernet Adapter #2").route("10.20.8.1", 25);
        QCOMPARE(pc.seen(), QStringLiteral("vEthernet (External) uplink primary 10.20.8.30/24 via 10.20.8.1"));
    }

    void aPcWithIPv6Only()
    {
        Pc pc;
        pc.adapter("Wi-Fi", Pc::Wireless, true, { "fe80::10/64", "2001:db8:1::30/64" }).route("fe80::1", 50);
        // A default route of the other kind, without an address for it.
        pc.route("192.0.2.1", 1);
        QCOMPARE(pc.seen(), QStringLiteral("Wi-Fi uplink primary 2001:db8:1::30/64 via fe80::1"));
        // Where there is IPv4 its router names the network, also when IPv6 is cheaper.
        pc.state.adapters[0].addresses << "10.20.1.30/23";
        QCOMPARE(pc.seen(), QStringLiteral("Wi-Fi uplink primary 10.20.1.30/23 2001:db8:1::30/64 via 192.0.2.1"));
    }

    void theDeviceOfARouterOfAPc()
    {
        Pc pc;
        pc.adapter("Wi-Fi", Pc::Wireless, true, { "10.20.1.30/23" }).route("10.20.0.1", 50);
        pc.neighbour("10.20.0.2", "00:00:5e:00:53:02").neighbour("10.20.0.1", routerDevice, 45000);
        pc.adapter("Ethernet", Pc::Ethernet, true, { "192.0.2.5/24" }).neighbour("10.20.0.1", "00:00:5e:00:53:03");
        const QString other = "\nEthernet neighbour 192.0.2.5/24", known = wifiPc + " at 00:00:5e:00:53:01" + other, unknown = wifiPc + other;
        QCOMPARE(pc.seen(), known);
        // The computer came here from a network whose router has the same address:
        // what was heard before the way out was there says nothing about this one.
        const auto after = [&](quint32 age, quint32 silence) {
            pc.state.routes[0].age = age;
            pc.state.neighbours[1].silence = silence;
            return pc.seen();
        };
        QCOMPARE(after(3, 5000), unknown);
        QCOMPARE(after(2, 2000), unknown); // both are rounded
        QCOMPARE(after(0, 0), unknown);
        QCOMPARE(after(2, 1500), known);
        QCOMPARE(after(4290000, 4294967295), unknown); // 49 days, more than 32 bits
        QCOMPARE(after(4300000, 4294967295), known);
        // The computer itself in the place of the router.
        after(600, 0);
        pc.state.adapters[0].addresses << "10.20.0.1/23";
        QCOMPARE(pc.seen(), QStringLiteral("Wi-Fi uplink primary 10.20.1.30/23 10.20.0.1/23 via 10.20.0.1") + other);
        // IPv6
        Pc six;
        six.adapter("Wi-Fi", Pc::Wireless, true, { "2001:db8:1::30/64" }).route("fe80::1", 50).neighbour("fe80::1", routerDevice, 1000);
        QCOMPARE(six.seen(), QStringLiteral("Wi-Fi uplink primary 2001:db8:1::30/64 via fe80::1 at 00:00:5e:00:53:01"));
    }

    void aConnectionOfAPcThatIsNotReady()
    {
        Pc pc;
        pc.adapter("Wi-Fi", Pc::Wireless, true, { "10.20.1.30/23" });
        QCOMPARE(pc.seen(), QStringLiteral("Wi-Fi neighbour 10.20.1.30/23"));
        pc.route("10.20.0.1", 50);
        QCOMPARE(pc.seen(), wifiPc);
    }

    void aVpnThatTookTheDefaultRoute()
    {
        // Wi-Fi keeps only the way to the server of the VPN.
        Pc pc;
        pc.adapter("Wi-Fi", Pc::Wireless, true, { "10.20.1.30/23" }).route("10.20.0.1", 50, "203.0.113.9");
        const auto alone = pc;
        pc.adapter("Ethernet 3", Pc::Ethernet, false, { "198.51.100.10/24" }, "TAP-Windows Adapter V9").route("198.51.100.1", 1);
        QCOMPARE(pc.seen(), wifiPc + "\nEthernet 3 tunnel 198.51.100.10/24");
        QCOMPARE(pc.seen("Ethernet 3"), wifiPc);
        QCOMPARE(alone.seen(), QStringLiteral("Wi-Fi neighbour 10.20.1.30/23"));
        // Neither the cable next to it, which nobody needs for that, nor a machine that has such a route.
        const QString others = "\nEthernet 3 tunnel 198.51.100.10/24\nEthernet neighbour 10.20.1.31/23\nVMnet8 neighbour 198.51.100.129/25";
        pc.adapter("Ethernet", Pc::Ethernet, true, { "10.20.1.31/23" }, "Dock");
        pc.adapter("VMnet8", Pc::Ethernet, false, { "198.51.100.129/25" }, "VMware Virtual Ethernet Adapter").route("198.51.100.130", 1, "203.0.113.10");
        QCOMPARE(pc.seen(), wifiPc + others);
        // The router has to be in the network of the adapter.
        pc.state.routes[0].router = QHostAddress("192.0.2.1");
        QCOMPARE(pc.seen(), "Wi-Fi neighbour 10.20.1.30/23" + others);
    }

    void whatLooksLikeAVpnAndIsNone()
    {
        // PPPoE over a cable that has no address.
        Pc line;
        line.adapter("Ethernet", Pc::Ethernet, true, { "169.254.1.1/16" }, "Dock");
        line.adapter("Provider", Pc::Ppp, false, { "203.0.113.50/32" }, "Provider").route("", 1);
        QCOMPARE(line.seen(), QStringLiteral("Provider uplink primary 203.0.113.50/32"));
        // A bridge or a team of adapters, which have no address of their own then.
        Pc team;
        team.adapter("Team", Pc::Ethernet, false, { "10.20.8.30/24" }, "Microsoft Network Adapter Multiplexor Driver").route("10.20.8.1", 25);
        QCOMPARE(team.seen(), QStringLiteral("Team uplink primary 10.20.8.30/24 via 10.20.8.1"));
        // A tunnel that stays up without any network leads nowhere.
        Pc tunnel;
        tunnel.adapter("wg0", Pc::Virtual, false, { "198.51.100.9/32" }, "WireGuard Tunnel").route("", 0);
        QCOMPARE(tunnel.seen(), QStringLiteral("wg0 tunnel 198.51.100.9/32"));
        // An adapter of a VPN while the cable has an address and no router yet.
        Pc early;
        early.adapter("Ethernet", Pc::Ethernet, true, { "10.20.8.30/24" }, "Dock");
        early.adapter("Ethernet 3", Pc::Ethernet, false, { "198.51.100.10/24" }, "TAP-Windows Adapter V9").route("198.51.100.1", 1);
        QCOMPARE(early.seen(), QStringLiteral("Ethernet neighbour 10.20.8.30/24\nEthernet 3 tunnel 198.51.100.10/24"));
    }

    // --- News ------------------------------------------------------------------

    void manyChangesAreToldOnce()
    {
        int told = 0;
        bool here = true;
        NetworkNews news(this, [&] { ++told; here &= QThread::currentThread() == thread(); });
        std::thread([&] { for (int i = 0; i < 100; ++i) NetworkNews::ring(news.context()); }).join();
        NetworkNews::ring(news.context());
        QCOMPARE(told, 0); // never from inside of the system's call
        QTRY_COMPARE(told, 1);
        QTest::qWait(120);
        QCOMPARE(told, 1);
        QVERIFY(here);
    }

    void aChangeWhileTheLastOneIsToldIsNotLost()
    {
        int told = 0;
        std::unique_ptr<NetworkNews> news;
        news = std::make_unique<NetworkNews>(this, [&] { if (++told < 3) NetworkNews::ring(news->context()); });
        NetworkNews::ring(news->context());
        QTRY_COMPARE(told, 3);
        // The same from another thread at any moment: the last state is always seen.
        std::atomic<int> state { 0 };
        int seen = 0, times = 0;
        NetworkNews other(this, [&] { seen = state; ++times; });
        {
            const System system(1, [&] { ++state; NetworkNews::ring(other.context()); rest(500); });
            QTRY_VERIFY(times > 5);
        }
        QTRY_COMPARE(seen, state.load());
    }

    void aStreamOfChangesDoesNotPutTheNewsOff()
    {
        QElapsedTimer clock;
        clock.start();
        QList<qint64> pauses;
        NetworkNews news(this, [&] { pauses << clock.restart(); });
        const System system(1, [&] { NetworkNews::ring(news.context()); rest(1000); });
        QTRY_VERIFY(pauses.size() >= 8);
        // 50 ms, a little less or more; a busy computer now and then takes its time.
        const auto shortest = *std::min_element(pauses.begin(), pauses.end());
        QVERIFY2(shortest >= 40 && shortest <= 150, qPrintable(QString::number(shortest)));
    }

    void newsForNobody()
    {
        // Late callbacks of the system, and objects that go in the middle of it.
        std::atomic<void*> context { nullptr };
        int told = 0;
        {
            const System system(2, [&] { NetworkNews::ring(context); std::this_thread::yield(); });
            for (int i = 0; i < 150; ++i) {
                NetworkNews news(this, [&] { ++told; });
                context = news.context();
                const int before = told;
                if (i % 50 == 0) QTRY_VERIFY(told > before); else QCoreApplication::processEvents();
            }
        }
        NetworkNews::ring(context);
        // The one who is told ends the news, and still has something to do.
        bool done = false;
        std::unique_ptr<NetworkNews> last;
        last = std::make_unique<NetworkNews>(this, [&] { last.reset(); done = true; });
        NetworkNews::ring(last->context());
        QTRY_VERIFY(done);
    }

    // --- The real computer -------------------------------------------------------

    void thisComputer()
    {
        QElapsedTimer clock;
        clock.start();
        const auto links = NetworkLinks::read();
        const auto took = clock.elapsed();
        const bool missing = std::any_of(links.begin(), links.end(), [](const Link& link) { return link.hardware.isEmpty() && routerIsDevice(link); });
        QVERIFY2(took < (missing ? 10000 : 900), qPrintable(QString::number(took))); // waits only for a router
        // Whoever has an address is found.
        for (const auto& adapter : QNetworkInterface::allInterfaces())
            for (const auto& entry : adapter.addressEntries())
                if (adapter.flags().testFlag(QNetworkInterface::IsRunning) && !entry.ip().isLoopback() && !entry.ip().isLinkLocal()) QVERIFY(!links.isEmpty());
        QSet<quint64> ids;
        int uplinks = 0, primary = 0;
        for (const auto& link : links) {
            QVERIFY(!link.name.isEmpty() && link.id && link.index);
            QVERIFY2(!ids.contains(link.id), qPrintable(link.name));
            ids << link.id;
            uplinks += link.kind == Link::Kind::Uplink;
            primary += link.primary;
            QVERIFY(!link.primary || link.kind == Link::Kind::Uplink);
            QVERIFY(link.kind != Link::Kind::Uplink || !link.addresses.isEmpty());
            bool version6 = false;
            for (const auto& entry : link.addresses) {
                const auto subnet = QHostAddress::parseSubnet(entry);
                const QHostAddress address(entry.section('/', 0, 0));
                QVERIFY2(!subnet.first.isNull() && entry.contains('/') && subnet.second > 0, qPrintable(link.name));
                QVERIFY2(!address.isLinkLocal() && !address.isLoopback(), qPrintable(link.name));
                QVERIFY2(!version6 || address.protocol() == QHostAddress::IPv6Protocol, qPrintable(link.name)); // IPv4 first
                version6 = address.protocol() == QHostAddress::IPv6Protocol;
            }
            QVERIFY(link.hardware.isEmpty() || hardwareAddress(QByteArray::fromHex(link.hardware.toLatin1())) == link.hardware);
            QVERIFY(!link.router.contains('%'));
        }
        QCOMPARE(primary, uplinks ? 1 : 0);
        // Left out by name; the quick look finds the same connections.
        if (!links.isEmpty())
            for (const auto& link : NetworkLinks::read(links.last().name)) QVERIFY(link.name != links.last().name);
        QCOMPARE(readLinks({}, 0).size(), links.size());
    }

    void theWatchBeginsAndEnds()
    {
        QString error;
        NetworkLinks links;
        QVERIFY2(links.start(error), qPrintable(error));
        QVERIFY(error.isEmpty());
        QVERIFY(links.start(error)); // once more changes nothing
        // Ended at once, in several threads and with readers next to them.
        std::atomic<int> begun { 0 }, failed { 0 };
        {
            const System readers(1, [] { readLinks({}, 0); });
            const System watches(2, [&] { NetworkLinks one; QString text; if (!one.start(text)) ++failed; ++begun; });
            QTRY_VERIFY(begun > 100);
        }
        QCOMPARE(failed.load(), 0);
    }

    void theWayToTheVpnServerFollowsTheNetwork()
    {
        const QHostAddress server("203.0.113.5"), six("2001:db8::5");
        Link home; home.id = 7; home.router = "192.168.1.1";
        const auto route = [](quint64 adapter, const QHostAddress& to, const char* router, int prefix = 32) {
            WindowsRoute result; result.luid = adapter; result.destination = to; result.prefix = prefix;
            if (router) result.router = QHostAddress(router);
            return result;
        };
        const auto wrong = [&](const QList<WindowsRoute>& routes) { return wayToServer(routes, server, home).wrong.size(); };
        const auto missing = [&](const QList<WindowsRoute>& routes) { return wayToServer(routes, server, home).missing; };
        // As it should be, whatever other routes there are.
        const auto right = route(7, server, "192.168.1.1");
        QVERIFY(!missing({route(9, QHostAddress("0.0.0.0"), "10.20.0.1", 0), right, route(7, QHostAddress("203.0.113.6"), "10.20.0.1")}) && wrong({right}) == 0);
        // The router of the network before, on this adapter or on another one.
        QVERIFY(missing({route(7, server, "10.20.0.1")}) && wrong({route(7, server, "10.20.0.1")}) == 1);
        QVERIFY(missing({route(9, server, "192.168.1.1")}) && wrong({route(9, server, "192.168.1.1")}) == 1);
        QVERIFY(!missing({route(7, server, "10.20.0.1"), right}) && wrong({route(7, server, "10.20.0.1"), right}) == 1);
        // It went away together with the network before.
        QVERIFY(missing({}));
        // An address of this computer is none to be led anywhere else.
        QCOMPARE(wrong({route(7, server, nullptr)}), 0);
        // Nobody knows a router, or not one of that kind: hands off.
        for (const auto& link : {Link{}, [&] { auto other = home; other.router = "2001:db8::1"; return other; }()}) {
            const auto way = wayToServer({route(7, server, "10.20.0.1")}, server, link);
            QVERIFY(!way.missing && way.wrong.isEmpty());
        }
        QVERIFY(!wayToServer({}, QHostAddress(), home).missing && !wayToServer({}, six, home).missing);
        home.router = "2001:db8::1";
        QVERIFY(wayToServer({route(7, six, "2001:db8::9", 128)}, six, home).wrong.size() == 1);
    }

    void theSystemTellsAboutChanges()
    {
#ifdef Q_OS_WIN
        // Adds a route and an address that lead nowhere to the loopback adapter.
        if (!qEnvironmentVariableIsSet("GITHUB_ACTIONS")) QSKIP("Changes the network settings: only for a computer that is thrown away afterwards", 0);
        MIB_IPFORWARD_ROW2 route;
        InitializeIpForwardEntry(&route);
        route.InterfaceIndex = 1;
        route.DestinationPrefix.PrefixLength = 32;
        route.DestinationPrefix.Prefix.Ipv4.sin_family = route.NextHop.Ipv4.sin_family = AF_INET;
        route.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(QHostAddress("192.0.2.98").toIPv4Address());
        route.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
        MIB_UNICASTIPADDRESS_ROW address;
        InitializeUnicastIpAddressEntry(&address);
        address.InterfaceIndex = 1;
        address.OnLinkPrefixLength = 32;
        address.Address.Ipv4.sin_family = AF_INET;
        address.Address.Ipv4.sin_addr.s_addr = htonl(QHostAddress("192.0.2.99").toIPv4Address());

        QString error;
        NetworkLinks links;
        QSignalSpy changed(&links, &NetworkLinks::changed);
        QVERIFY2(links.start(error), qPrintable(error));
        const auto told = [&](DWORD result) { // by one step
            const bool fine = result == NO_ERROR && QTest::qWaitFor([&] { return !changed.isEmpty(); }, 3000);
            QTest::qWait(200);
            changed.clear();
            return fine;
        };
        QTest::qWait(200);
        changed.clear();
        QVERIFY(told(CreateIpForwardEntry2(&route)));
        QVERIFY(told(DeleteIpForwardEntry2(&route)));
        QVERIFY(told(CreateUnicastIpAddressEntry(&address)));
        QVERIFY(told(DeleteUnicastIpAddressEntry(&address)));

        // Watches that end while the system is telling them something.
        std::atomic<int> changes { 0 };
        const System system(1, [&] { if (CreateIpForwardEntry2(&route) == NO_ERROR) ++changes; DeleteIpForwardEntry2(&route); });
        for (int i = 0; i < 100; ++i) {
            NetworkLinks one;
            QVERIFY2(one.start(error), qPrintable(error));
            QTest::qWait(i % 3);
        }
        QVERIFY(changes > 0);
#else
        QSKIP("Only root could change something here", 0);
#endif
    }
};

QTEST_GUILESS_MAIN(NetworkLinksTest)
#include "NetworkLinksTest.moc"
