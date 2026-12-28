// SPDX-License-Identifier: GPL-2.0-or-later
// Which filters Windows gets for an office. They are plain data, so this runs
// on every system; WindowsGuardTest.cpp checks how they are loaded.
#include "WindowsOfficeFilters.h"

#include <QTest>

#include <algorithm>

using namespace WindowsOffice;
using Office::Access;
using Office::Link;
using Office::Opening;

namespace {

constexpr quint64 cable = 0x6008001000000, wifi = 0x47008001000000, machine = 0x6008002000000, foreignVpn = 0x35008000000000;

Opening office(QStringList networks = {"10.20.0.0/16"}, bool lasting = true)
{
    Opening opening;
    opening.name = "Ethernet";
    opening.id = cable;
    opening.networks = std::move(networks);
    opening.subnets = {"10.20.30.0/23"};
    opening.lasting = lasting;
    return opening;
}
Link neighbour(quint64 id, Link::Kind kind, QStringList addresses)
{
    Link link;
    link.id = id;
    link.kind = kind;
    link.addresses = std::move(addresses);
    return link;
}
Access access(QList<Opening> links, QList<Link> neighbours = {}, QList<Office::CheckServer> checks = {})
{
    Access result;
    result.links = std::move(links);
    result.neighbours = std::move(neighbours);
    result.checks = std::move(checks);
    return result;
}

QString text(const Permit& permit)
{
    static const char* const layers[] = {"connect4", "connect6", "accept4", "accept6"};
    QStringList parts{layers[permit.layer], permit.lasting ? "lasting" : "passing"};
    if (permit.adapter) parts << (permit.arrival ? "arrival=" : "adapter=") + QString::number(permit.adapter, 16);
    if (!permit.local.isEmpty()) parts << "local=" + permit.local.join(',');
    if (!permit.remote.isEmpty()) parts << "remote=" + permit.remote.join(',');
    if (permit.port) parts << "port=" + QString::number(permit.port);
    if (permit.protocol) parts << "protocol=" + QString::number(permit.protocol);
    for (const auto port : permit.remotePorts) parts << "to:" + QString::number(port);
    for (const auto port : permit.localPorts) parts << "at:" + QString::number(port);
    if (permit.localPortsFrom) parts << "from:" + QString::number(permit.localPortsFrom);
    if (permit.kind == Permit::Kind::Closed) parts << "closed";
    return parts.join(' ');
}
QStringList texts(const Access& access)
{
    QList<Permit> list;
    QString problem;
    if (!permits(access, list, problem)) return {"refused: " + problem};
    QStringList result;
    for (const auto& permit : std::as_const(list)) result << text(permit);
    result.sort();
    return result;
}

// What Windows does with a packet: every kind of condition has to match, of
// several ranges one is enough.
struct Packet {
    Layer layer;
    quint64 adapter;
    QString local, remote;
};
bool passes(const Access& access, const Packet& packet, bool lastingOnly = false)
{
    QList<Permit> list;
    QString problem;
    if (!permits(access, list, problem)) return false;
    const auto within = [](const QStringList& ranges, const QString& address) {
        return ranges.isEmpty() || std::any_of(ranges.cbegin(), ranges.cend(), [&](const QString& range) { return Office::rangeContains(range, address); });
    };
    return std::any_of(list.cbegin(), list.cend(), [&](const Permit& permit) {
        return permit.kind != Permit::Kind::Check && (permit.lasting || !lastingOnly) && permit.layer == packet.layer
            && permit.adapter == packet.adapter && within(permit.local, packet.local) && within(permit.remote, packet.remote);
    });
}

// The network at home, whose printers are allowed.
Access home(const QString& subnet = "192.168.1.0/24", const QString& own = "192.168.1.20", const QString& router = "192.168.1.1")
{
    Access result;
    result.locals << Office::LocalNetwork{"Wi-Fi", wifi, own, subnet, router};
    return result;
}
// What Windows does with a packet there: of all that match the heaviest counts.
struct Talk {
    Layer layer;
    QString local, remote;
    quint16 localPort, remotePort;
    int protocol = 6;
    quint64 adapter = wifi;
};
bool reaches(const Access& access, const Talk& talk)
{
    QList<Permit> list;
    QString problem;
    if (!permits(access, list, problem)) return false;
    const auto within = [](const QStringList& ranges, const QString& address) {
        return ranges.isEmpty() || std::any_of(ranges.cbegin(), ranges.cend(), [&](const QString& range) { return Office::rangeContains(range, address); });
    };
    bool open = false;
    for (const auto& permit : std::as_const(list)) {
        const bool at = permit.localPorts.contains(talk.localPort) || (permit.localPortsFrom && talk.localPort >= permit.localPortsFrom);
        if (permit.layer != talk.layer || permit.adapter != talk.adapter || !within(permit.local, talk.local) || !within(permit.remote, talk.remote)
            || (permit.protocol && permit.protocol != talk.protocol) || (!permit.remotePorts.isEmpty() && !permit.remotePorts.contains(talk.remotePort))
            || ((!permit.localPorts.isEmpty() || permit.localPortsFrom) && !at)) continue;
        if (permit.kind == Permit::Kind::Closed) return false;
        open = true;
    }
    return open;
}

} // namespace

class WindowsOfficeGuardTest : public QObject {
    Q_OBJECT
private slots:
    void nothingOpensNothing();
    void anOfficeConnection();
    void anotherNetworkStaysClosed();
    void onlyWhatIsBoundToAnAddressOutlivesTheService();
    void openedByHandEndsWithTheService();
    void officeWithIpv6Only();
    void ranges_data();
    void ranges();
    void broadcasts_data();
    void broadcasts();
    void neighbours();
    void neighboursNeedAnOffice();
    void checkServers();
    void devicesAtHome();
    void onlyDevicesAtHomeAreReached();
    void devicesNextToAnOffice();
    void theRouterIsLeftOut_data();
    void theRouterIsLeftOut();
    void limits();
    void mistakesAreRefused_data();
    void mistakesAreRefused();
    void keysTellFiltersApart();
    void orderAndRepetitionDoNotMatter();
};

void WindowsOfficeGuardTest::nothingOpensNothing()
{
    QCOMPARE(texts({}), QStringList());
    // Bound to no address, it would be good for every network.
    QCOMPARE(texts(access({office({})})), QStringList());
}

void WindowsOfficeGuardTest::anOfficeConnection()
{
    QCOMPARE(texts(access({office({"10.20.0.0/16", "2001:db8:1:2::/64"})})), (QStringList{
        "accept4 lasting adapter=6008001000000 local=10.20.0.0/16",
        "accept4 passing arrival=6008001000000 local=10.20.31.255/32,224.0.0.0/4,255.255.255.255/32",
        "accept6 lasting adapter=6008001000000 local=2001:db8:1:2::/64",
        "accept6 passing adapter=6008001000000 local=fe80::/10",
        "accept6 passing arrival=6008001000000 local=ff00::/8",
        "connect4 lasting adapter=6008001000000 local=10.20.0.0/16",
        "connect6 lasting adapter=6008001000000 local=2001:db8:1:2::/64",
        "connect6 passing adapter=6008001000000 local=fe80::/10",
    }));
}

void WindowsOfficeGuardTest::anotherNetworkStaysClosed()
{
    const auto open = access({office({"10.20.30.7", "2001:db8:1:2::/64"})});
    const QString server("198.51.100.9"), six("2001:db8:ffff::9");
    QVERIFY(passes(open, {Connect4, cable, "10.20.30.7", server}));
    QVERIFY(passes(open, {Accept4, cable, "10.20.30.7", server}));
    QVERIFY(passes(open, {Accept4, cable, "10.20.31.255", "10.20.30.9"}));
    QVERIFY(passes(open, {Accept4, cable, "224.0.0.251", "10.20.30.9"}));
    QVERIFY(passes(open, {Connect6, cable, "2001:db8:1:2::7", six}));
    QVERIFY(passes(open, {Connect6, cable, "fe80::7", "ff02::fb"}));
    QVERIFY(passes(open, {Accept6, cable, "ff02::fb", "fe80::9"}));
    // The same adapter somewhere else, and another adapter with this address.
    for (const auto layer : {Connect4, Accept4}) {
        QVERIFY(!passes(open, {layer, cable, "10.20.30.8", server}));
        QVERIFY(!passes(open, {layer, cable, "192.168.0.5", server}));
        QVERIFY(!passes(open, {layer, wifi, "10.20.30.7", server}));
    }
    QVERIFY(!passes(open, {Accept4, wifi, "224.0.0.251", "10.20.30.9"}));
    QVERIFY(!passes(open, {Accept4, cable, "10.20.29.255", "10.20.30.9"}));
    QVERIFY(!passes(open, {Connect6, cable, "2001:db8:1:3::7", six}));
    QVERIFY(!passes(open, {Connect6, wifi, "fe80::7", "ff02::fb"}));
}

// While the service is down only the lasting ones are there. None of them may
// match in a foreign network, whatever adapter leads there.
void WindowsOfficeGuardTest::onlyWhatIsBoundToAnAddressOutlivesTheService()
{
    const auto open = access({office({"10.20.0.0/16", "2001:db8:1:2::/64"})},
        {neighbour(machine, Link::Kind::Neighbour, {"172.20.0.1/20"}), neighbour(foreignVpn, Link::Kind::Tunnel, {"10.99.0.2/32"})},
        {{"10.20.0.5", 8443}});
    QList<Permit> list;
    QString problem;
    QVERIFY(permits(open, list, problem));
    int lasting = 0;
    for (const auto& permit : std::as_const(list)) {
        if (!permit.lasting) continue;
        ++lasting;
        QCOMPARE(permit.kind, Permit::Kind::Office);
        QCOMPARE(permit.adapter, cable);
        QVERIFY(!permit.arrival);
        QVERIFY(!permit.local.isEmpty());
        for (const auto& range : permit.local) QVERIFY2(range == "10.20.0.0/16" || range == "2001:db8:1:2::/64", qPrintable(range));
    }
    QCOMPARE(lasting, 4);
    QVERIFY(passes(open, {Connect4, cable, "10.20.30.7", "198.51.100.9"}, true));
    for (const auto adapter : {cable, wifi, machine, foreignVpn}) {
        QVERIFY(!passes(open, {Connect4, adapter, "192.168.0.5", "198.51.100.9"}, true));
        QVERIFY(!passes(open, {Accept4, adapter, "255.255.255.255", "192.168.0.1"}, true));
        QVERIFY(!passes(open, {Connect6, adapter, "fe80::7", "ff02::fb"}, true));
        QVERIFY(!passes(open, {Accept6, adapter, "ff02::fb", "fe80::9"}, true));
    }
}

void WindowsOfficeGuardTest::openedByHandEndsWithTheService()
{
    const auto open = access({office({"192.168.0.5"}, false)});
    QVERIFY(passes(open, {Connect4, cable, "192.168.0.5", "198.51.100.9"}));
    for (const auto& line : texts(open)) QVERIFY2(line.contains(" passing "), qPrintable(line));
}

void WindowsOfficeGuardTest::officeWithIpv6Only()
{
    QCOMPARE(texts(access({office({"2001:db8:1:2::/64"})})), (QStringList{
        "accept6 lasting adapter=6008001000000 local=2001:db8:1:2::/64",
        "accept6 passing adapter=6008001000000 local=fe80::/10",
        "accept6 passing arrival=6008001000000 local=ff00::/8",
        "connect6 lasting adapter=6008001000000 local=2001:db8:1:2::/64",
        "connect6 passing adapter=6008001000000 local=fe80::/10",
    }));
}

void WindowsOfficeGuardTest::ranges_data()
{
    QTest::addColumn<QString>("entry");
    QTest::addColumn<QString>("range");
    QTest::newRow("one address") << "10.20.30.7" << "10.20.30.7/32";
    QTest::newRow("range") << "10.20.30.0/23" << "10.20.30.0/23";
    QTest::newRow("address with its prefix") << "10.20.31.7/23" << "10.20.30.0/23";
    QTest::newRow("smallest") << "10.0.0.0/8" << "10.0.0.0/8";
    QTest::newRow("one IPv6 address") << "2001:db8::7" << "2001:db8::7/128";
    QTest::newRow("IPv6 range") << "2001:db8:1:2:3::7/64" << "2001:db8:1:2::/64";
}

void WindowsOfficeGuardTest::ranges()
{
    QFETCH(QString, entry);
    QFETCH(QString, range);
    const auto lines = texts(access({office({entry})}));
    const auto wanted = QString(entry.contains(':') ? "connect6" : "connect4") + " lasting adapter=6008001000000 local=" + range;
    QVERIFY2(lines.contains(wanted), qPrintable(lines.join('\n')));
}

void WindowsOfficeGuardTest::broadcasts_data()
{
    QTest::addColumn<QStringList>("subnets");
    QTest::addColumn<QString>("addresses");
    QTest::newRow("/24") << QStringList{"10.20.30.0/24"} << "10.20.30.255/32,224.0.0.0/4,255.255.255.255/32";
    QTest::newRow("/20") << QStringList{"10.20.16.0/20"} << "10.20.31.255/32,224.0.0.0/4,255.255.255.255/32";
    QTest::newRow("/30") << QStringList{"10.20.30.4/30"} << "10.20.30.7/32,224.0.0.0/4,255.255.255.255/32";
    QTest::newRow("two") << QStringList{"10.20.30.0/24", "10.20.40.0/24"} << "10.20.30.255/32,10.20.40.255/32,224.0.0.0/4,255.255.255.255/32";
    QTest::newRow("none in /31 and /32") << QStringList{"10.20.30.4/31", "10.20.30.7/32"} << "224.0.0.0/4,255.255.255.255/32";
    QTest::newRow("no subnet") << QStringList{} << "224.0.0.0/4,255.255.255.255/32";
    QTest::newRow("IPv6 has none") << QStringList{"2001:db8:1:2::/64"} << "224.0.0.0/4,255.255.255.255/32";
}

void WindowsOfficeGuardTest::broadcasts()
{
    QFETCH(QStringList, subnets);
    QFETCH(QString, addresses);
    auto opening = office();
    opening.subnets = subnets;
    const auto lines = texts(access({opening}));
    QVERIFY2(lines.contains("accept4 passing arrival=6008001000000 local=" + addresses), qPrintable(lines.join('\n')));
}

void WindowsOfficeGuardTest::neighbours()
{
    const auto open = access({office()}, {neighbour(machine, Link::Kind::Neighbour, {"172.20.0.1/20", "2001:db8:9::1/64"}),
        neighbour(foreignVpn, Link::Kind::Tunnel, {"10.99.0.2/32"}), neighbour(wifi, Link::Kind::Neighbour, {})});
    auto lines = texts(open);
    for (const auto& line : texts(access({office()}))) QVERIFY(lines.removeOne(line)); // the office itself stays as it is
    QCOMPARE(lines, (QStringList{
        "accept4 passing adapter=35008000000000",
        "accept4 passing adapter=6008002000000 remote=172.20.0.0/20",
        "accept4 passing arrival=6008002000000 local=172.20.15.255/32,224.0.0.0/4,255.255.255.255/32",
        "accept6 passing adapter=35008000000000",
        "accept6 passing adapter=47008001000000 remote=fe80::/10",
        "accept6 passing adapter=6008002000000 remote=2001:db8:9::/64,fe80::/10",
        "accept6 passing arrival=47008001000000 local=ff00::/8",
        "accept6 passing arrival=6008002000000 local=ff00::/8",
        "connect4 passing adapter=35008000000000",
        "connect4 passing adapter=6008002000000 remote=172.20.0.0/20,224.0.0.0/4,255.255.255.255/32",
        "connect6 passing adapter=35008000000000",
        "connect6 passing adapter=47008001000000 remote=fe80::/10,ff00::/8",
        "connect6 passing adapter=6008002000000 remote=2001:db8:9::/64,fe80::/10,ff00::/8",
    }));
    // The machine is reached, the internet through its adapter is not.
    QVERIFY(passes(open, {Connect4, machine, "172.20.0.1", "172.20.3.4"}));
    QVERIFY(passes(open, {Accept4, machine, "255.255.255.255", "0.0.0.0"})); // it asks for an address
    QVERIFY(!passes(open, {Connect4, machine, "172.20.0.1", "198.51.100.9"}));
    QVERIFY(passes(open, {Connect4, foreignVpn, "10.99.0.2", "198.51.100.9"}));
    // An address with a prefix that covers everything opens nothing.
    const auto wide = access({office()}, {neighbour(machine, Link::Kind::Neighbour, {"172.20.0.1/0", "2001:db8:9::1/0"})});
    QVERIFY(!passes(wide, {Connect4, machine, "172.20.0.1", "172.20.3.4"}));
    QVERIFY(!passes(wide, {Connect6, machine, "2001:db8:9::1", "2001:db8:ffff::9"}));
}

void WindowsOfficeGuardTest::neighboursNeedAnOffice()
{
    const QList<Link> beside{neighbour(machine, Link::Kind::Neighbour, {"172.20.0.1/20"}), neighbour(foreignVpn, Link::Kind::Tunnel, {"10.99.0.2/32"})};
    QCOMPARE(texts(access({}, beside)), QStringList());
    QCOMPARE(texts(access({office({})}, beside)), QStringList());
}

void WindowsOfficeGuardTest::checkServers()
{
    // Without an office as well: this is how the service finds out.
    QCOMPARE(texts(access({}, {}, {{"10.20.0.5", 8443}, {"2001:db8::5", 443}, {"10.20.0.5", 8443}, {"10.20.0.5", 443}})), (QStringList{
        "connect4 passing remote=10.20.0.5/32 port=443", "connect4 passing remote=10.20.0.5/32 port=8443",
        "connect6 passing remote=2001:db8::5/128 port=443"}));
}

void WindowsOfficeGuardTest::devicesAtHome()
{
    const QString devices = "192.168.1.0/32,192.168.1.128/25,192.168.1.16/28,192.168.1.2/31,192.168.1.32/27,192.168.1.4/30,192.168.1.64/26,192.168.1.8/29";
    QCOMPARE(texts(home()), (QStringList{
        "accept4 passing adapter=47008001000000 local=192.168.1.20/32 remote=" + devices + " protocol=17 to:5353 at:5353",
        "accept4 passing adapter=47008001000000 local=192.168.1.20/32 remote=" + devices + " protocol=17 to:5353 to:1900 to:3702 from:49152",
        "accept4 passing arrival=47008001000000 local=224.0.0.251/32 remote=" + devices + " protocol=17 to:5353 at:5353",
        "connect4 passing adapter=47008001000000 local=192.168.1.20/32 remote=" + devices,
        "connect4 passing adapter=47008001000000 local=192.168.1.20/32 remote=224.0.0.251/32 protocol=17 to:5353",
        "connect4 passing adapter=47008001000000 local=192.168.1.20/32 remote=239.255.255.250/32 protocol=17 to:1900",
        "connect4 passing adapter=47008001000000 local=192.168.1.20/32 remote=239.255.255.250/32 protocol=17 to:3702",
        "connect4 passing adapter=47008001000000 local=192.168.1.20/32 to:53 to:853 closed",
    }));
    QList<Permit> list;
    QString problem;
    QVERIFY(permits(home(), list, problem));
    QSet<QUuid> keys;
    for (const auto& permit : std::as_const(list)) {
        QVERIFY(!permit.lasting); // nothing is open while the service is not running
        QVERIFY(isOfficeKey(permit.key()));
        keys << permit.key();
    }
    QCOMPARE(keys.size(), list.size());
}

void WindowsOfficeGuardTest::onlyDevicesAtHomeAreReached()
{
    const auto open = home();
    const QString own = "192.168.1.20", printer = "192.168.1.50", router = "192.168.1.1", mdns = "224.0.0.251", ssdp = "239.255.255.250";
    QVERIFY(reaches(open, {Connect4, own, printer, 50000, 631}));
    QVERIFY(reaches(open, {Connect4, own, printer, 50000, 9100}));
    QVERIFY(reaches(open, {Connect4, own, printer, 50000, 161, 17}));
    QVERIFY(reaches(open, {Connect4, own, printer, 8, 0, 1})); // ping
    QVERIFY(reaches(open, {Connect4, own, "192.168.1.255", 50000, 8612, 17}));
    // A device is looked for, and answers.
    QVERIFY(reaches(open, {Connect4, own, mdns, 5353, 5353, 17}));
    QVERIFY(reaches(open, {Connect4, own, ssdp, 50000, 1900, 17}) && reaches(open, {Connect4, own, ssdp, 50000, 3702, 17}));
    QVERIFY(reaches(open, {Accept4, mdns, printer, 5353, 5353, 17}));
    QVERIFY(reaches(open, {Accept4, own, printer, 5353, 5353, 17}));
    for (const quint16 port : {1900, 3702, 5353}) QVERIFY(reaches(open, {Accept4, own, printer, 50000, port, 17}));

    // The router, name servers, the internet and other networks.
    for (const quint16 port : {53, 80, 443, 853, 8080}) for (const int protocol : {6, 17}) QVERIFY(!reaches(open, {Connect4, own, router, 50000, port, protocol}));
    for (const quint16 port : {53, 853}) for (const int protocol : {6, 17}) QVERIFY(!reaches(open, {Connect4, own, "192.168.1.53", 50000, port, protocol}));
    QVERIFY(!reaches(open, {Connect4, own, "198.51.100.9", 50000, 443}));
    QVERIFY(!reaches(open, {Connect4, own, "192.168.2.50", 50000, 631}));
    QVERIFY(!reaches(open, {Connect4, own, mdns, 50000, 53, 17}) && !reaches(open, {Connect4, own, mdns, 50000, 5353, 6}));
    QVERIFY(!reaches(open, {Connect4, own, "224.0.0.252", 50000, 5355, 17})); // LLMNR
    // From outside nothing but answers.
    for (const quint16 port : {22, 445, 3389, 5353, 50000}) QVERIFY(!reaches(open, {Accept4, own, printer, port, 50000}));
    QVERIFY(!reaches(open, {Accept4, own, printer, 137, 1900, 17}) && !reaches(open, {Accept4, own, printer, 50000, 50000, 17}));
    QVERIFY(!reaches(open, {Accept4, own, router, 50000, 1900, 17}) && !reaches(open, {Accept4, mdns, router, 5353, 5353, 17}));
    QVERIFY(!reaches(open, {Accept4, own, "192.168.2.50", 50000, 1900, 17}));
    // In another network, and through another adapter.
    QVERIFY(!reaches(open, {Connect4, "192.168.0.7", printer, 50000, 631}));
    QVERIFY(!reaches(open, {Connect4, own, printer, 50000, 631, 6, cable}));
    QVERIFY(!reaches(open, {Connect6, "fe80::7", "fe80::50", 50000, 631}));
}

void WindowsOfficeGuardTest::devicesNextToAnOffice()
{
    // The office on the cable, the home on Wi-Fi: both, each with its own.
    auto both = access({office()}, {neighbour(machine, Link::Kind::Neighbour, {"172.20.0.1/20"})}, {{"10.20.0.5", 8443}});
    auto expected = texts(both) + texts(home());
    both.locals = home().locals;
    expected.sort();
    QCOMPARE(texts(both), expected);
    // Everything is open on this connection already, name servers too.
    auto opened = office({"192.168.1.20"}, false);
    opened.id = wifi;
    auto wide = access({opened});
    const auto without = texts(wide);
    wide.locals = home().locals;
    QCOMPARE(texts(wide), without);
    // The devices at home are no office: they open no neighbours.
    auto beside = access({}, {neighbour(machine, Link::Kind::Neighbour, {"172.20.0.1/20"})});
    beside.locals = home().locals;
    QCOMPARE(texts(beside), texts(home()));
}

void WindowsOfficeGuardTest::theRouterIsLeftOut_data()
{
    QTest::addColumn<QString>("subnet");
    QTest::addColumn<QString>("router");
    QTest::newRow("first") << "192.168.1.0/24" << "192.168.1.1";
    QTest::newRow("last") << "192.168.1.0/24" << "192.168.1.254";
    QTest::newRow("in the middle") << "192.168.1.0/24" << "192.168.1.128";
    QTest::newRow("smallest") << "172.20.10.4/30" << "172.20.10.5";
    QTest::newRow("largest") << "10.7.0.0/16" << "10.7.200.13";
}

void WindowsOfficeGuardTest::theRouterIsLeftOut()
{
    QFETCH(QString, subnet);
    QFETCH(QString, router);
    const auto ranges = Office::localDevices({"Wi-Fi", wifi, {}, subnet, router});
    const auto length = subnet.section('/', 1).toInt();
    QCOMPARE(ranges.size(), 32 - length); // no more than a filter takes, see limits()
    const auto first = QHostAddress(subnet.section('/', 0, 0)).toIPv4Address();
    // Every address once, only the router's never; and nothing beyond.
    for (qint64 address = qint64(first) - 2; address < qint64(first) + (qint64(1) << (32 - length)) + 2; ++address) {
        const auto text = QHostAddress(quint32(address)).toString();
        const auto found = std::count_if(ranges.cbegin(), ranges.cend(), [&](const QString& range) { return Office::rangeContains(range, text); });
        const bool inside = Office::rangeContains(subnet, text) && text != router;
        if (found != int(inside)) QCOMPARE(text + '=' + QString::number(found), text + '=' + QString::number(inside));
    }
    for (const auto& range : ranges) QCOMPARE(range, Office::normalisedRange(range));
}

void WindowsOfficeGuardTest::limits()
{
    auto full = access({});
    for (int index = 0; index < 16; ++index) {
        auto opening = office({});
        opening.id = cable + quint64(index);
        for (int network = 0; network < 16; ++network) opening.networks << QStringLiteral("10.%1.%2.0/24").arg(index).arg(network);
        full.links << opening;
    }
    for (int index = 0; index < 32; ++index) full.checks << Office::CheckServer{QStringLiteral("10.20.0.%1").arg(index + 1), 8443};
    for (int index = 0; index < 32; ++index) {
        auto beside = neighbour(machine + quint64(index), Link::Kind::Neighbour, {});
        for (int network = 0; network < 40; ++network) beside.addresses << QStringLiteral("172.20.%1.1/24").arg(network);
        full.neighbours << beside;
    }
    QList<Permit> list;
    QString problem;
    QVERIFY2(permits(full, list, problem), qPrintable(problem));
    QVERIFY2(list.size() < 512, qPrintable(QString::number(list.size()))); // the guard reads at most 2048 of its own
    for (const auto& permit : std::as_const(list)) QVERIFY(permit.local.size() <= 19 && permit.remote.size() <= 18);

    auto more = full;
    more.links << office();
    QCOMPARE(texts(more), QStringList("refused: more than 16 connections"));
    more = full;
    more.neighbours << neighbour(wifi, Link::Kind::Neighbour, {});
    QCOMPARE(texts(more), QStringList("refused: more than 32 neighbours"));
    more = full;
    more.checks << Office::CheckServer{"10.20.0.99", 8443};
    QCOMPARE(texts(more), QStringList("refused: more than 32 check servers"));
    more = full;
    for (int index = 0; index < 16; ++index) {
        more.locals << home("10.7.0.0/16", "10.7.0.20", "10.7.200.13").locals;
        more.locals.last().id += quint64(index);
    }
    QVERIFY2(permits(more, list, problem) && list.size() < 700, qPrintable(problem + QString::number(list.size())));
    more.locals << more.locals.first();
    QCOMPARE(texts(more), QStringList("refused: more than 16 networks with devices"));
    more = full;
    more.links.last().networks << "10.99.0.0/24";
    QCOMPARE(texts(more), QStringList("refused: more than 16 networks on one connection"));
}

void WindowsOfficeGuardTest::mistakesAreRefused_data()
{
    QTest::addColumn<Access>("bad");
    const auto good = office();
    const auto network = [&](const char* entry) { return access({good, office({"10.20.0.0/16", entry})}); };
    for (const auto entry : {"", "office", "vpn.example.com", "10.20.1", "10.20.0.0/33", "10.20.0.0/", "10.20.0.0/-1", "10.20.0.0/016",
             "0.0.0.0/0", "10.0.0.0/7", "0.0.0.0", "127.0.0.1", "224.0.0.0/4", "255.255.255.255", "::/0", "2001:db8::/15", "::1", "::ffff:10.20.0.7",
             "fe80::7", "fe80::7%5", "ff02::1", "10.20.0.7 "})
        QTest::newRow(qPrintable(QStringLiteral("network \"%1\"").arg(entry))) << network(entry);
    auto opening = good;
    opening.subnets = {"10.20.30.7"};
    QTest::newRow("subnet without a prefix") << access({opening});
    opening = good;
    opening.id = 0;
    QTest::newRow("no adapter") << access({opening});
    QTest::newRow("neighbour without an adapter") << access({good}, {neighbour(0, Link::Kind::Neighbour, {})});
    QTest::newRow("neighbour that leads somewhere") << access({good}, {neighbour(wifi, Link::Kind::Uplink, {"192.168.0.5/24"})});
    QTest::newRow("neighbour with a name") << access({good}, {neighbour(wifi, Link::Kind::Neighbour, {"printer/24"})});
    QTest::newRow("server by name") << access({good}, {}, {{"check.example.com", 8443}});
    QTest::newRow("server with a range") << access({good}, {}, {{"10.20.0.0/16", 8443}});
    QTest::newRow("server without a port") << access({good}, {}, {{"10.20.0.5", 0}});
    QTest::newRow("this computer as a server") << access({good}, {}, {{"127.0.0.1", 8443}});
    QTest::newRow("devices of the internet") << home("203.0.113.0/24", "203.0.113.20", "203.0.113.1");
    QTest::newRow("devices everywhere") << home("0.0.0.0/0");
    QTest::newRow("devices of a large network") << home("10.0.0.0/15", "10.0.0.20", "10.0.0.1");
    QTest::newRow("devices without a router") << home("192.168.1.0/24", "192.168.1.20", "");
    auto nowhere = home();
    nowhere.locals.first().id = 0;
    QTest::newRow("devices without an adapter") << nowhere;
}

void WindowsOfficeGuardTest::mistakesAreRefused()
{
    QFETCH(Access, bad);
    QList<Permit> list{Permit{}};
    QString problem;
    QVERIFY(!permits(bad, list, problem));
    QVERIFY(list.isEmpty()); // as a whole: what is right in it is not loaded either
    QCOMPARE(notValid(problem), "An office exception is not valid: " + problem);
}

void WindowsOfficeGuardTest::keysTellFiltersApart()
{
    auto open = access({office({"10.20.0.0/16", "2001:db8:1:2::/64"})}, {neighbour(machine, Link::Kind::Neighbour, {"172.20.0.1/20"})}, {{"10.20.0.5", 8443}});
    auto second = office({"10.20.0.0/16"});
    second.id = wifi;
    open.links << second << office({"10.20.30.7"}) << office({"10.20.0.0/16"}, false);
    QList<Permit> list;
    QString problem;
    QVERIFY(permits(open, list, problem));
    QSet<QUuid> keys;
    QSet<QString> lines;
    for (const auto& permit : std::as_const(list)) {
        QVERIFY(isOfficeKey(permit.key()));
        keys << permit.key();
        lines << text(permit);
    }
    QCOMPARE(keys.size(), list.size());
    QCOMPARE(lines.size(), list.size());
    QVERIFY(!isOfficeKey(QUuid::createUuid()));
    // A service of the next version finds what this one has left loaded.
    Permit permit;
    permit.lasting = true;
    permit.adapter = cable;
    permit.local << "10.20.0.0/16";
    QCOMPARE(permit.key(), QUuid("9b1d3f40-5a27-958f-4134-3f3b462ec11a"));
}

void WindowsOfficeGuardTest::orderAndRepetitionDoNotMatter()
{
    const auto keys = [](const Access& access) {
        QList<Permit> list;
        QString problem;
        permits(access, list, problem);
        QSet<QUuid> result;
        for (const auto& permit : std::as_const(list)) result << permit.key();
        return result;
    };
    auto one = office({"10.20.0.0/16", "10.30.0.0/16", "2001:db8:1:2::/64"}), other = office({"2001:db8:1:2::/64", "10.30.0.0/16", "10.20.5.0/16", "10.30.0.0/16"});
    other.name = "Another name";
    auto second = office();
    second.id = wifi;
    const auto first = keys(access({one, second}, {}, {{"10.20.0.5", 8443}, {"10.20.0.6", 8443}}));
    QCOMPARE(first.size(), 8 + 6 + 2);
    QCOMPARE(keys(access({second, other, other}, {}, {{"10.20.0.6", 8443}, {"10.20.0.5", 8443}})), first);
}

QTEST_GUILESS_MAIN(WindowsOfficeGuardTest)
#include "WindowsOfficeGuardTest.moc"
