#!/usr/bin/env python3
"""The macOS patch of the network script, run against stub tools.

The service runs the script as root, so nothing here reaches the real tools:
the first part takes the patched functions out of the patch file and gives them
a fake `route`, `netstat` and `scutil` that only record what they were asked to
do. The second part runs the whole script on a computer made of files.
"""
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = json.loads((ROOT / "scripts/macos-dependencies.json").read_text())["vpnc_script"]
PATCH = ROOT / MANIFEST["patch"]
GATEWAY = "203.0.113.10"


def patched_functions():
    """The new text of the patched region: context and added lines."""
    lines = []
    for line in PATCH.read_text().splitlines():
        if line.startswith(("---", "+++", "@@", "-")):
            continue
        lines.append(line[1:])
    text = "\n".join(lines)
    start = text.index("\tocgui_physical_gw() {")
    end = text.index("\tdel_vpngateway_route() {")
    end = text.index("\n\t}\n", end) + len("\n\t}\n")
    return text[text.rindex("\n", 0, start) + 1:end]


class GatewayRoute(unittest.TestCase):
    def run_script(self, netstat_table, call, system="Darwin", services="  No such key", gateway=GATEWAY):
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            log = directory / "route.log"
            script = directory / "functions.sh"
            script.write_text(
                'OS="' + system + '"\nTUNDEV=utun9\nVPNGATEWAY=' + gateway + "\n"
                'route_syntax_gw=""\nroute_syntax_del="delete"\nroute_syntax_inet6_host="-inet6 -host"\n'
                # The fake tools: a function goes before a program of that name.
                'route() { printf "%s\\n" "$*" >> "' + str(log) + '"; }\n'
                "netstat() { cat <<'TABLE'\n" + netstat_table + "\nTABLE\n}\n"
                # Asked for the order first and then for one service after the other.
                "scutil() {\nread -r show key\ncase \"$key\" in\n"
                "Setup:/Network/Global/IPv4) cat <<'ORDER'\n<dictionary> {\n  ServiceOrder : <array> {\n"
                "    0 : 00000000-0000-4000-8000-000000000001\n    1 : 00000000-0000-4000-8000-000000000002\n  }\n}\nORDER\n;;\n"
                "State:/Network/Service/00000000-0000-4000-8000-000000000001/IPv[46]) cat <<'SERVICES'\n"
                + services + "\nSERVICES\n;;\nesac\n}\n"
                "get_default_gw() { netstat -r -n | awk '/^default/ { print $2; exit; }'; }\n"
                + patched_functions() + "\n" + call + "\n")
            subprocess.run(["/bin/sh", str(script)], check=True, env=dict(os.environ, PATH="/usr/bin:/bin"))
            return log.read_text().splitlines() if log.exists() else []

    HEADER = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n"

    def test_network_changed_under_a_full_tunnel(self):
        # The default route goes through the VPN; the physical interface has a
        # new router; a host route to the old router is still installed.
        table = (self.HEADER
                 + "default            10.20.4.17         UGSc                utun9\n"
                 + "default            192.168.1.1        UGScIg                en0\n"
                 + GATEWAY + "       198.51.100.253     UGHS                  en0\n")
        self.assertEqual(self.run_script(table, "set_vpngateway_route"),
                         ["-n delete -host " + GATEWAY, "-n add -host " + GATEWAY + " 192.168.1.1"])

    def test_the_tunnel_is_never_used_as_the_router(self):
        # Only the tunnel has a default route (the physical network is down):
        # the existing host route is left alone rather than pointed at the VPN.
        table = self.HEADER + "default            10.20.4.17         UGSc                utun9\n"
        self.assertEqual(self.run_script(table, "set_vpngateway_route"), [])
        other_tunnel = self.HEADER + "default            10.20.9.1          UGSc                utun4\n"
        self.assertEqual(self.run_script(other_tunnel, "set_vpngateway_route"), [])

    def test_first_connection_uses_the_physical_router(self):
        table = self.HEADER + "default            192.0.2.1       UGScg                 en0\n"
        self.assertEqual(self.run_script(table, "set_vpngateway_route"),
                         ["-n delete -host " + GATEWAY, "-n add -host " + GATEWAY + " 192.0.2.1"])

    def test_disconnect_removes_the_route_whatever_it_points_at(self):
        table = self.HEADER + "default            192.168.1.1        UGScg                 en0\n"
        self.assertEqual(self.run_script(table, "del_vpngateway_route"), ["-n delete -host " + GATEWAY])

    def test_other_systems_keep_the_upstream_behaviour(self):
        table = self.HEADER + "default            192.168.1.1        UGS                   em0\n"
        self.assertEqual(self.run_script(table, "set_vpngateway_route", system="FreeBSD"),
                         ["add -host " + GATEWAY + " 192.168.1.1"])
        self.assertEqual(self.run_script(table, "del_vpngateway_route", system="FreeBSD"),
                         ["delete -host " + GATEWAY + " 192.168.1.1"])

    def test_only_plain_addresses_are_accepted_as_a_router(self):
        table = self.HEADER + "default            link#12            UCSg                  en0\n"
        self.assertEqual(self.run_script(table, "set_vpngateway_route"), [])

    @staticmethod
    def service(device, router):
        return ("<dictionary> {\n  Addresses : <array> {\n    0 : 198.51.100.7\n  }\n  ConfirmedInterfaceName : " + device
                + "\n  InterfaceName : " + device + "\n" + ("  Router : " + router + "\n" if router else "") + "}")

    def test_the_first_service_with_a_router_counts_not_the_first_route(self):
        # The routing table lists the network of a telephone first; the system
        # settings put the cable first.
        table = self.HEADER + "default            172.20.10.1        UGScIg                en8\n"
        for services, router in (
                (self.service("en7", "198.51.100.1") + "\n" + self.service("en8", "172.20.10.1"), "198.51.100.1"),
                # No router (a printer on a cable): macOS would not take it either.
                (self.service("en7", "") + "\n" + self.service("en0", "192.0.2.1"), "192.0.2.1"),
                ("  No such key\n" + self.service("en0", "192.0.2.1"), "192.0.2.1"),
                # Another VPN in the order is no network.
                (self.service("utun4", "10.20.9.1") + "\n" + self.service("ipsec0", "10.20.8.1") + "\n"
                 + self.service("en0", "192.0.2.1"), "192.0.2.1"),
                (self.service("utun9", "10.20.4.17"), "172.20.10.1")):
            with self.subTest(router=router):
                self.assertEqual(self.run_script(table, "set_vpngateway_route", services=services),
                                 ["-n delete -host " + GATEWAY, "-n add -host " + GATEWAY + " " + router])

    def test_server_with_an_ipv6_address(self):
        # A link-local router is no address without its interface.
        address = "2001:db8::10"
        self.assertEqual(self.run_script(self.HEADER, "set_vpngateway_route", services=self.service("en0", "fe80::1"),
                                         gateway=address),
                         ["-n delete -inet6 -host " + address, "-n add -inet6 -host " + address + " fe80::1%en0"])
        table = (self.HEADER + "default            fe80::%utun0       UGcIg               utun0\n"
                 + "default            fe80::2%en0        UGcg                  en0\n")
        self.assertEqual(self.run_script(table, "set_vpngateway_route", gateway=address),
                         ["-n delete -inet6 -host " + address, "-n add -inet6 -host " + address + " fe80::2%en0"])
        self.assertEqual(self.run_script(table, "del_vpngateway_route", gateway=address),
                         ["-n delete -inet6 -host " + address])

    def test_the_computer_itself_is_never_sent_to_a_router(self):
        table = self.HEADER + "default            192.0.2.1       UGScg                 en0\n"
        for address in ("127.0.0.1", "::1"):
            self.assertEqual(self.run_script(table, "set_vpngateway_route", gateway=address), [])
            self.assertEqual(self.run_script(table, "del_vpngateway_route", gateway=address), [])


# The tools of macOS as shell functions, for a computer that is made of files in
# $S. A function goes before a program of the same name, and the PATH of the test
# does not hold the real ones. The brackets keep their variables to themselves.
TOOLS = r"""
S='STATE'
note() { printf '%s\n' "$*" >> "$S/log"; }
uname() { case "$1" in -r) echo 27.3.0 ;; *) echo Darwin ;; esac; }
ifconfig() { :; }

# The tunnel while it has a router, else the first service in the order with one.
primary() (
	for id in "$TUNDEV" $(sed -n 's/^ServiceOrder . //p' "$S/store/Setup:/Network/Global/IPv4"); do
		if grep -q '^Router ' "$S/store/State:/Network/Service/$id/IPv4" 2>/dev/null; then
			echo "$id"
			return
		fi
	done
)

# A dictionary is a file with the lines "d.add" takes: "Name value" or "Name * value value".
scutil() (
	dict=""
	while read -r command key rest; do
		case "$command" in
		show)
			if [ "$key" = State:/Network/Global/IPv4 ] && [ -n "$(primary)" ]; then
				printf '<dictionary> {\n  PrimaryService : %s\n}\n' "$(primary)"
			elif [ -f "$S/store/$key" ]; then
				echo "<dictionary> {"
				awk '$2 == "*" { print "  " $1 " : <array> {"; for (i = 3; i <= NF; i++) print "    " i - 3 " : " $i; print "  }"; next }
					NF { print "  " $1 " : " ($2 == "#" ? $3 : $2) }' "$S/store/$key"
				echo "}"
			else
				echo "  No such key"
			fi ;;
		get)	dict=$(cat "$S/store/$key" 2>/dev/null) ;;
		d.init)	dict="" ;;
		d.add|d.remove)
			dict=$(printf '%s\n' "$dict" | grep -v "^$key ")
			[ "$command" = d.remove ] || dict=$(printf '%s\n' "$dict" "$key $rest") ;;
		set)
			mkdir -p "$S/store/${key%/*}"
			printf '%s\n' "$dict" > "$S/store/$key"
			# macOS writes this file anew whenever the name servers change.
			echo "nameserver 192.0.2.53" > "$S/resolv.conf" ;;
		remove)	rm -f "$S/store/$key" ;;
		esac
	done
)

networksetup() (
	command=$1
	name=$2
	shift
	case "$command" in
	-listnetworkserviceorder)
		echo "An asterisk (*) denotes that a network service is disabled."
		while read -r id device name; do
			printf '(1) %s\n(Hardware Port: %s, Device: %s)\n\n' "$name" "$name" "$device"
		done < "$S/services"
		return ;;
	-setdnsservers)	note "networksetup $*" ;;
	esac
	if [ ! -f "$S/dns/$name" ]; then
		echo "$name is not a recognized network service."
		return 4
	fi
	if [ "$command" = -getdnsservers ]; then
		if [ -s "$S/dns/$name" ]; then cat "$S/dns/$name"; else echo "There aren't any DNS Servers set on $name."; fi
	else
		shift
		if [ "$1" = Empty ]; then : > "$S/dns/$name"; else printf '%s\n' "$@" > "$S/dns/$name"; fi
	fi
)

# The interface behind an address: the tunnel or a link with that beginning.
device() (
	case "$1" in
	"$INTERNAL_IP4_ADDRESS"|"$INTERNAL_IP6_ADDRESS")	echo "$TUNDEV"; return ;;
	fe80::*%*)	[ ! -f "$S/link/${1#*%}" ] || echo "${1#*%}"; return ;;
	esac
	for link in "$S"/link/*; do
		[ -f "$link" ] || return
		read -r beginning < "$link"
		case "$1" in "$beginning"*)	echo "${link##*/}"; return ;; esac
	done
)

# Like the real one it ends well whatever happened; only its text tells.
route() (
	[ "$1" != -n ] || shift
	command=$1
	shift
	family=inet
	while :; do
		case "$1" in
		-inet6)	family=inet6 ;;
		-inet|-host)	;;
		-net)	return ;;
		*)	break ;;
		esac
		shift
	done
	entry="$S/route/$family-$1"
	case "$2" in *[!0-9a-z.:%]*)	echo "route: bad address: $2" >&2; return 68 ;; esac
	error=""
	case "$command" in
	get)
		if [ -f "$entry" ]; then
			awk '{ print "    gateway: " $1; print "  interface: " $2 }' "$entry"
		else
			echo "route: writing to routing socket: not in table" >&2
		fi
		return ;;
	delete)
		if [ -f "$entry" ]; then rm "$entry"; else error=": not in table"; fi ;;
	add)
		if [ -f "$entry" ]; then
			error=": File exists"
		elif [ -z "$2" ] || [ -z "$(device "$2")" ]; then
			error=": Network is unreachable"
		else
			echo "$2 $(device "$2")" > "$entry"
		fi ;;
	esac
	note "$command $1${2:+ $2}$error"
)

netstat() (
	case "$*" in *inet6)	families=inet6 ;; *inet)	families=inet ;; *)	families="inet inet6" ;; esac
	for family in $families; do
		owner=""
		if [ -f "$S/route/$family-default" ]; then
			read -r gateway owner < "$S/route/$family-default"
			echo "default $gateway UGSc $owner"
		fi
		case $family in inet)	entity=IPv4 ;; *)	entity=IPv6 ;; esac
		while read -r id device name; do
			[ "$device" = "$owner" ] || awk -v dev="$device" '$1 == "Router" {
				print "default " $2 ($2 ~ /^fe80/ ? "%" dev : "") " UGScIg " dev }' "$S/store/State:/Network/Service/$id/$entity" 2>/dev/null
		done < "$S/services"
		[ $family = inet ] || cat "$S/system-tunnels"
	done
)
"""


def patched_script():
    """The pinned upstream script with the patch, made the way the build does it."""
    for cache in (ROOT / "build", (ROOT / "build/deps").resolve().parent):
        source = cache / "dependency-source-cache" / MANIFEST["sha256"]
        if source.is_file():
            break
    else:
        raise unittest.SkipTest("the pinned network script has not been fetched (scripts/build-macos-deps.py)")
    assert hashlib.sha256(source.read_bytes()).hexdigest() == MANIFEST["sha256"], "wrong source"
    with tempfile.TemporaryDirectory() as directory:
        script = pathlib.Path(directory) / "vpnc-script"
        script.write_bytes(source.read_bytes())
        subprocess.run(["/usr/bin/patch", "-s", "-p1", "--no-backup-if-mismatch", str(script), str(PATCH)],
                       check=True, cwd=directory)
        return script.read_bytes()


class Computer:
    """Two network services, the cable before Wi-Fi in the order of the settings."""
    SERVICES = {"USB LAN": ("en7", "00000000-0000-4000-8000-000000000007"),
                "Wi-Fi": ("en0", "00000000-0000-4000-8000-000000000000")}

    def __init__(self, directory, script):
        self.state = pathlib.Path(directory)
        for name in ("dns", "link", "route", "run"):
            (self.state / name).mkdir()
        (self.state / "services").write_text("".join(f"{key} {device} {name}\n" for name, (device, key) in self.SERVICES.items()))
        # Every Mac of today has a few of these by itself.
        (self.state / "system-tunnels").write_text("default fe80::%utun0 UGcIg utun0\ndefault fe80::%utun1 UGcIg utun1\n")
        self.store("Setup:/Network/Global/IPv4", ServiceOrder=[key for _, key in self.SERVICES.values()])
        for name in self.SERVICES:
            self.settings(name, "")
        (self.state / "resolv.conf").write_text("nameserver 192.0.2.53\n")
        text = script.decode()
        for old, new, count in (("PATH=/sbin:/usr/sbin:$PATH\n", "PATH=/usr/bin:/bin\n" + TOOLS.replace("STATE", str(self.state)), 1),
                                ("/etc/resolv.conf", str(self.state / "resolv.conf"), None),
                                ("HOOKS_DIR=/etc/vpnc", "HOOKS_DIR=" + str(self.state / "hooks"), 1),
                                ("/var/run/vpnc", str(self.state / "run"), None)):
            assert text.count(old) == count or count is None and old in text, old
            text = text.replace(old, new)
        assert "/etc/resolv.conf" not in text and "/var/run/" not in text
        (self.state / "vpnc-script").write_text(text)

    def store(self, key, **values):
        path = self.state / "store" / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"{name} * {' '.join(value)}\n" if isinstance(value, list) else f"{name} {value}\n"
                                for name, value in values.items() if value))

    def stored(self, name, entity):
        path = self.state / "store" / f"State:/Network/Service/{self.SERVICES[name][1]}" / entity
        return dict(line.split(" ", 1) for line in path.read_text().splitlines() if line) if path.exists() else {}

    def settings(self, name, servers=None):
        path = self.state / "dns" / name
        if servers is not None:
            path.write_text("".join(server + "\n" for server in servers.split()))
        return " ".join(path.read_text().split())

    def route(self, target="default", family="inet"):
        path = self.state / "route" / f"{family}-{target}"
        return path.read_text().strip() if path.exists() else None

    def set_route(self, value, target="default", family="inet"):
        path = self.state / "route" / f"{family}-{target}"
        path.write_text(value) if value else path.unlink(missing_ok=True)

    def join(self, name, router, dns="192.0.2.53", router6=None):
        """A network comes; the default route follows unless a tunnel has it."""
        device, key = self.SERVICES[name]
        (self.state / "link" / device).write_text(router.rpartition(".")[0] + ".\n")
        self.store(f"State:/Network/Service/{key}/IPv4", InterfaceName=device, Router=router)
        self.store(f"State:/Network/Service/{key}/IPv6", InterfaceName=device, Router=router6)
        self.store(f"State:/Network/Service/{key}/DNS", ServerAddresses=dns.split(), DomainName="example.com")
        self.settle()

    def leave(self, name):
        device, key = self.SERVICES[name]
        (self.state / "link" / device).unlink()
        for entity in ("IPv4", "IPv6", "DNS"):
            (self.state / "store" / f"State:/Network/Service/{key}" / entity).unlink()
        self.settle()

    def settle(self):
        for family, entity in (("inet", "IPv4"), ("inet6", "IPv6")):
            if " utun" in (self.route(family=family) or ""):
                continue
            routes = [f"{self.stored(name, entity)['Router']}{'%' + device if family == 'inet6' else ''} {device}"
                      for name, (device, _) in self.SERVICES.items() if self.stored(name, entity).get("Router")]
            self.set_route(routes[0] if routes else None, family=family)

    def run(self, reason, **environment):
        """The script for one event; returns what it changed."""
        (self.state / "log").write_text("")
        result = subprocess.run(["/bin/sh", str(self.state / "vpnc-script")], capture_output=True, text=True, timeout=20, env={
            "PATH": "/usr/bin:/bin", "reason": reason, "VPNPID": "4711", "TUNDEV": "utun9", "VPNGATEWAY": GATEWAY,
            "INTERNAL_IP4_ADDRESS": "10.20.4.17", "INTERNAL_IP4_DNS": "10.20.0.53 10.20.0.54", **environment})
        assert result.returncode == 0, result.stderr
        return (self.state / "log").read_text().splitlines()

    def reconnect(self, **environment):
        return self.run("attempt-reconnect", **environment) + self.run("reconnect", **environment)

    def leftovers(self):
        """What a session may not leave behind."""
        return ([path.name for path in (self.state / "run").iterdir()]
                + [path.name for path in (self.state / "store/State:/Network/Service/utun9").glob("*")]
                + [path.name for path in (self.state / "route").iterdir() if not path.name.endswith("-default")])


SPLIT = dict(CISCO_SPLIT_INC="1", CISCO_SPLIT_INC_0_ADDR="10.20.0.0", CISCO_SPLIT_INC_0_MASK="255.255.0.0",
             CISCO_SPLIT_INC_0_MASKLEN="16")
VPN_DNS = "10.20.0.53 10.20.0.54"


class WholeSession(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = patched_script()

    def computer(self, **network):
        directory = tempfile.TemporaryDirectory(prefix="ocgui-network-fixture-")
        self.addCleanup(directory.cleanup)
        computer = Computer(directory.name, self.script)
        computer.join("Wi-Fi", "192.0.2.1", **network)
        return computer

    def test_the_patch_gives_the_pinned_script(self):
        # What the build checks as well, before it lets root run the result.
        self.assertEqual(hashlib.sha256(self.script).hexdigest(), MANIFEST["patched_sha256"])

    def test_the_network_is_as_before_after_a_session(self):
        computer = self.computer(router6="fe80::a")
        computer.settings("Wi-Fi", "192.0.2.99")
        computer.run("pre-init")
        computer.run("connect")
        self.assertEqual(computer.route(), "10.20.4.17 utun9")
        self.assertEqual(computer.route(GATEWAY), "192.0.2.1 en0")
        computer.run("disconnect")
        self.assertEqual(computer.route(), "192.0.2.1 en0")
        self.assertEqual(computer.route(family="inet6"), "fe80::a%en0 en0")
        # Name servers that somebody has entered by hand are none of our business.
        self.assertEqual(computer.settings("Wi-Fi"), "192.0.2.99")
        self.assertEqual(computer.stored("Wi-Fi", "DNS")["ServerAddresses"], "* 192.0.2.53")
        self.assertEqual(computer.leftovers(), [])

    def test_a_session_that_ends_in_another_network(self):
        for router in ("198.51.100.1", "192.0.2.254"):  # the second one: the same addresses, another router
            with self.subTest(router=router):
                computer = self.computer()
                computer.settings("Wi-Fi", "192.0.2.99")
                computer.run("connect")
                computer.join("Wi-Fi", router, dns="198.51.100.53")
                self.assertEqual(computer.route(), "10.20.4.17 utun9")
                computer.reconnect()
                self.assertEqual(computer.route(GATEWAY), router + " en0")
                computer.run("disconnect")
                self.assertEqual(computer.route(), router + " en0")
                self.assertEqual(computer.settings("Wi-Fi"), "192.0.2.99")
                self.assertEqual(computer.stored("Wi-Fi", "DNS")["ServerAddresses"], "* 198.51.100.53")
                self.assertEqual(computer.leftovers(), [])

    def test_a_cable_takes_over_from_wifi(self):
        computer = self.computer()
        computer.run("connect")
        computer.join("USB LAN", "198.51.100.1")  # Wi-Fi stays on
        computer.reconnect()
        self.assertEqual(computer.route(GATEWAY), "198.51.100.1 en7")
        computer.run("disconnect")
        self.assertEqual(computer.route(), "198.51.100.1 en7")

    def test_no_network_at_the_end(self):
        computer = self.computer()
        computer.run("connect")
        computer.leave("Wi-Fi")
        self.assertEqual(computer.reconnect(), [])  # the route to the server is left as it is
        computer.run("disconnect")
        self.assertIsNone(computer.route())
        self.assertEqual(computer.leftovers(), [])

    def test_the_route_of_another_vpn(self):
        def started_behind_another_vpn():
            computer = self.computer()
            (computer.state / "link/utun4").write_text("10.20.9.\n")
            computer.set_route("10.20.9.1 utun4")
            computer.run("connect")
            self.assertEqual(computer.route(GATEWAY), "192.0.2.1 en0")
            return computer
        computer = started_behind_another_vpn()
        computer.run("disconnect")
        self.assertEqual(computer.route(), "10.20.9.1 utun4")
        # The other one has ended in between: its route cannot come back.
        computer = started_behind_another_vpn()
        (computer.state / "link/utun4").unlink()
        computer.run("disconnect")
        self.assertEqual(computer.route(), "192.0.2.1 en0")

    def test_ipv6_inside_the_vpn(self):
        # One default route only is what an older Mac has; the script could
        # replace just that. The router of the first network must not follow.
        for system_tunnels in (True, False):
            for router, result in (("fe80::b", "fe80::b%en0 en0"), (None, None)):
                with self.subTest(system_tunnels=system_tunnels, router=router):
                    computer = self.computer(router6="fe80::a")
                    if not system_tunnels:
                        (computer.state / "system-tunnels").write_text("")
                    address = dict(INTERNAL_IP6_ADDRESS="2001:db8:20::17")
                    computer.run("connect", **address)
                    self.assertEqual(computer.route(family="inet6"), "fe80::a%en0 en0" if system_tunnels else "2001:db8:20::17 utun9")
                    computer.join("Wi-Fi", "198.51.100.1", router6=router)
                    changes = computer.run("disconnect", **address)
                    if system_tunnels:  # macOS has its own route, it is right already
                        self.assertEqual([line for line in changes if "fe80" in line], [])
                    if computer.route(family="inet6") == "2001:db8:20::17 utun9":
                        computer.set_route(None, family="inet6")  # goes with the tunnel
                    self.assertEqual(computer.route(family="inet6"), result)

    def test_split_routing_gives_the_name_servers_back(self):
        for own in ("", "192.0.2.99 2001:db8::99"):
            with self.subTest(own=own):
                computer = self.computer(dns="192.0.2.53 2001:db8::53")
                computer.settings("Wi-Fi", own)
                computer.run("connect", **SPLIT)
                self.assertEqual(computer.route(), "192.0.2.1 en0")
                self.assertEqual(computer.settings("Wi-Fi"), VPN_DNS)
                self.assertEqual(computer.stored("Wi-Fi", "DNS")["ServerAddresses"], "* " + VPN_DNS + " 192.0.2.53 2001:db8::53")
                computer.run("disconnect", **SPLIT)
                self.assertEqual(computer.settings("Wi-Fi"), own)
                self.assertEqual(computer.stored("Wi-Fi", "DNS"), {"ServerAddresses": "* 192.0.2.53 2001:db8::53", "DomainName": "example.com"})
                self.assertEqual(computer.route(), "192.0.2.1 en0")
                self.assertEqual(computer.leftovers(), [])

    def test_split_routing_that_ends_in_another_network(self):
        # The second network has the name servers of the VPN itself: the office.
        for dns in ("198.51.100.53", VPN_DNS, VPN_DNS + " 198.51.100.53"):
            with self.subTest(dns=dns):
                computer = self.computer()
                computer.settings("Wi-Fi", "192.0.2.99")
                computer.run("connect", **SPLIT)
                computer.join("Wi-Fi", "198.51.100.1", dns=dns)
                computer.reconnect(**SPLIT)
                self.assertEqual(computer.settings("Wi-Fi"), VPN_DNS)
                computer.run("disconnect", **SPLIT)
                self.assertEqual(computer.settings("Wi-Fi"), "192.0.2.99")
                self.assertEqual(computer.stored("Wi-Fi", "DNS")["ServerAddresses"], "* " + dns)

    def test_split_routing_follows_from_wifi_to_a_cable(self):
        for wifi_stays in (True, False):
            for reconnect in (True, False):
                with self.subTest(wifi_stays=wifi_stays, reconnect=reconnect):
                    computer = self.computer()
                    computer.settings("Wi-Fi", "192.0.2.99")
                    computer.settings("USB LAN", "198.51.100.99")
                    computer.run("connect", **SPLIT)
                    computer.join("USB LAN", "198.51.100.1", dns="198.51.100.53")
                    if not wifi_stays:
                        computer.leave("Wi-Fi")
                    if reconnect:
                        computer.reconnect(**SPLIT)
                        self.assertEqual(computer.settings("USB LAN"), VPN_DNS)
                        self.assertEqual(computer.settings("Wi-Fi"), "192.0.2.99")
                        self.assertEqual([line for line in computer.reconnect(**SPLIT) if "networksetup" in line], [])
                    computer.run("disconnect", **SPLIT)
                    self.assertEqual(computer.settings("Wi-Fi"), "192.0.2.99")
                    self.assertEqual(computer.settings("USB LAN"), "198.51.100.99")
                    self.assertEqual(computer.stored("USB LAN", "DNS")["ServerAddresses"], "* 198.51.100.53")
                    if wifi_stays:
                        self.assertEqual(computer.stored("Wi-Fi", "DNS")["ServerAddresses"], "* 192.0.2.53")
                    self.assertEqual(computer.leftovers(), [])

    def test_the_next_session_cleans_up_after_one_without_an_end(self):
        for following in ({}, SPLIT):
            with self.subTest(following=following):
                computer = self.computer()
                computer.settings("Wi-Fi", "192.0.2.99")
                computer.run("connect", **SPLIT)  # and then the service is killed
                other = dict(following, VPNPID="4712", INTERNAL_IP4_DNS="10.20.3.53")
                computer.run("connect", **other)
                self.assertEqual(computer.settings("Wi-Fi"), "10.20.3.53" if following else "192.0.2.99")
                self.assertEqual((computer.state / "run/ocgui-dns").exists(), bool(following))
                computer.run("disconnect", **other)
                self.assertEqual(computer.settings("Wi-Fi"), "192.0.2.99")
                self.assertEqual(computer.stored("Wi-Fi", "DNS")["ServerAddresses"], "* 192.0.2.53")
                self.assertFalse((computer.state / "run/ocgui-dns").exists())

    def test_after_a_restart_of_the_computer_there_is_no_note(self):
        # The settings outlive a restart, the note does not: the servers of the
        # VPN are then no choice of the user's.
        computer = self.computer()
        computer.settings("Wi-Fi", VPN_DNS)
        computer.run("connect", **SPLIT)
        computer.run("disconnect", **SPLIT)
        self.assertEqual(computer.settings("Wi-Fi"), "")

    def test_a_choice_made_during_the_session_stays(self):
        computer = self.computer()
        computer.run("connect", **SPLIT)
        computer.settings("Wi-Fi", "203.0.113.53")
        computer.run("disconnect", **SPLIT)
        self.assertEqual(computer.settings("Wi-Fi"), "203.0.113.53")


if __name__ == "__main__":
    unittest.main()
