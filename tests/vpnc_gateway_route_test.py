#!/usr/bin/env python3
"""The macOS gateway-route patch of the network script, run against stub tools.

The service runs the script as root, so the test never executes the real one:
it takes the patched functions out of the patch file and gives them a fake
`route` and `netstat` that only record what they were asked to do.
"""
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATCH = ROOT / "patches/vpnc-script-macos-gateway-route.patch"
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
    def run_script(self, netstat_table, call, system="Darwin"):
        with tempfile.TemporaryDirectory() as directory:
            directory = pathlib.Path(directory)
            log = directory / "route.log"
            (directory / "route").write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "' + str(log) + '"\n')
            (directory / "netstat").write_text("#!/bin/sh\ncat <<'TABLE'\n" + netstat_table + "\nTABLE\n")
            for tool in ("route", "netstat"):
                (directory / tool).chmod(stat.S_IRWXU)
            script = directory / "functions.sh"
            script.write_text(
                'OS="' + system + '"\nTUNDEV=utun9\nVPNGATEWAY=' + GATEWAY + "\n"
                'route_syntax_gw=""\nroute_syntax_del="delete"\n'
                "get_default_gw() { netstat -r -n | awk '/^default/ { print $2; exit; }'; }\n"
                + patched_functions() + "\n" + call + "\n")
            environment = dict(os.environ, PATH=str(directory) + ":/usr/bin:/bin")
            subprocess.run(["/bin/sh", str(script)], check=True, env=environment)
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
        other_tunnel = self.HEADER + "default            10.99.0.1          UGSc                utun4\n"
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


if __name__ == "__main__":
    unittest.main()
