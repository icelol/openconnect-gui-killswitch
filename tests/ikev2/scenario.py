# SPDX-License-Identifier: GPL-2.0-or-later
"""The installed program against a server with IKEv2 and OpenConnect at one address.

Changes routes, name servers and the firewall of the computer: only for a Windows
that is thrown away afterwards.   scenario.py <installer> <shared folder> [part ...]
"""
import ctypes
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from ctypes import wintypes

assert os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true", "Only for a disposable Windows runner"
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = os.path.join(os.environ["ProgramFiles"], "OpenConnect-GUI-KillSwitch")
PROGRAM, ENGINE = os.path.join(FOLDER, "openconnect-gui.exe"), "ocgui-ikev2.exe"
DATA = os.path.join(os.environ["ProgramData"], "OpenConnect-GUI-KillSwitch")

if sys.argv[1] == "--watchdog":
    # A block that nobody takes back would cut the runner off for good.
    for _ in range(1400):
        if os.path.exists(sys.argv[2]):
            sys.exit(0)
        time.sleep(1)
    subprocess.run([PROGRAM, "--recover-killswitch"], timeout=60)
    sys.exit(0)

INSTALLER, SHARED = (os.path.abspath(path) for path in sys.argv[1:3])
OUTER = "192.0.2.10"
NAMED, NUMBERED = "https://vpn.example.com", "https://" + OUTER
SPLIT = ["192.0.2.0/24", "198.51.100.1/32", "198.51.100.2/31", "198.51.100.4/30", "198.51.100.8/31"]
TUNNEL = "OpenConnect IKEv2"
results, speeds = [], {}
kept_log = "" # of the service, from before a clean installation
user, password = (open(os.path.join(SHARED, name)).read() for name in ("user", "password"))


def check(name, good, detail=""):
    results.append({"check": name, "ok": bool(good), "detail": str(detail)})
    print(("ok    " if good else "FAIL  ") + name + (f"  [{detail}]" if detail != "" else ""), flush=True)
    return good


def run(*command, timeout=60, fine=True):
    done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    assert not fine or not done.returncode, f"{command[0]} {command[1:]}: {done.returncode} {done.stdout[-800:]} {done.stderr[-800:]}"
    return done.stdout + done.stderr


def powershell(script):
    return subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=60).stdout.strip()


def gateway(*arguments):
    script = os.path.join(HERE, "gateway.sh").replace("\\", "/")
    return run("wsl", "-d", "Ubuntu-24.04", "-u", "root", "--", f"/mnt/{script[0].lower()}{script[2:]}", *arguments, fine=False, timeout=30)


# --- the service, spoken to as the window does it

kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
kernel.CreateFileW.restype = wintypes.HANDLE
kernel.PeekNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
kernel.ReadFile.argtypes = kernel.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
kernel.CloseHandle.argtypes = [wintypes.HANDLE]


class Service:
    def __init__(self):
        self.handle, self.number = None, 0
        self.open()

    def open(self, timeout=40):
        if self.handle:
            kernel.CloseHandle(self.handle)
        self.waiting, self.events = b"", []
        end = time.monotonic() + timeout
        while True:
            self.handle = kernel.CreateFileW(r"\\.\pipe\OpenConnectKillSwitch-control-v1", 0xC0000000, 0, None, 3, 0x00120000, None)
            if self.handle != ctypes.c_void_p(-1).value:
                break
            assert time.monotonic() < end, "The service does not open its pipe"
            time.sleep(0.2)
        self.request("status")

    def request(self, method, params=None):
        self.number += 1
        text, count = (json.dumps({"id": self.number, "method": method, "params": params or {}}) + "\n").encode(), wintypes.DWORD()
        assert kernel.WriteFile(self.handle, text, len(text), ctypes.byref(count), None), "The pipe is closed"
        end = time.monotonic() + 10
        while time.monotonic() < end:
            while b"\n" in self.waiting:
                line, self.waiting = self.waiting.split(b"\n", 1)
                answer = json.loads(line)
                if answer.get("id") == self.number:
                    assert not answer.get("error"), answer["error"]
                    return answer.get("result", {})
                self.events.append(answer)
            assert kernel.PeekNamedPipe(self.handle, None, 0, None, ctypes.byref(count), None), "The pipe is closed"
            if count.value:
                part = ctypes.create_string_buffer(count.value)
                kernel.ReadFile(self.handle, part, len(part), ctypes.byref(count), None)
                self.waiting += part.raw[:count.value]
            else:
                time.sleep(0.02)
        raise AssertionError("The service does not answer")

    def vpn(self):
        return self.request("status")["vpn"]

    def until(self, what, timeout=20):
        """Waits until what(vpn status) is true; the last status."""
        end = time.monotonic() + timeout
        while True:
            state = self.vpn()
            if what(state) or time.monotonic() > end:
                return state
            time.sleep(0.1)

    def errors(self):
        return [event for event in self.events if event.get("event") == "error"]

    def block(self, on):
        self.request("firewall", {"enabled": on, **({"gateway": NUMBERED} if on else {})})
        end = time.monotonic() + 20
        while time.monotonic() < end:
            state = self.request("status")["firewall"]
            if not state["busy"] and state["verified"] and state["armed"] == on:
                return True
            time.sleep(0.1)
        print("      ", state)
        return False


class Attempt:
    """One Connect, with its questions answered."""

    def __init__(self, protocol, at=NAMED, secret=password, name=user, timeout=50, **options):
        service.events.clear()
        started = time.monotonic()
        self.ways, self.asked = [], []
        service.request("connect", {"gateway": at, "protocol": protocol, "username": name, **({"options": options} if options else {})})
        seen = 0
        while time.monotonic() < started + timeout:
            self.vpn = service.vpn()
            way = self.vpn.get("way", {}).get("type")
            if way and self.ways[-1:] != [way]:
                self.ways.append(way)
            for event in service.events[seen:]:
                if event.get("event") == "auth":
                    self.asked.append(event["title"] if event.get("secret") else "name")
                    service.request("auth", {"challenge": event["challenge"], "accepted": True, "answer": secret if event.get("secret") else name})
            seen = len(service.events)
            if self.vpn["state"] == "connected" or (self.vpn["state"] == "disconnected" and (service.errors() or self.ways)):
                break
            time.sleep(0.05)
        self.seconds = time.monotonic() - started
        self.up = self.vpn["state"] == "connected"
        self.address = (self.vpn.get("ip") or "").split("/")[0]
        self.codes = [event.get("code") or event.get("message") for event in service.errors()]
        self.said = f"{self.seconds:.1f} s, ways {self.ways}, {self.address or self.codes}"

    def over(self, code=None):
        return not self.up and (code is None or self.codes == [code])


def keep_the_way():
    """The network script of OpenConnect gives every server a route through the
    router of the network, and in the end removes all that lead there. This server
    is behind another link: a better route has to be there before each session."""
    router = open(os.path.join(SHARED, "address")).read().strip()
    powershell(f"$i = (Find-NetRoute -RemoteIPAddress {OUTER} | Select-Object -First 1).InterfaceIndex;"
               f"New-NetRoute -InterfaceIndex $i -DestinationPrefix {OUTER}/32 -NextHop {router} -RouteMetric 0 -PolicyStore ActiveStore | Out-Null")


def disconnect():
    service.request("disconnect")
    return service.until(lambda vpn: vpn["state"] == "disconnected")["state"] == "disconnected"


# --- the network of this computer

def network():
    """Routes and name servers, to compare before and after."""
    return json.loads(powershell(
        "$r = Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object { \"$($_.DestinationPrefix) via $($_.NextHop) on $($_.InterfaceAlias)\" };"
        "$d = Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses | ForEach-Object { \"$($_.InterfaceAlias) $($_.ServerAddresses -join ',')\" };"
        "@{ routes = @($r | Sort-Object); dns = @($d | Sort-Object) } | ConvertTo-Json -Compress"))


def same(name):
    after = network()
    changed = [f"{sign} {line}" for part in ("routes", "dns") for sign, one, other in (("-", before, after), ("+", after, before))
               for line in sorted(set(one[part]) - set(other[part]))]
    left = powershell("(Get-ChildItem HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig -ErrorAction SilentlyContinue"
                      " | Where-Object PSChildName -like 'OpenConnect*').PSChildName; (Get-Process ocgui-ikev2 -ErrorAction SilentlyContinue).Id;"
                      f"(Get-NetAdapter -Name '{TUNNEL}' -ErrorAction SilentlyContinue).Name")
    check(f"{name}: routes, name servers, adapters and processes are as before", not changed and not left, " ".join(changed + left.split("\n")).strip())


def routes_of_tunnel():
    return sorted(line.split()[0] for line in network()["routes"] if line.endswith(" on " + TUNNEL))


def way_to(address):
    return powershell(f"(Find-NetRoute -RemoteIPAddress {address} | Select-Object -Last 1).InterfaceAlias")


def fetch(address, path="/", timeout=4):
    try:
        with urllib.request.urlopen(f"http://{address}:8080{path}", timeout=timeout) as answer:
            return answer.read().decode()
    except OSError:
        return None


def fetched(address, expected, seconds=15):
    """The first packets of a tunnel may be lost."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if fetch(address, timeout=2) == expected:
            return True
    return False


def resolve(name):
    return powershell(f"Clear-DnsClientCache; (Resolve-DnsName {name} -Type A -ErrorAction SilentlyContinue).IPAddress")


def internet():
    for address in ("1.1.1.1", "8.8.8.8"):
        try:
            with socket.create_connection((address, 443), timeout=2):
                return True
        except OSError:
            pass
    return False


def knock():
    """Does IKE answer a program that is not ours? A question of version 3.0 leaves nothing behind."""
    answered = []
    for port in (500, 4500):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(1)
            try:
                for _ in range(2):
                    probe.sendto((b"" if port == 500 else b"\0\0\0\0") + os.urandom(8) + b"\0" * 9 + b"\x30\x22\x08\0\0\0\0\0\0\0\x1c", (OUTER, port))
                probe.recv(500)
                answered.append(port)
            except OSError:
                pass
    return answered


def speed(name, address):
    size, started = 60_000_000, time.monotonic()
    data = fetch(address, f"/data/{size}", timeout=40)
    rate = size * 8 / (time.monotonic() - started) / 1e6
    speeds[name] = round(rate)
    check(f"{name}: 60 MB arrive whole", data and len(data) == size, f"{rate:.0f} Mbit/s")


# --- what is checked

def authority_of_windows():
    """A server whose authority only Windows knows, as in a company with its own."""
    authority = os.path.join(SHARED, "ca.pem")
    stranger = Attempt("ikev2")
    check("an unknown authority: refused before the password", stranger.over("ikev2-gateway-not-trusted") and not stranger.asked, stranger.said)
    run("certutil", "-addstore", "Root", authority)
    known = Attempt("ikev2")
    check("an authority of the Windows store: connected", known.up, known.said)
    disconnect()
    run("certutil", "-delstore", "Root", "IKEv2 test authority", fine=False)
    same("the Windows store")


def trust():
    """From here on both kinds of VPN know the authority."""
    with open(os.path.join(FOLDER, "ca-bundle.crt"), "a") as bundle:
        bundle.write("\n" + open(os.path.join(SHARED, "ca.pem")).read())


def automatic():
    one = Attempt("auto")
    if not check("automatic: IKEv2", one.up and one.ways == ["ikev2"] and one.vpn["way"]["automatic"], one.said):
        return
    check("automatic: one question, for the password", one.asked == ["Пароль VPN"], one.asked)
    check("automatic: address, name server and the number of networks", one.address.startswith("10.77.0.") and one.vpn["dns"] == "192.0.2.53"
          and one.vpn["server"]["routes"] == len(SPLIT), json.dumps(one.vpn["server"]))
    check("automatic: the networks of the server are routed", set(SPLIT) <= set(routes_of_tunnel()))
    check("automatic: they answer through the tunnel", fetched("192.0.2.77", one.address) and fetched("198.51.100.1", one.address))
    check("automatic: the rest of the Internet stays direct", internet() and way_to("1.1.1.1") != TUNNEL and way_to("198.51.100.200") != TUNNEL)
    check("automatic: a name of the office", resolve("wiki.corp.example.com") == "198.51.100.1")
    check("automatic: a name of the Internet", resolve("one.one.one.one"))
    gateway("--initiate", "--ike", "split", "--child", "extra")
    vpn = service.until(lambda vpn: vpn["server"]["routes"] == len(SPLIT) + 1)
    check("automatic: a network the server adds later", vpn["server"]["routes"] == len(SPLIT) + 1 and fetched("203.0.113.1", one.address), vpn["server"])
    gateway("--terminate", "--child", "extra")
    vpn = service.until(lambda vpn: vpn["server"]["routes"] == len(SPLIT))
    check("automatic: and takes back", vpn["server"]["routes"] == len(SPLIT) and "203.0.113.0/24" not in routes_of_tunnel())
    speed("IKEv2", "192.0.2.77")
    end, stats = time.monotonic() + 15, []
    while time.monotonic() < end and not (stats and int(stats[-1]["rx"]) > 50_000_000):
        time.sleep(0.5)
        service.vpn()
        stats = [event for event in service.events if event.get("event") == "stats"]
    check("automatic: traffic is counted", stats and int(stats[-1]["rx"]) > 50_000_000, stats[-1:])
    check("automatic: disconnected", disconnect() and not service.errors(), service.errors())
    same("automatic")


def openconnect():
    keep_the_way()
    one = Attempt("anyconnect")
    if check("OpenConnect at the same address", one.up and one.ways == ["openconnect"], one.said):
        # Not the network of the server: to that one the bench has a way of its own.
        check("OpenConnect: the networks answer", fetched("198.51.100.1", one.address))
        speed("OpenConnect", "198.51.100.1")
        check("OpenConnect: disconnected", disconnect())
    same("OpenConnect")


def without_udp():
    gateway("block")
    try:
        keep_the_way()
        one = Attempt("auto")
        check("UDP is closed: OpenConnect takes over by itself", one.up and one.ways == ["ikev2", "openconnect"]
              and one.vpn["way"].get("instead") == "silent" and not one.codes, one.said)
        check("UDP is closed: the networks answer", one.up and fetched("198.51.100.1", one.address))
        disconnect()
        alone = Attempt("ikev2")
        check("UDP is closed: IKEv2 alone says so", alone.over("ikev2-silent") and alone.ways == ["ikev2"], alone.said)
    finally:
        gateway("unblock")
    same("UDP is closed")


def udp_closes():
    """IKEv2 is up when the network stops letting anything but the web through."""
    for on in (False, True):
        name = "UDP closes, under the block" if on else "UDP closes"
        if on and not check(f"{name}: the block is on", service.block(True)):
            return
        try:
            keep_the_way()
            one = Attempt("auto", at=NUMBERED)
            if not check(f"{name}: connected over IKEv2", one.up and one.ways == ["ikev2"], one.said):
                return
            gateway("block")
            started = time.monotonic()
            vpn = service.until(lambda vpn: vpn["state"] != "connected"
                                or (not vpn.get("lost") and vpn.get("way", {}).get("type") == "openconnect"), 120)
            check(f"{name}: goes on over OpenConnect", vpn["state"] == "connected" and not service.errors()
                  and vpn.get("way") == {"type": "openconnect", "automatic": True, "instead": "lost"},
                  f"{time.monotonic() - started:.0f} s, {vpn.get('way')} {service.errors()}")
            asked = [event for event in service.events if event.get("event") == "auth"]
            check(f"{name}: no second question", len(asked) == 1, len(asked))
            check(f"{name}: the networks answer", fetched("198.51.100.1", (vpn.get("ip") or "").split("/")[0]))
            if on:
                check(f"{name}: no Internet beside the VPN", not internet())
        finally:
            disconnect()
            gateway("unblock")
            if on:
                check(f"{name}: the block is off", service.block(False) and internet())
        same(name)


def data_is_dropped():
    """The network lets IKE through, and nothing of what the tunnel carries."""
    gateway("drop-data")
    try:
        keep_the_way()
        one = Attempt("auto")
        check("no data over IKEv2: OpenConnect takes over", one.up and one.ways == ["ikev2", "openconnect"]
              and one.vpn["way"].get("instead") == "no-data" and not one.codes, one.said)
        check("no data over IKEv2: the networks answer", one.up and fetched("198.51.100.1", one.address))
        disconnect()
        keep_the_way()
        again = Attempt("auto")
        check("no data over IKEv2: remembered for this network", again.up and again.ways == ["openconnect"]
              and again.vpn["way"].get("instead") == "no-data-before", again.said)
        disconnect()
        alone = Attempt("ikev2")
        check("no data over IKEv2: IKEv2 alone says so", alone.up and service.until(lambda vpn: vpn.get("stalled"), 5).get("stalled"), alone.said)
        gateway("let-data")
        check("the data is let through: the connection works", not service.until(lambda vpn: not vpn.get("stalled"), 15).get("stalled")
              and fetched("192.0.2.77", alone.address))
        gateway("drop-data")
        disconnect()
    finally:
        gateway("let-data")
    same("no data over IKEv2")
    back = Attempt("auto")
    check("what has worked is taken again", back.up and back.ways == ["ikev2"], back.said)
    disconnect()


def wrong_password():
    one = Attempt("auto", secret="not " + password)
    check("wrong password: asked three times, nowhere else", one.over("auth-refused") and one.ways == ["ikev2"]
          and one.asked == ["Пароль VPN", "name", "Пароль VPN", "name", "Пароль VPN"], f"{one.said} {one.asked}")
    odd = Attempt("ikev2", ikev2Name="other.example.com")
    check("a name the server does not have", not odd.up and odd.codes[0].startswith("ikev2-gateway-") and not odd.asked, odd.said)
    same("wrong password")


def network_changes():
    """The address of this computer changes under a running connection, as between two Wi-Fi networks."""
    # Asked for while there is no tunnel: with one it is the way to the server's network.
    index, old, length, link = powershell(
        f"$r = Find-NetRoute -RemoteIPAddress {OUTER} | Select-Object -First 1; \"$($r.InterfaceIndex) $($r.IPAddress) \" +"
        "(Get-NetIPAddress -IPAddress $r.IPAddress).PrefixLength + ' ' + $r.InterfaceAlias").split(maxsplit=3)
    # The other link is the one this computer is led by: without it nobody would hear of it again.
    if not check("a new address: of the link to the server", "WSL" in link, link):
        return
    one = Attempt("auto")
    if not check("a new address: connected", one.up, one.said):
        return
    new = old.rsplit(".", 1)[0] + ".77"
    powershell(f"New-NetIPAddress -InterfaceIndex {index} -IPAddress {new} -PrefixLength {length} -PolicyStore ActiveStore | Out-Null;"
               f"while ((Get-NetIPAddress -IPAddress {new}).AddressState -ne 'Preferred') {{ Start-Sleep -Milliseconds 50 }};"
               f"Remove-NetIPAddress -IPAddress {old} -Confirm:$false")
    started = time.monotonic()
    try:
        back = fetched("192.0.2.77", one.address, 40)
        check("a new address: the connection goes on with it", back, f"{time.monotonic() - started:.1f} s, {old} -> {new}")
        seen = gateway("--list-sas")
        check("a new address: the server knows it, without a new login", new in seen and len(service.events) and
              not [event for event in service.events if event.get("event") == "auth"][1:], seen[:300])
    finally:
        powershell(f"New-NetIPAddress -InterfaceIndex {index} -IPAddress {old} -PrefixLength {length} -PolicyStore ActiveStore | Out-Null;"
                   f"while ((Get-NetIPAddress -IPAddress {old}).AddressState -ne 'Preferred') {{ Start-Sleep -Milliseconds 50 }};"
                   f"Remove-NetIPAddress -IPAddress {new} -Confirm:$false")
        # Windows drops the routes through an address with it.
        run("route", "add", "192.0.2.0", "mask", "255.255.255.0", open(os.path.join(SHARED, "address")).read().strip(), fine=False)
    check("a new address: and back", fetched("192.0.2.77", one.address, 40))
    disconnect()


def under_the_block():
    check("IKE answers any program without the block", knock() == [500, 4500], knock())
    running = Attempt("auto", at=NUMBERED)
    if not check("the block is on, with the VPN up", service.block(True) and running.up, running.said):
        return
    try:
        vpn = service.until(lambda vpn: not vpn.get("lost") or vpn["state"] != "connected", 30)
        check("the block is turned on: the VPN goes on, the rest is closed", vpn["state"] == "connected"
              and fetched("192.0.2.77", vpn.get("ip")) and not internet() and not service.errors(), service.errors())
        disconnect()
        check("the block: no Internet, no networks of the server, no IKE for others", not internet() and not fetch("192.0.2.77") and not knock())
        one = Attempt("auto", at=NUMBERED)
        if not check("the block: IKEv2 gets through", one.up and one.ways == ["ikev2"], one.said):
            return
        check("the block: the networks answer", fetched("192.0.2.77", one.address))
        check("the block: names of the office", resolve("wiki.corp.example.com") == "198.51.100.1")
        check("the block: still no Internet beside the VPN, no IKE for others", not internet() and not knock())

        # IKEv2 alone: "auto" would go on over OpenConnect before long, see udp_closes().
        disconnect()
        one = Attempt("ikev2", at=NUMBERED)
        gateway("block")
        started = time.monotonic()
        lost = service.until(lambda vpn: vpn.get("lost"), 90).get("lost")
        check("a loss is noticed", one.up and lost, f"{time.monotonic() - started:.0f} s")
        check("a loss: nothing goes around the VPN", not internet() and not fetch("192.0.2.77", timeout=2))
        gateway("unblock")
        started = time.monotonic()
        vpn = service.until(lambda vpn: not vpn.get("lost") or vpn["state"] != "connected", 60)
        check("a loss: connected again by itself", vpn["state"] == "connected" and not vpn.get("lost"), f"{time.monotonic() - started:.0f} s")
        check("a loss: the networks answer again", fetched("192.0.2.77", vpn.get("ip")))
        asked = [event for event in service.events if event.get("event") == "auth"]
        check("a loss: no second question", len(asked) == 1, len(asked))

        run("taskkill", "/F", "/IM", ENGINE)
        vpn = service.until(lambda vpn: vpn["state"] == "disconnected")
        check("the engine is killed: the session ends and says so", vpn["state"] == "disconnected"
              and [event.get("code") for event in service.errors()] == ["ikev2-crashed"], service.errors())
        check("the engine is killed: the block holds", not internet() and not fetch("192.0.2.77", timeout=2) and not knock())
        again = Attempt("auto", at=NUMBERED)
        check("and the next Connect works", again.up and fetched("192.0.2.77", again.address), again.said)

        # The service itself dies with a VPN up; Windows starts it again.
        run("taskkill", "/F", "/PID", service.request("status")["service"]["pid"])
        time.sleep(1)
        service.open()
        check("the service is killed: the block holds", not internet() and service.vpn()["state"] == "disconnected")
        gateway("block")
        keep_the_way()
        other = Attempt("auto", at=NUMBERED)
        check("the block: OpenConnect takes over there as well", other.up and other.ways == ["ikev2", "openconnect"]
              and fetched("198.51.100.1", other.address) and not internet(), other.said)
        gateway("unblock")
        disconnect()
        check("the block stays after the VPN", not internet() and not knock())

        full = Attempt("ikev2", at=NUMBERED, ikev2Name="full.example.com")
        if check("everything through the VPN", full.up and full.vpn["server"]["routes"] == 0, full.said):
            check("everything: two halves of the Internet are routed", {"0.0.0.0/1", "128.0.0.0/1"} <= set(routes_of_tunnel()))
            # Not a real page: the server of this bench reaches the Internet through this very Windows.
            check("everything: an address of no list answers", fetched("198.51.100.200", full.address))
            check("everything: names", resolve("wiki.corp.example.com") == "198.51.100.1")
        disconnect()
    finally:
        gateway("unblock")
        check("the block is off", service.block(False) and internet())
    same("the block")


def update():
    """The installer replaces the engine while it runs; the list of authorities is a new one afterwards."""
    one = Attempt("auto")
    run(INSTALLER, "/S", timeout=150)
    run(PROGRAM, "--service-ready")
    service.open()
    check("an update with the VPN up: the service is back without it", one.up and service.vpn()["state"] == "disconnected", one.said)
    same("an update with the VPN up")
    # The engine was replaced while it ran: the new one has to be one that works.
    trust()
    again = Attempt("auto")
    check("after the update: IKEv2 connects", again.up and again.ways == ["ikev2"] and fetched("192.0.2.77", again.address), again.said)
    disconnect()


def service_log():
    return open(os.path.join(DATA, "service.log"), encoding="utf-8", errors="replace").read()


def clean_installation():
    """The other way a new version comes to a computer: what is installed goes first, with all it remembers."""
    global kept_log
    earlier = service_log()
    kept_log += earlier
    run(INSTALLER, "/S", "/CLEAN", timeout=300)
    run(PROGRAM, "--service-ready")
    service.open()
    check("installed from scratch: the engine and the module of OpenSSL", all(os.path.isfile(os.path.join(FOLDER, name)) for name in (ENGINE, "ossl-modules/legacy.dll")))
    state = service.request("status")
    check("installed from scratch: nothing of the time before is kept", earlier and earlier[:300] not in service_log() and not state["firewall"]["requested"]
          and state["vpn"]["state"] == "disconnected", state["firewall"])
    check("installed from scratch: the internet is open", internet())
    trust()
    one = Attempt("auto")
    check("installed from scratch: IKEv2 connects", one.up and one.ways == ["ikev2"] and fetched("192.0.2.77", one.address), one.said)
    disconnect()
    same("installed from scratch")


def removal():
    run(os.path.join(FOLDER, "Uninstall.exe"), "/S", timeout=120)
    end = time.monotonic() + 90
    while os.path.exists(FOLDER) and time.monotonic() < end:
        time.sleep(0.5)
    check("removed: no file of the program is left", not os.path.exists(FOLDER), os.listdir(FOLDER) if os.path.exists(FOLDER) else "")
    same("removed")


def main():
    global service, before
    marker = os.path.join(SHARED, "over")
    subprocess.Popen([sys.executable, os.path.abspath(__file__), "--watchdog", marker])
    run(INSTALLER, "/S", timeout=120)
    run(PROGRAM, "--service-ready")
    check("installed: the engine and the module of OpenSSL", all(os.path.isfile(os.path.join(FOLDER, name)) for name in (ENGINE, "ossl-modules/legacy.dll")))
    with open(os.path.join(os.environ["SystemRoot"], "System32/drivers/etc/hosts"), "a") as hosts:
        hosts.write(f"\n{OUTER} vpn.example.com\n")
    before, service, trusted = network(), Service(), False
    try:
        parts = [part for part in (authority_of_windows, automatic, openconnect, without_udp, wrong_password, network_changes,
                                   udp_closes, data_is_dropped, under_the_block, update, clean_installation) if not sys.argv[3:] or part.__name__ in sys.argv[3:]]
        assert parts, sys.argv[3:]
        for part in parts:
            print(f"--- {part.__name__}", flush=True)
            if part is not authority_of_windows and not trusted:
                trust()
                trusted = True
            try:
                part()
            except Exception as error:  # the report must be written whatever happens
                check(f"{part.__name__} ran to its end", False, repr(error)[:600])
                service.open()
                disconnect()
    finally:
        run(PROGRAM, "--recover-killswitch", timeout=60, fine=False)
        open(marker, "w").close()
    log = kept_log + service_log()
    open(os.path.join(SHARED, "service.log"), "w", encoding="utf-8").write(log)
    check("neither the password nor the name is in the log of the service", password not in log and user not in log)
    failed = [result for result in results if not result["ok"]]
    if failed:
        print(log[-15000:])
        print(gateway("log", "150"))
    removal()
    failed = [result for result in results if not result["ok"]]
    json.dump({"checks": results, "speeds": speeds}, open(os.path.join(SHARED, "results.json"), "w"), indent=1)
    print(f"{len(results) - len(failed)} of {len(results)} checks passed; Mbit/s: {speeds}")
    for result in failed:
        print("FAIL ", result["check"], result["detail"])
    return bool(failed)


sys.exit(main())
