# SPDX-License-Identifier: GPL-2.0-or-later
"""The installed macOS package against IKEv2 and OpenConnect at one address.

Changes routes, name servers and the firewall of the computer: only for a Mac
that is thrown away afterwards.   mac_scenario.py <package> <folder with the test gateway>
"""
import datetime
import json
import os
import pathlib
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

assert (sys.platform == "darwin" and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"), "Only for a disposable macOS runner"
PACKAGE, TOOLS = (os.path.abspath(path) for path in sys.argv[1:3])
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from mac_session import at_desktop
from mock_anyconnect import MockAnyConnect

RUNTIME = "/Library/PrivilegedHelperTools/OpenConnect-KillSwitch/Runtime.app/Contents"
CONTROL = "/var/run/openconnect-gui-killswitch/control.sock"
SUPPORT = "/Library/Application Support/OpenConnect-GUI-KillSwitch"
ANCHOR = "com.apple/000.openconnect-gui-killswitch"
NETWORKS = "192.0.2.0/24,198.51.100.0/25"
user, password = "ci-user", "fixture-only"  # those of tests/mock_anyconnect.py
results = []


def check(name, good, detail=""):
    results.append({"check": name, "ok": bool(good), "detail": str(detail)})
    print(("ok    " if good else "FAIL  ") + name + (f"  [{detail}]" if detail != "" else ""), flush=True)
    return good


def run(*command, fine=True, timeout=60, **more):
    done = subprocess.run([str(part) for part in command], capture_output=True, text=True, errors="replace", timeout=timeout, **more)
    assert not fine or not done.returncode, f"{command}: {done.returncode} {done.stdout[-800:]} {done.stderr[-800:]}"
    return done.stdout


def sudo(*command, **more):
    return run("sudo", "-n", *command, **more)


class Gateway:
    """strongSwan without rights and without a tunnel: it sends every packet back where it came from.
    Without rights it cannot have port 500, so only 4500 answers."""

    def __init__(self, folder, networks=NETWORKS):
        self.process = subprocess.Popen(
            [os.path.join(TOOLS, "ikev2-test-gateway"), "--port", "10500", "--nat-port", "4500", "--cert", folder + "/fixture-cert.pem",
             "--key", folder + "/fixture-key.pem", "--user", user, "--password", password, "--networks", networks,
             "--dns", "192.0.2.53", "--domain", "corp.example.com", "--echo", "yes"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open("gateway.log", "a"), text=True)
        assert self.process.stdout.readline() == "ready\n", "The test gateway did not start"

    def say(self, word):
        self.process.stdin.write(word + "\n")
        self.process.stdin.flush()

    def pause(self, on):
        self.process.send_signal(signal.SIGSTOP if on else signal.SIGCONT)

    def stop(self):
        self.process.kill()
        self.process.wait()


class Service:
    def __init__(self):
        self.channel = None
        self.open()

    def open(self, seconds=40):
        end = time.monotonic() + seconds
        while True:
            try:
                self.channel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.channel.settimeout(10)
                self.channel.connect(CONTROL)
                self.buffer, self.number, self.events = b"", 0, []
                return self.request("status")
            except (OSError, ValueError) as error:
                self.channel.close()
                assert time.monotonic() < end, "The service does not answer: " + repr(error)
                time.sleep(0.2)

    def request(self, method, params=None):
        self.number += 1
        self.channel.sendall((json.dumps({"id": self.number, "method": method, "params": params or {}}) + "\n").encode())
        while True:
            while b"\n" not in self.buffer:
                data = self.channel.recv(65536)
                if not data:
                    raise ConnectionError("The service closed the channel")
                self.buffer += data
            line, self.buffer = self.buffer.split(b"\n", 1)
            answer = json.loads(line)
            if answer.get("id") == self.number:
                assert not answer.get("error"), answer["error"]
                return answer.get("result", {})
            self.events.append(answer)

    def vpn(self):
        return self.request("status")["vpn"]

    def until(self, what, timeout=20):
        end = time.monotonic() + timeout
        while True:
            state = self.vpn()
            if what(state) or time.monotonic() > end:
                return state
            time.sleep(0.1)

    def errors(self):
        return [event for event in self.events if event.get("event") == "error"]

    def block(self, on, gateway=""):
        self.request("firewall", {"enabled": on, **({"gateway": gateway} if on else {})})
        end = time.monotonic() + 20
        while time.monotonic() < end:
            state = self.request("status")["firewall"]
            if not state["busy"] and state["verified"] and state["armed"] == on:
                return True
            time.sleep(0.1)
        print("      ", state)
        return False


class Attempt:
    def __init__(self, protocol, at, secret=password, timeout=50, **more):
        service.events.clear()
        started = time.monotonic()
        self.ways, seen = [], 0
        service.request("connect", {"gateway": at, "protocol": protocol, "username": user, "legacyAuth": True, "disableUdp": True, **more})
        while time.monotonic() < started + timeout:
            self.vpn = service.vpn()
            way = self.vpn.get("way", {}).get("type")
            if way and self.ways[-1:] != [way]:
                self.ways.append(way)
            for event in service.events[seen:]:
                if event.get("event") == "auth":
                    service.request("auth", {"challenge": event["challenge"], "accepted": True, "answer": secret if event.get("secret") else user})
            seen = len(service.events)
            if self.vpn["state"] == "connected" or (self.vpn["state"] == "disconnected" and (service.errors() or self.ways)):
                break
            time.sleep(0.05)
        self.up, self.address = self.vpn["state"] == "connected", self.vpn.get("ip")
        self.said = f"{time.monotonic() - started:.1f} s, ways {self.ways}, {self.address or [e.get('code') or e.get('message') for e in service.errors()]}"


def disconnect():
    service.request("disconnect")
    return service.until(lambda vpn: vpn["state"] == "disconnected")["state"] == "disconnected"


# --- the network of this computer

def network():
    routes = sorted(" ".join(line.split()[:2] + line.split()[3:4]) for line in run("netstat", "-rn", "-f", "inet").splitlines()
                    if re.match(r"[\d.]+|default", line) and " UHLWI" not in line)
    names = run("scutil", input="list .*DNS\n")
    tunnels = [line.split(":")[0] for line in run("ifconfig").splitlines() if line.startswith("utun")]
    engines = run("pgrep", "-x", "ocgui-ikev2", fine=False).split()
    return {"routes": routes, "names": names, "tunnels": tunnels, "engines": engines}


def same(name):
    after = network()
    changed = {part: (before[part], after[part]) for part in before if before[part] != after[part]}
    detail = "; ".join(f"{part}: -{sorted(set(one) - set(two))} +{sorted(set(two) - set(one))}" if isinstance(one, list) else part + " changed"
                       for part, (one, two) in changed.items())
    check(f"{name}: routes, name servers, tunnels and processes are as before", not changed, detail)


def way_to(address):
    found = re.search(r"interface: (\S+)", run("route", "-n", "get", address, fine=False))
    return found and found.group(1)


def ping(address, size=56, seconds=10):
    """An answer comes only from the other end of the tunnel."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if " 0.0% packet loss" in run("ping", "-c", "2", "-i", "0.2", "-t", "2", "-s", size, address, fine=False):
            return True
    return False


def internet():
    for address in ("1.1.1.1", "8.8.8.8"):
        try:
            with socket.create_connection((address, 443), timeout=1.5):
                return True
        except OSError:
            pass
    return False


def connected(name, gateway):
    one = Attempt("auto", URL)
    if not check(f"{name}: IKEv2", one.up and one.ways == ["ikev2"], one.said):
        return None
    tunnel = way_to("192.0.2.77")
    check(f"{name}: the networks lead into the tunnel", tunnel and tunnel.startswith("utun") and way_to("198.51.100.1") == tunnel, tunnel)
    check(f"{name}: small and large packets come back", ping("192.0.2.77") and ping("198.51.100.1", 1300) and ping("192.0.2.77", 4000))
    return tunnel


def plain(gateway):
    tunnel = connected("automatic", gateway)
    if not tunnel:
        return
    check("automatic: the rest stays direct", internet() and way_to("1.1.1.1") != tunnel and way_to("198.51.100.200") != tunnel)
    names = run("scutil", "--dns")
    check("automatic: names of the office are asked for at the server", re.search(r"domain\s*: corp\.example\.com\s+nameserver\[0\] : 192\.0\.2\.53", names))
    gateway.say("extra")
    vpn = service.until(lambda vpn: vpn["server"].get("routes") == 3)
    check("automatic: a network the server adds later", vpn["server"].get("routes") == 3 and way_to("203.0.113.1") == tunnel and ping("203.0.113.1"))
    gateway.say("close-extra")
    service.until(lambda vpn: vpn["server"].get("routes") == 2)
    check("automatic: and takes back", way_to("203.0.113.1") != tunnel)
    gateway.say("rekey")
    time.sleep(2)
    check("automatic: new keys", ping("192.0.2.77"))
    end, stats = time.monotonic() + 15, []
    while time.monotonic() < end and not (stats and int(stats[-1]["rx"]) > 1000):
        time.sleep(0.5)
        service.vpn()
        stats = [event for event in service.events if event.get("event") == "stats"]
    check("automatic: traffic is counted", stats and int(stats[-1]["rx"]) > 1000, stats[-1:])
    check("automatic: disconnected", disconnect() and not service.errors(), service.errors())
    same("automatic")


def trouble(gateway):
    tunnel = connected("a loss", gateway)
    if not tunnel:
        return
    gateway.pause(True)
    started = time.monotonic()
    lost = service.until(lambda vpn: vpn.get("lost"), 90).get("lost")
    check("a loss is noticed", lost, f"{time.monotonic() - started:.0f} s")
    check("a loss: nothing goes around the VPN", way_to("192.0.2.77") == tunnel)
    gateway.pause(False)
    vpn = service.until(lambda vpn: not vpn.get("lost") or vpn["state"] != "connected", 60)
    check("a loss: connected again by itself", vpn["state"] == "connected" and not vpn.get("lost") and ping("192.0.2.77"))
    sudo("pkill", "-9", "-x", "ocgui-ikev2")
    vpn = service.until(lambda vpn: vpn["state"] == "disconnected")
    check("the engine is killed: the session ends and says so", [event.get("code") for event in service.errors()] == ["ikev2-crashed"], service.errors())
    same("the engine is killed")
    again = Attempt("auto", URL)
    check("and the next Connect works", again.up and ping("192.0.2.77"), again.said)
    sudo("launchctl", "kickstart", "-k", "system/net.openconnect-vpn.killswitch.service")
    time.sleep(1)
    service.open()
    check("the service is started anew: no session is left", service.vpn()["state"] == "disconnected")
    same("the service is started anew")


def under_the_block(gateway):
    running = Attempt("auto", URL)
    if not check("the block is on, with the VPN up", service.block(True, URL) and running.up, running.said):
        return
    try:
        vpn = service.until(lambda vpn: not vpn.get("lost") or vpn["state"] != "connected", 30)
        check("the block is turned on: the VPN goes on, the rest is closed", vpn["state"] == "connected"
              and ping("192.0.2.77", seconds=20) and not internet() and not service.errors(), service.errors())
        disconnect()
        if connected("the block", gateway):
            rules = sudo("pfctl", "-a", ANCHOR, "-sr", fine=False)
            check("the block: still no Internet beside the VPN", not internet(), rules[-600:] if internet() else "")
        disconnect()
        check("the block stays after the VPN", not internet())
    finally:
        check("the block is off", service.block(False) and internet())
    same("the block")


def engine_log(since):
    """What the engine and the service have said since then. The service begins a new file at 1 MB."""
    lines = []
    for name in ("openconnect-network-service-error.log.previous", "openconnect-network-service-error.log"):
        for line in sudo("cat", "/var/log/" + name, fine=False).splitlines():
            try:
                if datetime.datetime.fromisoformat(line.split(" ", 1)[0]) >= since:
                    lines.append(line)
            except ValueError:
                pass
    return lines


def past_the_tunnel(name, own):
    """What is bound to the network of the computer itself gets out as if there were no VPN: the way of the
    VPN to its own server, the look at the server's other door after a loss, the check for the office.
    The server of this bench is on this very computer and would not show it; the Internet does."""
    done = subprocess.run(["sh", str(pathlib.Path(__file__).with_name("mac-way-check.sh")), "1.1.1.1", "443", own], capture_output=True, text=True, timeout=60)
    return check(f"{name}: a socket bound to the network of the computer gets out", not done.returncode, "; ".join(done.stdout.splitlines()))


def everything(folder):
    gateway = Gateway(folder, "0.0.0.0/0")
    try:
        own = way_to("default")
        past_the_tunnel("before everything", own)
        began = datetime.datetime.now().astimezone()
        one = Attempt("ikev2", URL)
        if check("everything through the VPN", one.up and one.vpn["server"].get("routes") == 0, one.said):
            tunnel = way_to("1.1.1.1")
            check("everything: the Internet leads into the tunnel", tunnel and tunnel.startswith("utun") and ping("198.51.100.200"), tunnel)
            # macOS: with 0.0.0.0/1 in the tunnel the system refuses every packet
            # of the VPN to its own server, "No route to host", and nothing comes back.
            past_the_tunnel("everything", own)
            check("everything: the default route of the computer is where it was", way_to("default") == own, way_to("default"))
            ping("198.51.100.200", seconds=3)
            check("everything: the default name server is the one of the VPN",
                  re.search(r"resolver #1\s[^#]*nameserver\[0\] : 192\.0\.2\.53", run("scutil", "--dns")))
        disconnect()
        same("everything")
        # The engine writes its figures when it ends.
        time.sleep(1)
        log = engine_log(began)
        refused = [line for line in log if "error writing to socket" in line or "No route to host" in line]
        figures = [line for line in log if "data in all: " in line]
        check("everything: the system took every packet of the VPN", not refused and figures and "not taken by the system 0;" in figures[-1],
              refused[:3] or figures[-1:] or log[-6:])
    finally:
        gateway.stop()


def without_ike(folder, server, write):
    """The last one: the network script gives a server on this very computer a route it does not get back."""
    write(server.ca, server.original + b"\n" + (server.directory / "fixture-cert.pem").read_bytes())  # the update has brought a new list
    gateway = Gateway(folder)
    try:
        one = Attempt("auto", URL)
        check("IKEv2 before it is lost", one.up and one.ways == ["ikev2"], one.said)
    finally:
        gateway.stop()
    started = time.monotonic()
    vpn = service.until(lambda vpn: vpn["state"] != "connected" or (not vpn.get("lost") and vpn.get("way", {}).get("type") == "openconnect"), 120)
    asked = [event for event in service.events if event.get("event") == "auth" and event.get("secret")]
    check("IKEv2 does not come back: goes on over OpenConnect without a question", vpn["state"] == "connected" and len(asked) == 1
          and vpn.get("way") == {"type": "openconnect", "automatic": True, "instead": "lost"} and not service.errors(),
          f"{time.monotonic() - started:.0f} s, {vpn.get('way')} {service.errors()}")
    disconnect()
    one = Attempt("auto", URL)
    check("no IKEv2 there: OpenConnect takes over by itself", one.up and one.ways == ["ikev2", "openconnect"]
          and one.vpn["way"].get("instead") == "silent" and not service.errors(), one.said)
    disconnect()


def update(folder):
    """The installer replaces the engine while it runs."""
    gateway = Gateway(folder)
    try:
        one = Attempt("auto", URL)
        sudo("installer", "-pkg", PACKAGE, "-target", "/", timeout=300)
        service.open(90)
        check("an update with the VPN up: the service is back without it", one.up and service.vpn()["state"] == "disconnected", one.said)
        same("an update with the VPN up")
    finally:
        gateway.stop()


def clean_installation(folder, server, write):
    """The other way a new version comes to a Mac: everything of the program goes first, with all it remembers."""
    sudo("sh", pathlib.Path(__file__).resolve().parents[2] / "scripts/clean-macos-all.sh", timeout=120)
    left = [path for path in (RUNTIME, SUPPORT, CONTROL) if os.path.exists(path)]
    check("removed: nothing of the program is left", not left and not sudo("pfctl", "-a", ANCHOR, "-sr", fine=False).strip(), left)
    sudo("installer", "-pkg", PACKAGE, "-target", "/", timeout=300)
    service.open(90)
    state = service.request("status")
    check("installed from scratch: the engine is there and nothing is remembered", os.path.isfile(RUNTIME + "/MacOS/ocgui-ikev2")
          and not state["firewall"]["requested"] and state["vpn"]["state"] == "disconnected", state["firewall"])
    write(server.ca, server.original + b"\n" + (server.directory / "fixture-cert.pem").read_bytes())  # the list of authorities is a new one
    gateway = Gateway(folder)
    try:
        one = Attempt("auto", URL)
        check("installed from scratch: IKEv2 connects", one.up and one.ways == ["ikev2"] and ping("192.0.2.77"), one.said)
        disconnect()
        same("installed from scratch")
    finally:
        gateway.stop()


def main():
    global service, before, URL
    subprocess.Popen(["sudo", "-n", "sh", "-c", f"sleep 900; /usr/sbin/pfctl -a '{ANCHOR}' -F all"], start_new_session=True)
    sudo("installer", "-pkg", PACKAGE, "-target", "/", timeout=300)
    # A job that does not run at the desktop of the account at the screen is
    # not listened to there. As the one account it is, from anywhere.
    if not at_desktop():
        print(sudo(RUNTIME + "/MacOS/OpenConnect-GUI-KillSwitch", "--service-users", "installer").strip(), flush=True)
    service = Service()
    check("installed: the engine and the module of OpenSSL", all(os.path.isfile(RUNTIME + name) for name in
          ("/MacOS/ocgui-ikev2", "/Frameworks/ossl-modules/legacy.dylib")))
    folder = tempfile.mkdtemp()

    def write(path, data):
        file = pathlib.Path(tempfile.mkdtemp()) / "bundle"
        file.write_bytes(data)
        sudo("cp", file, path)
    server = MockAnyConnect(folder, pathlib.Path(RUNTIME) / "Resources/x", write=write)
    URL = server.url
    before = network()
    try:
        for part in (plain, trouble, under_the_block):
            print(f"--- {part.__name__}", flush=True)
            gateway = Gateway(folder)
            try:
                part(gateway)
            except Exception as error:  # the report must be written whatever happens
                check(f"{part.__name__} ran to its end", False, repr(error)[:600])
                service.open()
                disconnect()
            finally:
                gateway.stop()
        for part, arguments in ((everything, (folder,)), (update, (folder,)), (clean_installation, (folder, server, write)), (without_ike, (folder, server, write))):
            print(f"--- {part.__name__}", flush=True)
            try:
                part(*arguments)
            except Exception as error:
                check(f"{part.__name__} ran to its end", False, repr(error)[:600])
    finally:
        server.close()
        sudo("pfctl", "-a", ANCHOR, "-F", "all", fine=False)
    failed = [result for result in results if not result["ok"]]
    if failed:
        for log in ("service", "service-error"):
            print(sudo("tail", "-n", "150", f"/var/log/openconnect-network-{log}.log", fine=False)[-14000:])
        print(open("gateway.log", errors="replace").read()[-5000:])
    print(f"{len(results) - len(failed)} of {len(results)} checks passed")
    for result in failed:
        print("FAIL ", result["check"], result["detail"])
    return bool(failed)


sys.exit(main())
