#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""The IKEv2 engine against a gateway on this computer: the whole conversation,
without a tunnel and without any rights.

    engine_test.py <ocgui-ikev2 built with platform_none.c> <test_gateway> [case ...]
"""
import concurrent.futures
import json
import os
import pathlib
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ENGINE, GATEWAY = (os.path.abspath(path) for path in sys.argv[1:3])
OPENSSL = os.environ.get("OPENSSL", shutil.which("openssl"))
USER, PASSWORD = "user-7f3k", "correct horse"


def free_ports():
    """Two neighbouring UDP ports that nobody has, as 500 and 4500 are for a real gateway. Not from a fixed
    range: another copy of this test may run on the same computer, and its gateway has another authority."""
    while True:
        port = random.randrange(20000, 39990)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as first, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second:
                first.bind(("0.0.0.0", port))
                second.bind(("0.0.0.0", port + 1))
                return port
        except OSError:
            pass


folder = pathlib.Path(tempfile.mkdtemp(prefix="ikev2-"))


def openssl(*arguments):
    subprocess.run([OPENSSL, *arguments], check=True, capture_output=True, cwd=folder)


def authority(name):
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={name}",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", f"{name}.key", "-out", f"{name}.pem")


def certificate(name, ca, subject, names, expired=False):
    (folder / f"{name}.ext").write_text(f"subjectAltName={names}\n" if names else "basicConstraints=CA:FALSE\n")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", subject, "-keyout", f"{name}.key", "-out", f"{name}.csr")
    if expired: # only this command takes a date, in every version of openssl
        for file, text in (("index.txt", ""), ("serial", "77\n"), ("ca.cnf", "[ca]\ndefault_ca=here\n[here]\ndatabase=index.txt\nserial=serial\n"
                            "new_certs_dir=.\ndefault_md=sha256\npolicy=any\n[any]\ncommonName=supplied\n")):
            (folder / file).write_text(text)
        openssl("ca", "-batch", "-notext", "-config", "ca.cnf", "-cert", f"{ca}.pem", "-keyfile", f"{ca}.key", "-in", f"{name}.csr",
                "-startdate", "20250101000000Z", "-enddate", "20250102000000Z", "-extfile", f"{name}.ext", "-out", f"{name}.pem")
        return
    openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key", "-set_serial", "0x" + os.urandom(6).hex(),
            "-days", "2", "-extfile", f"{name}.ext", "-out", f"{name}.pem")


class Process:
    def __init__(self, arguments, log, **environment):
        self.log = open(log, "w+")
        self.process = subprocess.Popen(arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, text=True,
                                        env={**os.environ, **environment})
        self.lines, self.news, self.position = [], threading.Condition(), 0
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.process.stdout:
            with self.news:
                self.lines.append(line.rstrip("\n"))
                self.news.notify_all()
        with self.news:
            self.lines.append(None)
            self.news.notify_all()

    def say(self, *lines):
        try:
            self.process.stdin.write("".join(line + "\n" for line in lines))
            self.process.stdin.flush()
        except OSError:
            pass


class Gateway(Process):
    def __init__(self, name, cert="named", networks="192.0.2.0/24,198.51.100.0/25", echo="yes", **more):
        self.port = free_ports()
        arguments = [GATEWAY, "--port", str(self.port), "--cert", str(folder / f"{cert}.pem"), "--key", str(folder / f"{cert}.key"),
                     "--user", USER, "--password", PASSWORD, "--networks", networks, "--echo", echo]
        for key, value in more.items():
            arguments += ["--" + key.replace("_", "-"), str(value)]
        super().__init__(arguments, folder / f"{name}-gateway.log")
        with self.news:
            assert self.news.wait_for(lambda: self.lines, 10) and self.lines[0] == "ready", "the test gateway did not start"

    def close(self):
        self.process.kill()
        self.process.wait()


class Engine(Process):
    def __init__(self, name, gateway, *settings, host="vpn.example.com", trusted="authority", password=None, port=None, busy=False):
        super().__init__([ENGINE], folder / f"{name}-engine.log", **({"OCGUI_DRY_TRAFFIC": "1"} if busy else {}))
        self.started = time.monotonic()
        self.say("address 127.0.0.1", f"port {port or gateway.port + 1}", f"host {host}", f"user {USER}",
                 f"authorities {folder / trusted}.pem", *settings, *([f"password {password}"] if password else []), "connect")

    def event(self, *names, timeout=12):
        """The next event with one of these names; what lies before it is passed over."""
        end = time.monotonic() + timeout
        with self.news:
            while True:
                while self.position < len(self.lines):
                    line = self.lines[self.position]
                    if line is None:
                        raise AssertionError(f"the engine ended; waited for {names}, got {self.lines}")
                    self.position += 1
                    event = json.loads(line)
                    if event["event"] in names:
                        return event
                if not self.news.wait(end - time.monotonic()) and time.monotonic() >= end:
                    raise AssertionError(f"no {names} within {timeout} s, only {self.lines}")

    def seen(self, name):
        with self.news:
            return [event for event in map(json.loads, filter(None, self.lines)) if event["event"] == name]

    def ended(self, code, timeout=12):
        event = self.event("ended", timeout=timeout)
        assert event["code"] == code, f"ended with {event['code']}, not {code}: {self.lines}"
        self.event("stopped")
        assert self.process.wait(5) == 1

    def close(self):
        self.say("stop")
        self.event("stopped", timeout=8)
        assert self.process.wait(5) == 0
        self.log.seek(0)
        text = self.log.read()
        assert PASSWORD not in text and USER not in text, "the log names the person or the password"

    def login(self, password=PASSWORD):
        self.event("password")
        self.say("password " + password)


def ordinary():
    gateway = Gateway("ordinary", dns="192.0.2.53", domain="corp.example.com")
    engine = Engine("ordinary", gateway)
    engine.login()
    networks, connected = engine.event("networks"), engine.event("connected")
    assert networks["list"] == ["192.0.2.0/24", "198.51.100.0/25"] and not networks["full"], networks
    assert connected["address"] == "10.77.0.7" and connected["dns"] == ["192.0.2.53"] and connected["domains"] == ["corp.example.com"], connected
    assert "AES_GCM" in connected["cipher"] and connected["gateway"] == "127.0.0.1", connected
    # A network more, a network less, and renewing changes nothing.
    gateway.say("extra")
    assert engine.event("networks")["list"][-1] == "203.0.113.0/24"
    gateway.say("close-extra")
    assert engine.event("networks")["removed"] == 1
    for side, command in ((engine, "rekey"), (gateway, "rekey")):
        side.say(command)
        networks = engine.event("networks")
        assert networks["added"] == networks["removed"] == 0 and networks["count"] == 2, networks
        assert engine.event("rekeyed")["what"] == "child"
    engine.say("rekey-ike")
    assert engine.event("rekeyed")["what"] == "ike"
    engine.say("status")
    assert engine.event("status")["children"] == 1
    # Where the gateway is, for whoever may have to go there in another way.
    engine.say("way")
    assert engine.event("way")["source"] == "127.0.0.1"
    # Told of another network it asks the gateway, and says that it answers.
    engine.say("reconnect")
    engine.event("answered")
    assert not engine.seen("lost") and not engine.seen("ended") and not engine.seen("reconnected")
    engine.close()


def told_in_the_middle_of_an_exchange():
    # The network changes just when the gateway answers something else. That
    # answer must not use up the question, or nobody hears that it is there.
    gateway = Gateway("told_in_the_middle_of_an_exchange")
    engine = Engine("told_in_the_middle_of_an_exchange", gateway)
    engine.login()
    engine.event("connected")
    # The answer to the farewell of the old IKE_SA comes some moments after the
    # new one is there: from turn to turn the change of the network comes later.
    for turn in range(400):
        engine.say("rekey-ike")
        engine.event("rekeyed")
        then = time.perf_counter() + turn % 200 * 4e-6
        while time.perf_counter() < then:
            pass
        engine.say("reconnect")
        engine.event("answered", timeout=4)
    assert not engine.seen("lost") and not engine.seen("ended") and not engine.seen("reconnected")
    engine.close()


def everything():
    # The domain says nothing here: all names go through the VPN anyway.
    gateway = Gateway("everything", networks="0.0.0.0/0", dns="10.1.2.3", domain="corp.example.com")
    engine = Engine("everything", gateway, password=PASSWORD)
    assert engine.event("networks")["full"]
    connected = engine.event("connected")
    assert connected["dns"] == ["10.1.2.3"] and connected["domains"] == [] and not engine.seen("password"), connected
    # No route of ours begins at the address zero: macOS finds its own default route
    # there, and with a route of the tunnel in its place nothing that is bound to
    # a connection of the computer has a way any more, the way to the gateway first.
    log = (folder / "everything-engine.log").read_text()
    routes = re.findall(r"none: add (\S+)", log)
    assert sorted(routes) == sorted(["1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1"]), routes
    gateway.say("bye")
    engine.ended("closed-by-gateway")


def name_server_out_of_reach():
    gateway = Gateway("dns", networks="192.0.2.0/24", dns="203.0.113.53")
    engine = Engine("dns", gateway, password=PASSWORD)
    assert engine.event("connected")["dns"] == [] and engine.seen("dns")[0]["unreachable"] == 1
    engine.close()


def star():
    for name, host in (("star", "vpn.example.com"), ("star", "eu.example.com")):
        engine = Engine("star-" + host, Gateway("star-" + host, cert=name), host=host, password=PASSWORD)
        engine.event("connected")
        engine.close()
    engine = Engine("star-deeper", Gateway("star-deeper", cert="star"), host="eu.vpn.example.com")
    engine.ended("gateway-other-name")
    assert engine.seen("certificate")[0]["why"] == "name" and not engine.seen("password")


def old_certificate_without_names():
    engine = Engine("plain", Gateway("plain", cert="plain"), password=PASSWORD)
    engine.event("connected")
    engine.close()


def own_name_of_the_gateway():
    # Another name than the address, said by the administrator.
    engine = Engine("identity", Gateway("identity", cert="other", id="gw.example.org"), "identity gw.example.org", password=PASSWORD)
    engine.event("connected")
    engine.close()


def other_server():
    engine = Engine("other", Gateway("other", cert="other"))
    engine.ended("gateway-other-name")
    assert not engine.seen("password"), "asked for a password for the wrong server"


def unknown_authority():
    engine = Engine("unknown", Gateway("unknown", cert="foreign"))
    engine.ended("gateway-not-trusted")
    told = engine.seen("certificate")[0]
    assert told["why"] == "authority" and "foreign-authority" in told["issuer"] and not engine.seen("password"), told


def hundreds_of_authorities():
    """Trusted are all of them, named to the gateway a few: strongSwan drops a request above ten kilobytes."""
    known = pathlib.Path("/etc/ssl/cert.pem")
    if not known.exists():
        return
    (folder / "many.pem").write_text(known.read_text() + "\n" + (folder / "authority.pem").read_text())
    engine = Engine("many", Gateway("many"), trusted="many", password=PASSWORD)
    engine.event("connected")
    engine.close()
    log = (folder / "many-gateway.log").read_text()
    named = sum(int(count) for count in re.findall(r"received (\d+) cert requests? for", log))
    assert 40 <= named <= 48, f"{named} authorities named"


def expired():
    engine = Engine("expired", Gateway("expired", cert="expired"))
    engine.ended("gateway-not-trusted")
    assert not engine.seen("password")


def wrong_password():
    engine = Engine("wrong", Gateway("wrong"))
    engine.login("something else")
    engine.ended("auth-refused")


def slow_person():
    # We hang up before the gateway does and call again with the password.
    engine = Engine("slow", Gateway("slow"), "hold 1")
    engine.event("password")
    time.sleep(2.5)
    engine.say("password " + PASSWORD)
    engine.event("connected")
    assert len(engine.seen("password")) == 1
    engine.close()


def impatient_gateway():
    # The gateway hangs up first, and does not say so.
    engine = Engine("impatient", Gateway("impatient", half_open=1))
    engine.event("password")
    time.sleep(3)
    engine.say("password " + PASSWORD)
    engine.event("connected", timeout=15)
    assert len(engine.seen("password")) == 1
    engine.close()


def cancelled_while_asking():
    engine = Engine("cancelled", Gateway("cancelled"))
    engine.event("password")
    started = time.monotonic()
    engine.close()
    assert time.monotonic() - started < 3, "Cancel took too long"


def lost_and_found():
    gateway = Gateway("lost")
    engine = Engine("lost", gateway, "dpd 1", "tries 1", password=PASSWORD)
    engine.event("connected")
    os.kill(gateway.process.pid, signal.SIGSTOP)
    engine.event("lost", timeout=15)
    time.sleep(1)
    os.kill(gateway.process.pid, signal.SIGCONT)
    engine.event("reconnected", timeout=20)
    assert not engine.seen("ended") and len(engine.seen("password")) == 0
    # Nothing was taken away meanwhile.
    assert all(event["removed"] == 0 for event in engine.seen("networks"))
    engine.close()


def told_that_the_network_is_back():
    gateway = Gateway("told")
    engine = Engine("told", gateway, "dpd 1", "tries 2", password=PASSWORD)
    engine.event("connected")
    os.kill(gateway.process.pid, signal.SIGSTOP)
    engine.event("lost", timeout=15)
    time.sleep(3) # by itself it would try again three seconds from now
    os.kill(gateway.process.pid, signal.SIGCONT)
    engine.say("reconnect")
    engine.event("reconnected", timeout=1.5)
    engine.close()


def another_network_without_an_answer():
    """After a change of the network the gateway answers at once, or it counts as lost: the
    library would go on looking for a way for half a minute before it says so."""
    gateway = Gateway("quiet")
    engine = Engine("quiet", gateway, "answer 1", password=PASSWORD)
    engine.event("connected")
    os.kill(gateway.process.pid, signal.SIGSTOP)
    engine.say("reconnect")
    engine.event("lost", timeout=3)
    engine.say("way")
    assert engine.event("way")["answered"] is False
    os.kill(gateway.process.pid, signal.SIGCONT)
    engine.event("answered", timeout=8)
    # It was the same session all the time.
    assert not engine.seen("reconnected") and not engine.seen("ended")
    engine.close()


def forgotten_by_the_gateway():
    """The laptop slept, the gateway has forgotten it: a new login, and not after half a minute."""
    gateway = Gateway("forgot")
    engine = Engine("forgot", gateway, "answer 1", password=PASSWORD)
    engine.event("connected")
    port = gateway.port
    gateway.close()
    again = Process([GATEWAY, "--port", str(port), "--cert", str(folder / "named.pem"), "--key", str(folder / "named.key"),
                     "--user", USER, "--password", PASSWORD, "--networks", "192.0.2.0/24"], folder / "forgot-gateway-2.log")
    try:
        engine.say("reconnect")
        engine.event("lost", timeout=3)
        engine.say("reconnect")
        engine.event("reconnected", timeout=3)
        assert not engine.seen("password") and not engine.seen("ended")
        engine.close()
    finally:
        again.process.kill()


def a_new_login_now_and_then():
    """Some gateways want one. The old session works until the new one is there: nothing is lost.
    The new address is told, or the firewall would let nothing from it through."""
    gateway = Gateway("lasts", login_lasts=602, moves="yes") # we begin ten minutes before the end
    engine = Engine("lasts", gateway, password=PASSWORD)
    engine.event("connected")
    time.sleep(5)
    log = (folder / "lasts-engine.log").read_text()
    assert "scheduling reauthentication in" in log and log.count("established between") >= 2, "no second login"
    engine.say("status")
    assert engine.event("status")["children"] >= 1
    assert not engine.seen("lost") and not engine.seen("ended") and not engine.seen("password")
    assert engine.seen("connected")[0]["address"] == "10.77.0.7" and engine.seen("reconnected")[0]["address"] == "10.77.0.8"
    engine.close()


def password_changed_meanwhile():
    gateway = Gateway("changed")
    port = gateway.port
    engine = Engine("changed", gateway, "dpd 1", "tries 1", password=PASSWORD)
    engine.event("connected")
    gateway.close()
    engine.event("lost", timeout=15)
    # The same gateway, and it knows another password now.
    arguments = [GATEWAY, "--port", str(port), "--cert", str(folder / "named.pem"), "--key", str(folder / "named.key"),
                 "--user", USER, "--password", "new one", "--networks", "192.0.2.0/24"]
    again = Process(arguments, folder / "changed-gateway-2.log")
    try:
        engine.ended("auth-refused", timeout=25)
    finally:
        again.process.kill()


def data_gets_through():
    gateway = Gateway("data", dns="192.0.2.53")
    engine = Engine("data", gateway, "prove 3", password=PASSWORD)
    # The proof comes first, and at once.
    told = engine.event("data", "connected")
    assert told["event"] == "data" and told["flows"] is True and told["after"] < 1000, told
    engine.event("connected")
    # Another network, and the same question: there the data does not pass.
    gateway.say("swallow")
    time.sleep(0.3)
    engine.say("reconnect")
    engine.event("answered")
    assert engine.event("data", timeout=6)["flows"] is False
    assert not engine.seen("lost") and len(engine.seen("connected")) == 1
    gateway.say("let-through")
    assert engine.event("data", timeout=8)["flows"] is True
    # What is ours is no traffic of the person.
    engine.say("status")
    status = engine.event("status")
    assert status["received"] == status["sent"] == 0, status
    engine.close()
    log = (folder / "data-engine.log").read_text()
    assert "data does not get through: 0 packets" in log and "name server of the VPN: answers questions, answers pings" in log and "data in all: " in log, log[-3000:]


def data_does_not_get_through():
    """IKE passes, the data does not: some networks do that to this kind of VPN."""
    gateway = Gateway("swallow", dns="192.0.2.53", swallows="yes")
    engine = Engine("swallow", gateway, "prove 2", password=PASSWORD)
    engine.event("networks")
    started = time.monotonic()
    told = engine.event("data", "connected")
    assert told["event"] == "data" and told["flows"] is False and 1.5 < time.monotonic() - started < 4, told
    engine.event("connected") # what follows from it is for the service to decide
    gateway.say("let-through")
    assert engine.event("data", timeout=8)["flows"] is True
    engine.close()
    log = (folder / "swallow-engine.log").read_text()
    figures = re.search(r"data does not get through: .* ESP packets sent (\d+) \(\1 of them our own questions\), received 0; not taken by the system 0; .*not a word from it", log)
    assert figures and int(figures[1]) >= 6, log[-3000:]


def packets_without_an_answer():
    """In the middle of a session, and without a name server that could be asked."""
    gateway = Gateway("stops", dns="192.0.2.53")
    engine = Engine("stops", gateway, "prove 1", "alone 1", password=PASSWORD, busy=True)
    engine.event("connected")
    time.sleep(3)
    assert all(event["flows"] for event in engine.seen("data")), engine.seen("data")
    gateway.say("swallow")
    assert engine.event("data", timeout=5)["flows"] is False
    engine.close()
    gateway = Gateway("stops-2", swallows="yes")
    engine = Engine("stops-2", gateway, "prove 1", "alone 1", password=PASSWORD, busy=True)
    engine.event("connected", timeout=2)
    assert engine.event("data", timeout=5)["flows"] is False
    engine.close()
    # Neither the data nor the gateway: that is no network, and nothing about the data.
    gateway = Gateway("stops-4", dns="192.0.2.53")
    engine = Engine("stops-4", gateway, "prove 1", "alone 1", "answer 1", password=PASSWORD, busy=True)
    engine.event("connected")
    time.sleep(1)
    os.kill(gateway.process.pid, signal.SIGSTOP)
    assert engine.event("lost", "data", timeout=6)["event"] == "lost"
    os.kill(gateway.process.pid, signal.SIGCONT)
    engine.event("answered", timeout=8)
    assert engine.event("data", timeout=5)["flows"] is True
    engine.close()
    # Something has come once: silence proves nothing any more when nobody can be asked.
    gateway = Gateway("stops-3")
    engine = Engine("stops-3", gateway, "prove 1", "alone 1", password=PASSWORD, busy=True)
    engine.event("connected", timeout=2)
    time.sleep(1)
    gateway.say("swallow")
    time.sleep(4)
    assert [event["flows"] for event in engine.seen("data")] == [True] and not engine.seen("lost"), engine.seen("data")
    engine.close()


def the_gateway_closes_only_the_tunnel():
    """After a while without traffic, for one: the session stays, and nothing gets through any more."""
    gateway = Gateway("idle", dns="192.0.2.53")
    engine = Engine("idle", gateway, "prove 2", password=PASSWORD)
    engine.event("connected")
    gateway.say("close-net")
    time.sleep(1.5)
    engine.say("status")
    assert engine.event("status")["children"] == 0, "the gateway has not closed it"
    engine.event("networks", timeout=6)
    engine.say("status")
    assert engine.event("status")["children"] == 1
    engine.say("reconnect") # and it carries something
    assert engine.event("data", timeout=5)["flows"] is True
    assert not engine.seen("lost") and not engine.seen("ended") and not engine.seen("password")
    # The routes stayed all the time: nothing left around the VPN.
    assert all(event["removed"] == 0 for event in engine.seen("networks"))
    engine.close()


def only_small_packets_get_through():
    gateway = Gateway("small", dns="192.0.2.53", largest=1380)
    engine = Engine("small", gateway, password=PASSWORD)
    assert engine.event("connected")["mtu"] == 1400
    assert engine.event("size", timeout=10)["mtu"] == 1280
    engine.close()
    gateway = Gateway("small-2", dns="192.0.2.53", largest=1380)
    engine = Engine("small-2", gateway, "mtu 1390", password=PASSWORD) # by a person, who knows why
    engine.event("connected")
    time.sleep(6)
    assert not engine.seen("size")
    engine.close()


def somebody_talks_and_nothing_gets_out():
    """A computer behind the gateway sends something to the address we were given, and of ours nothing
    arrives: what merely comes in is no proof that data gets through."""
    gateway = Gateway("chatter", dns="192.0.2.53", swallows="yes", chatter="yes")
    engine = Engine("chatter", gateway, "prove 2", password=PASSWORD)
    told = engine.event("data", "connected")
    assert told["event"] == "data" and told["flows"] is False, told
    engine.event("connected")
    time.sleep(1)
    assert [event["flows"] for event in engine.seen("data")] == [False], engine.seen("data")
    gateway.say("let-through")
    assert engine.event("data", timeout=8)["flows"] is True
    engine.close()
    log = (folder / "chatter-engine.log").read_text()
    assert re.search(r"data does not get through: .* the last one \d+ s ago, 0 of them answers to what was sent", log), log[-2500:]


def the_tunnel_would_cut_off_the_gateway():
    """The system says that with the routes of the tunnel it has no way to the gateway: said at once, not found out later."""
    engine = Engine("cut", Gateway("cut", dns="192.0.2.53"), "cut 1", password=PASSWORD)
    engine.ended("network-settings")
    assert "no way to the VPN server" in engine.seen("failure")[0]["what"] and not engine.seen("connected"), engine.seen("failure")
    # Nothing of the tunnel is left behind.
    log = (folder / "cut-engine.log").read_text()
    assert sorted(re.findall(r"none: add (\S+)", log)) == sorted(re.findall(r"none: remove (\S+)", log)), log[-1500:]


def no_way_any_more_after_a_loss():
    """The gateway falls silent, and the system has no way to it for as long as the tunnel is there:
    the engine gives the tunnel up by itself instead of asking for ever."""
    gateway = Gateway("noway")
    engine = Engine("noway", gateway, "dpd 1", "tries 1", "cut 2", password=PASSWORD)
    engine.event("connected")
    engine.say("way")
    assert engine.event("way")["reaches"] is True
    os.kill(gateway.process.pid, signal.SIGSTOP)
    try:
        engine.event("lost", timeout=15)
        started = time.monotonic()
        engine.say("way")
        assert engine.event("way")["reaches"] is False
        engine.ended("lost", timeout=8)
        assert 2 < time.monotonic() - started < 7, time.monotonic() - started
    finally:
        os.kill(gateway.process.pid, signal.SIGCONT)
    assert "no way to the VPN server" in engine.seen("failure")[-1]["what"]
    log = (folder / "noway-engine.log").read_text()
    assert sorted(re.findall(r"none: add (\S+)", log)) == sorted(re.findall(r"none: remove (\S+)", log)), log[-1500:]


def the_log_stays_small_while_nobody_answers():
    """A gateway that is silent for hours: the first attempt is in the log in full, of the next ones the
    count alone, and when it answers everything again. (Every other case of it: thinlog_test.c.)"""
    gateway = Gateway("thin")
    engine = Engine("thin", gateway, "dpd 1", "tries 1", password=PASSWORD)
    engine.event("connected")
    log = folder / "thin-engine.log"

    def silence(until):
        """What the log got of it: from the loss to the connection after it."""
        before = len(log.read_text())
        os.kill(gateway.process.pid, signal.SIGSTOP)
        try:
            engine.event("lost", timeout=15)
            end = time.monotonic() + 60 # an attempt takes three seconds with these settings
            while until not in log.read_text()[before:] and time.monotonic() < end:
                time.sleep(0.5)
            time.sleep(4)
        finally:
            os.kill(gateway.process.pid, signal.SIGCONT)
        engine.event("reconnected", timeout=25)
        return log.read_text()[before:]

    def first_attempt(text):
        """As the library tells it, to its last line: with these settings two packets, one of them sent again."""
        end = text.find("peer not responding, trying again (")
        begin = text.rfind("initiating IKE_SA ", 0, end)
        assert 0 <= begin < end, text[-3000:]
        full = text[begin:end]
        assert (full.count("generating IKE_SA_INIT request "), full.count("sending packet: "), full.count("retransmit "),
                full.count("giving up after ")) == (1, 2, 1, 1), full
        return end

    text = silence("attempt 5 is over")
    said = re.search(r"connected after (\d+) attempts without a connection, the server answered in 0 of them; .* not a line of (\d+)", text)
    assert said and int(said[1]) >= 6 and int(said[2]) == int(said[1]) - 5 - int(said[1]) // 10, text[-3000:]
    first = first_attempt(text)
    # From there to the first answer nothing but the count: not one of the dozen lines of an attempt.
    answer = text.find("received packet: ", first)
    assert first < answer < said.start(), text[-3000:]
    counted = text[text.index("\n", first) + 1:text.rindex("\n", first, answer)].splitlines()
    # A gateway that wakes up may answer two of the waiting packets at once; the second answer meets the first.
    if counted[-1] == "[MGR] ignoring request with ID 0, already processing":
        counted.pop()
    numbers = [re.fullmatch(r"\[IKE\] still not connected: attempt (\d+) is over, nobody answered; the next one begins", line) for line in counted]
    assert all(numbers) and len(numbers) >= 4, counted
    numbers = [int(number[1]) for number in numbers]
    assert numbers == [number for number in range(2, numbers[-1] + 1) if number <= 5 or not number % 10], counted
    # With the answer that attempt is told in full: also the lines the log had already.
    answered = text[answer:said.start()]
    assert answered.count("received packet: ") >= 2 and "sending packet: " in answered and "parsed IKE_AUTH response" in answered, answered
    # The next loss begins like the first, with all of its first attempt.
    first_attempt(silence("attempt 2 is over"))
    engine.close()


def nothing_in_common():
    engine = Engine("cipher", Gateway("cipher", proposal="aes128-sha1-modp1024"), password=PASSWORD)
    engine.ended("no-common-encryption")


def silence():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as deaf:
        deaf.bind(("127.0.0.1", 0))
        engine = Engine("silence", None, port=deaf.getsockname()[1])
        engine.ended("silent")
    assert time.monotonic() - engine.started < 6, "it took too long to notice"


def growing_list():
    gateway = Gateway("growing")
    engine = Engine("growing", gateway, "first 192.0.2.0/24", password=PASSWORD)
    networks = engine.event("networks")
    assert networks["list"] == ["192.0.2.0/24"], networks
    engine.event("connected")
    engine.say("rekey")
    assert engine.event("networks")["list"] == ["192.0.2.0/24", "198.51.100.0/25"]
    engine.close()


def service_gone():
    engine = Engine("gone", Gateway("gone"), password=PASSWORD)
    engine.event("connected")
    engine.process.stdin.close()
    engine.event("stopped", timeout=6)
    assert engine.process.wait(5) == 0


def bad_settings():
    for line in ("address 1.2.3", "address 1.2.3.4.5", "mtu 9000", "unknown 1", "user", "port 0", "host " + "x" * 300):
        engine = Process([ENGINE], folder / "bad-engine.log")
        engine.say(line, "connect")
        engine.process.wait(5)
        with engine.news: # the thread that reads may be a moment behind the process
            engine.news.wait_for(lambda: engine.lines and engine.lines[-1] is None, 5)
        assert '"bad-settings"' in "".join(filter(None, engine.lines)), line
    engine = Process([ENGINE], folder / "bad-engine.log")
    engine.say("stop")
    assert engine.process.wait(5) == 0


CASES = [ordinary, told_in_the_middle_of_an_exchange, everything, name_server_out_of_reach, star, old_certificate_without_names, own_name_of_the_gateway, other_server,
         unknown_authority, hundreds_of_authorities, expired, wrong_password, slow_person, impatient_gateway, cancelled_while_asking, lost_and_found,
         told_that_the_network_is_back, another_network_without_an_answer, forgotten_by_the_gateway, a_new_login_now_and_then, password_changed_meanwhile, data_gets_through,
         data_does_not_get_through, packets_without_an_answer, somebody_talks_and_nothing_gets_out, the_tunnel_would_cut_off_the_gateway, no_way_any_more_after_a_loss, the_log_stays_small_while_nobody_answers,
         the_gateway_closes_only_the_tunnel, only_small_packets_get_through, nothing_in_common, silence, growing_list, service_gone, bad_settings]


def run(case):
    started = time.monotonic()
    try:
        case()
        return case.__name__, None, time.monotonic() - started
    except Exception as error: # one case must not hide the others
        return case.__name__, f"{type(error).__name__}: {error}", time.monotonic() - started


def main():
    authority("authority")
    authority("foreign-authority")
    certificate("named", "authority", "/CN=gateway", "DNS:vpn.example.com,IP:127.0.0.1")
    certificate("star", "authority", "/CN=star", "DNS:*.example.com")
    certificate("plain", "authority", "/CN=vpn.example.com", None)
    certificate("other", "authority", "/CN=other", "DNS:gw.example.org")
    certificate("foreign", "foreign-authority", "/CN=gateway", "DNS:vpn.example.com")
    certificate("expired", "authority", "/CN=gateway", "DNS:vpn.example.com", expired=True)
    chosen = [case for case in CASES if not sys.argv[3:] or case.__name__ in sys.argv[3:]]
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for name, problem, seconds in pool.map(run, chosen):
            print(f"{'FAIL' if problem else 'ok  '} {name} ({seconds:.1f} s)" + (f"\n     {problem}" if problem else ""), flush=True)
            failed += bool(problem)
    print(f"{len(chosen) - failed} of {len(chosen)} passed" + (f"; logs in {folder}" if failed else ""), flush=True)
    if not failed:
        shutil.rmtree(folder)
    os._exit(bool(failed)) # gateways and readers may still run


main()
