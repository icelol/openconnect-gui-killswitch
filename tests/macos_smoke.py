#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Destructive networking QA ONLY on a disposable macOS GitHub Actions runner.

    python3 tests/macos_smoke.py OpenConnect-GUI-KillSwitch-Setup-arm64-v<version>.pkg

Never run this on anybody's Mac: it installs the package, cuts the network off
and changes its settings. A watchdog that depends on nothing here takes the
rules away again if the test does not come to its end.
"""
import contextlib
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

assert (sys.platform == 'darwin' and os.environ.get('GITHUB_ACTIONS') == 'true'
        and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'), 'Disposable macOS runner required'

from mac_session import at_desktop
from mock_anyconnect import MockAnyConnect, sign_in, sign_out, through_vpn
from office_scenario import SERVERS, Scenario

root = pathlib.Path(__file__).resolve().parents[1]
runtime = '/Library/PrivilegedHelperTools/OpenConnect-KillSwitch/Runtime.app/Contents/MacOS/OpenConnect-GUI-KillSwitch'
support = '/Library/Application Support/OpenConnect-GUI-KillSwitch'
daemon = '/Library/LaunchDaemons/net.openconnect-vpn.killswitch.service.plist'
label = 'system/net.openconnect-vpn.killswitch.service'
control = '/var/run/openconnect-gui-killswitch/control.sock'
anchor = 'com.apple/000.openconnect-gui-killswitch'
vpn_dns, own_dns = '192.0.2.53', '1.1.1.1 8.8.8.8'


def run(*args, timeout=60, check=True, **more):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True, errors='replace', timeout=timeout, **more)
    if check and result.returncode:
        raise AssertionError('Command failed (%d): %s\n%s\n%s' % (result.returncode, args, result.stdout[-3000:], result.stderr[-3000:]))
    return result.stdout


def sudo(*args, **more): return run('sudo', '-n', *args, **more)


class Mac:
    def __init__(self):
        self.channel = None
        # The connection that leads out, as configd keeps it: what is changed
        # there arrives in the routing table at once.
        present = run('scutil', input='show State:/Network/Global/IPv4\n')
        self.device, service, self.router = (re.search(name + r' : (\S+)', present).group(1)
                                             for name in ('PrimaryInterface', 'PrimaryService', 'Router'))
        self.key = 'State:/Network/Service/%s/IPv4' % service
        self.port = re.search(r'\(\d+\) (.+)\n[^\n]*Device: %s\)' % self.device, run('networksetup', '-listnetworkserviceorder')).group(1)

    # --- the control channel
    def connect(self, seconds=40):
        deadline = time.monotonic() + seconds
        while True:
            try:
                self.channel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.channel.settimeout(10); self.channel.connect(control)
                self.buffer, self.serial, self.events = b'', 0, []
                return self.request('status')
            except (OSError, ConnectionError, ValueError) as error:
                self.channel.close(); self.channel = None
                assert time.monotonic() < deadline, 'The service does not answer: ' + repr(error)
                time.sleep(.2)

    def request(self, method, params=None, error=False):
        self.serial += 1
        self.channel.sendall((json.dumps({'id': self.serial, 'method': method, 'params': params or {}}) + '\n').encode())
        while True:
            while b'\n' not in self.buffer:
                data = self.channel.recv(65536)
                if not data: raise ConnectionError('The service closed the control channel')
                self.buffer += data
            line, self.buffer = self.buffer.split(b'\n', 1)
            reply = json.loads(line)
            if reply.get('id') != self.serial: self.events.append(reply); continue
            if error: assert reply.get('error'), 'Accepted, but should not be: %s %s' % (method, params)
            else: assert not reply.get('error'), '%s: %s' % (method, reply.get('error'))
            return reply.get('result', {})

    # --- the service
    def stop(self):
        if self.channel: self.channel.close(); self.channel = None
        sudo('launchctl', 'bootout', label, check=False)
        deadline = time.monotonic() + 30
        while subprocess.run(['launchctl', 'print', label], capture_output=True).returncode == 0:
            assert time.monotonic() < deadline, 'The service does not stop'
            time.sleep(.1)

    def start(self):
        deadline = time.monotonic() + 30
        while subprocess.run(['sudo', '-n', 'launchctl', 'bootstrap', 'system', daemon], capture_output=True).returncode:
            assert time.monotonic() < deadline, 'The service cannot be started'
            time.sleep(.5)
        self.connect()

    def reset(self):
        """After a failure: the service as after an installation."""
        self.stop(); self.remove(); self.forget()
        with contextlib.suppress(AssertionError): self.home()
        self.start(); sign_out(self)
        self.request('firewall', {'enabled': False}); settled(self, False)

    def recover(self):
        if self.channel: self.channel.close(); self.channel = None
        print(sudo('sh', root/'scripts/recover-killswitch.sh', timeout=120)[-600:])
        self.connect()

    def update(self):
        if self.channel: self.channel.close(); self.channel = None
        sudo('installer', '-pkg', package, '-target', '/', timeout=300)
        self.connect()

    # --- a VPN session
    @contextlib.contextmanager
    def vpn(self, **offer):
        """With a server on this computer. "ways": the routes to it the network script has made."""
        def write(file, data): sudo('cp', self.written(data), file)
        server = MockAnyConnect(tempfile.mkdtemp(), pathlib.Path(runtime).parent.parent/'Resources/x', write=write, **offer)
        server.ways = []
        try:
            with self.led_back(server):
                sign_in(self, server)
                yield server
                if self.channel: sign_out(self)
        except BaseException:
            print('VPN server:', json.dumps(server.diagnostics()), server.ways); raise
        finally: server.close()

    @contextlib.contextmanager
    def led_back(self, server):
        # The network script gives every VPN server a route through the router
        # of the network. This one is not there: write the route down, and lead
        # it back before the connection notices. To the interface and not to
        # 127.0.0.1: for a connection with an address of en0 the kernel looks
        # past a gateway behind another interface.
        address, over = server.host, threading.Event()
        def look():
            while not over.wait(.05):
                # As soon as the kernel has made its own one again, only the
                # table shows the one of the script.
                for way in re.findall(r'^%s +(\S+) +UGHS\S* +(\S+)' % re.escape(address), run('netstat', '-rn', '-f', 'inet'), re.M):
                    if way not in server.ways: server.ways.append(way)
                way = self.way(address)
                if way[1] == 'lo0': continue
                if way[0] and way not in server.ways: server.ways.append(way) # it came since
                sudo('route', '-n', 'delete', '-host', address, check=False)
                sudo('route', '-n', 'add', '-host', address, '-interface', 'lo0', check=False)
        looker = threading.Thread(target=look); looker.start()
        try: yield
        finally: over.set(); looker.join()

    def wait(self, what, condition, seconds=20):
        deadline = time.monotonic() + seconds
        while not condition(state := self.request('status')):
            assert time.monotonic() < deadline, what + ' did not happen: ' + json.dumps(state)
            time.sleep(.1)

    def through_vpn(self, seconds): return through_vpn(seconds)

    def way(self, *destination):
        """(router, connection) on the way to an address, as the system would go now."""
        text = run('route', '-n', 'get', *destination, check=False)
        return tuple(match and match.group(1) for match in (re.search(name + r': (\S+)', text) for name in ('gateway', 'interface')))

    def name_servers(self): return ' '.join(run('networksetup', '-getdnsservers', self.port).split())

    # --- files
    def forget(self):
        for name in ('office-state.json', 'office-journal.jsonl', 'office-journal.1.jsonl', 'office-suspended'):
            sudo('rm', '-f', support + '/' + name)

    def written(self, text):
        file = pathlib.Path(tempfile.mkdtemp())/'office.json'
        file.write_bytes(text if isinstance(text, bytes) else text.encode())
        return file

    def install(self, text): print(sudo(runtime, '--office-policy-install', self.written(text)).strip())
    def remove(self): sudo('rm', '-f', support + '/office.json')
    def tool(self, text): return run(runtime, '--office-check', self.written(text), check=False)

    # --- the network
    def reaches(self):
        for ip in ('1.1.1.1', '8.8.8.8'):
            with contextlib.suppress(OSError):
                with socket.create_connection((ip, 443), timeout=1.5): return True
        return False

    def udp(self):
        question = b'\x45\x71\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03one\x03one\x03one\x03one\x00\x00\x01\x00\x01'
        for ip in ('1.1.1.1', '8.8.8.8'):
            with contextlib.suppress(OSError):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.settimeout(1.5); probe.sendto(question, (ip, 53))
                    if probe.recvfrom(2048)[0][:2] == question[:2]: return True
        return False

    def fragments(self):
        return ' 0.0% packet loss' in run('ping', '-c', '2', '-t', '4', '-s', '4000', self.router, check=False)

    def opened(self): return sudo('pfctl', '-a', anchor, '-sr').count('ocgui_ks_office')

    @contextlib.contextmanager
    def phone(self):
        # An Ethernet connection that exists only in this computer, with a
        # router nobody ever sees, announced the way configd does it.
        name, key = 'feth71', 'State:/Network/Service/OCGUI-SMOKE/IPv4'
        sudo('ifconfig', name, 'create'); sudo('ifconfig', 'feth72', 'create')
        try:
            sudo('ifconfig', name, 'peer', 'feth72'); sudo('ifconfig', 'feth72', 'up')
            sudo('ifconfig', name, 'inet', '203.0.113.2', 'netmask', '255.255.255.0', 'up')
            sudo('scutil', input='d.init\nd.add Addresses * 203.0.113.2\nd.add SubnetMasks * 255.255.255.0\n'
                 'd.add InterfaceName %s\nd.add Router 203.0.113.1\nset %s\n' % (name, key))
            yield name
        finally:
            sudo('scutil', input='remove %s\n' % key, check=False)
            for interface in (name, 'feth72'): sudo('ifconfig', interface, 'destroy', check=False)

    @contextlib.contextmanager
    def elsewhere(self):
        # The same router under another address, and nobody hears the check
        # servers: what goes there is sent to a neighbour that does not exist.
        hardware = re.search(r' at (\S+) on ', run('arp', '-n', self.router)).group(1)
        address = run('ipconfig', 'getifaddr', self.device).strip()
        other, nobody = [ip for ip in (address.rsplit('.', 1)[0] + '.%d' % last for last in (253, 252, 251, 250))
                         if ip not in (address, self.router)][:2]
        for ip, mac in ((other, hardware), (nobody, '02:00:00:00:00:01')): sudo('arp', '-s', ip, mac, 'ifscope', self.device)
        try:
            for server in SERVERS: sudo('route', '-n', 'add', '-host', server, nobody)
            self.lead(other)
            yield other
        finally:
            self.home()
            for server in SERVERS: sudo('route', '-n', 'delete', '-host', server, check=False)
            for ip in (other, nobody): sudo('arp', '-d', ip, 'ifscope', self.device, check=False)

    def lead(self, router):
        sudo('scutil', input='get %s\nd.add Router %s\nd.add ARPResolvedIPAddress %s\nset %s\n' % (self.key, router, router, self.key))
        deadline = time.monotonic() + 20
        while self.way('-ifscope', self.device, 'default')[0] != router: # a VPN may have the default route
            assert time.monotonic() < deadline, 'The network of the runner did not change as asked'
            time.sleep(.05)

    def home(self): self.lead(self.router)


def settled(host, armed):
    deadline = time.monotonic() + 20
    while True:
        state = host.request('status'); firewall = state['firewall']
        if not firewall['busy'] and firewall['verified'] and firewall['armed'] == armed and firewall['requested'] == armed: return state
        assert not (firewall['error'] and not firewall['busy']), firewall['error']
        assert time.monotonic() < deadline, 'Not confirmed: ' + json.dumps(state)
        time.sleep(.1)


def network_script():
    """It runs as root at both ends of every VPN session, whether or not anybody uses the block."""
    # Part of the traffic through the VPN: the name servers somebody has entered
    # by hand are in place again afterwards, also when a session had no end.
    before, here = host.name_servers(), (host.router, host.device)
    sudo('networksetup', '-setdnsservers', host.port, *own_dns.split())
    with host.vpn(dns=vpn_dns) as server:
        assert host.name_servers() == vpn_dns, 'Split routing is not set up'
        host.wait('The way to the VPN server', lambda state: here in server.ways, 5)
        assert host.reaches() and host.way('default') == here, 'The rest of the internet does not stay beside the VPN'
        server.drop()
        host.wait('A new connection', lambda state: server.sessions == 2 and state['vpn']['state'] == 'connected', 60)
        assert host.through_vpn(30) and host.name_servers() == vpn_dns
    assert host.name_servers() == own_dns and host.reaches(), host.name_servers()
    with host.vpn(dns=vpn_dns):
        host.channel.close(); host.channel = None
        sudo('launchctl', 'kill', 'SIGKILL', label); time.sleep(2)
    host.connect()
    with host.vpn(dns=vpn_dns): assert host.name_servers() == vpn_dns
    assert host.name_servers() == own_dns, 'A session without an end has cost the name servers: ' + host.name_servers()
    assert host.reaches() and host.way('default') == here
    report['vpn_with_split_routing'] = 'passed'
    # All traffic through the VPN, which begins in one network and ends in another.
    with host.vpn(dns=vpn_dns, everything=True) as server:
        assert host.way('default')[1].startswith('utun'), 'The VPN does not have all traffic'
        host.wait('The way to the VPN server', lambda state: here in server.ways, 5)
        assert host.name_servers() == own_dns and not host.reaches()
        with host.elsewhere() as router:
            server.drop()
            host.wait('A new connection', lambda state: server.sessions == 2 and state['vpn']['state'] == 'connected', 60)
            assert host.through_vpn(30), 'The VPN does not work in another network'
            host.wait('The way to the VPN server through this network', lambda state: (router, host.device) in server.ways, 5)
            sign_out(host)
            assert host.way('default') == (router, host.device) and host.reaches(), 'The end of the VPN led back into the network before'
    assert host.way('default') == here and host.reaches()
    sudo('networksetup', '-setdnsservers', host.port, *(before.split() if re.fullmatch(r'[0-9a-f.: ]+', before) else ['Empty']))
    report['vpn_with_all_traffic_and_another_network'] = 'passed'


def show():
    for command in (['tail', '-n', '120', '/var/log/openconnect-network-service-error.log'], ['pfctl', '-a', anchor, '-sr'],
                    ['ls', '-la', support], ['cat', support + '/office-journal.jsonl'], ['scutil', '--nwi'],
                    ['netstat', '-rn', '-f', 'inet'], ['netstat', '-ibn'], ['netstat', '-anp', 'tcp'], ['ifconfig']):
        print('== ' + ' '.join(command) + '\n' + sudo(*command, check=False)[-7000:], flush=True)


package = pathlib.Path(sys.argv[1]).resolve()
report = {'macos': run('sw_vers', '-productVersion').strip(), 'package': package.name}
finished = pathlib.Path(tempfile.mkdtemp())/'finished'
host = Mac()
watchdog = subprocess.Popen(['sudo', '-n', 'sh', '-c', '''
    for _ in $(seq 900); do [ -e "$1" ] && exit 0; sleep 1; done
    launchctl bootout "$2"; pfctl -a "$3" -f /dev/null
    printf 'get %s\\nd.add Router %s\\nset %s\\n' "$4" "$5" "$4" | scutil
''', 'watchdog', str(finished), label, anchor, host.key, host.router], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    assert host.reaches(), 'The baseline is not available'
    before = sudo('pfctl', '-sr') if 'Enabled' in sudo('pfctl', '-s', 'info') else None
    sudo('installer', '-pkg', package, '-target', '/', timeout=300)
    # A job that does not run at the desktop of the account at the screen is
    # not listened to there. As the one account it is, from anywhere.
    if not at_desktop(): print(sudo(runtime, '--service-users', 'installer').strip(), flush=True)
    state = host.connect()
    report['version'] = state['service']['version']
    settled(host, False)
    assert 'office' not in state and host.reaches(), state
    report['installation'] = 'passed; network untouched'

    # The two older modes, with the real PF.
    host.request('firewall', {'enabled': True, 'gateway': 'https://1.0.0.1'}); settled(host, True)
    assert not host.reaches() and not host.udp(), 'Traffic escaped the block'
    host.stop(); assert not host.reaches(), 'Stopping the service removed the block'
    host.start(); settled(host, True); assert not host.reaches()
    host.request('firewall', {'enabled': False}); settled(host, False)
    assert host.reaches(), 'OFF did not open the network'
    report['always_and_never'] = 'passed'

    # One part that fails does not hide what the other one would have shown.
    failed = []
    for part in (network_script, Scenario(host, report).run):
        try: part()
        except Exception:
            traceback.print_exc(); show(); failed.append(part.__name__)
            host.reset()
    assert not failed, failed

    print(sudo('sh', root/'scripts/clean-macos-all.sh', timeout=120)[-800:])
    left = run('sh', '-c', 'ls -A "$1" 2>/dev/null || :', 'ls', support).split()
    assert not [name for name in left if name.startswith('office')], 'Left behind: ' + str(left)
    assert not sudo('pfctl', '-a', anchor, '-sr').strip() and host.reaches()
    assert before in (None, sudo('pfctl', '-sr')), 'The rules of the system are not what they were'
    report['removal'] = 'passed'
    report['complete'] = True
except BaseException:
    show(); raise
finally:
    if host.channel: host.channel.close()
    sudo('launchctl', 'bootout', label, check=False)
    sudo('pfctl', '-a', anchor, '-F', 'all', check=False)
    with contextlib.suppress(AssertionError): host.home()
    finished.write_text('done')
    print(json.dumps(report, indent=2, ensure_ascii=False))
