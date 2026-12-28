# SPDX-License-Identifier: GPL-2.0-or-later
"""The exceptions for an office in the real filtering platform of Windows. Part
of windows_smoke.py, which runs ONLY on a disposable runner: the network of the
runner is cut off and opened again many times.

The guard of the service runs in a program of this test (WindowsGuardLive.cpp),
as SYSTEM and with the saved state of the service, which is stopped meanwhile.
So the process can be killed, and what it left can be looked at, step by step.

Two networks are used. The runner's own connection leads to the internet. The
other one is a laboratory: a Wintun adapter whose far side is this program, so
that packets of every kind can come in and what goes out can be seen.
"""
import contextlib
import ctypes
import http.client
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
import traceback
from ctypes import wintypes

iphlpapi = ctypes.WinDLL('iphlpapi')
GATEWAY, NAMED_GATEWAY = 'https://192.0.2.1', 'https://one.one.one.one'
PORT = 47002
CALLS = 47003  # TCP, at both ends
GROUP, GROUP6 = '239.20.30.1', 'ff02::20:30'
OFFICE = dict(address='10.20.30.2', router='10.20.30.1', broadcast='10.20.30.255', range='10.20.0.0/16',
              address6='2001:db8:20::2', router6='2001:db8:20::1', range6='2001:db8:20::/64')
HOTEL = dict(address='192.168.77.2', router='192.168.77.1', broadcast='192.168.77.255', range='192.168.77.0/24',
             address6='2001:db8:77::2', router6='2001:db8:77::1', range6='2001:db8:77::/64')
# What a computer sends and receives, by name; "6": IPv6.
SENT = {'out', 'broadcast-out', 'everybody-out', 'multicast-out', 'out6', 'link-out6', 'multicast-out6'}
RECEIVED = {'in', 'far-in', 'broadcast-in', 'everybody-in', 'multicast-in', 'in6', 'link-in6', 'multicast-in6'}
# What has an own address of the range at this end, the broadcast address of the
# network included. Only this lasts, and in another network it does not match.
OWN = {'out', 'broadcast-out', 'everybody-out', 'multicast-out', 'in', 'far-in', 'broadcast-in', 'out6', 'in6'}


def native(path):
    return str(path).replace('/', '\\')


def powershell(run, command):
    return run('powershell.exe', '-NoProfile', '-NonInteractive', '-Command', "$ErrorActionPreference='Stop';" + command, timeout=60)


def network_luid(index):
    value = ctypes.c_uint64()
    assert iphlpapi.ConvertInterfaceIndexToLuid(wintypes.DWORD(index), ctypes.byref(value)) == 0
    return value.value


def uplink():
    """Adapter and address of the connection that leads to the internet."""
    index = wintypes.DWORD()
    target = struct.unpack('<I', socket.inet_aton('1.1.1.1'))[0]
    assert iphlpapi.GetBestInterface(wintypes.DWORD(target), ctypes.byref(index)) == 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(('1.1.1.1', 9))
        return network_luid(index.value), probe.getsockname()[0]


def checksum(data):
    if len(data) % 2: data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def datagram(source, target, payload, source_port):
    """One UDP datagram to PORT as an IPv4 or IPv6 packet."""
    six = ':' in target
    family = socket.AF_INET6 if six else socket.AF_INET
    ends = socket.inet_pton(family, source) + socket.inet_pton(family, target)
    length = 8 + len(payload)
    udp = struct.pack('!HHHH', source_port, PORT, length, 0) + payload
    pseudo = ends + (struct.pack('!II', length, 17) if six else struct.pack('!HH', 17, length))
    udp = udp[:6] + struct.pack('!H', checksum(pseudo + udp) or 0xffff) + udp[8:]
    if six: return struct.pack('!IHBB', 6 << 28, length, 17, 64) + ends + udp
    head = struct.pack('!BBHHHBBH', 0x45, 0, 20 + length, source_port, 0, 64, 17, 0) + ends
    return head[:10] + struct.pack('!H', checksum(head)) + head[12:] + udp


def segment(source, target, source_port, target_port, sequence, acknowledged, flags, payload=b''):
    """One TCP segment as an IPv4 packet."""
    ends = socket.inet_aton(source) + socket.inet_aton(target)
    tcp = struct.pack('!HHIIBBHHH', source_port, target_port, sequence & 0xffffffff, acknowledged & 0xffffffff, 5 << 4, flags, 0xffff, 0, 0) + payload
    tcp = tcp[:16] + struct.pack('!H', checksum(ends + struct.pack('!HH', 6, len(tcp)) + tcp)) + tcp[18:]
    head = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0) + ends
    return head[:10] + struct.pack('!H', checksum(head)) + head[12:] + tcp


class Laboratory:
    """A network whose only other computer is this program."""
    rule, name = 'OpenConnect-CI-Laboratory-78196d3a', 'OpenConnect CI Office'

    def __init__(self, run, library):
        self.run, self.packets, self.over, self.call = run, [], threading.Event(), None
        self.lock, self.serial = threading.Lock(), 0
        self.dll = dll = ctypes.WinDLL(native(library), use_last_error=True)
        handle, size = ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)
        for name, result, arguments in (
                ('WintunCreateAdapter', handle, [wintypes.LPCWSTR, wintypes.LPCWSTR, handle]), ('WintunCloseAdapter', None, [handle]),
                ('WintunGetAdapterLUID', None, [handle, ctypes.POINTER(ctypes.c_uint64)]),
                ('WintunStartSession', handle, [handle, wintypes.DWORD]), ('WintunEndSession', None, [handle]),
                ('WintunReceivePacket', handle, [handle, size]), ('WintunReleaseReceivePacket', None, [handle, handle]),
                ('WintunAllocateSendPacket', handle, [handle, wintypes.DWORD]), ('WintunSendPacket', None, [handle, handle])):
            getattr(dll, name).restype, getattr(dll, name).argtypes = result, arguments
        self.adapter = dll.WintunCreateAdapter(self.name, 'OpenConnect CI', None)
        assert self.adapter, 'No laboratory adapter: ' + str(ctypes.get_last_error())
        luid, index = ctypes.c_uint64(), wintypes.DWORD()
        dll.WintunGetAdapterLUID(self.adapter, ctypes.byref(luid))
        assert iphlpapi.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(index)) == 0
        self.luid, self.index = luid.value, index.value
        self.session = dll.WintunStartSession(self.adapter, 0x100000)
        assert self.session, 'No laboratory session: ' + str(ctypes.get_last_error())
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()
        # The Windows firewall is not what is tested here.
        for protocol, port in (('UDP', PORT), ('TCP', CALLS)):
            powershell(run, "New-NetFirewallRule -Name '" + self.rule + protocol + "' -DisplayName 'CI: laboratory' -Direction Inbound "
                       "-Action Allow -Protocol " + protocol + " -LocalPort " + str(port) + " | Out-Null")
        for family in ('ipv4', 'ipv6'): self.netsh(family, 'set', 'interface', str(self.index), 'dadtransmits=0', 'store=active')
        self.network, self.sockets = None, []
        self.move(OFFICE)

    def netsh(self, *arguments):
        return self.run('netsh.exe', 'interface', *arguments)

    def move(self, network):
        """The same adapter in another network, as a laptop that is carried away."""
        before, index = self.network, str(self.index)
        self.close_sockets()
        self.netsh('ipv4', 'set', 'address', 'name=' + index, 'source=static', 'address=' + network['address'], 'mask=255.255.255.0', 'store=active')
        if before: self.netsh('ipv6', 'delete', 'address', 'interface=' + index, 'address=' + before['address6'], 'store=active')
        self.netsh('ipv6', 'add', 'address', 'interface=' + index, 'address=' + network['address6'] + '/64', 'store=active')
        self.network = network
        link = powershell(self.run, "(Get-NetIPAddress -InterfaceIndex " + index + " -AddressFamily IPv6 | Where-Object {$_.IPAddress -like 'fe80*'}).IPAddress")
        self.link = link.strip().split('%')[0]
        deadline = time.monotonic() + 20
        while True:
            try:
                self.open_sockets()
                return
            except OSError:
                self.close_sockets()
                assert time.monotonic() < deadline, 'The laboratory got no addresses'
                time.sleep(.2)

    def open_sockets(self):
        four = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sockets.append(four)
        four.bind(('', PORT))
        four.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP) + socket.inet_aton(self.network['address']))
        six = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.sockets.append(six)
        six.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        six.bind(('::', PORT))
        six.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, GROUP6) + struct.pack('@I', self.index))
        for listener in self.sockets: listener.setblocking(False)
        for address in (self.network['address6'], self.link):  # may still be on their way
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe: probe.bind((address, 0, 0, self.index if address == self.link else 0))

    def close_sockets(self):
        for listener in self.sockets: listener.close()
        self.sockets = []

    def read(self):
        size = wintypes.DWORD()
        while not self.over.is_set():
            packet = self.dll.WintunReceivePacket(self.session, ctypes.byref(size))
            if not packet:
                time.sleep(.005)
                continue
            data = ctypes.string_at(packet, size.value)
            self.dll.WintunReleaseReceivePacket(self.session, packet)
            with self.lock: self.packets.append(data)
            if self.call: self.call.take(data)

    def arrive(self, source, target, payload):
        self.serial += 1
        self.send(datagram(source, target, payload, 20000 + self.serial % 40000))

    def send(self, data):
        packet = self.dll.WintunAllocateSendPacket(self.session, len(data))
        assert packet, 'The laboratory cannot send: ' + str(ctypes.get_last_error())
        ctypes.memmove(packet, data, len(data))
        self.dll.WintunSendPacket(self.session, packet)

    def passes(self, seconds=1.0):
        """The names of all kinds of traffic that get through now."""
        there, mark, found = self.network, os.urandom(6).hex(), set()
        with self.lock: self.packets.clear()
        for listener in self.sockets:
            with contextlib.suppress(OSError):
                while True: listener.recv(2048)
        for name, target in (('out', there['router']), ('broadcast-out', there['broadcast']), ('everybody-out', '255.255.255.255'),
                             ('multicast-out', GROUP), ('out6', there['router6']), ('link-out6', 'fe80::1'), ('multicast-out6', GROUP6)):
            six = ':' in target
            with socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_DGRAM) as sender:
                if six:
                    sender.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, self.index)
                else:
                    sender.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                    sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(there['address']))
                    sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
                    if name == 'everybody-out': sender.bind((there['address'], 0))  # or Windows chooses the adapter
                with contextlib.suppress(OSError):  # refused at once by the block
                    sender.sendto((mark + name + '.').encode(), (target, PORT, 0, 0 if name == 'out6' else self.index) if six else (target, PORT))
        for name, source, target in (('in', there['router'], there['address']), ('far-in', '198.51.100.9', there['address']),
                                     ('broadcast-in', there['router'], there['broadcast']), ('everybody-in', there['router'], '255.255.255.255'),
                                     ('multicast-in', there['router'], GROUP), ('in6', there['router6'], there['address6']),
                                     ('link-in6', 'fe80::1', self.link), ('multicast-in6', 'fe80::1', GROUP6)):
            self.arrive(source, target, (mark + name + '.').encode())
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and found != SENT | RECEIVED:
            time.sleep(.02)
            with self.lock: seen = {name for name in SENT if any((mark + name + '.').encode() in packet for packet in self.packets)}
            for listener in self.sockets:
                with contextlib.suppress(OSError):
                    while True:
                        text = listener.recv(2048).decode(errors='replace')
                        seen |= {name for name in RECEIVED if text == mark + name + '.'}
            found |= seen
        return found

    def close(self):
        self.close_sockets()
        self.over.set()
        self.reader.join()
        self.dll.WintunEndSession(self.session)
        self.dll.WintunCloseAdapter(self.adapter)
        with contextlib.suppress(AssertionError): powershell(self.run, "Remove-NetFirewallRule -Name '" + self.rule + "*'")


class ServiceSocket:
    """The few socket calls below, made by the guard of the test: the way to the
    VPN server is open for the service alone."""
    def __init__(self, guard, address):
        self.guard, self.milliseconds = guard, 0
        self.ask('call', address=address, port=CALLS)

    def ask(self, what, **more):
        try: return bytes.fromhex(self.guard(what, **more)['heard'])
        except AssertionError as error: raise ConnectionError(str(error))

    def settimeout(self, seconds): self.milliseconds = int(seconds * 1000)
    def sendall(self, data): self.ask('say', text=data.hex())
    def close(self): self.ask('hang-up')
    def setsockopt(self, *option): pass

    def recv(self, size):
        data = self.ask('hear', ms=self.milliseconds)
        if not data: raise TimeoutError()
        return data


class Call:
    """A TCP connection between a program of this computer and the far side of the
    laboratory, which is played here. Nothing gets lost there by itself, so the
    far side needs no more of TCP than this. "incoming": the far side calls.
    "guard": the program is the guard of the test."""
    FIN, SYN, RST, PUSH, ACK = 1, 2, 4, 8, 16

    def __init__(self, laboratory, incoming, guard=None):
        self.laboratory, self.incoming, self.broken = laboratory, incoming, False
        self.here, self.there = laboratory.network['address'], laboratory.network['router']
        self.port = CALLS if incoming else 0   # of the program on this computer
        self.mine, self.theirs, self.heard = 1000, 0, b''
        laboratory.call = self
        if incoming:
            with socket.create_server((self.here, CALLS)) as server:
                server.settimeout(5)
                self.speak(self.SYN)
                self.socket = server.accept()[0]
        elif guard:
            self.socket = ServiceSocket(guard, self.there)
        else:
            self.socket = socket.create_connection((self.there, CALLS), timeout=5)

    def speak(self, flags, payload=b'', sequence=None):
        self.laboratory.send(segment(self.there, self.here, CALLS, self.port, self.mine if sequence is None else sequence,
                                     self.theirs if flags & self.ACK else 0, flags, payload))

    def take(self, data):
        if data[0] != 0x45 or data[9] != 6 or data[12:20] != socket.inet_aton(self.here) + socket.inet_aton(self.there): return
        port, target, sequence, _, offset, flags = struct.unpack_from('!HHIIBB', data, 20)
        # The end of an earlier call may still be on its way. It comes first.
        if target != CALLS or (port != self.port if self.port else not flags & self.SYN): return
        self.port = port
        payload = data[20 + (offset >> 4) * 4:struct.unpack_from('!H', data, 2)[0]]
        if flags & self.RST:
            self.broken = self.theirs != 0
        elif flags & self.SYN:
            self.theirs, self.mine = sequence + 1, 1001
            if self.incoming: self.speak(self.ACK)
            else: self.speak(self.SYN | self.ACK, sequence=1000)
        elif payload:
            if sequence == self.theirs & 0xffffffff:
                self.theirs += len(payload)
                self.heard += payload
            self.speak(self.ACK)

    def from_there(self, seconds=5):
        """The far side says something, again and again as TCP does, until it is heard here."""
        text, sequence, got, deadline = os.urandom(8), self.mine, b'', time.monotonic() + seconds
        self.mine += len(text)
        self.socket.settimeout(.3)
        while time.monotonic() < deadline and got != text:
            self.speak(self.PUSH | self.ACK, text, sequence)
            try: got += self.socket.recv(64)
            except TimeoutError: pass
            except OSError: return False
        return got == text

    def from_here(self, seconds=5):
        text, deadline = os.urandom(8), time.monotonic() + seconds
        try: self.socket.sendall(text)
        except OSError: return False
        while time.monotonic() < deadline and not self.heard.endswith(text): time.sleep(.02)
        return self.heard.endswith(text)

    def close(self):
        self.laboratory.call = None
        with contextlib.suppress(OSError):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('hh', 1, 0))  # no FIN that nobody answers
            self.socket.close()


class Guard:
    """The guard of the service in a process of its own, as SYSTEM."""
    task = 'OpenConnect-CI-Guard-78196d3a'

    def __init__(self, run, program):
        self.run = run
        place = program.with_name('port.txt')
        place.unlink(missing_ok=True)
        powershell(run, "$run=New-ScheduledTaskAction -Execute '" + native(program) + "' -Argument '" + native(place) + "';"
                   "Register-ScheduledTask -TaskName '" + self.task + "' -Action $run -User SYSTEM -RunLevel Highest -Force | Out-Null;"
                   "Start-ScheduledTask -TaskName '" + self.task + "'")
        deadline = time.monotonic() + 30
        while not place.exists():
            assert time.monotonic() < deadline, 'The guard of the test did not start: ' + powershell(
                run, "Get-ScheduledTaskInfo -TaskName '" + self.task + "' | Format-List | Out-String")
            time.sleep(.05)
        port, self.pid = map(int, place.read_text().split())
        self.socket = socket.create_connection(('127.0.0.1', port), timeout=30)
        self.lines = self.socket.makefile('rb')

    def __call__(self, what, error=False, **more):
        self.socket.sendall(json.dumps({'do': what, **more}).encode() + b'\n')
        line = self.lines.readline()
        assert line, 'The guard of the test is gone'
        reply = json.loads(line)
        if error: assert not reply['ok'], what + ' was not refused: ' + json.dumps(reply)
        else: assert reply['ok'], what + ' ' + json.dumps(more) + ': ' + json.dumps(reply)
        return reply

    def close(self):
        """Ends like a service that is stopped."""
        self.lines.close()
        self.socket.close()
        self.wait()

    def kill(self):
        """Ends like a service that crashed."""
        self.run('taskkill.exe', '/F', '/PID', str(self.pid))
        self.close()

    def wait(self):
        deadline = time.monotonic() + 15
        while str(self.pid) in subprocess.run(['tasklist.exe', '/NH', '/FI', 'PID eq ' + str(self.pid)], capture_output=True, text=True,
                                              errors='replace', timeout=20).stdout:
            assert time.monotonic() < deadline, 'The guard of the test did not end'
            time.sleep(.1)

    @classmethod
    def forget(cls, run):
        with contextlib.suppress(AssertionError): powershell(run, "Unregister-ScheduledTask -TaskName '" + cls.task + "' -Confirm:$false")


class Steady:
    """A connection to the internet that is made once and used again and again."""
    def __init__(self):
        self.connection = http.client.HTTPSConnection('1.1.1.1', timeout=3, context=ssl.create_default_context())
        self.connection.connect()
        self.first = self.connection.sock
        assert self.works(), 'A new connection does not work'

    def works(self):
        try:
            assert self.connection.sock is self.first, 'The connection was made again'
            self.connection.request('GET', '/cdn-cgi/trace', headers={'Connection': 'keep-alive'})
            reply = self.connection.getresponse()
            reply.read()
            return reply.status == 200 and self.connection.sock is self.first
        except (OSError, http.client.HTTPException):
            return False

    def close(self): self.connection.close()


class Scenario:
    def __init__(self, root, runtime, data, run, external, udp, report):
        self.root, self.runtime, self.data, self.run, self.external, self.udp, self.report = root, runtime, data, run, external, udp, report
        self.guard = self.laboratory = None
        self.problems = []
        self.luid, self.address = uplink()
        self.folder = root / 'build/office-guard'

    def prepare(self):
        # A copy: the installer has to replace the installed libraries later on.
        shutil.rmtree(self.folder, ignore_errors=True)
        self.folder.mkdir(parents=True)
        for library in self.runtime.parent.glob('*.dll'): shutil.copy2(library, self.folder)
        self.program = self.folder / 'windows-guard-live.exe'
        shutil.copy2(self.root / 'build/bin' / self.program.name, self.program)
        self.run(self.runtime, '--stop-service')
        self.laboratory = Laboratory(self.run, self.folder / 'wintun.dll')
        assert self.address.rsplit('.', 2)[0] != '10.20', 'The runner is in the network of the laboratory'

    def start(self): self.guard = Guard(self.run, self.program)

    # The exceptions of the two connections.
    def link(self, **change):
        return {'id': str(self.laboratory.luid), 'networks': [OFFICE['range'], OFFICE['range6']], 'subnets': ['10.20.30.0/24'], 'lasting': True, **change}

    def uplink(self, **change):
        return {'id': str(self.luid), 'networks': [self.address], 'subnets': [], 'lasting': True, **change}

    def expect(self, name, wanted, internet, within=0):
        """What passes in the laboratory now, and whether the internet is there.
        A wrong answer does not end the test: the others tell more about it."""
        wanted, began = wanted & self.everything, time.monotonic()
        while True:
            got = self.laboratory.passes()
            reached = self.external() or self.external('8.8.8.8')
            right = got == wanted and reached == internet
            if right or time.monotonic() - began > within: break
        print('office guard: %s %-40s internet=%s laboratory=%s%s%s' % (
            '  ' if right else '!!', name, reached, ' '.join(sorted(got)) or '-',
            ''.join(' MISSING:' + kind for kind in sorted(wanted - got)), ''.join(' TOO MUCH:' + kind for kind in sorted(got - wanted))), flush=True)
        if not right: self.problems.append(name)

    def windows_state(self):
        """Everything that Windows itself lists, as text."""
        file = self.folder / 'wfp.xml'
        self.run('netsh.exe', 'wfp', 'show', 'state', 'file=' + native(file), timeout=90)
        raw = file.read_bytes()
        return raw.decode('utf-16' if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8', errors='replace')

    def windows_list(self):
        """Names of everything of ours."""
        return sorted(set(re.findall(r'<name>(OpenConnect[^<]*)</name>', self.windows_state())))

    def dhcp_permits(self):
        """The permits for the DHCP client by their keys, with the name of that
        program: it holds the number of the volume."""
        items = [item for item in self.windows_state().split('<filterKey>')[1:] if '<name>OpenConnect system DHCP bootstrap</name>' in item]
        programs = [re.search(r'FWPM_CONDITION_ALE_APP_ID.*?<data>([0-9a-f]+)</data>', item, re.S) for item in items]
        return {item.split('<')[0]: bytes.fromhex(program[1]).decode('utf-16-le') if program else '?' for item, program in zip(items, programs)}

    def run_all(self):
        self.prepare()
        self.open_network()
        for step in (self.only_the_named_one, self.withdrawn, self.running_connections, self.other_kinds, self.check_servers, self.fuse, self.service_killed,
                     self.service_back, self.product_service, self.recovery, self.removal):
            began = time.monotonic()
            try:
                step()
            except (AssertionError, OSError, subprocess.SubprocessError):
                traceback.print_exc()
                self.problems.append(step.__name__)
            print('office guard: step %s took %.1f s' % (step.__name__, time.monotonic() - began), flush=True)
        assert not self.problems, 'Exceptions for an office: ' + ', '.join(self.problems)
        self.report['office_exceptions'] = 'passed'

    def open_network(self):
        self.everything = SENT | RECEIVED
        got = self.laboratory.passes(3)
        assert {'out', 'in', 'out6', 'in6'} <= got, 'The laboratory does not work: ' + str(sorted(got))
        self.report['office_laboratory_without'] = sorted(self.everything - got)
        self.everything = got
        assert self.external(), 'The internet is away before the test'
        self.udp_works = self.udp()

    def only_the_named_one(self):
        self.start()
        self.report['office_block_ms'] = self.guard('block', gateway=GATEWAY)['ms']
        self.guard('verify')
        self.expect('no exception', set(), False)
        self.report['office_access_ms'] = self.guard('access', links=[self.link()])['ms']
        self.guard('verify')
        self.expect('the range of the laboratory', SENT | RECEIVED, False)
        self.guard('access', links=[self.link(networks=[OFFICE['address'], OFFICE['address6']])])
        self.expect('its exact addresses', SENT | RECEIVED, False)
        self.guard('access', links=[self.link(networks=['10.30.0.0/16', '2001:db8:30::/64'], subnets=['10.30.0.0/24'])])
        self.expect('another address', (SENT | RECEIVED) - OWN, False)
        self.guard('access', links=[self.uplink()])
        self.expect('the connection of the runner', set(), True)
        assert self.udp() == self.udp_works, 'UDP is closed'
        self.guard('access', links=[self.uplink(id=str(self.laboratory.luid))])
        self.expect('its address on another adapter', (SENT | RECEIVED) - OWN, False)
        self.guard('access', links=[self.uplink(networks=['198.51.100.0/24'])])
        self.expect('another address of the runner', set(), False)
        self.guard('access', links=[self.uplink(networks=['0.0.0.0/0'])], error=True)
        self.expect('after an exception that is refused', set(), False)
        self.report['office_exception_only_for_its_adapter_and_address'] = 'passed'

    def withdrawn(self):
        self.guard('access', links=[self.uplink()])
        steady = Steady()
        for links, works in (([self.uplink(), self.link()], True), ([self.uplink()], True), ([], False)):
            self.guard('access', links=links)
            assert steady.works() == works, 'The running connection ' + ('was cut' if works else 'goes on')
        steady.close()
        self.report['office_exception_withdrawn_stops_a_running_connection'] = 'passed'

    # Windows looks at a running connection again with its next packet after any
    # change of the filters, and that packet may come from either side. What our
    # permits ask for has to be known then, too.
    def running_connections(self):
        def by_the_service(): self.guard('session-over')  # loads its permits again
        server = 'https://' + OFFICE['router'] + ':' + str(CALLS)
        for kind, links, gateway, directions, renew in (
                ('in the office', [self.link()], GATEWAY, ('outgoing', 'incoming'), by_the_service),
                ('to the VPN server', [], server, ('outgoing',), by_the_service),
                ('through the VPN', [], GATEWAY, ('outgoing', 'incoming'), lambda: self.guard('tunnel', name=self.laboratory.name,
                                                                                             ipv4=OFFICE['address'], ipv6=OFFICE['address6']))):
            self.guard('access', links=links)
            self.guard('block', gateway=gateway)
            renew()
            for direction in directions:
                for first in ('the far side', 'this side'):
                    name = kind + ', ' + direction + ', ' + first + ' speaks first'
                    try:
                        call = Call(self.laboratory, direction == 'incoming', self.guard if gateway == server else None)
                    except OSError as error:
                        self.laboratory.call = None
                        print('office guard: !! no connection: ' + name + ': ' + str(error), flush=True)
                        self.problems.append(name)
                        continue
                    says = [call.from_there, call.from_here][::1 if first == 'the far side' else -1]
                    heard = {'before': [say() for say in says]}
                    for what, change in (('something else opened', lambda: self.guard('access', links=links + [self.uplink()])),
                                         ('and closed', lambda: self.guard('access', links=links)), ('the same rules renewed', renew)):
                        change()
                        heard[what] = [say() for say in says]
                    right = all(all(both) for both in heard.values()) and not call.broken
                    print('office guard: %s running connection %-55s %s%s' % (
                        '  ' if right else '!!', name, 'goes on' if right else heard, ' BROKEN' if call.broken else ''), flush=True)
                    if not right: self.problems.append('running connection ' + name)
                    call.close()
        self.guard('session-over')
        self.guard('access')
        self.guard('block', gateway=GATEWAY)
        self.report['running_connections_while_filters_change'] = 'they go on'

    def other_kinds(self):
        six = {name for name in SENT | RECEIVED if name.endswith('6')}
        self.guard('access', links=[self.link(networks=[OFFICE['range6']], subnets=[])])
        self.expect('an office with IPv6 only', six, False)
        beside = {'id': str(self.laboratory.luid), 'addresses': [OFFICE['address'] + '/24', OFFICE['address6'] + '/64']}
        self.guard('access', links=[self.uplink()], neighbours=[beside])
        self.expect('a neighbour of the office', (SENT | RECEIVED) - {'far-in'}, True)
        self.guard('access', links=[self.uplink()], neighbours=[{**beside, 'tunnel': True}])
        self.expect('somebody else\'s VPN in the office', SENT | RECEIVED, True)
        self.guard('access', links=[], neighbours=[beside])
        self.expect('a neighbour without an office', set(), False)

    def check_servers(self):
        self.guard('access', checks=['1.0.0.1'])
        self.guard('reach', address='1.0.0.1')
        self.guard('reach', address='1.1.1.1', error=True)
        assert not self.external('1.0.0.1'), 'Another program reaches the check server'
        assert self.guard('verify')['filters']['officeFilterCount'] == 0
        self.report['office_check_servers'] = 'for the service alone'

    # Right after OFF, without an address, and with the exceptions of before.
    def fuse(self):
        # Looked up while nothing is blocked, needed when everything is.
        self.guard('off')
        self.guard('remember', gateway=NAMED_GATEWAY)
        reply = self.guard('block', gateway=NAMED_GATEWAY)
        assert reply['pinned'] and not reply['notice'], reply
        self.guard('reach', address='1.1.1.1')
        self.expect('closed for a gateway with a name', set(), False)
        self.guard('access', links=[self.uplink()])
        for gateway, notice in ((GATEWAY, ''), ('https://vpn.example.invalid', 'gateway-unresolved')):
            self.guard('off')
            assert self.external(), 'OFF did not open the network'
            assert self.guard('verify')['filters']['ownedFilterCount'] == 0
            reply = self.guard('block', gateway=gateway)
            assert reply['armed'] and reply['requested'] and reply['notice'] == notice, reply
            self.expect('closed with ' + gateway, set(), True)
        self.guard('access')
        self.expect('the fuse without an exception', set(), False)

    def service_killed(self):
        both = [self.uplink(), self.link()]
        self.guard('access', links=both)
        self.expect('before the service dies', SENT | RECEIVED, True)
        self.steady = Steady()
        self.dhcp = self.dhcp_permits()
        print('office guard: DHCP client:', self.dhcp, flush=True)
        assert len(self.dhcp) == 4 and all('\\device\\' in name and 'svchost.exe' in name for name in self.dhcp.values()), self.dhcp
        self.guard.kill()
        # Everything that names the own address there. Broadcasts and the like
        # would be open in every network, so they end with the service.
        self.expect('the service is dead', OWN, True, within=5)
        assert self.steady.works(), 'The running connection was cut'
        self.laboratory.move(HOTEL)
        self.expect('and the laptop is elsewhere', set(), True)
        self.laboratory.move(OFFICE)
        self.expect('and back', OWN, True)
        self.report['office_exception_survives_the_service'] = 'its own address only; another network stays closed'

    def service_back(self):
        links = [self.uplink(), self.link()]
        self.start()
        first = self.guard('start', links=links)
        assert first['filters']['officeLastingCount'] == 6, first
        self.guard('verify')
        self.expect('the service is back', SENT | RECEIVED, True)
        assert self.steady.works(), 'The start of the service cut the running connection'
        assert self.dhcp_permits() == self.dhcp, 'The start of the service exchanged the permits for the DHCP client'
        self.guard.kill()
        self.start()
        self.guard('start', links=[self.link()])
        assert not self.steady.works(), 'An exception of the last run was left behind'
        self.steady.close()
        self.expect('it knows only one of them', SENT | RECEIVED, False)
        # Opened by hand: that ends with the service.
        self.guard('access', links=[self.uplink(lasting=False), self.link(lasting=False)])
        self.expect('opened by hand', SENT | RECEIVED, True)
        self.guard.kill()
        self.expect('opened by hand, the service is dead', set(), False, within=5)

    def product_service(self):
        """The installed service finds what a run before has left."""
        self.start()
        self.guard('start', links=[self.uplink(), self.link()])
        self.guard.kill()
        assert self.external() and any('office' in name for name in self.windows_list()), 'The exceptions of the test are not loaded'
        self.run(self.runtime, '--install-service')
        self.run(self.runtime, '--service-ready')
        self.expect('the installed service', set(), False)
        self.run(self.runtime, '--stop-service')
        self.expect('the installed service is stopped', set(), False)
        self.report['office_leftovers_of_a_run_before'] = 'removed by the next one'

    def recovery(self):
        note, state = self.data / 'office-suspended', self.data / 'office-state.json'
        self.run(self.runtime, '--recover-killswitch', timeout=45)
        assert self.external() and not note.exists(), 'A computer without an office was given a note'
        # Exceptions, a block and the mode: everything is open afterwards.
        self.start()
        self.guard('block', gateway=GATEWAY)
        self.guard('access', links=[self.link()])
        self.guard.kill()
        state.write_text('{}')
        self.run(self.runtime, '--recover-killswitch', timeout=45)
        self.expect('after the recovery', SENT | RECEIVED, True)
        text = note.read_bytes()
        assert re.fullmatch(rb'[0-9]{10}\n', text) and abs(int(text) - time.time() - 24 * 3600) < 120, text
        access = powershell(self.run, "$a=Get-Acl '" + native(note) + "';$a.Owner;$a.Access | Where-Object {$_.AccessControlType -eq 'Allow'} | ForEach-Object {$_.IdentityReference.Value}")
        assert set(access.split('\n')) - {''} == {'BUILTIN\\Administrators', 'NT AUTHORITY\\SYSTEM'}, access
        assert self.windows_list() == [], 'The recovery left something behind: ' + str(self.windows_list())
        for file in (note, state): file.unlink()
        self.report['office_recovery'] = 'everything open; the mode is held back for a day'

    def removal(self):
        self.start()
        self.guard('block', gateway=GATEWAY)
        self.guard('access', links=[self.uplink()])
        self.guard.kill()
        files = [self.data / name for name in ('office-state.json', 'office-confirmed.json', 'office-journal.jsonl', 'office-journal.1.jsonl')]
        for file in files: file.write_text('{}')
        self.run(self.runtime, '--uninstall-service', timeout=60)
        left = [file.name for file in self.data.glob('office*')]
        assert not left and self.windows_list() == [], 'The removal left something behind: ' + str(left + self.windows_list())
        assert subprocess.run(['sc.exe', 'query', 'OpenConnectKillSwitch'], capture_output=True, timeout=10).returncode == 1060
        self.expect('after the removal', SENT | RECEIVED, True)
        self.report['office_removal'] = 'no filter, no file'

    def close(self):
        """Puts the installed service back, whatever happened."""
        for part in (self.guard, self.laboratory):
            if part:
                with contextlib.suppress(OSError, AssertionError): part.close()
        Guard.forget(self.run)
        self.run(self.runtime, '--install-service')
        self.run(self.runtime, '--service-ready')
