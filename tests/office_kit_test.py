#!/usr/bin/env python3
"""contrib/office-check-server: the script that makes the keys, the trial server, the nginx example, the documents.

Needs no administrator rights and no network: everything answers on the
loopback interface. The keys are made here and thrown away. With an nginx that
has the stream module the example is tried as well.
"""
import base64
import ctypes
import hashlib
import os
import pathlib
import re
import resource
import selectors
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

root = pathlib.Path(__file__).resolve().parents[1]
kit = root / 'contrib/office-check-server'
make_keys = kit / 'make-keys.sh'
# The first bytes of every SubjectPublicKeyInfo of an uncompressed P-256 key.
P256 = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004')


def openssl_programs():
    """One of every kind there is: LibreSSL of macOS, the first in PATH, Homebrew's older one, a given one."""
    found = {}
    for candidate in ('/usr/bin/openssl', shutil.which('openssl'), '/opt/homebrew/opt/openssl@3/bin/openssl',
                      os.environ.get('OCGUI_OPENSSL')):
        if candidate and os.access(candidate, os.X_OK):
            found.setdefault(subprocess.run([candidate, 'version'], capture_output=True, text=True).stdout, candidate)
    return found


def run_make_keys(*arguments, openssl='openssl', shell='/bin/sh', cwd=None):
    return subprocess.run([shell, str(make_keys), *map(str, arguments)], capture_output=True, text=True, timeout=30,
                          cwd=cwd, env={**os.environ, 'OPENSSL': openssl})


def printed_values(output):
    """name -> value, from the lines "office-a.crt  sha256/..."."""
    return dict(re.findall(r'^  office-([a-z0-9-]+)\.crt  (sha256/\S+)$', output, re.M))


def value_of(public_key):
    return 'sha256/' + base64.b64encode(hashlib.sha256(public_key).digest()).decode()


def gnutls_library():
    candidates = [os.environ.get('OCGUI_GNUTLS_LIBRARY'), *sorted(root.glob('build/deps/*/lib/libgnutls.dylib'))]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            try:
                return ctypes.CDLL(str(candidate))
            except OSError:
                pass  # made for another processor than this Python
    return None


def gnutls_value(library, certificate):
    """What the program itself compares with office.json (OfficeCheck.cpp)."""
    class Datum(ctypes.Structure):
        _fields_ = [('data', ctypes.c_char_p), ('size', ctypes.c_uint)]
    handle = ctypes.c_void_p()
    assert library.gnutls_x509_crt_init(ctypes.byref(handle)) == 0
    text = certificate.read_bytes()
    assert library.gnutls_x509_crt_import(handle, ctypes.byref(Datum(text, len(text))), 1) == 0  # GNUTLS_X509_FMT_PEM
    value, size = ctypes.create_string_buffer(64), ctypes.c_size_t(64)
    assert library.gnutls_x509_crt_get_key_id(handle, 1, value, ctypes.byref(size)) == 0  # GNUTLS_KEYID_USE_SHA256
    library.gnutls_x509_crt_deinit(handle)
    return 'sha256/' + base64.b64encode(value.raw[:size.value]).decode()


class KeysTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory(prefix='office kit ')  # a path with a space, as people have them
        self.addCleanup(self.work.cleanup)
        self.directory = pathlib.Path(self.work.name) / 'office-keys'

    def test_keys_certificates_and_printed_values(self):
        library = gnutls_library()
        for version, openssl in openssl_programs().items():
            with self.subTest(openssl=version.strip()):
                directory = self.directory / re.sub(r'\W', '-', version)
                result = run_make_keys(directory, openssl=openssl)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, '')
                self.assertEqual(sorted(entry.name for entry in directory.iterdir()),
                                 ['office-a.crt', 'office-a.key', 'office-b.crt', 'office-b.key'])
                values = printed_values(result.stdout)
                self.assertEqual(sorted(values), ['a', 'b'])
                self.assertNotEqual(values['a'], values['b'])
                # Ready to be pasted into office.json.
                self.assertIn('"keys": ["%s", "%s"]' % (values['a'], values['b']), result.stdout)
                for name, value in values.items():
                    key, certificate = directory / ('office-%s.key' % name), directory / ('office-%s.crt' % name)
                    self.assertEqual(key.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(certificate.stat().st_mode & 0o777, 0o644)

                    def ask(*arguments):
                        return subprocess.run([openssl, *map(str, arguments)], capture_output=True, check=True).stdout
                    public = ask('pkey', '-in', key, '-pubout', '-outform', 'DER')
                    self.assertTrue(public.startswith(P256) and len(public) == 91, public.hex())
                    # The value belongs to the private key, and the certificate shows the same key.
                    self.assertEqual(value, value_of(public))
                    self.assertIn(public, ssl.PEM_cert_to_DER_cert(certificate.read_text()))
                    if library:
                        self.assertEqual(value, gnutls_value(library, certificate))
                    ask('x509', '-in', certificate, '-noout', '-checkend', 10 * 366 * 86400)  # fails if it ends within ten years
                    details = ask('x509', '-in', certificate, '-noout', '-text').decode()
                    self.assertIn('CA:FALSE', details)
                    self.assertIn('ecdsa-with-SHA256', details)
        if not library:
            self.skipTest('no GnuTLS library for this Python: the values were compared with openssl alone')

    def test_works_in_every_shell(self):
        for shell in ('/bin/sh', '/bin/dash', '/bin/bash', '/bin/ksh', '/usr/bin/dash'):
            if os.path.exists(shell):
                with self.subTest(shell=shell):
                    result = run_make_keys(self.directory / shell.replace('/', '-'), shell=shell)
                    self.assertEqual((result.returncode, len(printed_values(result.stdout)), result.stderr), (0, 2, ''))

    def test_default_directory(self):
        self.directory.mkdir()
        self.assertEqual(run_make_keys(cwd=self.directory).returncode, 0)
        self.assertEqual([entry.name for entry in self.directory.iterdir()], ['office-keys'])
        self.assertEqual((self.directory / 'office-keys').stat().st_mode & 0o777, 0o700)

    def test_nothing_is_overwritten(self):
        self.assertEqual(run_make_keys(self.directory).returncode, 0)
        before = {entry.name: entry.read_bytes() for entry in self.directory.iterdir()}
        again = run_make_keys(self.directory)
        self.assertEqual((again.returncode, again.stdout), (1, ''))
        self.assertIn('office-a.key exists already. Nothing was made.', again.stderr)
        # A new key next to the old ones is fine; one name that is taken stops all of them.
        mixed = run_make_keys(self.directory, 'c', 'b')
        self.assertEqual(mixed.returncode, 1)
        self.assertEqual({entry.name: entry.read_bytes() for entry in self.directory.iterdir()}, before)
        added = run_make_keys(self.directory, 'c')
        self.assertEqual((added.returncode, list(printed_values(added.stdout))), (0, ['c']))
        for name, contents in before.items():
            self.assertEqual((self.directory / name).read_bytes(), contents)
        self.assertEqual(len(list(self.directory.iterdir())), 6)

    def test_a_link_in_the_way_is_not_followed(self):
        self.directory.mkdir()
        elsewhere = pathlib.Path(self.work.name) / 'elsewhere'
        (self.directory / 'office-b.key').symlink_to(elsewhere)  # points to nothing
        result = run_make_keys(self.directory)
        self.assertEqual(result.returncode, 1)
        self.assertIn('office-b.key exists already', result.stderr)
        self.assertFalse(elsewhere.exists())
        self.assertEqual(len(list(self.directory.iterdir())), 1)

    def test_wrong_names_are_refused(self):
        for name in ('', '../a', 'A', 'a b', 'a.b', '-n\n', '*'):
            with self.subTest(name=name):
                result = run_make_keys(self.directory, name)
                self.assertEqual(result.returncode, 1)
                self.assertIn('A key name is made of', result.stderr)
        self.assertFalse(self.directory.exists())

    def test_a_failure_half_way_leaves_nothing_behind(self):
        real = shutil.which('openssl')
        counter, wrapper = pathlib.Path(self.work.name) / 'calls', pathlib.Path(self.work.name) / 'openssl'
        wrapper.write_text('#!/bin/sh\necho x >> "%s"\n[ "$(wc -l < "%s")" -ne "$FAIL_AT" ] || exit 1\nexec "%s" "$@"\n'
                           % (counter, counter, real))
        wrapper.chmod(0o755)
        calls = 0
        for fail_at in range(1, 30, 2):
            counter.write_text('')
            os.environ['FAIL_AT'] = str(fail_at)
            self.addCleanup(os.environ.pop, 'FAIL_AT', None)
            result = run_make_keys(self.directory, openssl=str(wrapper))
            if result.returncode == 0:
                calls = fail_at - 1
                break
            self.assertEqual(result.stdout, '')
            self.assertEqual(list(self.directory.iterdir()), [], 'after a failure of call %d' % fail_at)
        self.assertGreaterEqual(calls, 10, 'the wrapper was not used')

    def test_no_openssl(self):
        result = run_make_keys(self.directory, openssl='no-such-program')
        self.assertEqual((result.returncode, self.directory.exists()), (1, False))
        self.assertIn('was not found', result.stderr)


class Server:
    """check_server.py as a process of its own on free ports of the loopback interface."""

    def __init__(self, keys, *arguments, listen=('127.0.0.1:0',), limit=None, files=None, stdout=subprocess.PIPE, key='a'):
        self.home = tempfile.TemporaryDirectory(prefix='office-kit-server-')
        command = [str(kit / 'check_server.py')]
        if limit:  # the real program with a shorter time limit, so that the tests need not wait
            command = ['-c', 'import sys, check_server; check_server.LIMIT = %r; sys.exit(check_server.main())' % limit]
        for place in listen:
            command += ['--listen', place]
        few_files = (lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (files, files))) if files else None
        self.process = subprocess.Popen(
            [sys.executable, *command, '--cert', str(keys / ('office-%s.crt' % key)), '--key', str(keys / ('office-%s.key' % key)), *arguments],
            stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.PIPE, text=True, cwd=self.home.name, preexec_fn=few_files,
            env={**os.environ, 'PYTHONPATH': str(kit), 'PYTHONDONTWRITEBYTECODE': '1', 'HOME': self.home.name, 'TMPDIR': self.home.name})
        guard = threading.Timer(10, self.process.kill)
        guard.start()
        self.ports, self.value = [], None
        for _ in listen:
            line = self.process.stderr.readline()
            started = re.fullmatch(r'Answering on \S+:(\d+) with the key (\S+)\n', line)
            if not started:
                self.process.kill()
                raise AssertionError('The server did not start: ' + line + self.process.stderr.read())
            self.ports.append(int(started[1]))
            self.value = started[2]
        guard.cancel()

    def stop(self):
        """Ends the server the ordinary way: exit code, printed lines, error output, files it left."""
        self.process.terminate()
        output, errors = self.process.communicate(timeout=10)
        left = os.listdir(self.home.name)
        self.home.cleanup()
        return self.process.returncode, (output or '').splitlines(), errors, left


def visit(port, host='127.0.0.1', version=None):
    """An ordinary visit: everything the server says, its certificate, the TLS version."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    if version:
        context.minimum_version = context.maximum_version = version
    with socket.create_connection((host, port), timeout=4) as plain, context.wrap_socket(plain) as tls:
        said = b''
        while True:
            more = tls.recv(64)
            if not more:
                return said, tls.getpeercert(True), tls.version()
            said += more


def threads(pid):
    if os.path.isdir('/proc/%d/task' % pid):
        return len(os.listdir('/proc/%d/task' % pid))
    return len(subprocess.run(['/bin/ps', '-M', str(pid)], capture_output=True, text=True, check=True).stdout.splitlines()) - 1


def handshake_only(port):
    """A plain socket to a server that has finished the TLS handshake with it and waits for nothing more."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing)
    plain = socket.create_connection(('127.0.0.1', port), timeout=4)
    while True:
        try:
            tls.do_handshake()
            plain.sendall(outgoing.read())
            return plain
        except ssl.SSLWantReadError:
            plain.sendall(outgoing.read())
            incoming.write(plain.recv(16384))


def until_closed(connection, limit=6):
    """Seconds until the other side closes; what it says before that is thrown away."""
    start = time.monotonic()
    connection.settimeout(limit)
    try:
        while connection.recv(4096):
            pass
    except socket.timeout:
        raise AssertionError('The server did not close the connection within %d s' % limit)
    except OSError:
        pass  # a reset is an end as well
    return time.monotonic() - start


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.TemporaryDirectory(prefix='office-kit-keys-')
        cls.addClassCleanup(cls.work.cleanup)
        cls.keys = pathlib.Path(cls.work.name)
        made = run_make_keys(cls.keys)
        assert made.returncode == 0, made.stderr
        cls.values = printed_values(made.stdout)

    def start(self, *arguments, **settings):
        server = Server(self.keys, *arguments, **settings)
        self.addCleanup(server.home.cleanup)
        self.addCleanup(server.process.stderr.close)
        self.addCleanup(server.process.wait)
        self.addCleanup(server.process.kill)
        return server

    def assertQuietEnd(self, server, visits, address=r'127\.0\.0\.1'):
        """The server lived through the test: it stops when asked, and all it printed is time and address."""
        self.assertIsNone(server.process.poll(), 'the server ended by itself')
        code, lines, errors, left = server.stop()
        self.assertEqual((code, errors, left), (0, '', []))
        self.assertEqual(len(lines), visits, lines)
        for line in lines:
            self.assertRegex(line, r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d (%s)$' % address)

    def test_says_the_address_and_shows_its_key(self):
        versions = [ssl.TLSVersion.TLSv1_2] + ([ssl.TLSVersion.TLSv1_3] if ssl.HAS_TLSv1_3 else [])
        for key in 'ab':
            with self.subTest(key=key):
                server = self.start(key=key)
                self.assertEqual(server.value, self.values[key])  # what it prints at the start is what make-keys.sh printed
                certificate = ssl.PEM_cert_to_DER_cert((self.keys / ('office-%s.crt' % key)).read_text())
                for version in versions:
                    said, shown, used = visit(server.ports[0], version=version)
                    self.assertEqual((said, used), (b'127.0.0.1\n', version.name.replace('_', '.')))
                    self.assertEqual(shown, certificate)
                self.assertQuietEnd(server, visits=len(versions))

    def test_ipv6_and_two_places_at_once(self):
        if not has_ipv6():
            self.skipTest('this computer has no IPv6 loopback address')
        server = self.start(listen=('127.0.0.1:0', '[::1]:0'))
        self.assertEqual(visit(server.ports[1], '::1')[0], b'::1\n')
        self.assertEqual(visit(server.ports[0])[0], b'127.0.0.1\n')
        self.assertQuietEnd(server, visits=2, address=r'127\.0\.0\.1|::1')

    def test_allowed_and_refused_ranges(self):
        for arguments, answered in (
                (('--allow', '127.0.0.0/8'), True),
                (('--allow', '10.20.0.0/16', '--allow', '127.0.0.1/32'), True),
                (('--allow', '10.20.0.0/16'), False),
                (('--allow', '::/0'), False),
                (('--deny', '10.20.200.0/22'), True),
                (('--deny', '127.0.0.0/8'), False),
                (('--deny', '10.20.200.0/22', '--deny', '127.0.0.1/32'), False),
                (('--deny', '127.0.0.1/32', '--allow', '127.0.0.0/8'), False),   # a refusal is stronger, whatever the order
                (('--allow', '127.0.0.1/32', '--deny', '127.0.0.0/8'), False)):
            with self.subTest(arguments=arguments):
                server = self.start(*arguments)
                if answered:
                    self.assertEqual(visit(server.ports[0])[0], b'127.0.0.1\n')
                else:
                    with self.assertRaises(OSError):
                        visit(server.ports[0])
                    with socket.create_connection(('127.0.0.1', server.ports[0])) as plain:
                        plain.settimeout(2)
                        self.assertEqual(plain.recv(100), b'')  # not a byte, not even of TLS
                self.assertQuietEnd(server, visits=int(answered))

    def test_a_visitor_that_says_nothing_or_too_slowly(self):
        server = self.start(limit=1)
        silent = socket.create_connection(('127.0.0.1', server.ports[0]))
        slow = socket.create_connection(('127.0.0.1', server.ports[0]))
        self.addCleanup(silent.close)
        self.addCleanup(slow.close)
        dripping = threading.Event()

        def drip():
            # A TLS record of 512 bytes is announced and comes byte by byte.
            try:
                for byte in b'\x16\x03\x01\x02\x00\x01\x00\x01\xfc' + bytes(500):
                    slow.send(bytes([byte]))
                    if dripping.wait(0.1):
                        break
            except OSError:
                pass
        thread = threading.Thread(target=drip)
        thread.start()
        self.assertEqual(visit(server.ports[0])[0], b'127.0.0.1\n')  # meanwhile others are served
        self.assertLess(until_closed(silent), 2)
        self.assertLess(until_closed(slow), 2)  # every byte is not a new second
        dripping.set()
        thread.join()
        self.assertEqual(visit(server.ports[0])[0], b'127.0.0.1\n')
        self.assertQuietEnd(server, visits=2)

    def test_a_visitor_that_does_not_leave(self):
        server = self.start(limit=1)
        visitors = [handshake_only(server.ports[0]) for _ in range(3)]
        for visitor in visitors:
            self.addCleanup(visitor.close)
        self.assertEqual(visit(server.ports[0])[0], b'127.0.0.1\n')
        try:
            visitors[1].sendall(bytes(2_000_000))  # talks instead of listening
        except OSError:
            pass
        for visitor in visitors:
            self.assertLess(until_closed(visitor), 2)
        self.assertEqual(visit(server.ports[0])[0], b'127.0.0.1\n')
        self.assertQuietEnd(server, visits=5)

    def test_garbage(self):
        server = self.start()
        port = server.ports[0]
        for rubbish in (b'', b'\n', b'GET / HTTP/1.1\r\nHost: office\r\n\r\n', b'\x16\x03\x01', bytes(3000), os.urandom(5000),
                        b'\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00', b'\x15\x03\x01\x00\x02\x02\x28'):
            for reset in (False, True):
                with socket.create_connection(('127.0.0.1', port)) as plain:
                    if reset:
                        plain.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                    try:
                        plain.sendall(rubbish)
                    except OSError:
                        pass  # closed already
        for _ in range(3):
            self.assertEqual(visit(port)[0], b'127.0.0.1\n')
        self.assertQuietEnd(server, visits=3)

    def test_a_thousand_connections_at_once(self):
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < 1200:
            wanted = 1200 if hard == resource.RLIM_INFINITY else min(1200, hard)
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        both = has_ipv6()
        server = self.start(listen=('127.0.0.1:0', '[::1]:0') if both else ('127.0.0.1:0',), limit=1.5)
        crowd = []
        with selectors.DefaultSelector() as closed:
            for _ in range(1000):
                connection = socket.create_connection(('127.0.0.1', server.ports[0]), timeout=5)
                self.addCleanup(connection.close)
                crowd.append(connection)
                closed.register(connection, selectors.EVENT_READ)
            # One visitor gets sixteen places, all others are turned away at once.
            deadline = time.monotonic() + 1
            while len(closed.get_map()) > 16 and time.monotonic() < deadline:
                for key, _ in closed.select(0.1):
                    closed.unregister(key.fileobj)
            self.assertLessEqual(len(closed.get_map()), 16)
            if both:
                started = time.monotonic()
                self.assertEqual(visit(server.ports[1], '::1')[0], b'::1\n')
                self.assertLess(time.monotonic() - started, 1)
        for connection in crowd:
            self.assertLess(until_closed(connection), 3)
        self.assertEqual(visit(server.ports[0])[0], b'127.0.0.1\n')
        self.assertQuietEnd(server, visits=1 + both, address=r'127\.0\.0\.1|::1')

    def test_no_file_descriptors_left(self):
        server = self.start(limit=1, files=12)
        crowd = [socket.create_connection(('127.0.0.1', server.ports[0])) for _ in range(50)]
        for connection in crowd:
            self.addCleanup(connection.close)
        time.sleep(0.3)  # long enough for the server to run out of them
        deadline = time.monotonic() + 6
        while True:
            try:
                self.assertEqual(visit(server.ports[0])[0], b'127.0.0.1\n')
                break
            except OSError:
                self.assertLess(time.monotonic(), deadline, 'the server did not recover')
                time.sleep(0.1)
        self.assertGreater(threads(server.process.pid), 100)  # and none of its workers gave up
        self.assertQuietEnd(server, visits=1)

    def test_a_stuck_log_does_not_stop_the_checks(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        os.set_blocking(writer, False)
        try:
            while True:
                os.write(writer, bytes(4096))
        except BlockingIOError:
            pass
        os.set_blocking(writer, True)
        server = self.start(stdout=writer)
        os.close(writer)
        for _ in range(20):
            self.assertEqual(visit(server.ports[0])[0], b'127.0.0.1\n')

    def test_mistakes_on_the_command_line(self):
        def start(*arguments):
            result = subprocess.run([sys.executable, str(kit / 'check_server.py'), *map(str, arguments)],
                                    capture_output=True, text=True, timeout=10)
            self.assertNotIn('Traceback', result.stderr)
            return result.returncode, result.stderr.strip().splitlines()[-1]
        certificate, key = self.keys / 'office-a.crt', self.keys / 'office-a.key'
        taken = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(taken.close)
        for arguments, code, text in (
                (('--cert', self.keys / 'nothing', '--key', key), 1, 'nothing'),
                (('--cert', certificate, '--key', self.keys / 'office-b.key'), 1, 'do not belong together'),
                (('--cert', key, '--key', key), 1, 'do not belong together'),
                (('--cert', certificate, '--key', key, '--listen', '127.0.0.1:%d' % taken.getsockname()[1]), 1, 'in use'),
                (('--cert', certificate, '--key', key, '--listen', '8443'), 2, 'is not an address and a port'),
                (('--cert', certificate, '--key', key, '--listen', '::1:8443'), 2, 'is not an address and a port'),
                (('--cert', certificate, '--key', key, '--listen', 'office.example.com:8443'), 2, 'is not an address and a port'),
                (('--cert', certificate, '--key', key, '--listen', '127.0.0.1:99999'), 2, 'is not an address and a port'),
                (('--cert', certificate, '--key', key, '--deny', '10.20.30.40/16'), 2, 'is not an address range'),
                (('--cert', certificate, '--key', key, '--allow', 'office'), 2, 'is not an address range'),
                (('--cert', certificate), 2, '--key')):
            with self.subTest(arguments=arguments[-2:]):
                result = start(*arguments)
                self.assertEqual(result[0], code)
                self.assertIn(text, result[1])


def has_ipv6():
    try:
        socket.create_server(('::1', 0), family=socket.AF_INET6).close()
        return True
    except OSError:
        return False


def nginx_with_stream():
    """The program and the line that loads its stream module, or None."""
    program = shutil.which('nginx') or ('/usr/sbin/nginx' if os.path.exists('/usr/sbin/nginx') else None)
    if not program:
        return None
    built = subprocess.run([program, '-V'], capture_output=True, text=True).stderr
    if '--with-stream=dynamic' not in built:
        return (program, '') if '--with-stream' in built else None
    folder = re.search(r'--modules-path=(\S+)', built)
    module = pathlib.Path(folder[1] if folder else '/usr/lib/nginx/modules') / 'ngx_stream_module.so'
    return (program, 'load_module %s;' % module) if module.exists() else None


class NginxExampleTest(unittest.TestCase):
    example = (kit / 'nginx-stream.conf').read_text(encoding='utf-8')

    def test_the_example_says_what_the_readme_promises(self):
        directives = [line.split('#')[0].strip() for line in self.example.splitlines()]
        directives = [line for line in directives if line]
        for line in directives:
            self.assertRegex(line, r'[;{}]$')
        self.assertEqual(self.example.count('{'), self.example.count('}'))
        self.assertIn('return "$remote_addr\\n";', directives)
        self.assertIn('ssl_protocols TLSv1.2 TLSv1.3;', directives)
        self.assertIn('listen 8443 ssl;', directives)
        self.assertIn('error_log /var/log/nginx/error.log crit;', directives)
        rules = [line.split()[0:2] for line in directives if re.match(r'(allow|deny) ', line)]
        self.assertEqual(rules[-1], ['deny', 'all;'])
        # The first line that fits decides: the refused parts have to come before the wide range.
        kinds = [kind for kind, _ in rules]
        self.assertEqual(kinds, sorted(kinds[:-1], reverse=True) + ['deny'])

    def test_the_example_in_a_real_nginx(self):
        nginx = nginx_with_stream()
        if not nginx:
            self.skipTest('no nginx with the stream module on this computer')
        with tempfile.TemporaryDirectory(prefix='office-kit-nginx-') as folder:
            work = pathlib.Path(folder)
            made = run_make_keys(work / 'keys')
            self.assertEqual(made.returncode, 0, made.stderr)
            with socket.create_server(('127.0.0.1', 0)) as free:
                port = free.getsockname()[1]
            for allowed in (True, False):
                with self.subTest(allowed=allowed):
                    example = self.example.replace('/etc/nginx/office-check', str(work / 'keys')).replace('/var/log/nginx', str(work))
                    example = example.replace('listen 8443', 'listen 127.0.0.1:%d' % port)
                    if allowed:
                        example = re.sub(r'allow +\S+;', 'allow 127.0.0.0/8;', example)
                    (work / 'example.conf').write_text(example)
                    (work / 'nginx.conf').write_text(nginx[1] + '\ndaemon off;\nmaster_process off;\npid %s/pid;\nerror_log stderr;\nevents {}\ninclude %s/example.conf;\n' % (work, work))
                    server = subprocess.Popen([nginx[0], '-p', folder, '-c', str(work / 'nginx.conf')], stderr=subprocess.PIPE, text=True)
                    try:
                        for _ in range(50):
                            try:
                                socket.create_connection(('127.0.0.1', port), timeout=1).close()
                                break
                            except OSError:
                                self.assertIsNone(server.poll(), 'nginx refused the example')
                                time.sleep(0.1)
                        if allowed:
                            said, shown, _ = visit(port)
                            self.assertEqual(said, b'127.0.0.1\n')
                            self.assertEqual(shown, ssl.PEM_cert_to_DER_cert((work / 'keys/office-a.crt').read_text()))
                        else:
                            with self.assertRaises(OSError):
                                visit(port)
                    finally:
                        server.terminate()
                        _, errors = server.communicate(timeout=10)
                        print(errors, file=sys.stderr)
                    # Whoever is refused comes again and again: not a line about it.
                    self.assertEqual((work / 'error.log').read_text(), '')


class DocumentsTest(unittest.TestCase):
    """docs/office-mode.md and the README of the server: Russian first, English below."""

    def test_links_lead_somewhere(self):
        def anchors(path):
            headings = re.findall(r'^#+ (.+)$', re.sub(r'^```.*?^```$', '', path.read_text(encoding='utf-8'), flags=re.M | re.S), re.M)
            return {re.sub(r'[^\w -]', '', heading.lower()).replace(' ', '-') for heading in headings}
        for name in ('docs/office-mode.md', 'contrib/office-check-server/README.md', 'README.md', 'README.ru.md',
                     'docs/windows.ru.md', 'docs/windows.md', 'docs/macos-killswitch.md', 'docs/macos-killswitch.ru.md',
                     'docs/killswitch-operation.ru.md', 'docs/local-network.md',
                     'docs/windows-architecture.md'):
            path = root / name
            for target in re.findall(r'\]\(([^)\s]+)\)', path.read_text(encoding='utf-8')):
                if ':' in target:
                    continue
                with self.subTest(document=name, link=target):
                    file, _, anchor = target.partition('#')
                    linked = path.parent / file if file else path
                    self.assertTrue(linked.exists())
                    if anchor:
                        self.assertIn(anchor, anchors(linked))

    def test_a_record_is_looked_for_outside_with_its_type(self):
        # "dig NAME" asks for an address: a TXT record the whole internet can
        # read would pass this test of the administrator.
        for language in (root / 'docs/office-mode.md').read_text(encoding='utf-8').split('\n---\n'):
            questions = re.findall(r'`(dig [^`]+|nslookup [^`]+)`', language)
            self.assertTrue(any('TXT' in question for question in questions))
            for question in questions:
                with self.subTest(question):
                    self.assertRegex(question, r'\b(A|TXT)\b')

    def test_every_field_and_command_is_explained_in_both_languages(self):
        source = (root / 'src/OfficePolicy.cpp').read_text(encoding='utf-8')
        known = re.search(r'QStringList known\{(.*?)\};', source, re.S)[1]
        words = re.findall(r'QStringLiteral\("(\w+)"\)', known)
        self.assertGreater(len(words), 8)
        words += re.findall(r'"(--office-[a-z-]+)"', (root / 'src/OfficeTool.cpp').read_text(encoding='utf-8'))
        document = (root / 'docs/office-mode.md').read_text(encoding='utf-8')
        russian, english = document.split('\n---\n')
        for language in (russian, english):
            rows = re.findall(r'^\| `(--)?([\w-]+)', language, re.M)
            for word in words:
                with self.subTest(word):
                    self.assertIn(word, [''.join(row) for row in rows])


if __name__ == '__main__':
    unittest.main()
