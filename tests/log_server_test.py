#!/usr/bin/env python3
"""contrib/log-server: the server that keeps the logs laptops send through the VPN, the script
that makes its key, the examples for systemd and nginx, the documents.

Needs no administrator rights and no network: every server here listens on the
loopback interface, on a port the system has free at that moment, and is ended
by the test that started it. The key is made here and thrown away. With an
nginx on the computer the example for it is tried as well.
"""
import datetime
import hashlib
import http.client
import inspect
import ipaddress
import itertools
import json
import math
import os
import pathlib
import re
import select
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import zlib

root = pathlib.Path(__file__).resolve().parents[1]
kit = root / 'contrib/log-server'
sys.dont_write_bytecode = True
sys.path.insert(0, str(kit))
import log_server  # noqa: E402

TODAY = datetime.date(2026, 12, 25)
NOON = datetime.datetime(2026, 12, 25, 12, 0, 0, tzinfo=datetime.timezone.utc)
AGREED = re.compile(r'[A-Za-z0-9._@-]{1,64}')  # what the program and the server allow in names of folders
started = []  # every server of this file, to see at the end that none is left
make_key = kit / 'make-key.sh'
# The first bytes of every SubjectPublicKeyInfo of an uncompressed P-256 key.
P256 = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004')


def openssl_programs():
    """One of every kind there is: LibreSSL of macOS, the first in PATH, Homebrew's older one, a given one."""
    found = {}
    for candidate in ('/usr/bin/openssl', shutil.which('openssl'), '/opt/homebrew/opt/openssl@3/bin/openssl', os.environ.get('OCGUI_OPENSSL')):
        if candidate and os.access(candidate, os.X_OK):
            found.setdefault(subprocess.run([candidate, 'version'], capture_output=True, text=True).stdout, candidate)
    return found


def run_make_key(*arguments, openssl='openssl', cwd=None):
    return subprocess.run(['/bin/sh', str(make_key), *map(str, arguments)], capture_output=True, text=True, timeout=120, cwd=cwd,
                          env={**os.environ, 'OPENSSL': openssl})


def an_upload(number=1, **changes):
    """What the program sends; the number makes it another upload."""
    made = {'schema': 1, 'id': '%032x' % number, 'installation': 'a' * 32, 'sent': '2026-12-25T10:00:00+00:00',
            'reason': 'connected', 'program': '1.7.0', 'system': 'macOS 15.2', 'computer': 'anna-macbook', 'user': 'anna',
            'vpn': {'way': 'ikev2', 'gateway': 'vpn.example.com', 'address': '10.20.200.7', 'since': '2026-12-25T09:59:00+00:00'},
            'sessions': [{'gateway': 'vpn.example.com', 'way': 'ikev2', 'lost': 0}],
            'journal': [{'time': '2026-12-25T09:58:00+00:00', 'place': 'outside'}],
            'log': {'from': 4096, 'skipped': 0, 'text': 'first line\nsecond line\n'}}
    made.update(changes)
    return made


def packed(value):
    # As Qt writes it: a character is its bytes in UTF-8, and no \\u in front of a number.
    return zlib.compress(json.dumps(value, ensure_ascii=False).encode('utf-8'))


def read(value):
    return log_server.read_upload(packed(value), 'deflate')


def tree(directory):
    """Every file below the folder, with its size."""
    found = {}
    for folder, _, files in os.walk(directory):
        for name in files:
            path = os.path.join(folder, name)
            found[os.path.relpath(path, directory)] = os.lstat(path).st_size
    return found


class KeyTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix='log server key ')  # a path with a space, as people have them
        self.addCleanup(work.cleanup)
        self.directory = pathlib.Path(work.name)

    def test_key_certificate_and_the_printed_value(self):
        self.assertTrue(openssl_programs())
        for version, openssl in openssl_programs().items():
            with self.subTest(openssl=version.strip()):
                directory = self.directory / re.sub(r'\W', '-', version)
                made = run_make_key(directory, openssl=openssl)
                self.assertEqual((made.returncode, made.stderr), (0, ''))
                self.assertEqual(sorted(entry.name for entry in directory.iterdir()), ['logs.crt', 'logs.key'])
                key, certificate = directory / 'logs.key', directory / 'logs.crt'
                self.assertEqual((stat.S_IMODE(key.stat().st_mode), stat.S_IMODE(certificate.stat().st_mode)), (0o600, 0o644))

                def ask(*arguments):
                    return subprocess.run([openssl, *map(str, arguments)], capture_output=True, check=True).stdout
                public = ask('pkey', '-in', key, '-pubout', '-outform', 'DER')
                self.assertTrue(public.startswith(P256) and len(public) == 91, public.hex())
                # The value belongs to the private key, the certificate shows the same key, and the server prints the same.
                value = hashlib.sha256(public).hexdigest()
                self.assertTrue(made.stdout.endswith('\nFor office.json:\n  "keys": ["%s"]\n' % value), made.stdout)
                self.assertIn(public, ssl.PEM_cert_to_DER_cert(certificate.read_text()))
                self.assertEqual(log_server.key_value(str(certificate)), value)
                ask('x509', '-in', certificate, '-noout', '-checkend', 10 * 366 * 86400)  # fails if it ends within ten years
                self.assertIn('CA:FALSE', ask('x509', '-in', certificate, '-noout', '-text').decode())
                log_server.tls_context(str(certificate), str(key))  # they belong together

    def test_into_the_folder_it_is_started_in(self):
        made = run_make_key(cwd=self.directory)
        self.assertEqual((made.returncode, made.stderr), (0, ''))
        self.assertEqual(sorted(entry.name for entry in self.directory.iterdir()), ['logs.crt', 'logs.key'])

    def test_what_exists_is_never_touched(self):
        for name in ('logs.key', 'logs.crt'):
            with self.subTest(name=name):
                directory = self.directory / name
                directory.mkdir()
                (directory / name).write_text('mine')
                made = run_make_key(directory)
                self.assertEqual((made.returncode, made.stdout), (1, ''))
                self.assertIn('exists already. Nothing was made.', made.stderr)
                self.assertEqual({entry.name: entry.read_text() for entry in directory.iterdir()}, {name: 'mine'})
        # A link that leads nowhere is still something that is there.
        directory = self.directory / 'link'
        directory.mkdir()
        os.symlink(self.directory / 'nowhere', directory / 'logs.key')
        self.assertEqual(run_make_key(directory).returncode, 1)
        self.assertEqual(os.listdir(directory), ['logs.key'])
        self.assertFalse((self.directory / 'nowhere').exists())

    def test_nothing_half_made(self):
        missing = run_make_key(self.directory / 'none', openssl='no-such-program')
        self.assertEqual((missing.returncode, (self.directory / 'none').exists()), (1, False))
        self.assertIn('was not found', missing.stderr)
        # An openssl that gives up when the certificate is its turn.
        broken = self.directory / 'openssl'
        broken.write_text('#!/bin/sh\ncase "$1" in req) exit 7 ;; esac\nexec openssl "$@"\n')
        broken.chmod(0o755)
        made = run_make_key(self.directory / 'half', openssl=broken)
        self.assertEqual((made.returncode, made.stdout), (7, ''))
        self.assertEqual(os.listdir(self.directory / 'half'), [])


class NamesTest(unittest.TestCase):
    def test_a_name_that_is_a_folder_already_stays(self):
        for name in ('anna', 'anna.petrova', 'anna@example.com', 'pc-7', 'a', 'x' * 64, '_', '@home', '7'):
            self.assertEqual(log_server.folder_name(name, 'none'), name)

    def test_one_person_one_folder(self):
        # A VPN lets "Anna" and "anna" in as one person, and a disk of macOS keeps them in one folder anyway.
        self.assertEqual(log_server.folder_name('Anna@Example.COM', 'none'), 'anna@example.com')

    def test_no_name(self):
        for nothing in ('', None):
            self.assertEqual(log_server.folder_name(nothing, 'no-user'), 'no-user')
        # Somebody who is called like the folder of those without a name does not get into it.
        self.assertNotEqual(log_server.folder_name('no-user', 'no-user'), 'no-user')
        self.assertNotEqual(log_server.folder_name('No-Computer', 'no-computer'), 'no-computer')

    def test_never_a_way_out_of_the_folder_and_never_hidden(self):
        # The agreed characters alone would let the first ones through.
        for name in ('.', '..', '...', '.ids', '.ssh', '-rf', '--help', '../../etc/passwd', '/etc/passwd', 'a/b', 'a\\b', 'a\0b', 'a\nb',
                     'C:\\Users', '~', '*', ' ', 'Ноутбук Анны', "Anna's MacBook Pro", 'x' * 65, 'x' * 5000, '\ud800', '..' + 'x' * 70):
            with self.subTest(name=name):
                made = log_server.folder_name(name, 'none')
                self.assertTrue(AGREED.fullmatch(made), made)
                self.assertTrue(log_server.SAFE.fullmatch(made), made)
                self.assertNotIn(made[0], '.-')
                self.assertNotEqual(made, name.lower())

    def test_two_names_do_not_meet_in_one_folder(self):
        names = ['a b', 'a_b', 'a/b', 'a\\b', 'a?b', 'x' * 64, 'x' * 65, 'x' * 66, '.a', '_a', '-a', 'я', 'ю']
        self.assertEqual(len({log_server.folder_name(name, 'none') for name in names}), len(names))


class UploadTest(unittest.TestCase):
    def refused(self, status, body, encoding='deflate'):
        with self.assertRaises(log_server.Refused) as caught:
            log_server.read_upload(body, encoding)
        self.assertEqual(caught.exception.status, status, caught.exception.why)
        return caught.exception.why

    def test_as_agreed(self):
        got = read(an_upload(0xabc))
        self.assertEqual((got.id, got.installation, got.user, got.computer), ('%032x' % 0xabc, 'a' * 32, 'anna', 'anna-macbook'))
        self.assertEqual(got.text, 'first line\nsecond line\n')
        self.assertEqual((len(got.sessions), len(got.journal), got.dropped), (1, 1, {}))
        # Everything else is kept as it came, without the text and the two lists.
        self.assertEqual(got.facts['vpn']['gateway'], 'vpn.example.com')
        self.assertEqual(got.facts['log'], {'from': 4096, 'skipped': 0})
        self.assertFalse({'sessions', 'journal'} & set(got.facts))

    def test_ways_of_packing(self):
        text = json.dumps(an_upload()).encode()
        raw = zlib.compressobj(wbits=-15)
        for body, encoding in ((zlib.compress(text), 'deflate'), (zlib.compress(text, 9), ' Deflate '), (zlib.compress(text, 0), 'deflate'),
                               (raw.compress(text) + raw.flush(), 'deflate'), (text, ''), (text, 'identity'), (b'\xef\xbb\xbf' + text, '')):
            self.assertEqual(log_server.read_upload(body, encoding).user, 'anna')
        for encoding in ('gzip', 'br', 'deflate, gzip'):
            self.refused(415, zlib.compress(text), encoding)

    def test_a_bomb(self):
        begin = b'{"schema":1,"id":"%s","installation":"%s","log":{"text":"' % (b'1' * 32, b'2' * 32)
        fits = begin + b'x' * (log_server.INFLATED - len(begin) - 3) + b'"}}'
        self.assertEqual(len(fits), log_server.INFLATED)
        self.assertEqual(len(log_server.read_upload(zlib.compress(fits), 'deflate').text), log_server.INFLATED - len(begin) - 3)
        self.refused(413, zlib.compress(fits[:-3] + b'x"}}'))
        # 200 MiB that travel as 200 KiB: refused, and never unpacked to the end.
        bomb = zlib.compress(bytes(200 << 20), 9)
        self.assertLess(len(bomb), log_server.BODY)
        before = time.monotonic()
        self.refused(413, bomb)
        self.assertLess(time.monotonic() - before, 20)

    def test_damaged_packing(self):
        whole = packed(an_upload())
        self.refused(400, whole[:-5])
        self.refused(400, whole + b'more')
        self.refused(400, b'')
        self.refused(400, b'\x78\x9c' + bytes(50))
        self.refused(400, os.urandom(300))
        self.refused(400, json.dumps(an_upload()).encode())  # said to be deflated, and is not

    def test_not_json(self):
        for text in (b'', b'hello', b'{', b'[1, 2', b'{"schema": 1,}', b'\xff\xfe', b'[]', b'"text"', b'1', b'null'):
            with self.subTest(text=text[:30]):
                self.refused(400, text, '')

    def test_numbers_that_are_none(self):
        # Each of them is JSON for Python. One takes minutes to read, the others cannot be written back.
        good = json.dumps(an_upload()).encode()
        self.assertEqual(log_server.read_upload(good[:-1] + b',"x":[12345678901234567890,-1.5e300,1e-999]}').facts['x'][0], 12345678901234567890)
        for number in (b'NaN', b'Infinity', b'-Infinity', b'1e999', b'-1e999', b'9' * 21, b'-' + b'9' * 25, b'9' * 5000, b'9' * 500000):
            with self.subTest(number=number[:30]):
                self.assertIn('JSON', self.refused(400, good[:-1] + b',"x":[' + number + b']}', ''))

    def test_nested_too_deeply_or_made_of_too_many_parts(self):
        deep = lambda depth: ('{"schema":1,"x":' + '[' * depth + ']' * depth + '}').encode()
        self.assertIn('nested', self.refused(400, deep(log_server.DEPTH), ''))  # the object around it is one more
        self.assertIn('schema', self.refused(400, deep(log_server.DEPTH - 1).replace(b'"schema":1', b'"schema":2'), ''))
        # What the parser of Python cannot take at all never gets to it.
        self.assertIn('nested', self.refused(400, b'[' * 500000, ''))
        self.assertIn('nested', self.refused(400, b'{"a":' * 100000, ''))
        many = lambda count: ('{"schema":2,"x":[' + ','.join(['[]'] * count) + ']}').encode()
        self.assertIn('parts', self.refused(400, many(log_server.PIECES), ''))
        self.assertIn('schema', self.refused(400, many(log_server.PIECES - 2), ''))
        # Brackets in a text are text.
        self.assertEqual(read(an_upload(log={'text': '[' * 5000 + '{' * 5000 + '"\\'})).text, '[' * 5000 + '{' * 5000 + '"\\')

    def test_no_text_makes_the_look_at_the_brackets_slow(self):
        # Each of these made a pattern that goes back and tries again work for hours. In a
        # process of its own: a pattern that has begun cannot be stopped.
        look = r'''
import log_server
size = log_server.INFLATED // 2
for text in ('"\\' * size, '"' * size, '"\\"' * (size // 2) + '\\', '\\' * size, '"a' * size, '[]' * size):
    try:
        log_server.shape(text)
    except log_server.Refused:
        pass
'''
        subprocess.run([sys.executable, '-c', look], check=True, timeout=120, env={**os.environ, 'PYTHONPATH': str(kit), 'PYTHONDONTWRITEBYTECODE': '1'})

    def test_brackets_and_strings_as_the_parser_sees_them(self):
        # Every short text of the marks that count, against the plainest way to read them.
        self.addCleanup(setattr, log_server, 'DEPTH', log_server.DEPTH)
        self.addCleanup(setattr, log_server, 'PIECES', log_server.PIECES)
        log_server.DEPTH, log_server.PIECES = 2, 3

        def fits(text):
            depth = pieces = at = 0
            string = False
            while at < len(text):
                if string and text[at] == '\\':
                    at += 1
                elif text[at] == '"':
                    string = not string
                elif not string and text[at] in '[{':
                    depth, pieces = depth + 1, pieces + 1
                    if depth > 2 or pieces > 3:
                        return False
                elif not string and text[at] in ']}':
                    depth -= 1
                at += 1
            return True
        verdicts = {True: 0, False: 0}
        for length in range(7):
            for marks in itertools.product('"\\[]a', repeat=length):
                text = ''.join(marks)
                try:
                    log_server.shape(text)
                    got = True
                except log_server.Refused:
                    got = False
                self.assertEqual(got, fits(text), text)
                verdicts[got] += 1
        self.assertGreater(min(verdicts.values()), 500)

    def test_fields(self):
        wrong = (('schema', 2), ('schema', 0), ('schema', '1'), ('schema', True), ('schema', 1.0), ('schema', None),
                 ('id', None), ('id', 5), ('id', ''), ('id', 'g' * 32), ('id', '1' * 31), ('id', '1' * 33), ('id', '../' + '1' * 29), ('id', ['1' * 32]),
                 ('installation', None), ('installation', '1' * 31), ('installation', 'z' * 32), ('installation', '1' * 32 + '\n'),
                 ('user', 5), ('user', ['anna']), ('user', {'name': 'anna'}), ('user', True),
                 ('computer', 5), ('computer', ['pc']), ('computer', True),
                 ('log', 'text'), ('log', [1]), ('log', {'text': 5}), ('log', {'text': ['a']}),
                 ('sessions', 'one'), ('sessions', {'a': 1}), ('sessions', 5), ('journal', 'one'), ('journal', {'a': 1}))
        for name, value in wrong:
            with self.subTest(name=name, value=value):
                self.assertIn(name, self.refused(400, packed(an_upload(**{name: value}))))
        for name in ('schema', 'id', 'installation'):
            value = an_upload()
            del value[name]
            self.assertIn(name, self.refused(400, packed(value)))

    def test_what_may_be_missing(self):
        got = read({'schema': 1, 'id': 'ABCDEF' + '0' * 26, 'installation': 'F' * 32})
        self.assertEqual((got.id, got.installation), ('abcdef' + '0' * 26, 'f' * 32))
        self.assertEqual((got.user, got.computer, got.text, got.sessions, got.journal), (None, None, '', [], []))
        for nothing in (None, False, ''):
            got = read(an_upload(user=nothing, computer=nothing, log=None, sessions=None, journal=None))
            self.assertFalse(got.user or got.computer or got.text or got.sessions or got.journal)
        self.assertEqual(read(an_upload(log={'from': 1})).text, '')

    def test_a_user_called_unknown_is_none(self):
        # It stands for a VPN that has asked for no login.
        got = read(an_upload(user='unknown'))
        self.assertEqual((got.user, got.computer), (None, 'anna-macbook'))
        self.assertNotIn('user', got.facts)
        # A name is a name.
        for name in ('unknown-7', 'Unknown', 'anna'):
            self.assertEqual(read(an_upload(user=name)).user, name)

    def test_lists_have_an_end(self):
        got = read(an_upload(sessions=[{'n': n} for n in range(log_server.SESSIONS + 7)], journal=list(range(log_server.JOURNAL + 1))))
        self.assertEqual(got.dropped, {'sessions': 7, 'journal': 1})
        # The newest are at the end.
        self.assertEqual((len(got.sessions), got.sessions[0], got.sessions[-1]), (log_server.SESSIONS, {'n': 7}, {'n': log_server.SESSIONS + 6}))
        self.assertEqual((len(got.journal), got.journal[0]), (log_server.JOURNAL, 1))
        whole = read(an_upload(sessions=[1] * log_server.SESSIONS, journal=[1] * log_server.JOURNAL))
        self.assertEqual(whole.dropped, {})


def costs(work, *arguments):
    """The most memory in use while this ran, in MiB, and what it gave back. Counted by Python itself: the same on every system."""
    tracemalloc.start()
    try:
        result = work(*arguments)
        return tracemalloc.get_traced_memory()[1] / (1 << 20), result
    finally:
        tracemalloc.stop()


class CostTest(unittest.TestCase):
    """A kilobyte on its way is a megabyte in the server. It must not become a hundred."""

    begin = '{"schema":1,"id":"%s","installation":"%s",' % ('1' * 32, '2' * 32)

    def full(self, before, unit, after):
        """An upload that inflates to the limit, all of it this unit."""
        before = self.begin + before
        room = log_server.INFLATED - len((before + after).encode('utf-8'))
        return zlib.compress((before + unit * (room // len(unit.encode('utf-8'))) + after).encode('utf-8'), 9)

    def test_reading_costs_little(self):
        text, other, numbers = ('"log":{"text":"', '"}}'), ('"x":"', '"}'), ('"x":[', '0]}')
        for name, (before, after), unit in (('backslashes', text, '\\\\'), ('quotation marks', text, '\\"'), ('ends of lines', text, '\\n'),
                                            ('codes', other, '\\u0001'), ('half pairs', text, '\\ud800'), ('pairs', text, '\\ud83d\\ude00'),
                                            ('brackets', text, '['), ('an emoji', ('"log":{"text":"\U0001f600', '"}}'), '\\n'),
                                            ('small numbers', numbers, '1000,'), ('fractions', numbers, '1e1,'), ('small strings', numbers, '"\u0100",')):
            with self.subTest(body=name):
                body = self.full(before, unit, after)
                self.assertLess(len(body), 3000)
                most, upload = costs(log_server.read_upload, body, 'deflate')
                self.assertEqual(upload.id, '1' * 32)
                self.assertLess(most, 32)
        # A million digits are refused as a number at once.
        with self.assertRaises(log_server.Refused):
            log_server.read_upload(self.full('"x":[', '9', ']}'), 'deflate')

    def test_writing_costs_little(self):
        # What is replaced grows on its way into the files: four bytes for one in the text, six in the records.
        text, other = ('"log":{"text":"%s', '"}}'), ('"x":"%s', '"}')
        for name, (before, after), unit, stored in (('the text', text, '\x7f', 4), ('the records', other, '\x7f', 6), ('ends of lines', other, '\u2028', 2),
                                                    ('a control character of two bytes', other, '\x80', 3), ('half pairs', text, '\\ud800', 1),
                                                    ('plain text', text, 'x', 1)):
            for emoji in ('', '\U0001f600'):
                with self.subTest(place=name, emoji=bool(emoji)):
                    upload = log_server.read_upload(self.full(before % emoji, unit, after), 'deflate')
                    most, files = costs(log_server.to_files, upload, '10.20.200.7', 'now')
                    self.assertAlmostEqual(sum(map(len, files)) / log_server.INFLATED, stored, delta=0.05)
                    self.assertLess(most, 24)

    def test_a_long_text_is_the_same_as_a_short_one(self):
        # It is written in pieces, and what stands on both sides of a cut is not touched by it.
        for table in (log_server.UNSEEN, log_server.QUOTED):
            for unit in ('\x7f', '\U0001f600', '\ud83d\ude00', '\u2028a\x80', 'я\x1b', '\r\n'):
                for length in (0, 1, 65535, 65536, 65537, 200000):
                    text = (unit * length)[:length]
                    self.assertEqual(log_server.to_bytes(text, table), text.translate(table).encode('utf-8', 'backslashreplace'), (ascii(unit), length))


class FilesTest(unittest.TestCase):
    def files(self, value, address='10.20.200.7', received='2026-12-25T12:00:00+00:00'):
        text, records = log_server.to_files(read(value), address, received)
        return text.decode('utf-8'), [json.loads(line) for line in records.decode('utf-8').splitlines()], records

    def test_the_text_of_the_log(self):
        text, records, _ = self.files(an_upload(7))
        self.assertEqual(text, '=== 2026-12-25T12:00:00+00:00 10.20.200.7 upload %032x from 4096 skipped 0 ===\nfirst line\nsecond line\n' % 7)
        self.assertEqual(records[0]['log'], {'from': 4096, 'skipped': 0, 'lines': 2})
        # A last line without its end gets one: the next upload begins on a line of its own.
        self.assertTrue(self.files(an_upload(log={'text': 'cut off'}))[0].endswith(' ===\ncut off\n'))
        # Lines of Windows.
        self.assertTrue(self.files(an_upload(log={'text': 'one\r\ntwo\r\n'}))[0].endswith(' ===\none\ntwo\n'))
        # A place that is no number is not printed as one.
        for place in ('7', 7.5, True, None, [7], {'a': 7}, 1e300, -1e300, 99999999999999999999):
            self.assertIn('upload %032x ===\n' % 1, self.files(an_upload(log={'from': place, 'skipped': place, 'text': 'x'}))[0])
        # Qt writes a number as it likes.
        self.assertIn(' from 4096 skipped 7 ===\n', self.files(an_upload(log={'from': 4096.0, 'skipped': 7, 'text': 'x'}))[0])

    def test_no_text_no_text(self):
        text, records, _ = self.files(an_upload(log={'from': 10, 'skipped': 0, 'text': ''}))
        self.assertEqual((text, records[0]['log']), ('', {'from': 10, 'skipped': 0, 'lines': 0}))

    def test_nothing_a_terminal_obeys(self):
        evil = 'red \x1b[31m, title \x1b]0;x\x07, back \x08\x08, over\rwritten, nul \x00, del \x7f, csi \x9b31m, tab\there, я'
        value = an_upload(user=evil, log={'text': evil + '\n'}, sessions=[{evil: evil}], journal=[evil])
        text, records, raw = self.files(value)
        for data in (text.encode('utf-8'), raw):
            self.assertFalse(re.search(rb'[\x00-\x08\x0b-\x1f\x7f]', data), data)
            self.assertNotIn('\x9b'.encode('utf-8'), data)
            self.assertEqual(data.count(b'\n'), data.count(b'\n', 0, len(data)))
        self.assertIn('red \\x1b[31m, title \\x1b]0;x\\x07, back \\x08\\x08, over\\x0dwritten, nul \\x00, del \\x7f, csi \\x9b31m, tab\there, я\n', text)
        # The records are still the JSON that was sent, and a name in Cyrillic can be found with grep.
        self.assertEqual((records[0]['user'], records[1]['session'], records[2]['journal']), (evil, {evil: evil}, evil))
        self.assertIn('я'.encode('utf-8'), raw)
        self.assertEqual(len(raw.splitlines()), 3)

    def test_what_is_no_unicode(self):
        # json of Python reads half a surrogate pair; a file cannot hold it.
        body = (b'{"schema":1,"id":"%s","installation":"%s","user":"a\\ud800b","log":{"text":"x\\udfffy\\u2028z"},"journal":["\\ud800","a\\u2028b"]}'
                % (b'1' * 32, b'2' * 32))
        text, records = log_server.to_files(log_server.read_upload(body), '10.20.200.7', 'now')
        self.assertTrue(text.decode('utf-8').endswith('x\\udfffy\u2028z\n'))
        lines = records.decode('utf-8').splitlines()
        self.assertEqual(len(lines), 3)  # U+2028 ends a line for many programs, and no line of a record
        self.assertEqual((json.loads(lines[0])['user'], json.loads(lines[2])['journal']), ('a\ud800b', 'a\u2028b'))

    def test_every_record_says_when_and_from_where(self):
        value = an_upload(3, sessions=[{'n': 1}, {'n': 2}], journal=[{'j': 1}, {'j': 2}, {'j': 3}])
        _, records, raw = self.files(value, address='2001:db8::7')
        self.assertEqual([record['record'] for record in records], ['upload', 'session', 'session', 'journal', 'journal', 'journal'])
        for record in records:
            self.assertEqual((record['received'], record['address'], record['id']), ('2026-12-25T12:00:00+00:00', '2001:db8::7', '%032x' % 3))
        self.assertEqual(records[0]['user'], 'anna')
        self.assertEqual((records[0]['sessions'], records[0]['journal']), (2, 3))
        self.assertEqual([record['session'] for record in records[1:3]], [{'n': 1}, {'n': 2}])
        self.assertEqual(records[5]['journal'], {'j': 3})
        self.assertNotIn('dropped', records[0])
        # The first words of a line say what it is: "grep '^{\"record\":\"session\"'".
        self.assertTrue(all(line.startswith(b'{"record":"') for line in raw.splitlines()))

    def test_the_sender_does_not_say_what_the_server_says(self):
        value = an_upload(record='session', received='1999-01-01', address='192.0.2.99', dropped={'x': 1}, more={'kept': True})
        _, records, _ = self.files(value)
        self.assertEqual((records[0]['record'], records[0]['received'], records[0]['address']), ('upload', '2026-12-25T12:00:00+00:00', '10.20.200.7'))
        self.assertEqual(records[0]['more'], {'kept': True})
        many = an_upload(sessions=[1] * (log_server.SESSIONS + 2), dropped='nothing')
        self.assertEqual(self.files(many)[1][0]['dropped'], {'sessions': 2})


class StoreTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix='log server ')  # a path with a space, as people have them
        self.addCleanup(work.cleanup)
        self.outside = os.path.join(work.name, 'outside')
        self.directory = os.path.join(work.name, 'logs')
        os.mkdir(self.outside)
        os.mkdir(self.directory)
        self.opened = []
        self.addCleanup(lambda: [os.close(store.root) for store in self.opened])

    def store(self, **settings):
        self.opened.append(log_server.Store(self.directory, today=settings.pop('today', TODAY), **settings))
        return self.opened[-1]

    def add(self, store, number=1, now=NOON, address='10.20.200.7', **changes):
        return store.add(read(an_upload(number, **changes)), address, now)

    def put(self, path, size=10, directory=None):
        path = os.path.join(directory or self.directory, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as file:
            file.write(b'x' * size)
        return path

    def test_a_user_a_computer_a_day(self):
        store = self.store()
        self.assertEqual(self.add(store), 'anna/anna-macbook')
        self.assertEqual(sorted(tree(self.directory)), ['.ids/2026-12-25', 'anna/anna-macbook/2026-12-25.jsonl', 'anna/anna-macbook/2026-12-25.log'])
        self.add(store, 2, log={'text': 'third line\n'})
        self.add(store, 3, now=NOON + datetime.timedelta(days=1))
        self.add(store, 4, computer='Anna-PC')
        self.add(store, 5, user='Boris@Example.com', computer='boris-pc')
        self.add(store, 6, user='../../outside', computer='..')
        self.assertEqual(sorted(tree(self.outside)), [])
        names = sorted(tree(self.directory))
        self.assertEqual([name for name in names if name[0] in '.a'],
                         ['.ids/2026-12-25', '.ids/2026-12-26', 'anna/anna-macbook/2026-12-25.jsonl', 'anna/anna-macbook/2026-12-25.log',
                          'anna/anna-macbook/2026-12-26.jsonl', 'anna/anna-macbook/2026-12-26.log', 'anna/anna-pc/2026-12-25.jsonl',
                          'anna/anna-pc/2026-12-25.log'])
        self.assertIn('boris@example.com/boris-pc/2026-12-25.log', names)
        self.assertEqual(len(names), 12)
        self.assertEqual(len([name for name in names if name.startswith('_')]), 2)  # the one that wanted out
        with open(os.path.join(self.directory, 'anna/anna-macbook/2026-12-25.log'), encoding='utf-8') as file:
            lines = file.read().splitlines()
        self.assertEqual(lines, ['=== 2026-12-25T12:00:00+00:00 10.20.200.7 upload %032x from 4096 skipped 0 ===' % 1, 'first line', 'second line',
                                 '=== 2026-12-25T12:00:00+00:00 10.20.200.7 upload %032x ===' % 2, 'third line'])
        with open(os.path.join(self.directory, 'anna/anna-macbook/2026-12-25.jsonl'), encoding='utf-8') as file:
            records = [json.loads(line) for line in file]
        self.assertEqual([record['record'] for record in records], ['upload', 'session', 'journal'] * 2)
        with open(os.path.join(self.directory, '.ids/2026-12-25'), encoding='ascii') as file:
            self.assertEqual(file.read().split(), ['%032x' % number for number in (1, 2, 4, 5, 6)])
        # What it counts is what is there.
        self.assertEqual((store.total, store.count), (sum(tree(self.directory).values()), 12))
        self.assertEqual(store.sizes['anna'], sum(size for name, size in tree(self.directory).items() if name.startswith('anna/')))

    def test_only_the_user_of_the_server_and_its_group_read_them(self):
        before = os.umask(0)
        self.addCleanup(os.umask, before)
        self.add(self.store())
        for folder, folders, files in os.walk(self.directory):
            for name in folders:
                self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(folder, name)).st_mode), 0o750, name)
            for name in files:
                self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(folder, name)).st_mode), 0o640, name)

    def test_the_same_upload_once(self):
        store = self.store()
        self.assertTrue(self.add(store, 1))
        before = tree(self.directory)
        self.assertIsNone(self.add(store, 1))
        self.assertIsNone(self.add(store, 1, user='boris', now=NOON + datetime.timedelta(days=3)))
        self.assertEqual(tree(self.directory), before)
        self.assertTrue(store.has('%032x' % 1) and not store.has('%032x' % 2))
        # A server that was started anew knows it as well.
        again = self.store()
        self.assertIsNone(self.add(again, 1))
        self.assertEqual(tree(self.directory), before)
        self.assertTrue(self.add(again, 2))
        # Until the day of the upload is too old to be kept.
        later = self.store(today=TODAY + datetime.timedelta(days=31))
        self.assertEqual(tree(self.directory), {})
        self.assertTrue(self.add(later, 1, now=NOON + datetime.timedelta(days=31)))

    def test_the_ids_in_memory_have_an_end(self):
        store = self.store()
        self.addCleanup(setattr, log_server, 'IDS', log_server.IDS)
        log_server.IDS = 3
        for number in range(1, 6):
            self.add(store, number)
        self.assertEqual(list(store.known), ['%032x' % number for number in (3, 4, 5)])

    def test_an_upload_that_could_not_be_stored_is_taken_again(self):
        store = self.store()
        self.assertTrue(store.healthy())
        os.symlink(self.outside, os.path.join(self.directory, '.ids'))
        with self.assertRaises(OSError):
            self.add(store, 1)
        self.assertFalse(store.healthy())
        self.assertFalse(store.has('%032x' % 1))
        self.assertEqual(tree(self.outside), {})
        os.unlink(os.path.join(self.directory, '.ids'))
        self.assertEqual(self.add(store, 1), 'anna/anna-macbook')
        self.assertTrue(store.healthy())
        self.assertIsNone(self.add(store, 1))

    def test_nothing_is_reached_through_a_link(self):
        victim = self.put('victim/pc/2020-01-01.log', 100, self.outside)
        secret = self.put('secret.txt', 100, self.outside)
        os.symlink(os.path.join(self.outside, 'victim'), os.path.join(self.directory, 'boris'))  # a folder of a user
        os.makedirs(os.path.join(self.directory, 'carol'))
        os.symlink(os.path.join(self.outside, 'victim/pc'), os.path.join(self.directory, 'carol/pc'))  # a folder of a computer
        os.makedirs(os.path.join(self.directory, 'anna/anna-macbook'))
        for name in ('2026-12-25.log', '2026-12-25.jsonl', '2020-01-01.log'):
            os.symlink(secret, os.path.join(self.directory, 'anna/anna-macbook', name))  # a file
        # A start deletes what is too old, and not a file outside.
        store = self.store(user_quota=50, total_quota=50, most_files=1)
        self.assertEqual((store.total, store.count), (0, 0))
        for number, (user, computer) in enumerate((('boris', 'pc'), ('carol', 'pc'), ('anna', 'anna-macbook')), 1):
            with self.assertRaises(OSError):
                self.add(store, number, user=user, computer=computer)
        self.assertEqual(tree(self.outside), {'victim/pc/2020-01-01.log': 100, 'secret.txt': 100})
        with open(victim, 'rb') as file:
            self.assertEqual(file.read(), b'x' * 100)
        self.assertTrue(os.path.islink(os.path.join(self.directory, 'anna/anna-macbook/2020-01-01.log')))

    def test_thirty_days(self):
        day = lambda ago: (TODAY - datetime.timedelta(days=ago)).isoformat()
        for ago in (0, 1, 29, 30, 31, 32, 400):
            self.put('anna/pc/%s.log' % day(ago))
            self.put('anna/pc/%s.jsonl' % day(ago))
            self.put('.ids/%s' % day(ago), 33)
        self.put('boris/old-pc/%s.log' % day(31))
        # What the server did not write stays, however old its name says it is.
        others = ['notes.txt', 'anna/notes.txt', 'anna/pc/notes.txt', 'anna/pc/2020-01-01.txt', 'anna/pc/2020-01-01.log.gz', 'anna/pc/20200101.log',
                  'Reports/pc/2020-01-01.log', '.ids/list', '.git/pc/2020-01-01.log', 'anna/2020-01-01.log', '2020-01-01.log',
                  'anna/.hidden/2020-01-01.log', 'anna/pc/deeper/2020-01-01.log']
        for name in others:
            self.put(name)
        os.makedirs(os.path.join(self.directory, 'carol/empty-pc'))
        store = self.store()
        left = sorted(set(tree(self.directory)) - set(others))
        self.assertEqual(left, sorted(name % day(ago) for ago in (0, 1, 29, 30) for name in ('.ids/%s', 'anna/pc/%s.jsonl', 'anna/pc/%s.log')))
        self.assertEqual(set(others) - set(tree(self.directory)), set())
        self.assertFalse(os.path.exists(os.path.join(self.directory, 'boris')))
        self.assertFalse(os.path.exists(os.path.join(self.directory, 'carol')))
        self.assertEqual((store.total, store.count, store.sizes['anna']), (8 * 10 + 4 * 33, 12, 80))
        # And while it runs: a day later the oldest day goes.
        store.tidy(TODAY + datetime.timedelta(days=1))
        self.assertNotIn('anna/pc/%s.log' % day(30), tree(self.directory))
        self.assertIn('anna/pc/%s.log' % day(29), tree(self.directory))
        self.assertEqual((store.total, store.count), (6 * 10 + 3 * 33, 9))
        # Other days to keep.
        self.store(days=1)
        self.assertEqual(sorted(set(tree(self.directory)) - set(others)), sorted(name % day(ago) for ago in (0, 1) for name in ('.ids/%s', 'anna/pc/%s.jsonl', 'anna/pc/%s.log')))

    def test_what_a_person_deleted_is_counted_anew(self):
        store = self.store(user_quota=3000)
        for number in (1, 2):
            self.add(store, number, log={'text': 'x' * 999 + '\n'})
        shutil.rmtree(os.path.join(self.directory, 'anna'))
        # The server still believes that the quota is nearly used up, and the folder it would look into is gone.
        self.assertEqual(self.add(store, 3, log={'text': 'x' * 999 + '\n'}), 'anna/anna-macbook')
        self.assertTrue(store.healthy())
        shutil.rmtree(os.path.join(self.directory, 'anna'))
        store.tidy(TODAY)
        self.assertEqual((store.total, store.count, store.sizes['anna']), (99, 1, 0))

    def test_the_quota_of_a_user_oldest_first(self):
        store = self.store(user_quota=5000, total_quota=10 ** 9)
        line = 'x' * 99 + '\n'
        for day in range(8):
            self.add(store, 100 + day, user='boris', now=NOON + datetime.timedelta(days=day), log={'text': line * 3})
        others = {name: size for name, size in tree(self.directory).items() if name.startswith('boris/')}
        for day in range(8):
            self.add(store, day + 1, now=NOON + datetime.timedelta(days=day), log={'text': line * 10}, sessions=[], journal=[])
            mine = {name: size for name, size in tree(self.directory).items() if name.startswith('anna/')}
            self.assertLessEqual(sum(mine.values()), 5000)
            self.assertEqual(store.sizes['anna'], sum(mine.values()))
            # The newest is always there, whole.
            self.assertGreater(mine['anna/anna-macbook/%s.log' % (TODAY + datetime.timedelta(days=day)).isoformat()], 1000)
        days = sorted({name[-14:-4] for name in mine if name.endswith('.log')})
        self.assertEqual(days, ['2026-12-30', '2026-12-31', '2027-01-01'])
        # Nobody else pays for it.
        self.assertEqual({name: size for name, size in tree(self.directory).items() if name.startswith('boris/')}, others)
        self.assertEqual(store.total, sum(tree(self.directory).values()))

    def test_a_day_that_alone_is_over_the_quota_begins_anew(self):
        store = self.store(user_quota=5000, total_quota=10 ** 9)
        for number in range(1, 30):
            self.add(store, number, log={'text': 'x' * 999 + '\n'}, sessions=[], journal=[])
            self.assertLessEqual(sum(size for name, size in tree(self.directory).items() if name.startswith('anna/')), 5000)
        with open(os.path.join(self.directory, 'anna/anna-macbook/2026-12-25.log'), encoding='utf-8') as file:
            self.assertIn('upload %032x' % 29, file.read())

    def test_the_quota_of_the_whole_folder_oldest_first(self):
        store = self.store(user_quota=10 ** 9, total_quota=20000)
        number = 0
        for day in range(10):
            for user in ('anna', 'boris', 'carol'):
                number += 1
                self.add(store, number, user=user, computer='pc', now=NOON + datetime.timedelta(days=day), log={'text': 'x' * 999 + '\n'},
                         sessions=[], journal=[])
                self.assertLessEqual(sum(tree(self.directory).values()), 20000)
                self.assertEqual((store.total, store.count), (sum(tree(self.directory).values()), len(tree(self.directory))))
        days = sorted({name[-14:-4] for name in tree(self.directory) if name.endswith('.log')})
        # Whole days went, the oldest; of the last days everybody has everything.
        self.assertEqual(days, [(TODAY + datetime.timedelta(days=day)).isoformat() for day in range(10 - len(days), 10)])
        self.assertGreaterEqual(len(days), 3)
        for user in ('anna', 'boris', 'carol'):
            for day in days[1:]:
                self.assertIn('%s/pc/%s.log' % (user, day), tree(self.directory))
        self.assertNotIn('.ids/2026-12-25', tree(self.directory))

    def test_the_number_of_files_has_an_end(self):
        # A megabyte of quota is ten thousand folders of made-up users, long before it is full.
        store = self.store(most_files=40)
        for number in range(1, 200):
            self.add(store, number, user='user%d' % number, now=NOON + datetime.timedelta(days=number // 20), sessions=[], journal=[])
            self.assertLessEqual(len(tree(self.directory)), 40)
            self.assertEqual(store.count, len(tree(self.directory)))
        self.assertIn('user199/anna-macbook/2027-01-03.log', tree(self.directory))
        # No folder is left behind empty.
        for folder, folders, files in os.walk(self.directory):
            self.assertTrue(folders or files, folder)

    def refused(self, why, *arguments, **settings):
        """This upload has to come later, and nothing of it is there: in how many seconds."""
        before = tree(self.directory)
        with self.assertRaises(log_server.Refused) as caught:
            self.add(*arguments, **settings)
        self.assertEqual((caught.exception.status, caught.exception.why), (503, why))
        self.assertEqual(tree(self.directory), before)
        return caught.exception.wait

    def test_so_many_megabytes_a_day_from_one_address(self):
        store = self.store(daily_address=1000000)
        # 200 KB as they are sent, and 800 KB in the file: that is what is counted.
        evil = {'text': '\x7f' * 200000}
        self.add(store, 1, log=evil)
        # Neither another name nor another installation makes a difference.
        wait = self.refused('too much from this address for one day', store, 2, log=evil, user='boris', installation='b' * 32)
        self.assertTrue(19 * 3600 < wait < 20 * 3600, wait)
        # The same again is stored already, and is answered as ever.
        self.assertIsNone(self.add(store, 1, log=evil))
        # Somebody else is another matter, and so is what is small.
        self.add(store, 3, address='10.20.200.8', log=evil)
        self.add(store, 4, log={'text': 'small\n'})
        # After that time there is room for it, and not before.
        self.refused('too much from this address for one day', store, 2, log=evil, now=NOON + datetime.timedelta(seconds=wait - 60))
        self.add(store, 2, log=evil, now=NOON + datetime.timedelta(seconds=wait + 3600))
        # A computer has as many addresses of its IPv6 network as it likes.
        self.add(store, 5, address='2001:db8::1', log=evil)
        self.refused('too much from this address for one day', store, 6, address='2001:db8::2', log=evil)
        self.add(store, 6, address='2001:db8:0:1::1', log=evil)

    def test_so_many_megabytes_a_day_of_one_installation(self):
        store = self.store(daily_installation=1000000)
        evil = {'text': '\x7f' * 200000}
        self.add(store, 1, log=evil)
        self.refused('too much from this installation for one day', store, 2, log=evil, address='10.20.200.8', user='boris')
        self.add(store, 2, log=evil, installation='b' * 32)
        # What one budget refused has cost nothing of the other.
        store = self.store(daily_installation=1000000, daily_address=1100000)
        self.add(store, 3, log=evil)
        for number in range(3):
            self.refused('too much from this installation for one day', store, 4, log={'text': 'x' * 250000}, now=NOON + datetime.timedelta(seconds=number))
        self.add(store, 4, log={'text': 'x' * 250000}, installation='b' * 32)

    def test_what_could_not_be_stored_costs_nothing(self):
        # A laptop that has tried all day while the disk was broken sends everything at once afterwards.
        store = self.store(daily_address=1000000, daily_installation=1000000)
        whole, broken = store.append, [True]

        def append(*arguments):
            if broken[0]:
                raise OSError(28, 'No space left on device')
            return whole(*arguments)
        store.append = append
        for _ in range(5):
            with self.assertRaises(OSError):
                self.add(store, 1, log={'text': 'x' * 400000})
        broken[0] = False
        self.assertEqual(self.add(store, 1, log={'text': 'x' * 400000}), 'anna/anna-macbook')
        # And what is stored does cost.
        self.add(store, 2, log={'text': 'x' * 400000})
        self.refused('too much from this address for one day', store, 3, log={'text': 'x' * 400000})

    def test_a_day_of_an_honest_computer_fits(self):
        # Every two hours as much text as the program sends at most, and the day after once more.
        store = self.store()
        text = ('2026-12-25 12:00:00 a line of the log of the service, as long as such lines are\n' * 6600)[:512 << 10]
        for number in range(24):
            self.add(store, number + 1, now=NOON + datetime.timedelta(hours=2 * number), log={'text': text}, journal=[{'event': 'place'}] * 50)
        a_day = sum(tree(self.directory).values()) / 2
        self.assertGreater(a_day, 6 << 20)
        # Room for a bad day, and for several laptops that get one address in turn.
        self.assertLess(a_day * 4, store.of_installation.most)
        self.assertLess(a_day * 8, store.of_address.most)
        self.assertLess(a_day * store.days, store.user_quota)

    def test_files_are_counted_too(self):
        # Two kilobytes under a new name are two files, and the folder has only so many.
        store = self.store(daily_address=10 * log_server.NEW_FILE + 20000)
        for number in range(1, 6):
            self.add(store, number, user='user%d' % number)
        self.refused('too much from this address for one day', store, 6, user='user6')
        for number in range(6, 12):
            self.add(store, number, user='user5')

    def days(self, user):
        return sorted(name[-14:-4] for name in tree(self.directory) if name.startswith(user + '/') and name.endswith('.log'))

    def month(self, users, size=20000, days=20):
        """What people have sent on the days before today."""
        for user in users:
            for ago in range(1, days + 1):
                self.put('%s/pc/%s.log' % (user, (TODAY - datetime.timedelta(days=ago)).isoformat()), size)

    def test_nobody_pushes_the_logs_of_others_out(self):
        # Under names made up for it one sender could fill the folder, and the oldest files, those of honest people, would go.
        self.month(('anna', 'boris'))
        store = self.store(total_quota=1 << 20, daily_address=10 ** 9, daily_installation=10 ** 9)
        for number in range(1, 200):
            self.add(store, number, user='made-up-%d' % number, log={'text': 'x' * 50000})
            self.assertLessEqual(sum(tree(self.directory).values()), 1 << 20)
        for user in ('anna', 'boris'):
            self.assertEqual(len(self.days(user)), 20, user)
        # All of it under one name, a little at a time, on the next day.
        for number in range(200, 1200):
            self.add(store, number, user='mallory', log={'text': 'x' * 5000}, now=NOON + datetime.timedelta(days=1))
        for user in ('anna', 'boris'):
            self.assertEqual(len(self.days(user)), 20, user)

    def test_nobody_gives_more_than_was_added_lately(self):
        # Names that take less each than an honest computer adds: it gives as well, but not on and on.
        self.month(('anna', 'boris'))
        store = self.store(total_quota=1 << 20, daily_address=10 ** 9, daily_installation=10 ** 9)
        self.add(store, 1, computer='pc', log={'text': 'x' * 39000})
        for number in range(2, 400):
            self.add(store, number, user='made-up-%d' % number, log={'text': 'x' * 10000})
        self.assertGreater(number * 10000, 3 << 20)  # three times the folder
        # Added since yesterday: 20 KB and a little less than 40, and 20 KB. A file of the month has 20 KB.
        self.assertGreaterEqual(len(self.days('anna')), 21 - 3)
        self.assertGreaterEqual(len(self.days('boris')), 20 - 1)
        # And it is the oldest that went.
        for user in ('anna', 'boris'):
            self.assertEqual(self.days(user)[0], (TODAY - datetime.timedelta(days=len(self.days(user)) - (user == 'anna'))).isoformat())

    def test_nobody_pushes_them_out_with_many_small_files(self):
        self.month(('anna', 'boris', 'carol'))
        store = self.store(most_files=200, daily_address=10 ** 9, daily_installation=10 ** 9)
        # Two files are two files, however much is in them: it is the number that is short.
        self.add(store, 1, user='carol', computer='pc', log={'text': 'x' * 500000})
        for number in range(2, 400):
            self.add(store, number, user='made-up-%d' % number)
            self.assertLessEqual(len(tree(self.directory)), 200)
        for user in ('anna', 'boris'):
            self.assertGreaterEqual(len(self.days(user)), 19, user)  # one was added yesterday
        self.assertGreaterEqual(len(self.days('carol')), 21 - 3)

    def test_who_adds_the_same_gives_the_same(self):
        users = ('anna', 'boris', 'carol')
        self.month(users, size=5000)
        store = self.store(total_quota=400000, daily_address=10 ** 9, daily_installation=10 ** 9)
        for number in range(1, 40):
            for place, user in enumerate(users):
                self.add(store, number * 10 + place, user=user, computer='pc', log={'text': 'x' * 2000}, sessions=[], journal=[])
        left = [len(self.days(user)) for user in users]
        self.assertLess(max(left), 15)
        self.assertLessEqual(max(left) - min(left), 1, left)

    def test_who_is_new_in_a_full_folder_keeps_the_log(self):
        # Ordinary use has filled the folder: everybody gives as much as they add, and whoever has no old files must not give the new ones.
        old, numbers = ['user%d' % number for number in range(5)], itertools.count(1)
        store = self.store(total_quota=5 * 12000 * 10, daily_address=10 ** 9, daily_installation=10 ** 9)

        def a_day(day, users, times=3):
            for hour in range(times):
                for user in users:
                    self.add(store, next(numbers), user=user, computer='pc', log={'text': 'x' * 3500}, sessions=[], journal=[],
                             now=NOON + datetime.timedelta(days=day, hours=hour))
        for day in range(12):
            a_day(day, old)
        for day in range(12, 20):
            a_day(day, ['quiet'], 1)
            a_day(day, old + ['busy'])
            self.assertLessEqual(sum(tree(self.directory).values()), store.total_quota)
            for user in ('quiet', 'busy'):
                self.assertGreaterEqual(len(self.days(user)), min(day - 11, 7), (user, day))
        for user in old:
            self.assertGreaterEqual(len(self.days(user)), 7)

    def test_a_flood_under_small_names_takes_an_eighth(self):
        # Of a folder that is full already, and beyond what the honest ones add themselves.
        users = ['user%d' % number for number in range(5)]
        self.month(users, size=10000)
        store = self.store(total_quota=5 * 10000 * 20 + 20000, daily_address=10 ** 9, daily_installation=10 ** 9)
        for number in range(1, 700):
            self.add(store, number, user='made-up-%d' % number, log={'text': 'x' * 3000}, sessions=[], journal=[])
        self.assertGreater(number * 3000, 2 * store.total_quota)
        gone = 5 * 20 - sum(len(self.days(user)) for user in users)
        # A file has 10 KB. Added yesterday: one of each. Two hundredths more are made free than needed.
        self.assertLessEqual(gone * 10000, store.total_quota * (1 / 8 + 0.02) + 5 * 10000 + 10000)
        self.assertGreater(gone, 0)

    def test_what_nobody_has_added_lately_goes_oldest_first(self):
        # A quota made smaller: what one upload adds is not enough by far.
        for ago in range(5, 25):
            self.put('%s/pc/%s.log' % (('boris', 'carol')[ago % 2], (TODAY - datetime.timedelta(days=ago)).isoformat()), 20000)
        store = self.store(total_quota=100000)
        self.add(store, 1)
        self.assertEqual(self.days('anna'), ['2026-12-25'])
        self.assertEqual(sorted(self.days('boris') + self.days('carol')), ['2026-12-%d' % (25 - ago) for ago in (8, 7, 6, 5)])
        self.assertEqual((store.total, store.count), (sum(tree(self.directory).values()), len(tree(self.directory))))

    def test_without_names_of_users_every_computer_has_a_quota(self):
        store = self.store(user_quota=5000, total_quota=10 ** 9)
        for day in range(6):
            for number, computer in enumerate(('pc-1', 'pc-2')):
                self.add(store, 1 + day * 2 + number, user=(None, 'unknown')[day % 2], computer=computer, now=NOON + datetime.timedelta(days=day),
                         log={'text': 'x' * 999 + '\n'}, sessions=[], journal=[])
        names = tree(self.directory)
        for computer in ('pc-1', 'pc-2'):
            mine = [name for name in names if name.startswith('no-user/%s/' % computer) and name.endswith('.log')]
            self.assertEqual(len(mine), 3, names)
            self.assertLessEqual(store.sizes['no-user/' + computer], 5000)
        self.assertIn('no-user/pc-2/2026-12-30.log', names)
        # Counted the same way after a start.
        again = self.store(user_quota=5000, total_quota=10 ** 9)
        self.assertEqual(again.sizes, store.sizes)


class RateTest(unittest.TestCase):
    def test_so_many_in_ten_minutes(self):
        rate = log_server.Rate(2)
        self.assertEqual([rate.wait('a', now) for now in (0, 1)], [0, 0])
        self.assertEqual(rate.wait('a', 2), 598)
        self.assertEqual(rate.wait('b', 2), 0)
        self.assertEqual(rate.wait('a', 599.5), 1)
        # A refusal is not counted: the first one is free again after its ten minutes.
        self.assertEqual(rate.wait('a', 600.5), 0)
        self.assertEqual(rate.wait('a', 600.6), 1)
        self.assertEqual(rate.wait('a', 601.5), 0)

    def test_the_names_have_an_end(self):
        self.addCleanup(setattr, log_server, 'NAMES', log_server.NAMES)
        log_server.NAMES = 3
        rate = log_server.Rate(1)
        self.assertEqual([rate.wait(name, 0) for name in 'abc'], [0, 0, 0])
        self.assertEqual(rate.wait('d', 1), log_server.WINDOW)
        self.assertEqual(rate.wait('d', 601), 0)
        self.assertEqual(len(rate.times), 1)


class BudgetTest(unittest.TestCase):
    def test_so_many_bytes_in_a_day(self):
        budget = log_server.Budget(86400)  # comes back at one byte a second
        self.assertEqual(budget.wait('a', 86400, 0), 0)
        self.assertEqual(budget.wait('a', 86401, 0), 1)
        budget.take('a', 80000, 0)
        self.assertEqual([budget.wait('a', size, 0) for size in (6400, 6401, 86400)], [0, 1, 80000])
        self.assertEqual([budget.wait('a', 7000, now) for now in (599, 600)], [1, 0])
        self.assertEqual(budget.wait('b', 86400, 0), 0)
        budget.take('a', 7000, 600)
        self.assertEqual(budget.used('a', 600), 86400)
        # A clock that was set back gives nothing and takes nothing.
        self.assertEqual(budget.used('a', 100), 86400)
        self.assertEqual(budget.used('a', 87000), 0)

    def test_the_names_have_an_end(self):
        self.addCleanup(setattr, log_server, 'NAMES', log_server.NAMES)
        log_server.NAMES = 3
        budget = log_server.Budget(86400)
        for name in 'abc':
            self.assertEqual(budget.wait(name, 100, 0), 0)
            budget.take(name, 100, 0)
        self.assertEqual(budget.wait('d', 100, 99), log_server.WINDOW)
        self.assertEqual(budget.wait('a', 100, 99), 0)
        # What is worth nothing any more is forgotten.
        self.assertEqual(budget.wait('d', 100, 100), 0)
        self.assertEqual(budget.names, {})


class Server:
    """log_server.py as a process of its own on a free port of the loopback interface."""

    def __init__(self, *arguments, changes='', listen='127.0.0.1:0', directory=None, certificate=None, home=None):
        self.home = home or tempfile.TemporaryDirectory(prefix='log-server-')
        self.directory = directory or os.path.join(self.home.name, 'logs')
        self.certificate = certificate
        command = [str(kit / 'log_server.py')]
        if changes:  # the real program with other limits, so that the tests need not wait or send megabytes
            command = ['-c', 'import sys, log_server; %s; sys.exit(log_server.main())' % changes]
        if certificate:
            arguments = ('--cert', certificate, '--key', certificate[:-4] + '.key', *arguments)
        self.process = subprocess.Popen(
            [sys.executable, *command, '--dir', self.directory, '--listen', listen, *arguments],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=self.home.name,
            env={**os.environ, 'PYTHONPATH': str(kit), 'PYTHONDONTWRITEBYTECODE': '1', 'HOME': self.home.name, 'TMPDIR': self.home.name})
        started.append(self.process)
        guard = threading.Timer(60, self.process.kill)
        guard.start()
        line = self.process.stderr.readline()
        guard.cancel()
        found = re.fullmatch(r'Taking logs on (https?)://127\.0\.0\.1:(\d+) (.+)\n', line)
        if not found:
            self.process.kill()
            rest = self.process.stderr.read()
            self.end()
            raise AssertionError('The server did not start: ' + line + rest)
        self.scheme, self.port, self.said = found[1], int(found[2]), found[3]

    def stop(self):
        """Ends the server the ordinary way: exit code, printed lines, error output."""
        self.process.terminate()
        output, errors = self.process.communicate(timeout=30)
        return self.process.returncode, output.splitlines(), errors

    def end(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        for pipe in (self.process.stdout, self.process.stderr):
            pipe.close()
        self.home.cleanup()

    def ask(self, method='GET', path='/health', body=None, headers=None, timeout=30):
        """One request: the status, the headers and the JSON of the answer."""
        if self.certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            connection = http.client.HTTPSConnection('127.0.0.1', self.port, timeout=timeout, context=context)
        else:
            connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=timeout)
        try:
            if self.certificate:
                # As the program does with "keys": this certificate and no other, whatever its name and dates say.
                connection.connect()
                with open(self.certificate, encoding='ascii') as file:
                    assert connection.sock.getpeercert(True) == ssl.PEM_cert_to_DER_cert(file.read()), 'another certificate'
            connection.request(method, path, body, headers or {})
            answer = connection.getresponse()
            data = answer.read()
            return answer.status, answer.headers, json.loads(data) if data else None
        finally:
            connection.close()

    def send(self, value, path='/', **headers):
        status, _, answer = self.ask('POST', path, packed(value), {'Content-Type': 'application/json', 'Content-Encoding': 'deflate', **headers})
        return status, answer

    def connect(self):
        return socket.create_connection(('127.0.0.1', self.port), timeout=30)

    def records(self, name='anna/anna-macbook'):
        found = []
        for file in sorted(pathlib.Path(self.directory, name).glob('*.jsonl')):
            found += [json.loads(line) for line in file.read_text(encoding='utf-8').splitlines()]
        return found


def until_closed(connection, limit=60):
    """Everything the other side says until it closes, and the seconds that took."""
    before, said = time.monotonic(), b''
    connection.settimeout(limit)
    try:
        while True:
            more = connection.recv(4096)
            if not more:
                break
            said += more
    except socket.timeout:
        raise AssertionError('The server did not close the connection within %d s' % limit)
    except OSError:
        pass  # a reset is an end as well
    return said, time.monotonic() - before


def request(body, *lines):
    head = ['POST / HTTP/1.1', 'Host: logs.example.com', 'Content-Type: application/json', 'Content-Length: %d' % len(body), *lines]
    return '\r\n'.join(head + ['', '']).encode('ascii') + body


class ServerCase(unittest.TestCase):
    def start(self, *arguments, **settings):
        server = Server(*arguments, **settings)
        self.addCleanup(server.end)
        return server


class ServerTest(ServerCase):
    def test_an_upload_arrives_in_the_files(self):
        server = self.start()
        self.assertEqual(server.said, 'without TLS, for a proxy on this computer')
        before = datetime.datetime.now().astimezone().replace(microsecond=0)
        self.assertEqual(server.send(an_upload(1)), (200, {'stored': True, 'known': False}))
        after = datetime.datetime.now().astimezone()
        day = before.date().isoformat()
        # Midnight between two lines of a test is not worth a failure.
        self.assertIn(sorted(tree(server.directory)), [['.ids/%s' % name, 'anna/anna-macbook/%s.jsonl' % name, 'anna/anna-macbook/%s.log' % name]
                                                       for name in (day, after.date().isoformat())])
        records = server.records()
        self.assertEqual([record['record'] for record in records], ['upload', 'session', 'journal'])
        for record in records:
            self.assertEqual(record['address'], '127.0.0.1')
            self.assertTrue(before <= datetime.datetime.fromisoformat(record['received']) <= after, record['received'])
        self.assertEqual((records[0]['user'], records[0]['vpn']['address'], records[0]['reason']), ('anna', '10.20.200.7', 'connected'))
        text = next(pathlib.Path(server.directory, 'anna/anna-macbook').glob('*.log')).read_text(encoding='utf-8')
        self.assertRegex(text, r'\A=== \S+ 127\.0\.0\.1 upload 0{31}1 from 4096 skipped 0 ===\nfirst line\nsecond line\n\Z')
        code, lines, errors = server.stop()
        self.assertEqual((code, errors), (0, ''))
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], r'^\S+ 127\.0\.0\.1 anna/anna-macbook 23 bytes of log, 1 sessions, 1 journal$')
        # Nobody answers there any more.
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', server.port), timeout=5).close()

    def test_the_same_upload_is_stored_once(self):
        home = tempfile.TemporaryDirectory(prefix='log-server-')
        self.addCleanup(home.cleanup)
        directory = os.path.join(home.name, 'kept')
        server = self.start(directory=directory)
        self.assertEqual(server.send(an_upload(1)), (200, {'stored': True, 'known': False}))
        before = tree(directory)
        # The answer got lost on its way, the program sends it once more.
        self.assertEqual(server.send(an_upload(1)), (200, {'stored': True, 'known': True}))
        self.assertEqual(tree(directory), before)
        self.assertEqual(len(server.stop()[1]), 1)
        again = self.start(directory=directory)
        self.assertEqual(again.send(an_upload(1)), (200, {'stored': True, 'known': True}))
        self.assertEqual(tree(directory), before)
        self.assertEqual(again.send(an_upload(2)), (200, {'stored': True, 'known': False}))

    def test_any_path_takes_an_upload_and_health_is_asked_for(self):
        server = self.start()
        for number, path in enumerate(('/', '/logs', '/a/b/c?d=e', '/health'), 1):
            self.assertEqual(server.send(an_upload(number), path), (200, {'stored': True, 'known': False}))
        self.assertEqual(server.ask()[::2], (200, {'ok': True}))
        self.assertEqual(server.ask(path='/health?from=monitoring')[::2], (200, {'ok': True}))
        with server.connect() as connection:
            connection.sendall(b'HEAD /health HTTP/1.1\r\nHost: logs.example.com\r\n\r\n')
            said, _ = until_closed(connection)
        self.assertTrue(said.startswith(b'HTTP/1.1 200 OK\r\n') and said.endswith(b'\r\nContent-Length: 13\r\nConnection: close\r\n\r\n'), said)
        for path in ('/', '/logs', '/health/', '/healthy', '/anna/anna-macbook/' + datetime.date.today().isoformat() + '.log', '/../../etc/passwd'):
            self.assertEqual(server.ask(path=path)[::2], (404, {'error': 'only /health can be asked for'}))
        for method in ('PUT', 'DELETE', 'OPTIONS', 'PATCH'):
            status, headers, _ = server.ask(method, '/')
            self.assertEqual((status, headers['Allow']), (405, 'GET, HEAD, POST'))
        # Nothing of it stays open, and every answer says so.
        self.assertEqual(server.ask()[1]['Connection'], 'close')

    def test_health_says_that_nothing_can_be_stored(self):
        server = self.start()
        self.assertEqual(server.send(an_upload(1))[0], 200)
        os.chmod(server.directory, 0o500)
        self.addCleanup(os.chmod, server.directory, 0o700)
        self.assertEqual(server.ask()[::2], (503, {'ok': False}))
        # The program keeps what a 5xx did not take.
        self.assertEqual(server.send(an_upload(2, user='boris')), (500, {'error': 'cannot store now'}))
        os.chmod(server.directory, 0o700)
        self.assertEqual(server.send(an_upload(2, user='boris')), (200, {'stored': True, 'known': False}))
        self.assertEqual(server.ask()[::2], (200, {'ok': True}))

    def test_too_large(self):
        server = self.start()
        headers = {'Content-Type': 'application/json', 'Content-Encoding': 'deflate'}
        noise = os.urandom(log_server.BODY)
        # Exactly the limit is read, and is no upload.
        self.assertEqual(server.ask('POST', '/', noise, headers)[0], 400)
        # One more is not, and the sender hears why although it was still sending.
        for size in (log_server.BODY + 1, log_server.INFLATED, log_server.SWALLOW):
            status, _, answer = server.ask('POST', '/', noise * (size // len(noise)) + noise[:size % len(noise)], headers)
            self.assertEqual((status, answer), (413, {'error': 'more than 256 KiB'}), size)
        # The answer waits for the end of the body: a sender that is still writing would not hear it.
        with server.connect() as connection:
            data = request(noise + b'12', 'Content-Encoding: deflate')
            connection.sendall(data[:-1])
            connection.settimeout(1.5)
            with self.assertRaises(socket.timeout):
                connection.recv(100)
            connection.sendall(data[-1:])
            self.assertTrue(until_closed(connection)[0].startswith(b'HTTP/1.1 413 '))
        # More than anybody waits for: the answer comes without the body.
        with server.connect() as connection:
            connection.sendall(request(b'', 'Content-Encoding: deflate').replace(b'Content-Length: 0', b'Content-Length: %d' % (log_server.SWALLOW + 1)))
            said, _ = until_closed(connection)
        self.assertTrue(said.startswith(b'HTTP/1.1 413 '), said)
        # Small on the way, large afterwards.
        text = 'x' * log_server.INFLATED
        status, answer = server.send(an_upload(1, log={'text': text}))
        self.assertEqual((status, answer), (413, {'error': 'more than 1024 KiB when inflated'}))
        self.assertEqual(server.send(an_upload(2, log={'text': '\n' * (200 << 20)}))[0], 413)
        self.assertEqual(tree(server.directory), {})
        # Half of it, as the program sends it after a 413.
        self.assertEqual(server.send(an_upload(3, log={'text': text[:len(text) // 2]})), (200, {'stored': True, 'known': False}))
        _, lines, _ = server.stop()
        self.assertEqual(len([line for line in lines if ' refused 413 ' in line]), 7, lines)

    def test_what_cannot_be_read(self):
        server = self.start()
        good = json.dumps(an_upload()).encode()
        json_type = {'Content-Type': 'application/json'}
        cases = ((400, b'hello', json_type), (400, b'[]', json_type), (400, b'{"schema": 2}', json_type),
                 (400, good, {**json_type, 'Content-Encoding': 'deflate'}),
                 (415, zlib.compress(good), {**json_type, 'Content-Encoding': 'gzip'}),
                 # What a page in a browser may send to another site without asking.
                 (415, good, {}), (415, good, {'Content-Type': 'text/plain'}), (415, good, {'Content-Type': 'application/x-www-form-urlencoded'}),
                 (411, b'', {**json_type, 'Transfer-Encoding': 'chunked'}))
        for status, body, headers in cases:
            with self.subTest(status=status, headers=headers):
                got, _, answer = server.ask('POST', '/', body, headers)
                self.assertEqual((got, list(answer)), (status, ['error']))
        self.assertEqual(server.ask('POST', '/', good, {'Content-Type': 'Application/JSON; charset=utf-8'})[0], 200)
        raw = ((400, b'hello\r\n\r\n'), (400, b'POST /\r\n\r\n'), (400, b'POST / HTTP/2.0\r\n\r\n'), (400, b'POST / HTTP/1.1\r\nno colon\r\n\r\n'),
               (400, b'POST / HTTP/1.1\r\n folded: 1\r\n\r\n'), (411, b'POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n'),
               (411, b'POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n'), (411, b'POST / HTTP/1.1\r\nContent-Length: 1e3\r\n\r\n'),
               (411, b'POST / HTTP/1.1\r\nContent-Length: \xb2\r\n\r\n'), (400, b'POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n'),
               (431, b'POST / HTTP/1.1\r\nX: ' + b'x' * log_server.HEAD + b'\r\n\r\n'), (431, b'GET /' + b'x' * 20000),
               # Two ways to say where the body ends are one too many.
               (411, b'POST / HTTP/1.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello'))
        for status, data in raw:
            with self.subTest(data=data[:40]):
                with server.connect() as connection:
                    connection.sendall(data)
                    said, _ = until_closed(connection)
                self.assertTrue(said.startswith(b'HTTP/1.1 %d ' % status), said[:60])
        self.assertEqual(len(tree(server.directory)), 3)

    def test_an_installation_that_sends_too_often(self):
        server = self.start('--rate-installation', '2')
        self.assertEqual([server.send(an_upload(number))[0] for number in (1, 2)], [200, 200])
        status, headers, answer = server.ask('POST', '/', packed(an_upload(3)), {'Content-Type': 'application/json', 'Content-Encoding': 'deflate'})
        # Not 429: the program drops what a 4xx refused, and these lines are worth keeping.
        self.assertEqual((status, answer), (503, {'error': 'too many uploads from this installation'}))
        self.assertTrue(1 <= int(headers['Retry-After']) <= 600, headers['Retry-After'])
        self.assertEqual(len(server.records()), 6)
        # One that is stored already costs nothing and is answered as ever.
        self.assertEqual(server.send(an_upload(2)), (200, {'stored': True, 'known': True}))
        # Another installation is another matter.
        self.assertEqual(server.send(an_upload(4, installation='b' * 32))[0], 200)
        self.assertEqual(server.send(an_upload(5))[0], 503)

    def test_an_address_that_sends_too_often(self):
        server = self.start('--rate-address', '3')
        for number in (1, 2):
            self.assertEqual(server.send(an_upload(number, installation='%032x' % number))[0], 200)
        self.assertEqual(server.ask('POST', '/', b'hello', {'Content-Type': 'application/json'})[0], 400)  # counted as well
        status, headers, answer = server.ask('POST', '/', packed(an_upload(4)), {'Content-Type': 'application/json', 'Content-Encoding': 'deflate'})
        self.assertEqual((status, answer), (503, {'error': 'too many uploads from this address'}))
        self.assertTrue(1 <= int(headers['Retry-After']) <= 600)
        # Asking how it is costs nothing.
        for _ in range(5):
            self.assertEqual(server.ask()[0], 200)
        self.assertEqual(len(tree(server.directory)), 3)

    def test_a_sender_that_sends_too_much(self):
        # A kilobyte on its way, four megabytes in the file.
        evil = {'text': '\x7f' * 1000000}
        for option, why, other in (('--daily-address', 'too much from this address for one day', None),
                                   ('--daily-installation', 'too much from this installation for one day', 'b' * 32)):
            with self.subTest(option=option):
                server = self.start(option, '8')
                self.assertEqual([server.send(an_upload(number, log=evil))[0] for number in (1, 2)], [200, 200])
                body = packed(an_upload(3, log=evil))
                self.assertLess(len(body), 10000)
                status, headers, answer = server.ask('POST', '/', body, {'Content-Type': 'application/json', 'Content-Encoding': 'deflate'})
                self.assertEqual((status, answer), (503, {'error': why}))  # not 4xx: the program keeps the lines
                self.assertTrue(3600 < int(headers['Retry-After']) < 86400, headers['Retry-After'])
                self.assertEqual(server.send(an_upload(2, log=evil)), (200, {'stored': True, 'known': True}))
                if other:
                    self.assertEqual(server.send(an_upload(3, log=evil, installation=other))[0], 200)
                self.assertTrue([line for line in server.stop()[1] if line.endswith(' refused 503 ' + why)])

    def test_a_sender_that_asks_first(self):
        server = self.start()
        body = packed(an_upload(1))
        with server.connect() as connection:
            connection.sendall(request(body, 'Content-Encoding: deflate', 'Expect: 100-continue')[:-len(body)])
            connection.settimeout(30)
            self.assertEqual(connection.recv(100), b'HTTP/1.1 100 Continue\r\n\r\n')
            connection.sendall(body)
            self.assertTrue(until_closed(connection)[0].startswith(b'HTTP/1.1 200 OK\r\n'))
        self.assertEqual(len(server.records()), 3)
        # Too much is refused before it is sent.
        with server.connect() as connection:
            connection.sendall(b'POST / HTTP/1.1\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: 300000\r\n\r\n')
            self.assertTrue(until_closed(connection)[0].startswith(b'HTTP/1.1 413 '))

    def test_in_pieces(self):
        server = self.start()
        data = request(packed(an_upload(1)), 'Content-Encoding: deflate')
        with server.connect() as connection:
            for at in range(0, len(data), 97):
                connection.sendall(data[at:at + 97])
                time.sleep(0.01)
            said, _ = until_closed(connection)
        self.assertTrue(said.startswith(b'HTTP/1.1 200 OK\r\n'), said)
        self.assertTrue(said.endswith(b'\r\n\r\n{"stored": true, "known": false}\n'), said)
        # What comes behind the upload is not read as a part of it.
        with server.connect() as connection:
            connection.sendall(request(packed(an_upload(2)), 'Content-Encoding: deflate') + b'GET /health HTTP/1.1\r\n\r\n')
            said, _ = until_closed(connection)
        self.assertEqual(said.count(b'HTTP/1.1'), 1)
        self.assertEqual(len(server.records()), 6)

    def test_nobody_keeps_a_place_for_long(self):
        server = self.start(changes='log_server.LIMIT = 2')
        whole = request(packed(an_upload(1)), 'Content-Encoding: deflate')
        for begun in (b'', b'POST / HTTP/1.1\r\nContent-Type: application/json\r\n', whole[:-10]):
            with self.subTest(begun=begun[:20]):
                with server.connect() as connection:
                    connection.sendall(begun)
                    said, seconds = until_closed(connection)
                self.assertEqual(said, b'')
                self.assertTrue(1.5 < seconds < 40, seconds)
        # One byte a time does not make the time longer.
        with server.connect() as connection:
            before = time.monotonic()
            try:
                for byte in whole:
                    connection.sendall(bytes([byte]))
                    time.sleep(0.05)
                    if time.monotonic() - before > 40:
                        break
            except OSError:
                pass
            self.assertTrue(1.5 < time.monotonic() - before < 40)
        self.assertEqual(tree(server.directory), {})
        self.assertEqual(server.send(an_upload(1))[0], 200)

    def test_one_visitor_does_not_take_every_place(self):
        self.places_of_one_visitor(log_server.PER_CLIENT)

    def test_a_gateway_that_shows_all_under_one_address_may_have_more_places(self):
        self.places_of_one_visitor(9, '--connections-address', '9')

    def places_of_one_visitor(self, places, *arguments):
        server = self.start(*arguments)

        def hold():
            connection = server.connect()
            connection.sendall(b'POST / HTTP/1.1\r\n')
            return connection
        held = [hold() for _ in range(places - 1)]
        self.addCleanup(lambda: [connection.close() for connection in held])
        time.sleep(0.5)
        self.assertEqual(server.ask()[0], 200)  # the last place is free
        held.append(hold())

        def one_more():
            with server.connect() as connection:
                connection.sendall(b'GET /health HTTP/1.1\r\n\r\n')
                return until_closed(connection)
        deadline = time.monotonic() + 30
        while one_more()[0]:  # until every one of them has a worker, however busy the computer is
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.2)
            if select.select([held[-1]], [], [], 0)[0]:  # it came before the place of the visit before was free, and was closed
                held.pop().close()
                held.append(hold())
        for _ in range(3):
            said, seconds = one_more()
            self.assertEqual(said, b'')
            self.assertLess(seconds, 20)
        held.pop().close()
        deadline = time.monotonic() + 30
        while True:
            try:
                self.assertEqual(server.ask()[0], 200)
                break
            except (OSError, http.client.HTTPException):
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.2)

    def test_slow_senders_do_not_stand_in_the_way(self):
        # Four addresses with four connections each and one byte in every one of them: nobody else was answered for half a minute.
        server = self.start('--connections-address', '40')
        held = [server.connect() for _ in range(4 * log_server.PER_CLIENT)]
        self.addCleanup(lambda: [connection.close() for connection in held])
        for connection in held:
            connection.sendall(b'P')
        time.sleep(0.5)
        before = time.monotonic()
        self.assertEqual(server.ask(timeout=60)[0], 200)
        self.assertEqual(server.send(an_upload(1))[0], 200)
        self.assertLess(time.monotonic() - before, 10)

    def test_a_few_uploads_are_read_at_a_time(self):
        # However many arrive at once: each may take twenty megabytes of memory while it is read and stored.
        work = tempfile.TemporaryDirectory(prefix='log-server-')
        self.addCleanup(work.cleanup)
        store = log_server.Store(work.name)
        self.addCleanup(os.close, store.root)
        server = log_server.LogServer(store, per_installation=100)
        self.addCleanup(setattr, log_server, 'read_upload', log_server.read_upload)
        lock, inside, most, whole = threading.Lock(), [0], [0], log_server.read_upload

        def counted(*arguments):
            with lock:
                inside[0] += 1
                most[0] = max(most[0], inside[0])
            try:
                time.sleep(0.1)
                return whole(*arguments)
            finally:
                with lock:
                    inside[0] -= 1
        log_server.read_upload = counted
        answers = []

        def send(number):
            body = packed(an_upload(number))
            headers = {'content-length': str(len(body)), 'content-type': 'application/json', 'content-encoding': 'deflate'}
            answers.append(server.upload(None, ipaddress.ip_address('10.20.200.7'), headers, body))
        senders = [threading.Thread(target=send, args=(number,)) for number in range(1, 13)]
        for sender in senders:
            sender.start()
        for sender in senders:
            sender.join(60)
        self.assertEqual(answers, [{'stored': True, 'known': False}] * 12)
        self.assertEqual(most[0], log_server.AT_WORK)

    def test_only_from_the_addresses_named(self):
        for arguments in (('--allow', '10.20.200.0/22'), ('--deny', '127.0.0.0/8'), ('--allow', '127.0.0.0/8', '--deny', '127.0.0.1/32')):
            with self.subTest(arguments=arguments):
                server = self.start(*arguments)
                with server.connect() as connection:
                    connection.sendall(request(packed(an_upload(1)), 'Content-Encoding: deflate'))
                    self.assertEqual(until_closed(connection)[0], b'')
                with server.connect() as connection:
                    connection.sendall(b'GET /health HTTP/1.1\r\n\r\n')
                    self.assertEqual(until_closed(connection)[0], b'')
                self.assertEqual(tree(server.directory), {})
                # And not a line about it: whoever is refused comes again and again.
                self.assertEqual(server.stop()[1], [])
        server = self.start('--allow', '10.20.200.0/22', '--allow', '127.0.0.0/8', '--deny', '127.0.0.2/32')
        self.assertEqual(server.send(an_upload(1))[0], 200)

    def test_behind_a_proxy(self):
        server = self.start('--real-ip-header', 'X-Real-IP', '--allow', '10.20.200.0/22', '--allow', '2001:db8::/32', '--rate-address', '2')
        self.assertEqual(server.send(an_upload(1), **{'X-Real-IP': '10.20.200.9'})[0], 200)
        self.assertEqual(server.send(an_upload(2), **{'x-real-ip': '2001:db8::9'})[0], 200)
        self.assertEqual([record['address'] for record in server.records() if record['record'] == 'upload'], ['10.20.200.9', '2001:db8::9'])
        # Each laptop is counted for itself, not all of them as the proxy.
        self.assertEqual(server.send(an_upload(3), **{'X-Real-IP': '10.20.200.9'})[0], 200)
        self.assertEqual(server.send(an_upload(4), **{'X-Real-IP': '10.20.200.9'})[0], 503)
        self.assertEqual(server.send(an_upload(4), **{'X-Real-IP': '10.20.200.10'})[0], 200)
        # Whoever may not send gets no answer through the proxy either: it says 502, and the laptop keeps its lines.
        for lines in (('X-Real-IP: 192.0.2.1',), ('X-Real-IP: 10.20.200.9, 192.0.2.1',), ('X-Real-IP: nobody',), ()):
            with server.connect() as connection:
                connection.sendall(request(packed(an_upload(5)), 'Content-Encoding: deflate', *lines))
                self.assertEqual(until_closed(connection)[0], b'', lines)
        self.assertEqual(len([record for record in server.records() if record['record'] == 'upload']), 4)
        # The proxy has as many connections as it needs.
        held = [server.connect() for _ in range(log_server.PER_CLIENT + 2)]
        self.addCleanup(lambda: [connection.close() for connection in held])
        time.sleep(0.5)
        self.assertEqual(server.ask(headers={'X-Real-IP': '10.20.200.9'})[0], 200)

    def test_without_a_proxy_the_header_says_nothing(self):
        server = self.start()
        self.assertEqual(server.send(an_upload(1), **{'X-Real-IP': '10.20.200.9', 'X-Forwarded-For': '10.20.200.9'})[0], 200)
        self.assertEqual(server.records()[0]['address'], '127.0.0.1')

    def test_refusals_do_not_fill_the_output(self):
        server = self.start(changes='log_server.REFUSALS = 5')
        before = time.monotonic()
        for _ in range(40):
            self.assertEqual(server.ask(path='/nothing')[0], 404)
        minutes = int((time.monotonic() - before) // 60) + 2  # those the test has run in, on a busy computer more than two
        self.assertEqual(server.send(an_upload(1))[0], 200)
        _, lines, _ = server.stop()
        refusals = [line for line in lines if ' refused 404 ' in line]
        self.assertTrue(5 <= len(refusals) <= 5 * minutes, lines)
        self.assertTrue(any(line.endswith('(more refusals in this minute are not printed)') for line in refusals))
        self.assertEqual(len(lines), len(refusals) + 1)

    def test_what_is_too_old_goes_while_it_runs(self):
        home = tempfile.TemporaryDirectory(prefix='log-server-')
        self.addCleanup(home.cleanup)
        directory = pathlib.Path(home.name, 'kept')
        old = directory / 'anna/pc' / ((datetime.date.today() - datetime.timedelta(days=40)).isoformat() + '.log')
        old.parent.mkdir(parents=True)
        old.write_text('old\n')
        server = self.start('--days', '45', changes='log_server.TIDY = 0.3', directory=str(directory))
        self.assertTrue(old.exists())
        recent = old.with_name((datetime.date.today() - datetime.timedelta(days=50)).isoformat() + '.log')
        recent.write_text('older\n')
        deadline = time.monotonic() + 60
        while recent.exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.1)
        self.assertTrue(old.exists())
        self.assertEqual(server.stop()[::2], (0, ''))
        # With the days it has without being told, the first one goes at the start.
        self.start(directory=str(directory))
        self.assertFalse(old.exists())

    def test_quotas_from_the_command_line(self):
        megabyte = 'x' * 1023 + '\n'
        megabyte = megabyte * ((1000 << 10) // len(megabyte))
        most = lambda server, prefix: sum(size for name, size in tree(server.directory).items() if name.startswith(prefix))
        server = self.start('--quota-user', '8', '--quota-total', '100')
        seen = []
        for number in range(1, 13):
            self.assertEqual(server.send(an_upload(number, installation='%032x' % number, log={'text': megabyte}))[0], 200)
            seen.append(most(server, 'anna/'))
        self.assertTrue(7 << 20 < max(seen) <= 8 << 20, seen)
        self.assertLess(seen[-1], 5 << 20)  # it began anew on the way
        server = self.start('--quota-user', '8', '--quota-total', '10')
        seen = []
        for number in range(1, 13):
            value = an_upload(number, installation='%032x' % number, user='user%d' % (number % 3), log={'text': megabyte})
            self.assertEqual(server.send(value)[0], 200)
            seen.append(most(server, ''))
        self.assertTrue(8 << 20 < max(seen) <= 10 << 20, seen)

    def test_it_ends_when_told_and_leaves_nothing_cut_off(self):
        server = self.start()
        stop = threading.Event()
        answers = []

        def send(first):
            number = first
            while not stop.is_set():
                number += 1
                try:
                    answers.append((number, server.send(an_upload(number, installation='%032x' % first, log={'text': 'line\n' * 20000}))[0]))
                except (OSError, http.client.HTTPException):
                    return
        senders = [threading.Thread(target=send, args=(first * 1000,)) for first in (1, 2, 3)]
        for sender in senders:
            sender.start()
        deadline = time.monotonic() + 60
        while not answers:  # a busy computer needs its time for the first one
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.1)
        time.sleep(1)
        code, _, errors = server.stop()
        stop.set()
        for sender in senders:
            sender.join(60)
        self.assertEqual((code, errors), (0, ''))
        text = next(pathlib.Path(server.directory, 'anna/anna-macbook').glob('*.log')).read_text(encoding='utf-8')
        stored = re.findall(r'^=== \S+ \S+ upload ([0-9a-f]{32}) ', text, re.M)
        # Every upload that is in the file is there whole, and is known as stored.
        self.assertEqual(text.count('line\n'), 20000 * len(stored))
        known = pathlib.Path(server.directory, '.ids').glob('*')
        self.assertEqual(sorted(stored), sorted(line for file in known for line in file.read_text().split()))
        self.assertGreaterEqual(len(stored), len([number for number, status in answers if status == 200]))
        self.assertGreater(len(stored), 0)


class TlsTest(ServerCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.TemporaryDirectory(prefix='log-server-keys-')
        cls.addClassCleanup(cls.work.cleanup)
        cls.certificate = os.path.join(cls.work.name, 'logs.crt')
        made = run_make_key(cls.work.name)
        assert made.returncode == 0, made.stderr
        cls.value = re.search(r'"keys": \["([0-9a-f]{64})"\]', made.stdout)[1]

    def test_an_upload_over_https_and_the_value_for_office_json(self):
        server = self.start(certificate=self.certificate)
        self.assertEqual(server.scheme, 'https')
        self.assertEqual(server.said, 'with the key ' + self.value)  # what the script has printed for office.json
        self.assertEqual(server.ask()[::2], (200, {'ok': True}))
        self.assertEqual(server.send(an_upload(1)), (200, {'stored': True, 'known': False}))
        self.assertEqual(server.send(an_upload(2, log={'text': 'x' * log_server.INFLATED}))[0], 413)
        self.assertEqual(server.ask('POST', '/', os.urandom(log_server.BODY + 1), {'Content-Type': 'application/json'})[0], 413)
        self.assertEqual(len(server.records()), 3)
        self.assertEqual(server.stop()[::2], (0, ''))

    def test_nothing_without_tls_and_nothing_old(self):
        server = self.start(certificate=self.certificate)
        with server.connect() as connection:
            connection.sendall(request(packed(an_upload(1)), 'Content-Encoding: deflate'))
            self.assertNotIn(b'HTTP/1.1', until_closed(connection)[0])
        self.assertEqual(tree(server.directory), {})
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with server.connect() as plain, context.wrap_socket(plain) as tls:
            self.assertIn(tls.version(), ('TLSv1.2', 'TLSv1.3'))
        self.assertEqual(log_server.tls_context(self.certificate, self.certificate[:-4] + '.key').minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_a_visitor_that_stops_in_the_greeting(self):
        server = self.start(certificate=self.certificate, changes='log_server.LIMIT = 2')
        with server.connect() as connection:
            connection.sendall(b'\x16\x03\x01')
            _, seconds = until_closed(connection)
        self.assertTrue(1.5 < seconds < 40, seconds)
        self.assertEqual(server.ask()[0], 200)

    def test_the_library_of_the_program(self):
        # The program speaks TLS with GnuTLS; its own tool does the same here.
        tool = os.environ.get('OCGUI_GNUTLS_CLI') or shutil.which('gnutls-cli') or '/opt/homebrew/bin/gnutls-cli'
        if not os.access(tool, os.X_OK):
            self.skipTest('no gnutls-cli on this computer')
        server = self.start(certificate=self.certificate)
        asked = subprocess.run([tool, '--insecure', '--priority', 'NORMAL:%COMPAT', '--port', str(server.port), '127.0.0.1'],
                               input=request(packed(an_upload(1)), 'Content-Encoding: deflate', 'Connection: close'), capture_output=True, timeout=60)
        self.assertIn(b'HTTP/1.1 200 OK', asked.stdout, asked.stderr)
        self.assertIn(b'{"stored": true, "known": false}', asked.stdout)
        self.assertEqual(len(server.records()), 3)


class StartTest(unittest.TestCase):
    def run_server(self, *arguments, changes='pass', folder=True):
        with tempfile.TemporaryDirectory(prefix='log-server-') as home:
            command = ['-c', 'import os, sys, log_server; %s; sys.exit(log_server.main())' % changes]
            if folder and '--dir' not in arguments:
                arguments = ('--dir', os.path.join(home, 'logs'), *arguments)
            if '--listen' not in arguments:  # should it start after all: not on a port that others know
                arguments = ('--listen', '127.0.0.1:0', *arguments)
            process = subprocess.Popen([sys.executable, *command, *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       text=True, cwd=home, env={**os.environ, 'PYTHONPATH': str(kit), 'PYTHONDONTWRITEBYTECODE': '1'})
            started.append(process)
            try:
                output, errors = process.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise AssertionError('The server started with %s' % (arguments,))
            return process.returncode, output, errors, os.path.exists(os.path.join(home, 'logs'))

    def test_what_it_does_not_start_with(self):
        with tempfile.TemporaryDirectory(prefix='log-server-') as work:
            open_to_all = os.path.join(work, 'open')
            os.mkdir(open_to_all)
            os.chmod(open_to_all, 0o777)
            a_file = os.path.join(work, 'file')
            pathlib.Path(a_file).write_text('not a certificate')
            cases = ((('--listen', '192.0.2.1:0'), 1, 'the logs would travel unprotected to 192.0.2.1'),
                     (('--listen', '127.0.0.1:0', '--listen', '[2001:db8::7]:0'), 1, 'unprotected to 2001:db8::7'),
                     (('--listen', '0.0.0.0:0'), 1, 'unprotected to 0.0.0.0'),
                     (('--cert', a_file), 1, '--cert and --key go together'), (('--key', a_file), 1, '--cert and --key go together'),
                     (('--cert', a_file, '--key', os.path.join(work, 'missing')), 1, 'missing'),
                     (('--cert', a_file, '--key', a_file), 1, 'do not belong together, or one of them is damaged'),
                     (('--quota-user', '50', '--quota-total', '49'), 1, '--quota-total is smaller than --quota-user'),
                     (('--dir', open_to_all), 1, 'everybody on this computer can write into'),
                     (('--dir', a_file), 1, a_file),
                     (('--quota-user', '7'), 2, 'is not a number from 8 on'), (('--days', '0'), 2, 'from 1 on'), (('--days', '-5'), 2, ''),
                     (('--files', '10'), 2, 'from 100 on'), (('--rate-address', 'many'), 2, 'is not a number'), (('--daily-address', '7'), 2, 'from 8 on'),
                     (('--daily-installation', '7'), 2, 'from 8 on'), (('--connections-address', '0'), 2, 'from 1 on'), (('--rate-installation', '0'), 2, ''),
                     (('--listen', 'logs.example.com:8514'), 2, 'is not an address and a port'), (('--listen', '127.0.0.1'), 2, ''),
                     (('--allow', 'office'), 2, 'is not an address range'), (('--real-ip-header', 'X Real IP'), 2, 'is not the name of a header'),
                     (('--real-ip-header', ''), 2, ''))
            for arguments, code, message in cases:
                with self.subTest(arguments=arguments):
                    got, output, errors, made = self.run_server(*arguments)
                    self.assertEqual((got, output), (code, ''), errors)
                    self.assertIn(message, errors)
                    self.assertNotIn('Traceback', errors)
                    self.assertNotIn('Taking logs', errors)
                    self.assertEqual(errors.startswith('Cannot start: '), code == 1)
        code, output, errors, made = self.run_server(changes='log_server.main = lambda: 0')
        self.assertEqual((code, output, errors, made), (0, '', '', False))
        code, output, errors, made = self.run_server(folder=False)
        self.assertEqual((code, output, made), (2, '', False))
        self.assertIn('--dir', errors)

    def test_never_as_root(self):
        code, output, errors, made = self.run_server(changes='os.geteuid = lambda: 0')
        self.assertEqual((code, output, made), (1, '', False))
        self.assertIn('this is root', errors)

    def test_the_folder_is_made_for_the_user_and_its_group(self):
        with tempfile.TemporaryDirectory(prefix='log-server-') as work:
            server = Server(directory=os.path.join(work, 'a', 'b'), changes='import os; os.umask(0)')
            self.addCleanup(server.end)
            self.assertEqual(stat.S_IMODE(os.stat(server.directory).st_mode), 0o750)
            self.assertEqual(server.stop()[::2], (0, ''))

    def test_the_address_given_is_listened_on_and_no_other(self):
        server = Server(listen='127.0.0.1:0')
        self.addCleanup(server.end)
        self.assertEqual(server.ask()[0], 200)
        for family, address in ((socket.AF_INET6, '::1'),):
            try:
                with socket.socket(family, socket.SOCK_STREAM) as connection:
                    connection.settimeout(5)
                    self.assertNotEqual(connection.connect_ex((address, server.port)), 0)
            except OSError:
                pass  # no IPv6 on this computer


class ExamplesTest(ServerCase):
    def test_the_service_of_systemd_starts_what_exists(self):
        unit = (kit / 'vpn-log-server.service').read_text(encoding='utf-8')
        command = re.search(r'^ExecStart=(.+)$', unit, re.M)[1].split()
        self.assertEqual(command[:2], ['/usr/bin/python3', '/opt/vpn-log-server/log_server.py'])
        options = command[2:]
        self.assertEqual(options[options.index('--dir') + 1], '/var/lib/' + re.search(r'^StateDirectory=(\S+)$', unit, re.M)[1])
        self.assertEqual(re.search(r'^User=(\S+)$', unit, re.M)[1], 'vpnlogs')
        self.assertIn('--allow', options)
        self.assertNotIn('sudo', unit)
        # The same options, with a folder, a certificate and an address of this computer.
        work = tempfile.TemporaryDirectory(prefix='log-server-')
        self.addCleanup(work.cleanup)
        self.assertEqual(run_make_key(work.name).returncode, 0)
        # The names the script gives its files are the names the service looks for.
        self.assertEqual([os.path.basename(options[options.index(name) + 1]) for name in ('--cert', '--key')], ['logs.crt', 'logs.key'])
        local = {'--dir': None, '--listen': None, '--cert': None, '--key': None, '--allow': '127.0.0.0/8'}
        rest = []
        while options:
            name = options.pop(0)
            self.assertIn(name, local)
            options.pop(0)
            if local[name]:
                rest += [name, local[name]]
        self.assertEqual(rest, ['--allow', '127.0.0.0/8'])
        server = self.start(*rest, certificate=os.path.join(work.name, 'logs.crt'))
        self.assertEqual(server.send(an_upload(1)), (200, {'stored': True, 'known': False}))

    def nginx_example(self):
        return (kit / 'nginx-logs.conf').read_text(encoding='utf-8')

    def test_the_example_for_nginx_has_the_limits_of_the_server(self):
        example = self.nginx_example()
        directives = re.sub(r'#.*', '', example)
        self.assertIn('client_max_body_size %dk;' % (log_server.BODY // 1024), directives)
        self.assertIn('proxy_set_header X-Real-IP $remote_addr;', directives)
        self.assertIn('ssl_protocols TLSv1.2 TLSv1.3;', directives)
        port = re.search(r'proxy_pass http://127\.0\.0\.1:(\d+);', directives)[1]
        # The header of the example tells how to start the server for it.
        self.assertIn('--listen 127.0.0.1:%s --real-ip-header X-Real-IP' % port, example)
        self.assertNotEqual(port, re.search(r'listen (\d+) ssl;', directives)[1])

    def test_the_example_in_a_real_nginx(self):
        nginx = shutil.which('nginx') or ('/usr/sbin/nginx' if os.path.exists('/usr/sbin/nginx') else None)
        if not nginx:
            self.skipTest('no nginx on this computer')
        work = tempfile.TemporaryDirectory(prefix='log-server-nginx-')
        self.addCleanup(work.cleanup)
        folder = pathlib.Path(work.name)
        self.assertEqual(run_make_key(work.name).returncode, 0)
        server = self.start('--real-ip-header', 'X-Real-IP', '--allow', '127.0.0.0/8')
        with socket.socket() as free:
            free.bind(('127.0.0.1', 0))
            port = free.getsockname()[1]
        example = self.nginx_example()
        example = example.replace('listen 8514 ssl;', 'listen 127.0.0.1:%d ssl;' % port)
        example = re.sub(r'/etc/nginx/vpn-logs/', str(folder) + '/', example)
        example = re.sub(r'proxy_pass http://127\.0\.0\.1:\d+;', 'proxy_pass http://127.0.0.1:%d;' % server.port, example)
        (folder / 'nginx.conf').write_text('daemon off;\nmaster_process off;\npid "%s/pid";\nerror_log stderr;\nevents {}\nhttp {\n'
                                           'client_body_temp_path "%s/body";\nproxy_temp_path "%s/proxy";\n%s\n}\n' % (folder, folder, folder, example))
        proxy = subprocess.Popen([nginx, '-p', str(folder), '-c', str(folder / 'nginx.conf')], stderr=subprocess.PIPE, text=True)
        started.append(proxy)
        try:
            for _ in range(100):
                try:
                    socket.create_connection(('127.0.0.1', port), timeout=1).close()
                    break
                except OSError:
                    self.assertIsNone(proxy.poll(), 'nginx refused the example')
                    time.sleep(0.1)
            front = Server.__new__(Server)
            front.certificate, front.port = str(folder / 'logs.crt'), port
            self.assertEqual(front.ask()[::2], (200, {'ok': True}))
            self.assertEqual(front.send(an_upload(1)), (200, {'stored': True, 'known': False}))
            self.assertEqual(server.records()[0]['address'], '127.0.0.1')
            # The limit of nginx is the limit of the server: the laptop hears the same 413.
            self.assertEqual(front.ask('POST', '/', os.urandom(log_server.BODY + 1), {'Content-Type': 'application/json'})[0], 413)
            # The header of a visitor is not the word of nginx.
            self.assertEqual(front.send(an_upload(2), **{'X-Real-IP': '10.20.200.9'})[0], 200)
            self.assertEqual([record['address'] for record in server.records() if record['record'] == 'upload'], ['127.0.0.1'] * 2)
        finally:
            proxy.terminate()
            _, errors = proxy.communicate(timeout=30)
            print(errors, file=sys.stderr)


class DocumentsTest(ServerCase):
    """README.md of the server: Russian first, English below, and both say the same."""

    @classmethod
    def setUpClass(cls):
        cls.readme = (kit / 'README.md').read_text(encoding='utf-8')
        cls.russian, cls.english = cls.readme.split('\n---\n')

    def test_links_lead_somewhere(self):
        def anchors(path):
            headings = re.findall(r'^#+ (.+)$', re.sub(r'^```.*?^```$', '', path.read_text(encoding='utf-8'), flags=re.M | re.S), re.M)
            return {re.sub(r'[^\w -]', '', heading.lower()).replace(' ', '-') for heading in headings}
        for name in ('contrib/log-server/README.md', 'README.md', 'README.ru.md'):
            path = root / name
            targets = re.findall(r'\]\(([^)\s]+)\)', path.read_text(encoding='utf-8'))
            if name != 'contrib/log-server/README.md':
                self.assertTrue([target for target in targets if 'contrib/log-server/README.md' in target], name)
            for target in targets:
                if ':' in target:
                    continue
                with self.subTest(document=name, link=target):
                    file, _, anchor = target.partition('#')
                    linked = path.parent / file if file else path
                    self.assertTrue(linked.exists())
                    if anchor:
                        self.assertIn(anchor, anchors(linked))

    def test_both_languages_have_the_same_parts(self):
        def parts(text):
            return ([len(heading) for heading in re.findall(r'^(#+) ', re.sub(r'^```.*?^```$', '', text, flags=re.M | re.S), re.M)],
                    re.findall(r'^```(\w*)$', text, re.M), len(re.findall(r'^\| ', text, re.M)),
                    sorted(re.findall(r'`(--[a-z-]+)', text)), sorted(re.findall(r'\b[1-5]\d\d\b', re.sub(r'^```.*?^```$', '', text, flags=re.M | re.S))))
        self.assertEqual(parts(self.russian), parts(self.english))
        # What is typed is the same in both.
        blocks = lambda text: [block for block in re.findall(r'^```\w*\n(.*?)^```$', text, re.M | re.S) if not re.search('[а-яА-Я]', block)]
        self.assertGreater(len(blocks(self.russian)), 5)
        self.assertEqual(blocks(self.russian), [block for block in blocks(self.english) if block in blocks(self.russian)])
        self.assertFalse(re.search('[а-яА-Я]', self.english))

    def test_every_option_with_the_number_it_has_without_being_told(self):
        asked = subprocess.run([sys.executable, str(kit / 'log_server.py'), '--help'], capture_output=True, text=True, timeout=60,
                               env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'COLUMNS': '4000'})
        self.assertEqual((asked.returncode, asked.stderr), (0, ''))
        options = re.findall(r'^  (--[a-z-]+)(?: [A-Z:]+)?\s+(.*)$', asked.stdout, re.M)  # a long name has its words in the next line
        self.assertEqual(len(options), 16, asked.stdout)
        for language in (self.russian, self.english):
            for option, explained in options:
                with self.subTest(option=option):
                    row = re.search(r'^\|.*`%s[ `].*$' % option, language, re.M)
                    self.assertTrue(row, option)
                    number = re.search(r'\(default: (\d+)\)', explained)
                    if number:
                        self.assertRegex(row[0], r'\b%s\b' % number[1])

    def test_the_limits_are_those_of_the_server(self):
        limits = (('| %d КиБ | 413 |', '| %d KiB | 413 |', log_server.BODY >> 10), ('| %d МиБ | 413 |', '| %d MiB | 413 |', log_server.INFLATED >> 20),
                  ('| %d КиБ | 431 |', '| %d KiB | 431 |', log_server.HEAD >> 10), ('| %d секунд |', '| %d seconds |', log_server.LIMIT),
                  ('адреса сразу | %d,', 'address at a time | %d,', log_server.PER_CLIENT),
                  ('сервера %d места', 'has %d places', log_server.WORKERS),
                  ('подключения в одной отправке | %d |', 'attempts in one upload | %d |', log_server.SESSIONS),
                  ('офиса в одной отправке | %d |', 'journal in one upload | %d |', log_server.JOURNAL),
                  ('установки за %d минут', 'installation in %d minutes', log_server.WINDOW // 60),
                  ('адреса за %d минут', 'address in %d minutes', log_server.WINDOW // 60), ('раз в %s', 'once an %s', {3600: 'час'}[log_server.TIDY]))
        store = inspect.signature(log_server.Store).parameters
        daily, everybody, days = (store[name].default for name in ('daily_address', 'total_quota', 'days'))
        limits += (('ещё %d КБ', '%d KB more', log_server.NEW_FILE >> 10), ('не больше %d ГБ', 'no more than %d GB', round(daily * days / (1 << 30))),
                   ('ГБ из %d,', 'GB of the %d\n', everybody >> 30),
                   ('можно вытеснить за %s дня', 'pushed out in %s days', math.ceil(store['user_quota'].default / daily)),
                   ('С %s адресов', 'From %s addresses', math.ceil(everybody / (daily * days))))
        limits += (('с\n  %s можно занять', 'from\n  %s all', log_server.WORKERS // log_server.PER_CLIENT),)
        limits += (('больше %s части папки', 'more than %s of the folder has', log_server.FRESH), ('больше чем на %s часть папки', 'more than %s of the folder in', -log_server.FRESH))
        words = {'час': ('час', 'hour'), 4: ('четыре', 'four'), 6: ('шести', 'six'), 16: ('шестнадцати', 'sixteen'), 8: ('восьмой', 'an eighth'), -8: ('восьмую', 'an eighth')}
        for russian, english, number in limits:
            in_russian, in_english = words[number] if '%s' in russian else (number, number)
            self.assertIn(russian % in_russian, self.russian)
            self.assertIn(english % in_english, self.english)
        for language in (self.russian, self.english):
            answers = re.findall(r'^\| (\d{3}) \|', language, re.M)
            self.assertEqual(sorted(map(int, answers)), sorted(log_server.REASONS))

    def test_the_upload_made_by_hand_is_taken(self):
        made = set(re.findall(r"--data-binary '(\{.*?\})'", self.readme))
        self.assertEqual(len(made), 1)
        server = self.start()
        for known in (False, True):
            status, _, answer = server.ask('POST', '/', made.copy().pop().encode(), {'Content-Type': 'application/json'})
            self.assertEqual((status, answer), (200, {'stored': True, 'known': known}))
            self.assertIn('{"stored": true, "known": %s}' % str(known).lower(), self.russian)
            self.assertIn('{"stored": true, "known": %s}' % str(known).lower(), self.english)
        self.assertEqual(sorted(name.rpartition('/')[0] for name in tree(server.directory)), ['.ids', 'test/test', 'test/test'])
        text = next(pathlib.Path(server.directory, 'test/test').glob('*.log')).read_text()
        self.assertTrue(text.endswith(' ===\nhello\n'))

    def test_the_tree_shown_is_the_tree_made(self):
        for language in (self.russian, self.english):
            for name in ('anna/', 'anna-macbook/', '2026-12-25.log', '2026-12-25.jsonl', 'no-user/', '.ids/'):
                self.assertIn(name, language)
        # The lines shown as an example are lines the server writes.
        text, records = log_server.to_files(read(an_upload(1)), '10.20.200.7', '2026-12-25T12:00:00+00:00')
        self.assertIn(text.decode().splitlines()[0], self.readme)
        self.assertIn(records.decode().splitlines()[1], self.readme)

    def test_the_programs_named_are_there(self):
        for language in (self.russian, self.english):
            named = set(re.findall(r'(?:sh|python3) ([\w.-]+\.(?:sh|py))\b', language))
            self.assertEqual(named, {'make-key.sh', 'log_server.py'})
            for name in named:
                self.assertTrue(os.access(kit / name, os.X_OK), name)
            # The files the script makes are the files the server is started with.
            self.assertIn('--cert logs.crt --key logs.key', language)
            self.assertIn('`logs.key`', language)

    def test_the_line_in_the_list_of_changes(self):
        changes = (root / 'CHANGELOG.md').read_text(encoding='utf-8')
        latest = changes.split('\n## ')[1]
        self.assertTrue(latest.startswith(('v1.7.0\n', '[v1.7.0](')))
        self.assertTrue([line for line in latest.splitlines() if line.startswith('- ') and 'contrib/log-server' in line])


def tearDownModule():
    left = [process.pid for process in started if process.poll() is None]
    for process in started:
        if process.poll() is None:
            process.kill()
    assert not left, 'Servers of this test were still running: %s' % left


if __name__ == '__main__':
    unittest.main()
