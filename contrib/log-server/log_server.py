#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Log server: keeps the logs that OpenConnect Kill Switch sends through the VPN.

    python3 log_server.py --dir /var/lib/vpn-logs --cert logs.crt --key logs.key \\
        --listen 10.20.0.7:8514 --allow 10.20.200.0/22

A laptop sends one POST with JSON, deflated, after it has connected and then
every two hours. The server checks it and adds it to the files of that user,
computer and day: DIR/USER/COMPUTER/2026-12-25.log is the log of the service as
text, 2026-12-25.jsonl next to it has one JSON line for the upload, for every
connection attempt and for every entry of the office journal. Each says when
it arrived and from which address.

It needs Python 3.8 or newer and nothing else, runs as an ordinary user, and
the folder never grows without end: files older than --days are deleted, a
user or the whole folder over its quota gives old files for the new ones, and
nobody adds more than so many megabytes a day. README.md next to this file
explains the rest.
"""
import argparse
import collections
import datetime
import hashlib
import heapq
import ipaddress
import json
import math
import os
import queue
import re
import signal
import socket
import ssl
import stat
import sys
import threading
import time
import zlib

WORKERS = 64             # connections served at once on every address listened on; the next ones wait for their turn
AT_WORK = 4              # uploads unpacked, read and stored at once: only these take memory, and a slow sender is none of them
PER_CLIENT = 4           # how many of them one visitor may have without --connections-address
LIMIT = 30               # seconds for one connection, whatever the visitor does or does not do
HEAD = 8 * 1024          # the request line and the headers
BODY = 256 * 1024        # an upload as it travels
INFLATED = 1024 * 1024   # and as it is afterwards: what inflates to more is a bomb
SWALLOW = 2 * INFLATED   # a body that is too long is still read up to here, so that the answer 413 is heard
DEPTH = 16               # lists and objects inside each other
PIECES = 50000           # and how many of them one upload may have
SESSIONS = 100           # connection attempts in one upload; of more, the newest are kept
JOURNAL = 2000           # entries of the office journal in one upload; likewise
WINDOW = 600             # seconds over which the uploads of an installation and of an address are counted
NAMES = 100000           # installations and addresses that are counted at one time
FRESH = 8                # of a full folder one part in so many may be filled since yesterday at the cost of the oldest files
NEW_FILE = 50 * 1024     # what a new file costs of the megabytes a day besides its contents: its share of 10 GB in 200000 files
IDS = 200000             # uploads remembered, so that none is stored twice
TIDY = 3600              # seconds between two rounds of deleting what is too old
REFUSALS = 30            # refusals printed in one minute; whoever is refused comes again and again
NOBODY, NOWHERE = 'no-user', 'no-computer'  # folders of uploads that name no user, no computer
KNOWN = '.ids'           # the folder with the ids of the uploads of every day

HEX = re.compile(r'[0-9A-Fa-f]{32}')
SAFE = re.compile(r'[a-z0-9_@][a-z0-9._@-]{0,63}')
DAY = re.compile(r'\d{4}-\d{2}-\d{2}')
DAY_FILE = re.compile(r'(\d{4}-\d{2}-\d{2})\.(?:log|jsonl)')
# One mark at a time, and no repetition: an expression for a whole string keeps
# notes about every backslash in it, a hundred megabytes for one of data.
MARK = re.compile(r'\\.|["\[\]{}]', re.S)
# What a terminal obeys: everything below a space but the tab and the end of a line, and 0x7f to 0x9f.
UNSEEN = {code: '\\x%02x' % code for code in [*range(9), 11, 12, *range(13, 32), *range(127, 160)]}
# What JSON may have as it is and a line in a file may not: the same, and two more ends of a line.
QUOTED = {code: '\\u%04x' % code for code in [*range(127, 160), 0x2028, 0x2029]}
REASONS = {200: 'OK', 400: 'Bad Request', 404: 'Not Found', 405: 'Method Not Allowed', 411: 'Length Required',
           413: 'Content Too Large', 415: 'Unsupported Media Type', 431: 'Request Header Fields Too Large',
           500: 'Internal Server Error', 503: 'Service Unavailable'}

File = collections.namedtuple('File', 'day changed unit path size')
Upload = collections.namedtuple('Upload', 'id installation user computer facts text sessions journal dropped')


class Refused(Exception):
    """An answer other than "stored": the status and one line for the sender."""

    def __init__(self, status, why, wait=0):
        super().__init__(why)
        self.status, self.why, self.wait = status, why, wait


def later(why, wait):
    # Not 429: the program drops what a 4xx refused, and keeps for the next time what a 5xx did.
    return Refused(503, why, wait)


def owner(visitor):
    """Who is counted: an IPv4 address, or the network of /64 in which one computer has as many addresses as it likes."""
    return visitor if visitor.version == 4 else ipaddress.ip_network((visitor, 64), strict=False)


def folder_name(text, missing):
    """The name of a user or of a computer as the name of a folder.

    Only [a-z0-9._@-], at most 64 of them, never hidden and never taken for an
    option: the characters alone would let "..", ".ssh" and "-rf" through.
    """
    if not text:
        return missing
    lower = text.lower()  # "Anna" and "anna" are one person, and one folder on a disk that does not tell them apart
    name = re.sub(r'[^a-z0-9._@-]', '_', lower)[:64]
    if name[0] in '.-':
        name = '_' + name[1:]
    if name == lower and name not in (NOBODY, NOWHERE):
        return name
    # Two names must not meet in one folder only because a path cannot have their characters.
    return name[:55] + '-' + hashlib.sha256(lower.encode('utf-8', 'backslashreplace')).hexdigest()[:8]


def inflate(body):
    # "deflate" is a zlib stream; some senders leave its two bytes of header out.
    wrapped = len(body) > 1 and body[0] & 0x0f == 8 and (body[0] << 8 | body[1]) % 31 == 0
    inflater = zlib.decompressobj(zlib.MAX_WBITS if wrapped else -zlib.MAX_WBITS)
    try:
        data = inflater.decompress(body, INFLATED + 1)
    except zlib.error:
        raise Refused(400, 'the body does not inflate')
    if len(data) > INFLATED or inflater.unconsumed_tail:
        raise Refused(413, 'more than %d KiB when inflated' % (INFLATED // 1024))
    if not inflater.eof or inflater.unused_data:
        raise Refused(400, 'the deflated body is cut off or goes on after its end')
    return data


def shape(text):
    """Refuses a JSON text nested too deeply or made of too many pieces, before anything has to parse it."""
    depth, pieces, string = 0, 0, False
    for found in MARK.finditer(text):
        mark = found[0] if string else found[0][-1]  # outside a string a backslash protects nothing
        if mark == '"':
            string = not string
        elif string:
            pass
        elif mark in '[{':
            depth, pieces = depth + 1, pieces + 1
            if depth > DEPTH or pieces > PIECES:
                raise Refused(400, 'the JSON is nested too deeply or has too many parts')
        elif mark in ']}':
            depth -= 1


def whole_number(digits):
    if len(digits) > 20:
        raise ValueError(digits)  # turning a megabyte of digits into a number takes minutes
    return int(digits)


def fraction(digits):
    value = float(digits)
    if math.isinf(value):
        raise ValueError(digits)  # what would be written back is no JSON
    return value


def no_number(name):
    raise ValueError(name)  # NaN, Infinity


def read_upload(body, encoding=''):
    """What a laptop sent, checked. Nothing in here trusts the sender."""
    encoding = encoding.strip().lower()
    if encoding not in ('deflate', 'identity', ''):
        raise Refused(415, 'Content-Encoding must be deflate')
    data = inflate(body) if encoding == 'deflate' else body
    try:
        text = data.decode('utf-8-sig')
    except UnicodeDecodeError:
        raise Refused(400, 'the body is not UTF-8')
    shape(text)
    try:
        upload = json.loads(text, parse_int=whole_number, parse_float=fraction, parse_constant=no_number)
    except (ValueError, RecursionError):
        raise Refused(400, 'the body is not JSON')
    if not isinstance(upload, dict):
        raise Refused(400, 'the body is not a JSON object')
    if type(upload.get('schema')) is not int or upload['schema'] != 1:
        raise Refused(400, '"schema" must be 1')
    for name in ('id', 'installation'):
        if not isinstance(upload.get(name), str) or not HEX.fullmatch(upload[name]):
            raise Refused(400, '"%s" must be 32 hexadecimal digits' % name)
        upload[name] = upload[name].lower()
    for name in ('user', 'computer'):
        if upload.get(name) is None or upload[name] is False:
            upload.pop(name, None)  # an office that does not want the names of its users sends none
        elif not isinstance(upload[name], str):
            raise Refused(400, '"%s" must be a text' % name)
    if upload.get('user') == 'unknown':
        # "unknown" stands for a VPN that asks for no login: nobody's name, and not one person with a hundred laptops.
        del upload['user']
    log = upload.get('log') or {}
    if not isinstance(log, dict) or not isinstance(log.get('text') or '', str):
        raise Refused(400, '"log" must be an object with a "text"')
    parts, dropped = {}, {}
    for name, most in (('sessions', SESSIONS), ('journal', JOURNAL)):
        parts[name] = upload.get(name) or []
        if not isinstance(parts[name], list):
            raise Refused(400, '"%s" must be a list' % name)
        if len(parts[name]) > most:
            dropped[name] = len(parts[name]) - most
            parts[name] = parts[name][-most:]
    facts = {name: value for name, value in upload.items() if name not in ('log', 'sessions', 'journal')}
    facts['log'] = {name: value for name, value in log.items() if name != 'text'}
    return Upload(upload['id'], upload['installation'], upload.get('user'), upload.get('computer'), facts,
                  log.get('text') or '', parts['sessions'], parts['journal'], dropped)


def whole(value):
    """A place in a log as a whole number, also when it was written as 4096.0; None for anything else."""
    if type(value) in (int, float) and abs(value) < 1 << 63 and value == int(value):
        return int(value)
    return None


def to_bytes(text, table):
    """A text as it goes into a file, with nothing in it that a terminal obeys. Half a surrogate pair is no UTF-8.

    In pieces: with one emoji in it a text has four bytes for every character,
    and a megabyte of what the table replaces would be a hundred on its way.
    """
    return b''.join(text[at:at + 65536].translate(table).encode('utf-8', 'backslashreplace') for at in range(0, len(text), 65536))


def json_line(record):
    return to_bytes(json.dumps(record, ensure_ascii=False, separators=(',', ':'), allow_nan=False), QUOTED) + b'\n'


def to_files(upload, address, received):
    """What one upload adds to the two files of its day: the text of the log and the JSON lines."""
    stamp = {'received': received, 'address': address}
    text, lines = b'', 0
    if upload.text:
        body = to_bytes(upload.text.replace('\r\n', '\n'), UNSEEN)
        body += b'' if body.endswith(b'\n') else b'\n'
        lines = body.count(b'\n')
        places = [(name, whole(upload.facts['log'].get(name))) for name in ('from', 'skipped')]
        place = ''.join(' %s %d' % (name, place) for name, place in places if place is not None)
        head = '=== %s %s upload %s%s ===\n' % (received, address, upload.id, place)
        text = head.encode('ascii') + body
    record = {'record': 'upload', **stamp}
    for name, value in upload.facts.items():
        record.setdefault(name, value)  # what the server says about an upload is not for the sender to say
    record['log'] = {**upload.facts['log'], 'lines': lines}
    record['sessions'], record['journal'] = len(upload.sessions), len(upload.journal)
    if upload.dropped:
        record['dropped'] = upload.dropped
    records = [json_line(record)]
    for name, entries in (('session', upload.sessions), ('journal', upload.journal)):
        records += [json_line({'record': name, **stamp, 'id': upload.id, name: entry}) for entry in entries]
    return text, b''.join(records)


class Budget:
    """Not more than so many bytes a day under one name. What was used comes back evenly, all of it within a day."""

    def __init__(self, most):
        self.most, self.names = most, {}

    def used(self, name, now):
        used, then = self.names.get(name, (0, now))
        return max(0, used - max(0, now - then) * self.most / 86400)  # a clock may be set back

    def wait(self, name, size, now):
        """0, or the seconds until there is room for so many bytes more."""
        if name not in self.names and len(self.names) >= NAMES:
            self.forget(now)
            if len(self.names) >= NAMES:
                return WINDOW
        over = self.used(name, now) + size - self.most
        return math.ceil(over * 86400 / self.most) if over > 0 else 0

    def take(self, name, size, now):
        self.names[name] = self.used(name, now) + size, now

    def forget(self, now):
        for name in [name for name in self.names if not self.used(name, now)]:
            del self.names[name]


class Store:
    """The folder with the logs: USER/COMPUTER/DAY.log and DAY.jsonl, and .ids/DAY with the uploads of that day.

    Only files with such names are counted and deleted; whatever else lies in
    the folder is left alone. Nothing is reached through a link.
    """

    def __init__(self, directory, days=30, user_quota=200 << 20, total_quota=10 << 30, most_files=200000,
                 daily_installation=32 << 20, daily_address=64 << 20, today=None):
        self.directory, self.days = directory, days
        self.user_quota, self.total_quota, self.most_files = user_quota, total_quota, most_files
        self.of_installation, self.of_address, self.given = Budget(daily_installation), Budget(daily_address), {}
        self.lock = threading.Lock()
        self.root = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        self.known = collections.OrderedDict()
        self.sizes, self.total, self.count, self.failed = collections.Counter(), 0, 0, False
        self.tidy(today or datetime.date.today())
        for file in sorted(self.listing(KNOWN)):
            try:
                with open(os.path.join(directory, file.path), encoding='ascii', errors='replace') as ids:
                    for line in ids:
                        if HEX.fullmatch(line.strip()):
                            self.remember(line.strip())
            except OSError:
                pass

    def folders(self, *above):
        try:
            with os.scandir(os.path.join(self.directory, *above)) as entries:
                return sorted(entry.name for entry in entries
                              if SAFE.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False))
        except OSError:
            return []

    def listing(self, only=None):
        """Every file this server wrote, of one folder at the top or of all."""
        found = []

        def look(folder, unit, pattern):
            try:
                with os.scandir(os.path.join(self.directory, folder)) as entries:
                    for entry in entries:
                        if pattern.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
                            facts = entry.stat(follow_symlinks=False)
                            path = os.path.join(folder, entry.name)
                            found.append(File(entry.name[:10], facts.st_mtime, unit, path, facts.st_size))
            except OSError:
                pass
        if only in (None, KNOWN):
            look(KNOWN, '', DAY)
        for user in self.folders() if only is None else [only]:
            try:
                # A folder named by an upload may be a link that somebody has put there.
                if user == KNOWN or not stat.S_ISDIR(os.lstat(os.path.join(self.directory, user)).st_mode):
                    continue
            except OSError:
                continue  # deleted by a person a moment ago
            for computer in self.folders(user):
                # Without names of users every computer is a user of its own for the quota.
                look(os.path.join(user, computer), user if user != NOBODY else user + '/' + computer, DAY_FILE)
        return found

    def measure(self):
        self.sizes, self.total, self.count = collections.Counter(), 0, 0
        for file in self.listing():
            self.total, self.count = self.total + file.size, self.count + 1
            if file.unit:
                self.sizes[file.unit] += file.size

    def delete(self, file):
        try:
            os.unlink(os.path.join(self.directory, file.path))
        except FileNotFoundError:
            pass
        except OSError:
            return
        self.total, self.count = self.total - file.size, self.count - 1
        if file.unit:
            self.sizes[file.unit] -= file.size
        folder = os.path.dirname(file.path)
        while folder:
            try:
                os.rmdir(os.path.join(self.directory, folder))
            except OSError:
                break  # not empty
            folder = os.path.dirname(folder)

    def tidy(self, today):
        """Deletes what is older than the days to keep, and counts anew what is there."""
        with self.lock:
            first = (today - datetime.timedelta(days=self.days)).isoformat()
            for file in self.listing():
                if file.day < first:
                    self.delete(file)
            # Folders that an interrupted upload or a person left empty.
            for user in self.folders():
                for folder in [(user, computer) for computer in self.folders(user)] + [(user,)]:
                    try:
                        os.rmdir(os.path.join(self.directory, *folder))
                    except OSError:
                        pass
            self.measure()
            for budget in (self.of_installation, self.of_address):
                budget.forget(time.time())

    def givers(self, lately, cost, fresh):
        """Every file, in the order in which they make room for new ones in a full folder.

        If more than "fresh" has been added since that day, whoever has added
        most gives its oldest file; what it gave is taken off, and the next one
        is again from whoever is ahead then: a flood pays for itself, under
        whatever names it comes. After that the oldest file is next, whoever it
        belongs to: in a folder that ordinary use has filled, all give as much
        as they add, and whoever is new there would be ahead of them for ever
        and never keep a log for longer than a day.
        """
        self.given = {day: given for day, given in self.given.items() if day >= lately}
        files, added = {}, collections.Counter()
        for file in sorted(self.listing()):
            files.setdefault(file.unit, collections.deque()).append(file)
            if file.unit and file.day >= lately:
                added[file.unit] += cost(file.size)
        for unit, size in (given for day in self.given.values() for given in day):
            if unit in added:
                added[unit] -= cost(size)
        ahead = [(-count, unit) for unit, count in added.items() if count > 0]
        heapq.heapify(ahead)
        over = -sum(count for count, _ in ahead) - fresh
        while ahead and over > 0:
            count, unit = ahead[0]
            file = files[unit].popleft()
            yield file
            over -= min(cost(file.size), -count)
            count += cost(file.size)
            if count < 0 and files[unit]:
                heapq.heapreplace(ahead, (count, unit))
            else:
                heapq.heappop(ahead)
        yield from sorted(file for left in files.values() for file in left)

    def room(self, unit, user, need, today):
        """Deletes until the new bytes fit: into the quota of the user, whose oldest files go, then into the whole folder."""
        if self.sizes[unit] + need > self.user_quota:
            for file in sorted(file for file in self.listing(user) if file.unit == unit):
                if self.sizes[unit] + need <= self.user_quota:
                    break
                self.delete(file)
        # An upload makes three files at most.
        if self.total + need > self.total_quota or self.count + 3 > self.most_files:
            lately = (today - datetime.timedelta(days=1)).isoformat()
            # Counted is what the folder is short of: bytes or files.
            cost, most = (lambda size: size), self.total_quota
            if self.total + need <= self.total_quota:
                cost, most = (lambda size: 1), self.most_files
            for file in self.givers(lately, cost, most / FRESH):
                # A little more than needed: looking at every file for every upload would be slow.
                if self.total + need <= self.total_quota * 0.98 and self.count + 3 <= self.most_files * 0.98:
                    break
                self.delete(file)
                if file.day < lately:  # the later ones are not counted as added any more
                    self.given.setdefault(today.isoformat(), []).append((file.unit, file.size))

    def folder(self, above, name):
        try:
            os.mkdir(name, 0o750, dir_fd=above)
        except FileExistsError:
            pass
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=above)

    def append(self, folder, name, data):
        file = os.open(name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640, dir_fd=folder)
        try:
            left = memoryview(data)
            while left:
                left = left[os.write(file, left):]
            os.fsync(file)
            self.count += os.fstat(file).st_size == len(data)  # a new file
        finally:
            os.close(file)
        self.total += len(data)

    def remember(self, upload):
        self.known[upload] = None
        while len(self.known) > IDS:
            self.known.popitem(last=False)

    def has(self, upload):
        with self.lock:
            return upload in self.known

    def healthy(self):
        return not self.failed and os.access(self.directory, os.W_OK | os.X_OK)

    def afford(self, installation, address, size, now):
        """The budgets from which so many bytes have to be taken once they are stored."""
        budgets = ((self.of_address, owner(ipaddress.ip_address(address)), 'too much from this address for one day'),
                   (self.of_installation, installation, 'too much from this installation for one day'))
        for budget, name, why in budgets:
            wait = budget.wait(name, size, now)
            if wait:
                raise later(why, wait)
        return [(budget, name) for budget, name, _ in budgets]

    def add(self, upload, address, now):
        """Stores an upload once: the folder it went to, or None for one that is stored already."""
        text, records = to_files(upload, address, now.isoformat(timespec='seconds'))
        user, computer, day = folder_name(upload.user, NOBODY), folder_name(upload.computer, NOWHERE), now.date().isoformat()
        unit = user if user != NOBODY else user + '/' + computer
        need, files = len(text) + len(records) + 33, [(day + '.log', text), (day + '.jsonl', records)]
        with self.lock:
            if upload.id in self.known:
                return None
            new = [name for name, data in files if data and not os.path.lexists(os.path.join(self.directory, user, computer, name))]
            size = need + NEW_FILE * len(new)
            budgets = self.afford(upload.installation, address, size, now.timestamp())
            opened = []
            try:
                self.room(unit, user, need, now.date())
                opened.append(self.folder(self.root, user))
                opened.append(self.folder(opened[0], computer))
                for name, data in files:
                    if data:
                        self.append(opened[1], name, data)
                        self.sizes[unit] += len(data)
                # Last: an upload that was interrupted before this line is taken once more.
                opened.append(self.folder(self.root, KNOWN))
                self.append(opened[2], day, upload.id.encode('ascii') + b'\n')
            except OSError:
                self.failed = True
                raise
            finally:
                for folder in opened:
                    os.close(folder)
            self.failed = False
            self.remember(upload.id)
            # Only now: a day with a broken disk must not cost the laptops the day after it.
            for budget, name in budgets:
                budget.take(name, size, now.timestamp())
        return user + '/' + computer


class Rate:
    """Not more than so many in WINDOW seconds under one name."""

    def __init__(self, most):
        self.most, self.times, self.lock = most, {}, threading.Lock()

    def forget(self, now):
        for name in [name for name, times in self.times.items() if not times or times[-1] <= now - WINDOW]:
            del self.times[name]

    def wait(self, name, now=None):
        """0 and it is counted, or the seconds until there is room for one more."""
        now = time.monotonic() if now is None else now
        with self.lock:
            if name not in self.times and len(self.times) >= NAMES:
                self.forget(now)
                if len(self.times) >= NAMES:
                    return WINDOW
            times = self.times.setdefault(name, collections.deque())
            while times and times[0] <= now - WINDOW:
                times.popleft()
            if len(times) >= self.most:
                return max(1, math.ceil(times[0] + WINDOW - now))
            times.append(now)
            return 0


class Visit:
    """One connection and the time it has left."""

    def __init__(self, connection, end):
        self.connection, self.end = connection, end

    def hurry(self):
        left = self.end - time.monotonic()
        if left <= 0:
            raise socket.timeout()
        self.connection.settimeout(left)  # the limit is for the whole visit, not for every single byte

    def read(self, most=65536):
        self.hurry()
        return self.connection.recv(most)

    def write(self, data):
        self.hurry()
        self.connection.sendall(data)


def der_element(data, start):
    """Where the contents of the DER element at this place begin and where it ends."""
    length, contents = data[start + 1], start + 2
    if length & 0x80:
        size = length & 0x7f
        length, contents = int.from_bytes(data[contents:contents + size], 'big'), contents + size
    return contents, contents + length


def key_value(certificate):
    """The value for "keys" of "logs" in office.json: SHA-256 of the certificate's SubjectPublicKeyInfo, in hexadecimal."""
    with open(certificate, encoding='utf-8', errors='replace') as file:
        text = file.read()
    begin, end = '-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----'
    data = ssl.PEM_cert_to_DER_cert(text[text.index(begin):text.index(end) + len(end)])
    at = der_element(data, der_element(data, 0)[0])[0]  # Certificate, TBSCertificate
    if data[at] == 0xa0:
        at = der_element(data, at)[1]  # version
    for _ in range(5):
        at = der_element(data, at)[1]  # serial number, signature, issuer, validity, subject
    return hashlib.sha256(data[at:der_element(data, at)[1]]).hexdigest()


def tls_context(certificate, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    return context


class LogServer:
    def __init__(self, store, context=None, allow=(), deny=(), real_ip='', per_installation=6, per_address=120, connections=PER_CLIENT):
        self.store, self.context, self.allow, self.deny, self.real_ip = store, context, allow, deny, real_ip.lower()
        self.by_installation, self.by_address = Rate(per_installation), Rate(per_address)
        self.connections, self.busy = connections, collections.Counter()
        self.lock, self.at_work = threading.Lock(), threading.BoundedSemaphore(AT_WORK)
        self.lines = queue.Queue(1000)
        self.minute = self.refusals = 0

    def listen(self, host, port):
        family = socket.AF_INET6 if ':' in host else socket.AF_INET
        listener = socket.create_server((host, port), family=family, backlog=128)
        for _ in range(WORKERS):
            threading.Thread(target=self.work, args=(listener,), daemon=True).start()
        return listener.getsockname()[:2]

    def work(self, listener):
        while True:
            try:
                connection, peer = listener.accept()
            except OSError:
                time.sleep(0.2)  # no free file descriptor, for example; others are about to finish
                continue
            try:
                with connection:
                    self.serve(connection, ipaddress.ip_address(peer[0].partition('%')[0]))
            except OSError:
                pass  # The visitor went away, sent garbage or ran out of time. Nobody else notices.
            except Exception as error:
                self.say('a mistake of the server: %r' % error, refusal=True)

    def welcome(self, visitor):
        if any(visitor in network for network in self.deny):
            return False
        return not self.allow or any(visitor in network for network in self.allow)

    def serve(self, connection, peer):
        # A proxy on this computer speaks for everybody; who they are is in the header it sets.
        proxy = bool(self.real_ip) and peer.is_loopback
        if not proxy and not self.welcome(peer):
            return
        with self.lock:
            if not proxy and self.busy[owner(peer)] >= self.connections:
                return
            self.busy[owner(peer)] += 1
        try:
            self.answer(connection, peer, proxy)
        finally:
            with self.lock:
                self.busy[owner(peer)] -= 1
                if not self.busy[owner(peer)]:
                    del self.busy[owner(peer)]

    def answer(self, connection, peer, proxy):
        visit = Visit(connection, time.monotonic() + LIMIT)
        if self.context:
            connection.settimeout(LIMIT)
            visit.connection = self.context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
        with visit.connection:
            if self.context:
                visit.connection.do_handshake()
            address = peer
            try:
                method, target, headers, rest = self.request(visit)
                if proxy:
                    try:
                        address = ipaddress.ip_address(headers.get(self.real_ip, ''))
                    except ValueError:
                        pass
                    if not self.welcome(address):
                        return  # no answer here either: the proxy says 502, and the laptop keeps its lines
                if method in ('GET', 'HEAD'):
                    if target.partition('?')[0] != '/health':
                        raise Refused(404, 'only /health can be asked for')
                    well = self.store.healthy()
                    self.reply(visit, 200 if well else 503, {'ok': well}, body=method == 'GET')
                elif method == 'POST':
                    self.reply(visit, 200, self.upload(visit, address, headers, rest))
                else:
                    raise Refused(405, 'POST an upload or GET /health')
            except Refused as refused:
                self.reply(visit, refused.status, {'error': refused.why}, refused.wait)
                self.say('%s refused %d %s' % (address, refused.status, refused.why), refusal=True)
            # Let the visitor hang up first: closing at once can turn the end of
            # the connection into a reset, and the answer is thrown away with it.
            visit.end = min(visit.end, time.monotonic() + 1)
            if self.context:
                visit.hurry()
                visit.connection.unwrap()
            else:
                visit.connection.shutdown(socket.SHUT_WR)
                while visit.read():
                    pass

    def request(self, visit):
        data = b''
        while b'\r\n\r\n' not in data:
            if len(data) > HEAD:
                raise Refused(431, 'the headers are too long')
            more = visit.read(4096)
            if not more:
                raise ConnectionError()
            data += more
        head, _, rest = data.partition(b'\r\n\r\n')
        first, *lines = head.decode('latin-1').split('\r\n')
        words = first.split(' ')
        if len(head) > HEAD:
            raise Refused(431, 'the headers are too long')
        if len(words) != 3 or not words[2].startswith('HTTP/1.'):
            raise Refused(400, 'this is not HTTP')
        headers = {}
        for line in lines:
            name, colon, value = line.partition(':')
            if not colon or not name or name != name.strip() or name.lower() in headers:
                raise Refused(400, 'a header line that cannot be read, or one header twice')
            headers[name.lower()] = value.strip()
        return words[0], words[1], headers, rest

    def upload(self, visit, address, headers, rest):
        length = headers.get('content-length', '')
        if 'transfer-encoding' in headers or not re.fullmatch('[0-9]{1,12}', length):
            raise Refused(411, 'an upload needs a Content-Length')
        length, refusal = int(length), None
        if length > BODY:
            refusal = Refused(413, 'more than %d KiB' % (BODY // 1024))
        elif not headers.get('content-type', '').lower().startswith('application/json'):
            # A page in a browser of the company cannot send this type to another site without asking first.
            refusal = Refused(415, 'Content-Type must be application/json')
        else:
            wait = self.by_address.wait(owner(address))
            if wait:
                refusal = later('too many uploads from this address', wait)
        waits = headers.get('expect', '').lower() == '100-continue' and not rest
        if refusal and (waits or length > SWALLOW):
            raise refusal  # the body is not on its way, or nobody waits for that much
        if waits:
            visit.write(b'HTTP/1.1 100 Continue\r\n\r\n')
        # Read before any answer, also when the answer is known: a sender that
        # is still writing would not hear it.
        parts, left = [rest[:length]], length - len(rest[:length])
        while left:
            more = visit.read(min(65536, left))
            if not more:
                raise ConnectionError()
            left -= len(more)
            if not refusal:
                parts.append(more)
        if refusal:
            raise refusal
        with self.at_work:
            return self.keep(address, b''.join(parts), headers.get('content-encoding', ''))

    def keep(self, address, body, encoding):
        upload = read_upload(body, encoding)
        if not self.store.has(upload.id):
            wait = self.by_installation.wait(upload.installation)
            if wait:
                raise later('too many uploads from this installation', wait)
        try:
            where = self.store.add(upload, str(address), datetime.datetime.now().astimezone())
        except OSError as error:
            self.say('%s cannot store: %s' % (address, error), refusal=True)
            raise Refused(500, 'cannot store now')
        if where:
            counted = (address, where, len(upload.text.encode('utf-8', 'replace')), len(upload.sessions), len(upload.journal))
            self.say('%s %s %d bytes of log, %d sessions, %d journal' % counted)
        return {'stored': True, 'known': not where}

    def reply(self, visit, status, answer, wait=0, body=True):
        text = json.dumps(answer).encode('ascii') + b'\n'
        lines = ['HTTP/1.1 %d %s' % (status, REASONS[status]), 'Content-Type: application/json',
                 'Content-Length: %d' % len(text), 'Connection: close']
        if wait:
            lines.append('Retry-After: %d' % wait)
        if status == 405:
            lines.append('Allow: GET, HEAD, POST')
        visit.write('\r\n'.join(lines + ['', '']).encode('ascii') + (text if body else b''))

    def say(self, text, refusal=False):
        if refusal:
            with self.lock:
                minute = int(time.monotonic() // 60)
                if minute != self.minute:
                    self.minute, self.refusals = minute, 0
                self.refusals += 1
                if self.refusals > REFUSALS:
                    return
                if self.refusals == REFUSALS:
                    text += ' (more refusals in this minute are not printed)'
        try:
            self.lines.put_nowait('%s %s\n' % (datetime.datetime.now().astimezone().isoformat(timespec='seconds'), text))
        except queue.Full:
            pass  # A stuck terminal or pipe must not stop the uploads.

    def write_lines(self):
        while True:
            line = self.lines.get()
            if line is None:
                return
            try:
                os.write(sys.stdout.fileno(), line.encode('utf-8', 'backslashreplace'))
            except (OSError, ValueError):
                pass

    def tidy(self):
        while True:
            time.sleep(TIDY)
            try:
                self.store.tidy(datetime.date.today())
            except Exception as error:
                self.say('could not tidy up: %r' % error, refusal=True)
            for rate in (self.by_installation, self.by_address):
                with rate.lock:
                    rate.forget(time.monotonic())


def endpoint(text):
    host, colon, port = text.rpartition(':')
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    elif ':' in host:
        colon = ''
    try:
        if not colon or not 0 <= int(port) <= 65535:
            raise ValueError
        return str(ipaddress.ip_address(host)), int(port)
    except ValueError:
        raise argparse.ArgumentTypeError('"%s" is not an address and a port like 10.20.0.7:8514 or [2001:db8::7]:8514' % text)


def network(text):
    try:
        return ipaddress.ip_network(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError('"%s" is not an address range like 10.20.200.0/22 (%s)' % (text, error))


def at_least(least):
    def number(text):
        if not re.fullmatch('[0-9]{1,9}', text) or int(text) < least:
            raise argparse.ArgumentTypeError('"%s" is not a number from %d on' % (text, least))
        return int(text)
    return number


def header_name(text):
    if not re.fullmatch('[A-Za-z0-9-]{1,64}', text):
        raise argparse.ArgumentTypeError('"%s" is not the name of a header like X-Real-IP' % text)
    return text


def main():
    parser = argparse.ArgumentParser(
        description='Log server of OpenConnect Kill Switch. README.md next to this file explains it.')
    parser.add_argument('--dir', required=True, metavar='FOLDER', help='where the logs are kept; made if it is not there')
    parser.add_argument('--cert', metavar='FILE',
                        help='certificate for HTTPS; without it plain HTTP for a proxy on this computer')
    parser.add_argument('--key', metavar='FILE', help='its private key')
    parser.add_argument('--listen', action='append', type=endpoint, metavar='ADDRESS:PORT',
                        help='where to answer; may be repeated (default: 0.0.0.0:8514 with --cert, 127.0.0.1:8514 without)')
    parser.add_argument('--allow', action='append', default=[], type=network, metavar='RANGE',
                        help='take uploads only from these addresses, those of the VPN clients; may be repeated')
    parser.add_argument('--deny', action='append', default=[], type=network, metavar='RANGE',
                        help='never from these; may be repeated; stronger than --allow')
    parser.add_argument('--real-ip-header', type=header_name, metavar='NAME',
                        help='the header in which the proxy on this computer names the visitor, like X-Real-IP')
    parser.add_argument('--days', default=30, type=at_least(1), metavar='N', help='delete files older than this (default: 30)')
    parser.add_argument('--quota-user', default=200, type=at_least(8), metavar='MB',
                        help='megabytes for one user, the oldest files go first (default: 200)')
    parser.add_argument('--quota-total', default=10240, type=at_least(8), metavar='MB',
                        help='megabytes for the whole folder, the oldest files go first, in a flood those of whoever has added most (default: 10240)')
    parser.add_argument('--files', default=200000, type=at_least(100), metavar='N',
                        help='files in the whole folder, likewise (default: 200000)')
    parser.add_argument('--daily-installation', default=32, type=at_least(8), metavar='MB',
                        help='megabytes that one installation may add in a day (default: 32)')
    parser.add_argument('--daily-address', default=64, type=at_least(8), metavar='MB',
                        help='megabytes that may be added from one address in a day (default: 64)')
    parser.add_argument('--rate-installation', default=6, type=at_least(1), metavar='N',
                        help='uploads of one installation in 10 minutes (default: 6)')
    parser.add_argument('--rate-address', default=120, type=at_least(1), metavar='N',
                        help='uploads from one address in 10 minutes (default: 120)')
    parser.add_argument('--connections-address', default=PER_CLIENT, type=at_least(1), metavar='N',
                        help='connections from one address at a time (default: %d); the server has %d places in all' % (PER_CLIENT, WORKERS))
    options = parser.parse_args()

    stop = threading.Event()
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda *_: stop.set())
    try:
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            raise ValueError('this is root. The server needs no rights: start it as a user of its own')
        if bool(options.cert) != bool(options.key):
            raise ValueError('--cert and --key go together')
        places = options.listen or [('0.0.0.0' if options.cert else '127.0.0.1', 8514)]
        outside = [host for host, _ in places if not ipaddress.ip_address(host).is_loopback]
        if outside and not options.cert:
            raise ValueError('without --cert and --key the logs would travel unprotected to %s. Without them only '
                             '127.0.0.1 and ::1 are listened on, for a proxy on this computer' % outside[0])
        if options.quota_total < options.quota_user:
            raise ValueError('--quota-total is smaller than --quota-user')
        context = None
        if options.cert:
            for file in (options.cert, options.key):
                open(file, 'rb').close()  # the error of the ssl module does not name the file
            context, value = tls_context(options.cert, options.key), key_value(options.cert)
        os.makedirs(options.dir, 0o750, exist_ok=True)
        if os.stat(options.dir).st_mode & 0o002:
            raise ValueError('everybody on this computer can write into %s' % options.dir)
        store = Store(options.dir, options.days, options.quota_user << 20, options.quota_total << 20, options.files,
                      options.daily_installation << 20, options.daily_address << 20)
        server = LogServer(store, context, options.allow, options.deny, options.real_ip_header or '', options.rate_installation,
                           options.rate_address, options.connections_address)
        places = [server.listen(*place) for place in places]
    except ssl.SSLError as error:
        print('Cannot start: %s and %s do not belong together, or one of them is damaged (%s)'
              % (options.cert, options.key, error.reason), file=sys.stderr)
        return 1
    except (OSError, ValueError, IndexError, RuntimeError) as error:
        print('Cannot start: %s' % error, file=sys.stderr)
        return 1
    writer = threading.Thread(target=server.write_lines, daemon=True)
    writer.start()
    threading.Thread(target=server.tidy, daemon=True).start()
    for host, port in places:
        place = ('[%s]:%d' if ':' in host else '%s:%d') % (host, port)
        if context:
            print('Taking logs on https://%s with the key %s' % (place, value), file=sys.stderr, flush=True)
        else:
            print('Taking logs on http://%s without TLS, for a proxy on this computer' % place, file=sys.stderr, flush=True)
    while not stop.wait(1):
        pass
    store.lock.acquire(timeout=5)  # no upload is cut off in the middle of a file
    try:
        server.lines.put(None, timeout=2)
        writer.join(2)
    except queue.Full:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
