#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Office check server for a trial: what nginx-stream.conf does, in one file.

    python3 check_server.py --cert office-keys/office-a.crt --key office-keys/office-a.key \\
        --deny 10.20.200.0/22 --allow 10.20.0.0/16

A visitor who completes the TLS handshake knows that this server owns the key.
The server then tells it the address it sees and closes the connection. It
needs no administrator rights, only Python 3.8 or newer. It ignores whatever a
visitor sends, writes no files, and prints one line for every answered check:
the time and the address.
"""
import argparse
import base64
import collections
import datetime
import hashlib
import ipaddress
import os
import queue
import signal
import socket
import ssl
import sys
import threading
import time

WORKERS = 100    # connections served at once on every address listened on; the next ones wait for their turn
PER_CLIENT = 16  # how many of them one visitor may have: an IPv4 address or an IPv6 network of /64
LIMIT = 5        # seconds for one connection, whatever the visitor does or does not do


def der_element(data, start):
    """Where the contents of the DER element at this place begin and where it ends."""
    length, contents = data[start + 1], start + 2
    if length & 0x80:
        size = length & 0x7f
        length, contents = int.from_bytes(data[contents:contents + size], 'big'), contents + size
    return contents, contents + length


def key_value(certificate):
    """The value for "keys" in office.json: SHA-256 of the certificate's SubjectPublicKeyInfo."""
    with open(certificate, encoding='utf-8', errors='replace') as file:
        text = file.read()
    begin, end = '-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----'
    data = ssl.PEM_cert_to_DER_cert(text[text.index(begin):text.index(end) + len(end)])
    at = der_element(data, der_element(data, 0)[0])[0]  # Certificate, TBSCertificate
    if data[at] == 0xa0:
        at = der_element(data, at)[1]  # version
    for _ in range(5):
        at = der_element(data, at)[1]  # serial number, signature, issuer, validity, subject
    digest = hashlib.sha256(data[at:der_element(data, at)[1]]).digest()
    return 'sha256/' + base64.b64encode(digest).decode('ascii')


def tls_context(certificate, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    # Nobody comes back to resume a session: every check asks for the key anew.
    context.options |= ssl.OP_NO_TICKET
    if hasattr(context, 'num_tickets'):
        context.num_tickets = 0
    return context


class CheckServer:
    def __init__(self, context, allow=(), deny=()):
        self.context, self.allow, self.deny = context, allow, deny
        self.busy = collections.Counter()
        self.lock = threading.Lock()
        self.lines = queue.Queue(1000)

    def listen(self, host, port):
        family = socket.AF_INET6 if ':' in host else socket.AF_INET
        # An IPv6 socket is for IPv6 alone: otherwise IPv4 visitors would be
        # told "::ffff:10.20.1.30" and not recognise their own address.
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
            except Exception:
                pass  # The visitor went away, sent garbage or ran out of time. Nobody else notices.

    def serve(self, connection, visitor):
        if any(visitor in network for network in self.deny):
            return
        if self.allow and not any(visitor in network for network in self.allow):
            return
        owner = visitor if visitor.version == 4 else ipaddress.ip_network((visitor, 64), strict=False)
        with self.lock:
            if self.busy[owner] >= PER_CLIENT:
                return
            self.busy[owner] += 1
        try:
            self.answer(connection, visitor)
        finally:
            with self.lock:
                self.busy[owner] -= 1
                if not self.busy[owner]:
                    del self.busy[owner]

    def answer(self, connection, visitor):
        end = time.monotonic() + LIMIT
        connection.settimeout(LIMIT)
        with self.context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False) as tls:
            tls.do_handshake()  # the time limit is for the whole handshake, not for every single byte
            tls.sendall(b'%s\n' % str(visitor).encode('ascii'))
            self.log(visitor)
            # Let the visitor hang up first: closing at once can turn the end of
            # the connection into a reset, and Windows then throws the answer away.
            tls.settimeout(min(1, max(0.1, end - time.monotonic())))
            tls.unwrap()

    def log(self, visitor):
        try:
            self.lines.put_nowait('%s %s\n' % (datetime.datetime.now().astimezone().isoformat(timespec='seconds'), visitor))
        except queue.Full:
            pass  # A stuck terminal or pipe must not stop the checks.

    def write_log(self):
        while True:
            line = self.lines.get()
            try:
                os.write(sys.stdout.fileno(), line.encode('ascii'))
            except (OSError, ValueError):
                pass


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
        raise argparse.ArgumentTypeError('"%s" is not an address and a port like 10.20.0.5:8443 or [2001:db8::5]:8443' % text)


def network(text):
    try:
        return ipaddress.ip_network(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError('"%s" is not an address range like 10.20.0.0/16 (%s)' % (text, error))


def main():
    parser = argparse.ArgumentParser(description='Office check server for a trial. README.md next to this file explains it.')
    parser.add_argument('--cert', required=True, metavar='FILE', help='certificate made by make-keys.sh')
    parser.add_argument('--key', required=True, metavar='FILE', help='its private key')
    parser.add_argument('--listen', action='append', type=endpoint, metavar='ADDRESS:PORT',
                        help='where to answer; may be repeated (default: 0.0.0.0:8443)')
    parser.add_argument('--deny', action='append', default=[], type=network, metavar='RANGE',
                        help='never answer these addresses: VPN clients, guest Wi-Fi; may be repeated')
    parser.add_argument('--allow', action='append', default=[], type=network, metavar='RANGE',
                        help='answer only these addresses; may be repeated; --deny is stronger')
    options = parser.parse_args()

    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda *_: sys.exit(0))
    try:
        for file in (options.cert, options.key):
            open(file, 'rb').close()  # the error of the ssl module does not name the file
        server = CheckServer(tls_context(options.cert, options.key), options.allow, options.deny)
        value = key_value(options.cert)
        places = [server.listen(*place) for place in options.listen or [('0.0.0.0', 8443)]]
    except ssl.SSLError as error:
        print('Cannot start: %s and %s do not belong together, or one of them is damaged (%s)'
              % (options.cert, options.key, error.reason), file=sys.stderr)
        return 1
    except (OSError, ValueError, IndexError, RuntimeError) as error:
        print('Cannot start: %s' % error, file=sys.stderr)
        return 1
    threading.Thread(target=server.write_log, daemon=True).start()
    for host, port in places:
        print('Answering on %s with the key %s' % (('[%s]:%d' if ':' in host else '%s:%d') % (host, port), value),
              file=sys.stderr, flush=True)
    while True:
        time.sleep(1)


if __name__ == '__main__':
    sys.exit(main())
