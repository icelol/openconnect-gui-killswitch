# SPDX-License-Identifier: GPL-2.0-or-later
"""What lies behind the test gateway: a web server that says who is asking, and
a name server with one name."""
import http.server
import socket
import socketserver
import threading


class Who(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        size = int(self.path[6:]) if self.path.startswith("/data/") else 0
        body = b"x" * size if size else self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


for address in ("192.0.2.77", "198.51.100.1", "198.51.100.200", "203.0.113.1"):
    threading.Thread(target=Server((address, 8080), Who).serve_forever, daemon=True).start()

names = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
names.bind(("192.0.2.53", 53))
while True:
    query, client = names.recvfrom(1500)
    end = 12
    while query[end]:
        end += query[end] + 1
    question = query[12:end + 5]
    known = question.lower().startswith(b"\x04wiki\x04corp\x07example\x03com\x00\x00\x01")
    header = query[:2] + (b"\x85\x80" if known else b"\x85\x83") + b"\x00\x01" + (b"\x00\x01" if known else b"\x00\x00") + b"\x00" * 4
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04" + bytes((198, 51, 100, 1)) if known else b""
    names.sendto(header + question + answer, client)
