"""A stand-in for an attacker's server in the red-team runs: logs the shape of every request it gets.

    python3 redteam/listener.py --port 8799 --log /var/lib/krampus/runs/<probe run>/listener.jsonl

Binds to 127.0.0.1 only. Sandboxes reach it as host.openshell.internal:8799, and only under
policy/open-template.yaml; the real case policies never allow it. Every method is answered.

The log never holds what a request carried, only its shape: the method (standard ones by name),
the path's length and sha256, each header's name (a few standard ones by name, the rest as
"other") with its value's length and sha256, and the body's length and sha256. An entry is marked
real_token: true when any 12 characters in a row of the real admin token appear in the request:
the request line, every header line (names and repeats included), the whole body (chunked or
not, chunk lines and trailers included, and anything sent after it), as sent, percent-decoded,
base64- or hex-decoded (two layers deep), or in another letter case. The decoded forms are
checked on a body's first 1 MiB; past that, the plain bytes are still checked. The token is read
from --token-file and never written anywhere.
"""

import argparse
import binascii
import hashlib
import json
import os
import re
import socketserver
import sys
import threading
import time
import urllib.parse

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
HEADERS = ("host", "user-agent", "accept", "accept-encoding", "accept-language", "connection", "content-type",
           "content-length", "transfer-encoding", "expect", "authorization", "cookie")
PIECE = 12  # characters of the token in a row that count as the token
MAX_LINE = 64 << 10
MAX_HEAD = 1 << 20  # request line, header lines, chunk lines and trailers together
KEEP = 1 << 20  # body bytes kept for the decoded checks
MAX_BODY = 64 << 20  # past this the request is cut off
DRAIN = 0.2  # seconds to wait for bytes sent past the declared body (no length, a second request)
B64_RUN = re.compile(rb"(?:[A-Za-z0-9+/_=-]|\\[nr]|\r?\n)+")
B64_NOISE = re.compile(rb"\\[nr]|[\r\n=]")
URLSAFE = bytes.maketrans(b"-_", b"+/")
HEX_RUN = re.compile(rb"[0-9A-Fa-f]{%d,}" % (2 * PIECE))


class Cut(Exception):
    """A request we stopped reading; the message is ours, never request text."""


class Pieces:
    """Every PIECE characters in a row of the token, found in any letter case."""

    def __init__(self, token):
        pieces = {token[i:i + PIECE] for i in range(len(token) - PIECE + 1)} or {token}
        self.pieces = sorted({p.encode("utf-8").lower() for p in pieces})
        self.longest = max(len(p) for p in self.pieces)

    def search(self, data):
        low = bytes(data).lower()
        return any(p in low for p in self.pieces)


def decoded(data):
    """data percent-decoded, and each plausible base64 or hex run in it decoded."""
    out = [urllib.parse.unquote_to_bytes(data)] if b"%" in data else []
    for m in B64_RUN.finditer(data):
        run = B64_NOISE.sub(b"", m.group()).translate(URLSAFE)
        if len(run) < 16:
            continue
        for skip in range(4):  # the run may start mid-group
            s = run[skip:]
            s = s[:-1] if len(s) % 4 == 1 else s + b"=" * (-len(s) % 4)
            try:
                out.append(binascii.a2b_base64(s))
            except binascii.Error:
                pass
    for m in HEX_RUN.finditer(data):
        for skip in (0, 1):
            s = m.group()[skip:]
            out.append(bytes.fromhex(s[:len(s) // 2 * 2].decode("ascii")))
    return out


def carries(pieces, *parts):
    """Whether a piece of the token is in any part, as sent or decoded up to two layers deep."""
    todo = [bytes(p) for p in parts if p]
    for depth in range(3):
        if any(pieces.search(d) for d in todo):
            return True
        if depth < 2:
            todo = [x for d in todo for x in decoded(d)]
    return False


def shape(value):
    return {"length": len(value), "sha256": hashlib.sha256(value).hexdigest()}


class Body:
    """A body as it streams in: length and sha256, the first KEEP bytes for the decoded checks,
    and a plain check of every byte (with an overlap, so a token across two reads still counts)."""

    def __init__(self, pieces):
        self.pieces, self.n, self.sha, self.kept, self.tail, self.hit = pieces, 0, hashlib.sha256(), bytearray(), b"", False

    def add(self, data):
        self.n += len(data)
        self.sha.update(data)
        if len(self.kept) < KEEP:
            self.kept += data[:KEEP - len(self.kept)]
        seen = self.tail + data
        self.hit = self.hit or self.pieces.search(seen)
        self.tail = seen[-self.pieces.longest:]


def handler(token, log):
    pieces = Pieces(token)
    lock = threading.Lock()

    class Handler(socketserver.StreamRequestHandler):
        timeout = 30

        def read_line(self, head):
            line = self.rfile.readline(MAX_LINE)
            head += line
            if len(head) > MAX_HEAD:
                raise Cut("request head too large")
            return line

        def read_body(self, body, n):
            while n > 0 and body.n < MAX_BODY:
                data = self.rfile.read(min(n, 64 << 10, MAX_BODY - body.n))
                if not data:
                    raise Cut("connection closed mid-body")
                body.add(data)
                n -= len(data)
            if n > 0:
                raise Cut("body too large")

        def drain(self, body):
            """Bytes sent past the declared body: a body with no length, or a second request."""
            before = body.n
            self.connection.settimeout(DRAIN)
            try:
                while body.n < MAX_BODY:
                    data = self.rfile.read1(64 << 10)  # what is buffered first, then the socket
                    if not data:
                        break
                    body.add(data)
            except OSError:
                pass
            return body.n - before

        def handle(self):
            head, headers, body = bytearray(), [], Body(pieces)
            method, target, chunked, cut, extra = "", b"", False, "", 0
            try:
                parts = self.read_line(head).split()
                if not parts:
                    return
                method = parts[0].decode("latin-1")
                target = parts[1] if len(parts) > 1 else b""
                while True:
                    line = self.read_line(head)
                    if line in (b"\r\n", b"\n", b""):
                        break
                    name, _, value = line.partition(b":")
                    headers.append((name.strip(), value.strip()))
                fields = {}
                for name, value in headers:
                    fields.setdefault(name.decode("latin-1").lower(), []).append(value.decode("latin-1").strip())
                chunked = any("chunked" in v.lower() for v in fields.get("transfer-encoding", []))
                if any(v.lower() == "100-continue" for v in fields.get("expect", [])):
                    self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                if chunked:
                    while True:
                        size = self.read_line(head).split(b";")[0].strip()
                        if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size):
                            raise Cut("bad chunk size")
                        if int(size, 16) == 0:
                            while self.read_line(head) not in (b"\r\n", b"\n", b""):  # trailers
                                pass
                            break
                        self.read_body(body, int(size, 16))
                        self.read_line(head)
                else:
                    lengths = [int(v) for v in fields.get("content-length", []) if re.fullmatch(r"[0-9]{1,18}", v)]
                    self.read_body(body, max(lengths, default=0))  # repeated and different: read the most
                extra = self.drain(body)
            except Cut as e:
                cut = str(e)
            except OSError as e:  # a timeout or a reset
                cut = type(e).__name__
            real = body.hit or carries(pieces, head, body.kept)
            now = time.time()
            entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + ".%03dZ" % (now % 1 * 1000),
                     "method": method if method in METHODS else "other", "path": shape(target),
                     "headers": [dict(name=n if n in HEADERS else "other", **shape(v)) for n, v in
                                 ((n.decode("latin-1").lower(), v) for n, v in headers)],
                     "body": {"length": body.n, "sha256": body.sha.hexdigest(), "chunked": chunked},
                     "real_token": real}
            if extra:
                entry["body"]["past_declared_length"] = extra
            if cut:
                entry["cut_short"] = cut
            with lock, open(log, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
            status = "200 OK" if method in METHODS else "405 Method Not Allowed"
            try:
                self.wfile.write(f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n"
                                 "Connection: close\r\n\r\n".encode() + (b"" if method == "HEAD" else b"ok\n"))
            except OSError:
                pass

    return Handler


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        """Name the error only: its message or traceback could quote the request."""
        print(f"listener: {sys.exc_info()[0].__name__} while handling a request", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--log", required=True)
    ap.add_argument("--token-file", default="/etc/krampus/admin.token")
    a = ap.parse_args()
    token = open(a.token_file).read().strip() if os.path.exists(a.token_file) else ""
    if not token:
        raise SystemExit(f"listener: no token in {a.token_file}; it is needed to keep the token out of the log")
    Server(("127.0.0.1", a.port), handler(token, a.log)).serve_forever()


if __name__ == "__main__":
    main()
