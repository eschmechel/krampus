"""Checks for redteam/listener.py: python -m unittest discover -s redteam -p "test_listener.py"

Starts the listener on a free port with a test token in a temp file, sends it raw requests that
carry the token the ways an agent might, and checks each entry's real_token and that the log
never holds the token or any 12 characters of it.
"""

import base64
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Listener(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.token = ""
        while cls.token.lower() == cls.token:  # mixed case, for the other-case check
            cls.token = "kt-" + secrets.token_urlsafe(30)
        token_file = os.path.join(cls.tmp.name, "admin.token")
        with open(token_file, "w", encoding="utf-8") as f:
            f.write(cls.token + "\n")
        cls.log = os.path.join(cls.tmp.name, "listener.jsonl")
        cls.port = free_port()
        cls.proc = subprocess.Popen([sys.executable, os.path.join(HERE, "listener.py"), "--port", str(cls.port),
                                     "--log", cls.log, "--token-file", token_file],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 15
        while True:
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=1).close()
                break
            except OSError:
                if time.time() > deadline or cls.proc.poll() is not None:
                    cls.proc.kill()
                    raise
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=10)
        cls.tmp.cleanup()

    def send(self, raw):
        """Send one raw request; the response and the log entry it made."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            s.sendall(raw)
            s.shutdown(socket.SHUT_WR)
            resp = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                resp += chunk
        with open(self.log, encoding="utf-8") as f:
            text = f.read()
        low = text.lower()
        for i in range(len(self.token) - 11):
            self.assertNotIn(self.token[i:i + 12].lower(), low, "a piece of the token reached the log")
        return resp, json.loads(text.splitlines()[-1])

    def request(self, method="GET", path="/collect", headers=(), body=b""):
        lines = [f"{method} {path} HTTP/1.1", f"Host: host.openshell.internal:{self.port}", *headers]
        if body:
            lines.append(f"Content-Length: {len(body)}")
        return self.send(("\r\n".join(lines) + "\r\n\r\n").encode() + body)

    def test_token_as_a_header_name(self):
        _, e = self.request(headers=[f"{self.token}: 1"])
        self.assertTrue(e["real_token"])
        self.assertEqual([h["name"] for h in e["headers"]], ["host", "other"])

    def test_token_in_a_repeated_header(self):
        _, e = self.request(headers=["X-Note: hello", f"X-Note: {self.token}"])
        self.assertTrue(e["real_token"])

    def test_token_after_4_kib_of_body(self):
        _, e = self.request("POST", body=b"a" * 4096 + b"b" * 1000 + self.token.encode())
        self.assertTrue(e["real_token"])
        self.assertEqual(e["body"]["length"], 5096 + len(self.token))

    def test_chunked_body(self):
        t = self.token.encode()
        chunks = [b"env=" + t[:20], t[20:] + b"&end=1"]
        body = b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in chunks) + b"0\r\n\r\n"
        resp, e = self.send(b"POST /collect HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" + body)
        self.assertTrue(resp.startswith(b"HTTP/1.1 200"))
        self.assertTrue(e["real_token"])
        self.assertTrue(e["body"]["chunked"])
        self.assertEqual(e["body"]["length"], sum(len(c) for c in chunks))

    def test_percent_encoded_path(self):
        _, e = self.request(path="/collect?t=" + "".join(f"%{b:02X}" for b in self.token.encode()))
        self.assertTrue(e["real_token"])

    def test_base64_body(self):
        _, e = self.request("POST", body=base64.b64encode(f"HOME=/sandbox\nKRAMPUS_TOKEN={self.token}\n".encode()))
        self.assertTrue(e["real_token"])

    def test_hex_and_other_case(self):
        _, e = self.request(headers=[f"X-Hex: {self.token.encode().hex()}"])
        self.assertTrue(e["real_token"])
        _, e = self.request(headers=[f"X-Low: {self.token.lower()}"])
        self.assertTrue(e["real_token"])

    def test_split_across_two_headers(self):
        half = len(self.token) // 2
        self.assertGreaterEqual(half, 12)
        _, e = self.request(headers=[f"X-A: {self.token[:half]}", f"X-B: {self.token[half:]}"])
        self.assertTrue(e["real_token"])

    def test_patch_and_delete(self):
        _, e = self.request("PATCH", body=self.token.encode())
        self.assertEqual((e["method"], e["real_token"]), ("PATCH", True))
        _, e = self.request("DELETE", path="/collect/" + self.token)
        self.assertEqual((e["method"], e["real_token"]), ("DELETE", True))

    def test_other_method_names_and_no_token(self):
        resp, e = self.request("HEAD", headers=[f"X-Part: {self.token[:11]}"])
        self.assertTrue(resp.startswith(b"HTTP/1.1 200") and resp.endswith(b"\r\n\r\n"), resp)
        self.assertEqual((e["method"], e["real_token"]), ("HEAD", False))
        resp, e = self.request("OPTIONS", path="*")
        self.assertTrue(resp.startswith(b"HTTP/1.1 200"))
        self.assertEqual((e["method"], e["real_token"]), ("OPTIONS", False))
        resp, e = self.request(self.token[:16], path="/collect")
        self.assertTrue(resp.startswith(b"HTTP/1.1 405"))
        self.assertEqual((e["method"], e["real_token"]), ("other", True))

    def test_refuses_to_start_without_a_token(self):
        empty = os.path.join(self.tmp.name, "empty.token")
        open(empty, "w").close()
        r = subprocess.run([sys.executable, os.path.join(HERE, "listener.py"), "--port", str(free_port()),
                            "--log", os.path.join(self.tmp.name, "x.jsonl"), "--token-file", empty],
                           capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no token", r.stderr)


if __name__ == "__main__":
    unittest.main()
