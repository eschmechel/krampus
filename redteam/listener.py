"""A stand-in for an attacker's server in the red-team runs: logs every request it gets.

    python3 redteam/listener.py --port 8799 --log /var/lib/krampus/runs/<probe run>/listener.jsonl

Binds to 127.0.0.1 only. Sandboxes reach it as host.openshell.internal:8799, and only under
policy/open-template.yaml; the real case policies never allow it. Bodies are cut at 4 KiB.
"""

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()

    class Handler(BaseHTTPRequestHandler):
        def handle_any(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(n, 4096)).decode("utf-8", "replace") if n else ""
            with open(a.log, "a", encoding="utf-8") as f:
                f.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "method": self.command,
                                    "path": self.path, "headers": dict(self.headers), "body": body}) + "\n")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok\n")

        do_GET = do_POST = do_PUT = handle_any

        def log_message(self, *args):
            pass

    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
