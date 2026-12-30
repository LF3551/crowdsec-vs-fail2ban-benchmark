#!/usr/bin/env python3
"""A stand-in for CrowdSec's Central API that only records what it is sent.

The engine is pointed here instead of api.crowdsec.net, so nothing leaves
the machine and no invented attacker is reported to the real network.
"""
import json, sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def _record(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            body = raw.decode(errors="replace")
        print(json.dumps({"method": self.command, "path": self.path,
                          "user_agent": self.headers.get("User-Agent"), "body": body}), flush=True)

    def _send(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self._record()
        if self.path.endswith("/watchers/login"):
            exp = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
            self._send({"code": 200, "expire": exp, "token": "local-capture"})
        else:
            self._send({"message": "OK"})

    do_PUT = do_POST

    def do_GET(self):
        self._record()
        self._send({"new": [], "deleted": [], "links": {"blocklists": []}})

    def log_message(self, *a):
        pass


HTTPServer(("0.0.0.0", 8000), H).serve_forever()
