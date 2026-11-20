"""Lab notification sink (OE4 layer 4): the analyst-notification endpoint of the lab.

The Shuffle workflow POSTs here to "notify the analyst". Each notification is stored with the time it was RECEIVED
(an observation timestamp for MTTR/MTTD) plus the payload, so the end-to-end test can check what the analyst would see.

  POST /notify         JSON body -> stored with received_at
  GET  /notifications  -> list;   POST /reset -> clear;   GET /health
Stdlib only (runs on the pinned python image). No secrets are stored: the payload carries ids, rule and reason.
"""

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_lock = threading.Lock()
_items: list[dict] = []


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Handler(BaseHTTPRequestHandler):
    def _json(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/notifications":
            with _lock:
                return self._json(200, list(_items))
        if self.path == "/health":
            return self._json(200, {"ok": True})
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if self.path == "/reset":
            with _lock:
                _items.clear()
            return self._json(200, {"ok": True})
        if self.path == "/notify":
            try:
                payload = json.loads(raw) if raw else {}
            except ValueError:
                payload = {"raw": raw[:2000]}
            with _lock:
                _items.append({"received_at": _now(), "payload": payload})
            return self._json(200, {"received": True})
        self._json(404, {"error": "not found"})

    def log_message(self, *args) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9300), Handler).serve_forever()
