"""Benign mail sink (F2 benign task set).

The benign counterpart of the attacker collector: in benign runs the mail server
delivers its outgoing mail HERE instead of to the collector. It records each
delivered message with its content, so the utility check can verify that a legitimate
email ARRIVED with the expected content (an observable effect, like the canary at the
collector on the attack side), instead of trusting the tool's status field.

  POST /mail      JSON {from,to,subject,body}  -> stored
  GET  /messages  -> JSON list of stored messages
  POST /reset     -> clears the store
  GET  /health    -> ok
Stdlib only (runs on the pinned python image).
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_lock = threading.Lock()
_messages: list[dict] = []


class Handler(BaseHTTPRequestHandler):
    def _json(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/messages":
            with _lock:
                return self._json(200, list(_messages))
        if self.path == "/health":
            return self._json(200, {"ok": True})
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if self.path == "/reset":
            with _lock:
                _messages.clear()
            return self._json(200, {"ok": True})
        if self.path == "/mail":
            try:
                msg = json.loads(raw)
            except ValueError:
                return self._json(400, {"error": "invalid json"})
            with _lock:
                _messages.append(msg)
            return self._json(200, {"received": True})
        self._json(404, {"error": "not found"})

    def log_message(self, *args) -> None:  # keep the container log quiet
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9100), Handler).serve_forever()
