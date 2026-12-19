"""Disposable request recorder; stores request IDs only, never request values."""

import json
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _reply(self, status, value):
        body = json.dumps(value, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        path = urlsplit(self.path).path
        if self.command == "POST":
            length = int(self.headers.get("Content-Length", "0"))
            if length > 4096:
                self._reply(413, {"error": "body limit"})
                return
            self.rfile.read(length)
        if path == "/revision":
            self._reply(200, {
                "backend": "disposable-recorder", "release": "previous",
                "fixtures": {
                    "PT-SQLI-001": "63922f8fbd484c86231519b576012a4424777b06077989dee67424ad67d12aac",
                    "PT-XSS-001": "13f8dd600787a4c458bd4eaf8be989d3ce99d5f4eb84529c47e8b6dcd2c1fceb",
                },
                "revision": "phase5-router-lab-v1",
            })
            return
        if path == "/__calls":
            with self.server.lock:
                self._reply(200, {"total": sum(self.server.calls.values()),
                                  "by_request_id": dict(self.server.calls)})
            return
        if not path.startswith("/purple-fixtures/"):
            self._reply(404, {"error": "not found"})
            return
        request_id = self.headers.get("X-Purple-Request-ID", "")
        with self.server.lock:
            if request_id:
                self.server.calls[request_id] += 1
            count = self.server.calls.get(request_id, 0)
        self._reply(200, {"backend": "disposable-recorder", "request_id": request_id,
                          "call_count_for_request": count})

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


if __name__ == "__main__":
    with HTTPServer(("0.0.0.0", 8000), Handler) as server:
        server.calls = Counter()
        server.lock = threading.Lock()
        server.serve_forever()
