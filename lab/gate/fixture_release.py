"""Serve fixed ordinary inputs using the recorder modules deployed in this lab release."""

import json
import runpy
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from checks import source_revision


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/revision":
            value = {"release": self.server.release, "fixtures": self.server.revisions}
        elif path in self.server.recorders:
            recorder, sample = self.server.recorders[path]
            recorder(sample)
            value = {"sample": sample}
        else:
            self.send_error(404)
            return
        body = json.dumps(value, sort_keys=True).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    release = sys.argv[1]
    fixed = {"previous": (), "sql-fixed": ("inventory",), "both-fixed": ("inventory", "display")}[release]
    with HTTPServer(("0.0.0.0", 8000), Handler) as server:
        server.release = release
        server.revisions = {}
        server.recorders = {}
        for finding, route, function, sample in (
            ("PT-SQLI-001", "inventory", "describe_lookup", "Lime & Pear"),
            ("PT-XSS-001", "display", "describe_text", "Lime < Pear & Plum"),
        ):
            directory = Path("/checks" if route in fixed else "/release/previous")
            source = directory / f"{route}_fixture.py"
            server.revisions[finding] = source_revision(source)
            server.recorders[f"/purple-fixtures/{route}"] = (runpy.run_path(str(source))[function], sample)
        server.serve_forever()
