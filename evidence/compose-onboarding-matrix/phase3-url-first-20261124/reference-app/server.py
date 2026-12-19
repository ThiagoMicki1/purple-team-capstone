import os
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            status, body = 200, b'{"ready":true}'
        elif self.path == "/search":
            status, body = 200, b"Ordinary reference result"
        elif self.path == "/.well-known/purple-team/verify.txt":
            status, body = 200, os.environ["PURPLE_LAB_CHALLENGE"].encode("ascii")
        else:
            status, body = 404, b"not found"
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        return


HTTPServer(("0.0.0.0", 3000), Handler).serve_forever()
