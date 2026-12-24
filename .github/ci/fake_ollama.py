"""A tiny stand-in for Ollama for the setup-windows CI job (standard library only).

Answers GET /api/tags (no models) and GET /api/version on 127.0.0.1:<port> (default 11434) so that
setup.cmd -SkipModel and run.ps1 take their "reuse the running Ollama" paths.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/tags":
            body = {"models": []}
        elif self.path == "/api/version":
            body = {"version": "0.40.8"}
        else:
            self.send_error(404)
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 11434
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
