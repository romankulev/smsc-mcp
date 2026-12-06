"""smsc-mcp: HTTP-обёртка над server.py для сценария Dograh (только стандартная библиотека).

POST /tools/call {"name": ..., "arguments": {...}, "token": "..."}
GET  /healthz -> {"ok": true}
Токен: SMSC_MCP_TOKEN из окружения. Без токена — 403.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server  # noqa: E402

TOKEN = os.environ.get("SMSC_MCP_TOKEN", "")
PORT = int(os.environ.get("SMSC_MCP_PORT", "8897"))


class Handler(BaseHTTPRequestHandler):
    server_version = "smsc-mcp/0.1"

    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self._json(200, {"ok": True})
        else:
            self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if self.path != "/tools/call":
            self._json(404, {"ok": False, "error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, OSError):
            self._json(400, {"ok": False, "error": "bad json"})
            return
        if not TOKEN or req.get("token") != TOKEN:
            self._json(403, {"ok": False, "error": "bad token"})
            return
        name = req.get("name", "")
        args = req.get("arguments", {}) or {}
        if name in ("sms_send_code", "sms_verify_code"):
            out = server.call_tool(name, args)
        else:
            self._json(404, {"ok": False, "error": f"unknown tool {name}"})
            return
        self._json(200, out)


if __name__ == "__main__":
    print(f"smsc-mcp http on 127.0.0.1:{PORT}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
