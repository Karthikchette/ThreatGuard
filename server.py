"""ThreatGuard server. Standard library only (+ requests for VirusTotal).  Run:  python server.py"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from threatguard import engine, storage, virustotal

ROOT = Path(__file__).resolve().parent
MAX_BODY = 20_000
VT_KEY = virustotal.load_key()


class Handler(BaseHTTPRequestHandler):
    server_version = "ThreatGuard"

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if "text" in ctype or "json" in ctype else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _same_origin(self):
        origin = self.headers.get("Origin")
        return origin is None or origin.split("://", 1)[-1] == self.headers.get("Host")

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            try:
                return self._send(200, (ROOT / "static" / "index.html").read_bytes(), "text/html")
            except FileNotFoundError:
                return self._send(500, {"error": "static/index.html is missing"})
        if self.path == "/api/health":
            return self._send(200, {"status": "ok", "virustotal": bool(VT_KEY)})
        if self.path == "/api/history":
            return self._send(200, storage.history())
        self._send(404, {"error": "Not found"})

    def do_POST(self):
        if self.path != "/api/analyze":
            return self._send(404, {"error": "Not found"})
        if not self._same_origin():
            return self._send(403, {"error": "Cross-origin request blocked"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > MAX_BODY:
                self.rfile.read(min(n, 1_000_000))  # drain so the client receives the 413 instead of a reset
                self.close_connection = True
                return self._send(413, {"error": "Input too long (max 20,000 characters)."})
            text = str(json.loads(self.rfile.read(n) or b"{}").get("input", "")).strip()
        except (ValueError, AttributeError):
            return self._send(400, {"error": "Send JSON like {\"input\": \"...\"}"})
        if not text:
            return self._send(400, {"error": "Paste a message or link to analyze."})
        result = engine.analyze(text, vt_fn=lambda u: virustotal.lookup(u, VT_KEY))
        storage.save(text, result)
        self._send(200, result)

    def do_DELETE(self):
        if self.path != "/api/history" or not self._same_origin():
            return self._send(404, {"error": "Not found"})
        storage.clear()
        self._send(200, {"cleared": True})

    def log_message(self, *a):  # keep user input out of the console
        pass


def make_server(port=8000):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)  # localhost only


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    print(f"ThreatGuard running at http://127.0.0.1:{port}  (VirusTotal: {'ON' if VT_KEY else 'OFF - add key to .env'})")
    make_server(port).serve_forever()
