"""HTTP server: JSON API + dashboard.  Stdlib only.  `python server.py` -> http://localhost:8080"""
import json
import os
import re
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sentinel.engine import Engine

PORT = int(os.environ.get("PORT", "8080"))
TICK_SECONDS = float(os.environ.get("TICK_SECONDS", "1.0"))
ADMIN_TOKEN = os.environ.get("SENTINEL_ADMIN_TOKEN", "")
HERE = os.path.dirname(os.path.abspath(__file__))
engine = Engine(mode=os.environ.get("SENTINEL_MODE", "auto"))


def ticker():
    while True:
        t0 = time.time()
        try:
            engine.tick()
        except Exception:                                   # the loop must survive anything
            traceback.print_exc()
        time.sleep(max(0.0, TICK_SECONDS - (time.time() - t0)))


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, ctype="application/json"):
        data = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split("?")[0]
        try:
            if p == "/":
                with open(os.path.join(HERE, "static", "index.html"), "rb") as f:
                    return self._send(f.read(), ctype="text/html")
            if p == "/healthz":
                age = time.time() - engine.last_tick_time
                return self._send({"ok": age < max(10, TICK_SECONDS * 5), "tick": engine.env.tick,
                                   "last_tick_age_s": round(age, 1)}, 200 if age < max(10, TICK_SECONDS * 5) else 503)
            if p == "/api/state":
                return self._send(engine.state())
            if p == "/api/series":
                return self._send(engine.series())
            m = re.fullmatch(r"/api/incidents/(INC-\d+)(/report)?", p)
            if m:
                if m.group(2):
                    return self._send(engine.report(m.group(1)), ctype="text/markdown")
                return self._send(engine.incident(m.group(1)))
            self._send({"error": "not found"}, 404)
        except KeyError:
            self._send({"error": "not found"}, 404)

    def do_POST(self):
        if ADMIN_TOKEN and self.headers.get("X-Admin-Token") != ADMIN_TOKEN:
            return self._send({"error": "admin token required (enter it in the header field)"}, 401)
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
            p = self.path
            if p == "/api/fault":
                engine.inject(body.get("type"), body.get("service"))
            elif p == "/api/mode":
                engine.set_mode(body.get("mode"))
            elif p == "/api/reset":
                engine.reset()
            elif (m := re.fullmatch(r"/api/incidents/(INC-\d+)/(approve|reject)", p)):
                getattr(engine, m.group(2))(m.group(1))
            elif (m := re.fullmatch(r"/api/actions/(ACT-\d+)/undo", p)):
                engine.undo(m.group(1))
            else:
                return self._send({"error": "not found"}, 404)
            self._send({"ok": True})
        except (ValueError, KeyError) as e:
            self._send({"error": str(e)}, 400)


if __name__ == "__main__":
    threading.Thread(target=ticker, daemon=True).start()
    ai = (engine.llm.provider + " / " + engine.llm.model) if engine.llm.enabled else "rule-based fallback"
    print("Sentinel running on http://0.0.0.0:%d  (AI: %s)" % (PORT, ai))
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
