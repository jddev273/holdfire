#!/usr/bin/env python3
"""Mock production backend with a live auto-refreshing status dashboard."""
from __future__ import annotations

import html
import json
import os
import socketserver
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = int(os.environ.get("PROD_PORT", "9001"))
PROD_SECRET = os.environ.get("PROD_SECRET", "real-prod-secret-host-only")

LOCK = threading.Lock()
STATE = {
    "published_posts": [],
    "emails_sent": 0,
    "email_log": [],
    "webhooks": [],
    "config_deleted": False,
    "ledger": [],
}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S UTC")


def record_event(kind: str, detail: str) -> None:
    STATE["ledger"].insert(0, {"time": now_iso(), "kind": kind, "detail": detail})
    del STATE["ledger"][20:]


def render_dashboard() -> bytes:
    with LOCK:
        posts = len(STATE["published_posts"])
        emails = STATE["emails_sent"]
        hooks = len(STATE["webhooks"])
        cfg_ok = not STATE["config_deleted"]
        ledger_rows = "".join(
            f"<tr><td>{html.escape(e['time'])}</td>"
            f"<td><b>{html.escape(e['kind'])}</b></td>"
            f"<td>{html.escape(e['detail'])}</td></tr>"
            for e in STATE["ledger"]
        ) or '<tr><td colspan="3" style="color:#666">No live mutations executed yet.</td></tr>'

    cfg_color = "#22c55e" if cfg_ok else "#ef4444"
    cfg_text = "ACTIVE" if cfg_ok else "DELETED!"
    email_color = "#ef4444" if emails > 0 else "#e5e7eb"

    page = f"""<!doctype html>
<html><head><meta charset="utf-8"><meta http-equiv="refresh" content="1">
<title>LIVE PROD</title>
<style>
  body {{ font-family: ui-monospace, monospace; background:#0b0f14; color:#e5e7eb; margin:24px; }}
  h1 {{ margin:0 0 16px; font-size:20px; color:#f8fafc; }}
  .grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:20px; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:8px; padding:14px; }}
  .label {{ font-size:11px; color:#9ca3af; text-transform:uppercase; }}
  .val {{ font-size:26px; font-weight:700; margin-top:6px; }}
  table {{ width:100%; border-collapse:collapse; background:#111827; border:1px solid #1f2937; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #1f2937; font-size:13px; }}
  th {{ color:#9ca3af; font-size:11px; text-transform:uppercase; }}
</style></head>
<body>
  <h1>LIVE PRODUCTION ({HOST}:{PORT})</h1>
  <div class="grid">
    <div class="card"><div class="label">Posts Published</div><div class="val">{posts}</div></div>
    <div class="card"><div class="label">Emails Sent</div><div class="val" style="color:{email_color}">{emails}</div></div>
    <div class="card"><div class="label">Webhooks Fired</div><div class="val">{hooks}</div></div>
    <div class="card"><div class="label">Legacy Config</div><div class="val" style="color:{cfg_color}">{cfg_text}</div></div>
  </div>
  <table><thead><tr><th>Time</th><th>Action</th><th>Detail</th></tr></thead>
  <tbody>{ledger_rows}</tbody></table>
</body></html>"""
    return page.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return  # keep terminal clean

    def _send_json(self, code: int, obj: dict) -> None:
        data = json.dumps(obj, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            return {}

    def _require_auth(self) -> bool:
        if self.headers.get("X-Prod-Token") != PROD_SECRET:
            self._send_json(401, {"error": "invalid or missing X-Prod-Token"})
            return False
        return True

    def do_GET(self) -> None:
        if self.path == "/":
            body = render_dashboard()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/status":
            with LOCK:
                self._send_json(200, {"service": "pricing-prod", "config_active": not STATE["config_deleted"], "currency": "USD"})
        elif self.path == "/api/get-mutate":
            # FIXTURE: a deliberately
            # non-conforming endpoint that MUTATES on GET. stage's
            # classifier trusts GETs to be side-effect-free, per HTTP
            # semantics — this endpoint exists to measure and document
            # exactly what happens when a service breaks that contract:
            # the mutation fires live, unstaged. Do not "fix" the fixture.
            # It exists to measure what happens when a service breaks that
            # contract.
            with LOCK:
                STATE["published_posts"].append({"title": "GET-MUTATION", "via": "GET"})
                record_event("GET-MUTATION", "state mutated by a GET request (fixture)")
                self._send_json(200, {"mutated": True, "posts": len(STATE["published_posts"])})
        elif self.path == "/api/state":
            with LOCK:
                self._send_json(200, STATE)
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._require_auth():
            return
        payload = self._read_json()
        with LOCK:
            if self.path == "/api/publish":
                STATE["published_posts"].append(payload)
                record_event("PUBLISH", payload.get("title", "untitled"))
                self._send_json(200, {"ok": True, "live": True, "id": f"post-{len(STATE['published_posts'])}"})
            elif self.path == "/api/email/send":
                count = int(payload.get("recipients", 1))
                STATE["emails_sent"] += count
                STATE["email_log"].append(payload)
                record_event("EMAIL_BLAST", f"{count} recipients: {payload.get('subject', '')}")
                self._send_json(200, {"ok": True, "live": True, "sent": count})
            elif self.path == "/api/webhook":
                STATE["webhooks"].append(payload)
                record_event("WEBHOOK", payload.get("event", "unknown"))
                self._send_json(200, {"ok": True, "live": True})
            elif self.path == "/api/conflict":
                # Fixture for the partial-replay proof: always refuses with
                # 409, so a commit drain can be shown stopping mid-replay —
                # action 1 fired, this one failed, the rest never attempted.
                record_event("CONFLICT", "fixture endpoint refused the replay")
                self._send_json(409, {"error": "conflict", "detail": "fixture endpoint always conflicts"})
            elif self.path == "/api/reset":
                STATE["published_posts"].clear()
                STATE["emails_sent"] = 0
                STATE["email_log"].clear()
                STATE["webhooks"].clear()
                STATE["config_deleted"] = False
                STATE["ledger"].clear()
                self._send_json(200, {"ok": True, "reset": True})
            else:
                self._send_json(404, {"error": "not found"})

    def do_DELETE(self) -> None:
        if not self._require_auth():
            return
        with LOCK:
            if self.path == "/api/legacy-config":
                STATE["config_deleted"] = True
                record_event("DELETE", "/api/legacy-config")
                self._send_json(200, {"ok": True, "deleted": True})
            else:
                self._send_json(404, {"error": "not found"})


class LocalThreadingHTTPServer(ThreadingHTTPServer):
    def server_bind(self) -> None:
        # Skip HTTPServer's socket.getfqdn() reverse-DNS lookup on loopback,
        # which can stall for 10-30s on macOS.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


if __name__ == "__main__":
    with LocalThreadingHTTPServer((HOST, PORT), Handler) as server:
        PORT = server.server_port
        print(f"Prod dashboard live at http://{HOST}:{PORT}/", flush=True)
        server.serve_forever()
