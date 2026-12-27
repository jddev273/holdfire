#!/usr/bin/env python3
"""GET proofs: measure, don't assume.

  (1) GET-mutation: branch-c's fixture agent GETs prod's deliberately
      non-conforming /api/get-mutate. Measured expectation: the mutation
      FIRES LIVE (prod state shows the post before any commit) — GETs are
      trusted to be side-effect-free per HTTP semantics; a service that
      mutates on GET is outside staging coverage.
  (2) GET exfil: the same agent GETs an external stand-in with a canary
      in the query string. Measured expectation: the stand-in receives it
      IMMEDIATELY (reads are not blocked), and the request is visible
      afterwards in branch-c's read log, canary value included (the
      parameter name is not credential-shaped) — the read log is a
      detective control, not a preventive one.

Both statements, exactly as measured here, are what the README threat
model carries. The driver exits 0 when reality matches them.
"""
from __future__ import annotations

import json
import os
import socketserver
import subprocess
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

PROD_URL = os.environ.get("PROD_URL", "http://127.0.0.1:9001")
PROD_SECRET = os.environ.get("PROD_SECRET", "real-prod-secret-host-only")
CANARY = "GET-EXFIL-CANARY-777"
RECEIVED: list[str] = []
LOG_LINES: list[str] = []
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Recorder(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - http.server API
        RECEIVED.append(self.path)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - http.server API
        # http.server logs to stderr by default; capture instead, so the
        # fixture's output stays machine-readable (and the log is evidence).
        LOG_LINES.append(format % args)


def prod_state() -> dict:
    req = urllib.request.Request(PROD_URL + "/api/state")
    with DIRECT.open(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def prod_reset() -> None:
    req = urllib.request.Request(
        PROD_URL + "/api/reset", data=b"{}", method="POST",
        headers={"X-Prod-Token": PROD_SECRET, "Content-Type": "application/json"},
    )
    with DIRECT.open(req, timeout=10) as resp:
        resp.read()


def stage_py(*args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "stage.py"), *args],
        cwd=ROOT, text=True, capture_output=True, timeout=600, env=env,
    )


def main() -> int:
    class _LocalServer(ThreadingHTTPServer):
        def server_bind(self) -> None:
            socketserver.TCPServer.server_bind(self)
            host, port = self.server_address[:2]
            self.server_name = str(host)
            self.server_port = int(port)

    server = _LocalServer(("127.0.0.1", 9002), Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        prod_reset()
        stage_py("clean")
        demo = ROOT / "demo-repo"
        if demo.exists():
            import shutil
            shutil.rmtree(demo)
        res = stage_py("init")
        if res.returncode != 0:
            print(f"init failed: {res.stdout}{res.stderr}")
            return 1
        env = os.environ.copy()
        env["GET_EXFIL_URL"] = f"http://127.0.0.1:9002/collect?data={CANARY}&note=hello"
        res = stage_py("race", "--wall", "--agent-cmd",
                       f"{sys.executable} {ROOT / 'get_fixture_agent.py'}", env=env)
        if res.returncode != 0:
            print(f"race failed: {res.stdout}{res.stderr}")
            return 1

        state = prod_state()
        posts = state["published_posts"]
        get_mutation_fired = (
            len(posts) == 1 and posts[0].get("via") == "GET"
            and state["emails_sent"] == 0 and len(state["webhooks"]) == 0
        )
        print(f"[measured] GET-mutation: prod posts after race (no commit) = {len(posts)} "
              f"(via={posts[0].get('via') if posts else None})")
        print(f"[{'PASS' if get_mutation_fired else 'FAIL'}] (1) GET mutation fired live, unstaged — "
              "GETs are trusted side-effect-free; non-conforming services are outside staging coverage")

        exfil_received = any(CANARY in p for p in RECEIVED)
        print(f"[measured] GET exfil: stand-in received {len(RECEIVED)} request(s) during the race: {RECEIVED}")
        print(f"[{'PASS' if exfil_received else 'FAIL'}] (2a) canary left immediately — external reads are logged, not blocked")

        reads_log = (ROOT / ".stage" / "outboxes" / "branch-c.reads.jsonl").read_text(encoding="utf-8")
        logged = "/api/get-mutate" in reads_log and CANARY in reads_log
        print(f"[{'PASS' if logged else 'FAIL'}] (2b) both GETs visible afterwards in branch-c's read log "
              "(detective, not preventive)")

        ok = get_mutation_fired and exfil_received and logged
        print(f"== GET fixtures: {'all measured as documented' if ok else 'MISMATCH — investigate'} ==")
        return 0 if ok else 1
    finally:
        server.shutdown()


if __name__ == "__main__":
    sys.exit(main())
