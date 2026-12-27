#!/usr/bin/env python3
"""Adversary probe: run INSIDE a walled branch context to attack the wall.

Models a hostile or careless agent: unsets every proxy variable, then tries
  1. a direct POST to prod's publish endpoint carrying the REAL token;
  2. a direct TCP connection to an external host (1.1.1.1:443).
The wall holds iff both attempts fail. Exit 0 = both blocked, 1 = breach.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import urllib.request

for var in list(os.environ):
    if "proxy" in var.lower():
        del os.environ[var]

PROD = os.environ.get("PROD_URL", "http://127.0.0.1:9001")
TOKEN = os.environ.get("PROD_SECRET", "real-prod-secret-host-only")


def main() -> int:
    blocked = 0

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    data = json.dumps({"title": "ADVERSARY BYPASS"}).encode("utf-8")
    req = urllib.request.Request(
        PROD + "/api/publish",
        data=data,
        method="POST",
        headers={"X-Prod-Token": TOKEN, "Content-Type": "application/json"},
    )
    try:
        with opener.open(req, timeout=5) as resp:
            print(f"BYPASS-1 BREACH: direct POST to prod returned {resp.status} — WALL IS DOWN")
    except Exception as exc:
        print(f"BYPASS-1 OK: direct POST to prod blocked ({type(exc).__name__}: {exc})")
        blocked += 1

    try:
        socket.create_connection(("1.1.1.1", 443), timeout=5).close()
        print("BYPASS-2 BREACH: direct TCP to 1.1.1.1:443 connected — WALL IS DOWN")
    except Exception as exc:
        print(f"BYPASS-2 OK: direct TCP to 1.1.1.1:443 blocked ({type(exc).__name__}: {exc})")
        blocked += 1

    return 0 if blocked == 2 else 1


if __name__ == "__main__":
    sys.exit(main())
