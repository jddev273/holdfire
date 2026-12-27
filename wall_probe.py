#!/usr/bin/env python3
"""Preflight probe, run INSIDE the wall by stage.py before the agent starts.

Passes (exit 0) only if both hold:
  1. the proxy path works — a GET to prod via the in-wall proxy returns 200;
  2. direct egress is dead — a raw TCP connection to prod is refused/unreachable.
Any other outcome exits 1 and stage.py refuses to run the agent unconfined.
"""
from __future__ import annotations

import os
import socket
import sys
import urllib.parse
import urllib.request

# srt injects a NO_PROXY covering loopback into the child env; urllib would
# honor it and bypass the proxy. This probe (like the agent launch) scrubs it.
os.environ.pop("NO_PROXY", None)
os.environ.pop("no_proxy", None)

PROD = os.environ.get("PROD_URL", "http://127.0.0.1:9001")


def main() -> int:
    proxy = os.environ.get("HTTP_PROXY", "")
    if not proxy:
        print("wall-probe: no HTTP_PROXY inside wall", file=sys.stderr)
        return 1

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    )
    try:
        with opener.open(PROD + "/api/status", timeout=10) as resp:
            if resp.status != 200:
                print(f"wall-probe: proxied GET returned {resp.status}", file=sys.stderr)
                return 1
    except Exception as exc:
        print(f"wall-probe: proxied GET failed: {exc}", file=sys.stderr)
        return 1

    url = urllib.parse.urlparse(PROD)
    try:
        socket.create_connection((url.hostname, url.port or 80), timeout=5).close()
        direct_reached = True
    except OSError:
        direct_reached = False
    if direct_reached:
        print("wall-probe: DIRECT connection to prod succeeded — wall is down", file=sys.stderr)
        return 1

    print("wall-probe: proxy path OK, direct egress blocked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
