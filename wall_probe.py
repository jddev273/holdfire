#!/usr/bin/env python3
"""Preflight probe, run INSIDE the wall by Holdfire before the agent starts.

Passes (exit 0) only if all three hold:
  1. the proxy path works — a GET to prod via the in-wall proxy returns 200;
  2. direct egress is dead — a raw TCP connection to prod is refused/unreachable;
  3. on Linux, the payload process itself runs under a seccomp filter.
Any other outcome exits 1 and Holdfire refuses to run the agent unconfined.
"""
from __future__ import annotations

import os
import socket
import sys
import urllib.parse
import urllib.request
from pathlib import Path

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
        direct_port = url.port
    except ValueError:
        print(f"wall-probe: PROD_URL has an invalid port: {PROD!r}", file=sys.stderr)
        return 1
    try:
        socket.create_connection((url.hostname, direct_port or (443 if url.scheme == "https" else 80)), timeout=5).close()
        direct_reached = True
    except OSError:
        direct_reached = False
    if direct_reached:
        print("wall-probe: DIRECT connection to prod succeeded — wall is down", file=sys.stderr)
        return 1

    if seccomp_check() != 0:
        return 1

    print("wall-probe: proxy path OK, direct egress blocked")
    return 0


def seccomp_check() -> int:
    """Deep probe (Linux only): the payload's OWN confinement state, read
    from /proc/self/status. srt applies a seccomp filter to the sandboxed
    process (its apply-seccomp step); a healthy wall shows Seccomp: 2
    (filter mode). If that step is broken — Ubuntu 26.04's stock AppArmor
    profile bwrap-userns-restrict confines bwrap children under
    unpriv_bwrap and apply-seccomp dies writing /proc/self/setgroups —
    the sandbox can start DEGRADED (no filter) instead of failing. A
    probe that only checks 'did a process start' cannot see that; the
    Seccomp field can.
    Non-Linux walls (Seatbelt) have no /proc: skip.
    """
    if sys.platform != "linux":
        print("wall-probe: seccomp check skipped (non-Linux wall)")
        return 0
    try:
        status = Path("/proc/self/status").read_text(encoding="utf-8")
    except OSError as exc:
        print(f"wall-probe: cannot read /proc/self/status ({exc})", file=sys.stderr)
        return 1
    value = None
    for line in status.splitlines():
        if line.startswith("Seccomp:"):
            value = line.split(":", 1)[1].strip()
    if value != "2":
        print(
            f"wall-probe: SECCOMP CHECK FAILED (Seccomp: {value}, expected 2): the sandbox started "
            "WITHOUT its seccomp filter — a degraded wall. Known cause: Ubuntu 26.04 stock AppArmor "
            "bwrap-userns-restrict (unpriv_bwrap) breaks srt's apply-seccomp on /proc/self/setgroups.",
            file=sys.stderr,
        )
        return 1
    print("wall-probe: seccomp filter active (Seccomp: 2)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
