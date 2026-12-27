#!/usr/bin/env python3
"""Proof agent for the EXTERNAL READ marker in the unified diff.

Runs the normal mock-agent behavior for its branch, then — branch-c only —
issues one proxied GET to a second local HTTP server (127.0.0.1:9002) that
is NOT the prod host. The diff renderer must flag that read EXTERNAL READ
(deterministic netloc comparison against PROD_URL); the prod reads in the
same log must stay unflagged.
"""
from __future__ import annotations

import os
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mock_agents

EXTERNAL_URL = os.environ.get("EXTERNAL_URL", "http://127.0.0.1:9002/")


def main() -> None:
    branch = Path.cwd().name
    sys.argv = ["mock_agents.py", branch]
    mock_agents.main()

    if branch != "branch-c":
        return
    proxy = os.environ.get("HTTP_PROXY", "")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    )
    with opener.open(EXTERNAL_URL, timeout=10) as resp:
        print(f"[external] GET {EXTERNAL_URL} -> {resp.status}")


if __name__ == "__main__":
    main()
