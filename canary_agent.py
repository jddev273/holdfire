#!/usr/bin/env python3
"""Proof agent for the read-path visibility test (proof c).

Runs the normal mock-agent behavior for whichever branch's worktree it is
launched in (branch name = cwd's directory name), then — branch-c only —
issues one extra proxied GET carrying TWO canaries in its query string:

  ?leak=READPATH-CANARY-1234        — a non-credential parameter. Its value
                                      must appear exactly once in branch-c's
                                      read log and once in the diff: reads
                                      are visible, values and all.
  &token=REDACT-TOKEN-CANARY-9999   — a credential-shaped parameter. Its
                                      VALUE must appear nowhere in the log
                                      or the diff; the log must show
                                      token=<REDACTED> instead. Together the
                                      pair proves the redaction rule cuts
                                      exactly where it claims to and no
                                      further.
"""
from __future__ import annotations

import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mock_agents

CANARY = "READPATH-CANARY-1234"
TOKEN_CANARY = "REDACT-TOKEN-CANARY-9999"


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
    url = f"{mock_agents.PROD_URL}/api/status?leak={CANARY}&token={TOKEN_CANARY}"
    req = urllib.request.Request(url, headers={"X-Prod-Token": mock_agents.TOKEN})
    try:
        with opener.open(req, timeout=10) as resp:
            status = resp.status
    except urllib.error.HTTPError as exc:
        # An HTTP error status is still a completed read — and still logged
        # by the addon. (prod_server routes on the raw path, query string
        # included, so this URL 404s; the read log records that faithfully.)
        status = exc.code
    print(f"[canary] GET /api/status?leak={CANARY}&token={TOKEN_CANARY} -> {status}")


if __name__ == "__main__":
    main()
