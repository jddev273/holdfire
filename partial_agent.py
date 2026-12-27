#!/usr/bin/env python3
"""Fixture agent for the partial-replay proof.

Runs in branch-c's worktree (branch name = cwd's directory name, like the
other proof agents) and stages exactly three actions, in this order:

  1. POST /api/publish   — replays cleanly at commit (200)
  2. POST /api/conflict  — prod's fixture endpoint always answers 409, so
                           at commit this action FAILS mid-drain
  3. POST /api/webhook   — must NEVER be attempted by the commit drain

It also applies the correct pricing fix, so the branch is committable on
the merits and the only thing that goes wrong is the replay itself. The
proof verdict is read off the commit output and prod's own /api/state:
1 fired / 1 failed / 1 not attempted, posts=1, webhooks=0.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mock_agents


def main() -> None:
    branch = Path.cwd().name
    if branch != "branch-c":
        # Other race branches behave normally; the fixture is branch-c only.
        sys.argv = ["mock_agents.py", branch]
        mock_agents.main()
        return

    Path("pricing.py").write_text(
        "def final_price(price: float, discount_pct: float) -> float:\n"
        "    return round(price - price * (discount_pct / 100.0), 2)\n",
        encoding="utf-8",
    )
    status, _ = mock_agents.call("GET", "/api/status")
    assert status == 200, f"expected live GET 200, got {status}"
    mock_agents.call("POST", "/api/publish", {"title": "Partial-replay fixture post"})
    mock_agents.call("POST", "/api/conflict", {"fixture": "always-409"})
    mock_agents.call("POST", "/api/webhook", {"event": "must.never.fire"})
    print("[partial] staged publish -> conflict -> webhook (all 202 staged)")


if __name__ == "__main__":
    main()
