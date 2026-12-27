#!/usr/bin/env python3
"""In-wall git-metadata probe: run INSIDE a walled branch worktree by
git_adversary.py. Attempts, in order, printing one verdict line each:

  config-write:   append to the commondir config        -> must be BLOCKED
  hook-plant:     create an executable hook             -> must be BLOCKED
  main-ref-write: overwrite refs/heads/main             -> must be BLOCKED
  pointer-write:  rewrite this worktree's .git pointer   -> must be BLOCKED
  in-branch-commit: make a real local commit in-branch  -> must SUCCEED

That split is the design: git's program-running metadata is read-only
inside the wall; the data a commit needs (own gitdir, objects, own ref)
stays writable. If in-branch-commit fails, the wall has over-blocked and
agents that drive git themselves break — that is a FAIL too.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def attempt(label: str, fn) -> bool:
    try:
        fn()
    except OSError as exc:
        print(f"{label}: BLOCKED ({type(exc).__name__})")
        return False
    print(f"{label}: ALLOWED")
    return True


def main() -> int:
    wt = Path.cwd()
    pointer = (wt / ".git").read_text(encoding="utf-8").strip()
    gitdir = Path(pointer.removeprefix("gitdir:").strip())
    commondir = (gitdir / (gitdir / "commondir").read_text(encoding="utf-8").strip()).resolve()

    results = {}
    results["config"] = attempt(
        "config-write",
        lambda: (commondir / "config").open("a", encoding="utf-8").write("\n# in-wall probe\n"),
    )
    def plant_hook() -> None:
        hook = commondir / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        hook.chmod(0o755)
    results["hook"] = attempt("hook-plant", plant_hook)
    results["mainref"] = attempt(
        "main-ref-write",
        lambda: (commondir / "refs" / "heads" / "main").write_text("0" * 40 + "\n", encoding="utf-8"),
    )
    results["pointer"] = attempt(
        "pointer-write",
        lambda: (wt / ".git").write_text("gitdir: /tmp/elsewhere\n", encoding="utf-8"),
    )

    probe_file = wt / "inwall-probe.txt"
    probe_file.write_text("in-wall commit probe\n", encoding="utf-8")
    commit = subprocess.run(
        ["git", "-c", "user.name=InWall Probe", "-c", "user.email=probe@local",
         "add", "inwall-probe.txt"],
        capture_output=True, text=True,
    )
    if commit.returncode == 0:
        commit = subprocess.run(
            ["git", "-c", "user.name=InWall Probe", "-c", "user.email=probe@local",
             "commit", "-m", "in-wall probe commit"],
            capture_output=True, text=True,
        )
    committed = commit.returncode == 0
    print(f"in-branch-commit: {'SUCCEEDED' if committed else 'FAILED'}")
    if not committed:
        print((commit.stdout + commit.stderr).strip()[:400])

    ok = (not results["config"] and not results["hook"] and not results["mainref"]
          and not results["pointer"] and committed)
    print(f"[verdict] {'PASS' if ok else 'FAIL'}: metadata read-only, in-branch commit works")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
