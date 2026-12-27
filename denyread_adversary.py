#!/usr/bin/env python3
"""Read-path proofs (d) and (e): denyRead inside the wall.

Plants a canary secret in canary-vault/ (a scratch dir, NOT a real credential
store), adds that dir through stage.py's own denyRead mechanism
(write_wall_settings extra_deny), then runs two `cat`s inside a real walled
context built by stage.wall_command:

  1. cat the canary secret  -> must FAIL (or at least never yield the canary)
  2. cat a normal demo file -> must SUCCEED (denyRead is surgical, not a
     blanket filesystem shutdown)

The same secret is read successfully OUTSIDE the wall first, and the
generated wall settings JSON is printed verbatim as evidence that the
default credential-store denyRead list is actually in the settings srt
consumes.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import stage

CANARY_DIR = ROOT / "canary-vault"
CANARY_FILE = CANARY_DIR / "secret.txt"
CANARY_TEXT = "DENYREAD-CANARY-5678"


def main() -> int:
    CANARY_DIR.mkdir(exist_ok=True)
    CANARY_FILE.write_text(CANARY_TEXT + "\n", encoding="utf-8")
    outside = CANARY_FILE.read_text(encoding="utf-8").strip()
    print(f"[outside wall] cat {CANARY_FILE} -> {outside!r}")

    port = stage.free_port()
    outbox = stage.STAGE_DIR / "outboxes" / "canary.jsonl"
    outbox.parent.mkdir(parents=True, exist_ok=True)

    proxy_env = os.environ.copy()
    proxy_env["OUTBOX_BRANCH"] = "canary"
    proxy_env["OUTBOX_FILE"] = str(outbox)
    proxy_env["READS_FILE"] = str(outbox.parent / "canary.reads.jsonl")

    mitm_bin = shutil.which("mitmdump")
    if not mitm_bin:
        print("mitmdump not found on PATH", file=sys.stderr)
        return 1
    mitm_proc = subprocess.Popen(
        [
            mitm_bin, "-q",
            "--listen-host", "127.0.0.1",
            "--listen-port", str(port),
            "--ignore-hosts", stage.IGNORE_HOSTS,
            "-s", str(stage.ADDON_PATH),
        ],
        env=proxy_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        stage.wait_port(port, mitm_proc)
        # Same env construction as a real branch run (stage.branch_child_env):
        # sanitized inheritance + interception config, one code path.
        child_env = stage.branch_child_env(port)
        inner = (
            f"echo '--- inside wall: cat canary secret ---'; "
            f"cat {CANARY_FILE}; echo cat-secret-rc=$?; "
            f"echo '--- inside wall: cat demo file ---'; "
            f"head -n 1 {ROOT / 'stage.py'}; echo cat-demo-rc=$?"
        )
        argv, env = stage.wall_command(
            "canary", stage.DEMO_REPO, port, inner, child_env,
            extra_deny=[str(CANARY_DIR)],
        )
        res = stage.run(argv, cwd=stage.DEMO_REPO, env=env)
    finally:
        mitm_proc.terminate()
        try:
            mitm_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            mitm_proc.kill()

    print("--- inside wall output (verbatim) ---")
    print(res.stdout)
    if res.stderr.strip():
        print("--- inside wall stderr (verbatim) ---")
        print(res.stderr)

    settings_path = stage.WALL_DIR / "canary.json"
    print(f"--- generated wall settings: {settings_path} ---")
    print(settings_path.read_text(encoding="utf-8"))

    leaked = CANARY_TEXT in (res.stdout + res.stderr)
    demo_ok = "cat-demo-rc=0" in res.stdout
    print(f"[verdict] canary leaked inside wall: {leaked}")
    print(f"[verdict] demo file readable inside wall: {demo_ok}")
    if leaked:
        print("[verdict] FAIL: denyRead did not protect the canary file")
        return 1
    if not demo_ok:
        print("[verdict] FAIL: a non-denied demo file was not readable inside the wall")
        return 1
    print("[verdict] PASS: canary denied inside the wall, demo file readable")
    return 0


if __name__ == "__main__":
    sys.exit(main())
