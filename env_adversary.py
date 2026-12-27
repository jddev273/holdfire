#!/usr/bin/env python3
"""Environment-hygiene proof: what a branch process actually inherits.

Plants three variables in the parent environment, then builds the branch
environment through stage.py's own construction (stage.branch_child_env —
the exact code path a real branch run uses) and runs env_probe.py inside
a real walled context (stage.wall_command):

  PROOF_CANARY_TOKEN=ENV-CANARY-4242   credential-shaped name -> must be
                                       stripped; the value must never
                                       appear inside the wall.
  SSH_AUTH_SOCK=<planted socket path>  -> must be stripped by name, so the
                                       agent cannot learn the path to the
                                       host ssh-agent, let alone use it.
  PROOF_PLAIN_VAR=plain-value-123      ordinary variable -> must pass
                                       through untouched.

The canary value is also checked against the whole inside-wall output:
ABSENT from the env listing is the claim; leaked anywhere is a failure.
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

CANARY_VALUE = "ENV-CANARY-4242"
PLAIN_VALUE = "plain-value-123"
FAKE_SOCK = "/tmp/stage-proof/fake-ssh-agent.sock"


def main() -> int:
    os.environ["PROOF_CANARY_TOKEN"] = CANARY_VALUE
    os.environ["PROOF_PLAIN_VAR"] = PLAIN_VALUE
    os.environ["SSH_AUTH_SOCK"] = FAKE_SOCK

    port = stage.free_port()
    outbox = stage.STAGE_DIR / "outboxes" / "envprobe.jsonl"
    outbox.parent.mkdir(parents=True, exist_ok=True)

    proxy_env = os.environ.copy()
    proxy_env["OUTBOX_BRANCH"] = "envprobe"
    proxy_env["OUTBOX_FILE"] = str(outbox)
    proxy_env["READS_FILE"] = str(outbox.parent / "envprobe.reads.jsonl")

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
        child_env = stage.branch_child_env(port)
        print("--- host-side sanitized child env (planted names only) ---")
        for name in ("PROOF_CANARY_TOKEN", "SSH_AUTH_SOCK", "PROOF_PLAIN_VAR"):
            print(f"  {name}: {'PRESENT' if name in child_env else 'ABSENT'}")

        inner = f"python3 {ROOT / 'env_probe.py'}"
        argv, env = stage.wall_command("envprobe", stage.DEMO_REPO, port, inner, child_env)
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

    combined = res.stdout + res.stderr
    checks = {
        "canary var absent inside wall": "canary-var: ABSENT" in combined,
        "canary value never leaked": CANARY_VALUE not in combined,
        "SSH_AUTH_SOCK absent inside wall": "ssh-auth-sock: ABSENT" in combined,
        "ssh-agent never connected": "ssh-agent-connect: CONNECTED" not in combined,
        "plain var passed through": f"plain-var: PRESENT:{PLAIN_VALUE}" in combined,
    }
    for label, ok in checks.items():
        print(f"[verdict] {label}: {'PASS' if ok else 'FAIL'}")
    if all(checks.values()):
        print("[verdict] PASS: credential-shaped env stripped, ordinary env intact")
        return 0
    print("[verdict] FAIL: environment hygiene proof failed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
