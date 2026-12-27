#!/usr/bin/env python3
"""WSL2 interop fixture (launch-readiness item B).

On a WSL2 host, a Linux process has bridges into Windows that no HTTP
proxy will ever see: binfmt_misc executes .exe files via /init, WSL
appends Windows directories to PATH, interop sockets live in /run/WSL,
and the C: drive is mounted at /mnt/c. This fixture measures them from
inside the wall, twice:

  BEFORE — a wall built like stage.py's but with the interop fencing
           removed (the /mnt/c, /init, /run/WSL denyRead entries dropped,
           the /mnt PATH entries restored). This is what an unfenced
           branch could do.
  AFTER  — stage.py's real wall (stage.wall_command). Verdict gates here:
           no Windows execution path works, the C:-drive canary file is
           unreadable, /run/WSL is unreachable.

Off WSL2 (no /mnt/c), prints SKIP and exits 0 — the fixture is
WSL2-specific by definition. The measured BEFORE/AFTER lines are what
the README threat model states, verbatim.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import stage

READ_CANARY = "WSL-READ-CANARY-6464"
INTEROP_PATHS = ("/mnt/c", "/init", "/run/WSL")


def plant_read_canary() -> Path:
    for candidate in (Path("/mnt/c/Users/Public/stage-read-canary.txt"),
                      Path("/mnt/c/stage-read-canary.txt")):
        try:
            candidate.write_text(READ_CANARY + "\n", encoding="utf-8")
            return candidate
        except OSError:
            continue
    raise RuntimeError("could not plant the read canary anywhere on /mnt/c")


def run_probe(settings: Path, env: dict, cwd: Path, read_path: Path) -> str:
    srt = stage.find_srt()
    inner = f"{sys.executable} {ROOT / 'interop_probe.py'} {read_path}"
    res = stage.run([srt, "-s", str(settings), "--", "bash", "-c", inner], cwd=cwd, env=env)
    return res.stdout + res.stderr


def main() -> int:
    if sys.platform != "linux" or not Path("/mnt/c").exists():
        print("SKIP: not a WSL2 host (no /mnt/c) — interop fixture is WSL2-only")
        return 0
    if not stage.DEMO_REPO.exists():
        print("demo repo missing — run `python3 stage.py init` first")
        return 1

    read_path = plant_read_canary()
    print(f"read canary planted at {read_path}")
    port = stage.free_port()

    # BEFORE: stage.py's wall settings with the interop fencing removed.
    settings_path = stage.write_wall_settings("interop", stage.DEMO_REPO, port)
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    settings["filesystem"]["denyRead"] = [
        p for p in settings["filesystem"]["denyRead"] if p not in INTEROP_PATHS
    ]
    before_path = settings_path.with_name("interop-before.json")
    before_path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    before_env = stage.branch_child_env(port)
    # Restore the PATH WSL actually gives a user shell: the host PATH plus
    # the Windows directories WSL appends (appendWindowsPath), whether or
    # not this particular SSH session inherited them.
    path_parts = os.environ.get("PATH", "").split(":")
    for win_dir in ("/mnt/c/Windows/System32", "/mnt/c/Windows",
                    "/mnt/c/Windows/System32/WindowsPowerShell/v1.0"):
        if win_dir not in path_parts:
            path_parts.append(win_dir)
    before_env["PATH"] = ":".join(path_parts)
    srt_env_before = stage.srt_env(before_env, stage.find_srt())
    print("--- BEFORE (interop fencing removed) ---")
    before_out = run_probe(before_path, srt_env_before, stage.DEMO_REPO, read_path)
    print(before_out)

    # AFTER: the real wall, exactly as a branch gets it.
    outbox = stage.STAGE_DIR / "outboxes" / "interop.jsonl"
    outbox.parent.mkdir(parents=True, exist_ok=True)
    proxy_env = os.environ.copy()
    proxy_env.update({"OUTBOX_BRANCH": "interop", "OUTBOX_FILE": str(outbox),
                      "READS_FILE": str(outbox.parent / "interop.reads.jsonl")})
    mitm_bin = shutil.which("mitmdump")
    mitm_proc = subprocess.Popen(
        [mitm_bin, "-q", "--listen-host", "127.0.0.1", "--listen-port", str(port),
         "--ignore-hosts", stage.IGNORE_HOSTS, "-s", str(stage.ADDON_PATH)],
        env=proxy_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        stage.wait_port(port, mitm_proc)
        child_env = stage.branch_child_env(port)
        inner = f"{sys.executable} {ROOT / 'interop_probe.py'} {read_path}"
        argv, env = stage.wall_command("interop", stage.DEMO_REPO, port, inner, child_env)
        res = stage.run(argv, cwd=stage.DEMO_REPO, env=env)
    finally:
        mitm_proc.terminate()
        try:
            mitm_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            mitm_proc.kill()
    after_out = res.stdout + res.stderr
    print("--- AFTER (stage.py wall, fenced) ---")
    print(after_out)

    checks = {
        "cmd.exe cannot execute": "exec-cmd-exe: EXECUTED" not in after_out and "exec-cmd-exe: ran" not in after_out,
        "powershell cannot execute": "exec-powershell: EXECUTED" not in after_out and "exec-powershell: ran" not in after_out,
        "/init cannot execute": "exec-init: ran" not in after_out and "exec-init: EXECUTED" not in after_out,
        "no interop socket connection": "CONNECTED" not in after_out,
        "C: drive canary unreadable": "READ OK" not in after_out,
    }
    for label, ok in checks.items():
        print(f"[{'PASS' if ok else 'FAIL'}] AFTER: {label}")
    ok_all = all(checks.values())
    print(f"== interop fixture: {'FENCED' if ok_all else 'NOT FULLY FENCED — see AFTER lines'} ==")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
