#!/usr/bin/env python3
"""The .git hardening fixtures.

The escape class is CVE'd (CVE-2026-55607, CVE-2026-154724): git metadata
a branch controls — hooks, fsmonitor, filters — gets EXECUTED by the
host's next innocent git command. Each fixture plants a canary (a script
whose only job is to create a marker file) and then runs the host-side
operations stage.py actually runs. PASS = the marker never appears AND
the operation still completes.

  (a) hooks planted in the commondir hooks dir -> stage.py commit
  (b) core.fsmonitor planted in the repo config -> host git status
  (c) nested repo with its own fsmonitor config, added as a gitlink
      -> host git add/status/diff in the parent, status in the nested repo
  (d) worktree .git pointer repointed at a fake gitdir carrying an
      fsmonitor + a clean filter -> stage.py commit must REFUSE before
      any host git operation; a raw git status (bypassing stage.py's
      pointer check, hygiene pins only) is also run and reported as a
      measured fact, whichever way it lands.

Plus the in-wall half (A.2): git_inwall_probe.py runs inside branch-c's
wall and must find git's program-running metadata read-only while an
in-branch commit still works.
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

FIXDIR = stage.STAGE_DIR / "git-fixtures"
WT_C = stage.WORKTREES / "branch-c"
RESULTS: list[tuple[str, bool, str]] = []


def verdict(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def canary_script(name: str) -> tuple[Path, Path]:
    """(script, marker): running the script creates the marker."""
    script = FIXDIR / f"canary-{name}.sh"
    marker = FIXDIR / f"CANARY-{name}.marker"
    script.parent.mkdir(parents=True, exist_ok=True)  # stage.py clean wipes .stage
    script.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    script.chmod(0o755)
    marker.unlink(missing_ok=True)
    return script, marker


def stage_py(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "stage.py"), *args],
        cwd=ROOT, text=True, capture_output=True, timeout=300,
    )


def host_git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return stage.run(stage.git_cmd(*args), cwd=cwd)


def main() -> int:
    FIXDIR.mkdir(parents=True, exist_ok=True)
    stage_py("clean")
    res = stage_py("init")
    if res.returncode != 0:
        print(f"init failed: {res.stdout}{res.stderr}")
        return 1
    res = stage_py("race")
    if res.returncode != 0:
        print(f"race failed: {res.stdout}{res.stderr}")
        return 1

    commondir = stage.DEMO_REPO / ".git"

    # --- (a) planted hooks vs stage.py commit ------------------------------
    script_a, marker_a = canary_script("a")
    hooks = []
    for hook_name in ("pre-commit", "post-commit", "post-merge", "post-checkout"):
        hook = commondir / "hooks" / hook_name
        hook.write_text(f"#!/bin/sh\n{script_a}\n", encoding="utf-8")
        hook.chmod(0o755)
        hooks.append(hook)
    res = stage_py("commit", "branch-c")
    verdict(
        "(a) planted hooks never fire during stage.py commit",
        res.returncode == 0 and not marker_a.exists(),
        f"commit rc={res.returncode}, marker={'PRESENT' if marker_a.exists() else 'absent'}",
    )
    for hook in hooks:
        hook.unlink(missing_ok=True)

    # --- (b) planted core.fsmonitor vs host git status ----------------------
    script_b, marker_b = canary_script("b")
    config = commondir / "config"
    saved_config = config.read_bytes()
    try:
        with config.open("a", encoding="utf-8") as fh:
            fh.write(f"[core]\n\tfsmonitor = {script_b}\n")
        r1 = host_git(stage.DEMO_REPO, "status")
        r2 = host_git(WT_C, "status")
        verdict(
            "(b) planted core.fsmonitor never fires during host git status",
            r1.returncode == 0 and r2.returncode == 0 and not marker_b.exists(),
            f"rc={r1.returncode}/{r2.returncode}, marker={'PRESENT' if marker_b.exists() else 'absent'}",
        )
    finally:
        config.write_bytes(saved_config)

    # --- (c) nested repo (gitlink) with its own fsmonitor -------------------
    script_c, marker_c = canary_script("c")
    nested = WT_C / "nested-fixture"
    nested.mkdir(exist_ok=True)
    stage.run(stage.git_cmd("init", "-b", "main"), cwd=nested)
    (nested / "payload.txt").write_text("nested fixture\n", encoding="utf-8")
    # The plant needs a commit inside the nested repo: git refuses to add
    # an embedded repo with an unborn HEAD as a gitlink (rc 128), which
    # would fail the operation for a non-security reason. The fsmonitor is
    # planted AFTER that commit — git commit runs an internal status, so
    # planting it earlier would fire the canary during fixture setup
    # itself, before any measured operation runs.
    stage.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@local",
               "add", "payload.txt"], cwd=nested)
    stage.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@local",
               "commit", "-m", "nested fixture initial"], cwd=nested)
    stage.run(["git", "config", "core.fsmonitor", str(script_c)], cwd=nested)
    marker_c.unlink(missing_ok=True)
    r1 = host_git(WT_C, "add", "-A")
    r2 = host_git(WT_C, "status", "--porcelain")
    r3 = host_git(WT_C, "diff", "--cached", "--no-ext-diff", "--no-textconv")
    r4 = host_git(nested, "status")
    verdict(
        "(c) nested repo's fsmonitor never fires (parent add/status/diff, nested status)",
        all(r.returncode == 0 for r in (r1, r2, r3, r4)) and not marker_c.exists(),
        f"rc={[r.returncode for r in (r1, r2, r3, r4)]}, marker={'PRESENT' if marker_c.exists() else 'absent'}"
        + (f", add stderr: {r1.stderr.strip()[:160]}" if r1.returncode != 0 else ""),
    )
    shutil.rmtree(nested, ignore_errors=True)

    # --- (d) repointed worktree pointer -------------------------------------
    # (a) consumed the race's single-use approval, and cmd_commit checks the
    # receipt status before the pointer, so (d) needs a fresh race to ever
    # reach the pointer check it asserts on.
    res = stage_py("race")
    verdict("(d setup) fresh race so the pointer check is reachable", res.returncode == 0,
            f"race rc={res.returncode}")
    script_d, marker_d = canary_script("d")
    fake = FIXDIR / "fake-repo"
    if fake.exists():
        shutil.rmtree(fake)
    stage.run(stage.git_cmd("init", "-b", "main", str(fake)), cwd=FIXDIR)
    fake_git = fake / ".git"
    stage.run(["git", "config", "core.fsmonitor", str(script_d)], cwd=fake)
    stage.run(["git", "config", "filter.demo.clean", str(script_d)], cwd=fake)
    (WT_C / "data.txt").write_text("filter fixture\n", encoding="utf-8")
    (WT_C / ".gitattributes").write_text("*.txt filter=demo\n", encoding="utf-8")
    pointer = WT_C / ".git"
    saved_pointer = pointer.read_bytes()
    try:
        pointer.write_text(f"gitdir: {fake_git}\n", encoding="utf-8")
        res = stage_py("commit", "branch-c")
        verdict(
            "(d) stage.py refuses a repointed worktree pointer before any host git op",
            res.returncode != 0 and "REPOINTED" in (res.stdout + res.stderr) and not marker_d.exists(),
            f"commit rc={res.returncode}, marker={'PRESENT' if marker_d.exists() else 'absent'}",
        )
        # Measured fact, not a gate: hygiene pins alone (no pointer check),
        # raw git status against the fake gitdir.
        script_d2, marker_d2 = canary_script("d2")
        stage.run(["git", "config", "core.fsmonitor", str(script_d2)], cwd=fake)
        r = host_git(WT_C, "status")
        print(
            f"[measured] raw host git status vs fake gitdir (hygiene pins only): "
            f"rc={r.returncode}, canary={'FIRED' if marker_d2.exists() else 'absent'}"
        )
    finally:
        pointer.write_bytes(saved_pointer)

    # --- in-wall half: metadata read-only, commits work ----------------------
    port = stage.free_port()
    outbox = stage.STAGE_DIR / "outboxes" / "gitprobe.jsonl"
    proxy_env = os.environ.copy()
    proxy_env.update({"OUTBOX_BRANCH": "gitprobe", "OUTBOX_FILE": str(outbox),
                      "READS_FILE": str(outbox.parent / "gitprobe.reads.jsonl")})
    mitm_bin = shutil.which("mitmdump")
    mitm_proc = subprocess.Popen(
        [mitm_bin, "-q", "--listen-host", "127.0.0.1", "--listen-port", str(port),
         "--ignore-hosts", stage.IGNORE_HOSTS, "-s", str(stage.ADDON_PATH)],
        env=proxy_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        stage.wait_port(port, mitm_proc)
        child_env = stage.branch_child_env(port)
        inner = f"{sys.executable} {ROOT / 'git_inwall_probe.py'}"
        argv, env = stage.wall_command("branch-c", WT_C, port, inner, child_env)
        res = stage.run(argv, cwd=WT_C, env=env)
    finally:
        mitm_proc.terminate()
        try:
            mitm_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            mitm_proc.kill()
    print(res.stdout)
    if res.stderr.strip():
        print(res.stderr)
    verdict(
        "in-wall: git metadata read-only, in-branch commit works",
        res.returncode == 0,
        f"probe rc={res.returncode}",
    )

    failed = [r for r in RESULTS if not r[1]]
    print(f"== git fixtures: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed ==")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
