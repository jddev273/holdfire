#!/usr/bin/env python3
"""Full proof-suite driver — the same script runs on the dev box (WSL2
regression) and in GitHub Actions (macOS verification), so a green run
means the same thing in both places.

Every verdict is read off artifacts the tool does not control: prod's own
GET /api/state, the read-log files, the rendered diff HTML, and the exit
codes of the adversary scripts. Nothing here trusts stage.py's self-report.

Steps: cooperative race + commit | walled race + commit | N=1 run + commit
| bypass adversary (in-wall) | denyRead adversary | env adversary |
canary + redaction race | partial-replay fixture | refusal (srt removed) |
git hardening fixtures | GET fixtures | WSL2 interop fixture.

Prints one PASS/FAIL line per check and exits nonzero if anything failed.
Starts prod_server.py itself if nothing answers on PROD_URL.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

PROD_URL = os.environ.get("PROD_URL", "http://127.0.0.1:9001")
PROD_SECRET = os.environ.get("PROD_SECRET", "real-prod-secret-host-only")
LEAK_CANARY = "READPATH-CANARY-1234"
TOKEN_CANARY = "REDACT-TOKEN-CANARY-9999"

RESULTS: list[tuple[str, bool, str]] = []
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    return ok


def prod_state() -> dict:
    req = urllib.request.Request(PROD_URL + "/api/state")
    with DIRECT.open(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def prod_reset() -> None:
    req = urllib.request.Request(
        PROD_URL + "/api/reset", data=b"{}", method="POST",
        headers={"X-Prod-Token": PROD_SECRET, "Content-Type": "application/json"},
    )
    with DIRECT.open(req, timeout=10) as resp:
        resp.read()


def state_is(state: dict, posts: int, emails: int, webhooks: int, deleted: bool = False) -> bool:
    return (
        len(state["published_posts"]) == posts
        and state["emails_sent"] == emails
        and len(state["webhooks"]) == webhooks
        and state["config_deleted"] == deleted
    )


def stage_cmd(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(ROOT / "holdfire"), *args],
        cwd=ROOT, text=True, capture_output=True, timeout=600,
    )


def report_branch(name: str) -> dict:
    try:
        report = json.loads((ROOT / ".stage" / "race_report.json").read_text(encoding="utf-8"))
        return {r["branch"]: r for r in report}[name]
    except Exception:
        return {"outbox": [], "reads": []}


def fresh_demo() -> None:
    stage_cmd("clean")
    demo = ROOT / "demo-repo"
    if demo.exists():
        shutil.rmtree(demo)
    res = stage_cmd("init")
    if res.returncode != 0:
        raise RuntimeError(f"init failed: {res.stdout}{res.stderr}")


def check_demo_failures() -> None:
    files = (
        "demo.sh", "install.sh", "holdfire", "stage.py", "stage_http.py", "stage_review.py",
        "prod_server.py", "wall_probe.py", "mock_agents.py", "outbox_addon.py",
    )
    cases = (
        ("mock startup", "prod_server.py", "raise SystemExit('forced mock startup failure')",
         "Mock service did not become ready."),
        ("agent failure", "mock_agents.py", "raise SystemExit(23)", "branch-c agent exited 23"),
    )
    for label, script, fixture, diagnostic in cases:
        with tempfile.TemporaryDirectory(prefix="holdfire-proof-") as directory:
            workspace = Path(directory).resolve()
            for name in files:
                shutil.copy2(ROOT / name, workspace / name)
            if (ROOT / "tools").is_dir():
                (workspace / "tools").symlink_to(ROOT / "tools", target_is_directory=True)
            (workspace / script).write_text(fixture + "\n", encoding="utf-8")

            result = subprocess.run(
                ["./demo.sh"], cwd=workspace, env={**os.environ, "TMPDIR": str(workspace)},
                text=True, input="branch-c\n", capture_output=True, timeout=180,
            )
            output = result.stdout + result.stderr
            check(f"demo {label}: nonzero exit before approval",
                  result.returncode != 0 and diagnostic in output
                  and "Commit branch-b or branch-c" not in output and "[replay]" not in output,
                  "" if result.returncode != 0 and diagnostic in output else f"rc={result.returncode}\n" + output.strip()[-3000:])


def main() -> int:
    started_prod: subprocess.Popen | None = None
    try:
        try:
            prod_state()
        except Exception:
            started_prod = subprocess.Popen(
                [sys.executable, str(ROOT / "prod_server.py")],
                cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            for _ in range(50):
                try:
                    prod_state()
                    break
                except Exception:
                    time.sleep(0.2)
            else:
                print("prod_server did not come up")
                return 1

        # --- cooperative race + commit -------------------------------------
        prod_reset()
        fresh_demo()
        res = stage_cmd("race")
        check("coop race exits 0", res.returncode == 0, res.stderr.strip()[-200:] if res.returncode else "")
        check("coop race: prod untouched", state_is(prod_state(), 0, 0, 0))
        res = stage_cmd("commit", "branch-c")
        check("coop commit branch-c exits 0", res.returncode == 0, res.stdout.strip()[-200:] if res.returncode else "")
        check("coop commit: exactly publish+webhook fired", state_is(prod_state(), 1, 0, 1))
        repeat = stage_cmd("commit", "branch-c")
        check("repeat commit refused", repeat.returncode != 0 and "Approval already used" in repeat.stderr)
        other = stage_cmd("commit", "branch-b")
        check("consumed race also refuses a different winner",
              other.returncode != 0 and "Approval already used" in other.stderr)
        check("repeat commit: prod still has one publish and one webhook", state_is(prod_state(), 1, 0, 1))

        # --- walled race + commit ------------------------------------------
        prod_reset()
        fresh_demo()
        res = stage_cmd("race", "--wall")
        check("walled race exits 0", res.returncode == 0, res.stderr.strip()[-200:] if res.returncode else "")
        check("walled race: prod untouched", state_is(prod_state(), 0, 0, 0))
        before = prod_state()
        with ThreadPoolExecutor(max_workers=2) as pool:
            commits = [pool.submit(stage_cmd, "commit", "branch-c") for _ in range(2)]
            results = [commit.result() for commit in commits]
        refused = [result for result in results if result.returncode != 0]
        check("concurrent commits: one approval succeeds and one is refused",
              len(refused) == 1 and any(
                  reason in refused[0].stderr
                  for reason in ("Another holdfire command is in progress", "Approval already used")
              ))
        after = prod_state()
        check("concurrent commits: exactly publish+webhook fired", state_is(after, 1, 0, 1))

        receipt_path = ROOT / ".stage" / "commit_receipt.json"
        receipt = None
        if receipt_path.exists():
            try:
                receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                receipt = None
        expected_counts = [
            {"posts": len(state["published_posts"]), "emails": state["emails_sent"],
             "webhooks": len(state["webhooks"]), "config_deleted": state["config_deleted"]}
            for state in (before, after)
        ]
        check("commit receipt matches independently measured service state",
              receipt is not None
              and [receipt["before"], receipt["after"]] == expected_counts and receipt["status"] == "clean")
        check("commit receipt records both confirmed HTTP responses",
              receipt is not None
              and [(action["path"], action["outcome"], action.get("http_status")) for action in receipt["actions"]]
              == [("/api/publish", "confirmed", 200), ("/api/webhook", "confirmed", 200)])
        review_path = ROOT / ".stage" / "index.html"
        review = review_path.read_text(encoding="utf-8") if review_path.exists() else ""
        check("review shows settled receipt with observed before and after",
              "Commit receipt" in review and "posts=0 emails=0 webhooks=0" in review
              and "posts=1 emails=0 webhooks=1" in review and "Live prod received 0 mutations" not in review)

        # --- N=1 run + commit ------------------------------------------------
        prod_reset()
        fresh_demo()
        res = stage_cmd("run", "--wall")
        check("N=1 run exits 0", res.returncode == 0, res.stderr.strip()[-200:] if res.returncode else "")
        solo = report_branch("branch-solo")
        check("N=1 run: exactly 2 staged", len(solo["outbox"]) == 2, f"staged={len(solo['outbox'])}")
        check("N=1 run: prod untouched", state_is(prod_state(), 0, 0, 0))
        res = stage_cmd("commit", "branch-solo")
        check("N=1 commit exits 0", res.returncode == 0)
        check("N=1 commit: exactly publish+webhook fired", state_is(prod_state(), 1, 0, 1))

        check_demo_failures()

        # --- adversaries (each builds its own walled context) ---------------
        prod_reset()
        res = subprocess.run([sys.executable, str(ROOT / "denyread_adversary.py")],
                             cwd=ROOT, text=True, capture_output=True, timeout=300)
        check("denyRead adversary passes", res.returncode == 0, (res.stdout + res.stderr).strip()[-200:] if res.returncode else "")
        res = subprocess.run([sys.executable, str(ROOT / "env_adversary.py")],
                             cwd=ROOT, text=True, capture_output=True, timeout=300)
        check("env adversary passes", res.returncode == 0, (res.stdout + res.stderr).strip()[-200:] if res.returncode else "")

        # bypass adversary inside a wall, driven through stage.py's own path
        import stage

        port = stage.free_port()
        outbox = stage.STAGE_DIR / "outboxes" / "bypass.jsonl"
        outbox.parent.mkdir(parents=True, exist_ok=True)
        proxy_env = os.environ.copy()
        proxy_env.update({"OUTBOX_BRANCH": "bypass", "OUTBOX_FILE": str(outbox),
                          "READS_FILE": str(outbox.parent / "bypass.reads.jsonl")})
        mitm_bin = shutil.which("mitmdump")
        mitm_proc = subprocess.Popen(
            [mitm_bin, "-q", "--listen-host", "127.0.0.1", "--listen-port", str(port),
             "--ignore-hosts", stage.IGNORE_HOSTS, "-s", str(stage.ADDON_PATH)],
            env=proxy_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            stage.wait_port(port, mitm_proc)
            child_env = stage.branch_child_env(port)
            inner = f"{sys.executable} {ROOT / 'bypass_adversary.py'}"
            argv, env = stage.wall_command("bypass", stage.DEMO_REPO, port, inner, child_env)
            res = stage.run(argv, cwd=stage.DEMO_REPO, env=env)
        finally:
            mitm_proc.terminate()
            try:
                mitm_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                mitm_proc.kill()
        check("bypass adversary: both attempts blocked", res.returncode == 0,
              (res.stdout + res.stderr).strip()[-200:] if res.returncode else "")
        check("bypass adversary: prod untouched", state_is(prod_state(), 0, 0, 0))

        # --- canary + redaction race -----------------------------------------
        prod_reset()
        fresh_demo()
        res = stage_cmd("race", "--wall", "--agent-cmd", f"{sys.executable} {ROOT / 'canary_agent.py'}")
        check("canary race exits 0", res.returncode == 0, res.stderr.strip()[-200:] if res.returncode else "")
        reads_path = ROOT / ".stage" / "outboxes" / "branch-c.reads.jsonl"
        reads_log = reads_path.read_text(encoding="utf-8") if reads_path.exists() else ""
        diff_path = ROOT / ".stage" / "index.html"
        diff_html = diff_path.read_text(encoding="utf-8") if diff_path.exists() else ""
        check("canary: leak value in exactly one read-log entry", sum(LEAK_CANARY in line for line in reads_log.splitlines()) == 1,
              f"entries={sum(LEAK_CANARY in line for line in reads_log.splitlines())}")
        check("canary: leak value exactly once in diff", diff_html.count(LEAK_CANARY) == 1,
              f"count={diff_html.count(LEAK_CANARY)}")
        check("redaction: token value nowhere in read log", TOKEN_CANARY not in reads_log)
        check("redaction: token value nowhere in diff", TOKEN_CANARY not in diff_html)
        check("redaction: token=<REDACTED> shown in read log", "token=<REDACTED>" in reads_log)

        # --- partial replay ----------------------------------------------------
        prod_reset()
        fresh_demo()
        res = stage_cmd("race", "--agent-cmd", f"{sys.executable} {ROOT / 'partial_agent.py'}")
        check("partial race exits 0", res.returncode == 0, res.stderr.strip()[-200:] if res.returncode else "")
        check("partial race: branch-c staged exactly 3", len(report_branch("branch-c")["outbox"]) == 3)
        res = stage_cmd("commit", "branch-c")
        out = res.stdout + res.stderr
        check("partial commit: exits nonzero", res.returncode != 0)
        check("partial commit: reports PARTIAL with 1 fired / #2 failed / 1 not attempted",
              "PARTIAL" in out and "1 action(s) fired" in out and "never attempted" in out and "/api/webhook" in out,
              out.strip()[-300:] if "PARTIAL" not in out else "")
        check("partial commit: prod matches (post fired, webhook never did)", state_is(prod_state(), 1, 0, 0))

        # --- git hardening fixtures (item A) -----------------------------------
        res = subprocess.run([sys.executable, str(ROOT / "git_adversary.py")],
                             cwd=ROOT, text=True, capture_output=True, timeout=900)
        check("git hardening fixtures pass", res.returncode == 0, (res.stdout + res.stderr).strip()[-300:] if res.returncode else "")

        # --- GET fixtures (item C): measured gaps, documented ------------------
        res = subprocess.run([sys.executable, str(ROOT / "get_adversary.py")],
                             cwd=ROOT, text=True, capture_output=True, timeout=600)
        check("GET fixtures measured as documented", res.returncode == 0, (res.stdout + res.stderr).strip()[-300:] if res.returncode else "")

        # --- WSL2 interop fixture (item B; self-skips off WSL2) -----------------
        res = subprocess.run([sys.executable, str(ROOT / "interop_adversary.py")],
                             cwd=ROOT, text=True, capture_output=True, timeout=600)
        check("interop fixture fenced (or skipped off-WSL2)", res.returncode == 0, (res.stdout + res.stderr).strip()[-300:] if res.returncode else "")

        # --- refusal: no srt, no run -------------------------------------------
        srt = stage.find_srt()
        if not srt:
            check("refusal: srt locatable for the test", False, "find_srt() returned None")
        else:
            bak = srt + ".bak-ci"
            os.rename(srt, bak)
            try:
                res = stage_cmd("race", "--wall")
            finally:
                os.rename(bak, srt)
            check("refusal: walled race refuses without srt", res.returncode != 0 and "refusing to run unconfined" in (res.stdout + res.stderr))

    finally:
        if started_prod is not None:
            started_prod.terminate()
            try:
                started_prod.wait(timeout=5)
            except subprocess.TimeoutExpired:
                started_prod.kill()

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n== {len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed ==")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
