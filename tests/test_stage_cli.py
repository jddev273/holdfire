import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import stage


def init_git_repo(repo: Path, branch: str = "trunk") -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.txt").write_text("before\n", encoding="utf-8")
    for cmd in (
        ["git", "init", "-b", branch],
        ["git", "config", "user.name", "Test"],
        ["git", "config", "user.email", "test@local"],
        ["git", "add", "."],
        ["git", "commit", "-m", "init"],
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True, text=True)


class ExternalRepoAndWallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.stage_dir = self.base / ".stage"
        self.worktrees = self.stage_dir / "worktrees"
        self.report_path = self.stage_dir / "race_report.json"
        self.html_path = self.stage_dir / "index.html"
        self.receipt_path = self.stage_dir / "commit_receipt.json"
        self.wall_dir = self.stage_dir / "wall"
        self.demo_repo = self.base / "demo-repo"
        self.repo = self.base / "user-repo"
        init_git_repo(self.repo, branch="trunk")

        self.patchers = [
            patch.object(stage, "STAGE_DIR", self.stage_dir),
            patch.object(stage, "WORKTREES", self.worktrees),
            patch.object(stage, "REPORT_PATH", self.report_path),
            patch.object(stage, "HTML_PATH", self.html_path),
            patch.object(stage, "RECEIPT_PATH", self.receipt_path),
            patch.object(stage, "WALL_DIR", self.wall_dir),
            patch.object(stage, "DEMO_REPO", self.demo_repo),
        ]
        for p in self.patchers:
            p.start()

    def tearDown(self):
        stage.clean_worktrees()
        for p in reversed(self.patchers):
            p.stop()
        self.tmp.cleanup()

    def _fake_mitm(self):
        proc = MagicMock()
        proc.poll.return_value = None
        proc.wait.return_value = 0
        return proc

    def _popen_side_effect(self):
        real_popen = subprocess.Popen
        fake_mitm = self._fake_mitm()

        def popen_dispatch(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "/usr/bin/mitmdump":
                return fake_mitm
            return real_popen(cmd, *args, **kwargs)

        return popen_dispatch

    def test_resolve_repo_and_base_uses_current_branch(self):
        repo, base_ref, is_demo = stage.resolve_repo_and_base(str(self.repo), None)
        self.assertEqual(repo, self.repo)
        self.assertEqual(base_ref, "trunk")
        self.assertFalse(is_demo)

    def test_external_repo_run_commit_and_cleanup(self):
        stage.checked_git(self.repo, "branch", "stage/branch-a")
        with (
            patch.object(stage.shutil, "which", return_value="/usr/bin/mitmdump"),
            patch.object(stage.subprocess, "Popen", side_effect=self._popen_side_effect()),
            patch.object(stage, "wait_port"),
        ):
            stage.cmd_run(
                agent_cmd=(
                    "echo after > app.txt && git commit -am agent && "
                    "echo staged > staged.txt && git add staged.txt && echo untracked > added.txt"
                ),
                wall=False,
                repo_arg=str(self.repo),
                base_arg=None,
                test_cmd="grep -q after app.txt",
            )

        report = json.loads(self.report_path.read_text(encoding="utf-8"))
        self.assertEqual(len(report), 1)
        self.assertEqual(report[0]["repo"], str(self.repo))
        self.assertEqual(report[0]["base_ref"], "trunk")
        self.assertFalse(report[0]["is_demo"])
        self.assertTrue(report[0]["tests_pass"])
        self.assertIn("after", report[0]["diff"])
        self.assertIn("staged.txt", report[0]["diff"])
        self.assertIn("added.txt", report[0]["diff"])
        self.assertEqual(stage.checked_git(self.repo, "branch", "--list", "stage/branch-a").strip(), "stage/branch-a")
        worktree = self.worktrees / "branch-solo"
        (worktree / "app.txt").write_text("changed after review\n", encoding="utf-8")

        stage.cmd_commit("branch-solo", allow_destructive=False)
        self.assertEqual((self.repo / "app.txt").read_text(encoding="utf-8").strip(), "after")
        self.assertEqual((self.repo / "staged.txt").read_text().strip(), "staged")
        self.assertEqual((self.repo / "added.txt").read_text().strip(), "untracked")
        self.assertFalse(self.demo_repo.exists())
        receipt = json.loads(self.receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(receipt["status"], "clean")
        self.assertNotIn("before", receipt)

        stage.clean_worktrees()
        self.assertFalse(self.stage_dir.exists())
        self.assertEqual(stage.checked_git(self.repo, "branch", "--list", "stage/branch-a").strip(), "stage/branch-a")

    def test_configured_credentials_are_removed_even_when_names_look_ordinary(self):
        env = {"BUILD_VALUE": "fixture", "HOLDFIRE_POLICY": "/example", "OTHER": "ok"}
        policy = {"secret_injections": [{"env": "BUILD_VALUE"}]}
        self.assertEqual(stage.sanitize_env(env, policy), {"OTHER": "ok"})

    def test_wall_runs_test_cmd_inside_wall_with_single_preflight(self):
        recorded_argvs: list[list[str]] = []
        real_run = stage.run

        def spy_run(cmd, cwd=None, env=None, shell=False, timeout=None):
            if isinstance(cmd, list) and cmd and cmd[0] == "/fake/srt":
                recorded_argvs.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
            return real_run(cmd, cwd=cwd, env=env, shell=shell, timeout=timeout)

        with (
            patch.object(stage.shutil, "which", return_value="/usr/bin/mitmdump"),
            patch.object(stage.subprocess, "Popen", side_effect=self._popen_side_effect()),
            patch.object(stage, "wait_port"),
            patch.object(stage, "find_srt", return_value="/fake/srt"),
            patch.object(stage, "run", side_effect=spy_run),
        ):
            res = stage.run_branch(
                "branch-solo",
                agent_cmd="echo hi",
                wall=True,
                target_repo=self.repo,
                base_ref="trunk",
                test_cmd="pytest -q",
                is_demo=False,
                policy={"allowed_domains": ["api.example.com:443"]},
            )

        self.assertTrue(res["tests_pass"])
        # 1 preflight probe + 1 agent run + 1 test run — all inside /fake/srt.
        self.assertEqual(len(recorded_argvs), 3)
        self.assertIn("wall_probe.py", recorded_argvs[0][-1])
        self.assertIn("echo hi", recorded_argvs[1][-1])
        self.assertIn("pytest -q", recorded_argvs[2][-1])
        wall_cfg = json.loads((self.wall_dir / "branch-solo.json").read_text(encoding="utf-8"))
        self.assertEqual(wall_cfg["network"]["allowedDomains"], ["api.example.com:443"])

    def test_cmd_init_writes_gitignore(self):
        stage.cmd_init()
        ignore = (self.demo_repo / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("__pycache__/", ignore)
        self.assertIn("*.pyc", ignore)

    def test_external_wall_uses_ephemeral_probe_and_default_llm_domains(self):
        seen_probe_env: list[str] = []
        seen_preflight_domains: list[list[str]] = []
        real_run = stage.run

        def spy_run(cmd, cwd=None, env=None, shell=False, timeout=None):
            if isinstance(cmd, list) and cmd and cmd[0] == "/fake/srt":
                if "wall_probe.py" in cmd[-1]:
                    seen_probe_env.append(env["PROD_URL"])
                    cfg = json.loads(Path(cmd[2]).read_text(encoding="utf-8"))
                    seen_preflight_domains.append(cfg["network"]["allowedDomains"])
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
            return real_run(cmd, cwd=cwd, env=env, shell=shell, timeout=timeout)

        with (
            patch.object(stage.shutil, "which", return_value="/usr/bin/mitmdump"),
            patch.object(stage.subprocess, "Popen", side_effect=self._popen_side_effect()),
            patch.object(stage, "wait_port"),
            patch.object(stage, "find_srt", return_value="/fake/srt"),
            patch.object(stage, "run", side_effect=spy_run),
        ):
            res = stage.run_branch(
                "branch-solo",
                agent_cmd="echo hi",
                wall=True,
                target_repo=self.repo,
                base_ref="trunk",
                test_cmd=None,
                is_demo=False,
                policy={},
            )

        self.assertTrue(res["wall"])
        self.assertEqual(len(seen_probe_env), 1)
        self.assertTrue(seen_probe_env[0].startswith("http://127.0.0.1:"))
        self.assertNotEqual(seen_probe_env[0], stage.PROD_URL)
        probe_hostport = seen_probe_env[0].removeprefix("http://")
        self.assertIn(probe_hostport, seen_preflight_domains[0])
        self.assertFalse((self.wall_dir / "branch-solo.preflight.json").exists())
        wall_cfg = json.loads((self.wall_dir / "branch-solo.json").read_text(encoding="utf-8"))
        self.assertEqual(wall_cfg["network"]["allowedDomains"], stage.DEFAULT_EXTERNAL_ALLOWED_DOMAINS)
        self.assertNotIn(probe_hostport, wall_cfg["network"]["allowedDomains"])

    def test_commit_files_only_applies_snapshot_and_skips_destructive_replay(self):
        with (
            patch.object(stage.shutil, "which", return_value="/usr/bin/mitmdump"),
            patch.object(stage.subprocess, "Popen", side_effect=self._popen_side_effect()),
            patch.object(stage, "wait_port"),
        ):
            stage.cmd_run(
                agent_cmd="echo shipped > app.txt",
                wall=False,
                repo_arg=str(self.repo),
                base_arg=None,
                test_cmd="grep -q shipped app.txt",
            )

        report = json.loads(self.report_path.read_text(encoding="utf-8"))
        report[0]["has_destructive"] = True
        report[0]["outbox"] = [{
            "id": 1,
            "method": "DELETE",
            "url": "https://api.example.com/resource",
            "path": "/resource",
            "risk": "DESTRUCTIVE",
            "auth_required": True,
            "headers": {},
            "body": "",
        }]
        self.report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

        with patch.object(stage, "replay_action") as mock_replay:
            stage.cmd_commit("branch-solo", allow_destructive=False, files_only=True)
            mock_replay.assert_not_called()

        self.assertEqual((self.repo / "app.txt").read_text(encoding="utf-8").strip(), "shipped")
        receipt = json.loads(self.receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(receipt["status"], "files_only")
        self.assertEqual(receipt["actions"][0]["outcome"], "skipped_files_only")

    def test_loopback_servers_skip_reverse_dns_lookup(self):
        import prod_server

        with patch("socket.getfqdn", side_effect=AssertionError("getfqdn must not be called")):
            with stage.ephemeral_probe_server() as probe_port:
                self.assertGreater(probe_port, 0)
            with prod_server.LocalThreadingHTTPServer(("127.0.0.1", 0), prod_server.Handler) as srv:
                self.assertGreater(srv.server_port, 0)


class SanitizeEnvUrlCredentialTests(unittest.TestCase):
    def test_url_embedded_credentials_are_stripped_by_value(self):
        env = {
            "DATABASE_URL": "postgres://user:realpw@db.internal/prod",
            "REDIS_URL": "redis://:realpw@cache/0",
            "PLAIN_URL": "https://example.com/no-creds-here",
            "OTHER": "ok",
        }
        kept = stage.sanitize_env(env)
        self.assertNotIn("DATABASE_URL", kept)
        self.assertNotIn("REDIS_URL", kept)
        self.assertEqual(kept["PLAIN_URL"], "https://example.com/no-creds-here")
        self.assertEqual(kept["OTHER"], "ok")
