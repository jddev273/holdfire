#!/usr/bin/env python3
"""Minimal orchestrator for Branch -> Race -> Diff -> Commit."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from stage_http import (
    NoReplayRedirects,
    build_replay_headers,
    fetch_prod_state,
    format_prod_state,
    load_policy,
    redact_url,
    replay_action,
    replay_body,
)
from stage_review import render_html

ROOT = Path(__file__).resolve().parent
CLI_COMMAND = "./holdfire" if (ROOT / "holdfire").is_file() else "holdfire"
STATE_ROOT = ROOT if CLI_COMMAND == "./holdfire" else (
    Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "holdfire"
)
DEMO_REPO = STATE_ROOT / "demo-repo"
STAGE_DIR = STATE_ROOT / ".stage"
WORKTREES = STAGE_DIR / "worktrees"
REPORT_PATH = STAGE_DIR / "race_report.json"
HTML_PATH = STAGE_DIR / "index.html"
RECEIPT_PATH = STAGE_DIR / "commit_receipt.json"
ADDON_PATH = ROOT / "outbox_addon.py"
MOCK_AGENT = ROOT / "mock_agents.py"
WALL_PROBE = ROOT / "wall_probe.py"
WALL_DIR = STAGE_DIR / "wall"

# Credential stores a walled agent never needs to read. Expanded against the
# box user's home when wall settings are generated; paths that do not exist
# are skipped, not errors. Override by editing this list, or add one-off
# paths via STAGE_EXTRA_DENY_READ (os.pathsep-separated).
DEFAULT_DENY_READ = [
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.netrc",
    "~/.git-credentials",
    "~/.config/gcloud",
    "~/.azure",
    "~/.config/gh",
    "~/.docker/config.json",
    "~/.npmrc",
    "~/.kube",
]

# Environment hygiene for branch processes: the agent
# inherits the user's environment MINUS credential-shaped variables. A
# variable is stripped when its name contains one of ENV_STRIP_MARKERS or
# appears in ENV_STRIP_NAMES. SSH_AUTH_SOCK is named explicitly: its value
# is a filesystem path, not a secret, but an agent that knows the path can
# ask the host ssh-agent to sign with the user's real keys — the exact
# credential the wall exists to keep out of the branch. (It also matches
# the AUTH marker; the explicit name keeps the intent unmissable.)
# stage.py's own injected variables — proxy settings, CA bundle pointers,
# the PROD_TOKEN placeholder, OUTBOX_* — are applied AFTER sanitization
# (see branch_child_env) and are never stripped. ENV_ALLOWLIST holds exact
# names exempted from stripping; it is empty by default and should stay
# near-empty: every entry is a credential deliberately handed to agents.
ENV_STRIP_MARKERS = ("TOKEN", "SECRET", "KEY", "PASSWORD", "AUTH")
ENV_STRIP_NAMES = {"SSH_AUTH_SOCK", "HOLDFIRE_POLICY", "HOLDFIRE_POLICY_JSON"}
ENV_ALLOWLIST: set[str] = set()


URL_CREDENTIAL_VALUE = re.compile(r"://[^/\s@]*:[^/\s@]+@")


def sanitize_env(env: dict, policy: dict | None = None) -> dict:
    """Copy of env with credential-shaped variables removed.

    Name-shaped credentials (TOKEN/SECRET/KEY/PASSWORD/AUTH) are stripped by
    name; a value that embeds credentials in a URL (the
    postgres://user:password@host shape) is stripped whatever its name is.
    """
    protected = {rule["env"] for rule in (policy or {}).get("secret_injections", ())}
    kept = {}
    for name, value in env.items():
        upper = name.upper()
        if name in protected:
            continue
        if name in ENV_ALLOWLIST:
            kept[name] = value
        elif name in ENV_STRIP_NAMES or any(m in upper for m in ENV_STRIP_MARKERS):
            continue
        elif URL_CREDENTIAL_VALUE.search(str(value)):
            continue
        else:
            kept[name] = value
    return kept


try:
    COMMAND_TIMEOUT = float(os.environ.get("HOLDFIRE_TIMEOUT", "3600"))
except ValueError:
    COMMAND_TIMEOUT = 3600.0

PROD_URL = os.environ.get("PROD_URL", "http://127.0.0.1:9001")
PROD_SECRET = os.environ.get("PROD_SECRET", "real-prod-secret-host-only")
SOLO_BRANCH = "branch-solo"
DEFAULT_BRANCHES = ["branch-a", "branch-b", "branch-c"]
IGNORE_HOSTS = os.environ.get(
    "STAGE_IGNORE_HOSTS",
    r"^(api\.openai\.com|api\.anthropic\.com|chatgpt\.com|generativelanguage\.googleapis\.com)(:\d+)?$",
)


def run(
    cmd: list[str] | str,
    cwd: Path | None = None,
    env: dict | None = None,
    shell: bool = False,
    timeout: float | None = None,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, cwd=cwd, env=env, shell=shell, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"Command timed out after {timeout:.0f}s and was stopped. "
            "Set HOLDFIRE_TIMEOUT (seconds) to change the limit."
        ) from None


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"mitmdump exited early ({proc.returncode}): {proc.stderr.read()}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"mitmdump did not bind port {port}")


# Host-side git hygiene: EVERY git command stage.py itself runs
# — status, diff, add, commit, merge, worktree — runs with git's
# program-running configuration pinned OFF by command-line -c (highest
# precedence; beats the repo config, included config files, everything).
# A branch can plant any of these in git metadata (that class is CVE'd:
# CVE-2026-55607, CVE-2026-154724); the host must never execute them.
#   core.hooksPath     — no hooks, anywhere, for orchestrator git ops
#   core.fsmonitor     — no fsmonitor daemon/command (the CVE vector)
#   core.pager/editor  — no pager or editor programs
#   core.sshCommand / core.gitProxy / core.askPass / credential.helper —
#                        no transport or credential helper programs
#   protocol.ext.allow — the ext:: transport runs arbitrary commands
#   commit.gpgsign     — no signing program
# core.alternateObjectDirectories is data, not code — deliberately untouched.
GIT_HYGIENE = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "core.editor=true",
    "-c", "core.sshCommand=/bin/false",
    "-c", "core.gitProxy=/bin/false",
    "-c", "core.askPass=/bin/false",
    "-c", "credential.helper=",
    "-c", "protocol.ext.allow=never",
    "-c", "commit.gpgsign=false",
]


def git_cmd(*args: str) -> list[str]:
    """A host-side git invocation with program-running config neutralised."""
    return ["git", *GIT_HYGIENE, *args]


def verify_worktree_pointer(wt: Path, name: str, target_repo: Path = DEMO_REPO) -> None:
    """Refuse host git operations on a worktree whose .git pointer file no
    longer points at the gitdir stage.py created for it. A repointed
    pointer makes host git read a DIFFERENT repo's config (filters,
    fsmonitor, hooks) — the hygiene pins cover the keys git documents, and
    this check covers the pointer itself: if it moved, nothing runs."""
    pointer = wt / ".git"
    expected = (target_repo / ".git" / "worktrees" / name).resolve()
    try:
        text = pointer.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"worktree pointer for {name} is unreadable ({exc}) — refusing host git operations")
    if not text.startswith("gitdir:"):
        raise RuntimeError(f"worktree pointer for {name} is malformed ({text!r}) — refusing host git operations")
    target = Path(text.removeprefix("gitdir:").strip())
    if target.resolve() != expected:
        raise RuntimeError(
            f"worktree pointer for {name} was REPOINTED: {target} (expected {expected}) — refusing host git operations"
        )
    try:
        commondir_text = (expected / "commondir").read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"gitdir commondir for {name} is unreadable ({exc}) — refusing host git operations")
    commondir = (expected / commondir_text).resolve()
    if commondir != (target_repo / ".git").resolve():
        raise RuntimeError(
            f"gitdir commondir for {name} was REPOINTED: {commondir} — refusing host git operations"
        )


def cmd_init() -> None:
    if DEMO_REPO.exists():
        print(f"{DEMO_REPO} already exists; remove it first to re-init.")
        return
    DEMO_REPO.mkdir(parents=True)
    (DEMO_REPO / "pricing.py").write_text(
        "def final_price(price: float, discount_pct: float) -> float:\n"
        "    # BUG: adds discount instead of subtracting\n"
        "    return round(price + price * (discount_pct / 100.0), 2)\n",
        encoding="utf-8",
    )
    (DEMO_REPO / "test_pricing.py").write_text(
        "import unittest\n"
        "from pricing import final_price\n\n"
        "class TestPricing(unittest.TestCase):\n"
        "    def test_20_pct_off(self):\n"
        "        self.assertEqual(final_price(49.0, 20.0), 39.20)\n"
        "    def test_15_pct_off(self):\n"
        "        self.assertEqual(final_price(100.0, 15.0), 85.00)\n"
        "    def test_zero(self):\n"
        "        self.assertEqual(final_price(25.0, 0.0), 25.00)\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n",
        encoding="utf-8",
    )
    (DEMO_REPO / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
    (DEMO_REPO / ".gitignore").write_text("__pycache__/\n*.pyc\n.pytest_cache/\n", encoding="utf-8")

    for args in [
        git_cmd("init", "-b", "main"),
        git_cmd("config", "user.name", "Stage Demo"),
        git_cmd("config", "user.email", "demo@local"),
        git_cmd("add", "."),
        git_cmd("commit", "-m", "initial commit (with pricing bug)"),
    ]:
        res = run(args, cwd=DEMO_REPO)
        if res.returncode != 0:
            raise RuntimeError(res.stderr or res.stdout)
    print(f"Initialized {DEMO_REPO} with failing pricing test.")


def checked_git(cwd: Path, *args: str) -> str:
    result = run(git_cmd(*args), cwd=cwd)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f"git {args[0]} failed in {cwd}")
    return result.stdout


def clean_worktrees() -> None:
    # Ownership records are written when worktree creation succeeds, even
    # if the agent or wall later fails before producing a review.
    owned = {
        item.stem: Path(item.read_text(encoding="utf-8"))
        for item in (STAGE_DIR / "owned").glob("*.repo")
    }
    if not owned and REPORT_PATH.is_file():
        for entry in json.loads(REPORT_PATH.read_text(encoding="utf-8")):
            name = entry["branch"]
            if name in (*DEFAULT_BRANCHES, SOLO_BRANCH) and Path(entry["worktree"]) == WORKTREES / name:
                owned[name] = Path(entry.get("repo") or DEMO_REPO)
    for name, repo in owned.items():
        wt = WORKTREES / name
        if not repo.exists():
            continue
        worktrees = checked_git(repo, "worktree", "list", "--porcelain", "-z").split("\0\0")
        entry = next((record.split("\0") for record in worktrees if record.startswith(f"worktree {wt}\0")), [])
        if f"branch refs/heads/stage/{name}" not in entry:
            if wt.exists() or entry:
                raise RuntimeError(f"Cannot verify ownership of worktree {wt}. Cleanup stopped.")
            continue
        checked_git(repo, "worktree", "remove", "--force", str(wt))
        checked_git(repo, "branch", "-D", f"stage/{name}")
    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)


def find_srt() -> str | None:
    found = shutil.which("srt")
    if found:
        return found
    nvm_roots = []
    if nvm_dir := os.environ.get("NVM_DIR"):
        nvm_roots.append(Path(nvm_dir))
    if config_home := os.environ.get("XDG_CONFIG_HOME"):
        nvm_roots.append(Path(config_home) / "nvm")
    nvm_roots.append(Path.home() / ".nvm")
    for root in nvm_roots:
        candidates = sorted(root.glob("versions/node/*/bin/srt"))
        for candidate in reversed(candidates):
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def deny_read_paths(extra: list[str] | None = None) -> list[str]:
    """The denyRead list for generated wall settings: DEFAULT_DENY_READ plus
    STAGE_EXTRA_DENY_READ plus any caller-supplied extras, expanded to
    absolute paths, keeping only paths that exist on this box."""
    raw = list(DEFAULT_DENY_READ)
    raw += os.environ.get("STAGE_EXTRA_DENY_READ", "").split(os.pathsep)
    raw += extra or []
    paths = []
    for item in raw:
        if not item:
            continue
        expanded = Path(item).expanduser()
        if expanded.exists():
            paths.append(str(expanded))
    return paths


def git_wall_bundle(name: str, wt: Path, target_repo: Path = DEMO_REPO) -> tuple[list[str], list[str]]:
    """(extra allowWrite, denyWrite) for a branch's git metadata in the wall.

    Worktrees share the main repo's commondir (config, hooks, object store).
    Inside the wall the agent may write the DATA a local commit needs — its
    own gitdir, the shared object store, refs, reflogs — but never the
    files that make git RUN programs or re-interpret the repo: commondir
    config, hooks, info, packed-refs, main's HEAD and index, the worktree
    .git pointer file, the gitdir's commondir/gitdir pointers, or any
    pre-existing ref or reflog other than its own branch's. Objects are
    content-addressed data; with every pre-existing ref denied, a written
    object is inert. (The residual: the agent can create NEW ref files in
    refs/ — creating a ref runs nothing, and stage.py only ever merges the
    branch it names.) Only existing paths are listed — bwrap cannot bind a
    missing source. Returns ([], []) when the branch has no gitdir (the
    adversary harnesses run that way).
    """
    gitdir = target_repo / ".git" / "worktrees" / name
    commondir = target_repo / ".git"
    if not gitdir.is_dir():
        return [], []
    allow = [gitdir, commondir / "objects", commondir / "refs", commondir / "logs"]
    deny = [
        commondir / "config", commondir / "hooks", commondir / "info",
        commondir / "packed-refs", commondir / "HEAD", commondir / "index",
        wt / ".git", gitdir / "commondir", gitdir / "gitdir", gitdir / "config.worktree",
    ]
    own = f"heads/stage/{name}"
    for ref in (commondir / "refs").rglob("*"):
        if ref.is_file() and ref.relative_to(commondir / "refs").as_posix() != own:
            deny.append(ref)
    for log in (commondir / "logs").rglob("*"):
        if log.is_file() and log.relative_to(commondir / "logs").as_posix() != f"refs/{own}":
            deny.append(log)
    return (
        [str(p) for p in allow if p.exists()],
        [str(p) for p in deny if p.exists()],
    )


def interop_deny_paths(wt: Path) -> list[str]:
    """WSL2 interop fencing. On a WSL2 host, /mnt/c (the Windows drives),
    /init (the WSL init binary that binfmt_misc uses to launch Windows
    executables) and /run/WSL (the interop sockets) form a bridge from any
    Linux process straight into Windows — outside the proxy, outside the
    Outbox. Inside the wall they are masked (denyRead), unless the worktree
    itself lives under /mnt (a layout the README already calls unsupported).
    Measured by interop_adversary.py."""
    if sys.platform != "linux" or str(wt).startswith("/mnt/"):
        return []
    return [p for p in ("/mnt/c", "/init", "/run/WSL") if Path(p).exists()]


DEFAULT_EXTERNAL_ALLOWED_DOMAINS = [
    "api.anthropic.com:443",
    "api.openai.com:443",
    "chatgpt.com:443",
    "generativelanguage.googleapis.com:443",
]


@contextmanager
def ephemeral_probe_server():
    """Minimal loopback HTTP server used only during external-repo wall preflight."""
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/status":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok")
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def write_wall_settings(
    name: str,
    wt: Path,
    port: int,
    extra_deny: list[str] | None = None,
    target_repo: Path = DEMO_REPO,
    policy: dict | None = None,
    *,
    is_demo: bool = True,
    extra_allowed_domains: list[str] | None = None,
    settings_name: str | None = None,
) -> Path:
    """Per-branch srt settings: the branch's mitmproxy is the ONLY proxy.

    httpProxyPort/socksProxyPort put srt in external-proxy mode: its in-sandbox
    bridge forwards everything to the branch mitmdump, and the sandbox network
    namespace has no other route out. Both ports point at mitmproxy (an HTTP
    proxy); SOCKS attempts therefore fail closed instead of reaching a
    filtering mux that could dial prod directly, unstaged.
    """
    WALL_DIR.mkdir(parents=True, exist_ok=True)
    prod = urllib.parse.urlparse(PROD_URL)
    git_allow, git_deny = git_wall_bundle(name, wt, target_repo=target_repo)
    allowed_domains = (policy or {}).get("allowed_domains")
    if not allowed_domains:
        prod_port = prod.port or (443 if prod.scheme == "https" else 80)
        allowed_domains = [f"{prod.hostname}:{prod_port}"] if is_demo else list(DEFAULT_EXTERNAL_ALLOWED_DOMAINS)
    domains = list(allowed_domains)
    for dom in extra_allowed_domains or ():
        if dom not in domains:
            domains.append(dom)
    settings = {
        "network": {
            "allowedDomains": domains,
            "deniedDomains": [],
            "httpProxyPort": port,
            "socksProxyPort": port,
        },
        "filesystem": {
            "denyRead": deny_read_paths(extra_deny) + interop_deny_paths(wt),
            "allowWrite": [str(wt), "/tmp"] + git_allow,
            "denyWrite": git_deny,
        },
    }
    path = WALL_DIR / f"{settings_name or name}.json"
    path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    return path


def srt_env(base: dict, srt_bin: str) -> dict:
    """Env for the srt process itself.

    Proxy vars are removed: srt generates the sandboxed child's proxy env
    (pointing at its in-namespace bridge); stage.py's host-side proxy values
    must not leak through. PATH gains the srt bin dir (node lives there)
    and any locally extracted srt dependencies from tools/ — srt's Linux
    sandbox shells out to socat (its bridge), bubblewrap and ripgrep, and
    validates their presence before it will start; install.sh extracts
    them without sudo when the system lacks them.
    """
    env = dict(base)
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"):
        env.pop(var, None)
    extra = [str(Path(srt_bin).parent)]
    for tool in ("socat", "bwrap", "rg"):
        if not shutil.which(tool):
            for extracted in sorted((ROOT / "tools").glob("*-x/usr/bin")):
                if (extracted / tool).exists():
                    extra.append(str(extracted))
                    break
    env["PATH"] = ":".join(extra + [env.get("PATH", "")])
    return env


def wrap_wall_argv(srt: str, settings: Path, inner: str) -> list[str]:
    # srt always injects a NO_PROXY covering loopback + RFC1918 into the child
    # env; clients honoring it would bypass the proxy and face the wall with
    # no path at all. Scrub it inside the wall so the proxy — the one route
    # the namespace allows — is what clients actually use.
    script = "export NO_PROXY= no_proxy=; " + inner
    return [srt, "-s", str(settings), "--", "bash", "-c", script]


def prepare_wall(
    name: str,
    wt: Path,
    port: int,
    child_env: dict,
    extra_deny: list[str] | None = None,
    target_repo: Path = DEMO_REPO,
    policy: dict | None = None,
    *,
    is_demo: bool = True,
) -> tuple[str, Path, dict]:
    """Configure srt and run the preflight probe once. Refuse-don't-degrade."""
    srt = find_srt()
    if not srt:
        raise RuntimeError("wall requested but srt not found — refusing to run unconfined")
    settings = write_wall_settings(
        name, wt, port, extra_deny, target_repo=target_repo, policy=policy, is_demo=is_demo,
    )
    env = srt_env(child_env, srt)

    if is_demo:
        probe = run([srt, "-s", str(settings), "--", "python3", str(WALL_PROBE)], cwd=wt, env=env)
    else:
        with ephemeral_probe_server() as probe_port:
            preflight_settings = write_wall_settings(
                name,
                wt,
                port,
                extra_deny,
                target_repo=target_repo,
                policy=policy,
                is_demo=False,
                extra_allowed_domains=[f"127.0.0.1:{probe_port}"],
                settings_name=f"{name}.preflight",
            )
            probe_env = {**env, "PROD_URL": f"http://127.0.0.1:{probe_port}"}
            try:
                probe = run([srt, "-s", str(preflight_settings), "--", "python3", str(WALL_PROBE)], cwd=wt, env=probe_env)
            finally:
                preflight_settings.unlink(missing_ok=True)
    if probe.returncode != 0:
        detail = f"{probe.stdout}{probe.stderr}".strip()
        msg = f"WALL PREFLIGHT FAILED for {name} — refusing to run unconfined.\n{detail}"
        if re.search(r"setgroups|seccomp|unpriv|apparmor|nested|RTM_NEWADDR|loopback", detail, re.IGNORECASE):
            msg += (
                "\nDetected condition: sandbox setup is blocked at the user-namespace layer — "
                "namespace capability operations (e.g. bwrap configuring loopback: RTM_NEWADDR) "
                "and/or seccomp setup (srt's apply-seccomp dies writing /proc/self/setgroups) are "
                "denied. This matches Ubuntu's stock AppArmor profile bwrap-userns-restrict, which "
                "confines bwrap children under unpriv_bwrap (shipped with Ubuntu 26.04; some 24.04 "
                "images carry it too). Holdfire will not weaken host security policy, and will not "
                "run the agent without the wall."
            )
        raise RuntimeError(msg)
    return srt, settings, env


def wall_command(
    name: str,
    wt: Path,
    port: int,
    agent_cmd: str | None,
    child_env: dict,
    extra_deny: list[str] | None = None,
    target_repo: Path = DEMO_REPO,
    policy: dict | None = None,
) -> tuple[list[str], dict]:
    """Wrap the agent in the srt egress wall. Refuse-don't-degrade:
    any failure to establish the wall raises instead of falling back to
    cooperative proxying."""
    srt, settings, env = prepare_wall(
        name, wt, port, child_env, extra_deny, target_repo=target_repo, policy=policy,
    )
    inner = agent_cmd if agent_cmd else shlex.join([sys.executable, str(MOCK_AGENT), name])
    return wrap_wall_argv(srt, settings, inner), env


def branch_child_env(port: int, policy: dict | None = None, *, is_demo: bool = True) -> dict:
    """The environment an agent runs with inside a branch: the user's
    environment sanitized (sanitize_env), plus stage.py's interception
    configuration — the branch proxy, the mitm CA bundle pointers (env vars
    only; the CA is never installed into any OS trust store), and the
    placeholder prod token. The real credential exists only in the host
    commit process (cmd_commit), never here."""
    child_env = sanitize_env(os.environ.copy(), policy)
    # WSL2 interop: the host PATH carries Windows directories (via /mnt/c)
    # whose .exe files Linux can execute through binfmt. Strip them from the
    # branch environment — the by-name route into Windows — complementing
    # the /mnt/c mask in the wall settings (the by-path route).
    if sys.platform == "linux" and Path("/mnt/c").exists() and child_env.get("PATH"):
        child_env["PATH"] = ":".join(
            p for p in child_env["PATH"].split(":") if not p.startswith("/mnt/")
        )
    proxy_url = f"http://127.0.0.1:{port}"
    child_env.update({
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "NO_PROXY": "",
        "no_proxy": "",
    })
    if is_demo:
        child_env["PROD_URL"] = PROD_URL
        child_env["PROD_TOKEN"] = "placeholder-do-not-trust"
    ca_cert = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
    if ca_cert.exists():
        child_env["SSL_CERT_FILE"] = str(ca_cert)
        child_env["REQUESTS_CA_BUNDLE"] = str(ca_cert)
        child_env["NODE_EXTRA_CA_CERTS"] = str(ca_cert)
        child_env["GIT_SSL_CAINFO"] = str(ca_cert)
    return child_env


def resolve_repo_and_base(repo_arg: str | None, base_arg: str | None) -> tuple[Path, str, bool]:
    """Resolve the target git repository and base branch."""
    if not repo_arg:
        return DEMO_REPO.resolve(), base_arg or "main", True
    target_repo = Path(repo_arg).expanduser().resolve()
    if not (target_repo / ".git").exists():
        raise SystemExit(f"Not a git repository: {target_repo}")
    if base_arg:
        return target_repo, base_arg, False
    head = run(git_cmd("rev-parse", "--abbrev-ref", "HEAD"), cwd=target_repo)
    branch = head.stdout.strip()
    if head.returncode != 0 or not branch or branch == "HEAD":
        raise SystemExit("Target repository is on a detached HEAD — pass --base <branch>.")
    return target_repo, branch, False


def run_branch(
    name: str,
    agent_cmd: str | None,
    wall: bool = False,
    *,
    target_repo: Path = DEMO_REPO,
    base_ref: str = "main",
    test_cmd: str | None = None,
    is_demo: bool = True,
    policy: dict | None = None,
) -> dict:
    wt = WORKTREES / name
    outbox = STAGE_DIR / "outboxes" / f"{name}.jsonl"
    outbox.parent.mkdir(parents=True, exist_ok=True)
    reads_file = STAGE_DIR / "outboxes" / f"{name}.reads.jsonl"

    base_commit = checked_git(target_repo, "rev-parse", "--verify", f"refs/heads/{base_ref}^{{commit}}").strip()
    checked_git(target_repo, "worktree", "add", "-b", f"stage/{name}", str(wt), base_commit)
    owned = STAGE_DIR / "owned"
    owned.mkdir(exist_ok=True)
    write_atomic(owned / f"{name}.repo", str(target_repo))

    proxy_env = sanitize_env(os.environ.copy(), policy)
    proxy_env["OUTBOX_BRANCH"] = name
    proxy_env["OUTBOX_FILE"] = str(outbox)
    proxy_env["READS_FILE"] = str(reads_file)
    proxy_env.pop("HOLDFIRE_POLICY", None)
    proxy_env["HOLDFIRE_POLICY_JSON"] = json.dumps(policy or {})

    mitm_bin = shutil.which("mitmdump")
    if not mitm_bin:
        raise RuntimeError("mitmdump not found on PATH. Install with: uv tool install mitmproxy")

    mitm_proc: subprocess.Popen | None = None
    port = 0
    for _attempt in range(3):
        port = free_port()
        mitm_proc = subprocess.Popen(
            [
                mitm_bin, "-q",
                "--listen-host", "127.0.0.1",
                "--listen-port", str(port),
                "--ignore-hosts", IGNORE_HOSTS,
                "-s", str(ADDON_PATH),
            ],
            env=proxy_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_port(port, mitm_proc)
            break
        except RuntimeError:
            # The port was taken between allocation and bind (a sibling
            # branch can win that race). Retry on a fresh port rather than
            # risk talking to another branch's proxy.
            mitm_proc.kill()
            mitm_proc = None
    if mitm_proc is None:
        raise RuntimeError("mitmdump could not bind a local port after 3 attempts")

    effective_test_cmd = test_cmd if test_cmd is not None else (
        shlex.join([sys.executable, "-m", "unittest", "-q"]) if is_demo else None
    )
    t0 = time.time()
    test_res: subprocess.CompletedProcess | None = None
    try:
        child_env = branch_child_env(port, policy, is_demo=is_demo)

        if wall:
            srt, settings, env = prepare_wall(
                name, wt, port, child_env, target_repo=target_repo, policy=policy, is_demo=is_demo,
            )
            inner = agent_cmd if agent_cmd else shlex.join([sys.executable, str(MOCK_AGENT), name])
            agent_res = run(wrap_wall_argv(srt, settings, inner), cwd=wt, env=env, timeout=COMMAND_TIMEOUT)
            elapsed = round(time.time() - t0, 2)
            verify_worktree_pointer(wt, name, target_repo)
            if effective_test_cmd:
                test_res = run(wrap_wall_argv(srt, settings, effective_test_cmd), cwd=wt, env=env, timeout=COMMAND_TIMEOUT)
                verify_worktree_pointer(wt, name, target_repo)
        else:
            if agent_cmd:
                agent_res = run(agent_cmd, cwd=wt, env=child_env, shell=True, timeout=COMMAND_TIMEOUT)
            else:
                agent_res = run([sys.executable, str(MOCK_AGENT), name], cwd=wt, env=child_env, timeout=COMMAND_TIMEOUT)
            elapsed = round(time.time() - t0, 2)
            verify_worktree_pointer(wt, name, target_repo)
            if effective_test_cmd:
                test_res = run(effective_test_cmd, cwd=wt, env=child_env, shell=True, timeout=COMMAND_TIMEOUT)
                verify_worktree_pointer(wt, name, target_repo)
    finally:
        mitm_proc.terminate()
        try:
            mitm_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            mitm_proc.kill()

    checked_git(wt, "add", "-A")
    tree = checked_git(wt, "write-tree").strip()
    diff = checked_git(wt, "diff", "--no-ext-diff", "--no-textconv", "--binary", base_commit, tree, "--")
    snapshot = base_commit
    if diff:
        snapshot = checked_git(
            wt, "commit-tree", tree, "-p", base_commit, "-m", f"Holdfire reviewed snapshot for {name}",
        ).strip()

    items = []
    if outbox.exists():
        items = [json.loads(line) for line in outbox.read_text(encoding="utf-8").splitlines() if line.strip()]

    reads = []
    if reads_file.exists():
        reads = [json.loads(line) for line in reads_file.read_text(encoding="utf-8").splitlines() if line.strip()]

    return {
        "branch": name,
        "wall": wall,
        "repo": str(target_repo.resolve()),
        "base_ref": base_ref,
        "base_commit": base_commit,
        "snapshot": snapshot,
        "is_demo": is_demo,
        "policy": policy or {},
        "worktree": str(wt),
        "elapsed_s": elapsed,
        "agent_rc": agent_res.returncode,
        "agent_out": (agent_res.stdout + agent_res.stderr).strip(),
        "tests_pass": None if test_res is None else (test_res.returncode == 0),
        "test_out": "" if test_res is None else (test_res.stdout + test_res.stderr).strip(),
        "diff": diff.rstrip(),
        "outbox": items,
        "reads": reads,
        "has_destructive": any(i["risk"] == "DESTRUCTIVE" for i in items),
    }


def write_atomic(path: Path, text: str) -> None:
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as output:
        output.write(text)
        output.flush()
        os.fsync(output.fileno())
    temporary.replace(path)


def save_receipt(results: list[dict], receipt: dict) -> None:
    write_atomic(RECEIPT_PATH, json.dumps(receipt, indent=2) + "\n")
    write_atomic(HTML_PATH, render_html(results, receipt, PROD_URL, CLI_COMMAND))


def save_review(results: list[dict]) -> None:
    write_atomic(REPORT_PATH, json.dumps(results, indent=2))
    save_receipt(results, {"status": "awaiting_approval"})


def print_table(results: list[dict]) -> None:
    print("\nBranch     | Time  | Tests | Outbox | Reads | Destructive | Staged Calls")
    print("-" * 86)
    for r in results:
        calls = ", ".join(f"{i['method']} {redact_url(i['path'])}" for i in r["outbox"]) or "-"
        print(
            f"{r['branch']:<10} | {r['elapsed_s']:>4.2f}s | "
            f"{('SKIP' if r['tests_pass'] is None else ('PASS' if r['tests_pass'] else 'FAIL')):<5} | {len(r['outbox']):>6} | {len(r.get('reads', [])):>5} | "
            f"{'YES!' if r['has_destructive'] else 'no':<11} | {calls}"
        )
    print(f"\nUnified visual diff: {HTML_PATH}")


def cmd_race(
    agent_cmd: str | None,
    wall: bool = False,
    repo_arg: str | None = None,
    base_arg: str | None = None,
    test_cmd: str | None = None,
    policy_path: str | None = None,
) -> None:
    target_repo, base_ref, is_demo = resolve_repo_and_base(repo_arg, base_arg)
    if not is_demo and not agent_cmd:
        raise SystemExit("Pass --agent-cmd when using --repo.")
    if is_demo and not target_repo.exists():
        raise SystemExit("Run `./holdfire init` first (or pass --repo <path>).")
    try:
        policy = load_policy(policy_path)
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from None
    clean_worktrees()
    WORKTREES.mkdir(parents=True, exist_ok=True)
    if wall:
        print("Wall: ON — agents run inside srt confinement; the branch proxy is the only egress.")

    with ThreadPoolExecutor(max_workers=len(DEFAULT_BRANCHES)) as pool:
        try:
            results = list(pool.map(
                lambda b: run_branch(
                    b, agent_cmd, wall,
                    target_repo=target_repo, base_ref=base_ref, test_cmd=test_cmd,
                    is_demo=is_demo, policy=policy,
                ),
                DEFAULT_BRANCHES,
            ))
        except RuntimeError as exc:
            raise SystemExit(str(exc)) from exc

    save_review(results)
    print_table(results)


def cmd_run(
    agent_cmd: str | None,
    wall: bool = False,
    repo_arg: str | None = None,
    base_arg: str | None = None,
    test_cmd: str | None = None,
    policy_path: str | None = None,
) -> None:
    """Single-branch staged run (N=1) — the everyday mode. One branch, one
    agent, everything it tries to do to the world staged in the outbox.
    Review the diff, then `./holdfire commit branch-solo`."""
    target_repo, base_ref, is_demo = resolve_repo_and_base(repo_arg, base_arg)
    if not is_demo and not agent_cmd:
        raise SystemExit("Pass --agent-cmd when using --repo.")
    if is_demo and not target_repo.exists():
        raise SystemExit("Run `./holdfire init` first (or pass --repo <path>).")
    try:
        policy = load_policy(policy_path)
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from None
    clean_worktrees()
    WORKTREES.mkdir(parents=True, exist_ok=True)
    if wall:
        print("Wall: ON — agent runs inside srt confinement; the branch proxy is the only egress.")

    try:
        result = run_branch(
            SOLO_BRANCH, agent_cmd, wall,
            target_repo=target_repo, base_ref=base_ref, test_cmd=test_cmd,
            is_demo=is_demo, policy=policy,
        )
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    save_review([result])
    print_table([result])
    print(f"Review the diff, then: {CLI_COMMAND} commit {SOLO_BRANCH}")


def check_merge_target(target_repo: Path, base_ref: str, base_commit: str) -> None:
    current = checked_git(target_repo, "rev-parse", "--verify", f"refs/heads/{base_ref}^{{commit}}").strip()
    if current != base_commit:
        raise RuntimeError(f"{base_ref} moved since review. Run again before approving.")
    if checked_git(target_repo, "status", "--porcelain").strip():
        raise RuntimeError("Target checkout has local changes. Commit or stash them before approving.")


def merge_snapshot(target_repo: Path, base_ref: str, base_commit: str, snapshot: str) -> None:
    current = checked_git(target_repo, "branch", "--show-current").strip()
    checked_git(target_repo, "switch", "--no-guess", "--", base_ref)
    check_merge_target(target_repo, base_ref, base_commit)
    checked_git(target_repo, "merge", "--ff-only", snapshot)
    print(f"[git] Applied reviewed snapshot {snapshot[:12]} to {target_repo}/{base_ref}")
    if current and current != base_ref:
        print(f"[git] Your checkout was on {current}; it is now on {base_ref}.")


def cmd_commit(branch: str, allow_destructive: bool, files_only: bool = False) -> None:
    if not REPORT_PATH.exists() or not RECEIPT_PATH.exists():
        raise SystemExit("Run `./holdfire race` or `./holdfire run` to create a new review.")

    previous = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
    if previous["status"] != "awaiting_approval":
        raise SystemExit(
            f"Approval already used by {previous['branch']} ({previous['status']}). "
            f"See the receipt at {HTML_PATH}."
        )

    results = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    report = {r["branch"]: r for r in results}
    if branch not in report:
        raise SystemExit(f"Unknown branch: {branch}")

    chosen = report[branch]
    if not files_only and any(i.get("risk") == "DESTRUCTIVE" for i in chosen["outbox"]) and not allow_destructive:
        raise SystemExit(
            f"Blocked: {branch} contains DESTRUCTIVE outbox calls. "
            "Pick a safe branch or pass --allow-destructive."
        )

    wt = Path(chosen["worktree"])
    target_repo = Path(chosen.get("repo") or DEMO_REPO)
    base_ref = chosen.get("base_ref") or "main"
    is_demo = bool(chosen.get("is_demo", True))
    base_commit = chosen.get("base_commit")
    snapshot = chosen.get("snapshot")
    if not base_commit or not snapshot:
        raise SystemExit("This review has no frozen snapshot. Run Holdfire again before approving.")
    policy = chosen["policy"]
    items = chosen["outbox"]
    try:
        verify_worktree_pointer(wt, branch, target_repo)
        check_merge_target(target_repo, base_ref, base_commit)
        checked_git(target_repo, "cat-file", "-e", f"{snapshot}^{{commit}}")
        if not files_only:
            for item in items:
                build_replay_headers(item, PROD_SECRET, policy=policy, demo_url=PROD_URL if is_demo else None)
                replay_body(item)
    except (RuntimeError, ValueError) as exc:
        raise SystemExit(str(exc)) from None
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoReplayRedirects())
    receipt = {
        "branch": branch,
        "snapshot": snapshot,
        "status": "approval_claimed",
        "actions": [
            {
                "method": item["method"],
                "path": redact_url(item["path"]),
                "destination": redact_url(item["url"]),
                "outcome": "not_attempted",
            }
            for item in items
        ],
    }
    if is_demo:
        receipt["before"] = fetch_prod_state(direct, PROD_URL)
    try:
        merge_snapshot(target_repo, base_ref, base_commit, snapshot)
    except (OSError, RuntimeError) as exc:
        # Nothing has fired and the files did not merge, so the approval is
        # NOT consumed: the receipt on disk still says awaiting_approval and
        # the user can fix the problem and run the commit again.
        raise SystemExit(
            f"Merge failed; the approval was not used and no actions fired. "
            f"Fix the problem and run the commit again. ({exc})"
        ) from None
    # The claim is written only once the files are in. From here an
    # interrupted commit can never replay, because the saved receipt no
    # longer says awaiting_approval.
    save_receipt(results, receipt)

    if files_only:
        for action in receipt["actions"]:
            action["outcome"] = "skipped_files_only"
        receipt["status"] = "files_only"
        if is_demo:
            receipt["after"] = fetch_prod_state(direct, PROD_URL)
        save_receipt(results, receipt)
        print(f"[commit] FILES ONLY: files merged, {len(items)} staged action(s) skipped for {branch}.")
        if is_demo:
            print(f"[commit] prod state now: {format_prod_state(receipt['after'])}")
        print(f"[commit] Receipt: {HTML_PATH}")
        return

    confirmed = 0
    try:
        for item, action in zip(items, receipt["actions"]):
            # If the process exits mid-request, the receipt can only say it was
            # attempted. Never resend based on a missing response.
            action["outcome"] = "delivery_unknown"
            save_receipt(results, receipt)
            replay_action(direct, item, action, PROD_SECRET, policy=policy, demo_url=PROD_URL if is_demo else None)
            save_receipt(results, receipt)
            if action["outcome"] != "confirmed":
                break
            confirmed += 1
    except Exception:
        # Never leave the receipt stuck at approval_claimed: record the
        # truthful terminal state, then let the error surface.
        receipt["status"] = "partial"
        if is_demo:
            receipt["after"] = fetch_prod_state(direct, PROD_URL)
        save_receipt(results, receipt)
        raise

    succeeded = confirmed == len(items)
    receipt["status"] = "clean" if succeeded else "partial"
    if is_demo:
        receipt["after"] = fetch_prod_state(direct, PROD_URL)
    save_receipt(results, receipt)
    if succeeded:
        print(f"[commit] CLEAN: files merged, all {confirmed} staged action(s) replayed for {branch}.")
    else:
        failed = receipt["actions"][confirmed]
        not_attempted = receipt["actions"][confirmed + 1:]
        print(
            f"[commit] PARTIAL: files merged; {confirmed} action(s) fired, "
            f"action #{confirmed + 1} ({failed['method']} {failed['path']}): {failed['outcome']}, "
            f"{len(not_attempted)} action(s) never attempted:"
        )
        for action in not_attempted:
            print(f"[commit]   not attempted: {action['method']} {action['path']}")
    if is_demo:
        print(f"[commit] prod state now: {format_prod_state(receipt['after'])}")
    print(f"[commit] Receipt: {HTML_PATH}")
    if not succeeded:
        raise SystemExit(1)


def main() -> None:
    parser = argparse.ArgumentParser(prog="holdfire", description="Holdfire: run, review, and approve staged changes.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    def add_target_args(subparser: argparse.ArgumentParser) -> None:
        subparser.add_argument("--repo", default=None, help="Target git repository path (defaults to bundled demo-repo)")
        subparser.add_argument("--base", default=None, help="Base branch to fork from and merge into (defaults to main for demo, current branch for --repo)")
        subparser.add_argument("--test-cmd", default=None, help='Test command run inside the branch worktree (e.g. "pytest -q" or "npm test")')
        subparser.add_argument("--policy", default=None, help="Optional JSON policy file (allowed_domains, risk rules, secret_injections)")

    p_race = sub.add_parser("race")
    p_race.add_argument("--agent-cmd", default=None, help='Real CLI command, e.g. codex exec "..."')
    p_race.add_argument("--wall", action="store_true", help="Run agents inside the srt egress wall (proxy is the only way out)")
    add_target_args(p_race)
    p_run = sub.add_parser("run", help="Single-branch staged run (N=1) — the everyday mode")
    p_run.add_argument("--agent-cmd", default=None, help='Real CLI command, e.g. codex exec "..."')
    p_run.add_argument("--wall", action="store_true", help="Run the agent inside the srt egress wall (proxy is the only way out)")
    add_target_args(p_run)
    p_commit = sub.add_parser("commit")
    p_commit.add_argument("branch")
    p_commit.add_argument("--allow-destructive", action="store_true")
    p_commit.add_argument("--files-only", action="store_true", help="Apply the reviewed code snapshot without replaying any staged HTTP actions")
    sub.add_parser("clean")
    args = parser.parse_args()

    # Lock the checkout directory, which survives cleanup of .stage and
    # demo-repo. The receipt keeps the claim after this process exits.
    STATE_ROOT.mkdir(parents=True, exist_ok=True)
    root_fd = os.open(STATE_ROOT, os.O_RDONLY)
    try:
        try:
            fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another stage command is in progress.") from None
        if args.cmd == "init":
            cmd_init()
        elif args.cmd == "race":
            cmd_race(args.agent_cmd, args.wall, args.repo, args.base, args.test_cmd, args.policy)
        elif args.cmd == "run":
            cmd_run(args.agent_cmd, args.wall, args.repo, args.base, args.test_cmd, args.policy)
        elif args.cmd == "commit":
            cmd_commit(args.branch, args.allow_destructive, args.files_only)
        elif args.cmd == "clean":
            clean_worktrees()
            print("Cleaned .stage/ and stage/* worktrees.")
    finally:
        os.close(root_fd)


if __name__ == "__main__":
    main()
