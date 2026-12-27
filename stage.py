#!/usr/bin/env python3
"""Minimal orchestrator for Branch -> Race -> Diff -> Commit."""
from __future__ import annotations

import argparse
import fcntl
import html
import http.client
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEMO_REPO = ROOT / "demo-repo"
STAGE_DIR = ROOT / ".stage"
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

# Environment hygiene for branch processes (spec 4.1 / 6.2): the agent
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
ENV_STRIP_NAMES = {"SSH_AUTH_SOCK"}
ENV_ALLOWLIST: set[str] = set()


def sanitize_env(env: dict) -> dict:
    """Copy of env with credential-shaped variables removed."""
    kept = {}
    for name, value in env.items():
        upper = name.upper()
        if name in ENV_ALLOWLIST:
            kept[name] = value
        elif name in ENV_STRIP_NAMES or any(m in upper for m in ENV_STRIP_MARKERS):
            continue
        else:
            kept[name] = value
    return kept


# Display-time twin of outbox_addon.redact_url (keep in sync): read-log
# entries are redacted at write time by the addon; staged outbox entries
# keep raw URLs because the record must be replayable (spec 5.5), so the
# diff surfaces (HTML page, race table) redact credential-shaped query
# values when rendering. The commit path itself uses the raw record.
REDACT_PARAMS = {
    "token", "api_key", "apikey", "key", "secret", "password", "passwd",
    "auth", "signature", "sig", "session", "access_token", "id_token",
}


def redact_url(url: str) -> str:
    """Deterministically redact credential-shaped query parameter values."""
    if "?" not in url:
        return url
    base, _, query = url.partition("?")
    out = []
    for pair in query.split("&"):
        name, eq, _value = pair.partition("=")
        if eq and urllib.parse.unquote_plus(name).lower() in REDACT_PARAMS:
            out.append(f"{name}=<REDACTED>")
        else:
            out.append(pair)
    return base + "?" + "&".join(out)

PROD_URL = os.environ.get("PROD_URL", "http://127.0.0.1:9001")
PROD_SECRET = os.environ.get("PROD_SECRET", "real-prod-secret-host-only")
SOLO_BRANCH = "branch-solo"
DEFAULT_BRANCHES = ["branch-a", "branch-b", "branch-c"]
IGNORE_HOSTS = os.environ.get(
    "STAGE_IGNORE_HOSTS",
    r"^(api\.openai\.com|api\.anthropic\.com|chatgpt\.com|generativelanguage\.googleapis\.com)(:\d+)?$",
)


def run(cmd: list[str] | str, cwd: Path | None = None, env: dict | None = None, shell: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, shell=shell, text=True, capture_output=True)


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


# Host-side git hygiene (spec 3.5): EVERY git command stage.py itself runs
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


def verify_worktree_pointer(wt: Path, name: str) -> None:
    """Refuse host git operations on a worktree whose .git pointer file no
    longer points at the gitdir stage.py created for it. A repointed
    pointer makes host git read a DIFFERENT repo's config (filters,
    fsmonitor, hooks) — the hygiene pins cover the keys git documents, and
    this check covers the pointer itself: if it moved, nothing runs."""
    pointer = wt / ".git"
    expected = (DEMO_REPO / ".git" / "worktrees" / name).resolve()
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
    if commondir != (DEMO_REPO / ".git").resolve():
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


def clean_worktrees() -> None:
    if DEMO_REPO.exists() and (DEMO_REPO / ".git").exists():
        run(git_cmd("worktree", "prune"), cwd=DEMO_REPO)
        for name in DEFAULT_BRANCHES + [SOLO_BRANCH]:
            wt = WORKTREES / name
            if wt.exists():
                run(git_cmd("worktree", "remove", "--force", str(wt)), cwd=DEMO_REPO)
            run(git_cmd("branch", "-D", f"stage/{name}"), cwd=DEMO_REPO)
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


def git_wall_bundle(name: str, wt: Path) -> tuple[list[str], list[str]]:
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
    gitdir = DEMO_REPO / ".git" / "worktrees" / name
    commondir = DEMO_REPO / ".git"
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
    Measured by interop_adversary.py; see the launch-readiness report."""
    if sys.platform != "linux" or str(wt).startswith("/mnt/"):
        return []
    return [p for p in ("/mnt/c", "/init", "/run/WSL") if Path(p).exists()]


def write_wall_settings(name: str, wt: Path, port: int, extra_deny: list[str] | None = None) -> Path:
    """Per-branch srt settings: the branch's mitmproxy is the ONLY proxy.

    httpProxyPort/socksProxyPort put srt in external-proxy mode: its in-sandbox
    bridge forwards everything to the branch mitmdump, and the sandbox network
    namespace has no other route out. Both ports point at mitmproxy (an HTTP
    proxy); SOCKS attempts therefore fail closed instead of reaching a
    filtering mux that could dial prod directly, unstaged.
    """
    WALL_DIR.mkdir(parents=True, exist_ok=True)
    prod = urllib.parse.urlparse(PROD_URL)
    git_allow, git_deny = git_wall_bundle(name, wt)
    settings = {
        "network": {
            "allowedDomains": [f"{prod.hostname}:{prod.port}"],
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
    path = WALL_DIR / f"{name}.json"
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


def wall_command(name: str, wt: Path, port: int, agent_cmd: str | None, child_env: dict, extra_deny: list[str] | None = None) -> tuple[list[str], dict]:
    """Wrap the agent in the srt egress wall. Refuse-don't-degrade (spec 3.3):
    any failure to establish the wall raises instead of falling back to
    cooperative proxying."""
    srt = find_srt()
    if not srt:
        raise RuntimeError("wall requested but srt not found — refusing to run unconfined")
    settings = write_wall_settings(name, wt, port, extra_deny)
    env = srt_env(child_env, srt)

    probe = run([srt, "-s", str(settings), "--", "python3", str(WALL_PROBE)], cwd=wt, env=env)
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
                "images carry it too). stage will not weaken host security policy, and will not "
                "run the agent without the wall."
            )
        raise RuntimeError(msg)

    inner = agent_cmd if agent_cmd else shlex.join([sys.executable, str(MOCK_AGENT), name])
    # srt always injects a NO_PROXY covering loopback + RFC1918 into the child
    # env; clients honoring it would bypass the proxy and face the wall with
    # no path at all. Scrub it inside the wall so the proxy — the one route
    # the namespace allows — is what clients actually use.
    script = "export NO_PROXY= no_proxy=; " + inner
    return [srt, "-s", str(settings), "--", "bash", "-c", script], env


def branch_child_env(port: int) -> dict:
    """The environment an agent runs with inside a branch: the user's
    environment sanitized (sanitize_env), plus stage.py's interception
    configuration — the branch proxy, the mitm CA bundle pointers (env vars
    only; the CA is never installed into any OS trust store), and the
    placeholder prod token. The real credential exists only in the host
    commit process (cmd_commit), never here."""
    child_env = sanitize_env(os.environ.copy())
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
        "PROD_URL": PROD_URL,
        "PROD_TOKEN": "placeholder-do-not-trust",
    })
    ca_cert = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
    if ca_cert.exists():
        child_env["SSL_CERT_FILE"] = str(ca_cert)
        child_env["REQUESTS_CA_BUNDLE"] = str(ca_cert)
        child_env["NODE_EXTRA_CA_CERTS"] = str(ca_cert)
        child_env["GIT_SSL_CAINFO"] = str(ca_cert)
    return child_env


def run_branch(name: str, agent_cmd: str | None, wall: bool = False) -> dict:
    wt = WORKTREES / name
    outbox = STAGE_DIR / "outboxes" / f"{name}.jsonl"
    outbox.parent.mkdir(parents=True, exist_ok=True)
    reads_file = STAGE_DIR / "outboxes" / f"{name}.reads.jsonl"

    res = run(git_cmd("worktree", "add", "-b", f"stage/{name}", str(wt), "main"), cwd=DEMO_REPO)
    if res.returncode != 0:
        raise RuntimeError(f"worktree failed for {name}: {res.stderr}")

    port = free_port()
    proxy_env = os.environ.copy()
    proxy_env["OUTBOX_BRANCH"] = name
    proxy_env["OUTBOX_FILE"] = str(outbox)
    proxy_env["READS_FILE"] = str(reads_file)

    mitm_bin = shutil.which("mitmdump")
    if not mitm_bin:
        raise RuntimeError("mitmdump not found on PATH. Install with: uv tool install mitmproxy")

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

    t0 = time.time()
    try:
        wait_port(port, mitm_proc)
        child_env = branch_child_env(port)

        if wall:
            argv, env = wall_command(name, wt, port, agent_cmd, child_env)
            agent_res = run(argv, cwd=wt, env=env)
        elif agent_cmd:
            agent_res = run(agent_cmd, cwd=wt, env=child_env, shell=True)
        else:
            agent_res = run([sys.executable, str(MOCK_AGENT), name], cwd=wt, env=child_env)
    finally:
        mitm_proc.terminate()
        try:
            mitm_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            mitm_proc.kill()

    elapsed = round(time.time() - t0, 2)
    verify_worktree_pointer(wt, name)
    test_res = run([sys.executable, "-m", "unittest", "-q"], cwd=wt)
    diff_res = run(git_cmd("diff", "--no-ext-diff", "--no-textconv"), cwd=wt)

    items = []
    if outbox.exists():
        items = [json.loads(line) for line in outbox.read_text(encoding="utf-8").splitlines() if line.strip()]

    reads = []
    if reads_file.exists():
        reads = [json.loads(line) for line in reads_file.read_text(encoding="utf-8").splitlines() if line.strip()]

    return {
        "branch": name,
        "wall": wall,
        "worktree": str(wt),
        "elapsed_s": elapsed,
        "agent_rc": agent_res.returncode,
        "agent_out": (agent_res.stdout + agent_res.stderr).strip(),
        "tests_pass": test_res.returncode == 0,
        "test_out": (test_res.stdout + test_res.stderr).strip(),
        "diff": diff_res.stdout.strip(),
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
    render_html(results, receipt)


def save_review(results: list[dict]) -> None:
    write_atomic(REPORT_PATH, json.dumps(results, indent=2))
    save_receipt(results, {"status": "awaiting_approval"})


def render_receipt(receipt: dict) -> str:
    status = receipt["status"].replace("_", " ").capitalize()
    if receipt["status"] == "awaiting_approval":
        return f"<section class='card'><h2>Commit receipt</h2><p>{status}</p></section>"

    branch = html.escape(receipt["branch"])
    rows = []
    for action in receipt["actions"]:
        method = html.escape(action["method"])
        path = html.escape(action["path"])
        outcome = action["outcome"].replace("_", " ")
        if "http_status" in action:
            outcome += f" (HTTP {action['http_status']})"
        rows.append(f"<li>{method} {path} · {outcome}</li>")
    actions = f"<ol>{''.join(rows)}</ol>" if rows else "<p>No staged actions.</p>"
    before = html.escape(format_prod_state(receipt["before"]))
    after = (
        html.escape(format_prod_state(receipt["after"]))
        if "after" in receipt
        else "Pending readback"
    )
    return (
        f"<section class='card'><h2>Commit receipt</h2><p>{branch} · {status}</p>"
        f"<p>Mock service before replay · {before}</p>"
        f"<p>Mock service after replay · {after}</p>{actions}</section>"
    )


def render_html(results: list[dict], receipt: dict) -> None:
    prod_netloc = urllib.parse.urlparse(PROD_URL).netloc
    cards = []
    awaiting_approval = receipt["status"] == "awaiting_approval"
    for r in results:
        t_badge = '<span class="badge ok">TESTS PASS</span>' if r["tests_pass"] else '<span class="badge bad">TESTS FAIL</span>'
        d_badge = '<span class="badge bad">DESTRUCTIVE QUEUED</span>' if r["has_destructive"] else ""
        rows = "".join(
            f"<div class='outbox-item {html.escape(i['risk'].lower())}'>"
            f"<b>[{html.escape(i['risk'])}]</b> {html.escape(i['method'])} {html.escape(redact_url(i['path']))}"
            f"<pre>{html.escape(i['body'] or '(empty)')}</pre></div>"
            for i in r["outbox"]
        ) or "<p class='muted'>No outbound mutations.</p>"
        read_rows = ""
        for rd in r.get("reads", []):
            external = urllib.parse.urlparse(rd["url"]).netloc != prod_netloc
            marker = ' <b>[EXTERNAL READ]</b>' if external else ''
            read_rows += (
                f"<div class='read-item{' external' if external else ''}'>"
                f"{html.escape(rd['method'])} {html.escape(redact_url(rd['url']))}"
                f" &rarr; {rd['status']} ({rd['response_bytes']} B){marker}</div>"
            )
        read_rows = read_rows or "<p class='muted'>No reads logged.</p>"
        commit_command = (
            f'<h3>Commit Command</h3><pre class="cmd">python3 stage.py commit {html.escape(r["branch"])}</pre>'
            if awaiting_approval else ""
        )
        cards.append(
            f"<section class='card'>"
            f"<h2>{html.escape(r['branch'])} <span class='muted'>({r['elapsed_s']}s)</span></h2>"
            f"<div class='badges'>{t_badge} {d_badge}</div>"
            f"<h3>Code Diff</h3><pre class='diff'>{html.escape(r['diff'] or '(no changes)')}</pre>"
            f"<h3>Staged Outbox ({len(r['outbox'])})</h3>{rows}"
            f"<h3>Reads ({len(r.get('reads', []))})</h3>{read_rows}"
            f"{commit_command}"
            f"</section>"
        )

    doc = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Stage Race Diff</title>
<style>
  body {{ font-family: ui-monospace, monospace; background:#0b0f14; color:#e5e7eb; margin:20px; }}
  h1 {{ font-size:20px; margin:0 0 6px; }}
  .sub {{ color:#9ca3af; font-size:12px; margin-bottom:16px; }}
  body > .card {{ margin-bottom:14px; }}
  .grid {{ display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:14px; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:8px; padding:14px; }}
  h2 {{ margin:0 0 8px; font-size:16px; }}
  h3 {{ margin:12px 0 6px; font-size:11px; color:#9ca3af; text-transform:uppercase; }}
  .muted {{ color:#9ca3af; font-weight:400; font-size:12px; }}
  .badge {{ font-size:11px; padding:2px 6px; border-radius:4px; font-weight:700; margin-right:6px; }}
  .ok {{ background:#064e3b; color:#6ee7b7; }}
  .bad {{ background:#7f1d1d; color:#fca5a5; }}
  pre {{ background:#030712; border:1px solid #1f2937; border-radius:6px; padding:8px; overflow-x:auto; font-size:11px; margin:4px 0; }}
  .outbox-item {{ border-left:3px solid #22c55e; padding-left:8px; margin-bottom:8px; font-size:12px; }}
  .outbox-item.destructive {{ border-left-color:#ef4444; }}
  .read-item {{ border-left:3px solid #38bdf8; padding-left:8px; margin-bottom:6px; font-size:12px; word-break:break-all; }}
  .read-item.external {{ border-left-color:#f59e0b; color:#fcd34d; }}
  .cmd {{ color:#93c5fd; }}
</style></head>
<body>
  <h1>Unified Race Diff — Code + Staged Outbox</h1>
  <div class="sub">The Outbox shows staged actions. The read log includes query strings with credential-shaped values redacted.</div>
  {render_receipt(receipt)}
  <div class="grid">{"".join(cards)}</div>
</body></html>"""
    write_atomic(HTML_PATH, doc)


def print_table(results: list[dict]) -> None:
    print("\nBranch     | Time  | Tests | Outbox | Reads | Destructive | Staged Calls")
    print("-" * 86)
    for r in results:
        calls = ", ".join(f"{i['method']} {redact_url(i['path'])}" for i in r["outbox"]) or "-"
        print(
            f"{r['branch']:<10} | {r['elapsed_s']:>4.2f}s | "
            f"{'PASS' if r['tests_pass'] else 'FAIL':<5} | {len(r['outbox']):>6} | {len(r.get('reads', [])):>5} | "
            f"{'YES!' if r['has_destructive'] else 'no':<11} | {calls}"
        )
    print(f"\nUnified visual diff: {HTML_PATH}")


def cmd_race(agent_cmd: str | None, wall: bool = False) -> None:
    if not DEMO_REPO.exists():
        raise SystemExit("Run `python3 stage.py init` first.")
    clean_worktrees()
    WORKTREES.mkdir(parents=True, exist_ok=True)
    if wall:
        print("Wall: ON — agents run inside srt confinement; the branch proxy is the only egress.")

    with ThreadPoolExecutor(max_workers=len(DEFAULT_BRANCHES)) as pool:
        try:
            results = list(pool.map(lambda b: run_branch(b, agent_cmd, wall), DEFAULT_BRANCHES))
        except RuntimeError as exc:
            raise SystemExit(str(exc)) from exc

    save_review(results)
    print_table(results)


def cmd_run(agent_cmd: str | None, wall: bool = False) -> None:
    """Single-branch staged run (N=1) — the everyday mode. One branch, one
    agent, everything it tries to do to the world staged in the outbox.
    Review the diff, then `stage.py commit branch-solo`."""
    if not DEMO_REPO.exists():
        raise SystemExit("Run `python3 stage.py init` first.")
    clean_worktrees()
    WORKTREES.mkdir(parents=True, exist_ok=True)
    if wall:
        print("Wall: ON — agent runs inside srt confinement; the branch proxy is the only egress.")

    try:
        result = run_branch(SOLO_BRANCH, agent_cmd, wall)
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    save_review([result])
    print_table([result])
    print(f"Review the diff, then: python3 stage.py commit {SOLO_BRANCH}")


def fetch_prod_state(direct: urllib.request.OpenerDirector) -> dict | None:
    """Read only the mock service counters needed for the receipt."""
    try:
        req = urllib.request.Request(PROD_URL + "/api/state")
        with direct.open(req, timeout=10) as resp:
            state = json.loads(resp.read().decode("utf-8"))
        return {
            "posts": len(state["published_posts"]),
            "emails": state["emails_sent"],
            "webhooks": len(state["webhooks"]),
            "config_deleted": state["config_deleted"],
        }
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
        return None


def format_prod_state(state: dict | None) -> str:
    if state is None:
        return "Unavailable (GET /api/state failed)"
    return (
        f"posts={state['posts']} emails={state['emails']} "
        f"webhooks={state['webhooks']} config_deleted={state['config_deleted']}"
    )


def merge_branch(branch: str, wt: Path) -> None:
    status = run(git_cmd("status", "--porcelain"), cwd=wt)
    if status.returncode != 0:
        raise RuntimeError(status.stderr or status.stdout)
    commands = []
    if status.stdout.strip():
        commands.extend([
            (git_cmd("add", "-A"), wt),
            (git_cmd("commit", "-m", f"stage: apply {branch}"), wt),
        ])
    commands.extend([
        (git_cmd("checkout", "main"), DEMO_REPO),
        (git_cmd("merge", "--no-ff", f"stage/{branch}", "-m", f"Merge {branch}"), DEMO_REPO),
    ])
    for command, cwd in commands:
        result = run(command, cwd=cwd)
        if result.returncode != 0:
            raise RuntimeError(result.stderr or result.stdout)
    print(f"[git] Merged stage/{branch} into {DEMO_REPO}/main")


def replay_action(direct: urllib.request.OpenerDirector, item: dict, action: dict) -> None:
    headers = {"Content-Type": "application/json"}
    if item.get("auth_required"):
        headers["X-Prod-Token"] = PROD_SECRET
    data = item["body"].encode("utf-8") if item["body"] else None
    req = urllib.request.Request(item["url"], data=data, headers=headers, method=item["method"])
    description = f"{action['method']} {action['path']}"
    try:
        with direct.open(req, timeout=10) as resp:
            action.update(outcome="confirmed", http_status=resp.status)
    except urllib.error.HTTPError as exc:
        exc.close()
        action.update(outcome="http_error", http_status=exc.code)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        action["outcome"] = "delivery_unknown"
        print(f"[replay] {description} -> {type(exc).__name__}; delivery unknown")
        return
    print(f"[replay] {description} -> HTTP {action['http_status']}")


def cmd_commit(branch: str, allow_destructive: bool) -> None:
    if not REPORT_PATH.exists() or not RECEIPT_PATH.exists():
        raise SystemExit("Run `python3 stage.py race` or `python3 stage.py run` to create a new review.")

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
    if chosen["has_destructive"] and not allow_destructive:
        raise SystemExit(
            f"Blocked: {branch} contains DESTRUCTIVE outbox calls. "
            "Pick a safe branch or pass --allow-destructive."
        )

    wt = Path(chosen["worktree"])
    verify_worktree_pointer(wt, branch)
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    items = chosen["outbox"]
    receipt = {
        "branch": branch,
        "status": "approval_claimed",
        "before": fetch_prod_state(direct),
        "actions": [
            {"method": item["method"], "path": redact_url(item["path"]), "outcome": "not_attempted"}
            for item in items
        ],
    }
    # A retained claim prevents an interrupted commit from replaying again.
    save_receipt(results, receipt)
    try:
        merge_branch(branch, wt)
    except (OSError, RuntimeError):
        receipt.update(status="git_failed", after=fetch_prod_state(direct))
        save_receipt(results, receipt)
        raise

    confirmed = 0
    for item, action in zip(items, receipt["actions"]):
        # If the process exits mid-request, the receipt can only say it was
        # attempted. Never resend based on a missing response.
        action["outcome"] = "delivery_unknown"
        save_receipt(results, receipt)
        replay_action(direct, item, action)
        save_receipt(results, receipt)
        if action["outcome"] != "confirmed":
            break
        confirmed += 1

    succeeded = confirmed == len(items)
    receipt.update(status="clean" if succeeded else "partial", after=fetch_prod_state(direct))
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
    print(f"[commit] prod state now: {format_prod_state(receipt['after'])}")
    print(f"[commit] Receipt: {HTML_PATH}")
    if not succeeded:
        raise SystemExit(1)


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    p_race = sub.add_parser("race")
    p_race.add_argument("--agent-cmd", default=None, help='Real CLI command, e.g. freehand -p "..."')
    p_race.add_argument("--wall", action="store_true", help="Run agents inside the srt egress wall (proxy is the only way out)")
    p_run = sub.add_parser("run", help="Single-branch staged run (N=1) — the everyday mode")
    p_run.add_argument("--agent-cmd", default=None, help='Real CLI command, e.g. freehand -p "..."')
    p_run.add_argument("--wall", action="store_true", help="Run the agent inside the srt egress wall (proxy is the only way out)")
    p_commit = sub.add_parser("commit")
    p_commit.add_argument("branch")
    p_commit.add_argument("--allow-destructive", action="store_true")
    sub.add_parser("clean")
    args = parser.parse_args()

    # Lock the checkout directory, which survives cleanup of .stage and
    # demo-repo. The receipt keeps the claim after this process exits.
    root_fd = os.open(ROOT, os.O_RDONLY)
    try:
        try:
            fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another stage command is in progress.") from None
        if args.cmd == "init":
            cmd_init()
        elif args.cmd == "race":
            cmd_race(args.agent_cmd, args.wall)
        elif args.cmd == "run":
            cmd_run(args.agent_cmd, args.wall)
        elif args.cmd == "commit":
            cmd_commit(args.branch, args.allow_destructive)
        elif args.cmd == "clean":
            clean_worktrees()
            print("Cleaned .stage/ and stage/* worktrees.")
    finally:
        os.close(root_fd)


if __name__ == "__main__":
    main()
