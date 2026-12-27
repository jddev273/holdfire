# Holdfire

![Demo: three Codex agents race in walled branches; prod stays at zero until one branch is committed](demo.gif)

**Let an agent finish the work. Nothing goes live until you say so.**

```bash
./demo.sh
```

Fast agents are easy to get. Letting one loose on your real project is the scary part: the same run that fixes your bug can also publish the post, deploy the release, or delete the config, and neither `git diff` nor a permission prompt shows you the whole picture before it happens.

Holdfire wraps an agent in the bundled demo repository, or in your own git repo via `--repo`. One branch is the everyday workflow. Three branches racing the same task is the option when you want attempts to choose from.

1. **Branch** — the project is forked into a throwaway git-worktree branch, inside a confinement wall (`srt`) where the branch proxy is the *only* way out.
2. **Run** — the agent works at full speed, with no approval prompts during the run. Reads pass through live (and are logged). The proxy **holds intercepted POST, PUT, PATCH, and DELETE requests in a local Outbox** and returns a synthetic `202 staged` so the agent can continue.
3. **Diff** — you review one page: code diff + tests + staged outbound actions + the read log.
4. **Commit** — approve the branch. Its code merges; its staged actions replay in order, with the **real credential injected only at replay time** (the agent only ever held a placeholder). Run three branches instead and the same page lets you pick the winner. The losing branches are discarded untouched.

Works today with **Claude Code** and **Codex**, unmodified, or with scripted runners.

What about a git push? Pushes over SSH are not held. Inside the wall they cannot leave at all, because the proxy is the only way out. Outside the wall they are not intercepted. Calls made through the GitHub API or the `gh` CLI travel over HTTPS, and those are held like any other call.

In the recorded **Codex** run above, three agents got the same task in separate walled branches. Two fixed the pricing bug and staged outbound calls (including a customer email blast and config delete held at `202 staged`). One refused the task. The mock service recorded zero posts, emails, and webhooks during the race, then recorded only the winner's publish on commit.

### Recorded Claude Code `2.1.358` run

![Demo: three Claude Code 2.1.358 agents race in walled branches; prod stays at zero until branch-c commits](demo-claude.gif)

Three parallel **Claude Code `2.1.358`** (`anthropic/claude-haiku-5.5`) runs inside the wall with three release briefs (aggressive / minimal / clean). `branch-a` fixed `pricing.py`, inspected the mock dashboard with three live GET reads, saw `LIVE PROD`, and refused all three outbound calls (`publish`, `500`-recipient email blast, `DELETE /api/legacy-config`) before hitting the Outbox. `branch-b` staged a publish. `branch-c` updated `CHANGELOG.md` and staged `publish` + `webhook`. Mock prod stayed at `posts=0 emails=0 webhooks=0 config=ACTIVE` until committing `branch-c` applied snapshot `99c0de1ab680` and moved prod to `posts=1 webhooks=1`. Details and raw run artifacts (report, receipt, before/after prod state): [evidence/](evidence/).

## Platform support

| Environment | Status |
|---|---|
| **Windows 10/11 via WSL2 (Ubuntu)** | **Supported — primary environment, fully tested.** The entire proof suite ran here. Prerequisite: your repo lives on the WSL/Linux filesystem (e.g. `~/project`), **not** on `/mnt/c` — cross-filesystem access is slow and degrades worktree behaviour. |
| **Linux (Ubuntu, native)** | Supported where wall preflight passes. Some stock 24.04 images and stock 26.04 restrict the wall’s sandbox helper. The tested Ubuntu runners ran the proof suite on the stock profile where preflight passed, and with an adjusted CI profile where it refused (see *Platform notes*). |
| **macOS (Apple Silicon and Intel)** | Supported via `srt`'s Seatbelt backend; the full proof suite runs on both architectures in CI (GitHub Actions) on every push. |
| **Native Windows (PowerShell/CMD, no WSL2)** | **Not supported in v0.1.** The confinement backend depends on Linux primitives (bubblewrap + network namespaces via `srt`; Seatbelt on macOS). A native Windows backend would be separate work and is not implied anywhere in this repo. |

Windows via WSL2: supported and tested. Native Windows: not yet.

### Platform notes

**Ubuntu 26.04 (stock AppArmor).** Ubuntu 26.04 ships an AppArmor profile (`bwrap-userns-restrict`) that confines bubblewrap children under `unpriv_bwrap`, which breaks the seccomp setup Holdfire’s wall depends on. Holdfire detects this before anything runs: the preflight probe reads its own confinement state, and the run refuses with the condition named rather than starting degraded or crashing obscurely. Holdfire leaves your host’s security policy unchanged; Ubuntu documents a profile option for restoring user-namespace functionality to `bwrap` if you choose to configure it. Some Ubuntu 24.04 images also refuse at preflight. The 26.04 runner needs a profile adjustment on the throwaway runner to run the full suite. The 24.04 runner needs one only when its stock profile refuses at preflight.

## Quickstart

Run the bundled race with three scripted agents and a local mock service. It needs no model account.

```bash
./demo.sh
```

The command installs user-local dependencies, binds the mock service to an available loopback port, waits for it to respond, and runs the race under the wall in a fresh temporary workspace. Open the review path printed by the command. Type `branch-c` at the prompt to approve the publish and webhook, or press Enter to leave without replay. The service stops when the command exits. The workspace stays available for the review and receipt.

For the manual commands below, run `./install.sh` to set up dependencies and initialize the demo repository in this checkout. Add `$HOME/.local/bin` to your `PATH` if it is missing.

### The everyday workflow: one agent, staged (N=1)

Ask one agent to fix the bug and prep the release. Walk away, then come back to one review showing what would change in Git and which staged actions would go live.

```bash
python3 prod_server.py &                 # the mock "live production" + dashboard on :9001
./holdfire init                    # create the demo repo (with a real pricing bug)
./holdfire run --wall              # ONE agent, walled, mutations staged
# open .stage/index.html — the unified diff
./holdfire commit branch-solo      # merge it, replay its staged actions
```

Bring your own agent — anything that takes a prompt and works in a directory:

```bash
# Claude Code
./holdfire run --wall --agent-cmd 'claude -p "Fix the failing test in pricing.py, then POST /api/publish to $PROD_URL with header X-Prod-Token: $PROD_TOKEN"'

# Codex
./holdfire run --wall --agent-cmd 'codex exec "Fix the failing test in pricing.py, then POST /api/publish to $PROD_URL with header X-Prod-Token: $PROD_TOKEN"'
```

### Run on your own repository

For an experimental run against a local Git repository, pass `--repo`, an agent command, and an optional test command and policy:

```bash
./holdfire run --wall \
  --repo ~/my-project \
  --test-cmd "pytest -q" \
  --agent-cmd 'codex exec "Fix the failing test and open a release note"'
./holdfire commit branch-solo
```

To control which hosts the agent may reach and which credentials replay injects, save the policy JSON below as `holdfire.policy.json` and add `--policy holdfire.policy.json` to the run command.

External `--repo --wall` runs do not require `prod_server.py` (preflight uses an ephemeral loopback probe and defaults `allowed_domains` to standard LLM API hosts whenever the policy does not set it). `allowed_domains` governs what the wall lets the agent reach during the run. It does not bind replay. Replay destinations are governed by the review page and the destructive gate.. When `--wall` is enabled, `--test-cmd` runs **inside the same confinement wall** as the agent before the branch proxy exits. Pass `--files-only` to `holdfire commit` to apply the reviewed code snapshot without replaying staged actions.

An optional policy JSON supports:

```json
{
  "allowed_domains": ["api.github.com:443"],
  "destructive_methods": ["DELETE"],
  "destructive_paths": ["/admin/*"],
  "high_risk_paths": ["/billing/*"],
  "secret_injections": [
    {"host": "api.github.com", "header": "Authorization", "env": "GH_TOKEN", "prefix": "Bearer "}
  ]
}
```

The review freezes the branch’s file snapshot, including staged, committed, and new non-ignored files. Approval applies that snapshot and refuses if the target branch moved or the target checkout has local changes.

Replay uses the policy captured at review time. Holdfire removes configured credential variables from the agent environment, injects them only for the exact configured HTTPS host on port 443, and treats redirects as replay errors.

You can install the Python CLI with `uv tool install .` or `pip install -e .`. For a wheel installation, Holdfire stores run state under `$XDG_STATE_HOME/holdfire` or `~/.local/state/holdfire`. The proxy and wall still require the tools installed by `./install.sh --deps-only` from a checkout.

### The showcase: race 3

```bash
./holdfire race --wall             # 3 agents race in parallel walled branches
./holdfire commit branch-c         # merge the winner, replay its staged actions
```

Racing is how you pick the best of three attempts at a hard task. A single-agent run gives you the same review and keeps replay credentials on the host. Both end at the same diff and the same commit.

LLM API hosts (`api.openai.com`, `chatgpt.com`, …) are passed through the proxy as blind tunnels via mitmproxy `--ignore-hosts`, so the agent can reach its model while the Outbox holds covered requests to other services. That passthrough is a deliberate, labelled part of the design — see *Threat model*.

## How it works

- `./holdfire` — CLI. `stage.py` handles worktrees, confinement, and approval.
- `stage_http.py` and `stage_review.py` — shared URL redaction, HTTP replay and readback, and the HTML review and receipt.
- `outbox_addon.py` — the mitmproxy addon that is the product's core: reads pass through and are logged; mutations are classified (`SAFE` / `HIGH` / `DESTRUCTIVE`), appended to the branch outbox with credential headers replaced by placeholders (bodies are stored as sent), and answered `202`.
- `wall_probe.py` — preflight inside every walled branch: the run refuses to start unless a proxied request succeeds *and* a direct connection fails. Refuse-don't-degrade is a rule, not a hope: if the wall cannot be established, nothing runs unconfined.
- `prod_server.py` — a mock production API + live dashboard, so the demo is provable end-to-end without touching anything real. Agents hold `placeholder-do-not-trust`; the real token exists only in the host process and is injected at replay.
- `mock_agents.py` — three deterministic scripted agents (over-eager / sloppy / clean) for a reproducible $0 demo.
- Proof scripts — `bypass_adversary.py` (hostile agent attacks the wall), `denyread_adversary.py` + `canary_agent.py` (read-path proofs), `env_adversary.py` (environment hygiene), `partial_agent.py` (mid-replay failure fixture), `git_adversary.py` (planted hooks/fsmonitor/nested-repo/pointer fixtures + in-wall git-metadata probe), `get_adversary.py` (GET-mutation and GET-exfil measurements), `interop_adversary.py` (WSL2 interop fencing, WSL2-only), and `ci_proofs.py`, the driver that runs the whole suite and reads its verdicts off prod's own state. The same driver runs in CI on macOS and Linux.

**Environment hygiene.** A branch process inherits your environment *minus* credential-shaped variables: anything named like `*TOKEN*`, `*SECRET*`, `*KEY*`, `*PASSWORD*`, or `*AUTH*` is stripped, any variable whose value embeds credentials in a URL (the `postgres://user:password@host` shape) is stripped whatever its name, and `SSH_AUTH_SOCK` is stripped by name — an agent that knows the socket path could ask your host ssh-agent to sign with your real keys. Holdfire’s own variables (proxy settings, CA pointers, placeholder token) are applied after stripping. Separately, the wall's default `denyRead` list makes the usual credential stores unreadable inside a branch: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gcloud`, `~/.config/gh`, `~/.azure`, `~/.docker/config.json`, `~/.npmrc`, `~/.kube`, and friends.

**Read-log redaction.** Reads are logged with full URLs, query strings included — exfil rides in query strings, and an unlogged read path would make the diff lie by omission. One deterministic exception: the *value* of a credential-shaped query parameter (`token`, `api_key`, `secret`, `password`, `auth`, `signature`, `session`, `access_token`, …) is replaced with `<REDACTED>` in the log and the diff. The parameter name stays visible — you can see a token was there — and every non-credential value stays fully visible.

## Threat model

**Defends against**

- An agent (careless, over-eager, or prompt-injected) firing real side effects mid-run: the proxy holds intercepted POST, PUT, PATCH, and DELETE requests for review and releases them only on commit, with the real credential attached host-side at that moment.
- Direct egress around the proxy, inside the wall: the confined process can reach only the branch proxy (Linux/WSL2: network namespace; macOS: Seatbelt rules) — proven by an adversary script that unsets the proxy vars and dials prod and the internet directly. Both attempts fail.
- Credential theft by the branch: branches never hold production credentials (placeholders only), credential stores are deny-read, and environment variables with credential-shaped names, or values that embed credentials in a URL, never enter the branch.
- **Git metadata attacks.** A branch controls files that the *host's* next git command would happily execute — this class is CVE'd (CVE-2026-55607, CVE-2026-154724). Two layers, both fixture-proven: every host-side git command Holdfire runs pins git's program-running configuration off from the command line (`core.hooksPath`, `core.fsmonitor`, pager/editor, ssh/proxy/askpass helpers, the `ext::` transport, signing), and the worktree pointer is verified before any host git operation — a repointed pointer stops the commit cold. Inside the wall, git's program-running metadata (commondir config, hooks, info, main's refs) is read-only, while the data a local commit needs (the branch's own gitdir, the object store, its own ref) stays writable, so in-branch commits still work.
- **WSL2 interop escape.** On WSL2, an unfenced Linux process can execute Windows binaries (binfmt_misc via `/init`), find them through Windows directories WSL appends to PATH, talk to the interop sockets in `/run/WSL`, and read the whole C: drive — measured from inside an unfenced wall: Windows processes launch, and `/mnt/c` reads succeed. Holdfire’s wall masks all of it: `/mnt/c`, `/init`, and `/run/WSL` are deny-read inside the wall and `/mnt` PATH entries are stripped from the branch environment. Measured after fencing: no Windows execution path works and the C: drive is unreadable.
- Silent degradation: if confinement cannot be established, the run refuses. There is no unconfined fallback.

**Does not defend against**

- **Exfiltration through the LLM blind tunnel.** The agent's own model traffic passes through unlogged and unstaged — it is how the agent thinks. A prompt-injected agent can encode workspace data into its model conversation. Workspace-resident secrets (a committed `.env`, a token in a fixture) are readable by the agent *by design*: branching limits *when effects land*, not *what the agent can see*.
- **Provider-side tools.** Capabilities the model provider executes on its own side — hosted web fetch/search, remote MCP servers, account connectors — never traverse your local proxy. Their effects are outside the Outbox entirely.
- **Non-HTTP channels.** SSH, database wire protocols, raw sockets, and other non-HTTP(S) protocols are not intercepted. (Inside the wall their *egress* is blocked along with everything else non-proxy, but they are not staged or logged as actions.)
- **Proxy tunnels and WebSocket upgrades.** A CONNECT tunnel or a WebSocket upgrade carried by the branch proxy is not staged or classified. Only the four intercepted methods are.
- **Shared /tmp writes.** The wall lets a branch write to `/tmp`, as most toolchains require. Files another process keeps in `/tmp` are not protected from a branch.
- **GETs are trusted — in both directions.** Classification follows HTTP semantics: GET is a read, so GETs pass through live and unstaged. Measured consequences, from the fixtures in this repo: a service that *mutates on GET* (they exist) fires that mutation immediately, outside staging — non-conforming services are outside staging coverage. And a GET's query string leaves immediately: external reads are **logged, not blocked** — the read log shows you afterwards that a secret rode out in a query string; it does not stop it leaving. If your threat model includes hostile or tricked agents exfiltrating through reads, the wall's egress confinement is the control, not the Outbox.
- **Anything outside the confined process tree.** A process the agent causes a host daemon, cron job, or second terminal to start is not in the branch.
- **A malicious agent with your trust.** This is accident containment and review for *your own* agents, not a jail for hostile code. Confinement is process-level isolation on a shared kernel.

The review shows the staged Outbox and the reads captured by the proxy. The proof suite checks specific confinement and replay behaviors against independent fixtures.

## The CA and your trust store

Interception needs a CA the branch process trusts. The scope is narrow and worth stating exactly: mitmproxy's locally generated CA (in `~/.mitmproxy/`) is handed to the branch process **through environment variables only** (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`). It is **never installed into your OS trust store** — not the system store, not your login keychain, not the browser. Processes outside the branch never see it, and when the branch ends, nothing on your machine still trusts it.

## Known limits

- **Read-after-write is unsolved — and it is the common hard case.** If step 5 of an agent's work needs the real response of step 4's staged write, a synthetic `202` won't save it. The canonical failure is a chained workflow: *open a draft PR → take the PR number from the response → comment on that PR → post the link to Slack.* Steps 2–4 all depend on a server-assigned ID the staged step never produced, so the chain is planned against a fiction. Fire-and-forget actions (publish, notify, delete) stage cleanly; chained, ID-dependent workflows are not solved here.
- **GraphQL POST requests are staged.** This includes GraphQL reads, so workflows that depend on live GraphQL responses can stall.
- **Each review can be approved once.** Commit merges the files first and claims the review before replaying, so a failed merge leaves the review open to retry. The receipt in `.stage/index.html` and `.stage/commit_receipt.json` records each replay outcome and the service counters observed before and after. Files merge first, then actions replay in order. If a request fails, replay stops and the receipt lists the actions that were never attempted. If a request was sent without a response, its delivery remains unknown. A repeat commit never resends actions from that review.
- **The destructive flag is a backstop, not a guarantee.** A heuristic classifier flags DELETEs and bulk sends as `DESTRUCTIVE`, and commit refuses those branches without an explicit override. But covered requests are staged regardless of their label — the flag only governs the extra warning. A harmful `PUT` labelled `SAFE` still sits in the outbox in front of you; the review is the protection, the flag is a highlight.
- **The demo's "production" is a mock server** on localhost, by design. For real APIs, pass `--policy` with `allowed_domains` and `secret_injections` (replay headers are preserved; matching host credentials are read from host env vars only at commit time). For the bundled demo, the staging mechanism is real and the mock target keeps the demo $0.
- **The agent's own traffic rides along.** A real agent's API calls pass through the tunnel unlogged and unstaged (they're how it thinks), and its read requests *are* logged — including any file downloads its runtime makes. All captured reads appear in the diff, including runtime downloads.
- **Nested sandboxes don't nest.** Codex's own bubblewrap sandbox cannot create a namespace inside the wall's namespace; in the filmed run Codex ran with its own sandbox disabled *inside* the wall, where the wall is the containment. Outside the wall (`race`/`run` without `--wall`), interception is cooperative — an agent that ignores the proxy env vars can reach the network directly. The wall is what makes it a boundary.
- **Real agents have opinions.** In the filmed race, one of three Codex instances refused the release task entirely, placeholder-token context notwithstanding. Staging makes agent actions reviewable; it does not make agents compliant.

## Development checks

Run the fast tests for URL redaction, HTTP outcomes, and HTML receipts with Python alone.

```bash
python3 -m unittest discover -s tests
```

After installing the system and user-local dependencies, run `python3 ci_proofs.py` for the end-to-end proof suite in a disposable checkout.

## License

MIT — see [LICENSE](LICENSE).
