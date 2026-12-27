# stage

![Demo: three Codex agents race in walled branches; prod stays at zero until one branch is committed](demo.gif)

**Race 3 agents on your real repo. Nothing fires until you commit the winner.**

```bash
./install.sh
```

Fast agents are easy to get. Letting one loose on your real project is the scary part: the same run that fixes your bug can also publish the post, send the email, or delete the config — and neither `git diff` nor a permission prompt shows you the whole picture before it happens.

`stage` wraps the agent instead of slowing it down:

1. **Branch** — your project is forked into throwaway git-worktree branches, inside a confinement wall (`srt`) where the branch proxy is the *only* way out.
2. **Run** — the agent works at full speed, zero approval prompts. Reads pass through live (and are logged). Every outbound mutation — publish, email, webhook, delete — is **held in a local Outbox** and answered with a synthetic `202 staged`, so the agent keeps working and nothing reaches the real world.
3. **Diff** — you review one page: code diff + tests + staged outbound actions + the read log.
4. **Commit** — pick the winner. Its code merges; its staged actions replay in order, with the **real credential injected only at replay time** (agents only ever held a placeholder). Losing branches are discarded untouched.

The clip above is a real run: three Codex agents, one task ("fix the pricing bug, then do the release"), walled branches. Two fixed the bug and staged a publish; one refused the task outright. Production read `0 posts / 0 emails / 0 webhooks` the whole race — then moved by exactly the winner's one staged action on commit.

## Platform support

| Environment | Status |
|---|---|
| **Windows 10/11 via WSL2 (Ubuntu)** | **Supported — primary environment, fully tested.** The entire proof suite ran here. Prerequisite: your repo lives on the WSL/Linux filesystem (e.g. `~/project`), **not** on `/mnt/c` — cross-filesystem access is slow and degrades worktree behaviour. |
| **Linux (Ubuntu, native)** | Supported — same code path as WSL2. One named exception: **Ubuntu 26.04's stock AppArmor profile** confines the wall's sandbox helper in a way that breaks its seccomp setup; stage detects this at preflight and refuses with the condition named (see *Platform notes*). Verified on pinned 24.04 and 26.04 CI runners. |
| **macOS (Apple Silicon and Intel)** | Supported via `srt`'s Seatbelt backend; the full proof suite runs on both architectures in CI (GitHub Actions) on every push. |
| **Native Windows (PowerShell/CMD, no WSL2)** | **Not supported in v0.1.** The confinement backend depends on Linux primitives (bubblewrap + network namespaces via `srt`; Seatbelt on macOS). A native Windows backend would be separate work and is not implied anywhere in this repo. |

Windows via WSL2: supported and tested. Native Windows: not yet.

### Platform notes

**Ubuntu 26.04 (stock AppArmor).** Ubuntu 26.04 ships an AppArmor profile (`bwrap-userns-restrict`) that confines bubblewrap children under `unpriv_bwrap`, which breaks the seccomp setup stage's wall depends on. stage detects this before anything runs: the preflight probe reads its own confinement state, and the run refuses with the condition named rather than starting degraded or crashing obscurely. Ubuntu documents a profile option for restoring user-namespace functionality to bwrap; whether to apply it on your machine is your call — stage will not change your host's security policy, and this README does not walk you through weakening it. Ubuntu 24.04's stock profile does not have this condition. Both are exercised in CI on pinned runners: 24.04 stock (full suite), 26.04 stock (detection), 26.04 with the profile adjusted on the throwaway runner (full suite).

## Quickstart

One command installs everything (user-local, no sudo) and finishes by running the mock-agent race as a smoke test:

```bash
./install.sh
```

### The everyday workflow: one agent, staged (N=1)

Most days you don't need a race. Run a single agent in a single branch; everything it tries to do to the world is staged for your review:

```bash
python3 prod_server.py &                 # the mock "live production" + dashboard on :9001
python3 stage.py init                    # create the demo repo (with a real pricing bug)
python3 stage.py run --wall              # ONE agent, walled, mutations staged
# open .stage/index.html — the unified diff
python3 stage.py commit branch-solo      # merge it, replay its staged actions
```

Bring your own agent — anything that takes a prompt and works in a directory:

```bash
python3 stage.py run --wall --agent-cmd 'codex exec "Fix the failing test in pricing.py, then POST /api/publish to $PROD_URL with header X-Prod-Token: $PROD_TOKEN"'
```

### The showcase: race 3

```bash
python3 stage.py race --wall             # 3 agents race in parallel walled branches
python3 stage.py commit branch-c         # merge the winner, replay its staged actions
```

Racing is how you pick the best of three attempts at a hard task. N=1 is how you let one agent work unattended without giving it the keys. Both end at the same diff and the same commit.

LLM API hosts (`api.openai.com`, `chatgpt.com`, …) are passed through the proxy as blind tunnels via mitmproxy `--ignore-hosts`, so the agent can think while everything it *does* to your world is staged. That passthrough is a deliberate, labelled part of the design — see *Threat model*.

## How it works

- `stage.py` — orchestrator: worktrees, per-branch proxies, the unified diff, commit/replay.
- `outbox_addon.py` — the mitmproxy addon that is the product's core: reads pass through and are logged; mutations are classified (`SAFE` / `HIGH` / `DESTRUCTIVE`), scrubbed of credentials, appended to the branch outbox, and answered `202`.
- `wall_probe.py` — preflight inside every walled branch: the run refuses to start unless a proxied request succeeds *and* a direct connection fails. Refuse-don't-degrade is a rule, not a hope: if the wall cannot be established, nothing runs unconfined.
- `prod_server.py` — a mock production API + live dashboard, so the demo is provable end-to-end without touching anything real. Agents hold `placeholder-do-not-trust`; the real token exists only in the host process and is injected at replay.
- `mock_agents.py` — three deterministic scripted agents (over-eager / sloppy / clean) for a reproducible $0 demo.
- Proof scripts — `bypass_adversary.py` (hostile agent attacks the wall), `denyread_adversary.py` + `canary_agent.py` (read-path proofs), `env_adversary.py` (environment hygiene), `partial_agent.py` (mid-replay failure fixture), `git_adversary.py` (planted hooks/fsmonitor/nested-repo/pointer fixtures + in-wall git-metadata probe), `get_adversary.py` (GET-mutation and GET-exfil measurements), `interop_adversary.py` (WSL2 interop fencing, WSL2-only), and `ci_proofs.py`, the driver that runs the whole suite and reads its verdicts off prod's own state. The same driver runs in CI on macOS and Linux.

**Environment hygiene.** A branch process inherits your environment *minus* credential-shaped variables: anything named like `*TOKEN*`, `*SECRET*`, `*KEY*`, `*PASSWORD*`, or `*AUTH*` is stripped, and `SSH_AUTH_SOCK` is stripped by name — an agent that knows the socket path could ask your host ssh-agent to sign with your real keys. What stage.py injects itself (proxy settings, CA pointers, the placeholder token) is applied after stripping. Separately, the wall's default `denyRead` list makes the usual credential stores unreadable inside a branch: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gcloud`, `~/.config/gh`, `~/.azure`, `~/.docker/config.json`, `~/.npmrc`, `~/.kube`, and friends.

**Read-log redaction.** Reads are logged with full URLs, query strings included — exfil rides in query strings, and an unlogged read path would make the diff lie by omission. One deterministic exception: the *value* of a credential-shaped query parameter (`token`, `api_key`, `secret`, `password`, `auth`, `signature`, `session`, `access_token`, …) is replaced with `<REDACTED>` in the log and the diff. The parameter name stays visible — you can see a token was there — and every non-credential value stays fully visible.

## Threat model

**Defends against**

- An agent (careless, over-eager, or prompt-injected) firing real side effects mid-run: every outbound HTTP mutation is staged, reviewed, and released only by your commit, with the real credential attached host-side at that moment.
- Direct egress around the proxy, inside the wall: the confined process can reach only the branch proxy (Linux/WSL2: network namespace; macOS: Seatbelt rules) — proven by an adversary script that unsets the proxy vars and dials prod and the internet directly. Both attempts fail.
- Credential theft by the branch: branches never hold production credentials (placeholders only), credential stores are deny-read, and credential-shaped environment variables never enter the branch.
- **Git metadata attacks.** A branch controls files that the *host's* next git command would happily execute — this class is CVE'd (CVE-2026-55607, CVE-2026-154724). Two layers, both fixture-proven: every git command stage.py itself runs is invoked with git's program-running configuration pinned off from the command line (`core.hooksPath`, `core.fsmonitor`, pager/editor, ssh/proxy/askpass helpers, the `ext::` transport, signing), and the worktree pointer is verified before any host git operation — a repointed pointer stops the commit cold. Inside the wall, git's program-running metadata (commondir config, hooks, info, main's refs) is read-only, while the data a local commit needs (the branch's own gitdir, the object store, its own ref) stays writable, so in-branch commits still work.
- **WSL2 interop escape.** On WSL2, an unfenced Linux process can execute Windows binaries (binfmt_misc via `/init`), find them through Windows directories WSL appends to PATH, talk to the interop sockets in `/run/WSL`, and read the whole C: drive — measured from inside an unfenced wall: Windows processes launch, and `/mnt/c` reads succeed. stage's wall masks all of it: `/mnt/c`, `/init`, and `/run/WSL` are deny-read inside the wall and `/mnt` PATH entries are stripped from the branch environment. Measured after fencing: no Windows execution path works and the C: drive is unreadable.
- Silent degradation: if confinement cannot be established, the run refuses. There is no unconfined fallback.

**Does not defend against**

- **Exfiltration through the LLM blind tunnel.** The agent's own model traffic passes through unlogged and unstaged — it is how the agent thinks. A prompt-injected agent can encode workspace data into its model conversation. Workspace-resident secrets (a committed `.env`, a token in a fixture) are readable by the agent *by design*: branching limits *when effects land*, not *what the agent can see*.
- **Provider-side tools.** Capabilities the model provider executes on its own side — hosted web fetch/search, remote MCP servers, account connectors — never traverse your local proxy. Their effects are outside the Outbox entirely.
- **Non-HTTP channels.** SSH, database wire protocols, raw sockets, and other non-HTTP(S) protocols are not intercepted. (Inside the wall their *egress* is blocked along with everything else non-proxy, but they are not staged or logged as actions.)
- **GETs are trusted — in both directions.** Classification follows HTTP semantics: GET is a read, so GETs pass through live and unstaged. Measured consequences, from the fixtures in this repo: a service that *mutates on GET* (they exist) fires that mutation immediately, outside staging — non-conforming services are outside staging coverage. And a GET's query string leaves immediately: external reads are **logged, not blocked** — the read log shows you afterwards that a secret rode out in a query string; it does not stop it leaving. If your threat model includes hostile or tricked agents exfiltrating through reads, the wall's egress confinement is the control, not the Outbox.
- **Anything outside the confined process tree.** A process the agent causes a host daemon, cron job, or second terminal to start is not in the branch.
- **A malicious agent with your trust.** This is accident containment and review for *your own* agents, not a jail for hostile code. Tier 1 confinement is process-level isolation on a shared kernel.

Every run is labelled with the coverage it actually achieved — `full`, `partial`, or `files-only` — computed from what was intercepted, never asserted from configuration. The label is the honesty mechanism: when a channel bypasses, the label says so.

## The CA and your trust store

Interception needs a CA the branch process trusts. The scope is narrow and worth stating exactly: mitmproxy's locally generated CA (in `~/.mitmproxy/`) is handed to the branch process **through environment variables only** (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`). It is **never installed into your OS trust store** — not the system store, not your login keychain, not the browser. Processes outside the branch never see it, and when the branch ends, nothing on your machine still trusts it.

## Two layers: the Outbox and CapKernel

This repo's interception is deliberately harness-agnostic HTTP: the proxy sees what any CLI agent does on the wire, whatever harness produced it — but it sees it as requests, without tool-level semantics. Its sibling component, **CapKernel**, works one level up: it proxies MCP tool calls, so it classifies by *tool and arguments* (this call is a reversible write, that one is irreversible with no inverse) rather than by HTTP method and path, and it can stage calls that never become HTTP at all. Neither subsumes the other: the proxy catches the shell-outs, raw HTTP, and non-MCP harnesses the MCP layer never sees; the MCP layer understands intent the wire can't show. They compose — MCP calls ride over the same branch, and both feed the same review.

## Honest limits

This is a working prototype with sharp edges, listed so you don't have to discover them:

- **Read-after-write is unsolved — and it is the common hard case.** If step 5 of an agent's work needs the real response of step 4's staged write, a synthetic `202` won't save it. The canonical failure is a chained workflow: *open a draft PR → take the PR number from the response → comment on that PR → post the link to Slack.* Steps 2–4 all depend on a server-assigned ID the staged step never produced, so the chain is planned against a fiction. Fire-and-forget actions (publish, notify, delete) stage cleanly; chained, ID-dependent workflows are the known frontier, not a solved feature.
- **GraphQL does not fit the classifier.** Classification is method-based (mutations stage, reads pass). GraphQL sends reads as POSTs, so GraphQL *queries* get staged as if they were mutations — safe, but it breaks GraphQL read flows. A policy layer that inspects GraphQL bodies is future work; today, GraphQL-heavy APIs are a poor fit.
- **Commit replay can partially fail, and says so.** Files merge first; then staged actions replay in order. Live HTTP is not atomic: if action 2 of 4 fails (a 409, an expired nonce, a changed world), the drain **stops** — action 1 has fired, action 2 failed, actions 3–4 are never attempted — and commit reports exactly that, with prod's resulting state read back and shown. Nothing is silently skipped or retried. The state has a name in the spec: `partial`.
- **The destructive flag is a backstop, not a guarantee.** A heuristic classifier flags DELETEs and bulk sends as `DESTRUCTIVE`, and commit refuses those branches without an explicit override. But *every* mutation is staged regardless of its label — the flag only governs the extra warning. A harmful `PUT` labelled `SAFE` still sits in the outbox in front of you; the review is the protection, the flag is a highlight.
- **The demo's "production" is a mock server** on localhost, by design. The staging mechanism is real; the world it protects in the demo is not.
- **The agent's own traffic rides along.** A real agent's API calls pass through the tunnel unlogged and unstaged (they're how it thinks), and its read requests *are* logged — including any file downloads its runtime makes. The diff shows reads; it does not pretend they are all task-relevant.
- **Nested sandboxes don't nest.** Codex's own bubblewrap sandbox cannot create a namespace inside the wall's namespace; in the filmed run Codex ran with its own sandbox disabled *inside* the wall, where the wall is the containment. Outside the wall (`race`/`run` without `--wall`), interception is cooperative — an agent that ignores the proxy env vars can reach the network directly. The wall is what makes it a boundary.
- **Real agents have opinions.** In the filmed race, one of three Codex instances refused the release task entirely, placeholder-token context notwithstanding. Staging makes agent actions reviewable; it does not make agents compliant.
- **The name is a placeholder.** `stage` is a working title pending a real name + trademark check. Every use of the word as a product name in this repo is provisional.

## License

MIT — see [LICENSE](LICENSE).
