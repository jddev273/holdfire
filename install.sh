#!/usr/bin/env bash
# stage — one-command bootstrap.
#
# PLATFORM SUPPORT (exactly as tested, no more):
#   Windows 10/11 via WSL2 (Ubuntu) — SUPPORTED, primary, fully tested.
#     Your repo must live on the WSL/Linux filesystem (~/...), not /mnt/c.
#   Linux (Ubuntu, native)          — supported, same code path as WSL2.
#   macOS (Apple Silicon + Intel)   — supported via srt's Seatbelt backend;
#                                     the proof suite runs in CI on both.
#   Native Windows (PowerShell/CMD, no WSL2) — NOT supported in v0.1.
#     The confinement backend needs Linux primitives (bubblewrap/network
#     namespaces via srt); there is no native Windows backend.
#
# Installs everything the demo needs into user-local locations (no sudo):
#   uv + mitmproxy (the Outbox proxy), Node + srt (the confinement wall),
#   socat (Linux only — srt's namespace bridge, extracted without sudo),
# then runs the mock-agent race as a smoke test.
# NOTE: "stage" is a placeholder name, pending a real name/trademark check.
set -euo pipefail
cd "$(dirname "$0")"
START=$SECONDS
OS="$(uname -s)"
step() { echo; echo "== $1 =="; }

step "checking prerequisites"
command -v python3 >/dev/null || { echo "python3 not found — install Python 3.10+ first."; exit 1; }
python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" \
  || { echo "Python 3.10+ required (found $(python3 --version 2>&1)). On macOS, the Xcode Command Line Tools python3 is too old — install a current Python (python.org or Homebrew) so python3 resolves to it."; exit 1; }
command -v git >/dev/null || { echo "git not found — install git first."; exit 1; }
command -v curl >/dev/null || { echo "curl not found — install curl first."; exit 1; }
export PATH="$HOME/.local/bin:$PATH"
if [ "$OS" = "Linux" ] && grep -qi microsoft /proc/version 2>/dev/null; then
  echo "WSL2 detected — supported, primary environment."
  case "$PWD" in
    /mnt/*) echo "WARNING: this repo is under /mnt — the WSL/Windows shared filesystem."
            echo "         Worktrees and file watching degrade badly there. Move the repo"
            echo "         onto the Linux filesystem (e.g. ~/stage) before relying on the wall." ;;
  esac
fi
if [ "$OS" = "Darwin" ]; then
  echo "macOS detected — confinement via srt's Seatbelt backend."
fi

step "uv + mitmproxy"
if ! command -v uv >/dev/null; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
fi
if ! command -v mitmdump >/dev/null; then
  uv tool install mitmproxy
fi
mitmdump --version | head -1

step "node + srt (confinement wall)"
find_srt() {
  command -v srt 2>/dev/null && return 0
  ls "$HOME"/.nvm/versions/node/*/bin/srt 2>/dev/null | tail -1
}
node_ok() {
  # srt requires Node >= 22.12 (its package engines field).
  command -v node >/dev/null && node -e "process.exit(parseInt(process.versions.node, 10) >= 22 ? 0 : 1)" 2>/dev/null
}
if [ -z "$(find_srt)" ]; then
  # nvm route whenever npm is missing OR node is too old for srt. (Checking
  # npm, not node: Ubuntu's nodejs package ships /usr/bin/node with NO npm,
  # and srt is an npm package; a node that bundles npm fixes both.)
  if ! command -v npm >/dev/null || ! node_ok; then
    if [ ! -s "$HOME/.nvm/nvm.sh" ]; then
      curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
    fi
    export NVM_DIR="$HOME/.nvm"
    set +u
    [ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"
    nvm install 24
    nvm use 24
    set -u
    hash -r
    command -v npm >/dev/null || { echo "npm still unavailable after nvm install — cannot install srt."; exit 1; }
    node_ok || { echo "node is still < 22 after nvm install — cannot install srt."; exit 1; }
  fi
  npm install -g @anthropic-ai/sandbox-runtime \
    || npm install -g --prefix "$HOME/.local" @anthropic-ai/sandbox-runtime
fi
echo "srt: $(find_srt)"

if [ "$OS" = "Linux" ]; then
step "socat + bubblewrap + ripgrep (srt dependencies, no sudo)"
# srt's Linux sandbox shells out to socat (bridge), bwrap (the sandbox
# itself) and rg, and refuses to start without them. Systems that have
# them (the reference WSL2 box) skip this; stock containers/CI runners
# often don't — extract the .debs user-locally instead of requiring sudo.
extract_deb() {  # $1 = package, $2 = binary to check afterwards
  if ! command -v "$2" >/dev/null && [ ! -x "tools/$1-x/usr/bin/$2" ]; then
    mkdir -p tools
    if (cd tools && apt-get download "$1" >/dev/null 2>&1 && dpkg-deb -x "$1"_*.deb "$1-x"); then
      echo "$2 extracted to tools/$1-x (stage.py finds it there automatically)"
    else
      echo "WARNING: could not obtain $1 — 'race --wall' will refuse to run;"
      echo "         the cooperative 'race' still works. Install $1 and retry for the wall."
    fi
  fi
}
extract_deb socat socat
extract_deb bubblewrap bwrap
extract_deb ripgrep rg
# Note: an extracted bwrap lacks any privileges the packaged binary carries
# (distro packages set file capabilities at install time; a .deb extraction
# cannot). If the wall preflight fails with bwrap errors on your machine,
# installing the distro package (sudo apt install bubblewrap) is the fix —
# the extraction is a fallback, not the preferred route.
fi

step "smoke test: mock-agent race"
python3 stage.py init
python3 stage.py race

echo
echo "== done in $((SECONDS - START))s =="
echo "Next steps:"
echo "  python3 prod_server.py &                 # mock prod + dashboard on :9001"
echo "  python3 stage.py run --wall              # everyday N=1: one agent, staged"
echo "  python3 stage.py race --wall             # showcase: 3 agents race, prod stays 0"
echo "  python3 stage.py commit branch-c         # merge a winner, replay its staged actions"
echo "Keep this on your PATH for future shells:  export PATH=\"\$HOME/.local/bin:\$PATH\""
