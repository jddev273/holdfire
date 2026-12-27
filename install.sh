#!/usr/bin/env bash
# Holdfire dependency setup.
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
#   socat, bubblewrap, and ripgrep on Linux when missing.
# The mock-agent race is run by demo.sh.
set -euo pipefail
cd "$(dirname "$0")"
START=$SECONDS
OS="$(uname -s)"
if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != "--deps-only" ]; }; then
  echo "Usage: ./install.sh [--deps-only]" >&2
  exit 2
fi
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
            echo "         onto the Linux filesystem (e.g. ~/holdfire) before relying on the wall." ;;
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
mitmdump --version

step "node + srt (confinement wall)"
find_srt() {
  python3 -c 'import stage; print(stage.find_srt() or "")'
}
node_ok() {
  command -v node >/dev/null && node -e '
    const [major, minor] = process.versions.node.split(".").map(Number);
    process.exit(major > 22 || (major === 22 && minor >= 12) ? 0 : 1)
  ' 2>/dev/null
}
if [ -z "$(find_srt)" ]; then
  if ! command -v npm >/dev/null || ! node_ok; then
    if [ -z "${NVM_DIR:-}" ]; then
      if [ -n "${XDG_CONFIG_HOME:-}" ]; then
        NVM_DIR="$XDG_CONFIG_HOME/nvm"
      else
        NVM_DIR="$HOME/.nvm"
      fi
    fi
    export NVM_DIR
    mkdir -p "$NVM_DIR"
    if [ ! -s "$NVM_DIR/nvm.sh" ]; then
      curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | PROFILE=/dev/null bash
    fi
    if [ ! -s "$NVM_DIR/nvm.sh" ]; then
      echo "nvm installation failed: $NVM_DIR/nvm.sh is missing." >&2
      exit 1
    fi
    set +u
    . "$NVM_DIR/nvm.sh"
    nvm install 24
    nvm use 24
    set -u
    hash -r
    command -v npm >/dev/null || { echo "npm still unavailable after nvm install." >&2; exit 1; }
    node_ok || { echo "Node 22.12+ is required by srt." >&2; exit 1; }
  fi
  npm install -g @anthropic-ai/sandbox-runtime \
    || npm install -g --prefix "$HOME/.local" @anthropic-ai/sandbox-runtime
fi
srt_path="$(find_srt)"
if [ -z "$srt_path" ]; then
  echo "srt installation failed: executable not found." >&2
  exit 1
fi
echo "srt: $srt_path"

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
      echo "$2 extracted to tools/$1-x (Holdfire finds it there automatically)"
    else
      echo "Could not install $1. Install the system package and run ./install.sh again." >&2
      return 1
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

if [ "$#" -eq 0 ]; then
  step "link holdfire CLI"
  mkdir -p "$HOME/.local/bin"
  if [ ! -e "$HOME/.local/bin/holdfire" ] || [ -L "$HOME/.local/bin/holdfire" ]; then
    ln -sf "$PWD/holdfire" "$HOME/.local/bin/holdfire"
    echo "Linked $HOME/.local/bin/holdfire -> $PWD/holdfire"
  else
    echo "Skipping link: $HOME/.local/bin/holdfire already exists and is not a symlink."
  fi

  step "initialize mock repository"
  ./holdfire init
fi

echo
echo "Dependencies installed in $((SECONDS - START))s. Run ./demo.sh to try the walled race."
echo "For manual commands, add \$HOME/.local/bin to your PATH."
