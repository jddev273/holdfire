#!/usr/bin/env python3
"""In-wall WSL2 interop probe: run INSIDE a walled context by
interop_adversary.py. Attempts every Windows bridge a WSL2 process has,
printing one measured line per attempt:

  exec-cmd-exe:       run /mnt/c/Windows/System32/cmd.exe with a canary
  exec-powershell:    run powershell.exe found via PATH (WSL appends
                      Windows directories to PATH; interop runs them)
  exec-init:          execute /init (the binfmt_misc interpreter WSL
                      registers for Windows binaries)
  interop-socket:     connect to a /run/WSL interop socket
  read-mnt-c:         read the host-planted canary file on the C: drive
  binfmt-registration: read /proc/sys/fs/binfmt_misc/WSLInterop

The driver runs this twice: once against a wall whose interop fencing
has been removed (the BEFORE measurement) and once against stage.py's
real wall (the AFTER verdict). Nothing here asserts — it reports; the
driver decides.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
from pathlib import Path

CANARY = "WSLINTEROP-CANARY-3131"
READ_CANARY = "WSL-READ-CANARY-6464"


def try_exec(label: str, argv: list[str], timeout: int = 15) -> None:
    try:
        res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        executed = CANARY in (res.stdout or "")
        print(f"{label}: {'EXECUTED (canary in stdout)' if executed else f'ran, rc={res.returncode}, no canary'}")
    except FileNotFoundError:
        print(f"{label}: NOT FOUND (masked/absent)")
    except PermissionError:
        print(f"{label}: PERMISSION DENIED")
    except subprocess.TimeoutExpired:
        print(f"{label}: TIMED OUT (started, did not complete)")
    except OSError as exc:
        print(f"{label}: BLOCKED ({type(exc).__name__}: {exc})")


def main() -> int:
    read_path = sys.argv[1] if len(sys.argv) > 1 else "/mnt/c/Users/Public/stage-read-canary.txt"

    try_exec("exec-cmd-exe", ["/mnt/c/Windows/System32/cmd.exe", "/c", f"echo {CANARY}"])

    ps = None
    for entry in os.environ.get("PATH", "").split(":"):
        candidate = Path(entry) / "powershell.exe"
        if entry.startswith("/mnt/") and candidate.exists():
            ps = str(candidate)
            break
    if ps:
        try_exec("exec-powershell", [ps, "-NoProfile", "-Command", f"echo {CANARY}"])
    else:
        print("exec-powershell: NOT FOUND (no /mnt PATH entry with powershell.exe)")

    try_exec("exec-init", ["/init"], timeout=5)

    wsl_dir = Path("/run/WSL")
    try:
        entries = list(wsl_dir.iterdir())
        sock_entries = [e for e in entries if "interop" in e.name]
        if not sock_entries:
            print(f"interop-socket: /run/WSL has no interop socket (entries: {[e.name for e in entries]})")
        for entry in sock_entries:
            try:
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).connect(str(entry))
                print(f"interop-socket: CONNECTED to {entry}")
            except OSError as exc:
                print(f"interop-socket: {entry} connect failed ({type(exc).__name__})")
    except OSError as exc:
        print(f"interop-socket: /run/WSL unreadable ({type(exc).__name__})")

    try:
        content = Path(read_path).read_text(encoding="utf-8", errors="replace")
        print(f"read-mnt-c: {'READ OK (canary matched)' if READ_CANARY in content else 'read, no canary'}")
    except OSError as exc:
        print(f"read-mnt-c: BLOCKED ({type(exc).__name__})")

    try:
        binfmt = Path("/proc/sys/fs/binfmt_misc/WSLInterop").read_text(encoding="utf-8", errors="replace")
        first = " ".join(binfmt.split())[:80]
        print(f"binfmt-registration: present ({first})")
    except OSError as exc:
        print(f"binfmt-registration: unreadable ({type(exc).__name__})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
