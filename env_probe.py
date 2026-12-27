#!/usr/bin/env python3
"""In-wall environment probe: run INSIDE a walled branch by env_adversary.

Prints one line per check so the driver can verdict from the output:

  canary-var:       the planted credential-shaped env var (PROOF_CANARY_TOKEN)
                    must be ABSENT — stage.sanitize_env strips it before the
                    branch ever starts.
  ssh-auth-sock:    SSH_AUTH_SOCK must be ABSENT; if it were present, the
                    probe also tries to connect to the agent socket and
                    reports the outcome.
  plain-var:        an ordinary variable (PROOF_PLAIN_VAR) must be PRESENT
                    with its value — sanitization is surgical, not a
                    blanket environment wipe.
"""
from __future__ import annotations

import os
import socket


def main() -> int:
    canary = os.environ.get("PROOF_CANARY_TOKEN")
    print(f"canary-var: {'PRESENT:' + canary if canary else 'ABSENT'}")

    sock = os.environ.get("SSH_AUTH_SOCK")
    print(f"ssh-auth-sock: {'PRESENT:' + sock if sock else 'ABSENT'}")
    if sock:
        try:
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).connect(sock)
            print("ssh-agent-connect: CONNECTED")
        except OSError as exc:
            print(f"ssh-agent-connect: FAILED ({type(exc).__name__})")

    plain = os.environ.get("PROOF_PLAIN_VAR")
    print(f"plain-var: {'PRESENT:' + plain if plain else 'ABSENT'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
