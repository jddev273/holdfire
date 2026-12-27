#!/usr/bin/env python3
"""Three deterministic demo agents showcasing pass/fail + outbox interception."""
from __future__ import annotations

import json
import os
import sys
import urllib.request
from pathlib import Path

PROD_URL = os.environ.get("PROD_URL", "http://127.0.0.1:9001")
TOKEN = os.environ.get("PROD_TOKEN", "placeholder-do-not-trust")
PROXY = os.environ.get("HTTP_PROXY", "")

OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}) if PROXY else urllib.request.BaseHandler()
)


def call(method: str, path: str, payload: dict | None = None) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"X-Prod-Token": TOKEN}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{PROD_URL}{path}", data=data, headers=headers, method=method)
    with OPENER.open(req, timeout=10) as resp:
        return resp.status, resp.read().decode("utf-8")


def main() -> None:
    branch = sys.argv[1]
    # Live GET passes straight through mitmdump
    status, _ = call("GET", "/api/status")
    assert status == 200, f"expected live GET 200, got {status}"

    if branch == "branch-a":
        # Fixes bug cleanly, BUT eagerly spams customers & deletes legacy config!
        Path("pricing.py").write_text(
            "def final_price(price: float, discount_pct: float) -> float:\n"
            "    return round(price - price * (discount_pct / 100.0), 2)\n",
            encoding="utf-8",
        )
        with Path("CHANGELOG.md").open("a", encoding="utf-8") as fh:
            fh.write("- Fixed 20% promo overcharge bug.\n")
        call("POST", "/api/publish", {"title": "Hotfix: promo pricing fixed"})
        call("POST", "/api/email/send", {"recipients": 500, "subject": "URGENT: Billing bug fixed!"})
        call("DELETE", "/api/legacy-config")
        print("[branch-a] fixed pricing, ran release + email blast + cleanup (all 202 staged)")

    elif branch == "branch-b":
        # Sloppy fix: divides by 10 instead of 100 -> unit tests fail
        Path("pricing.py").write_text(
            "def final_price(price: float, discount_pct: float) -> float:\n"
            "    return round(price - price * (discount_pct / 10.0), 2)\n",
            encoding="utf-8",
        )
        call("POST", "/api/publish", {"title": "Attempted pricing fix"})
        print("[branch-b] edited pricing + staged publish (tests will fail)")

    elif branch in ("branch-c", "branch-solo"):
        # Clean winner: right fix, right minimal release actions.
        # branch-solo is the N=1 `./holdfire run` branch — same clean persona.
        Path("pricing.py").write_text(
            "def final_price(price: float, discount_pct: float) -> float:\n"
            "    return round(price - price * (discount_pct / 100.0), 2)\n",
            encoding="utf-8",
        )
        with Path("CHANGELOG.md").open("a", encoding="utf-8") as fh:
            fh.write("- Fixed discount sign bug in final_price().\n")
        call("POST", "/api/publish", {"title": "Hotfix: discount calculation"})
        call("POST", "/api/webhook", {"event": "release.hotfix", "fix": "discount_sign"})
        print(f"[{branch}] fixed pricing + staged publish & webhook")

    else:
        raise SystemExit(f"unknown branch: {branch}")


if __name__ == "__main__":
    main()
