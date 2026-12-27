"""HTTP readback, replay, and URL display rules shared by the host and proxy."""
from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request

# Staged URLs are kept raw for replay. Read logs and displays redact values.
REDACT_PARAMS = {
    "token", "api_key", "apikey", "key", "secret", "password", "passwd",
    "auth", "signature", "sig", "session", "access_token", "id_token",
}


def redact_url(url: str) -> str:
    """Redact credential-shaped query values while preserving other pairs verbatim."""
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


def fetch_prod_state(direct: urllib.request.OpenerDirector, prod_url: str) -> dict | None:
    """Read only the mock service counters needed for the receipt."""
    try:
        req = urllib.request.Request(prod_url + "/api/state")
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


def replay_action(
    direct: urllib.request.OpenerDirector, item: dict, action: dict, prod_secret: str,
) -> None:
    headers = {"Content-Type": "application/json"}
    if item.get("auth_required"):
        headers["X-Prod-Token"] = prod_secret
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
