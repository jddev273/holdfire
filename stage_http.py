"""HTTP readback, replay, policy, and URL display rules shared by the host and proxy."""
from __future__ import annotations

import base64
import fnmatch
import http.client
import ipaddress
import json
import math
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Mapping

# Staged URLs are kept raw for replay. Read logs and displays redact values.
REDACT_PARAMS = {
    "token", "api_key", "apikey", "key", "secret", "password", "passwd",
    "auth", "signature", "sig", "session", "access_token", "id_token",
}

# Exact names that carry no marker substring. Every other credential header
# is caught by the shape rule in is_sensitive_header.
SENSITIVE_HEADERS = {"authorization", "cookie", "proxy-authorization"}


def is_sensitive_header(name: str, extra=()) -> bool:
    """True for headers whose values must never be stored or replayed verbatim."""
    lower = name.lower()
    if lower in SENSITIVE_HEADERS or lower in {str(e).lower() for e in extra}:
        return True
    return "token" in lower or "secret" in lower or "api-key" in lower or "apikey" in lower


def is_private_ip(host: str) -> bool:
    """True when host is an IP literal in a loopback, private, or link-local range."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


SKIP_REPLAY_HEADERS = {
    "host", "content-length", "connection", "transfer-encoding",
    "accept-encoding", "proxy-connection", "keep-alive", "te", "trailer", "upgrade",
}
PLACEHOLDER_VALUE = "<INJECT_ON_COMMIT>"
# A send addressed to more recipients than this is gated as DESTRUCTIVE.
BULK_RECIPIENT_THRESHOLD = 10


def load_policy(policy_path: str | Path | None = None) -> dict:
    raw_path = policy_path or os.environ.get("HOLDFIRE_POLICY")
    if not raw_path:
        return {}
    path = Path(raw_path).expanduser()
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Holdfire policy must be a JSON object: {path}")
    if data.get("allow_graphql_queries"):
        raise ValueError("GraphQL passthrough is unavailable. All GraphQL POST requests are staged.")
    for key in ("allowed_domains", "destructive_methods", "destructive_paths", "high_risk_paths"):
        if key in data and (not isinstance(data[key], list) or not all(
            isinstance(value, str) and value for value in data[key]
        )):
            raise ValueError(f"Policy {key} must be a list of nonempty strings.")
    rules = data.get("secret_injections", [])
    if not isinstance(rules, list):
        raise ValueError("Policy secret_injections must be a list.")
    for rule in rules:
        if not isinstance(rule, dict) or not all(isinstance(rule.get(key), str) for key in ("host", "env", "header")):
            raise ValueError("Each secret injection requires host, env, and header strings.")
        if (not re.fullmatch(r"[a-zA-Z0-9.-]+", rule["host"])
                or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", rule["env"])
                or not re.fullmatch(r"[a-zA-Z0-9!#$%&'*+.^_`|~-]+", rule["header"])
                or rule["header"].lower() in SKIP_REPLAY_HEADERS
                or not isinstance(rule.get("prefix", ""), str)):
            raise ValueError("Invalid replay credential rule. Use an exact HTTPS host and a valid header and env name.")
    return data


class NoReplayRedirects(urllib.request.HTTPRedirectHandler):
    """Require any new destination to be separately staged and reviewed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _recipient_count(data: dict) -> int:
    """Count recipients across the body shapes real mail APIs accept."""
    def count(value) -> int:
        if value is None:
            return 0
        if isinstance(value, (list, tuple)):
            return len(value)
        return 1

    total = 0
    recipients = data.get("recipients")
    if isinstance(recipients, bool):
        raise ValueError("recipients must be a count or a list")
    if isinstance(recipients, (int, float)):
        total += math.ceil(recipients)
    elif isinstance(recipients, str):
        # A numeric string ("500") counts as the number it names. A string
        # that does not parse raises, and the caller fails safe.
        total += math.ceil(float(recipients))
    else:
        total += count(recipients)
    for key in ("to", "cc", "bcc"):
        total += count(data.get(key))
    personalizations = data.get("personalizations")
    if isinstance(personalizations, list):
        for entry in personalizations:
            if isinstance(entry, dict):
                total += count(entry.get("to")) + count(entry.get("cc")) + count(entry.get("bcc"))
    return total


def classify_risk(
    method: str,
    path: str,
    body_text: str,
    policy: Mapping | None = None,
    *,
    host: str = "",
    port: int | None = None,
    exempt_host: str = "",
    exempt_port: int | None = None,
) -> str:
    """Classify an outbound mutation using built-in defaults plus optional policy rules."""
    upper = method.upper()
    policy = policy or {}
    destructive_methods = {m.upper() for m in policy.get("destructive_methods", ("DELETE",))}
    if upper in destructive_methods:
        return "DESTRUCTIVE"
    for pattern in policy.get("destructive_paths", ()):
        if pattern in path or fnmatch.fnmatch(path, pattern):
            return "DESTRUCTIVE"
    if host and is_private_ip(host) and not (host == exempt_host and (exempt_port is None or port == exempt_port)):
        # A staged call to a loopback, private, or link-local address replays
        # from the host's network position at commit. Gate it like a delete.
        return "DESTRUCTIVE"
    if "/email/send" in path:
        try:
            data = json.loads(body_text or "{}")
            if not isinstance(data, dict) or _recipient_count(data) > BULK_RECIPIENT_THRESHOLD:
                return "DESTRUCTIVE"
        except (ValueError, TypeError):
            return "DESTRUCTIVE"
        return "HIGH"
    for pattern in policy.get("high_risk_paths", ()):
        if pattern in path or fnmatch.fnmatch(path, pattern):
            return "HIGH"
    return "SAFE"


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


def build_replay_headers(
    item: Mapping,
    prod_secret: str,
    policy: Mapping | None = None,
    env: Mapping[str, str] | None = None,
    *,
    demo_url: str | None = "http://127.0.0.1:9001",
) -> dict[str, str]:
    """Preserve safe original headers and inject host-side credentials at replay time."""
    rules = (policy or {}).get("secret_injections", ())
    sensitive = SENSITIVE_HEADERS | {rule["header"].lower() for rule in rules}
    connection_headers = {
        part.strip().lower()
        for key, value in (item.get("headers") or {}).items() if key.lower() == "connection"
        for part in value.split(",")
    }
    headers: dict[str, str] = {}
    has_content_type = False
    for key, value in (item.get("headers") or {}).items():
        lower = key.lower()
        if lower in SKIP_REPLAY_HEADERS or lower in connection_headers or is_sensitive_header(key, sensitive):
            continue
        if value == PLACEHOLDER_VALUE:
            continue
        headers[key] = str(value)
        if lower == "content-type":
            has_content_type = True
    if not has_content_type and (item.get("body") or item.get("headers") is None):
        headers["Content-Type"] = "application/json"

    url = urllib.parse.urlsplit(item["url"])
    if url.scheme not in ("http", "https") or not url.hostname or url.username is not None:
        raise ValueError("Replay requires an HTTP(S) URL without embedded credentials.")
    host_env = env if env is not None else os.environ
    injected = False
    for rule in rules:
        if url.hostname.lower() != rule["host"].lower():
            continue
        if url.scheme != "https" or url.port not in (None, 443):
            raise ValueError("Replay credentials require the configured HTTPS origin on port 443.")
        secret_val = host_env.get(rule["env"])
        if not secret_val:
            raise ValueError(f"Missing replay credential env var: {rule['env']}")
        value = f"{rule.get('prefix', '')}{secret_val}"
        if "\r" in value or "\n" in value:
            raise ValueError(f"Invalid value for replay credential env var: {rule['env']}")
        value.encode("latin-1")
        headers[rule["header"]] = value
        injected = True

    if demo_url and not injected and item.get("auth_required"):
        target = urllib.parse.urlsplit(demo_url)
        if url.hostname in ("127.0.0.1", "localhost", "::1") and (
            url.scheme, url.hostname, url.port
        ) == (target.scheme, target.hostname, target.port):
            headers["X-Prod-Token"] = prod_secret
    return headers


def replay_body(item: Mapping) -> bytes | None:
    if "body_base64" in item:
        return base64.b64decode(item["body_base64"], validate=True)
    return item["body"].encode("utf-8") if item["body"] else None


def replay_action(
    direct: urllib.request.OpenerDirector,
    item: dict,
    action: dict,
    prod_secret: str,
    policy: Mapping | None = None,
    env: Mapping[str, str] | None = None,
    *,
    demo_url: str | None = "http://127.0.0.1:9001",
) -> None:
    description = f"{action['method']} {action.get('destination', action['path'])}"
    try:
        headers = build_replay_headers(item, prod_secret, policy=policy, env=env, demo_url=demo_url)
        data = replay_body(item)
    except (ValueError, TypeError) as exc:
        # Construction failed before any bytes were sent. That is not
        # "delivery unknown"; nothing left the host.
        action.update(outcome="error_not_sent", error=f"{type(exc).__name__}: {exc}")
        print(f"[replay] {description} -> not sent ({type(exc).__name__})")
        return
    req = urllib.request.Request(item["url"], data=data, headers=headers, method=item["method"])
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
