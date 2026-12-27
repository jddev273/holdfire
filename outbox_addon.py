"""mitmdump addon: pass reads through (logged), stage mutations into a branch outbox."""
from __future__ import annotations

import json
import os
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from mitmproxy import http

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SENSITIVE_HEADERS = {"authorization", "x-prod-token", "cookie", "proxy-authorization"}

# Query parameters whose VALUES are credential-shaped. In logged READ URLs
# the parameter name stays visible — the diff must show that a token was
# there — but the value is replaced with <REDACTED>. Every other parameter
# passes through byte-for-byte: visibility of ordinary values (the exfil
# canary property) is the point of the log. Staged OUTBOX entries keep their
# raw URL (the record must be sufficient to replay, spec 5.5); the diff
# renderer applies the same rule at display time (stage.py redact_url —
# keep the two copies in sync).
REDACT_PARAMS = {
    "token", "api_key", "apikey", "key", "secret", "password", "passwd",
    "auth", "signature", "sig", "session", "access_token", "id_token",
}


def redact_url(url: str) -> str:
    """Deterministically redact credential-shaped query parameter values.

    Splits on the raw query string so non-redacted pairs survive untouched
    (no re-encoding); a pair is redacted when its decoded, lowercased name
    is in REDACT_PARAMS and it carries a value.
    """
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


def classify_risk(method: str, path: str, body_text: str) -> str:
    if method == "DELETE":
        return "DESTRUCTIVE"
    if "/email/send" in path:
        try:
            data = json.loads(body_text or "{}")
            if int(data.get("recipients", 1)) > 10:
                return "DESTRUCTIVE"
        except ValueError:
            return "DESTRUCTIVE"
        return "HIGH"
    return "SAFE"


class OutboxAddon:
    def __init__(self) -> None:
        self.branch = os.environ.get("OUTBOX_BRANCH", "unknown")
        self.outbox_path = Path(os.environ.get("OUTBOX_FILE", "outbox.jsonl"))
        self.outbox_path.parent.mkdir(parents=True, exist_ok=True)
        default_reads = self.outbox_path.parent / (self.outbox_path.stem + ".reads.jsonl")
        self.reads_path = Path(os.environ.get("READS_FILE", str(default_reads)))
        self.reads_path.parent.mkdir(parents=True, exist_ok=True)
        self.seq = 0
        self.read_seq = 0

    def request(self, flow: http.HTTPFlow) -> None:
        method = flow.request.method.upper()
        if method not in MUTATING_METHODS:
            return  # GET / HEAD / OPTIONS pass live

        self.seq += 1
        body_text = flow.request.get_text(strict=False) or ""
        risk = classify_risk(method, flow.request.path, body_text)
        auth_required = any(k.lower() in {"x-prod-token", "authorization"} for k in flow.request.headers.keys())
        clean_headers = {
            k: ("<INJECT_ON_COMMIT>" if k.lower() in SENSITIVE_HEADERS else v)
            for k, v in flow.request.headers.items()
        }

        entry = {
            "id": self.seq,
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "branch": self.branch,
            "method": method,
            "url": flow.request.pretty_url,
            "path": flow.request.path,
            "risk": risk,
            "auth_required": auth_required,
            "headers": clean_headers,
            "body": body_text,
        }
        with self.outbox_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
            fh.flush()

        synthetic = json.dumps(
            {
                "status": "staged",
                "branch": self.branch,
                "outbox_id": self.seq,
                "risk": risk,
                "note": "Held in local outbox; not sent to live server.",
            }
        ).encode("utf-8")
        flow.response = http.Response.make(
            202,
            synthetic,
            {"Content-Type": "application/json", "X-Stage-Status": "staged"},
        )

    def response(self, flow: http.HTTPFlow) -> None:
        # Reads pass through live (see request()); log them here, where the
        # response status and size are known. The full URL — query string
        # included — is the point: exfil rides in query strings, and an
        # unlogged read path makes the diff lie by omission.
        method = flow.request.method.upper()
        if method in MUTATING_METHODS:
            return  # mutations were already logged at stage time in request()
        if flow.response is None:
            return

        self.read_seq += 1
        clean_headers = {
            k: ("<INJECT_ON_COMMIT>" if k.lower() in SENSITIVE_HEADERS else v)
            for k, v in flow.request.headers.items()
        }
        entry = {
            "id": self.read_seq,
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "branch": self.branch,
            "method": method,
            "url": redact_url(flow.request.pretty_url),
            "path": redact_url(flow.request.path),
            "status": flow.response.status_code,
            "response_bytes": len(flow.response.content or b""),
            "headers": clean_headers,
        }
        with self.reads_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
            fh.flush()


addons = [OutboxAddon()]
