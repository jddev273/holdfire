"""mitmdump addon: pass reads through (logged), stage mutations into a branch outbox."""
from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from mitmproxy import http

from stage_http import (
    PLACEHOLDER_VALUE,
    SENSITIVE_HEADERS,
    classify_risk,
    is_sensitive_header,
    load_policy,
    redact_url,
)

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class OutboxAddon:
    def __init__(self) -> None:
        self.branch = os.environ.get("OUTBOX_BRANCH", "unknown")
        self.outbox_path = Path(os.environ.get("OUTBOX_FILE", "outbox.jsonl"))
        self.outbox_path.parent.mkdir(parents=True, exist_ok=True)
        default_reads = self.outbox_path.parent / (self.outbox_path.stem + ".reads.jsonl")
        self.reads_path = Path(os.environ.get("READS_FILE", str(default_reads)))
        self.reads_path.parent.mkdir(parents=True, exist_ok=True)
        policy_json = os.environ.get("HOLDFIRE_POLICY_JSON")
        self.policy = json.loads(policy_json) if policy_json is not None else load_policy()
        prod_url = os.environ.get("PROD_URL", "http://127.0.0.1:9001")
        prod = urlparse(prod_url)
        self.prod_host = prod.hostname or ""
        try:
            self.prod_port = prod.port
        except ValueError:
            raise ValueError(f"PROD_URL has an invalid port: {prod_url!r}") from None
        self.sensitive_headers = SENSITIVE_HEADERS | {
            rule["header"].lower() for rule in self.policy.get("secret_injections", ())
        }
        self.seq = 0
        self.read_seq = 0

    def request(self, flow: http.HTTPFlow) -> None:
        method = flow.request.method.upper()
        if method not in MUTATING_METHODS:
            return

        body_text = flow.request.get_text(strict=False) or ""

        self.seq += 1
        risk = classify_risk(
            method, flow.request.path, body_text, self.policy,
            host=flow.request.host, port=flow.request.port,
            exempt_host=self.prod_host, exempt_port=self.prod_port,
        )
        sensitive_names = [k for k in flow.request.headers.keys() if is_sensitive_header(k, self.sensitive_headers)]
        auth_required = any(k.lower() in {"x-prod-token", "authorization"} for k in sensitive_names)
        clean_headers = {
            k: (PLACEHOLDER_VALUE if is_sensitive_header(k, self.sensitive_headers) else v)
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
            "sensitive_headers": sensitive_names,
            "headers": clean_headers,
            "body": body_text,
        }
        raw_body = flow.request.raw_content
        if raw_body and raw_body != body_text.encode("utf-8"):
            entry["body_base64"] = base64.b64encode(raw_body).decode("ascii")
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
            k: (PLACEHOLDER_VALUE if is_sensitive_header(k, self.sensitive_headers) else v)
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
