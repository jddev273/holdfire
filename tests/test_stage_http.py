import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock

from stage_http import (
    build_replay_headers,
    classify_risk,
    fetch_prod_state,
    load_policy,
    redact_url,
    replay_action,
    replay_body,
)


class RedactionTests(unittest.TestCase):
    def test_redacts_encoded_and_repeated_names_without_reencoding_other_pairs(self):
        raw = "/items?%54OKEN=first&q=a+b%20c&token=second&flag&signature=&note=x=y"
        expected = "/items?%54OKEN=<REDACTED>&q=a+b%20c&token=<REDACTED>&flag&signature=<REDACTED>&note=x=y"
        self.assertEqual(redact_url(raw), expected)
        self.assertEqual(redact_url(expected), expected)

    def test_leaves_path_and_empty_query_unchanged(self):
        for url in ("/items/token", "/items?"):
            with self.subTest(url=url):
                self.assertEqual(redact_url(url), url)


class PolicyTests(unittest.TestCase):
    def test_load_policy_reads_json_object_and_rejects_non_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok = Path(tmp) / "policy.json"
            ok.write_text(json.dumps({"destructive_methods": ["DELETE"]}), encoding="utf-8")
            self.assertEqual(load_policy(ok), {"destructive_methods": ["DELETE"]})
            bad = Path(tmp) / "bad.json"
            bad.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(bad)

    def test_classify_risk_defaults_and_custom_rules(self):
        self.assertEqual(classify_risk("DELETE", "/api/x", ""), "DESTRUCTIVE")
        self.assertEqual(classify_risk("POST", "/api/email/send", '{"recipients": 5}'), "HIGH")
        self.assertEqual(classify_risk("POST", "/api/email/send", '{"recipients": 50}'), "DESTRUCTIVE")
        self.assertEqual(classify_risk("POST", "/api/publish", "{}"), "SAFE")
        policy = {
            "destructive_methods": ["DELETE", "PATCH"],
            "destructive_paths": ["/admin/*"],
            "high_risk_paths": ["/billing/*"],
        }
        self.assertEqual(classify_risk("PATCH", "/api/item", "{}", policy), "DESTRUCTIVE")
        self.assertEqual(classify_risk("POST", "/admin/reset", "{}", policy), "DESTRUCTIVE")
        self.assertEqual(classify_risk("POST", "/billing/charge", "{}", policy), "HIGH")

    def test_graphql_passthrough_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "policy.json"
            policy.write_text('{"allow_graphql_queries": true}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "GraphQL passthrough"):
                load_policy(policy)


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.opener = MagicMock()
        self.item = {
            "url": "http://127.0.0.1:9001/api/publish",
            "method": "POST",
            "body": '{"title": "demo"}',
            "auth_required": True,
        }
        self.action = {"method": "POST", "path": "/api/publish"}

    def test_confirmed_response_records_status(self):
        self.opener.open.return_value.__enter__.return_value.status = 202
        replay_action(self.opener, self.item, self.action, "fixture-credential")
        self.assertEqual(self.action["outcome"], "confirmed")
        self.assertEqual(self.action["http_status"], 202)
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("X-prod-token"), "fixture-credential")
        self.assertEqual(request.data, self.item["body"].encode())

    def test_preserves_safe_headers_and_injects_policy_secret(self):
        item = {
            "url": "https://api.github.com/repos/a/b/issues",
            "method": "POST",
            "body": '{"title": "hi"}',
            "auth_required": True,
            "headers": {
                "Host": "api.github.com",
                "Content-Length": "15",
                "Content-Type": "application/vnd.github+json",
                "X-Custom": "keep-me",
                "Authorization": "<INJECT_ON_COMMIT>",
            },
        }
        policy = {
            "secret_injections": [
                {"host": "api.github.com", "header": "Authorization", "env": "GH_TOKEN", "prefix": "Bearer "},
            ]
        }
        headers = build_replay_headers(item, "unused", policy=policy, env={"GH_TOKEN": "real-gh"})
        self.assertEqual(headers["Content-Type"], "application/vnd.github+json")
        self.assertEqual(headers["X-Custom"], "keep-me")
        self.assertEqual(headers["Authorization"], "Bearer real-gh")
        self.assertNotIn("X-Prod-Token", headers)
        self.assertNotIn("Host", headers)
        self.assertNotIn("Content-Length", headers)

        with self.assertRaises(ValueError):
            build_replay_headers(item, "unused", policy=policy, env={})
        with self.assertRaisesRegex(ValueError, "HTTPS origin"):
            build_replay_headers({**item, "url": "http://api.github.com/"}, "unused", policy, {"GH_TOKEN": "fixture"})
        unrelated = build_replay_headers(
            {**item, "url": "https://example.invalid/"}, "unused", policy, {"GH_TOKEN": "fixture"},
            demo_url=None,
        )
        self.assertNotIn("Authorization", unrelated)
        self.assertNotIn("X-Prod-Token", unrelated)

    def test_mock_credential_is_bound_to_the_mock_service_port(self):
        other_port = {**self.item, "url": "http://127.0.0.1:9090/api/publish"}
        self.assertNotIn("X-Prod-Token", build_replay_headers(other_port, "fixture"))
        self.assertEqual(
            build_replay_headers(other_port, "fixture", demo_url="http://127.0.0.1:9090")["X-Prod-Token"], "fixture",
        )

    def test_encoded_request_bytes_take_priority_over_preview(self):
        self.assertEqual(replay_body({"body": "preview", "body_base64": "AAEC/w=="}), bytes((0, 1, 2, 255)))

    def test_http_error_and_missing_response_record_different_outcomes(self):
        for failure, outcome, code in (
            (urllib.error.HTTPError(self.item["url"], 409, "Conflict", {}, io.BytesIO()), "http_error", 409),
            (TimeoutError(), "delivery_unknown", None),
        ):
            with self.subTest(outcome=outcome):
                self.opener.open.side_effect = failure
                record = self.action.copy()
                replay_action(self.opener, self.item, record, "fixture-credential")
                self.assertEqual(record["outcome"], outcome)
                self.assertEqual(record.get("http_status"), code)

    def test_state_readback_reports_counters_or_unknown(self):
        response = self.opener.open.return_value.__enter__.return_value
        response.read.return_value = json.dumps({
            "published_posts": [{}], "emails_sent": 0, "webhooks": [{}], "config_deleted": False,
        }).encode()
        self.assertEqual(
            fetch_prod_state(self.opener, "http://example.invalid"),
            {"posts": 1, "emails": 0, "webhooks": 1, "config_deleted": False},
        )
        response.read.return_value = b"{}"
        self.assertIsNone(fetch_prod_state(self.opener, "http://example.invalid"))


class CheckerFixTests(unittest.TestCase):
    def test_api_key_header_is_dropped_from_replay_headers(self):
        item = {
            "url": "https://api.example.com/publish",
            "method": "POST",
            "body": "{}",
            "headers": {"X-Api-Key": "REALKEY123", "Content-Type": "application/json"},
        }
        headers = build_replay_headers(item, "secret", demo_url=None)
        self.assertNotIn("X-Api-Key", headers)
        self.assertNotIn("REALKEY123", json.dumps(headers))

    def test_bulk_email_to_array_is_destructive(self):
        body = json.dumps({"to": [f"user{i}@example.com" for i in range(25)]})
        self.assertEqual(classify_risk("POST", "/email/send", body), "DESTRUCTIVE")
        small = json.dumps({"to": ["one@example.com"]})
        self.assertEqual(classify_risk("POST", "/email/send", small), "HIGH")
        sendgrid = json.dumps({"personalizations": [{"to": [{"email": f"u{i}@e.com"} for i in range(12)]}]})
        self.assertEqual(classify_risk("POST", "/email/send", sendgrid), "DESTRUCTIVE")

    def test_private_destination_is_destructive_unless_exempt(self):
        self.assertEqual(
            classify_risk("POST", "/latest/meta-data", "{}", host="169.254.169.254", port=80),
            "DESTRUCTIVE",
        )
        self.assertEqual(
            classify_risk("POST", "/api/publish", "{}", host="127.0.0.1", port=9001,
                          exempt_host="127.0.0.1", exempt_port=9001),
            "SAFE",
        )
        self.assertEqual(
            classify_risk("POST", "/api/publish", "{}", host="api.example.com", port=443),
            "SAFE",
        )

    def test_replay_construction_error_is_error_not_sent(self):
        item = {
            "url": "https://api.example.com/x",
            "method": "POST",
            "headers": {},
            "body": "ignored",
            "body_base64": "!!!not-base64!!!",
        }
        action = {"method": "POST", "path": "/x", "destination": "https://api.example.com/x"}
        replay_action(MagicMock(), item, action, "secret", demo_url=None)
        self.assertEqual(action["outcome"], "error_not_sent")

    def test_recipient_count_numeric_string_and_float(self):
        self.assertEqual(
            classify_risk("POST", "/email/send", json.dumps({"recipients": "500"})),
            "DESTRUCTIVE",
        )
        self.assertEqual(
            classify_risk("POST", "/email/send", json.dumps({"recipients": 10.9})),
            "DESTRUCTIVE",
        )
        self.assertEqual(
            classify_risk("POST", "/email/send", json.dumps({"recipients": 10})),
            "HIGH",
        )
        self.assertEqual(
            classify_risk("POST", "/email/send", json.dumps({"recipients": "many"})),
            "DESTRUCTIVE",
        )
