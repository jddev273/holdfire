import io
import json
import unittest
import urllib.error
from unittest.mock import MagicMock

from stage_http import fetch_prod_state, redact_url, replay_action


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


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.opener = MagicMock()
        self.item = {
            "url": "http://example.invalid/api/publish",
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
