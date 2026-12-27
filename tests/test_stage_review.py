import unittest

from stage_review import render_html


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.prod_url = "http://127.0.0.1:9001"
        self.results = [{
            "branch": "branch-c",
            "elapsed_s": 1.0,
            "tests_pass": True,
            "has_destructive": False,
            "diff": "literal <example>",
            "outbox": [{"risk": "SAFE", "method": "POST", "path": "/publish?token=fixture-secret", "body": ""}],
        }]

    def test_pending_review_escapes_text_and_offers_approval(self):
        page = render_html(self.results, {"status": "awaiting_approval"}, self.prod_url)
        self.assertIn("./holdfire commit branch-c", page)
        self.assertIn("literal &lt;example&gt;", page)
        self.assertIn("/publish?token=&lt;REDACTED&gt;", page)
        self.assertNotIn("fixture-secret", page)
        self.assertNotIn("posts=0", page)

    def test_receipt_reports_observed_state_and_removes_commit_command(self):
        receipt = {
            "status": "partial",
            "branch": "branch-c",
            "before": {"posts": 1, "emails": 0, "webhooks": 0, "config_deleted": False},
            "after": None,
            "actions": [{"method": "POST", "path": "/publish", "outcome": "delivery_unknown"}],
        }
        page = render_html(self.results, receipt, self.prod_url)
        self.assertIn("posts=1 emails=0 webhooks=0", page)
        self.assertIn("Unavailable (GET /api/state failed)", page)
        self.assertIn("delivery unknown", page)
        self.assertNotIn("./holdfire commit branch-c", page)

    def test_skipped_tests_and_external_receipt_omit_mock_state(self):
        skipped = [{**self.results[0], "tests_pass": None}]
        receipt = {
            "status": "clean",
            "branch": "branch-solo",
            "actions": [{"method": "POST", "path": "/v1/issues", "outcome": "confirmed", "http_status": 201}],
        }
        page = render_html(skipped, receipt, self.prod_url)
        self.assertIn("TESTS SKIPPED", page)
        self.assertNotIn("Mock service before replay", page)
        self.assertIn("confirmed (HTTP 201)", page)
        self.assertIn("repeat(auto-fit,minmax(360px,1fr))", page)
