"""Complaint-fix tests: denial fix, latency, phone queue, readiness."""
import os
import tempfile
import unittest

from inkan.cli import make_runtime
from inkan.denials import explain, format_denial
from inkan.latency import percentile, summarize
from inkan.mcp import McpServer
from inkan.phone import PhoneApprover
from inkan.runtime import Denied


def make_server(td):
    reports, scratch = os.path.join(td, "reports"), os.path.join(td, "scratch")
    os.makedirs(os.path.join(reports, "weekly"))
    os.makedirs(scratch)
    with open(os.path.join(reports, "weekly", "q1.txt"), "w") as f:
        f.write("Q1 numbers")
    return McpServer(make_runtime(reports, scratch))


def call(srv, name, args):
    r = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": name, "arguments": args}})
    return r["result"]


class TestDenials(unittest.TestCase):
    def test_codes_and_fixes(self):
        cases = {
            "to='attacker@evil.example' not in type Recipient":
                "selector_not_allowed",
            "no allow rule matches (default deny)": "no_allow_rule",
            "rate limit": "rate_limited",
            "path escapes resource: '../x' (I8)": "path_escape",
            "grant replay (I2)": "grant_replay",
            "human rejected the exact action": "human_rejected",
        }
        for msg, code in cases.items():
            d = explain(msg)
            self.assertEqual(d["code"], code, msg)
            self.assertTrue(d["fix"])
            self.assertFalse(d["retryable_same_args"])
        self.assertIn("Fix:", format_denial("rate limit"))

    def test_mcp_denial_structured(self):
        with tempfile.TemporaryDirectory() as td:
            r = call(make_server(td), "send_report",
                     {"to": "attacker@evil.example",
                      "file": "weekly/q1.txt"})
            self.assertTrue(r["isError"])
            self.assertIn("selector_not_allowed", r["content"][0]["text"])
            self.assertIn("Fix:", r["content"][0]["text"])
            self.assertEqual(
                r["structuredContent"]["denial"]["code"],
                "selector_not_allowed")


class TestLatency(unittest.TestCase):
    def test_stats_and_budget(self):
        self.assertEqual(percentile([10, 20, 30], 50), 20)
        rep = summarize([10.0, 12.0, 11.0], budget_ms=50)
        self.assertTrue(rep["within_budget"])
        self.assertIn("crypto_backend", rep)
        self.assertFalse(summarize([100.0], budget_ms=50)["within_budget"])


class TestPhoneQueue(unittest.TestCase):
    def test_card_approve_reject_expire(self):
        with tempfile.TemporaryDirectory() as td:
            srv = make_server(td)
            r = call(srv, "send_report",
                     {"to": "ops@example.com", "file": "weekly/q1.txt"})
            self.assertIn("pending_approval", r["content"][0]["text"])
            phone = PhoneApprover(srv)
            card = phone.cards()[0]
            self.assertTrue(card["irreversible"])
            self.assertIn("ops@example.com", card["exact"])
            self.assertGreater(card["expires_in_s"], 0)
            self.assertIn("IRREVERSIBLE", phone.render_text())
            html = phone.render_html()
            self.assertIn("ops@example.com", html)
            self.assertNotIn("<form", html)  # read-only, no approve POST
            self.assertEqual(phone.approve(card["request_id"])["to"],
                             "ops@example.com")
            self.assertEqual(phone.cards(), [])

            call(srv, "send_report",
                 {"to": "ops@example.com", "file": "weekly/q1.txt"})
            rid = phone.cards()[0]["request_id"]
            # force expiry: created long ago
            srv.pending_approval[rid]["created_at"] -= 10_000
            self.assertTrue(phone.card(rid)["expired"])
            with self.assertRaises(Denied):
                phone.approve(rid)
            self.assertEqual(phone.cards(), [])


class TestDriverReadiness(unittest.TestCase):
    def test_readiness_no_secrets_no_network(self):
        with tempfile.TemporaryDirectory() as td:
            srv = make_server(td)
            ready = srv.rt.driver_readiness()
            self.assertEqual(set(ready), {"Reports", "Scratch", "Mail"})
            for r in ready.values():
                self.assertFalse(r["live"])
                self.assertTrue(r["ready"])
                self.assertTrue(r["live_swap_step"])
                self.assertTrue(r["ops"])


if __name__ == "__main__":
    unittest.main()
