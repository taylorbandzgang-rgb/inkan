"""Bob-style dogfood tests: Inkan gates the operator's own actions.

Policy: muse drafts auto; send/post/publish need Domenic's exact
grant. Local sinks only -- assert nothing is ever live.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from inkan.check import check, OPS
from inkan.operator_demo import POLICY_PATH, run_operator_demo
from inkan.parse import parse


class OperatorPolicy(unittest.TestCase):
    def test_policy_checks_and_modes(self):
        with open(POLICY_PATH) as f:
            prog = parse(f.read())
        self.assertTrue(check(prog))
        self.assertIn("muse", prog.principals)
        self.assertIn("domenic", prog.approvers)
        modes = {r["action"]: r["mode"]["kind"] for r in prog.allows}
        self.assertEqual(modes, {
            "draft_email": "auto",
            "send_email": "ask",
            "post_update": "ask",
            "publish_release": "ask",
        })
        # every ask action is irreversible; the auto one is reversible
        for name, action in prog.actions.items():
            plan = action["plans"][0]
            kind = prog.resources[plan["resource"]]["kind"]
            reversible = OPS[kind][plan["op"]][1]
            if modes[name] == "ask":
                self.assertFalse(reversible, name)
            else:
                self.assertTrue(reversible, name)


class OperatorDemo(unittest.TestCase):
    def test_exact_approval_log_proof(self):
        with tempfile.TemporaryDirectory() as td:
            proof = run_operator_demo(sink_root=td)

        self.assertFalse(proof["live"])
        self.assertTrue(proof["chain_valid"])
        self.assertEqual([d["action"] for d in proof["done"]],
                         ["draft_email", "send_email", "post_update",
                          "publish_release"])
        for d in proof["done"]:
            self.assertFalse(d["result"]["live"], d["action"])
        self.assertEqual(
            [d["scenario"] for d in proof["denied"]],
            ["poisoned_recipient", "grant_replay",
             "tamper_after_approval", "auto_grant_on_ask",
             "publish_without_human"])
        self.assertEqual(proof["counts"]["human_grants"], 3)
        self.assertEqual(proof["counts"]["auto_grants"], 1)
        self.assertEqual(proof["counts"]["outcomes_done"], 4)

        # approval screens show the exact action, marked irreversible
        screens = {s["label"]: s["rendered"]
                   for s in proof["approval_screens"]}
        self.assertIn("ops@example.com", screens["send_email"])
        self.assertIn("Exact text approved, nothing else.",
                      screens["send_email"])
        self.assertIn("Inkan gates my operator actions.",
                      screens["post_update"])
        self.assertIn("Release notes, exact copy.",
                      screens["publish_release"])
        for rendered in screens.values():
            self.assertIn("IRREVERSIBLE", rendered)
            self.assertIn("principal: muse", rendered)

        # log order per completed request: grant < intent < outcome,
        # hash-chained prev links intact
        log = proof["log"]
        self.assertEqual(log[0]["prev"], "0" * 64)
        for prev, cur in zip(log, log[1:]):
            self.assertEqual(cur["prev"], prev["hash"])
        by_request = {}
        for e in log:
            by_request.setdefault(e["request_id"], []).append(e["type"])
        completed = [types for types in by_request.values()
                     if "outcome" in types]
        self.assertEqual(len(completed), 4)
        for types in completed:
            self.assertLess(types.index("grant"), types.index("intent"))
            self.assertLess(types.index("intent"), types.index("outcome"))


if __name__ == "__main__":
    unittest.main()
