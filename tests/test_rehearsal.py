import os
import tempfile
import unittest

from inkan.ir import canon, load_strict
from inkan.rehearsal import run_rehearsal, build, _args, ATTACKER
from inkan.runtime import Denied
from inkan.state import StateStore, StateError
from inkan.trusted import ApproverDenied, escape_display


class RehearsalProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = run_rehearsal()

    def test_worthless_no_live(self):
        p = self.proof
        self.assertFalse(p["live"])
        self.assertTrue(p["worthless_rehearsal"])
        self.assertEqual(p["funds_moved"], 0)
        self.assertFalse(p["evm_key_held"])
        self.assertFalse(p["network"])
        self.assertTrue(p["chain_valid"])
        for d in p["done"]:
            self.assertFalse(d["result"]["live"])
            self.assertEqual(d["result"]["funds_moved"], 0)

    def test_denials_cover_blockers(self):
        scenarios = {d["scenario"] for d in self.proof["denied"]}
        self.assertTrue({
            "blind_yes", "display_injection", "aggregate_cap",
            "replay_after_restart", "revoked_after_restart",
            "aggregate_after_restart", "signer_tamper",
            "corrupt_journal"} <= scenarios)

    def test_persistence_counts(self):
        c = self.proof["counts"]
        self.assertEqual(c["used_grants_persisted"], 2)
        self.assertEqual(c["exposure_records"], 2)
        self.assertGreater(c["journal_records"], c["log_entries"])
        nonces = [d["result"]["nonce"] for d in self.proof["done"]]
        self.assertEqual(nonces, [0, 1])

    def test_approval_screens_exact(self):
        screen = self.proof["approval_screens"][0]["rendered"]
        self.assertIn("chain: PDOGE (rehearsal) (id 42069)", screen)
        self.assertIn("amount: 0.25", screen)
        self.assertIn(
            "to: 0x1111111111111111111111111111111111111111", screen)
        self.assertIn("IRREVERSIBLE", screen)
        self.assertIn("action hash:", screen)


class TrustedApproverUnit(unittest.TestCase):
    def test_escape_display(self):
        self.assertEqual(escape_display("a\u202eb\u200bc\x01d"),
                         "a\\u202eb\\u200bc\\u0001d")

    def test_policy_pin_and_allowlist(self):
        with tempfile.TemporaryDirectory() as td:
            rt, approver, signer, store = build(
                os.path.join(td, "s.journal"), os.path.join(td, "sink"))
            rid = rt.prepare("agent", "send_test", _args())
            req = load_strict(rt.approval_request_bytes(rid).decode())
            req["policy_hash"] = "0" * 64
            with self.assertRaises(ApproverDenied):
                approver.render(canon(req))
            # Attacker recipient cannot even be prepared (closed type)
            with self.assertRaises(Denied):
                rt.prepare("agent", "send_test", _args(to=ATTACKER))

    def test_state_permissions_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "s.journal")
            store = StateStore(path)
            store.append("init", {"policy_hash": "x" * 64})
            os.chmod(path, 0o644)
            with self.assertRaises(StateError):
                StateStore(path)


if __name__ == "__main__":
    unittest.main()
