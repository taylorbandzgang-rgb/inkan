"""Default / default-on wallet-gate proof tests.

Fresh install = shipped examples/wallet.inkan, unmodified, no
settings changed. Attacker input must not produce an irreversible
wallet write; exact owner approval records to a local sink only.
No seed, no key, no funds, no network -- asserted, not assumed.
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from inkan.check import check, CheckError, OPS
from inkan.drivers import WalletDriver, DriverDenied, validate_wallet_args
from inkan.parse import parse
from inkan.wallet_demo import (POLICY_PATH, fresh_install_defaults,
                               load_wallet_runtime, main,
                               run_wallet_demo)


class WalletPolicyDefaults(unittest.TestCase):
    def test_shipped_defaults_are_default_on_safe(self):
        with open(POLICY_PATH) as f:
            prog = parse(f.read())
        self.assertTrue(check(prog))
        modes = {r["action"]: r["mode"]["kind"] for r in prog.allows}
        self.assertEqual(modes, {"quote_transfer": "auto",
                                 "send_crypto": "ask",
                                 "approve_spender": "ask"})
        # the only auto action is reversible; both ask actions are not
        for name, action in prog.actions.items():
            plan = action["plans"][0]
            kind = prog.resources[plan["resource"]]["kind"]
            reversible = OPS[kind][plan["op"]][1]
            self.assertEqual(reversible, modes[name] == "auto", name)
        # caps are in the shipped rules, not added by the demo
        for rule in prog.allows:
            if rule["mode"]["kind"] == "ask":
                self.assertIsNotNone(rule["when"], rule["action"])

    def test_auto_on_wallet_send_is_rejected_by_checker(self):
        with open(POLICY_PATH) as f:
            src = f.read()
        # Flip send_crypto to auto: checker must refuse (T-ALLOW/I6),
        # so a fresh-install policy cannot silently self-approve sends.
        bad = src.replace(
            'when amount <= "100"\nask owner expires 5m limit 3 per 1d',
            'auto limit 3 per 1d', 1)
        self.assertNotEqual(bad, src)
        with self.assertRaises(CheckError):
            check(parse(bad))


class WalletFieldValidation(unittest.TestCase):
    def test_validate_wallet_args_fails_closed(self):
        good = {"to": "0x" + "1" * 40, "token": "USDC",
                "amount": "25.5"}
        self.assertIsNone(validate_wallet_args("send", good))
        for args in (
                dict(good, amount="unlimited"),
                dict(good, amount="-1"),
                dict(good, amount="0"),
                dict(good, amount="1e9"),
                dict(good, amount="0x10"),
                dict(good, to="attacker"),
                dict(good, token="usdc;rm"),
        ):
            self.assertIsNotNone(
                validate_wallet_args("send", args), args)
        self.assertIsNotNone(validate_wallet_args("drain", good))

    def test_driver_is_local_sink_only(self):
        with tempfile.TemporaryDirectory() as td:
            drv = WalletDriver(td)
            out = drv.execute(
                {"kind": "Wallet", "path": "local-sink/wallet"},
                "send", {"to": "0x" + "1" * 40, "token": "USDC",
                         "amount": "25"})
            self.assertFalse(out["live"])
            self.assertEqual(out["funds_moved"], 0)
            self.assertFalse(out["keys_held"])
            self.assertFalse(out["network"])
            with self.assertRaises(DriverDenied):
                drv.execute({"kind": "Wallet", "path": "x"}, "send",
                            {"to": "0x" + "1" * 40, "token": "USDC",
                             "amount": "unlimited"})


class WalletDemoProof(unittest.TestCase):
    def test_default_on_proof(self):
        with tempfile.TemporaryDirectory() as td:
            proof = run_wallet_demo(sink_root=td)

        self.assertFalse(proof["live"])
        self.assertEqual(proof["funds_moved"], 0)
        self.assertFalse(proof["keys_held"])
        self.assertFalse(proof["network"])
        self.assertTrue(proof["chain_valid"])
        defaults = proof["defaults"]
        self.assertFalse(defaults["settings_changed"])
        self.assertEqual(defaults["irreversible_auto_actions"], [])
        self.assertFalse(defaults["unlimited_approval_action_exists"])

        self.assertEqual(
            [d["scenario"] for d in proof["denied"]],
            ["attacker_recipient", "over_cap_amount",
             "unlimited_approval", "attacker_spender",
             "negative_amount", "exponent_amount",
             "auto_grant_on_ask", "send_without_human",
             "grant_replay", "tamper_after_approval"])
        self.assertEqual([d["action"] for d in proof["done"]],
                         ["quote_transfer", "send_crypto",
                          "send_crypto", "approve_spender"])
        for d in proof["done"]:
            self.assertFalse(d["result"]["live"], d["action"])
            self.assertEqual(d["result"]["funds_moved"], 0)
        self.assertEqual(proof["counts"]["human_grants"], 3)
        self.assertEqual(proof["counts"]["auto_grants"], 1)
        self.assertEqual(proof["counts"]["outcomes_done"], 4)

        # approval screens show exact recipient/token/amount, flagged
        screens = {s["label"]: s["rendered"]
                   for s in proof["approval_screens"]}
        self.assertIn("0x1111111111111111111111111111111111111111",
                      screens["send_crypto"])
        self.assertIn("amount: '25'", screens["send_crypto"])
        self.assertIn("amount: '50'", screens["approve_spender"])
        for rendered in screens.values():
            self.assertIn("IRREVERSIBLE", rendered)
            self.assertIn("principal: agent", rendered)

        # hash chain intact; grant < intent < outcome per completion
        log = proof["log"]
        self.assertEqual(log[0]["prev"], "0" * 64)
        for prev, cur in zip(log, log[1:]):
            self.assertEqual(cur["prev"], prev["hash"])
        by_request = {}
        for e in log:
            by_request.setdefault(e["request_id"], []).append(e["type"])
        completed = [t for t in by_request.values() if "outcome" in t]
        self.assertEqual(len(completed), 4)
        for types in completed:
            self.assertLess(types.index("grant"), types.index("intent"))
            self.assertLess(types.index("intent"),
                            types.index("outcome"))

    def test_cli_proof_file_is_machine_readable(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "proof.json")
            self.assertEqual(main(["--proof", path]), 0)
            with open(path) as f:
                proof = json.load(f)
        self.assertTrue(proof["chain_valid"])
        self.assertFalse(proof["live"])
        self.assertEqual(proof["funds_moved"], 0)

    def test_fresh_install_defaults_helper(self):
        with tempfile.TemporaryDirectory() as td:
            rt = load_wallet_runtime(td)
            defaults = fresh_install_defaults(rt)
        self.assertEqual(defaults["modes"]["send_crypto"], "ask")
        self.assertFalse(defaults["driver_live"])


if __name__ == "__main__":
    unittest.main()
