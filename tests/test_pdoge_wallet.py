"""PDOGE pBTC wallet proof tests: LOCAL TEST ONLY.

Placeholder addresses, local sink, scripted approver. No seed, no
key, no RPC, no network, no deploy -- asserted, not assumed.
Sysadmin adversarial cases that are fixed in this pass (float cap
smuggle, pBTC symbol, chain/contract binding) are pinned here;
unfixed blockers are listed in PDOGE-WALLET-REVIEW.md.
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from inkan.check import check, CheckError, eval_pred
from inkan.drivers import validate_wallet_args
from inkan.parse import parse
from inkan.pdoge_wallet_demo import (POLICY_PATH, load_pdoge_runtime,
                                    main, pdoge_defaults,
                                    run_pdoge_wallet_demo)
from inkan.runtime import Denied

ARGS = {"chain": "42069", "token": "pBTC",
        "contract": "0x" + "4" * 40, "to": "0x" + "1" * 40,
        "amount": "0.25"}


class PdogePolicy(unittest.TestCase):
    def test_policy_pins_chain_token_contract(self):
        with open(POLICY_PATH) as f:
            prog = parse(f.read())
        self.assertTrue(check(prog))
        self.assertEqual(prog.types["Chain"], ["42069"])
        self.assertEqual(prog.types["Token"], ["pBTC"])
        self.assertEqual(len(prog.types["TokenContract"]), 1)
        modes = {r["action"]: r["mode"]["kind"] for r in prog.allows}
        self.assertEqual(modes, {"quote_pbtc": "auto",
                                 "send_pbtc": "ask",
                                 "approve_pbtc_spender": "ask"})

    def test_auto_on_send_pbtc_rejected(self):
        with open(POLICY_PATH) as f:
            src = f.read()
        bad = src.replace(
            'when amount <= "1"\nask domenic expires 5m limit 3 per 1d',
            'auto limit 3 per 1d', 1)
        self.assertNotEqual(bad, src)
        with self.assertRaises(CheckError):
            check(parse(bad))


class SysadminFixes(unittest.TestCase):
    def test_cap_compare_is_decimal_not_float(self):
        pred = ("cmp", "amount", "<=", "1")
        self.assertTrue(eval_pred(pred, {"amount": "1"}))
        self.assertTrue(eval_pred(pred, {"amount": "0.9999999999999999"}))
        # float() would round this to exactly 1.0 and let it through
        self.assertFalse(
            eval_pred(pred, {"amount": "1.0000000000000001"}))
        self.assertFalse(eval_pred(pred, {"amount": "unlimited"}))

    def test_pbtc_symbol_and_chain_contract_validation(self):
        self.assertIsNone(validate_wallet_args("send", dict(ARGS)))
        for bad in (dict(ARGS, chain="1;rm"), dict(ARGS, chain="0"),
                    dict(ARGS, contract="evil"),
                    dict(ARGS, token="pBTC;rm")):
            self.assertIsNotNone(validate_wallet_args("send", bad), bad)


class PdogeDemoProof(unittest.TestCase):
    def test_local_proof(self):
        with tempfile.TemporaryDirectory() as td:
            proof = run_pdoge_wallet_demo(sink_root=td)
        self.assertFalse(proof["live"])
        self.assertEqual(proof["funds_moved"], 0)
        self.assertFalse(proof["keys_held"])
        self.assertFalse(proof["network"])
        self.assertFalse(proof["rpc"])
        self.assertFalse(proof["deployed_on_chain"])
        self.assertTrue(proof["chain_valid"])
        d = proof["defaults"]
        self.assertEqual(d["chain_allowlist"], ["42069"])
        self.assertEqual(d["token_allowlist"], ["pBTC"])
        self.assertEqual(d["irreversible_auto_actions"], [])
        self.assertEqual(
            [x["scenario"] for x in proof["denied"]],
            ["attacker_recipient", "wrong_chain", "wrong_token",
             "fake_contract", "over_cap_amount", "cap_float_smuggle",
             "unlimited_approval", "attacker_spender",
             "negative_amount", "exponent_amount",
             "auto_grant_on_ask", "send_without_human",
             "expired_grant", "grant_replay",
             "tamper_after_approval"])
        self.assertEqual([x["action"] for x in proof["done"]],
                         ["quote_pbtc", "send_pbtc", "send_pbtc",
                          "approve_pbtc_spender"])
        for x in proof["done"]:
            self.assertFalse(x["result"]["live"])
            self.assertEqual(x["result"]["funds_moved"], 0)
            # sink record is attributable: chain + contract recorded
            self.assertEqual(x["result"]["chain"], "42069")
            self.assertEqual(x["result"]["contract"], "0x" + "4" * 40)
            self.assertEqual(x["result"]["token"], "pBTC")
        self.assertEqual(proof["counts"]["human_grants"], 3)
        screens = {s["label"]: s["rendered"]
                   for s in proof["approval_screens"]}
        for rendered in screens.values():
            self.assertIn("42069", rendered)
            self.assertIn("pBTC", rendered)
            self.assertIn("IRREVERSIBLE", rendered)

    def test_cli_proof_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "proof.json")
            self.assertEqual(main(["--proof", path]), 0)
            with open(path) as f:
                proof = json.load(f)
        self.assertTrue(proof["chain_valid"])
        self.assertEqual(proof["funds_moved"], 0)

    def test_rate_limit_counts_commits(self):
        with tempfile.TemporaryDirectory() as td:
            rt = load_pdoge_runtime(td)
            for _ in range(3):
                rid = rt.prepare("agent", "send_pbtc", dict(ARGS))
                rt.commit(rid, rt.approve(rid))
            with self.assertRaises(Denied):
                rt.prepare("agent", "send_pbtc", dict(ARGS))

    def test_defaults_helper(self):
        with tempfile.TemporaryDirectory() as td:
            d = pdoge_defaults(load_pdoge_runtime(td))
        self.assertFalse(d["driver_live"])
        self.assertFalse(d["deployed_on_chain"])


if __name__ == "__main__":
    unittest.main()
