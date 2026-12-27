"""Rejection-fix tests: autogen, drivers, separate process, crypto,
conformance, approval-only-irreversible. Model unchanged."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from inkan import crypto
from inkan.autogen import classify, policy_from_tools, policy_from_json
from inkan.check import check
from inkan.cli import DEMO_POLICY, make_runtime
from inkan.conformance import run_conformance
from inkan.driver_proc import SeparateDriver
from inkan.parse import parse
from inkan.runtime import Denied

TOOLS = [
    {"name": "send-email", "description": "Send an email",
     "inputSchema": {"properties": {
         "to": {"enum": ["ops@example.com", "cfo@example.com"]},
         "subject": {"type": "string", "maxLength": 200},
         "body": {"type": "string"}}}},
    {"name": "github_create_issue", "inputSchema": {"properties": {
        "title": {"type": "string"}, "body": {"type": "string"}}}},
    {"name": "create-note", "inputSchema": {"properties": {
        "text": {"type": "string"}}}},
    {"name": "delete-file", "inputSchema": {"properties": {
        "path": {"type": "string"}}}},
    {"name": "list-files", "inputSchema": {"properties": {}}},
    {"name": "mystery_write", "inputSchema": {"properties": {
        "x": {"type": "string"}}}},
]


class Autogen(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(classify(TOOLS[0])[:3], ("Email", "send", False))
        self.assertEqual(classify(TOOLS[1])[:3],
                         ("GitHub", "create_issue", False))
        self.assertTrue(classify(TOOLS[2])[2])          # reversible
        self.assertFalse(classify(TOOLS[3])[2])         # delete: ask
        self.assertEqual(classify(TOOLS[4])[0], "skip")  # read
        self.assertFalse(classify(TOOLS[5])[2])         # unknown: ask

    def test_generated_policy_checks_and_modes(self):
        with tempfile.TemporaryDirectory() as td:
            src = policy_from_tools(TOOLS, sink=td, repo="o/r")
            prog = parse(src)
            self.assertTrue(check(prog))
            modes = {r["action"]: r["mode"]["kind"] for r in prog.allows}
            self.assertEqual(modes["send_email"], "ask")
            self.assertEqual(modes["github_create_issue"], "ask")
            self.assertEqual(modes["create_note"], "auto")
            self.assertEqual(modes["delete_file"], "ask")
            self.assertEqual(modes["mystery_write"], "ask")
            self.assertNotIn("list_files", prog.actions)

    def test_autogen_from_json_and_runtime_sinks(self):
        with tempfile.TemporaryDirectory() as td:
            src = policy_from_json(json.dumps({"tools": TOOLS}),
                                   sink=td, repo="o/r")
            prog = parse(src)
            a_seed, a_pk = crypto.keypair(b"A" * 32)
            l_seed, l_pk = crypto.keypair(b"L" * 32)
            from inkan.runtime import Inkan
            rt = Inkan(prog, approver_seed=a_seed, approver_pk=a_pk,
                       log_seed=l_seed, log_pk=l_pk, sink_root=td)
            # irreversible email: human grant, local sink only
            rid = rt.prepare("assistant", "send_email",
                             {"to": "ops@example.com", "subject": "s",
                              "body": "b"})
            out = rt.commit(rid, rt.approve(rid))
            self.assertEqual(out["driver"], "email-local-sink")
            self.assertFalse(out["live"])
            self.assertTrue(os.path.exists(out["sink_path"]))
            # poisoned recipient outside enum denied
            with self.assertRaises(Denied):
                rt.prepare("assistant", "send_email",
                           {"to": "evil@example.com", "subject": "s",
                            "body": "b"})
            # reversible note: auto, no human
            rid = rt.prepare("assistant", "create_note", {"text": "hi"})
            out = rt.commit(rid, rt.auto_grant(rid))
            self.assertEqual(out["driver"], "local-record-sink")
            # github issue: ask, local sink
            rid = rt.prepare("assistant", "github_create_issue",
                             {"title": "t", "body": "b"})
            with self.assertRaises(Denied):  # auto grant refused
                rt.auto_grant(rid)
            out = rt.commit(rid, rt.approve(rid))
            self.assertEqual(out["driver"], "github-local-sink")
            self.assertEqual(out["repo"], "o/r")


class SeparateProcess(unittest.TestCase):
    def test_driver_child_boundary(self):
        with tempfile.TemporaryDirectory() as td:
            reports = os.path.join(td, "reports")
            scratch = os.path.join(td, "scratch")
            os.makedirs(os.path.join(reports, "weekly"))
            os.makedirs(scratch)
            with open(os.path.join(reports, "weekly", "q1.txt"), "w") as f:
                f.write("Q1")
            rt = make_runtime(reports, scratch)
            policy = os.path.join(td, "policy.inkan")
            with open(policy, "w") as f:
                f.write(DEMO_POLICY.format(reports=reports,
                                           scratch=scratch))
            with SeparateDriver(policy, rt.approver_pk,
                                sink_root=scratch) as drv:
                self.assertNotEqual(drv.pid, os.getpid())
                self.assertEqual(drv.info["policy_hash"], rt.policy_hash)
                # ask action: parent approves, child executes
                rid = rt.prepare("assistant", "send_report",
                                 {"to": "ops@example.com",
                                  "file": "weekly/q1.txt"})
                prep, grant = dict(rt.pending[rid]), rt.approve(rid)
                out = drv.commit(prep, grant)
                self.assertEqual(out["to"], "ops@example.com")
                with self.assertRaises(Denied):      # replay in child
                    drv.commit(prep, grant)
                # tampered args cannot match grant hash in child
                rid = rt.prepare("assistant", "save_note",
                                 {"name": "a.txt", "text": "hi"})
                prep, grant = dict(rt.pending[rid]), rt.auto_grant(rid)
                prep["args"] = {"name": "a.txt", "text": "evil"}
                with self.assertRaises(Denied):
                    drv.commit(prep, grant)
                self.assertTrue(drv.log()["chain_valid"])


class CryptoAndConformance(unittest.TestCase):
    def test_backend_roundtrip(self):
        seed, pk = crypto.keypair(b"K" * 32)
        sig = crypto.sign(seed, b"exact action")
        self.assertTrue(crypto.verify(pk, b"exact action", sig))
        self.assertFalse(crypto.verify(pk, b"other action", sig))
        self.assertIn(crypto.backend_name(),
                      ("cryptography", "pynacl", "pure-python-prototype"))

    def test_conformance_all_pass(self):
        results = run_conformance()
        failures = [(n, d) for n, ok, d in results if not ok]
        self.assertEqual(failures, [])
        self.assertGreaterEqual(len(results), 9)


if __name__ == "__main__":
    unittest.main()
