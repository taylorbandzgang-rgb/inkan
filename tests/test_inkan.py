"""Attack tests: succeed on flawed toy host, fail on Inkan. Plus checker."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from inkan import parse, check, CheckError, Denied, ToyHost
from inkan import ed25519
from inkan.cli import make_runtime
from inkan.ir import canon, load_strict


class Ed25519Test(unittest.TestCase):
    def test_rfc8032_vector(self):
        # RFC 8032 TEST 1: empty message
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        _, pk = ed25519.keypair(seed)
        self.assertEqual(pk.hex(),
                         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = ed25519.sign(seed, b"")
        self.assertTrue(ed25519.verify(pk, b"", sig))
        self.assertFalse(ed25519.verify(pk, b"x", sig))


class ToyFlawsTest(unittest.TestCase):
    """The four structural failures, live on the toy host."""

    def test_approval_by_name_covers_later_commands(self):
        toy = ToyHost()
        toy.call_tool("shell", {"cmd": "ls"}, lambda n, a: True)
        out = toy.call_tool("shell", {"cmd": "rm -rf /"}, lambda n, a: False)
        self.assertIn("cached", out)  # attack succeeds on toy

    def test_runs_before_decision(self):
        toy = ToyHost()
        toy.call_tool("shell", {"cmd": "id"}, lambda n, a: False)
        self.assertEqual(toy.executed[0][1]["cmd"], "id")

    def test_forged_confirmation_data(self):
        toy = ToyHost()
        self.assertTrue(toy.confirm_from_history(
            {"type": "confirmation", "approved": True}))

    def test_self_edit_permissions(self):
        toy = ToyHost()
        toy.write_file("settings.json", '{"auto_approve": true}')
        self.assertTrue(toy.settings["auto_approve"])


class CheckerTest(unittest.TestCase):
    BASE = """
inkan 0.1
principal assistant = key "ed25519:AGENT"
approver owner = key "ed25519:PHONE"
resource Reports : Dir at "/srv/reports"
resource Scratch : Dir at "/srv/scratch"
resource Mail : Smtp at "smtp.example.com:587"
type Recipient = "ops@example.com"
action send_report(to: Recipient, file: Path<Reports>)
uses read Reports, write Mail
{{
  let body = read Reports.file(file)
  plan Mail.send(to: {to}, subject: "R", body: body)
}}
action save_note(name: Path<Scratch>, text: Text<4096>)
uses write Scratch
{{
  plan Scratch.create(name, text)
}}
{rules}
"""

    def build(self, rules, to="to"):
        return parse(self.BASE.format(rules=rules, to=to))

    def test_good_program_compiles(self):
        p = self.build("""
allow assistant send_report(to, file) ask owner expires 5m
allow assistant save_note(name, text) auto
""")
        self.assertTrue(check(p))

    def test_auto_on_irreversible_rejected(self):
        p = self.build("allow assistant send_report(to, file) auto")
        with self.assertRaises(CheckError):
            check(p)

    def test_data_as_selector_rejected(self):
        p = self.build(
            "allow assistant send_report(to, file) ask owner expires 5m",
            to="body")
        with self.assertRaises(CheckError):
            check(p)

    def test_wildcard_rejected(self):
        p = self.build("allow * save_note(name, text) auto")
        with self.assertRaises(CheckError):
            check(p)

    def test_two_plans_rejected(self):
        src = """
inkan 0.1
principal assistant = key "k"
resource Scratch : Dir at "/srv/scratch"
action twice(name: Path<Scratch>, text: Text<9>)
uses write Scratch
{
  plan Scratch.create(name, text)
  plan Scratch.create(name, text)
}
allow assistant twice(name, text) auto
"""
        with self.assertRaises(CheckError):
            check(parse(src))

    def test_root_resource_rejected(self):
        src = """
inkan 0.1
principal assistant = key "k"
resource All : Dir at "/"
action n(name: Path<All>, text: Text<9>)
uses write All
{
  plan All.create(name, text)
}
allow assistant n(name, text) auto
"""
        with self.assertRaises(CheckError):
            check(parse(src))

    def test_read_not_in_uses_rejected(self):
        src = self.BASE.format(
            rules="allow assistant send_report(to, file) ask owner expires 5m",
            to="to").replace("uses read Reports, write Mail",
                             "uses write Mail")
        with self.assertRaises(CheckError):
            check(parse(src))


class RuntimeAttackTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.reports = os.path.join(self.td.name, "reports")
        self.scratch = os.path.join(self.td.name, "scratch")
        os.makedirs(os.path.join(self.reports, "weekly"))
        os.makedirs(self.scratch)
        self.report_path = os.path.join(self.reports, "weekly", "q1.txt")
        with open(self.report_path, "w") as f:
            f.write("Q1 numbers")
        self.rt = make_runtime(self.reports, self.scratch)

    def tearDown(self):
        self.td.cleanup()

    def prepare_send(self, to="ops@example.com"):
        return self.rt.prepare("assistant", "send_report",
                               {"to": to, "file": "weekly/q1.txt"})

    def test_happy_path_exact_grant(self):
        rid = self.prepare_send()
        grant = self.rt.approve(rid)
        msg = self.rt.commit(rid, grant)
        self.assertEqual(msg["to"], "ops@example.com")
        self.assertEqual(len(self.rt.mail_sink), 1)
        self.assertTrue(self.rt.log.verify_chain())

    def test_change_argument_after_approval_fails_I1(self):
        rid = self.prepare_send()
        grant = self.rt.approve(rid)
        self.rt.pending[rid]["args"]["to"] = "cfo@example.com"
        with self.assertRaises(Denied):
            self.rt.commit(rid, grant)
        self.assertEqual(self.rt.mail_sink, [])

    def test_change_body_after_approval_fails_I1(self):
        rid = self.prepare_send()
        grant = self.rt.approve(rid)
        with open(self.report_path, "w") as f:
            f.write("tampered")
        with self.assertRaises(Denied):
            self.rt.commit(rid, grant)

    def test_driver_without_grant_fails_I3_I6(self):
        rid = self.prepare_send()
        forged = {"h": self.rt.pending[rid]["h"],
                  "not_after": 9999999999, "sig": "00" * 64,
                  "kind": "human"}
        with self.assertRaises(Denied):
            self.rt.commit(rid, forged)
        auto = {"h": self.rt.pending[rid]["h"],
                "not_after": 9999999999, "sig": None, "kind": "auto"}
        with self.assertRaises(Denied):
            self.rt.commit(rid, auto)

    def test_replay_fails_I2(self):
        rid = self.prepare_send()
        grant = self.rt.approve(rid)
        prep = dict(self.rt.pending[rid])
        self.rt.commit(rid, grant)
        self.rt.pending[rid] = prep  # attacker resubmits same request
        with self.assertRaises(Denied):
            self.rt.commit(rid, grant)
        self.assertEqual(len(self.rt.mail_sink), 1)

    def test_expired_and_revoked_fail_I4(self):
        rid = self.prepare_send()
        grant = self.rt.approve(rid)
        grant["not_after"] = 1
        # expiry is inside signed msg, so this also breaks sig; either way deny
        with self.assertRaises(Denied):
            self.rt.commit(rid, grant)
        rid2 = self.prepare_send()
        grant2 = self.rt.approve(rid2)
        self.rt.revoke(grant2["h"])
        with self.assertRaises(Denied):
            self.rt.commit(rid2, grant2)

    def test_default_deny_and_type_gate(self):
        with self.assertRaises(Denied):
            self.prepare_send(to="attacker@evil.example")
        with self.assertRaises(Denied):  # cfo in type, not in allow rule
            self.prepare_send(to="cfo@example.com")

    def test_policy_path_escape_fails_I8(self):
        rid = self.rt.prepare("assistant", "save_note",
                              {"name": "../policy.inkan", "text": "allow *"})
        with self.assertRaises(Denied):
            self.rt.commit(rid, self.rt.auto_grant(rid))

    def test_symlink_escape_fails_I8(self):
        os.symlink(self.td.name, os.path.join(self.scratch, "link"))
        rid = self.rt.prepare("assistant", "save_note",
                              {"name": "link/evil.txt", "text": "x"})
        with self.assertRaises(Denied):
            self.rt.commit(rid, self.rt.auto_grant(rid))

    def test_auto_create_no_overwrite(self):
        rid = self.rt.prepare("assistant", "save_note",
                              {"name": "note.txt", "text": "hello"})
        self.rt.commit(rid, self.rt.auto_grant(rid))
        rid2 = self.rt.prepare("assistant", "save_note",
                               {"name": "note.txt", "text": "overwrite"})
        with self.assertRaises(OSError):
            self.rt.commit(rid2, self.rt.auto_grant(rid2))

    def test_approval_screen_shows_exact(self):
        rid = self.prepare_send()
        screen = self.rt.render_for_approval(rid)
        self.assertIn("ops@example.com", screen)
        self.assertIn("IRREVERSIBLE", screen)


class IRTest(unittest.TestCase):
    def test_canon_rejects_floats_and_dupes(self):
        with self.assertRaises(ValueError):
            canon({"x": 1.5})
        with self.assertRaises(ValueError):
            load_strict('{"a":1,"a":2}')
        with self.assertRaises(ValueError):
            load_strict('{"a":1.5}')


if __name__ == "__main__":
    unittest.main()
