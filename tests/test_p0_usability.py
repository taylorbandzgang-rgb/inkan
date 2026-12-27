"""P0 usability fixes: install docs, CLI help/errors, placeholder
warnings, pending operator CLI, keygen, MCP client configs/capture.
Acceptance tests named in USABILITY.md, run locally, nothing live."""
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from inkan import cli
from inkan.autogen import policy_from_json
from inkan.keys import generate_key_files, load_seed
from inkan.latency import summarize
from inkan.mcp import McpServer
from inkan.parse import parse
from inkan.pending_queue import PendingQueue
from inkan.warnings import policy_warnings

ROOT = os.path.join(os.path.dirname(__file__), "..")

ASK_POLICY = """
inkan 0.1
principal assistant = key "ed25519:AGENT"
approver owner = key "ed25519:PHONE"
resource Scratch : Dir at "{scratch}"
action save_note(name: Path<Scratch>, text: Text<4096>)
uses write Scratch
{{
  plan Scratch.create(name, text)
}}
allow assistant save_note(name, text)
ask owner expires 5m limit 5 per 1d
"""


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestCliHelpAndErrors(unittest.TestCase):
    def test_help_version_exit_zero(self):
        for argv in (["--help"], ["-h"], ["mcp", "--help"],
                     ["pending", "--help"], ["keygen", "--help"],
                     ["autogen", "--help"]):
            rc, out, _err = run_cli(argv)
            self.assertEqual(rc, 0, argv)
            self.assertIn("usage:", out, argv)
        rc, out, _ = run_cli(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn("inkan 0.1.0", out)

    def test_no_args_and_bad_option_exit_two_no_traceback(self):
        for argv in ([], ["latency", "--n", "abc"],
                     ["check"], ["bogus-command"],
                     ["mcp", "x.inkan", "--approve", "maybe"]):
            rc, out, err = run_cli(argv)
            self.assertEqual(rc, 2, argv)
            self.assertNotIn("Traceback", out + err, argv)

    def test_missing_file_bad_json_bad_policy_one_line_error(self):
        rc, _out, err = run_cli(["check", "/no/such/policy.inkan"])
        self.assertEqual(rc, 2)
        self.assertIn("error: /no/such/policy.inkan: no such file", err)
        self.assertNotIn("Traceback", err)
        with tempfile.TemporaryDirectory() as td:
            bad = os.path.join(td, "tools.json")
            with open(bad, "w") as f:
                f.write("{not json")
            rc, _out, err = run_cli(["autogen", bad])
            self.assertEqual(rc, 2)
            self.assertIn("invalid JSON", err)
            self.assertIn("inkan capture", err)
            self.assertNotIn("Traceback", err)
            pol = os.path.join(td, "bad.inkan")
            with open(pol, "w") as f:
                f.write("inkan 0.1\nprincipal x = key 42\n")
            rc, _out, err = run_cli(["check", pol])
            self.assertEqual(rc, 2)
            self.assertTrue(err.startswith("error: "), err)
            self.assertNotIn("Traceback", err)


class TestWarningsAutogenDoctor(unittest.TestCase):
    def test_check_names_placeholders(self):
        rc, out, _ = run_cli(
            ["check", os.path.join(ROOT, "examples", "demo.inkan")])
        self.assertEqual(rc, 0)
        self.assertIn(": ok (2 actions, 2 allow rules)", out)
        self.assertIn("placeholder key 'ed25519:AGENT'", out)
        self.assertIn("example endpoint 'smtp.example.com:587'", out)
        self.assertIn("example values", out)

    def test_autogen_checklist_not_wired_and_overwrite_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "policy.inkan")
            rc, out, _ = run_cli(
                ["autogen", os.path.join(ROOT, "examples", "tools.json"),
                 "-o", out_path])
            self.assertEqual(rc, 0)
            self.assertIn("NOT production-ready", out)
            self.assertIn("inkan keygen", out)
            self.assertIn("NOT WIRED", out)
            self.assertIn("files_delete: NOT WIRED", out)
            self.assertIn(f"inkan doctor {out_path}", out)
            with open(out_path) as f:
                src = f.read()
            self.assertIn("NOT WIRED: Local.record", src)
            self.assertIn("NOT PRODUCTION-READY", src)
            # overwrite refused, --force allowed
            rc, _out, err = run_cli(
                ["autogen", os.path.join(ROOT, "examples", "tools.json"),
                 "-o", out_path])
            self.assertEqual(rc, 2)
            self.assertIn("refusing to overwrite", err)
            rc, _out, _err = run_cli(
                ["autogen", os.path.join(ROOT, "examples", "tools.json"),
                 "-o", out_path, "--force"])
            self.assertEqual(rc, 0)

    def test_doctor_verdict_splits_live_path_writable(self):
        with tempfile.TemporaryDirectory() as td:
            src = policy_from_json(json.dumps({"tools": [
                {"name": "files/delete",
                 "inputSchema": {"properties": {
                     "path": {"type": "string"}}}}]}))
            pol = os.path.join(td, "policy.inkan")
            with open(pol, "w") as f:
                f.write(src)
            rc, out, _ = run_cli(["doctor", pol])
            self.assertEqual(rc, 0)
            self.assertIn("live: False", out)
            self.assertIn("NOT WIRED (records only)", out)
            self.assertIn("exists=False", out)
            self.assertIn("writable=", out)
            self.assertIn("demo-ready, not production", out)
            self.assertNotIn("ready=True", out)

    def test_warnings_empty_for_real_keys_and_paths(self):
        prog = parse(
            'inkan 0.1\n'
            f'principal a = key "ed25519:{"ab" * 32}"\n'
            f'approver o = key "ed25519:{"cd" * 32}"\n'
            'resource S : Dir at "/srv/scratch"\n'
            'action save(name: Path<S>, text: Text<10>)\n'
            'uses write S\n{ plan S.create(name, text) }\n'
            'allow a save(name, text)\nauto limit 1 per 1h\n')
        self.assertEqual(policy_warnings(prog), [])


class TestPendingQueue(unittest.TestCase):
    def test_queue_decide_list_expire_dead_and_bad_id(self):
        with tempfile.TemporaryDirectory() as td:
            q = PendingQueue(os.path.join(td, "q"))
            rid = "a" * 32
            q.enqueue(rid, action="save_note", principal="assistant",
                      rendered="exact", expires_at=time.time() + 60)
            self.assertEqual(stat.S_IMODE(os.stat(q.dir).st_mode), 0o700)
            reqs = q.list_requests()
            self.assertEqual(reqs[0]["request_id"], rid)
            self.assertTrue(reqs[0]["server_alive"])
            q.decide(rid, approve=True)
            with self.assertRaises(ValueError):  # cannot overwrite
                q.decide(rid, approve=False)
            self.assertTrue(q.wait_decision(rid, timeout=1))
            self.assertEqual(q.list_requests(), [])

            rid2 = "b" * 32
            q.enqueue(rid2, action="x", principal="assistant",
                      rendered="exact", expires_at=time.time() - 1)
            with self.assertRaises(ValueError):  # expired
                q.decide(rid2, approve=True)
            q.cleanup(rid2)

            rid3 = "c" * 32
            q.enqueue(rid3, action="x", principal="assistant",
                      rendered="exact", expires_at=time.time() + 60)
            # simulate dead queuing server
            path = os.path.join(q.dir, f"{rid3}.request.json")
            with open(path) as f:
                payload = json.load(f)
            payload["server_pid"] = 999999999
            with open(path, "w") as f:
                json.dump(payload, f)
            with self.assertRaises(ValueError):  # stale, not approved
                q.decide(rid3, approve=True)
            with self.assertRaises(ValueError):  # traversal refused
                q.get("../../etc/passwd")

    def test_permissive_queue_dir_refused(self):
        with tempfile.TemporaryDirectory() as td:
            qdir = os.path.join(td, "q")
            os.makedirs(qdir)
            os.chmod(qdir, 0o777)
            with self.assertRaises(ValueError):
                PendingQueue(qdir).ensure()

    def _ask_server(self, td):
        scratch = os.path.join(td, "scratch")
        os.makedirs(scratch)
        from inkan import crypto
        from inkan.runtime import Inkan
        prog = parse(ASK_POLICY.format(scratch=scratch))
        a_seed, a_pk = crypto.keypair(b"A" * 32)
        l_seed, l_pk = crypto.keypair(b"L" * 32)
        rt = Inkan(prog, approver_seed=a_seed, approver_pk=a_pk,
                   log_seed=l_seed, log_pk=l_pk)
        queue = PendingQueue(os.path.join(td, "pending"))
        return McpServer(rt, pending_queue=queue), scratch, queue

    def _call(self, srv, name="note.txt"):
        r = srv.handle({"jsonrpc": "2.0", "id": 1,
                        "method": "tools/call",
                        "params": {"name": "save_note",
                                   "arguments": {"name": name,
                                                 "text": "hi"}}})
        return r["result"]["content"][0]["text"]

    def test_watcher_approve_commits_reject_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            srv, scratch, queue = self._ask_server(td)
            text = self._call(srv, "approved.txt")
            self.assertIn("pending_approval", text)
            self.assertIn("inkan pending approve", text)
            rid = next(iter(srv.pending_approval))
            self.assertFalse(os.path.exists(
                os.path.join(scratch, "approved.txt")))
            queue.decide(rid, approve=True)
            for _ in range(100):
                if os.path.exists(os.path.join(scratch, "approved.txt")):
                    break
                time.sleep(0.05)
            self.assertTrue(os.path.exists(
                os.path.join(scratch, "approved.txt")))
            self.assertEqual(queue.list_requests(), [])

            self._call(srv, "rejected.txt")
            rid = next(iter(srv.pending_approval))
            queue.decide(rid, approve=False)
            for _ in range(100):
                if not srv.pending_approval:
                    break
                time.sleep(0.05)
            self.assertFalse(os.path.exists(
                os.path.join(scratch, "rejected.txt")))

    def test_second_terminal_approve_integration(self):
        """Acceptance: start server, trigger ask, approve from a
        second terminal (separate CLI process), file commits."""
        with tempfile.TemporaryDirectory() as td:
            scratch = os.path.join(td, "scratch")
            os.makedirs(scratch)
            pol = os.path.join(td, "policy.inkan")
            with open(pol, "w") as f:
                f.write(ASK_POLICY.format(scratch=scratch))
            queue = os.path.join(td, "pending")
            proc = subprocess.Popen(
                [sys.executable, "-m", "inkan.cli", "mcp", pol,
                 "--queue-dir", queue],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, cwd=ROOT)
            try:
                def send(msg):
                    proc.stdin.write(json.dumps(msg) + "\n")
                    proc.stdin.flush()
                    return json.loads(proc.stdout.readline())
                send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18"}})
                resp = send({"jsonrpc": "2.0", "id": 2,
                             "method": "tools/call",
                             "params": {"name": "save_note",
                                        "arguments": {
                                            "name": "note.txt",
                                            "text": "hi"}}})
                text = resp["result"]["content"][0]["text"]
                self.assertIn("pending_approval", text)
                self.assertFalse(os.path.exists(
                    os.path.join(scratch, "note.txt")))
                listing = subprocess.run(
                    [sys.executable, "-m", "inkan.cli", "pending",
                     "--queue-dir", queue, "list"],
                    capture_output=True, text=True, cwd=ROOT, timeout=30)
                self.assertEqual(listing.returncode, 0, listing.stderr)
                rid = listing.stdout.split()[0]
                shown = subprocess.run(
                    [sys.executable, "-m", "inkan.cli", "pending",
                     "show", rid, "--queue-dir", queue],
                    capture_output=True, text=True, cwd=ROOT, timeout=30)
                self.assertIn("save_note", shown.stdout)
                self.assertIn("note.txt", shown.stdout)
                approved = subprocess.run(
                    [sys.executable, "-m", "inkan.cli", "pending",
                     "approve", rid, "--queue-dir", queue],
                    capture_output=True, text=True, cwd=ROOT, timeout=30)
                self.assertEqual(approved.returncode, 0, approved.stderr)
                for _ in range(100):
                    if os.path.exists(os.path.join(scratch, "note.txt")):
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.exists(
                    os.path.join(scratch, "note.txt")))
            finally:
                proc.stdin.close()
                proc.wait(timeout=30)
                proc.stdout.close()
                proc.stderr.close()


class TestKeygen(unittest.TestCase):
    def test_keygen_modes_refusal_and_pinned_load(self):
        with tempfile.TemporaryDirectory() as td:
            out = generate_key_files(os.path.join(td, "keys"))
            for role in ("approver", "log"):
                mode = stat.S_IMODE(os.stat(
                    out[f"{role}_seed_file"]).st_mode)
                self.assertEqual(mode, 0o600)
                self.assertEqual(len(out[f"{role}_pub"]), 64)
            with self.assertRaises(ValueError):
                generate_key_files(os.path.join(td, "keys"))
            seed, source = load_seed(
                "approver", seed_file=out["approver_seed_file"])
            self.assertEqual(len(seed), 32)
            self.assertEqual(source, out["approver_seed_file"])
            # permissive seed file refused
            os.chmod(out["approver_seed_file"], 0o644)
            with self.assertRaises(ValueError):
                load_seed("approver",
                          seed_file=out["approver_seed_file"])

    def test_cli_keygen_and_ephemeral_warning(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, _ = run_cli(["keygen", "--dir",
                                  os.path.join(td, "keys")])
            self.assertEqual(rc, 0)
            self.assertIn("approver public key:", out)
            self.assertIn("--approver-seed-file", out)
            # pinned load: no ephemeral warning; unpinned: loud warning
            pol = os.path.join(td, "policy.inkan")
            scratch = os.path.join(td, "scratch")
            os.makedirs(scratch)
            with open(pol, "w") as f:
                f.write(ASK_POLICY.format(scratch=scratch))
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                cli._load_runtime(
                    pol,
                    approver_seed_file=os.path.join(
                        td, "keys", "approver.seed"),
                    log_seed_file=os.path.join(td, "keys", "log.seed"))
            self.assertNotIn("ephemeral", err.getvalue())
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                cli._load_runtime(pol)
            self.assertIn("ephemeral", err.getvalue())
            self.assertIn("inkan keygen", err.getvalue())


class TestCaptureAndDocs(unittest.TestCase):
    def test_capture_tiny_server(self):
        with tempfile.TemporaryDirectory() as td:
            server = os.path.join(td, "srv.py")
            with open(server, "w") as f:
                f.write(
                    "import json,sys\n"
                    "for line in sys.stdin:\n"
                    "    m=json.loads(line)\n"
                    "    if m.get('id')==1:\n"
                    "        print(json.dumps({'jsonrpc':'2.0','id':1,"
                    "'result':{}}),flush=True)\n"
                    "    if m.get('id')==2:\n"
                    "        print(json.dumps({'jsonrpc':'2.0','id':2,"
                    "'result':{'tools':[{'name':'send-email',"
                    "'inputSchema':{'properties':{}}}]}}),flush=True)\n")
            rc, out, err = run_cli(
                ["capture", "--", sys.executable, server])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["tools"][0]["name"],
                             "send-email")
            rc, _out, err = run_cli(["capture", "--", "/no/such/server"])
            self.assertEqual(rc, 2)
            self.assertIn("command not found", err)

    def test_install_and_client_docs(self):
        with open(os.path.join(ROOT, "README.md")) as f:
            readme = f.read()
        for needle in ("git clone https://github.com/"
                       "taylorbandzgang-rgb/inkan.git",
                       "python3 -m venv .venv",
                       ".venv/bin/pip install -e '.[crypto]'",
                       "pipx install",
                       "checkout root",
                       "PEP 668",
                       "inkan pending approve",
                       "inkan keygen"):
            self.assertIn(needle, readme)
        with open(os.path.join(ROOT, "examples", "mcp-clients.md")) as f:
            clients = f.read()
        for needle in ("Claude Code", "Cursor", "mcpServers",
                       "--approve", "pending", "/dev/tty",
                       "inkan capture"):
            self.assertIn(needle, clients)
        # latency fix points at venv, not the PEP 668 trap
        rep = summarize([100.0], budget_ms=50)
        if not rep["crypto_audited"]:
            self.assertIn(".venv/bin/pip", rep["fix"])


if __name__ == "__main__":
    unittest.main()
