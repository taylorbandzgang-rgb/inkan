"""MCP adapter tests: actions as tools, approval never via MCP."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from inkan import parse, Denied
from inkan.cli import make_runtime, DEMO_POLICY
from inkan.mcp import McpServer, serve_stdio, action_tool
from inkan.stubgen import stub_from_tools, stub_from_json


class McpTestBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        td = self.td.name
        self.reports = os.path.join(td, "reports")
        self.scratch = os.path.join(td, "scratch")
        os.makedirs(os.path.join(self.reports, "weekly"))
        os.makedirs(self.scratch)
        with open(os.path.join(self.reports, "weekly", "q1.txt"), "w") as f:
            f.write("Q1 numbers")
        self.rt = make_runtime(self.reports, self.scratch)
        self.seq = 0

    def tearDown(self):
        self.td.cleanup()

    def rpc(self, srv, method, params=None):
        self.seq += 1
        return srv.handle({"jsonrpc": "2.0", "id": self.seq,
                           "method": method, "params": params or {}})

    def call(self, srv, name, args):
        r = self.rpc(srv, "tools/call",
                     {"name": name, "arguments": args})
        self.assertIn("result", r, r)
        return r["result"]


class ProtocolTest(McpTestBase):
    def test_initialize_negotiates_and_lists_only_actions(self):
        srv = McpServer(self.rt)
        r = self.rpc(srv, "initialize",
                     {"protocolVersion": "2024-11-05"})["result"]
        self.assertEqual(r["protocolVersion"], "2024-11-05")
        self.assertEqual(r["serverInfo"]["name"], "inkan")
        tools = self.rpc(srv, "tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools],
                         ["save_note", "send_report"])
        # the agent gets no approve/policy/driver tool, ever
        for t in tools:
            self.assertNotIn("approve", t["name"])
            self.assertFalse(t["inputSchema"]["additionalProperties"])

    def test_tool_schema_enum_path_and_annotations(self):
        t = action_tool(self.rt.p, "send_report")
        props = t["inputSchema"]["properties"]
        self.assertEqual(props["to"]["enum"],
                         ["ops@example.com", "cfo@example.com"])
        self.assertIn("Reports", props["file"]["description"])
        self.assertTrue(t["annotations"]["destructiveHint"])
        self.assertIn("human approval", t["description"])
        t2 = action_tool(self.rt.p, "save_note")
        self.assertEqual(t2["inputSchema"]["properties"]["text"]
                         ["maxLength"], 4096)
        self.assertFalse(t2["annotations"]["destructiveHint"])

    def test_unknown_method_tool_and_notification(self):
        srv = McpServer(self.rt)
        r = self.rpc(srv, "resources/list")
        self.assertEqual(r["error"]["code"], -32601)
        r = self.rpc(srv, "tools/call",
                     {"name": "shell", "arguments": {"cmd": "id"}})
        self.assertEqual(r["error"]["code"], -32602)
        # agent trying to approve itself: no such tool
        r = self.rpc(srv, "tools/call",
                     {"name": "approve", "arguments": {}})
        self.assertEqual(r["error"]["code"], -32602)
        self.assertIsNone(srv.handle(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertEqual(self.rpc(srv, "ping")["result"], {})


class CallTest(McpTestBase):
    def test_auto_action_commits(self):
        srv = McpServer(self.rt)
        r = self.call(srv, "save_note",
                      {"name": "n.txt", "text": "hi"})
        self.assertFalse(r["isError"], r)
        with open(os.path.join(self.scratch, "n.txt")) as f:
            self.assertEqual(f.read(), "hi")

    def test_ask_without_approver_pends_and_writes_nothing(self):
        srv = McpServer(self.rt)  # no approver callback
        r = self.call(srv, "send_report",
                      {"to": "ops@example.com", "file": "weekly/q1.txt"})
        self.assertTrue(r["isError"])
        self.assertIn("pending_approval", r["content"][0]["text"])
        self.assertEqual(self.rt.mail_sink, [])
        # operator approves out of band -> exactly that send happens
        rid = next(iter(srv.pending_approval))
        srv.approve_pending(rid)
        self.assertEqual(len(self.rt.mail_sink), 1)
        self.assertEqual(self.rt.mail_sink[0]["to"], "ops@example.com")
        with self.assertRaises(Denied):
            srv.approve_pending(rid)  # single use

    def test_operator_reject_pending(self):
        srv = McpServer(self.rt)
        self.call(srv, "send_report",
                  {"to": "ops@example.com", "file": "weekly/q1.txt"})
        rid = next(iter(srv.pending_approval))
        srv.reject_pending(rid)
        self.assertEqual(self.rt.mail_sink, [])
        self.assertEqual(srv.pending_approval, {})

    def test_approver_callback_sees_exact_action(self):
        seen = []
        srv = McpServer(self.rt,
                        approver=lambda text: seen.append(text) or True)
        r = self.call(srv, "send_report",
                      {"to": "ops@example.com", "file": "weekly/q1.txt"})
        self.assertFalse(r["isError"], r)
        self.assertIn("ops@example.com", seen[0])
        self.assertIn("IRREVERSIBLE", seen[0])
        self.assertEqual(len(self.rt.mail_sink), 1)

    def test_human_rejection_denies(self):
        srv = McpServer(self.rt, approver=lambda text: False)
        r = self.call(srv, "send_report",
                      {"to": "ops@example.com", "file": "weekly/q1.txt"})
        self.assertTrue(r["isError"])
        self.assertEqual(self.rt.mail_sink, [])

    def test_policy_denials_are_tool_errors(self):
        srv = McpServer(self.rt, approver=lambda text: True)
        # poisoned recipient: not in enum type / no allow rule
        r = self.call(srv, "send_report",
                      {"to": "attacker@evil.example",
                       "file": "weekly/q1.txt"})
        self.assertTrue(r["isError"])
        # cfo is in the type but the allow rule only permits ops
        r = self.call(srv, "send_report",
                      {"to": "cfo@example.com", "file": "weekly/q1.txt"})
        self.assertTrue(r["isError"])
        # extra / non-string / missing arguments
        r = self.call(srv, "save_note",
                      {"name": "x", "text": "y", "admin": "true"})
        self.assertTrue(r["isError"])
        r = self.call(srv, "save_note", {"name": "x", "text": 42})
        self.assertTrue(r["isError"])
        r = self.call(srv, "save_note", {"name": "x"})
        self.assertTrue(r["isError"])
        # path escape through MCP is still confined
        r = self.call(srv, "save_note",
                      {"name": "../policy.inkan", "text": "allow *"})
        self.assertTrue(r["isError"])
        self.assertEqual(self.rt.mail_sink, [])

    def test_principal_fixed_server_side(self):
        with self.assertRaises(ValueError):
            McpServer(self.rt, principal="owner")
        srv = McpServer(self.rt)
        # client naming another principal is just an extra argument
        r = self.call(srv, "save_note",
                      {"name": "x", "text": "y", "principal": "owner"})
        self.assertTrue(r["isError"])


class StdioTest(McpTestBase):
    def test_serve_stdio_roundtrip_and_parse_error(self):
        srv = McpServer(self.rt)
        lines = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {"protocolVersion": "2025-06-18"}}),
            json.dumps({"jsonrpc": "2.0",
                        "method": "notifications/initialized"}),
            '{"jsonrpc":"2.0","id":2,"id":3,"method":"ping"}',  # dup key
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                        "params": {"name": "save_note",
                                   "arguments": {"name": "s.txt",
                                                 "text": "stdio"}}}),
        ]) + "\n"
        out = io.StringIO()
        serve_stdio(srv, stdin=io.StringIO(lines), stdout=out)
        resps = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual([r["id"] for r in resps], [1, None, 4])
        self.assertEqual(resps[1]["error"]["code"], -32700)
        self.assertFalse(resps[2]["result"]["isError"])
        self.assertTrue(os.path.exists(os.path.join(self.scratch, "s.txt")))

    def test_cli_mcp_subprocess(self):
        policy = os.path.join(self.td.name, "demo.inkan")
        with open(policy, "w") as f:
            f.write(DEMO_POLICY.format(reports=self.reports,
                                       scratch=self.scratch))
        root = os.path.join(os.path.dirname(__file__), "..")
        queue = os.path.join(self.td.name, "pending")
        proc = subprocess.run(
            [sys.executable, "-m", "inkan.cli", "mcp", policy,
             "--queue-dir", queue],
            input="\n".join([
                json.dumps({"jsonrpc": "2.0", "id": 1,
                            "method": "tools/list"}),
                json.dumps({"jsonrpc": "2.0", "id": 2,
                            "method": "tools/call",
                            "params": {"name": "send_report",
                                       "arguments": {
                                           "to": "ops@example.com",
                                           "file": "weekly/q1.txt"}}}),
            ]) + "\n",
            capture_output=True, text=True, cwd=root, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resps = [json.loads(l) for l in proc.stdout.splitlines()]
        self.assertEqual(len(resps[0]["result"]["tools"]), 2)
        # default approval mode is pending: nothing sent, no self-approve
        self.assertIn("pending_approval",
                      resps[1]["result"]["content"][0]["text"])
        self.assertIn("inkan pending approve",
                      resps[1]["result"]["content"][0]["text"])
        # session ended at EOF: queue cleaned, no stale approval
        self.assertEqual(os.listdir(queue), [])


TOOLS = [
    {"name": "send-email",
     "description": "Send an email",
     "inputSchema": {"type": "object",
                     "properties": {
                         "to": {"type": "string",
                                "enum": ["ops@example.com",
                                         "cfo@example.com"]},
                         "subject": {"type": "string", "maxLength": 200},
                         "retries": {"type": "integer"},
                         "cc": {"type": "array"}},
                     "required": ["to", "subject"]}},
    {"name": "files/delete",
     "inputSchema": {"type": "object",
                     "properties": {"path": {"type": "string"}},
                     "required": ["path"]}},
]


class StubgenTest(unittest.TestCase):
    def test_stub_parses_no_allow_rules_todos_present(self):
        src = stub_from_tools(TOOLS)
        prog = parse(src)  # syntactically valid
        self.assertEqual(sorted(prog.actions),
                         ["files_delete", "send_email"])
        self.assertEqual(prog.allows, [])  # default deny until operator
        self.assertIn("TODO", src)
        self.assertIn('type Send_email_to = "ops@example.com" | '
                      '"cfo@example.com"', src)
        self.assertIn("subject: Text<200>", src)
        self.assertIn("retries was optional", src)
        self.assertIn("was integer", src)
        self.assertIn("was array", src)

    def test_stub_from_tools_list_json_shapes(self):
        for payload in ({"tools": TOOLS},
                        {"result": {"tools": TOOLS}},
                        TOOLS[0]):
            src = stub_from_json(json.dumps(payload))
            self.assertIn("inkan 0.1", src)
        with self.assertRaises(ValueError):
            stub_from_json('{"nope": 1}')
        with self.assertRaises(ValueError):
            stub_from_tools([])

    def test_stub_roundtrip_from_own_tools_list(self):
        # Inkan tools -> stub -> parse: names/params survive
        with tempfile.TemporaryDirectory() as td:
            rt = make_runtime(td, td)
            tools = [action_tool(rt.p, n) for n in sorted(rt.p.actions)]
        prog = parse(stub_from_tools(tools))
        self.assertEqual(sorted(prog.actions),
                         ["save_note", "send_report"])
        params = {q["name"] for q in prog.actions["send_report"]["params"]}
        self.assertEqual(params, {"to", "file"})


if __name__ == "__main__":
    unittest.main()
