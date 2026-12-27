"""MCP adapter (P0): expose Inkan actions as MCP tools, nothing else.

Security shape, by construction:
- The MCP client (model/host) can only list actions and *request* one
  with exact arguments. There is no approve tool, no policy tool, no
  raw driver tool -- an agent cannot approve itself (I6).
- The principal is fixed server-side by the operator; the client
  cannot name or switch principals.
- `auto` rules (reversible, no read -- checker-enforced) commit at once.
- `ask` rules need a human grant obtained out of band: an operator
  callback, a /dev/tty prompt, or an operator-side pending queue.
  Without one the call returns pending_approval and nothing is written.
- Unknown tools / malformed calls are JSON-RPC errors; policy denials
  are tool results with isError=true so the model sees the refusal.

Transport: MCP over stdio, newline-delimited JSON-RPC 2.0.
Protocol versions: 2025-06-18, 2025-03-26, 2024-11-05.
Stdlib only, like the rest of the prototype.
"""
import json
import sys
import time

from .check import OPS
from .denials import explain, format_denial
from .runtime import Denied

SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_VERSION = SUPPORTED_VERSIONS[0]


def _param_schema(prog, q):
    """Inkan param -> JSON Schema property."""
    if q["type"] in prog.types:
        return {"type": "string", "enum": list(prog.types[q["type"]]),
                "description": f"{q['name']} (one of the declared "
                               f"{q['type']} values)"}
    if q["type"] == "Path":
        return {"type": "string",
                "description": f"path inside resource {q['arg']} "
                               f"(relative, confined)"}
    if q["type"] == "Text" and q["arg"]:
        return {"type": "string", "maxLength": int(q["arg"])}
    return {"type": "string"}


def action_tool(prog, name):
    """One Inkan action -> one MCP tool definition."""
    a = prog.actions[name]
    plan = a["plans"][0]
    kind = prog.resources[plan["resource"]]["kind"]
    reversible = OPS[kind][plan["op"]][1]
    modes = {r["mode"]["kind"] for r in prog.allows if r["action"] == name}
    if not modes:
        gate = "no allow rule: always denied"
    elif modes == {"auto"}:
        gate = "auto-approved by policy (reversible, rate-limited)"
    else:
        gate = "requires human approval of the exact action"
    desc = (f"Inkan action {name}: performs exactly one write "
            f"({plan['resource']}.{plan['op']}"
            f"{', irreversible' if not reversible else ''}); {gate}. "
            f"Approval binds these exact arguments, never the tool name.")
    return {
        "name": name,
        "description": desc,
        "inputSchema": {
            "type": "object",
            "properties": {q["name"]: _param_schema(prog, q)
                           for q in a["params"]},
            "required": [q["name"] for q in a["params"]],
            "additionalProperties": False,
        },
        "annotations": {
            "title": name,
            "readOnlyHint": False,
            "destructiveHint": not reversible,
            "idempotentHint": False,
            "openWorldHint": kind == "Smtp",
        },
    }


class McpServer:
    """JSON-RPC handler wrapping one Inkan runtime + fixed principal.

    approver: optional callable(rendered_text) -> bool, supplied by the
    operator (never reachable from MCP). If None, `ask` calls wait in
    self.pending_approval for operator-side approve_pending() /
    reject_pending() -- also not reachable from MCP.
    """

    def __init__(self, runtime, principal="assistant", approver=None):
        if principal not in runtime.p.principals:
            raise ValueError(f"unknown principal {principal!r}")
        self.rt = runtime
        self.principal = principal
        self.approver = approver
        self.pending_approval = {}   # request_id -> {action,created_at,rendered}

    # -- JSON-RPC plumbing ---------------------------------------------
    def handle(self, msg):
        """One parsed JSON-RPC message -> response dict or None."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" \
                or not isinstance(msg.get("method"), str):
            return self._error(msg.get("id") if isinstance(msg, dict)
                               else None, -32600, "invalid request")
        method, mid = msg["method"], msg.get("id")
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            return self._error(mid, -32602, "params must be an object")
        if mid is None:  # notification: never answered
            return None
        handler = {
            "initialize": self._initialize,
            "ping": lambda p: {},
            "tools/list": self._tools_list,
            "tools/call": self._tools_call,
        }.get(method)
        if handler is None:
            return self._error(mid, -32601, f"method not found: {method}")
        try:
            return {"jsonrpc": "2.0", "id": mid, "result": handler(params)}
        except _RpcError as e:
            return self._error(mid, e.code, str(e))

    @staticmethod
    def _error(mid, code, message):
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": code, "message": message}}

    def _initialize(self, params):
        want = params.get("protocolVersion")
        version = want if want in SUPPORTED_VERSIONS else LATEST_VERSION
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "inkan", "version": "0.1.0"},
            "instructions": (
                "Each tool is one policy-declared write. Arguments are "
                "exact: approval covers these values only. Irreversible "
                "writes wait for a human; a pending_approval result "
                "means do not retry with changed arguments."),
        }

    def _tools_list(self, params):
        return {"tools": [action_tool(self.rt.p, name)
                          for name in sorted(self.rt.p.actions)]}

    # -- the only write path -------------------------------------------
    def _tools_call(self, params):
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(name, str) or name not in self.rt.p.actions:
            raise _RpcError(-32602, f"unknown tool: {name!r}")
        if not isinstance(args, dict):
            raise _RpcError(-32602, "arguments must be an object")
        want = {q["name"] for q in self.rt.p.actions[name]["params"]}
        extra = set(args) - want
        if extra:
            return _tool_denial(f"unexpected arguments {sorted(extra)}")
        bad = [k for k, v in args.items() if not isinstance(v, str)]
        if bad:
            return _tool_denial(
                f"arguments must be strings: {sorted(bad)}")
        try:
            rid = self.rt.prepare(self.principal, name, args)
        except (Denied, OSError, KeyError) as e:
            return _tool_denial(str(e))
        prep = self.rt.pending[rid]
        if prep["rule"]["mode"]["kind"] == "auto":
            return self._commit(rid, self.rt.auto_grant(rid))
        # ask rule: human grant, out of band only
        if self.approver is None:
            self.pending_approval[rid] = {
                "action": name, "created_at": time.time(),
                "rendered": self.rt.render_for_approval(rid)}
            return _tool_result(
                f"pending_approval: request {rid} ({name}) is waiting "
                f"for a human to approve the exact action. Nothing "
                f"was written. Do not retry.", is_error=True)
        rendered = self.rt.render_for_approval(rid)
        if not self.approver(rendered):
            self.rt.pending.pop(rid, None)
            return _tool_denial("human rejected the exact action")
        return self._commit(rid, self.rt.approve(rid))

    def _commit(self, rid, grant):
        try:
            result = self.rt.commit(rid, grant)
        except (Denied, OSError, KeyError) as e:
            return _tool_denial(str(e))
        return _tool_result("done: " + json.dumps(result, sort_keys=True))

    # -- operator side (NOT exposed over MCP) ---------------------------
    def approve_pending(self, request_id):
        """Human approves a waiting request, operator channel only."""
        if request_id not in self.pending_approval:
            raise Denied("no such pending approval")
        del self.pending_approval[request_id]
        return self.rt.commit(request_id, self.rt.approve(request_id))

    def reject_pending(self, request_id):
        if request_id not in self.pending_approval:
            raise Denied("no such pending approval")
        del self.pending_approval[request_id]
        self.rt.pending.pop(request_id, None)


class _RpcError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _tool_result(text, is_error=False):
    return {"content": [{"type": "text", "text": text}],
            "isError": is_error}


def _tool_error(text):
    return _tool_result(text, is_error=True)


def _tool_denial(message):
    """Denial with stable code + fix suggestion, text and structured."""
    d = explain(message)
    result = _tool_result(format_denial(message), is_error=True)
    result["structuredContent"] = {"denial": d}
    return result


def _loads_strict(line):
    """JSON with duplicate-key rejection (floats rejected later by
    argument type checks; ids may be numbers)."""
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    return json.loads(line, object_pairs_hook=no_dupes)


def serve_stdio(server, stdin=None, stdout=None):
    """Newline-delimited JSON-RPC over stdio (MCP stdio transport).
    stdout carries protocol only; diagnostics go to stderr."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = _loads_strict(line)
        except ValueError as e:
            resp = McpServer._error(None, -32700, f"parse error: {e}")
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
            continue
        resp = server.handle(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0


def tty_approver(rendered):
    """Operator approval on /dev/tty, so stdio stays protocol-clean.
    No tty -> refuse (fail closed, never auto-approve)."""
    try:
        tty = open("/dev/tty", "r+")
    except OSError:
        print("inkan: ask rule but no /dev/tty; refusing",
              file=sys.stderr)
        return False
    with tty:
        tty.write("\nInkan approval requested:\n" + rendered +
                  "\nApprove this exact action? [y/N] ")
        tty.flush()
        return tty.readline().strip().lower() in ("y", "yes")
