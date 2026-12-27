"""Auto policy from MCP schema: complete, check-passing .inkan.

Rejection fix: stubgen left TODOs + no allow rules, so adoption meant
writing a new language by hand. autogen instead emits a runnable
policy with conservative defaults the operator reviews, not authors:

- read-only tools are skipped (reads need no grant; listed in header)
- irreversible/destructive tools -> `ask owner expires 5m`, rate limit
- reversible create/draft tools -> `auto` with rate limit
  (approval only for irreversible = no approval fatigue)
- unknown write tools -> ask (fail closed), local record sink driver
- enum params become closed types; selectors keep their names

Classification is heuristic (name/description/MCP annotations) and
every rule is annotated with why; review before production. The
generated policy passes `inkan check` as-is.
"""
import json
import re

from .stubgen import _ident, _param_type, _q

_READ = re.compile(r"(^|[_/-])(get|list|search|read|fetch|view|show|"
                   r"describe|lookup|query)([_/-]|$)")
_IRREVERSIBLE = re.compile(
    r"delete|remove|destroy|send|publish|post|comment|merge|deploy|"
    r"pay|transfer|charge|refund|invite|share|update|edit|write|"
    r"overwrite|execute|run|shell|create[_/-]?(issue|pull|pr|release)|"
    r"close|approve|reject")
_REVERSIBLE = re.compile(r"draft|create|add|save|note|upload|new")


def classify(tool):
    """-> (kind, op, reversible, reason) or ('skip',...) for reads."""
    name = str(tool.get("name", ""))
    desc = str(tool.get("description") or "")
    ann = tool.get("annotations") or {}
    hay = f"{name} {desc}".lower()
    if ann.get("readOnlyHint") is True or _READ.search(name.lower()):
        return ("skip", None, True, "read-only: no grant needed")
    if "github" in hay or "issue" in hay:
        if "comment" in hay:
            return ("GitHub", "comment", False, "public comment")
        if "draft" in hay:
            return ("GitHub", "create_draft", True, "draft is reversible")
        return ("GitHub", "create_issue", False, "public issue")
    if re.search(r"e-?mail|send[_/-]?mail|smtp", hay):
        if "draft" in hay:
            return ("Email", "draft", True, "email draft is reversible")
        return ("Email", "send", False, "sent email is irreversible")
    if ann.get("destructiveHint") is True or _IRREVERSIBLE.search(hay):
        return ("Local", "record", False,
                "destructive/irreversible keyword or annotation: ask")
    if _REVERSIBLE.search(hay):
        return ("Local", "record", True,
                "create/draft-style write: reversible, auto")
    return ("Local", "record", False,
            "unknown write: fail closed, ask")


def policy_from_tools(tools, principal="assistant", approver="owner",
                      sink="/tmp/inkan-sink", repo="owner/repo"):
    if not isinstance(tools, list) or not tools:
        raise ValueError("expected a non-empty list of MCP tools")
    taken, taken_types = set(), set()
    body, skipped = [], []
    for tool in tools:
        if not isinstance(tool, dict) or "name" not in tool:
            raise ValueError(f"bad tool entry: {tool!r}")
        orig = str(tool["name"])
        kind, op, reversible, reason = classify(tool)
        if kind == "skip":
            skipped.append(orig)
            continue
        name = _ident(orig, taken, "tool_")
        res = _ident(f"{kind}_{name}", taken, "R_")
        res = res[0].upper() + res[1:]
        schema = tool.get("inputSchema") or {}
        props = schema.get("properties") or {}
        types_out, params, names = [], [], []
        taken_params = set()
        for pname, pschema in props.items():
            pid = _ident(pname, taken_params, "p_")
            ptype, _note = _param_type(name, pid, pschema,
                                       types_out, taken_types)
            params.append(f"{pid}: {ptype}")
            names.append(pid)
        if not names:  # plan needs a selector arg
            params, names = ["target: Text<256>"], ["target"]
        path = repo if kind == "GitHub" else \
            "smtp.example.com:587" if kind == "Email" else \
            f"{sink}/{name}"
        secret = ' secret env "GITHUB_TOKEN"' if kind == "GitHub" else \
            ' secret env "SMTP_TOKEN"' if kind == "Email" else ""
        body.append(f"// MCP tool {orig!r}: {reason}")
        if kind == "Local":
            body.append("// NOT WIRED: Local.record only records the "
                        "approved plan to a local sink;")
            body.append("// the upstream tool is never called "
                        "(deletes/sends nothing).")
        else:
            body.append(f"// Driver: {kind} local sink (not live) "
                        f"until execute() is swapped; see doctor.")
        body += types_out
        body.append(f'resource {res} : {kind} at {_q(path)}{secret}')
        body.append(f"action {name}({', '.join(params)})")
        body.append(f"uses write {res}")
        body.append("{")
        # named args keep selector names visible to checker/approver
        plan_args = ", ".join(f"{n}: {n}" for n in names)
        body.append(f"  plan {res}.{op}({plan_args})")
        body.append("}")
        if reversible:
            body.append(f"allow {principal} {name}({', '.join(names)})")
            body.append("auto limit 50 per 1h")
        else:
            body.append(f"allow {principal} {name}({', '.join(names)})")
            body.append(f"ask {approver} expires 5m limit 20 per 1d")
        body.append("")
    if not body:
        raise ValueError("no write tools: nothing to govern")
    head = ["// Generated by inkan autogen from MCP tool schema.",
            "// NOT PRODUCTION-READY until the review checklist is done:",
            "//  1. Replace placeholder keys (ed25519:AGENT / PHONE)",
            "//     with real public keys: `inkan keygen`.",
            "//  2. Review classification per tool (ask vs auto) and",
            "//     which arguments are Selectors (choose a target).",
            "//  3. Replace example endpoints / /tmp sinks / owner/repo",
            "//     with real resources; Local.record actions are",
            "//     NOT WIRED (record only, upstream never called).",
            "//  4. Run: inkan check <this file>; inkan doctor <this file>",
            "// irreversible => ask, reversible => auto, unknown => ask.",
            f"// Skipped read-only tools: {', '.join(skipped) or 'none'}",
            "inkan 0.1", "",
            f'principal {principal} = key "ed25519:AGENT"',
            f'approver {approver} = key "ed25519:PHONE"', ""]
    return "\n".join(head + body)


def policy_from_json(text, **kw):
    data = json.loads(text)
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        tools = data["tools"]
    elif isinstance(data, dict) and "name" in data:
        tools = [data]
    else:
        raise ValueError("expected MCP tools/list JSON or one tool object")
    return policy_from_tools(tools, **kw)


def review_checklist(out_path="policy.inkan"):
    """Operator next steps printed by `inkan autogen` (P0: autogen
    output must not look production-ready by accident)."""
    return [
        "review before use -- generated policy is NOT production-ready:",
        "  1. keys: replace ed25519:AGENT / ed25519:PHONE placeholders",
        "     (inkan keygen; pin real public keys)",
        "  2. classification: confirm ask vs auto per tool; confirm",
        "     Selector arguments (to/path/account choose a target)",
        "  3. resources: replace example.com / /tmp / owner/repo;",
        "     Local.record actions are NOT WIRED (record only)",
        f"  4. next: inkan check {out_path}",
        f"           inkan doctor {out_path}",
        f"           inkan mcp {out_path} --approve pending",
        "           inkan pending list   # second terminal: approve",
    ]
