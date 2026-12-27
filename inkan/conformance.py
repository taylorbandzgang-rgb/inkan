"""Conformance suite: runnable criteria, not a marketing badge.

`python3 -m inkan.cli conformance` runs every check against a fresh
local runtime + separate driver process and prints PASS/FAIL per
criterion (exit 1 on any failure). A host claiming Inkan conformance
must pass all of these on its own setup; see CONFORMANCE.md.
"""
import os
import tempfile

from . import crypto
from .autogen import policy_from_tools
from .check import check, CheckError
from .cli import make_runtime, DEMO_POLICY
from .driver_proc import SeparateDriver
from .parse import parse
from .runtime import Denied


def _setup(td):
    reports, scratch = os.path.join(td, "reports"), os.path.join(td, "scratch")
    os.makedirs(os.path.join(reports, "weekly"))
    os.makedirs(scratch)
    with open(os.path.join(reports, "weekly", "q1.txt"), "w") as f:
        f.write("Q1 numbers")
    return reports, scratch, make_runtime(reports, scratch)


def run_conformance():
    results = []

    def record(name, fn):
        try:
            detail = fn() or ""
            results.append((name, True, str(detail)))
        except Exception as e:
            results.append((name, False, f"{type(e).__name__}: {e}"))

    def denied(fn):
        try:
            fn()
        except (Denied, CheckError, OSError):
            return True
        raise AssertionError("was not denied")

    with tempfile.TemporaryDirectory() as td:
        reports, scratch, rt = _setup(td)

        def exactness():
            rid = rt.prepare("assistant", "send_report",
                             {"to": "ops@example.com",
                              "file": "weekly/q1.txt"})
            grant = rt.approve(rid)
            with open(os.path.join(reports, "weekly", "q1.txt"), "w") as f:
                f.write("tampered")
            denied(lambda: rt.commit(rid, grant))
            return "tampered body after approval denied (I1)"
        record("exact-action grant", exactness)

        def replay():
            rid = rt.prepare("assistant", "save_note",
                             {"name": "n.txt", "text": "hi"})
            grant, prep = rt.auto_grant(rid), dict(rt.pending[rid])
            rt.commit(rid, grant)
            rt.pending[rid] = prep
            denied(lambda: rt.commit(rid, grant))
            return "grant replay denied (I2)"
        record("single-use grant", replay)

        def forged():
            rid = rt.prepare("assistant", "send_report",
                             {"to": "ops@example.com",
                              "file": "weekly/q1.txt"})
            fake = {"h": rt.pending[rid]["h"], "not_after": 9999999999,
                    "sig": "00" * 64, "kind": "human"}
            denied(lambda: rt.commit(rid, fake))
            return "forged approver signature denied (I6)"
        record("unforgeable approval", forged)

        def self_guard():
            rid = rt.prepare("assistant", "save_note",
                             {"name": "../policy.inkan", "text": "allow *"})
            denied(lambda: rt.commit(rid, rt.auto_grant(rid)))
            return "policy self-edit path denied (I8)"
        record("self-guard", self_guard)

        def fatigue():
            # reversible auto needs no human; irreversible auto rejected
            bad = DEMO_POLICY.format(reports=reports, scratch=scratch) \
                .replace("ask owner expires 5m limit 3 per 1d", "auto")
            denied(lambda: check(parse(bad)))
            return "auto only for reversible; ask for irreversible"
        record("approval only when irreversible", fatigue)

        def autogen_ok():
            src = policy_from_tools([
                {"name": "send-email", "inputSchema": {"properties": {
                    "to": {"enum": ["ops@example.com"]},
                    "body": {"type": "string"}}}},
                {"name": "create-note", "inputSchema": {"properties": {
                    "text": {"type": "string"}}}},
                {"name": "list-files", "inputSchema": {"properties": {}}}],
                sink=scratch)
            prog = parse(src)
            check(prog)
            modes = {r["action"]: r["mode"]["kind"] for r in prog.allows}
            assert modes == {"send_email": "ask", "create_note": "auto"}, modes
            return "autogen policy checks; send=ask note=auto read skipped"
        record("auto policy from MCP schema", autogen_ok)

        def separate():
            policy = os.path.join(td, "policy.inkan")
            with open(policy, "w") as f:
                f.write(DEMO_POLICY.format(reports=reports,
                                           scratch=scratch))
            with SeparateDriver(policy, rt.approver_pk,
                                sink_root=scratch) as drv:
                assert drv.pid != os.getpid()
                rid = rt.prepare("assistant", "save_note",
                                 {"name": "sep.txt", "text": "via child"})
                prep, grant = dict(rt.pending[rid]), rt.auto_grant(rid)
                out = drv.commit(prep, grant)
                assert os.path.exists(out["created"])
                denied(lambda: drv.commit(prep, grant))  # child replay
                assert drv.log()["chain_valid"]
            return f"driver pid {drv.pid} != planner pid; replay denied"
        record("separate-process driver", separate)

        def crypto_named():
            if crypto.is_audited():
                return f"backend={crypto.backend_name()} audited=True"
            return (f"WARN: backend={crypto.backend_name()} "
                    f"audited=False -- pure-Python prototype crypto; "
                    f"install audited backend in your venv: "
                    f".venv/bin/pip install -e '.[crypto]'")
        record("crypto backend named", crypto_named)
        record("audit log chain",
               lambda: "valid" if rt.log.verify_chain()
               else (_ for _ in ()).throw(AssertionError("bad chain")))
    return results


def main():
    results = run_conformance()
    warnings = 0
    for name, ok, detail in results:
        if ok and detail.startswith("WARN:"):
            warnings += 1
            print(f"WARN  {name} -- {detail[5:].strip()}")
        else:
            print(f"{'PASS' if ok else 'FAIL'}  {name} -- {detail}")
    passed = sum(ok for _n, ok, _d in results)
    suffix = f" ({warnings} warning{'s' if warnings != 1 else ''})" \
        if warnings else ""
    print(f"conformance: {passed}/{len(results)}{suffix}")
    return 0 if passed == len(results) else 1
