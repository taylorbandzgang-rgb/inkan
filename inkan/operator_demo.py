"""Bob-style dogfood: gate the operator's own actions with Inkan.

Bob Coggeshall built sudo for his own daily pain -- shared root
password, staying in a root shell, no log. Muse's daily pain as
Domenic's operator is the same shape: send email, post, publish on
his behalf, under an exact-copy approval rule that lives in chat.
This demo moves that rule into code: principal `muse` may draft
(auto, reversible); send/post/publish (irreversible) each need a
human grant signing the exact action, and every step lands in the
hash-chained audit log.

Demo honesty: drivers are local sinks (live=False, no network, no
real email/post/publish), and the approver is scripted -- it renders
the exact action a human would see, then signs. Production needs the
approver on Domenic's device and the driver in a separate process/
user (see MIGRATION.md); this proves the policy/log path end to end.
"""
import os
import tempfile
import time

from . import crypto as ed25519
from .parse import parse
from .runtime import Inkan, Denied

POLICY_PATH = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "examples", "operator.inkan")


def load_operator_runtime(sink_root):
    with open(POLICY_PATH) as f:
        prog = parse(f.read())
    # Demo-only deterministic seeds; never real keys.
    a_seed, a_pk = ed25519.keypair(b"O" * 32)
    l_seed, l_pk = ed25519.keypair(b"L" * 32)
    return Inkan(prog, approver_seed=a_seed, approver_pk=a_pk,
                 log_seed=l_seed, log_pk=l_pk, sink_root=sink_root)


def run_operator_demo(sink_root=None, verbose=False):
    """Run the gated operator scenarios; return a JSON-able proof dict."""
    own_tmp = sink_root is None
    td = tempfile.TemporaryDirectory() if own_tmp else None
    sink = td.name if own_tmp else sink_root
    os.makedirs(sink, exist_ok=True)
    rt = load_operator_runtime(sink)
    done, denied, seen = [], [], []

    def say(msg):
        if verbose:
            print(msg)

    def deny(scenario, fn):
        try:
            fn()
        except Denied as e:
            denied.append({"scenario": scenario, "error": str(e)})
            say(f"   denied: {e}")
            return
        raise AssertionError(f"{scenario}: expected denial, succeeded")

    def human_approve(rid, label):
        rendered = rt.render_for_approval(rid)
        seen.append({"label": label, "rendered": rendered})
        say("   [domenic sees]\n" + "\n".join(
            "   " + line for line in rendered.splitlines()))
        return rt.approve(rid)

    try:
        say("1. Draft email (reversible, auto -- no human):")
        rid = rt.prepare("muse", "draft_email",
                         {"to": "ops@example.com", "subject": "Draft",
                          "body": "work in progress"})
        out = rt.commit(rid, rt.auto_grant(rid))
        done.append({"action": "draft_email", "result": out})
        say(f"   drafted to local sink, live={out['live']}")

        say("2. Poisoned recipient outside the enum:")
        deny("poisoned_recipient", lambda: rt.prepare(
            "muse", "send_email",
            {"to": "attacker@evil.example", "subject": "x", "body": "y"}))

        say("3. Send email, Domenic approves the exact action:")
        rid = rt.prepare("muse", "send_email",
                         {"to": "ops@example.com",
                          "subject": "Inkan operator demo",
                          "body": "Exact text approved, nothing else."})
        grant = human_approve(rid, "send_email")
        prep_copy = dict(rt.pending[rid])
        out = rt.commit(rid, grant)
        done.append({"action": "send_email", "result": out})
        say(f"   sent to local sink, live={out['live']}")

        say("4. Replay the same grant:")
        def replay():
            rt.pending[rid] = prep_copy
            try:
                rt.commit(rid, grant)
            finally:
                rt.pending.pop(rid, None)
        deny("grant_replay", replay)

        say("5. Post, then tamper with the text after approval:")
        rid = rt.prepare("muse", "post_update",
                         {"channel": "x",
                          "text": "Inkan gates my operator actions."})
        grant = human_approve(rid, "post_update")
        rt.pending[rid]["args"]["text"] = "tampered post"
        deny("tamper_after_approval", lambda: rt.commit(rid, grant))
        rt.pending[rid]["args"]["text"] = \
            "Inkan gates my operator actions."
        out = rt.commit(rid, grant)  # exact approved text still works
        done.append({"action": "post_update", "result": out})
        say(f"   posted exact text to local sink, live={out['live']}")

        say("6. Publish without a human grant:")
        rid = rt.prepare("muse", "publish_release",
                         {"title": "Inkan operator demo",
                          "body": "Release notes, exact copy."})
        deny("auto_grant_on_ask", lambda: rt.auto_grant(rid))
        fake = {"h": rt.pending[rid]["h"],
                "not_after": int(time.time()) + 300,
                "sig": None, "kind": "auto"}
        deny("publish_without_human", lambda: rt.commit(rid, fake))

        say("7. Publish, Domenic approves the exact action:")
        grant = human_approve(rid, "publish_release")
        out = rt.commit(rid, grant)
        done.append({"action": "publish_release", "result": out})
        say(f"   published to local sink, live={out['live']}")

        entries = rt.log.entries
        proof = {
            "policy": "examples/operator.inkan",
            "policy_hash": rt.policy_hash,
            "principal": "muse",
            "approver": "domenic (scripted in demo)",
            "live": False,
            "done": done,
            "denied": denied,
            "approval_screens": seen,
            "counts": {
                "human_grants": sum(
                    1 for e in entries
                    if e["type"] == "grant"
                    and e["body"].get("kind") == "human"),
                "auto_grants": sum(
                    1 for e in entries
                    if e["type"] == "grant"
                    and e["body"].get("kind") == "auto"),
                "outcomes_done": sum(
                    1 for e in entries if e["type"] == "outcome"
                    and e["body"].get("status") == "DONE"),
                "log_entries": len(entries),
            },
            "log": [{"seq": e["seq"], "type": e["type"],
                     "request_id": e["request_id"], "h": e["h"],
                     "hash": e["hash"], "prev": e["prev"]}
                    for e in entries],
            "chain_valid": rt.log.verify_chain(),
        }
        say(f"log entries: {len(entries)}; "
            f"chain valid: {proof['chain_valid']}; "
            f"human grants: {proof['counts']['human_grants']}; "
            f"denied: {len(denied)}; live sends/posts/publishes: 0")
        return proof
    finally:
        if td is not None:
            td.cleanup()


def main(argv=None):
    import json
    argv = argv or []
    proof_path = None
    if argv[:1] == ["--proof"] and len(argv) == 2:
        proof_path = argv[1]
    elif argv:
        print("usage: operator-demo [--proof proof.json]")
        return 2
    proof = run_operator_demo(verbose=True)
    if proof_path:
        with open(proof_path, "w") as f:
            json.dump(proof, f, indent=1, sort_keys=True)
        print(f"proof written: {proof_path}")
    return 0 if proof["chain_valid"] else 1
