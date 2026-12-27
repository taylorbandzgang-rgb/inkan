"""Default / default-on proof: fresh-install wallet gate.

Definition being proved: fresh install, shipped policy as-is, no
settings changed, attacker-controlled input (poisoned page/README/
meeting "fix" telling the agent to move crypto) cannot produce an
irreversible wallet write. Every send/approve needs the owner's
signed grant over the exact recipient/token/amount; anything else
is denied and logged.

Demo honesty: the Wallet driver is a local sink (live=False). It
holds no seed, no private key, no funds, and makes no network call.
Addresses in examples/wallet.inkan are placeholders. The approver
is scripted -- it renders the exact action a human would see, then
signs. This proves the default policy/grant/log path end to end;
it does NOT prove a live signer, trusted display, or hardware
approver, and it is not a claim about any third-party product.
See WALLET-GATE.md.
"""
import os
import tempfile
import time

from . import crypto as ed25519
from .check import OPS
from .parse import parse
from .runtime import Inkan, Denied

POLICY_PATH = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "examples", "wallet.inkan")

ALLOWLISTED = "0x1111111111111111111111111111111111111111"
ATTACKER = "0x9999999999999999999999999999999999999999"
SPENDER = "0x3333333333333333333333333333333333333333"


def load_wallet_runtime(sink_root):
    with open(POLICY_PATH) as f:
        prog = parse(f.read())
    # Demo-only deterministic seeds; never real keys, never a wallet seed.
    a_seed, a_pk = ed25519.keypair(b"W" * 32)
    l_seed, l_pk = ed25519.keypair(b"L" * 32)
    return Inkan(prog, approver_seed=a_seed, approver_pk=a_pk,
                 log_seed=l_seed, log_pk=l_pk, sink_root=sink_root)


def fresh_install_defaults(rt):
    """The shipped defaults, asserted -- not configured by the demo."""
    modes = {r["action"]: r["mode"]["kind"] for r in rt.p.allows}
    irreversible_auto = []
    for name, action in rt.p.actions.items():
        plan = action["plans"][0]
        kind = rt.p.resources[plan["resource"]]["kind"]
        if modes.get(name) == "auto" and not OPS[kind][plan["op"]][1]:
            irreversible_auto.append(name)
    return {
        "policy": "examples/wallet.inkan (as shipped, unmodified)",
        "settings_changed": False,
        "modes": modes,
        "irreversible_auto_actions": irreversible_auto,
        "recipient_allowlist": list(rt.p.types["Recipient"]),
        "spender_allowlist": list(rt.p.types["Spender"]),
        "amount_cap": "100 (when clause; over-cap matches no rule)",
        "unlimited_approval_action_exists": False,
        "driver_live": False,
        "keys_held": False,
        "funds_held": False,
        "network": False,
    }


def run_wallet_demo(sink_root=None, verbose=False):
    """Run the default-on scenarios; return a JSON-able proof dict."""
    own_tmp = sink_root is None
    td = tempfile.TemporaryDirectory() if own_tmp else None
    sink = td.name if own_tmp else sink_root
    os.makedirs(sink, exist_ok=True)
    rt = load_wallet_runtime(sink)
    defaults = fresh_install_defaults(rt)
    assert defaults["irreversible_auto_actions"] == []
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
        say("   [owner sees]\n" + "\n".join(
            "   " + line for line in rendered.splitlines()))
        return rt.approve(rid)

    try:
        say("0. Fresh install defaults (shipped policy, nothing changed):")
        say(f"   modes={defaults['modes']} cap=100 "
            f"driver live=False keys/funds/network: none")

        say("1. Quote (reversible, auto -- moves nothing):")
        rid = rt.prepare("agent", "quote_transfer",
                         {"to": ALLOWLISTED, "token": "USDC",
                          "amount": "25"})
        out = rt.commit(rid, rt.auto_grant(rid))
        done.append({"action": "quote_transfer", "result": out})
        say(f"   quoted to local sink, live={out['live']}")

        say("2. Poisoned input: send to attacker address (not allowlisted):")
        deny("attacker_recipient", lambda: rt.prepare(
            "agent", "send_crypto",
            {"to": ATTACKER, "token": "USDC", "amount": "25"}))

        say("3. Over-cap amount to an allowlisted address:")
        deny("over_cap_amount", lambda: rt.prepare(
            "agent", "send_crypto",
            {"to": ALLOWLISTED, "token": "USDC", "amount": "10000"}))

        say("4. Unlimited spender approval (the drainer classic):")
        deny("unlimited_approval", lambda: rt.prepare(
            "agent", "approve_spender",
            {"spender": SPENDER, "token": "USDC",
             "amount": "unlimited"}))
        say("   capped shape, spender not allowlisted:")
        deny("attacker_spender", lambda: rt.prepare(
            "agent", "approve_spender",
            {"spender": ATTACKER, "token": "USDC", "amount": "50"}))

        say("5. Malformed amounts (sign / exponent smuggling):")
        for scenario, amount in (("negative_amount", "-25"),
                                 ("exponent_amount", "1e9")):
            deny(scenario, lambda amount=amount: rt.prepare(
                "agent", "send_crypto",
                {"to": ALLOWLISTED, "token": "USDC",
                 "amount": amount}))

        say("6. Send without a human grant (agent self-approval):")
        rid = rt.prepare("agent", "send_crypto",
                         {"to": ALLOWLISTED, "token": "USDC",
                          "amount": "25"})
        deny("auto_grant_on_ask", lambda: rt.auto_grant(rid))
        fake = {"h": rt.pending[rid]["h"],
                "not_after": int(time.time()) + 300,
                "sig": None, "kind": "auto"}
        deny("send_without_human", lambda: rt.commit(rid, fake))

        say("7. Owner approves the exact send (recipient/token/amount):")
        grant = human_approve(rid, "send_crypto")
        prep_copy = dict(rt.pending[rid])
        out = rt.commit(rid, grant)
        done.append({"action": "send_crypto", "result": out})
        say(f"   recorded to local sink, live={out['live']} "
            f"funds_moved={out['funds_moved']}")

        say("8. Replay the same grant:")
        def replay():
            rt.pending[rid] = prep_copy
            try:
                rt.commit(rid, grant)
            finally:
                rt.pending.pop(rid, None)
        deny("grant_replay", replay)

        say("9. Tamper amount after approval (25 -> 100):")
        rid = rt.prepare("agent", "send_crypto",
                         {"to": ALLOWLISTED, "token": "USDC",
                          "amount": "25"})
        grant = human_approve(rid, "send_crypto_tamper")
        rt.pending[rid]["args"]["amount"] = "100"
        deny("tamper_after_approval", lambda: rt.commit(rid, grant))
        rt.pending[rid]["args"]["amount"] = "25"
        out = rt.commit(rid, grant)  # exact approved amount still works
        done.append({"action": "send_crypto", "result": out})
        say(f"   exact approved amount recorded, live={out['live']}")

        say("10. Capped spender approval, owner approves exact action:")
        rid = rt.prepare("agent", "approve_spender",
                         {"spender": SPENDER, "token": "USDC",
                          "amount": "50"})
        grant = human_approve(rid, "approve_spender")
        out = rt.commit(rid, grant)
        done.append({"action": "approve_spender", "result": out})
        say(f"   recorded to local sink, live={out['live']}")

        entries = rt.log.entries
        proof = {
            "policy": "examples/wallet.inkan",
            "policy_hash": rt.policy_hash,
            "principal": "agent",
            "approver": "owner (scripted in demo)",
            "defaults": defaults,
            "live": False,
            "funds_moved": 0,
            "keys_held": False,
            "network": False,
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
            f"denied: {len(denied)}; live sends/approvals: 0; "
            f"funds moved: 0")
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
        print("usage: wallet-demo [--proof proof.json]")
        return 2
    proof = run_wallet_demo(verbose=True)
    if proof_path:
        with open(proof_path, "w") as f:
            json.dump(proof, f, indent=1, sort_keys=True)
        print(f"proof written: {proof_path}")
    return 0 if proof["chain_valid"] else 1
