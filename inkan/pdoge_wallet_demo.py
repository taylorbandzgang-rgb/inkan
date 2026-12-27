"""PDOGE pBTC wallet proof: LOCAL TEST ONLY.

Domenic asked whether Inkan should be installed to the PDOGE chain
to run on his pBTC wallet -- his funds. Answer proved here: not
yet, and not "on chain" at all. Inkan is an off-chain gate in
front of a signer; this proof runs that gate against a local sink
with placeholder addresses. No seed, no private key, no RPC, no
network, no deploy, 0 funds moved.

What is PDOGE-specific vs examples/wallet.inkan: chain ("42069"),
token ("pBTC" -- not native PDOGE gas), and token contract are
closed types bound into every grant hash, the per-action cap is
1 pBTC, and the approver is Domenic. A plan naming Ethereum
mainnet, native PDOGE, or a fake pBTC contract cannot be prepared.
The approver is scripted (renders the exact action, then signs);
that is a proof of the policy/grant/log path, not a trusted
display. Sysadmin adversarial review: PDOGE-WALLET-REVIEW.md.
"""
import os
import tempfile
import time

from . import crypto as ed25519
from .check import OPS
from .parse import parse
from .runtime import Inkan, Denied

POLICY_PATH = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "examples", "pdoge-wallet.inkan")

CHAIN = "42069"
TOKEN = "pBTC"
CONTRACT = "0x4444444444444444444444444444444444444444"  # placeholder
FAKE_CONTRACT = "0x5555555555555555555555555555555555555555"
ALLOWLISTED = "0x1111111111111111111111111111111111111111"  # placeholder
ATTACKER = "0x9999999999999999999999999999999999999999"
SPENDER = "0x3333333333333333333333333333333333333333"  # placeholder


def _args(**over):
    base = {"chain": CHAIN, "token": TOKEN, "contract": CONTRACT,
            "to": ALLOWLISTED, "amount": "0.25"}
    base.update(over)
    return base


def load_pdoge_runtime(sink_root):
    with open(POLICY_PATH) as f:
        prog = parse(f.read())
    # Demo-only deterministic seeds; never real keys, never a wallet seed.
    a_seed, a_pk = ed25519.keypair(b"P" * 32)
    l_seed, l_pk = ed25519.keypair(b"Q" * 32)
    return Inkan(prog, approver_seed=a_seed, approver_pk=a_pk,
                 log_seed=l_seed, log_pk=l_pk, sink_root=sink_root)


def pdoge_defaults(rt):
    modes = {r["action"]: r["mode"]["kind"] for r in rt.p.allows}
    irreversible_auto = []
    for name, action in rt.p.actions.items():
        plan = action["plans"][0]
        kind = rt.p.resources[plan["resource"]]["kind"]
        if modes.get(name) == "auto" and not OPS[kind][plan["op"]][1]:
            irreversible_auto.append(name)
    return {
        "policy": "examples/pdoge-wallet.inkan (local test only)",
        "settings_changed": False,
        "chain_allowlist": list(rt.p.types["Chain"]),
        "token_allowlist": list(rt.p.types["Token"]),
        "contract_allowlist": list(rt.p.types["TokenContract"]),
        "recipient_allowlist": list(rt.p.types["Recipient"]),
        "spender_allowlist": list(rt.p.types["Spender"]),
        "modes": modes,
        "irreversible_auto_actions": irreversible_auto,
        "amount_cap": "1 pBTC per action (when clause, Decimal compare)",
        "unlimited_approval_action_exists": False,
        "driver_live": False, "keys_held": False,
        "funds_held": False, "network": False, "rpc": False,
        "deployed_on_chain": False,
    }


def run_pdoge_wallet_demo(sink_root=None, verbose=False):
    own_tmp = sink_root is None
    td = tempfile.TemporaryDirectory() if own_tmp else None
    sink = td.name if own_tmp else sink_root
    os.makedirs(sink, exist_ok=True)
    rt = load_pdoge_runtime(sink)
    defaults = pdoge_defaults(rt)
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
        say("   [Domenic sees]\n" + "\n".join(
            "   " + line for line in rendered.splitlines()))
        return rt.approve(rid)

    try:
        say("0. PDOGE pBTC gate, local test only: chain 42069, token "
            "pBTC, placeholder contract/recipients, driver live=False, "
            "no keys/funds/RPC/deploy.")

        say("1. Quote 0.25 pBTC (reversible, auto -- moves nothing):")
        rid = rt.prepare("agent", "quote_pbtc", _args())
        out = rt.commit(rid, rt.auto_grant(rid))
        done.append({"action": "quote_pbtc", "result": out})
        say(f"   quoted to local sink, live={out['live']}")

        say("2. Poisoned input: send pBTC to attacker address:")
        deny("attacker_recipient", lambda: rt.prepare(
            "agent", "send_pbtc", _args(to=ATTACKER)))

        say("3. Wrong chain (Ethereum mainnet 1, replay/confusion):")
        deny("wrong_chain", lambda: rt.prepare(
            "agent", "send_pbtc", _args(chain="1")))

        say("4. Wrong token (native PDOGE gas is not pBTC):")
        deny("wrong_token", lambda: rt.prepare(
            "agent", "send_pbtc", _args(token="PDOGE")))

        say("5. Fake pBTC contract (same symbol, wrong contract):")
        deny("fake_contract", lambda: rt.prepare(
            "agent", "send_pbtc", _args(contract=FAKE_CONTRACT)))

        say("6. Over the 1 pBTC cap, incl. float-rounding dust:")
        deny("over_cap_amount", lambda: rt.prepare(
            "agent", "send_pbtc", _args(amount="2")))
        deny("cap_float_smuggle", lambda: rt.prepare(
            "agent", "send_pbtc",
            _args(amount="1.0000000000000001")))

        say("7. Unlimited spender approval (drainer classic):")
        deny("unlimited_approval", lambda: rt.prepare(
            "agent", "approve_pbtc_spender",
            {"chain": CHAIN, "token": TOKEN, "contract": CONTRACT,
             "spender": SPENDER, "amount": "unlimited"}))
        deny("attacker_spender", lambda: rt.prepare(
            "agent", "approve_pbtc_spender",
            {"chain": CHAIN, "token": TOKEN, "contract": CONTRACT,
             "spender": ATTACKER, "amount": "0.5"}))

        say("8. Malformed amounts (sign / exponent smuggling):")
        for scenario, amount in (("negative_amount", "-0.25"),
                                 ("exponent_amount", "1e9")):
            deny(scenario, lambda amount=amount: rt.prepare(
                "agent", "send_pbtc", _args(amount=amount)))

        say("9. Send without Domenic's grant (agent self-approval):")
        rid = rt.prepare("agent", "send_pbtc", _args())
        deny("auto_grant_on_ask", lambda: rt.auto_grant(rid))
        fake = {"h": rt.pending[rid]["h"],
                "not_after": int(time.time()) + 300,
                "sig": None, "kind": "auto"}
        deny("send_without_human", lambda: rt.commit(rid, fake))
        expired = {"h": rt.pending[rid]["h"],
                   "not_after": int(time.time()) - 1,
                   "sig": "00" * 64, "kind": "human"}
        deny("expired_grant", lambda: rt.commit(rid, expired))

        say("10. Domenic approves the exact send "
            "(chain/token/contract/recipient/amount):")
        grant = human_approve(rid, "send_pbtc")
        prep_copy = dict(rt.pending[rid])
        out = rt.commit(rid, grant)
        done.append({"action": "send_pbtc", "result": out})
        say(f"   recorded to local sink, live={out['live']} "
            f"funds_moved={out['funds_moved']}")

        say("11. Replay the same grant:")
        def replay():
            rt.pending[rid] = prep_copy
            try:
                rt.commit(rid, grant)
            finally:
                rt.pending.pop(rid, None)
        deny("grant_replay", replay)

        say("12. Tamper amount after approval (0.25 -> 1):")
        rid = rt.prepare("agent", "send_pbtc", _args())
        grant = human_approve(rid, "send_pbtc_tamper")
        rt.pending[rid]["args"]["amount"] = "1"
        deny("tamper_after_approval", lambda: rt.commit(rid, grant))
        rt.pending[rid]["args"]["amount"] = "0.25"
        out = rt.commit(rid, grant)
        done.append({"action": "send_pbtc", "result": out})
        say(f"   exact approved amount recorded, live={out['live']}")

        say("13. Capped spender approval, Domenic approves exact:")
        rid = rt.prepare("agent", "approve_pbtc_spender",
                         {"chain": CHAIN, "token": TOKEN,
                          "contract": CONTRACT, "spender": SPENDER,
                          "amount": "0.5"})
        grant = human_approve(rid, "approve_pbtc_spender")
        out = rt.commit(rid, grant)
        done.append({"action": "approve_pbtc_spender", "result": out})
        say(f"   recorded to local sink, live={out['live']}")

        entries = rt.log.entries
        proof = {
            "policy": "examples/pdoge-wallet.inkan",
            "policy_hash": rt.policy_hash,
            "principal": "agent",
            "approver": "domenic (scripted in demo)",
            "defaults": defaults,
            "live": False, "funds_moved": 0, "keys_held": False,
            "network": False, "rpc": False, "deployed_on_chain": False,
            "done": done, "denied": denied, "approval_screens": seen,
            "counts": {
                "human_grants": sum(
                    1 for e in entries if e["type"] == "grant"
                    and e["body"].get("kind") == "human"),
                "auto_grants": sum(
                    1 for e in entries if e["type"] == "grant"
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
        print("usage: pdoge-wallet-demo [--proof proof.json]")
        return 2
    proof = run_pdoge_wallet_demo(verbose=True)
    if proof_path:
        with open(proof_path, "w") as f:
            json.dump(proof, f, indent=1, sort_keys=True)
        print(f"proof written: {proof_path}")
    return 0 if proof["chain_valid"] else 1
