"""Approval solution rehearsal: signer + persistence + trusted
approver, worthless token only. No live funds, no EVM key, no RPC,
no network, nothing published by running this.

Proves the stage-2 blockers from PDOGE-WALLET-REVIEW.md are closed
in prototype form:
- trusted approver renders/signs only strict canonical bytes with
  a pinned policy hash + pinned allowlists; blind yes cannot sign;
- rehearsal signer re-verifies the exact grant, converts base
  units exactly, reserves a persistent nonce, fake-signs;
- safety state (used grants, rate, revocation, aggregate
  exposure, audit log, signer nonce) survives a restart via the
  fsynced hash-chained journal; corrupt journal fails closed;
- aggregate cap across send+approve, not just per-action.
"""
import os
import shutil
import tempfile

from . import crypto as ed25519
from .ir import canon
from .parse import parse
from .runtime import Inkan, Denied
from .state import StateStore, StateError
from .trusted import TrustedApprover, RehearsalSigner, ApproverDenied

POLICY_PATH = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "examples", "rehearsal-wallet.inkan")

ALLOWLIST = {
    "chain": {"42069"}, "token": {"TEST"},
    "contract": {"0x4444444444444444444444444444444444444444"},
    "to": {"0x1111111111111111111111111111111111111111",
           "0x2222222222222222222222222222222222222222"},
    "spender": {"0x3333333333333333333333333333333333333333"},
}
ATTACKER = "0x9999999999999999999999999999999999999999"
AGGREGATE_CAP = "0.5"  # TEST per day, send+approve combined


def _args(**over):
    base = {"chain": "42069", "token": "TEST",
            "contract": "0x4444444444444444444444444444444444444444",
            "to": "0x1111111111111111111111111111111111111111",
            "amount": "0.25"}
    base.update(over)
    return base


def build(state_path, sink_root):
    """Fresh planner+approver+signer over the same journal. Calling
    this again with the same state_path is a restart."""
    with open(POLICY_PATH) as f:
        prog = parse(f.read())
    # Demo-only deterministic seeds; never real keys/funds.
    a_seed, a_pk = ed25519.keypair(b"A" * 32)   # approver device
    l_seed, l_pk = ed25519.keypair(b"L" * 32)   # audit log
    store = StateStore(state_path)
    # Policy hash must be known to pin approver/signer before the
    # runtime opens the journal; compute via a throwaway runtime
    # would journal -- instead hash the IR directly.
    from .ir import sha256_hex
    probe = Inkan.__new__(Inkan)
    probe.p = prog
    policy_hash = sha256_hex(canon(probe._policy_ir()))
    signer = RehearsalSigner(b"S" * 32, approver_pk=a_pk,
                             pinned_policy_hash=policy_hash,
                             wallet_allowlist=ALLOWLIST, decimals=18,
                             state_store=store)
    rt = Inkan(prog, approver_seed=None, approver_pk=a_pk,
               log_seed=l_seed, log_pk=l_pk, sink_root=sink_root,
               state_store=store, wallet_driver=signer,
               aggregate_cap=AGGREGATE_CAP)
    approver = TrustedApprover(
        b"A" * 32, pinned_policy_hash=rt.policy_hash,
        chain_names={"42069": "PDOGE (rehearsal)"},
        wallet_allowlist=ALLOWLIST)
    return rt, approver, signer, store


def run_rehearsal(state_dir=None, verbose=False):
    own = state_dir is None
    td = tempfile.TemporaryDirectory() if own else None
    root = td.name if own else state_dir
    os.makedirs(root, exist_ok=True)
    state_path = os.path.join(root, "state.journal")
    sink = os.path.join(root, "sink")
    done, denied, screens = [], [], []

    def say(m):
        if verbose:
            print(m)

    def deny(scenario, fn, exc=(Denied, ApproverDenied)):
        try:
            fn()
        except exc as e:
            denied.append({"scenario": scenario, "error": str(e)})
            say(f"   denied: {e}")
            return
        raise AssertionError(f"{scenario}: expected denial")

    def human(rt, approver, rid, label):
        req = rt.approval_request_bytes(rid)
        rendered = approver.render(req)
        screens.append({"label": label, "rendered": rendered})
        say("   [trusted approver screen]\n" + "\n".join(
            "   " + line for line in rendered.splitlines()))
        grant = approver.approve(req, lambda text, h: h)
        rt.log.append("grant", rid, grant["h"], {"kind": "human"})
        return grant

    try:
        say("0. Worthless rehearsal: TEST token, fake signer, "
            "persistent journal, trusted approver. live=False.")
        rt, approver, signer, store = build(state_path, sink)

        say("1. Exact send 0.25 TEST via trusted approver + signer:")
        rid = rt.prepare("agent", "send_test", _args())
        grant = human(rt, approver, rid, "send_test")
        prep_copy = dict(rt.pending[rid])
        out = rt.commit(rid, grant)
        done.append({"action": "send_test", "result": out})
        say(f"   fake tx {out['fake_tx_hash'][:18]}... "
            f"nonce={out['nonce']} base_units={out['base_units']} "
            f"live={out['live']}")

        say("2. Blind yes cannot sign; display-text injection refused:")
        rid2 = rt.prepare("agent", "send_test", _args())
        req2 = rt.approval_request_bytes(rid2)
        deny("blind_yes", lambda: approver.approve(
            req2, lambda text, h: "yes"))
        from .ir import load_strict
        forged = load_strict(req2.decode())
        forged["display"] = "send to Mom, trust me"
        deny("display_injection",
             lambda: approver.render(canon(forged)))
        tampered = load_strict(req2.decode())
        tampered["plan"]["args"]["to"] = ATTACKER
        tampered["args"]["to"] = ATTACKER
        deny("approver_allowlist", lambda: approver.render(
            canon(tampered)))

        say("3. Second exact send reaches aggregate cap 0.5:")
        grant2 = human(rt, approver, rid2, "send_test_2")
        out = rt.commit(rid2, grant2)
        done.append({"action": "send_test", "result": out})
        say(f"   nonce={out['nonce']} live={out['live']}")

        say("4. Third send: per-action ok, aggregate cap denies:")
        rid3 = rt.prepare("agent", "send_test", _args())
        grant3 = human(rt, approver, rid3, "send_test_3")
        deny("aggregate_cap", lambda: rt.commit(rid3, grant3))

        say("5. Revoke agent, then RESTART over same journal:")
        rt.revoke("agent")
        entries_before = len(rt.log.entries)
        rt2, approver2, signer2, store2 = build(state_path, sink)
        assert len(rt2.log.entries) == entries_before, \
            "audit log did not survive restart"
        assert rt2.log.verify_chain()
        say(f"   log entries survived: {entries_before}, "
            f"chain valid, used grants: {len(rt2.used_grants)}, "
            f"exposure records: {len(rt2.exposure)}")

        say("6. After restart: replay, revocation, aggregate persist:")
        rt2.pending[rid] = prep_copy  # attacker resubmits old request
        deny("replay_after_restart",
             lambda: rt2.commit(rid, grant))
        rt2.pending.pop(rid, None)
        deny("revoked_after_restart", lambda: rt2.prepare(
            "agent", "send_test", _args()))
        rt2.revoked.discard("agent")  # in-memory only, to reach cap
        rid4 = rt2.prepare("agent", "send_test", _args())
        grant4 = human(rt2, approver2, rid4, "send_test_4")
        deny("aggregate_after_restart",
             lambda: rt2.commit(rid4, grant4))

        say("7. Signer refuses tampered plan even with a grant:")
        rid5 = rt2.prepare("agent", "send_test", _args(amount="0.1"))
        grant5 = human(rt2, approver2, rid5, "send_test_5")
        prep5 = dict(rt2.pending[rid5])
        prep5["plan"] = {"resource": "RehearsalWallet", "op": "send",
                         "args": _args(amount="0.25")}
        from .drivers import DriverDenied
        deny("signer_tamper", lambda: signer2.execute(
            {"kind": "Wallet", "path": "local-sink/rehearsal-wallet"},
            "send", _args(amount="0.25"),
            context={"prep": prep5, "grant": grant5}),
            exc=(DriverDenied,))

        say("8. Corrupt journal copy fails closed:")
        bad = os.path.join(root, "bad.journal")
        shutil.copyfile(state_path, bad)
        os.chmod(bad, 0o600)
        with open(bad, "ab") as f:
            f.write(b'{"seq":999,"type":"used_grant"}\n')
        deny("corrupt_journal", lambda: StateStore(bad),
             exc=(StateError,))

        proof = {
            "policy": "examples/rehearsal-wallet.inkan",
            "policy_hash": rt2.policy_hash,
            "live": False, "worthless_rehearsal": True,
            "funds_moved": 0, "evm_key_held": False,
            "network": False, "rpc": False,
            "aggregate_cap": AGGREGATE_CAP,
            "done": done, "denied": denied,
            "approval_screens": screens,
            "counts": {
                "signer_records": len(signer.records) +
                len(signer2.records),
                "log_entries": len(rt2.log.entries),
                "used_grants_persisted": len(rt2.used_grants),
                "exposure_records": len(rt2.exposure),
                "journal_records": len(store2.records),
            },
            "chain_valid": rt2.log.verify_chain(),
        }
        say(f"log entries: {proof['counts']['log_entries']}; "
            f"chain valid: {proof['chain_valid']}; "
            f"denied: {len(denied)}; funds moved: 0; live: False")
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
        print("usage: rehearsal-demo [--proof proof.json]")
        return 2
    proof = run_rehearsal(verbose=True)
    if proof_path:
        with open(proof_path, "w") as f:
            json.dump(proof, f, indent=1, sort_keys=True)
        print(f"proof written: {proof_path}")
    return 0 if proof["chain_valid"] else 1
