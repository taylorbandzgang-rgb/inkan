"""Trusted approver + rehearsal signer (approval solution prototype).

Two separate trust roles, neither in the agent process in a real
deployment (separate OS user / device; here separate objects with
separate seeds so the boundary is testable):

TrustedApprover -- Domenic's device. Receives only strict canonical
approval-request bytes, re-derives the action hash, checks it
against a PINNED policy hash and pinned wallet allowlists, renders
the exact fields from those bytes (controls/bidi escaped, full
addresses), and signs a grant only if the human confirmation
returns the exact hash that was rendered. Agent-supplied display
text is never rendered: there is no field for it.

RehearsalSigner -- worthless-token signer gate. Holds NO EVM key,
NO seed phrase, NO funds, makes NO network call. It re-verifies
the human grant against the exact prepared action and pinned
policy, converts the amount to base units with Decimal (verified
decimals), reserves a persistent nonce, and produces a clearly
labelled fake signature/tx hash. Swapping in a real signer means
replacing _sign() with hardware/separate-user signing of the same
verified payload -- after outside review, never before.
"""
import time
from decimal import Decimal, InvalidOperation

from . import crypto as ed25519
from .drivers import validate_wallet_args, DriverDenied
from .ir import canon, load_strict, sha256_hex

_REQUEST_FIELDS = {"version", "policy_hash", "request_id", "principal",
                   "action", "args", "plan", "h", "expires_in_s"}


class ApproverDenied(Exception):
    pass


def escape_display(text):
    """Make invisible/format characters visible on the approval
    screen: controls, bidi overrides, zero-width -- the characters
    that make a displayed recipient differ from the signed one."""
    out = []
    for ch in str(text):
        o = ord(ch)
        if o < 0x20 or o == 0x7f or 0x200b <= o <= 0x200f \
                or 0x202a <= o <= 0x202e or 0x2066 <= o <= 0x2069 \
                or o == 0xfeff:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    return "".join(out)


def action_hash(version, policy_hash, request_id, principal, action,
                args, plan):
    return sha256_hex(canon({
        "version": version, "policy_hash": policy_hash,
        "request_id": request_id, "principal": principal,
        "action": action, "args": args, "plan": plan}))


class TrustedApprover:
    def __init__(self, seed, *, pinned_policy_hash, chain_names=None,
                 wallet_allowlist=None, max_expires_s=300):
        self.seed, self.pk = ed25519.keypair(seed)
        self.pinned_policy_hash = pinned_policy_hash
        self.chain_names = chain_names or {}
        # {"chain": {...}, "token": {...}, "contract": {...},
        #  "to": {...}, "spender": {...}} -- pinned on the device,
        # not taken from the request.
        self.wallet_allowlist = wallet_allowlist or {}
        self.max_expires_s = max_expires_s

    def _parse(self, request_bytes):
        try:
            req = load_strict(request_bytes.decode("utf-8"))
        except Exception as e:
            raise ApproverDenied(f"approval request is not strict "
                                 f"canonical JSON: {e}")
        if not isinstance(req, dict) or set(req) != _REQUEST_FIELDS:
            raise ApproverDenied(
                "approval request has unknown/missing fields "
                f"{sorted(req) if isinstance(req, dict) else req!r}; "
                "refusing (no display text is ever accepted)")
        if canon(req) != request_bytes:
            raise ApproverDenied("approval request is not in "
                                 "canonical form; refusing")
        if req["policy_hash"] != self.pinned_policy_hash:
            raise ApproverDenied(
                "policy hash does not match the hash pinned on this "
                "device; refusing (policy changed or wrong policy)")
        h = action_hash(req["version"], req["policy_hash"],
                        req["request_id"], req["principal"],
                        req["action"], req["args"], req["plan"])
        if h != req["h"]:
            raise ApproverDenied("action hash mismatch: the bytes do "
                                 "not hash to the claimed h; refusing")
        if not isinstance(req["expires_in_s"], int) \
                or not (0 < req["expires_in_s"] <= self.max_expires_s):
            raise ApproverDenied("expiry outside device limit; refusing")
        plan_args = req["plan"].get("args", {})
        for field, allowed in self.wallet_allowlist.items():
            if field in plan_args and str(plan_args[field]) not in allowed:
                raise ApproverDenied(
                    f"{field}={plan_args[field]!r} is not in the "
                    f"allowlist pinned on this device; refusing")
        return req

    def render(self, request_bytes):
        """Exact-action screen, rendered only from verified bytes."""
        req = self._parse(request_bytes)
        plan, pa = req["plan"], req["plan"].get("args", {})
        lines = ["APPROVE EXACT ACTION?",
                 f"principal: {escape_display(req['principal'])}",
                 f"action: {escape_display(req['action'])}",
                 f"write: {escape_display(plan.get('resource'))}."
                 f"{escape_display(plan.get('op'))}"]
        if "chain" in pa:
            name = self.chain_names.get(str(pa["chain"]), "unknown chain")
            lines.append(f"chain: {escape_display(name)} "
                         f"(id {escape_display(pa['chain'])})")
        for k in sorted(pa):
            if k == "chain":
                continue
            lines.append(f"{k}: {escape_display(pa[k])}")
        lines.append("IRREVERSIBLE" if plan.get("op") in
                     ("send", "approve") else "reversible")
        lines.append(f"expires in: {req['expires_in_s']}s")
        lines.append(f"action hash: {req['h']}")
        return "\n".join(lines)

    def approve(self, request_bytes, confirm):
        """confirm(rendered, h) must return the exact h rendered --
        a blind yes cannot sign. Returns the human grant."""
        rendered = self.render(request_bytes)
        req = self._parse(request_bytes)
        if confirm(rendered, req["h"]) != req["h"]:
            raise ApproverDenied("human did not confirm the exact "
                                 "rendered hash; nothing signed")
        not_after = int(time.time()) + req["expires_in_s"]
        msg = canon({"h": req["h"], "not_after": not_after})
        return {"h": req["h"], "not_after": not_after,
                "sig": ed25519.sign(self.seed, msg).hex(),
                "kind": "human"}


class RehearsalSigner:
    """Worthless-token signer gate. live=False always."""

    def __init__(self, seed, *, approver_pk, pinned_policy_hash,
                 wallet_allowlist, decimals=18, state_store=None,
                 max_gas_price_wei=10**12, max_gas_limit=100_000):
        # Rehearsal Ed25519 seed ONLY -- not an EVM key, controls
        # nothing, labelled in every output.
        self.seed, self.pk = ed25519.keypair(seed)
        self.approver_pk = approver_pk
        self.pinned_policy_hash = pinned_policy_hash
        self.wallet_allowlist = wallet_allowlist
        self.decimals = decimals
        self.state_store = state_store
        self.max_gas_price_wei = max_gas_price_wei
        self.max_gas_limit = max_gas_limit
        self.records = []

    def _nonce(self):
        if self.state_store is None:
            return len(self.records)
        used = self.state_store.events("signer_nonce")
        nonce = (max(used) + 1) if used else 0
        # Reserve + fsync BEFORE signing: a crash burns the nonce,
        # never reuses it.
        self.state_store.append("signer_nonce", nonce)
        return nonce

    def execute(self, resource, op, args, context=None):
        err = validate_wallet_args(op, args)
        if err:
            raise DriverDenied(err)
        for field, allowed in self.wallet_allowlist.items():
            if field in args and str(args[field]) not in allowed:
                raise DriverDenied(
                    f"signer: {field}={args[field]!r} not in pinned "
                    f"allowlist; refusing to sign")
        try:
            amount = Decimal(str(args["amount"]))
        except InvalidOperation:
            raise DriverDenied("signer: amount is not a decimal")
        scaled = amount * (Decimal(10) ** self.decimals)
        if scaled != scaled.to_integral_value():
            raise DriverDenied(
                f"signer: amount {amount} has more than "
                f"{self.decimals} decimal places; refusing "
                f"(base-unit conversion must be exact)")
        base_units = int(scaled)
        if op in ("send", "approve"):
            if not context:
                raise DriverDenied("signer: no grant context; "
                                   "refusing to sign")
            prep, grant = context["prep"], context["grant"]
            if prep["policy_hash"] != self.pinned_policy_hash:
                raise DriverDenied("signer: policy hash not pinned; "
                                   "refusing")
            h = action_hash(prep["version"], prep["policy_hash"],
                            prep["request_id"], prep["principal"],
                            prep["action"], prep["args"], prep["plan"])
            if h != prep["h"] or grant.get("h") != h:
                raise DriverDenied("signer: grant does not match the "
                                   "exact action (I1); refusing")
            if prep["plan"]["args"] != args or prep["plan"]["op"] != op:
                raise DriverDenied("signer: plan presented to signer "
                                   "differs from approved plan; "
                                   "refusing")
            if grant.get("kind") != "human" or not grant.get("sig"):
                raise DriverDenied("signer: irreversible op needs a "
                                   "human grant (I6); refusing")
            if time.time() > grant["not_after"]:
                raise DriverDenied("signer: grant expired; refusing")
            msg = canon({"h": h, "not_after": grant["not_after"]})
            if not ed25519.verify(self.approver_pk, msg,
                                  bytes.fromhex(grant["sig"])):
                raise DriverDenied("signer: bad approver signature; "
                                   "refusing")
        nonce = self._nonce()
        payload = {
            "driver": "rehearsal-signer", "live": False,
            "worthless_rehearsal": True, "network": False,
            "funds_moved": 0, "evm_key_held": False,
            "op": op, "chain": args.get("chain"),
            "token": args.get("token"), "contract": args.get("contract"),
            "to": args.get("to"), "spender": args.get("spender"),
            "amount": str(args["amount"]),
            "base_units": str(base_units), "decimals": self.decimals,
            "nonce": nonce,
            "max_gas_price_wei": self.max_gas_price_wei,
            "max_gas_limit": self.max_gas_limit,
            "grant_h": context["grant"]["h"] if context else None,
        }
        payload = {k: v for k, v in payload.items() if v is not None}
        # Fake signature over the exact payload; verifies with the
        # rehearsal public key and authorizes nothing on any chain.
        payload["rehearsal_sig"] = ed25519.sign(
            self.seed, canon(payload)).hex()
        payload["fake_tx_hash"] = "0x" + sha256_hex(canon(payload))
        self.records.append(payload)
        return payload
