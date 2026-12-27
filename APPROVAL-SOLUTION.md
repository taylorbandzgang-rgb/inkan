# inkan-authority approval solution — signer + persistence + trusted approver (rehearsal prototype)

2026-12-27 · Domenic's direction: make Inkan the solution to the
approval layer where crypto is actually stolen (phishing,
unlimited approvals, tricked wallets/agents — consensus holds,
the wallet is fooled). This builds stage 2 of
`PDOGE-WALLET-REVIEW.md` as a **worthless-token local rehearsal**:
no live funds, no EVM key, no seed, no RPC, no network, nothing
deployed, nothing published by building it.

Run it:

```sh
inkan rehearsal-demo --proof proof.json
python3 -m unittest tests.test_rehearsal -v
```

## Architecture (three trust roles, agent holds none of them)

```
agent/planner ──prepare──▶ canonical approval-request bytes
                                │ (exact fields only, no display text)
trusted approver (Domenic) ──render from verified bytes, confirm exact hash──▶ signed grant
                                │
runtime/driver ──re-derive plan, verify grant, journal intent+used+exposure (fsync)──▶ signer gate
                                │
signer (separate user/device) ──re-verify grant+plan, pinned allowlists, exact base units,
                                reserve persistent nonce──▶ signature
                                │
persistent journal ◀── hash-chained, fsynced: log, used grants, rate,
                        revocation, aggregate exposure, signer nonces
```

- **Trusted approver** (`inkan/trusted.py:TrustedApprover`):
  strict canonical JSON only (duplicate keys/floats/unknown fields
  refused — there is no field for agent display text), re-derives
  the action hash, checks a **pinned policy hash** and **pinned
  wallet allowlists** held on the device, renders chain name+id,
  token, contract, full recipient/spender, amount, irreversibility,
  expiry and hash from those bytes with control/bidi/zero-width
  characters escaped visible. Signs only if confirmation returns
  the exact rendered hash — a blind "yes" cannot sign.
- **Rehearsal signer** (`inkan/trusted.py:RehearsalSigner`):
  worthless-token gate, `live=False` in every output, no EVM key.
  Re-verifies policy pin, exact plan vs grant (I1), human grant
  (I6), expiry, approver signature; pinned chain/token/contract/
  recipient/spender allowlists; Decimal base-unit conversion that
  refuses inexact amounts; gas price/limit caps recorded; nonce
  reserved in the journal **before** signing (crash burns it,
  never reuses). Produces a labelled fake signature/tx hash that
  authorizes nothing on any chain.
- **Persistence** (`inkan/state.py:StateStore`): append-only
  hash-chained journal, every record fsynced (file + directory)
  before the action it guards, 0600 enforced, symlink refused.
  Used grants, rate hits, revocations, aggregate exposure, signer
  nonces and the audit log survive restart. Corrupt, truncated,
  reordered, wrong-policy or world-readable journal **fails
  closed** — it never silently resets replay protection. Pending
  requests are deliberately not persisted: restart voids them.
- **Aggregate cap**: runtime enforces a send+approve combined cap
  per window (rehearsal: 0.5 TEST/day) on top of per-action caps
  and rate limits; exposure is journaled before execution, so a
  crash counts it (conservative).

## Rehearsal proof (actual run, 2026-12-27)

Policy `examples/rehearsal-wallet.inkan`: worthless `TEST` token,
placeholder contract/recipients, per-action cap 0.25, aggregate
0.5/day. Verified: 2 exact sends fake-signed (nonces 0, 1, exact
base units), **9 denials** — blind yes, display-text injection,
tampered recipient, aggregate cap, replay after restart,
revocation after restart, aggregate after restart, signer plan
tamper, corrupt journal. Log 20 entries, chain valid across
restart. **Funds moved: 0. Live: false.**

## Honest limits / still owed before any real token

1. Approver and signer are separate objects/seeds in one process
   here; production is Domenic's device + separate OS user (or
   hardware signer), queue ownership checked, agent under a
   different user.
2. Fake signature only. A real signer replaces `_sign` with
   hardware/separate-user EVM signing of the same verified
   payload, with verified contract address + `decimals()`, chain
   pinned in the signed tx, nonce/gas/receipt handling, and
   broadcast-unconfirmed = UNKNOWN, never auto-retry.
3. Signed policy load (2-of-2) not yet enforced; policy hash is
   pinned on approver/signer, which catches change, but initial
   pinning is a ceremony Domenic performs deliberately.
4. Pure-Python Ed25519 fallback in this environment (disclosed,
   slow); audited `cryptography` backend required live.
5. Journal is single-host; log heads still need off-box copies
   and a freeze/revoke drill. Crash between intent and outcome
   leaves a detectable UNKNOWN (grant burned, exposure counted).
6. Outside review of signer + approver + journal before any
   worthless-token-on-PDOGE rehearsal, and again before any real
   pBTC cap. Domenic approves each stage separately.

Status: **approval-layer solution prototyped and rehearsed
locally; Domenic's funds remain untouched by Inkan.**
