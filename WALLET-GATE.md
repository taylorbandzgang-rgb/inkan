# Wallet gate — default / default-on proof

Crypto theft is the High-impact version of the approval flaw:
a poisoned page, fake meeting "fix", or injected instruction tells
an agent (or a person) to approve a tool *name* — and an unlimited
spender allowance or a transfer to an attacker address runs.
inkan-authority's answer is a signer gate: the agent can only
*describe* a transfer; a separate driver performs exactly what the
owner signed — recipient, token, amount — or nothing.

## What "default / default-on proof" means here

Fresh install, shipped policy as-is (`examples/wallet.inkan`),
**no settings changed**, attacker-controlled input. The proof
(`inkan wallet-demo`, `tests/test_wallet.py`) asserts the defaults
instead of configuring them:

| Default | Shipped value |
|---|---|
| Quote a transfer | `auto` (reversible, moves nothing) |
| Send crypto | `ask owner`, 5m expiry, 3/day |
| Approve a spender | `ask owner`, 5m expiry, 3/day |
| Recipients / spenders | closed allowlists (placeholder addresses) |
| Amount | capped at 100 by the rule's `when` clause; over-cap matches no rule (default deny) |
| Unlimited approval | no such action exists; `amount: "unlimited"` matches no rule |
| Driver | local sink, `live=False`, no seed/key/funds/network |

Scenarios proved end to end, each denial logged with a reason:
attacker recipient, over-cap amount, unlimited approval,
non-allowlisted spender, negative/exponent amount smuggling,
agent self-approval (auto grant + forged grant), grant replay,
and amount tampered after approval (25 → 100) — all denied.
Exact owner-approved send and capped spender approval record to
the local sink; the approval screen shows the exact
recipient/token/amount flagged IRREVERSIBLE. Log proof:
hash-chained, grant → intent → outcome, 0 live sends, 0 funds moved.

```sh
inkan check examples/wallet.inkan    # ok + NOT WIRED warnings (loud)
inkan doctor examples/wallet.inkan   # WalletDriver live=False verdict
inkan wallet-demo --proof proof.json # the proof above, machine-readable
```

The checker also refuses the dangerous edit: flipping
`send_crypto` to `auto` fails check (T-ALLOW/I6) — a policy cannot
silently become self-approving.

## Honest limits — what this does not prove

- **No live wallet.** The driver records plans; it holds no seed,
  signs nothing, moves no crypto. Placeholder addresses are not
  real wallets. Do not point this at funds.
- **No trusted display / hardware approver yet.** The demo approver
  is scripted and renders the exact action; production needs the
  approver on the owner's device showing recipient/token/amount
  from the signed bytes, not agent text (approval fatigue and a
  fooled display are real risks — see NEXT.md).
- **No sanctions/blocklist screening, no chain simulation, no
  contract-call decoding.** Amount/recipient/token are gated;
  arbitrary contract calls are not representable in this policy,
  which is the point — widening that needs its own design + review.
- **Not a third-party finding.** This proves inkan-authority's own
  defaults resist the approval-pattern chain. A High in someone
  else's product still needs their fresh-install, default-on chain
  proved in their code — this demo is the template for that test,
  not a substitute for it.
- Prior art exists (hardware-wallet confirmations, Safe/multisig
  policies, Permit2 allowances). The claim is the small reviewable
  combination: default-deny policy + exact-action grant + capped
  allowlists + hash-chained log, runnable as tests.

## Live-swap path (future, separately approved + reviewed)

Replace `WalletDriver.execute()` with a signer gate that: shows
the exact recipient/token/amount on a trusted display, signs only
the approved plan hash, keeps the seed out of the agent process
(hardware signer / separate OS user), and simulates before
broadcast. Outside security review before any real funds — the
same bar as the rest of inkan-authority (see README honest limits).
