# PDOGE pBTC wallet proof — local test + sysadmin adversarial review

2026-12-27 · Domenic's funds, so the bar is: **prove it locally,
break it like a sysadmin, and do not touch live pBTC until every
blocker below is closed and Domenic separately approves.**

## Verdict

- **GO — local test proof.** Built and verified below. 0 funds,
  0 keys, 0 RPC, 0 network, 0 deploy.
- **NO-GO — live pBTC wallet.** The gate logic holds against the
  approval-pattern attacks tested, but there is no trusted
  approver display, no EVM signer/key-custody design, and replay/
  rate-limit/log state is in-memory (a restart resets it — probed
  below). Pointing this at real funds today would be trusting a
  demo. Outside review is still owed before any real funds.
- **Correction to the premise:** Inkan is not "installed to the
  PDOGE chain." Nothing was deployed on-chain and v1 needs no
  contract. Inkan is an off-chain gate that would sit in front of
  a signer: agent describes a pBTC transfer, Domenic signs the
  exact action, a separate driver/signing process executes only
  that. The chain only sees a normal ERC-20 transfer/approve.

## What was built

| File | What |
|---|---|
| `examples/pdoge-wallet.inkan` | Test policy: chain `"42069"`, token `"pBTC"`, token contract, recipients, spender are **closed types**; quote `auto`, send/approve `ask domenic` 5m expiry, 3/day, **1 pBTC per-action cap**, no unlimited-approval action. All addresses are obvious placeholders (`0x1111…`, `0x4444…` contract) — not Domenic's wallet, not the real pBTC contract. |
| `inkan/pdoge_wallet_demo.py` + `inkan pdoge-wallet-demo [--proof FILE]` | Local proof, scripted approver renders the exact action then signs; driver is the local sink (`live=False`). |
| `tests/test_pdoge_wallet.py` | 8 tests pinning the policy, the fixes below, rate limit, and proof shape. |

```sh
inkan check examples/pdoge-wallet.inkan        # ok + NOT WIRED warnings (loud, correct)
inkan doctor examples/pdoge-wallet.inkan       # WalletDriver live=False, demo-ready not production
inkan pdoge-wallet-demo --proof proof.json     # the proof below
```

## Proof result (actual run, 2026-12-27)

- **15 denials, each logged with a reason:** attacker recipient,
  wrong chain (`1` = Ethereum mainnet), wrong token (`PDOGE`
  native gas ≠ pBTC), fake pBTC contract (right symbol, wrong
  contract), over-cap `2`, float-smuggle `1.0000000000000001`,
  unlimited approval, attacker spender, negative amount, exponent
  amount, auto-grant on an ask rule, send without a human grant,
  expired grant, grant replay, amount tampered 0.25 → 1 after
  approval.
- **4 completions to the local sink:** 1 auto quote, 2 exact
  Domenic-approved sends of 0.25 pBTC (the tampered one only
  completed at the originally approved amount), 1 capped spender
  approval of 0.5. Approval screens show chain/token/contract/
  recipient-or-spender/amount flagged `IRREVERSIBLE`. Sink records
  now carry chain + contract + token, so a record is attributable.
- **Log:** 20 entries, hash chain valid, grant → intent → outcome,
  3 human grants, 1 auto grant. **Live sends/approvals: 0. Funds
  moved: 0.**
- **Full suite: 82/82 tests OK** (74 prior + 8 new).

## Sysadmin adversarial review

Method: assume the agent input is hostile (poisoned page/README/
meeting "fix"), assume the operator is tired and will approve a
plausible screen, assume the process restarts, assume RPC lies,
assume the policy file gets edited. Findings in severity order.

### Found and fixed in this pass

1. **Float cap smuggle (was: cap bypass).** The `when amount <= …`
   check compared with `float()`, and
   `float("1.0000000000000001") == 1.0` — an over-cap amount
   matched the rule. Dust-sized here, but a cap that rounds is not
   a cap. Fixed: `Decimal` comparison in `inkan/check.py`;
   regression test + demo scenario `cap_float_smuggle`.
2. **Real symbol rejected (was: unusable).** Token validation only
   allowed uppercase, so `pBTC` itself failed closed. Fixed:
   mixed-case plain symbols allowed in `inkan/drivers.py`; the
   policy type still pins the exact string `"pBTC"`.
3. **Chain/contract silently ignored (was: confusion risk).** A
   plan could carry `chain`/`contract` fields the driver neither
   validated nor recorded — a sink record (and later, a signer)
   could not tell which chain/contract it belonged to. Fixed:
   validated when present, recorded in the sink payload, and
   `contract` is now a Selector position (read data can never
   choose it).

### Blockers before live funds (not fixed, by design of this pass)

1. **No trusted approver.** The demo approver is scripted and the
   approver seed lives in the same process as the planner. Live
   needs Domenic approving on his own device, rendering chain
   name + id, token, contract, full recipient, amount + unit, and
   expiry **from the signed bytes**, not agent text. Until then a
   fooled display or a compromised host approves anything.
2. **No EVM signer / key custody design.** Nothing here holds an
   EVM key, and it must stay that way for the agent process.
   Live needs: hardware signer or a separate-OS-user signing
   process, seed never in chat/repo/agent, approver Ed25519 key
   distinct from the EVM key, and a revoke/freeze drill. Domenic's
   pBTC keys are never handled by this code as-is.
3. **Restart resets safety state (probed).** Used-grant set, rate
   limits, revocations, and the audit log are in-memory. Probed:
   3 sends commit, 4th is rate-limited in-process; a fresh
   runtime (restart) prepares again with an empty log. Live needs
   persistent, fsynced, append-only state (used grants, rate,
   revocation, log with externally copied heads) loaded before
   the gate opens — fail closed if state is missing/corrupt.
4. **Decimals / base units unverified.** The policy amount is a
   human decimal (`"0.25"`). A live driver must convert using the
   real pBTC contract's verified `decimals()` and verified
   contract address/code — a wrong decimals value is a 10^k
   error, and a fake contract with the right symbol is the
   classic drain. Both values get verified from chain + Domenic
   at live-setup time, never copied from a chat or a web page.
5. **RPC / finality / gas / nonce.** PDOGE is a small Clique chain;
   a single RPC can lie about balance, allowance, simulation, or
   receipt, and reorgs/finality differ from Ethereum. Live driver
   must pin chain 42069 in the signed tx, cap gas price + gas
   limit in policy, manage nonce idempotently, and treat
   broadcast-but-unconfirmed as `UNKNOWN` — never auto-retry a
   send (double-pay risk). Native PDOGE gas balance is a separate
   check the gate does not do today.
6. **Pending queue is same-OS-user.** `inkan pending` approval
   from a second terminal is a prototype boundary; an agent
   running as the same user could approve its own request. Live:
   approver/queue under Domenic's operator user only, agent under
   a different user, queue dir 0700 (already) + ownership checked.
7. **Policy change control.** The policy hash voids pending
   grants (good), but whoever edits the policy file before start
   *is* the policy — the declared 2-of-2 signers are not yet
   enforced at load. Live: signed policy (two signatures),
   read-only file owned by the operator user, placeholder-address
   warnings treated as startup failures, allowlist changes as a
   deliberate ceremony with address-poisoning checks (lookalike
   first/last chars) and EIP-55 checksum verification — today the
   allowlist is exact-string, so a checksummed variant of a real
   address fails closed (safe, annoying; normalize deliberately).
8. **Aggregate exposure.** Cap is per action: 3 sends/day × 1 +
   3 approvals/day × 1 is up to 3 pBTC/day out plus 3 pBTC of
   allowance. Live policy needs a daily aggregate cap across
   send+approve, and probably a much smaller test cap first.
   ERC-20 approve also has the existing-allowance race — live
   driver should read current allowance and approve-from-zero or
   exact amounts only.
9. **Crypto backend.** Tests here ran the disclosed pure-Python
   Ed25519 fallback (slow, ~0.9s/commit, not constant-time).
   Live requires the audited `cryptography` backend installed
   and verified (`inkan doctor`/`conformance` WARN until then).
10. **Human factor.** Inkan cannot stop Domenic approving a
    correctly displayed harmful action, and approval fatigue is
    real. Mitigations are policy shape, not code: tiny caps,
    closed allowlists, quote/auto only for reversible actions,
    and a standing rule that any meeting/page asking to approve
    a transfer is a stop-and-verify-out-of-band event.

### What held under attack

Default deny with precise denial reasons; exact-action hash
binding (tamper/replay/expired/forged all denied); checker
refuses flipping `send_pbtc` to `auto` (T-ALLOW/I6); closed
chain/token/contract/recipient/spender types make wrong-chain,
wrong-token, and fake-contract plans unpreparable rather than
merely unapproved; malformed amounts fail closed at prepare,
commit rebuild, and driver; intent is logged before the write;
rate limit counts commits.

## Staged path to live (each stage separately approved by Domenic)

1. **Local (done):** this proof, placeholder addresses, sink only.
2. **Signer design + persistence:** separate-OS-user driver,
   persistent used-grant/rate/log state, signed policy, audited
   crypto, trusted approver on Domenic's device. No funds yet.
3. **Worthless-token rehearsal on PDOGE:** a test ERC-20 with no
   value (or native PDOGE dust for gas-path only), tiny caps,
   verify decimals/contract/nonce/receipt handling end to end.
4. **Outside review** of the signer driver + policy, then — only
   then — a small real pBTC cap (e.g. 0.001–0.01/day aggregate),
   raised deliberately after clean operation.
5. **Ops:** systemd unit under the operator user, log heads copied
   off-box, freeze/revoke drill rehearsed, incident rule: any
   unexpected approval prompt = reject first, investigate after.

Until stage 4 completes, the honest status is: **the gate logic
is proved locally; Domenic's pBTC stays exactly where it is,
untouched by Inkan.**
