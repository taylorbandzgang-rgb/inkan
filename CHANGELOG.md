# Changelog

All notable changes to Inkan. Format: [Keep a Changelog](https://keepachangelog.com).
Weekly user-complaint fixes land under **Unreleased → Complaint fixes**
with the complaint quoted, so users can see their report closed.

## [Unreleased]

### Approval solution rehearsal — signer + persistence + trusted approver
- `inkan rehearsal-demo [--proof FILE]`: worthless `TEST` token,
  fake signer (`live=False`, no EVM key/funds/RPC). Trusted approver
  renders/signs only strict canonical bytes with pinned policy hash
  + allowlists (blind yes cannot sign); rehearsal signer re-verifies
  the exact grant, exact base units, persistent nonce; fsynced
  hash-chained journal (`inkan/state.py`) makes used grants, rate,
  revocation, aggregate exposure and audit log survive restart,
  corrupt journal fails closed. Design/limits: `APPROVAL-SOLUTION.md`.

### PDOGE pBTC wallet proof — local test only + sysadmin review
- `examples/pdoge-wallet.inkan`: chain `42069`, token `pBTC`, and
  token contract are closed types bound into every grant; 1 pBTC
  per-action cap; placeholder addresses only. `inkan
  pdoge-wallet-demo [--proof FILE]` proves wrong-chain/wrong-token/
  fake-contract/attacker/over-cap/unlimited/replay/tamper denials
  against a local sink — no keys/funds/RPC/deploy. Review +
  live-funds NO-GO checklist: `PDOGE-WALLET-REVIEW.md`.
- Sysadmin fixes found by that review: cap comparison is Decimal
  (float rounded `1.0000000000000001` to the cap), token symbols
  may be mixed-case (`pBTC`), chain/contract selectors are
  validated and recorded instead of silently ignored.

### Wallet gate — default / default-on proof
- `examples/wallet.inkan` shipped defaults: quote `auto`;
  send/approve-spender `ask owner` (5m, 3/day), closed
  recipient/spender allowlists, 100-unit cap, no unlimited-approval
  action. Checker refuses flipping send to `auto` (T-ALLOW/I6).
- `WalletDriver` local sink (`live=False`, no seed/key/funds/network)
  with fail-closed field validation (allowlisted-shape address,
  plain token, positive plain-decimal amount — no sign/exponent/
  unlimited), enforced at prepare, commit rebuild, and driver.
- `inkan wallet-demo [--proof FILE]`: fresh-install proof — attacker
  recipient, over-cap, unlimited approval, self-approval, replay,
  and post-approval tamper denied + logged; exact approvals record
  to sink; 0 funds moved. Docs: `WALLET-GATE.md` (limits stated:
  no live signer/trusted display/blocklist yet).

### Usability P0 fixes (sysadmin first-run simulation, USABILITY.md)
- Install: README/MIGRATION lead with clone -> venv -> install ->
  quickstart (PEP 668), pipx alternative, stdlib fallback documented
  as checkout-root-only.
- CLI: argparse `--help`/`--version`/per-command help exit 0;
  missing file / bad JSON / bad policy / bad option values print one
  `error: ...` line with a fix hint, exit 2, no traceback.
- Autogen/check/doctor: placeholder keys, example endpoints, /tmp
  sinks, owner/repo and NOT WIRED `Local.record` actions are named
  warnings; autogen prints a review checklist + next commands and
  refuses to overwrite a policy without `--force`; doctor splits
  live/path-exists/writable with a "demo-ready, not production"
  verdict; conformance WARNs on pure-Python crypto.
- Pending approvals: `inkan pending list|show|approve|reject`
  operator CLI over a 0700 queue directory; server watcher commits
  on approval from a second terminal, expiry/reject write nothing.
- Keys: `inkan keygen` writes 0600 seed files; server loads pinned
  seeds via flags/env and warns loudly when ephemeral.
- MCP onboarding: `inkan capture -- <server>` prints tools/list JSON;
  `examples/mcp-clients.md` has Claude Code/Cursor/generic configs
  and the tty caveat.

### Complaint fixes
- "False denials / breaks workflow": every MCP denial now carries a
  stable code, plain reason, and one-step fix suggestion
  (`inkan/denials.py`, text + `structuredContent`). Policy is never
  widened automatically.
- "Latency": `inkan latency [--n N] [--budget-ms MS]` measures
  end-to-end auto commit (p50/p95/max), names the crypto backend, and
  exits non-zero over budget. Pure-Python Ed25519 is the known slow
  path; fix is the venv crypto install (see README).
- "No phone approver": pending ask-requests render as phone-sized
  approval cards with exact action, IRREVERSIBLE flag, and expiry
  countdown (`inkan/phone.py`, `inkan phone-demo`). Local prototype:
  HTML export is read-only; decisions stay on the operator channel
  until a signed phone app holds the approver key.
- "Drivers missing": `inkan doctor <policy>` reports per-resource
  driver readiness (ops, live/local-sink, sink writable, secret
  env-name presence only) and the one live-swap step per driver.

### Added
- MCP adapter, autogen policy, separate-process driver, conformance
  suite, operator dogfood case study (see README / CASE-STUDY.md).

## Weekly complaint template

Copy per week; delete rows with no entries. One line per complaint:
quote the user, link the fix commit, state the test that proves it.

### Week of YYYY-MM-DD
| Complaint (user words) | Fix | Proof (test/command) | Status |
|---|---|---|---|
| "" |  |  | open / fixed / wontfix+reason |
