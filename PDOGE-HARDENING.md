# PDOGE validator / client / key hardening plan

2026-12-27 · Domenic Lipoma · **REPORT ONLY — no deploy, no key
movement, no funds moved, nothing changed on the live chain.**
Every action below needs Domenic's separate approval of the exact
step before it runs. Findings are from project records
(`~/memory/topics/pdoge.md`, `AGENTS.md`, `MEMORY.md`,
`WALLET-GATE.md`) as of 2026-12-27, not a fresh live audit —
verify each item against the live system before acting on it.

## Plain verdict first

The Inkan wallet gate does **not** make PDOGE "the most secure
blockchain," and that claim should never be made. A wallet gate
fixes one layer — approval-pattern theft at the signer. Chain
security is three other layers, and PDOGE is weakest exactly
there:

1. **Validator** — who can seal blocks, censor, or halt the chain.
2. **Client** — whether the node software survives hostile peers.
3. **Keys** — what one stolen key can do.

Today PDOGE is a single-signer Clique chain on one small VM,
running a deliberately old client (geth 1.13.15, London-max)
with hand-backported patches, and a hot operator key that holds
several roles at once. That is a reasonable solo-operator setup
that has been patched honestly — it is not yet a hardened
network. This plan is how it gets there, in order of blast
radius, without breaking the chain that Mom's pBTC and everyone
else's balances live on.

## Current state (from records, 2026-12-27)

| Item | Recorded state |
|---|---|
| Chain | PDOGE, chain ID 42069, Clique, ~5s blocks |
| Client | Fork of go-ethereum v1.13.15 (geth 1.17+ drops Clique; chain must stay pre-Shanghai/London-max; contracts are Paris bytecode, OZ 4.9.6 + solc 0.8.24) |
| Patches live | `a135ac7` (CVE-2025-24883 ECIES `IsOnCurve` backport + snap `GetStorageRanges` account cap) and `766ac89` (discv5 handshake cap/GC, `NewPooledTransactionHashes` cap, fetcher truncation fix, `GetTrieNodes`/`GetPooledTransactions`/`GetAccountRange` caps), both deployed 2026-12-23, sealing verified |
| Known client gap | Fork still lacks later upstream p2p fixes (recorded as CVE-2026-22862/22868, CVE-2026-26313/14/15 classes); some handler risks mitigated locally in `766ac89`, full backport is a separate decision |
| Signer | Operator `0xD843A526EC1DDc009510c2cd3403f06b2094C356` is the sole Clique signer |
| Host | One GCE VM (`pdoge-node`, us-east1-b, project `taylorbandzgang`), ~958 MB RAM, geth `--cache 128`, 2 GB swap; primary + replica units on the same host; SSH via IAP only, port 22 firewalled, RDP deleted |
| RPC | Public endpoint `https://34.148.123.122.nip.io`; node RPC on 127.0.0.1:8545, read-only proxy on 8546 (rejects `eth_sendRawTransaction`) |
| Keys | Operator + faucet keys in Secret Manager, operator key also in VM env file `/etc/pdoge/pdoge-relayer.env`; minter key in VM env; Ember/savings/trading keys in local `.env` files |
| Faucet | 1 PDOGE/day, daily cap 50 |
| Bridge | Operator-trusted, no proofs; PETHVault/PETHReserveVault on Ethereum mainnet, release is operator-only; 5,000 PETH sent directly to the vault 2026-11-04 is permanently stuck |
| pBTC | PseudoBitcoin `0x431d38134e1C3988A09AD3238681D9B926f8185E` (2026-11-30); old pBitcoin contracts stranded/bricked, do not use |
| Incident history | 2026-11-28 wipe: chain recovered only to block 281 (Nov 13 state), post-Nov-13 balances gone; relayer later caught up in 10,000-block chunks |
| Wallet gate | Inkan `examples/wallet.inkan` default-on proof, 74/74 tests, local sink only, 0 funds moved (`WALLET-GATE.md`) |

## Sysadmin adversarial review — findings

Severity = impact × likelihood, at demonstrated scope. "Finding"
here means a hardening gap a hostile reviewer would name, not
necessarily an exploitable bug today.

### F1. Single signer = single point of halt, censorship, and compromise — Critical (centralization)
One Clique signer seals every block. If the operator key is
stolen, the thief seals the chain; if the VM dies, the chain
stops; if the operator is coerced or unavailable, nothing moves.
No wallet gate fixes this. This is the #1 gap between PDOGE and
any "secure blockchain" claim.
**Fix:** 3–5 independent signers in different failure domains
(see Phase 2). **Acceptance:** chain keeps sealing with any one
signer offline; no single key can seal alone for a sustained
period.

### F2. Replica on the same VM is not redundancy — High (availability)
Primary and replica units share one ~958 MB host, one disk, one
cloud zone. The Nov 28 wipe already proved the failure mode:
recovery reached only block 281 and two weeks of balances were
gone. A replica that dies with the primary is a process restart
aid, not a backup.
**Fix:** off-host state snapshots + tested restore (Phase 0/2).
**Acceptance:** quarterly restore drill onto a clean host,
timed, with RPO/RTO written down.

### F3. Hot operator key holds too many roles — High (key blast radius)
The operator key seals blocks, holds ~44k PDOGE, and sits in a
VM env file; related operator roles include bridge release and
contract ownership functions (reserve release is operator-only;
centralization register in the own-contracts audit includes
owner burn/release powers). One VM compromise = chain + treasury
+ bridge.
**Fix:** split roles (sealer ≠ treasury ≠ bridge ≠ contract
admin), external signer/KMS for sealing, multisig + timelock
for admin/treasury (Phase 1). **Acceptance:** stealing any one
key cannot both seal and drain.

### F4. Key/config drift already bit once — High (operations)
Records show the relayer signing with the *old* operator
(rotated out 2026-11-05) because its env was never updated, and
the reboot bundle (GCS `pdoge-bundle-7f3a9c2e`) still contains
`.env` + `relayer-state.json`, so a reboot can revert the
tokenized `L1_RPC_URL` and reset relayer state. Drift, not
attackers, is the proven failure mode.
**Fix:** config inventory with signer-address assertions at
startup (fail closed if signer ≠ expected), secrets out of the
bundle, state backed up separately (Phase 0).
**Acceptance:** reboot drill produces identical signer, RPC URL,
and relayer state; startup refuses to run on mismatch.

### F5. Old client, hand-backported — Medium-High (client)
1.13.15 is forced by Clique, and London-max is forced by the
chain — but that means every upstream security fix is a manual
backport decision, and the fork is recorded as still missing
later p2p fixes. The Dec 23 patches were good work; the risk is
the *next* CVE and the lag before anyone notices.
**Fix:** upstream-tracking SLA, staging mirror, signed
reproducible builds, canary-on-replica deploys (Phase 3).
**Acceptance:** critical upstream CVE → assessed in 72h,
patched or explicitly risk-accepted in writing.

### F6. Public RPC / faucet / mint API abuse surface — Medium
Public RPC, a faucet (cap 50/day), and a mint API (cap 5/day)
are unauthenticated internet surfaces on a 958 MB host. The
read-only proxy rejecting raw transactions is the right shape;
what's unproven in records is rate limiting, method allowlists,
request-size caps, and per-IP fairness under load. The snap/
discv5 caps in `766ac89` cover peer abuse; HTTP abuse is a
separate lane.
**Fix:** reverse-proxy rate limits, method allowlist, body-size
cap, faucet/mint proof-of-work or signed vouchers if abused
(Phase 0). **Acceptance:** load test from outside cannot starve
block sealing; sealing latency stays ~5s under RPC flood.

### F7. Bridge and contract admin are trust, not proof — Medium-High
The bridge releases on operator say-so; reserve/sBTC issuance is
operator-attested; 5,000 PETH is already permanently stuck from
a direct vault send. None of this is hidden — it's recorded
honestly — but it caps the security claim until limits, pauses,
and eventually proofs exist.
**Fix:** per-release limits + pause guardian now, proof-based
verification later, invariant monitoring on supply vs reserves
(Phase 4). **Acceptance:** a compromised relayer key can lose
at most one day's limit, and an alarm fires on supply mismatch.

### F8. Backups and genesis integrity are shaky — Medium-High
Local `genesis.json` is recorded STALE (pre-funds pairs/farm,
~300k total) vs the live genesis (~144,959 total, operator
43,998.94, no pair/farm pre-funding). Restoring from the wrong
genesis or an old snapshot silently rewrites history — Nov 28
did exactly that to balances.
**Fix:** hash-pinned live genesis in the repo, signed snapshot
manifests, restore runbook (Phase 0). **Acceptance:** anyone
can verify genesis hash + snapshot hash before a restore boots.

### F9. Monitoring/alerting is ad hoc — Medium
Records show manual checks (block height, sealing journal,
balance reads) and a daily Gmail watch for bounty mail — but no
recorded alerting for block lag, peer count, disk, memory/swap,
relayer lag, faucet drain, or signer balance. The chain can be
down for hours before a human notices.
**Fix:** external uptime + block-lag alert (<60s), disk/mem/
peer/relayer dashboards, alert to Domenic's phone (Phase 0).
**Acceptance:** kill the signer in a drill; alert arrives
before a user complains.

### F10. Deploy path is manual and unsigned — Medium (supply chain)
Patched binaries were built locally, uploaded via file link,
MD5-checked, and installed over Cloud Shell/IAP. MD5 catches
corruption, not substitution; there's no signed release, no
reproducible-build check, and the patch commits were recorded
as not yet pushed to the public fork. A compromised build
machine ships a compromised chain.
**Fix:** push commits, tag releases, sign binaries (minisign/
cosign), publish hashes, build in CI from tagged source
(Phase 3). **Acceptance:** VM refuses a binary whose signature
doesn't verify against the release key.

### F11. Host hardening is partial — Medium
Good: IAP-only SSH, RDP deleted, keys rotated once, read-only
RPC proxy. Unproven in records: OS patch cadence, systemd
sandboxing (`ProtectSystem`, `NoNewPrivileges`, dedicated
users per service), disk encryption/snapshot policy, fail2ban/
audit logging, NTP discipline (Clique cares about clock).
**Fix:** Phase 0 checklist, one service account per daemon,
unattended security updates with reboot policy that respects
F4. **Acceptance:** `systemd-analyze security` score recorded
per unit; clock offset monitored.

### F12. Wallet/agent layer is proof, not production — Medium
Inkan wallet gate proves default-deny exact-action approval
against a local sink. It has no live signer, no trusted
display/hardware approver, same-OS-user pending queue, and
scripted approver. Pointing it at pBTC funds today would move
trust, not remove it.
**Fix:** test-wallet-only integration, hardware approver,
separate OS users, outside review before real funds
(`WALLET-GATE.md` live-swap path). **Acceptance:** red-team
session cannot get a signature for an action Domenic didn't
see exactly, on a device the agent doesn't control.

### F13. Hot service keys (faucet/minter/Ember) — Low-Medium
Caps exist (faucet 50/day, mint 5/day, minter funded 3 PDOGE)
and LittleWorld/Ember is paused — good blast-radius hygiene.
Risk is quiet refills and forgotten keys in `.env` files
locally and on the VM.
**Fix:** key inventory with owner/purpose/balance cap/review
date; auto-alert on balance above cap. **Acceptance:** every
hot key is listed, capped, and reviewed quarterly.

### F14. Peer/eclipse and time — Low-Medium
A sole signer with few peers can be eclipsed or time-skewed
more easily than a mesh. discv5 caps are patched; static peer
relationships between signers (once there are several) and NTP
monitoring are the rest.
**Fix:** static/trusted peers between validator nodes, sentry
nodes for public peering, NTP offset alert. **Acceptance:**
signer keeps ≥2 trusted peers; clock offset <1s or alert.

## Hardening plan

### Phase 0 — this week, low-risk, no chain changes
Each item still needs Domenic's approval; none moves keys/funds.
1. **Inventory:** every key, service, env file, bundle contents,
   and who/what can read them. Fail-closed signer assertion in
   relayer/faucet/minter startup (expected address or refuse).
2. **Bundle hygiene:** remove `.env` and `relayer-state.json`
   from the reboot bundle; secrets from Secret Manager at boot,
   state from its own backed-up location.
3. **Genesis pin:** publish live genesis hash; mark the stale
   local copy as stale in-repo so it can never be restored by
   accident.
4. **Backups:** scheduled off-host snapshots of chain data +
   relayer state with hash manifest; one restore drill onto a
   throwaway host, timed.
5. **Monitoring:** external block-lag/height alert, disk/mem/
   swap/peer/relayer-lag alerts to Domenic's phone.
6. **RPC edge:** rate limit + method allowlist + body cap on
   the public proxy; confirm sealing survives an RPC flood test.
7. **Runbook:** one page each — signer down, VM dead, key
   suspected stolen, relayer stuck, restore from snapshot.
   Include "do not rerun" scripts (e.g. Mom's pBTC send).

### Phase 1 — keys: split roles, shrink blast radius
1. Separate wallets/keys: **sealer** (minimal balance, sealing
   only), **treasury** (multisig, hardware signers),
   **bridge/relayer** (capped, pausable), **contract admin**
   (multisig + timelock), **faucet/minter** (capped hot keys).
2. Sealer key out of plain env: external signer (Clef-style) or
   cloud KMS signing, so VM compromise doesn't export the key.
3. Rotation drill: rotate sealer and relayer keys once on
   purpose, timed, before an emergency forces it.
4. Inkan gate on operator actions (email/post/publish already
   dogfooded) and test-wallet pBTC transfers only; hardware
   approver before any live-funds gate.
5. Contract admin transfer to multisig/timelock is a live
   on-chain change — separate approval, exact addresses shown.

### Phase 2 — validator: end the single signer
1. Recruit 2–4 additional signers (independent people/hosts/
   regions; a second VM under Domenic alone fixes availability,
   not trust — say so plainly).
2. Signer nodes: no public RPC, sentry nodes handle peering,
   static trusted peers between signers, IAP/SSH hardening per
   F11, external-signer/KMS keys per Phase 1.
3. Clique signer voting procedure written + rehearsed on a
   test chain first (add/remove signer, one signer down,
   compromised signer eviction).
4. Longer term, evaluate consensus migration (e.g. QBFT-class
   client) vs maintaining the Clique fork — a research task
   with its own report; London/Paris bytecode constraints and
   state migration make this a project, not a patch.
5. Public validator page: who seals, uptime, how to report
   problems. Transparency is part of the security claim.

### Phase 3 — client: patch pipeline, not heroics
1. Track upstream geth security releases; 72h assess SLA for
   criticals; maintain a written backport ledger (what's in,
   what's missing — starting with the recorded p2p gaps).
2. Staging mirror chain (same genesis shape, test funds) where
   patches soak before live; canary on replica, then primary.
3. Signed, reproducible releases from tagged commits in CI;
   VM verifies signature before install; hashes published.
4. Fuzz the surfaces already bitten: snap handlers, discv5,
   RPC parsers, RLPx handshake — regression tests for every
   backport, like the Dec 23 PoC packages.
5. Push the existing patch commits to the public fork so the
   running code is the reviewed code.

### Phase 4 — contracts and bridge
1. Release limits + pause guardian on bridge/reserve paths;
   invariant monitor: wrapped supply vs vault/reserve balances,
   alarm on mismatch.
2. Proof-based bridge verification as the end state; until
   then, publish the trust model plainly (already the house
   style — keep it).
3. Guardrails against repeat of the stuck-PETH incident:
   documented "never send directly to vault" in every user
   surface, deposit-helper contract/UX that can't be skipped.
4. Outside audit of vault/reserve/pBTC contracts before any
   value growth push; Paris-bytecode constraint in the audit
   scope.

### Phase 5 — operations and credibility
1. SLOs: block lag, RPC uptime, relayer lag; status page;
   incident comms template (what happened, what's safe, ETA).
2. Coordinated disclosure policy + security contact; bug
   bounty only after Phases 0–1, sized honestly.
3. Quarterly drills: restore, key rotation, signer eviction,
   RPC flood. A drill that fails is a finding, not a shame.
4. Honest public claim, replacing "most secure": *"PDOGE is a
   small Clique chain run in the open: patched client, split
   keys, multiple signers, exact-action wallet gate, published
   limits."* Every word of that is checkable.

## Target architecture (end state)

```
                 ┌─────────────┐   exact-action grant   ┌──────────────┐
  Domenic ──────▶│ Inkan gate  │───────────────────────▶│ drivers      │
  (hardware      │ default-deny│   signed, single-use   │ capped,      │
   approver)     └─────────────┘                        │ pausable     │
                                                        └──────┬───────┘
  Signers (3–5, independent hosts/regions, KMS/external keys,  │
  no public RPC) ◀── static trusted peers ──▶ Sentry nodes     │
        │ seal ~5s                                             ▼
        ▼                                              bridge/relayer
  PDOGE chain 42069 ──▶ public RPC proxy (rate-limited,      (limits +
  (patched client,       method allowlist, read-only)        invariant
   signed releases)                                          monitor)
        │
        └──▶ off-host snapshots + hash manifest + restore drills
  Treasury / contract admin: multisig + timelock, hardware signers
```

## Acceptance metrics

| Metric | Target |
|---|---|
| Independent signers | ≥3, chain seals with any 1 down |
| Single-key blast radius | No key can seal + drain + release |
| Block-lag alert | <60s, external, to Domenic's phone |
| Restore drill | Quarterly, timed, RPO ≤1h of chain data |
| Client CVE lag | Critical assessed ≤72h, ledger public |
| RPC flood | Sealing stays ~5s under load test |
| Bridge loss cap | ≤1 day limit per compromised key, alarmed |
| Key inventory | 100% listed, capped, reviewed quarterly |

## Decisions for Domenic (nothing here is pre-approved)

1. Phase 0 bundle/monitoring/backup work — approve as a batch
   or item by item?
2. Additional signers: who, and is a second Domenic-only host
   (availability) acceptable as an interim step?
3. Multisig/timelock for treasury + contract admin — who are
   the co-signers?
4. Client path: keep backporting Clique geth, or fund a
   consensus-migration study?
5. Inkan live gate: test-wallet only until hardware approver +
   outside review — confirm that bar stands.

## Sources

- `~/memory/topics/pdoge.md` — contracts, wallets, wipe,
  rotation, Mom's pBTC send.
- `AGENTS.md` / `MEMORY.md` — client constraints, patch record
  (`a135ac7`, `766ac89`), key-drift and bundle findings, stale
  genesis warning, operator control split.
- `~/workspace/inkan/WALLET-GATE.md` — wallet-gate proof and
  its honest limits.
- Own-contracts audit centralization register (recorded
  2026-12-22) — owner burn/release powers.
