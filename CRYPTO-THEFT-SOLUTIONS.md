# Crypto thefts → Inkan solutions

2026-12-27 · Domenic Lipoma · **Research/report only — nothing submitted, no live funds/keys.**
Public product: **inkan-authority** (codename Inkan). Repo: https://github.com/taylorbandzgang-rgb/inkan

## Thesis

Ethereum consensus usually held. Theft happened **above** it: approval, display,
keys, bridges, malware. Inkan is approval-layer solution, not consensus:
handler describes one write, separate driver executes only exact signed plan,
default deny, single-use expiring grant, hash-chain log.

Invariants: **I1 Exactness** grant binds hash(policy,request,principal,action,args,plan);
**I2 Single-use** replay denied; **I3 Order** intent logged before write;
**I4 Freshness** expiry/revocation at commit; **I5 Policy** policy change voids grants;
**I6 Human** irreversible needs approver signature agent cannot forge;
**I7 Confinement** declared reads/writes only; **I8 Self-guard** no policy/keys/log target.

## Mapping: attack → invariant → test

| # | Theft pattern | What failed | Inkan solution | Invariant | Existing / needed test |
|---|---|---|---|---|---|
| 1 | **Bybit Feb 21 2025, ~$1.46–1.5B** — Safe developer machine compromised, malicious JS in hosted UI showed routine transfer, signers blind-signed delegatecall logic upgrade | Display ≠ signed bytes; all signers trusted same UI; delegatecall = ownership takeover | Approver renders signed bytes itself, not agent/UI text; plan decoded: recipient/amount/operation; `delegatecall`/logic-upgrade action class = separate ask, never bundled transfer; driver re-derives plan hash before execute | I1, I5, I6 | Existing: tamper-after-approval denied (`test_wallet.py`, `test_pdoge_wallet.py`). Needed: UI-substitution test — proposer shows A, plan B, approver card must show B; delegatecall-class action denied under transfer policy |
| 2 | **FaceStealer, FBI >$400M/18mo, 1,400+ victims** — hijacked Telegram/LinkedIn, fake Zoom/Teams/Meet, recorded face, staged audio glitch, "fix" installs malware, patient drain months later | Trust + install path; malware then owns keys/sessions; delayed drain | No install/run/paste to join meeting (policy, not code); wallet/agent writes still gated after malware: exact approval on separate approver device, caps, allowlists, revoke; hot wallet small, vault separate | I4, I6, I7, I8 | Existing: attacker recipient, forged grant, replay denied. Needed: compromised-host test — malware proposer cannot forge approver signature; delayed-drain test — grant expiry + daily cap + revocation stop month-later use. **Limit: Inkan does not stop malware stealing seed on same host; approver/key must be separate device** |
| 3 | **Approval phishing / drainers** — Scam Sniffer: $494M 2024, $83.85M 2025; unlimited `approve`, Permit/Permit2, `setApprovalForAll`, `eth_sign` | One signature = standing unlimited permission; permit off-chain, no gas prompt | No unlimited-approval action exists in policy; spender allowlist (Selector), amount cap `when`, expiry 5m, 3/day; permit spender/amount/expiry rendered exact; signing still human-gated | I1, I2, I4, I6 | Existing: unlimited approval, non-allowlisted spender, over-cap denied (`wallet-demo`, 10 denials). Needed: Permit2 batch multi-token test, long-expiry permit denied, `setApprovalForAll` class absent |
| 4 | **Ronin Mar 2022, ~$625M** — 5-of-9 validators, Sky Mavis held 4 + forgotten Axie DAO delegation = 5th, keys via phished engineer | Concentrated keys + unrevoked temporary permission | Threshold policy: independent principals, no principal counts twice; temporary grant expiry mandatory, revocation checked commit; policy change voids pending; log every grant | I4, I5, I6 | Needed: delegation-expiry test (expired 5th signature rejected), same-operator multi-key counts once, revoke-then-commit denied |
| 5 | **Wormhole Feb 2022, ~$326M** — signature verification bypass, fake sysvar account, 120k wETH minted unbacked | Verifier accepted forged attestation; guardians honest/irrelevant | Driver verifies grant signature + plan hash itself, never trusts proposer-supplied "verified" flag/account; unknown fields/duplicate keys rejected canonical form | I1, I3, I6 | Existing: forged/no-human grant denied. Needed: fake-verifier-account test, malformed/duplicate-field grant rejected |
| 6 | **Nomad Aug 2022, ~$190M** — upgrade initialized trusted root 0x00, every message valid, copycat drain | Zero/default trusted value; upgrade without invariant check | Zero/placeholder approver key, policy hash, recipient = check failure, loud NOT WIRED warning; policy change voids grants + requires re-approval; conformance must pass before live | I5, I8 | Existing: placeholder warnings (`warnings.py`, doctor). Needed: zero-root policy rejected at load, upgrade-without-conformance denied |
| 7 | **Poly Network / privileged-role reassignment (~$611M, 2021)** — crafted call changed keeper authorized for transfers | Authorization state change accepted by ordinary call | No action can name policy/approvers/keys/log; role change = policy change, two signatures, voids pending grants | I5, I8 | Existing: policy-edit inexpressible (demo). Needed: keeper-reassignment action absent from wallet policy, single-sig policy widening denied |
| 8 | **Harmony Horizon ~$100M / small multisig** — 2 keys enough nine figures | Threshold too low for value | Value-tiered policy: cap per action + aggregate/day; above tier = more approvers + timelock; irreversible always ask | I4, I6 | Existing: 1 pBTC cap, 3/day. Needed: aggregate-cap test (many small sends), tier-escalation test |
| 9 | **Address poisoning / clipboard swap** — lookalike address, victim copies attacker recipient | Human checks prefix/suffix only | Recipient closed allowlist Selector, full address rendered approver, new recipient = policy change not argument | I1, I6, I7 | Existing: attacker recipient denied. Needed: lookalike-prefix allowlist address denied, clipboard-swapped plan hash mismatch |
| 10 | **Agent approval flaws (CVE patterns)** — approval by tool name, run-before-decision, forged confirmation, self-edit permissions | Host identifies/decides/executes/records one component | Core Inkan: exact signed plan, driver no grant no write, signature agent cannot produce, self-guard | I1–I8 | Existing: 82/82 tests, toy host attacks succeed / Inkan denied, MCP no approve tool |

## What Inkan does NOT solve (honest)

- Consensus/validator security (PDOGE sole signer separate — `PDOGE-HARDENING.md`).
- Seed stolen from compromised host, human approving correctly-displayed harmful action,
  compromised approver screen/host root, malicious driver.
- Bridge contract bugs themselves; Inkan gates operator/relayer actions, caps, revocation —
  proof-verified/light-client bridge still stronger than external attester.
- Live wallet today: local sink only, scripted approver, no trusted display/hardware signer.
  NO-GO live pBTC until signer+persistence+trusted approver+outside review
  (`PDOGE-WALLET-REVIEW.md`).

## Build order from this mapping

1. UI-substitution + delegatecall-class tests (Bybit lesson, highest value).
2. Permit2 batch/long-expiry + aggregate cap tests (drainer lesson).
3. Delegation expiry/revocation + zero-trusted-value load rejection (Ronin/Nomad).
4. Separate-device approver signing exact bytes (FaceStealer/Bybit display lesson).
5. Worthless-token rehearsal, outside review, then tiny real cap — each Domenic-approved.

## Sources (checked 2026-12-27)

- Bybit: https://blog.blockstream.com/what-the-bybit-exploit-reveals-about-enterprise-custody ;
  https://secureline.in/case-studies/bybit-february-2025-safe-wallet-hack/
- FaceStealer: https://blog.lexx.in/news/north-korea-facestealer-ai-hackers-chatgpt-gemini-400-million-dec-2026/ ;
  https://thecitingcompany.com/news/north-korea-facestealer-400m-crypto-gemini-chatgpt-claude-grok
  (secondary reporting of FBI FLASH AC-111226-MS / WSJ; primary FBI PDF not read here)
- Drainers/Permit2: https://www.maxavery.org/blog/approval-phishing-drainer-economy/ ;
  https://guardian.security/blog/permit2-phishing/ (Scam Sniffer figures as reported)
- Bridges: https://www.spark.money/research/stablecoin-bridge-hack-postmortem-lessons ;
  https://www.obolcryptocoin.com/learn/biggest-bridge-hacks/ ;
  https://webisoft.com/articles/blockchain-bridge-security
- Inkan invariants/tests: `README.md`, `WALLET-GATE.md`, `PDOGE-WALLET-REVIEW.md` in this repo.
