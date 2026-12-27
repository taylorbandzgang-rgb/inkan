# inkan-authority v0.1 — exact-action authority (prototype)

Public product name: **inkan-authority**. Internal codename: `inkan`
(module, `.inkan` policy files, and the legacy `inkan` CLI alias keep
that name; the distribution is `inkan-authority`). Not affiliated with
Inkan by Mimesis Contents, InKAN on PyPI, `@inkanjs/inkan`, or
`@tilaven/inkan`. See `NAME-CHECK.md`.

Sudo-inspired, not a sudo clone. Sudo solved all-or-nothing root with a
named user, one command, policy, and a log. AI agent hosts have the same
structural flaw: one component identifies the caller, decides, acts, and
records — so a flaw in approval becomes a flaw in everything.

inkan-authority is a small language where a handler can only **describe** one write
(a frozen Plan), and a separate driver performs exactly what signed
policy or a person approved — approval signs a hash of the whole action,
never a tool name.

Designed to find High-severity agent-authority bugs: the attack tests
reproduce four real CVE patterns (approval-by-name, run-before-decision,
forged confirmation, self-editing permissions) against a deliberately
flawed toy host, then show each failing against inkan-authority. Run the same
tests against other agent frameworks (on your own setup) to hunt the
class; report anything new privately to maintainers first.

## Quick start (try it, 2 minutes)

Requires Python >= 3.12. On stock Debian/Ubuntu, system pip is
externally-managed (PEP 668) and `pip install` into it fails -- use a
venv (recommended) or pipx. Copy-paste from a fresh machine:

```sh
git clone https://github.com/taylorbandzgang-rgb/inkan.git
cd inkan
python3 -m venv .venv
.venv/bin/pip install -e '.[crypto]'   # audited Ed25519 (optional extra)
.venv/bin/inkan quickstart             # autogen + demo + conformance
```

pipx alternative (isolated install from the checkout):

```sh
pipx install '.[crypto]'
inkan quickstart
```

Stdlib-only, no install: run from the checkout root (the import only
resolves there -- from any other directory you get ModuleNotFoundError):

```sh
cd inkan   # checkout root
python3 -m inkan.cli quickstart
python3 -m inkan.cli autogen examples/tools.json -o policy.inkan
```

`inkan --help`, `inkan <command> --help`, and `inkan --version` work
as expected; ordinary mistakes (missing file, bad JSON/policy) print
one `error: ...` line with a fix hint, exit 2, no traceback.

## Operate it

```sh
# 1. Capture your MCP server's tools/list, generate policy, review it.
#    Autogen output is NOT production-ready: it prints a checklist and
#    check/doctor warn on placeholder keys, example endpoints, /tmp
#    sinks, and NOT WIRED Local.record actions (record only).
inkan capture -- python3 your_mcp_server.py > tools.json
inkan autogen tools.json -o policy.inkan --repo owner/repo
inkan check policy.inkan     # ok + warnings (placeholders named)
inkan doctor policy.inkan    # live vs sink, paths, demo/prod verdict

# 2. Pin keys (otherwise ephemeral per process, warned at startup;
#    restart voids pending grants and log continuity).
inkan keygen                 # ~/.config/inkan/keys, seeds 0600

# 3. Serve; approve ask-actions from a second terminal.
inkan mcp policy.inkan --approve pending \
  --approver-seed-file ~/.config/inkan/keys/approver.seed \
  --log-seed-file ~/.config/inkan/keys/log.seed
# second terminal:
inkan pending list
inkan pending show <request_id>     # exact action
inkan pending approve <request_id>  # or: reject
```

Client config snippets (Claude Code / Cursor / generic stdio) and the
tty-approval caveat: `examples/mcp-clients.md`. Migration guide:
`MIGRATION.md`. Other commands: `operator-demo` (dogfood, see
CASE-STUDY.md), `conformance`, `latency --n 5 --budget-ms 50`,
`phone-demo`, `python3 -m unittest discover -s tests -v`.

Key lifecycle: seed files are 0600 and never printed; back them up
offline. Rotating (`inkan keygen --force`) voids pending grants and
old log heads will not verify under new keys. Env equivalents:
`INKAN_APPROVER_SEED_FILE` / `INKAN_LOG_SEED_FILE` (or legacy hex
`INKAN_APPROVER_SEED` / `INKAN_LOG_SEED`).

## MCP adapter (P0)

Expose each declared action as one MCP tool — and nothing else. There
is no approve tool, no policy tool, no raw driver tool, so the agent
cannot approve itself; the principal is fixed server-side.

```sh
# stdio MCP server; ask-rules queue for the operator (default),
# who approves the exact action from a second terminal:
inkan mcp examples/demo.inkan --approve pending
inkan pending list && inkan pending approve <request_id>
# or: --approve tty prompts on /dev/tty (needs a real terminal
# separate from the MCP client's stdio; headless = refuse)
```

- `tools/list` derives JSON Schema from action params (enum types,
  `Path<Resource>` confinement note, `Text<N>` maxLength) plus
  destructive/open-world annotations.
- `tools/call`: `auto` rules commit; `ask` rules need a human grant
  out of band (callback / tty / `inkan pending` operator queue in a
  second terminal) or return `pending_approval` and write nothing.
  The pending queue directory is operator-only (0700) and never
  exposed over MCP; run it under the operator's OS user in production. Policy denials are tool
  results with `isError: true`; unknown tools are JSON-RPC errors.
- `autogen` turns an existing MCP server's `tools/list` JSON into a
  complete check-passing policy: reads skipped, irreversible `ask`,
  reversible `auto`, unknown writes `ask` (fail closed). Operator
  reviews classification/selectors instead of authoring a language.
  (`stubgen` remains for hand-authored policies.)

## Wallet gate (default-on proof)

Fresh install, shipped `examples/wallet.inkan`, no settings changed:
quote is `auto`; send/approve-spender are `ask owner` with closed
recipient/spender allowlists and a 100-unit cap — no unlimited
approval action exists. `inkan wallet-demo` proves attacker
recipient, over-cap, unlimited approval, self-approval, replay, and
post-approval tamper are all denied and logged, while exact
owner-approved actions record to a local sink (`live=False`, no
seed/key/funds/network). Write-up + honest limits: `WALLET-GATE.md`.
PDOGE-specific local proof: `examples/pdoge-wallet.inkan` pins chain
`42069` + token `pBTC` + token contract as closed types (1 pBTC cap,
placeholder addresses); `inkan pdoge-wallet-demo` proves
wrong-chain/wrong-token/fake-contract denials with 0 funds/RPC/deploy.
Sysadmin adversarial review + live-funds NO-GO checklist:
`PDOGE-WALLET-REVIEW.md`.

`inkan rehearsal-demo` builds the approval solution on a worthless
`TEST` token: trusted approver (pinned policy/allowlist, exact-hash
confirmation), rehearsal signer (re-verifies grant, fake signature,
no EVM key), and a persistent fsynced journal so replay/rate/
revocation/aggregate state survives restart. Design + honest limits:
`APPROVAL-SOLUTION.md`. No live funds.

## Dogfood case study

Bob built sudo for his own daily pain; the first real inkan-authority policy
gates its own operator. `examples/operator.inkan`: principal `muse`
drafts freely (`auto`); send email / post / publish each need
Domenic's exact-action grant, logged in the hash chain. Demo uses
local sinks and a scripted approver — nothing live. Full write-up
with actual output and log proof: `CASE-STUDY.md`.

## What's here

| File | Role |
|---|---|
| `inkan/parse.py` | Lexer + recursive-descent parser for `.inkan` policies |
| `inkan/check.py` | Checker: Selector-vs-Data types, effects, T-ALLOW (no auto on irreversible / auto-with-read), wildcard + self-guard rejection |
| `inkan/ir.py` | Canonical JSON (sorted keys, no floats/dupes), SHA-256 |
| `inkan/runtime.py` | Planner / approver / driver / hash-chained audit log; exact-action grants, single-use, expiry, revocation, rate limits, path confinement |
| `inkan/ed25519.py` | Pure-Python Ed25519 (RFC 8032 test vector in tests) — prototype only, not constant-time |
| `inkan/toy.py` | Deliberately flawed toy host — attacks succeed here |
| `inkan/mcp.py` | MCP stdio adapter: actions as tools, approval out of band only |
| `inkan/autogen.py` | MCP schema -> complete check-passing policy (ask/auto by reversibility) |
| `inkan/driver_proc.py` | Separate-process driver: no approver seed, re-derives + verifies, single-use |
| `inkan/drivers.py` | GitHub/Email/Social/Local safe local-sink drivers (no network) |
| `inkan/operator_demo.py` | Dogfood demo: gate operator email/post/publish, log proof (`CASE-STUDY.md`) |
| `inkan/wallet_demo.py` | Default-on wallet-gate proof: fresh-install defaults, attacker input denied, local sink (`WALLET-GATE.md`) |
| `inkan/pdoge_wallet_demo.py` | PDOGE pBTC local-test proof: chain/token/contract pinned, 15 denials, 0 funds/RPC/deploy (`PDOGE-WALLET-REVIEW.md`) |
| `inkan/crypto.py` | Ed25519 backend: `cryptography` > PyNaCl > pure-Python fallback |
| `inkan/conformance.py` | Runnable conformance criteria (`CONFORMANCE.md`) |
| `inkan/denials.py` | Denial code + plain reason + one-step fix (text + structured) |
| `inkan/latency.py` | End-to-end latency p50/p95 vs budget, backend named |
| `inkan/phone.py` | Phone-sized pending-approval cards (local, read-only HTML) |
| `inkan/pending_queue.py` | Operator pending queue: second-terminal list/show/approve/reject |
| `inkan/keys.py` | `inkan keygen` seed files (0600) + pinned/ephemeral seed loading |
| `inkan/warnings.py` | Placeholder / NOT WIRED warnings for check/autogen/doctor |
| `examples/mcp-clients.md` | Claude Code / Cursor / generic MCP client configs |
| `CHANGELOG.md` | Changelog + weekly user-complaint template |
| `inkan/stubgen.py` | MCP tool schema -> `.inkan` action stubs (no allow rules) |
| `tests/test_inkan.py` | Attack tests (toy vs inkan-authority), checker rejects, invariants I1–I8 |
| `tests/test_mcp.py` | MCP protocol/call/stdio tests + stub generator |

## Invariants enforced in prototype

- **I1 Exactness** — grant binds hash(policy, request, principal, action, args, plan); changing one argument or the file body after approval fails.
- **I2 Single use** — replay denied. **I3 Order** — intent logged before write; no grant, no write.
- **I4 Freshness** — expiry + revocation checked at commit. **I5 Policy** — policy change voids pending grants.
- **I6 Human** — irreversible writes need an approver signature the agent cannot forge.
- **I7 Confinement** — reads/writes only as declared in `uses`. **I8 Self-guard** — no resource at `/`, over policy/keys/log, or escaping via `../`/symlink.

## Honest limits (v0.1 prototype)

- Driver runs in a separate process with no approver seed; separate
  OS user deployment is documented in `MIGRATION.md`, not automated.
- Crypto: audited `cryptography` if installed, else disclosed
  pure-Python prototype fallback (slow, not constant-time).
- Drivers are safe local sinks (Dir create-only, GitHub/Email/Wallet/
  Local records, no network; Wallet holds no seed/key/funds); live
  API swap is one `execute()` per driver, outside review first.
- Does not cover: human approving a correctly-displayed harmful action, compromised approver screen/host root, malicious driver, leaks through allowed reads.
- Prior art exists (CaMeL, TACIT, Tenuo, Cedar, Biscuit, sudo/run0). Claim is the small reviewable combination + runnable attack tests, not novelty of exact-argument approval.
- Name check done 2026-12-27 (`NAME-CHECK.md`): bare "Inkan" is crowded —
  PyPI `inkan` is an unrelated ML package, and other software (incl. an
  `inkan mcp` tool and a trust/authentication company) uses the name.
  Public product renamed **inkan-authority** 2026-12-27 (`inkan` kept as
  internal codename only); `pip install inkan` does **not** install this
  project, and `inkan-authority` is not yet published to PyPI.

## Next

Signed phone approver app (local card queue exists), live GitHub/Email drivers, TLA+ model of I1–I5, property/fuzz tests, outside review before any real secret. Roadmap: `NEXT.md`. Spec: Domenic's `Writ_v0.1` docx (internal codename Inkan v0.1).

## License

Apache-2.0 — see `LICENSE`. Copyright 2026 Domenic Lipoma.
