# Inkan v0.1 — exact-action authority (prototype)

Sudo-inspired, not a sudo clone. Sudo solved all-or-nothing root with a
named user, one command, policy, and a log. AI agent hosts have the same
structural flaw: one component identifies the caller, decides, acts, and
records — so a flaw in approval becomes a flaw in everything.

Inkan is a small language where a handler can only **describe** one write
(a frozen Plan), and a separate driver performs exactly what signed
policy or a person approved — approval signs a hash of the whole action,
never a tool name.

Designed to find High-severity agent-authority bugs: the attack tests
reproduce four real CVE patterns (approval-by-name, run-before-decision,
forged confirmation, self-editing permissions) against a deliberately
flawed toy host, then show each failing against Inkan. Run the same
tests against other agent frameworks (on your own setup) to hunt the
class; report anything new privately to maintainers first.

## Quick start

```sh
python3 -m inkan.cli check examples/demo.inkan
python3 -m inkan.cli demo          # poisoned-README demo, local mail sink
python3 -m unittest discover -s tests -v
```

No dependencies (Python 3.12 stdlib only). 24 tests.

## What's here

| File | Role |
|---|---|
| `inkan/parse.py` | Lexer + recursive-descent parser for `.inkan` policies |
| `inkan/check.py` | Checker: Selector-vs-Data types, effects, T-ALLOW (no auto on irreversible / auto-with-read), wildcard + self-guard rejection |
| `inkan/ir.py` | Canonical JSON (sorted keys, no floats/dupes), SHA-256 |
| `inkan/runtime.py` | Planner / approver / driver / hash-chained audit log; exact-action grants, single-use, expiry, revocation, rate limits, path confinement |
| `inkan/ed25519.py` | Pure-Python Ed25519 (RFC 8032 test vector in tests) — prototype only, not constant-time |
| `inkan/toy.py` | Deliberately flawed toy host — attacks succeed here |
| `tests/test_inkan.py` | Attack tests (toy vs Inkan), checker rejects, invariants I1–I8 |

## Invariants enforced in prototype

- **I1 Exactness** — grant binds hash(policy, request, principal, action, args, plan); changing one argument or the file body after approval fails.
- **I2 Single use** — replay denied. **I3 Order** — intent logged before write; no grant, no write.
- **I4 Freshness** — expiry + revocation checked at commit. **I5 Policy** — policy change voids pending grants.
- **I6 Human** — irreversible writes need an approver signature the agent cannot forge.
- **I7 Confinement** — reads/writes only as declared in `uses`. **I8 Self-guard** — no resource at `/`, over policy/keys/log, or escaping via `../`/symlink.

## Honest limits (v0.1 prototype)

- One process with separate objects/keys — not yet separate OS users/processes.
- Pure-Python Ed25519 is slow and not constant-time; swap in `cryptography` for real use.
- Dir driver: create-only (never overwrites). Mail driver: local sink, no real SMTP.
- Does not cover: human approving a correctly-displayed harmful action, compromised approver screen/host root, malicious driver, leaks through allowed reads.
- Prior art exists (CaMeL, TACIT, Tenuo, Cedar, Biscuit, sudo/run0). Claim is the small reviewable combination + runnable attack tests, not novelty of exact-argument approval.
- Check the name "Inkan" for package/trademark conflicts before publishing.

## Next

Separate processes/users, TLA+ model of I1–I5, MCP adapter, property/fuzz tests, outside review before any real secret. Spec: Domenic's `Writ_v0.1` docx (Inkan v0.1).
