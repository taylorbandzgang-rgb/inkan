# Changelog

All notable changes to Inkan. Format: [Keep a Changelog](https://keepachangelog.com).
Weekly user-complaint fixes land under **Unreleased → Complaint fixes**
with the complaint quoted, so users can see their report closed.

## [Unreleased]

### Complaint fixes
- "False denials / breaks workflow": every MCP denial now carries a
  stable code, plain reason, and one-step fix suggestion
  (`inkan/denials.py`, text + `structuredContent`). Policy is never
  widened automatically.
- "Latency": `inkan latency [--n N] [--budget-ms MS]` measures
  end-to-end auto commit (p50/p95/max), names the crypto backend, and
  exits non-zero over budget. Pure-Python Ed25519 is the known slow
  path; fix is `pip install -e '.[crypto]'`.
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
