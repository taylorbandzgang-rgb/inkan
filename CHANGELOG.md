# Changelog

All notable changes to Inkan. Format: [Keep a Changelog](https://keepachangelog.com).
Weekly user-complaint fixes land under **Unreleased → Complaint fixes**
with the complaint quoted, so users can see their report closed.

## [Unreleased]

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
