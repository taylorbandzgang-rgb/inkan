# Inkan usability — sysadmin first-run simulation

Date: 2026-12-26 (America/New_York)
Scope: simulated first run only — install, autogen, demo/quickstart,
doctor/latency, bad-input handling, denials. Nothing published, no
live driver, no real secret. Method: clean copy in `/tmp`, system
Python 3.12.3, then a venv install; commands timed; deliberately
wrong inputs tried the way a sysadmin would fat-finger them.

## Verdict in one line

The demo story lands (poisoned README denied, exact approval shown,
replay denied, conformance 9/9 in ~7s), but a sysadmin following the
README literally hits a wall at step 1, and after autogen cannot tell
what is real, what is a sink, or what to do next. Fix install +
"what happens next" before adding features.

## What worked (keep)

- `quickstart` end-to-end: autogen check ok, demo denials readable,
  approval screen shows exact recipient/body + IRREVERSIBLE,
  conformance 9/9. Total ~7.2s stdlib-only.
- `autogen examples/tools.json -o policy.inkan` → `check` ok
  (2 actions, 2 allow rules); generated file is commented with
  classification rationale.
- Denial taxonomy (`inkan/denials.py`): stable code + plain reason +
  one-step fix, never auto-widens policy. This is the best
  sysadmin-facing surface in the repo.
- `doctor` names crypto backend and live-swap step per resource.
- `latency` is honest: p50 ~870ms pure-Python, OVER 50ms budget,
  prints the fix, exits 1.

## Ranked issues

### P0 — blocks first run

1. **README install command fails on stock Debian/Ubuntu.**
   `pip install -e '.[crypto]'` → PEP 668
   `externally-managed-environment`, exit 1. README/MIGRATION give no
   venv or pipx path, and no clone URL / PyPI name, so step 1 assumes
   the reader is already in a checkout with a writable Python.
   Fix: lead with venv (and pipx) commands, state Python ≥3.12,
   show clone → cd → venv → install → `inkan quickstart` as one
   copy-paste block. Acceptance: fresh Ubuntu VM, paste block,
   quickstart passes.

2. **Stdlib fallback only works from repo root.**
   `python3 -m inkan.cli quickstart` from any other directory →
   `ModuleNotFoundError`. README presents it as the no-install path
   without saying "run from checkout root."
   Fix: say so in README, or make quickstart not depend on cwd
   (examples path already resolved relative to package; the import
   is the problem). Acceptance: documented commands work verbatim
   from the directory the README puts you in.

3. **Autogen output looks production-ready but is placeholders.**
   Generated policy contains `ed25519:AGENT` / `ed25519:PHONE`
   placeholder keys, `smtp.example.com`, and a `/tmp/inkan-sink`
   resource, yet `check` says only "ok (2 actions, 2 allow rules)"
   and autogen says only "review before use" — no list of what to
   review, no next command printed.
   Fix: autogen prints a numbered review checklist (keys, selectors,
   resource paths, classification) + next commands (`check`,
   `doctor`, `mcp`); `check` warns (not fails) on placeholder keys,
   example domains, `/tmp` resources. Acceptance: a sysadmin can
   name every placeholder from command output alone.

4. **`files/delete` autogens to a do-nothing sink, silently.**
   Unknown/destructive tools become `Local.record` writes to a sink
   dir. Safe, but a sysadmin who wires this in believes delete is
   gated when it is actually discarded — false confidence is worse
   than an error.
   Fix: autogen marks sink-mapped actions loudly in file + stdout
   ("NOT WIRED: records only, deletes nothing"), and `doctor`
   repeats it. Acceptance: no action can be mistaken for live.

5. **Pending approval queue has no operator CLI.**
   `--approve pending` (the default) queues in-process; there is no
   `inkan pending` / `approve <id>` command to list or decide from
   another shell — only `phone-demo`. A sysadmin running the MCP
   server headless is stuck with writes that never resolve.
   Fix: operator subcommands over a queue file/socket, or document
   pending as demo-only and default docs to tty. Acceptance:
   start server, trigger ask action, approve from second terminal.

### P1 — first-hour friction

6. **Tracebacks on ordinary mistakes.** Missing policy file and
   malformed tools JSON both dump full Python tracebacks (exit 1).
   Sysadmins read that as "broken," not "my typo."
   Fix: catch OSError/JSON/parse/check errors at CLI boundary →
   one-line `error: <file>: <problem>` + fix hint, exit 2.
   Acceptance: no traceback for missing file, bad JSON, bad policy,
   unknown option value (e.g. `--n abc`).

7. **`--help` exits 2; usage is one giant line.** No per-subcommand
   help, no `--version`, no examples in usage. `--help` returning
   failure breaks shell habits and scripts probing the tool.
   Fix: argparse (or hand-rolled equivalent): `inkan --help` exit 0,
   `inkan <cmd> --help`, `--version`. Acceptance: help exits 0 and
   each subcommand documents its flags.

8. **`doctor` says `ready=True` for non-existent `/srv` paths and
   `live=False` sinks in the same breath.** "Ready" + "not live" +
   missing directories reads as contradictory.
   Fix: split fields: `driver: sink|live`, `path exists: yes|no`,
   `writable: yes|no`, verdict line "demo-ready, not production."
   Acceptance: doctor on demo policy cannot be misread as prod-ready.

9. **Conformance PASS on unaudited crypto.** "PASS crypto backend
   named — audited=False" is technically the criterion, but a
   sysadmin scanning PASS lines takes it as a green light.
   Fix: WARN (not PASS) when backend is pure-Python, with install
   fix; summary `9/9 (1 warning)`. Acceptance: no PASS line hides
   a production blocker.

10. **Keys are ephemeral and undocumented.** Approver/log seeds are
    random per process unless `INKAN_APPROVER_SEED` /
    `INKAN_LOG_SEED` env hex is set — only discoverable by reading
    `cli.py`. Restart silently voids grants and breaks log
    continuity; there is no `keygen` command.
    Fix: `inkan keygen` writing 0600 key files, README section on
    key lifecycle/rotation, startup warning when ephemeral.
    Acceptance: restart with same keys verifies prior log head.

11. **No MCP client config example.** MIGRATION says "point your MCP
    client at Inkan" with no JSON snippet for Claude Code / Cursor /
    generic stdio, and no note that tty approval needs a real
    terminal separate from the client's stdio.
    Fix: copy-paste client configs + tty caveat. Acceptance:
    sysadmin connects one real client without reading source.

12. **How to capture `tools/list` JSON is unstated.** Autogen input
    format is the whole onboarding path, but nothing shows how to
    get that JSON from an existing server, or which wrapper shapes
    are accepted. `examples/tools.json` is minified one-line JSON.
    Fix: `inkan capture` helper or documented one-liner; pretty-print
    example; error message naming expected shape. Acceptance:
    from a running MCP server to policy.inkan in documented steps.

### P2 — polish that compounds

13. `autogen -o` silently overwrites an existing policy file.
    Add refuse-or-`--force`, since policy is a security artifact.
14. Quickstart numbering nests demo steps 1–5 inside step 2, and
    leaves no artifact or "next" line. End with next three commands.
15. Demo denials print bare reasons, not the code+fix format MCP
    denials get. Use `format_denial` everywhere for consistency.
16. Latency fix text says `pip install -e '.[crypto]'` — same PEP 668
    trap as issue 1; point at venv-aware instructions.
17. No systemd unit / service example, log location, or rotation
    story — the first questions after "it works on my terminal."
18. README quick-start block mixes install, demo, doctor, latency,
    phone, tests with no "you are here" ordering for a newcomer;
    split "try it (2 min)" from "operate it."

## Fix order (Bob-style: smallest thing that unblocks a real user)

1. README install block (venv/pipx, clone, cwd) — issue 1, 2, 16.
2. CLI error boundary + `--help`/`--version` — issue 6, 7.
3. Autogen review checklist + sink/placeholder warnings in
   autogen/check/doctor — issue 3, 4, 8, 9.
4. Pending-approval operator CLI — issue 5.
5. Keygen + key lifecycle docs — issue 10.
6. MCP client configs + tools/list capture — issue 11, 12.
7. P2 polish in one pass — issue 13–18.

Each fix ships with the acceptance test named above; a fix without
its first-run test is not done.

## Honest limits of this simulation

One environment (Debian-family, Python 3.12.3), no real MCP client,
no macOS/Windows, no audited-crypto install (network install of
`cryptography` not attempted), no separate-OS-user deployment.
Timings are this machine only. Issues are ranked by first-run
blocking power, not by security severity.
