# Migrating an existing MCP server behind Inkan

Keep the model (exact-action grants), remove the friction. You do not
hand-write a language, replace your tools, or approve every call.

## 1. One command in

Python >= 3.12. Stock Debian/Ubuntu pip is externally-managed
(PEP 668), so install into a venv (or pipx), not system pip:

```sh
git clone https://github.com/taylorbandzgang-rgb/inkan.git
cd inkan
python3 -m venv .venv
.venv/bin/pip install -e '.[crypto]'  # audited Ed25519; omit [crypto] for stdlib demo
.venv/bin/inkan quickstart            # autogen + check + demo + conformance
# pipx alternative: pipx install '.[crypto]' && inkan quickstart
# stdlib-only, no install: from the checkout root only,
#   python3 -m inkan.cli quickstart
```

## 2. Auto-generate policy from your tool schema

Capture your server's `tools/list` JSON, then generate + review.
Autogen prints a checklist and refuses to overwrite an existing
policy without `--force`; `check`/`doctor` warn on every placeholder
(keys, example endpoints, /tmp sinks) and on NOT WIRED
`Local.record` actions, which only record the plan locally and never
call the upstream tool:

```sh
inkan capture -- python3 your_mcp_server.py > tools.json
inkan autogen tools.json -o policy.inkan --repo owner/repo
inkan check policy.inkan
inkan doctor policy.inkan   # live vs sink, paths, demo/prod verdict
inkan keygen                # pin approver/log keys (seeds 0600)
```

Defaults are conservative and annotated in the file: read-only tools
skipped, irreversible/destructive tools `ask owner expires 5m`,
reversible create/draft tools `auto` with rate limits, unknown writes
`ask` (fail closed). Enum arguments become closed types, so a
poisoned recipient outside the enum cannot even be expressed.

Review three things before production (the only human decisions):
classification per tool, which arguments are Selectors (choose a
target), and resource paths/repos. Everything else is generated.

## 3. Put the gateway in front, approval only when irreversible

```sh
inkan mcp policy.inkan --approve pending  # default: operator queue
# second terminal:
inkan pending list
inkan pending show <request_id>
inkan pending approve <request_id>        # or reject
# alternative: --approve tty prompts on /dev/tty (real terminal only;
# headless clients should use pending)
```

Point your MCP client at Inkan instead of the raw server
(copy-paste configs: `examples/mcp-clients.md`). Each action
is one tool; there is no approve/policy/driver tool, so the agent
cannot approve itself. Reversible actions run `auto` (no approval
fatigue); irreversible actions need a human signature over the exact
plan hash — changing one argument after approval fails.

## 4. Separate the driver process

Execution, single-use grant tracking, and the audit log move to a
child process holding no approver key (public key only):

```python
from inkan.driver_proc import SeparateDriver
with SeparateDriver("policy.inkan", approver_pk) as drv:
    result = drv.commit(prepared, grant)   # re-derived + verified in child
```

For the full boundary run the driver under a separate OS user with
write access only to its resources/sink; planner and approver keys
never enter that account.

## 5. Drivers: local sinks first, live swap last

GitHub (`create_issue`/`comment`/`create_draft`) and Email
(`send`/`draft`) drivers ship as safe local sinks — create-only JSON
records, no network, secrets referenced by env-var name only. Prove
the approval path end to end, then replace `execute()` in
`inkan/drivers.py` with the real API call sending exactly the plan
fields. Grant/policy/log checks do not move.

## 6. Prove it: conformance

```sh
inkan conformance   # PASS/WARN/FAIL per criterion, exit 1 on failure
                    # (WARN = pure-Python prototype crypto)
```

See `CONFORMANCE.md`. Rollback is removing the gateway from the
client config — your original MCP server was never modified.
