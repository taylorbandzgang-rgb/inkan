# Migrating an existing MCP server behind Inkan

Keep the model (exact-action grants), remove the friction. You do not
hand-write a language, replace your tools, or approve every call.

## 1. One command in

```sh
pip install -e '.[crypto]'   # audited Ed25519; omit [crypto] for stdlib demo
inkan quickstart             # autogen + check + demo + conformance
```

## 2. Auto-generate policy from your tool schema

Capture your server's `tools/list` JSON, then:

```sh
inkan autogen tools.json -o policy.inkan --repo owner/repo
inkan check policy.inkan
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
inkan mcp policy.inkan --approve tty      # human approves on /dev/tty
inkan mcp policy.inkan --approve pending  # default: queue, write nothing
```

Point your MCP client at Inkan instead of the raw server. Each action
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
inkan conformance   # PASS/FAIL per criterion, exit 1 on any failure
```

See `CONFORMANCE.md`. Rollback is removing the gateway from the
client config — your original MCP server was never modified.
