# MCP client configs for Inkan

Point your MCP client at Inkan instead of the raw server. Each policy
action becomes one tool; there is no approve/policy/driver tool, so
the agent cannot approve itself. Irreversible (`ask`) actions return
`pending_approval` and wait for the operator in a second terminal:

```sh
inkan pending list
inkan pending show <request_id>     # exact action, expiry
inkan pending approve <request_id>  # or: inkan pending reject <id>
```

Paths below assume the venv install from the README
(`git clone`, `python3 -m venv .venv`, `.venv/bin/pip install -e
'.[crypto]'`). Replace `/path/to/inkan` and the policy path. If you
installed with pipx, `command` is just `inkan`.

## Claude Code (`.mcp.json` in your project)

```json
{
  "mcpServers": {
    "inkan": {
      "command": "/path/to/inkan/.venv/bin/inkan",
      "args": ["mcp", "/path/to/policy.inkan", "--approve", "pending",
               "--approver-seed-file",
               "/home/you/.config/inkan/keys/approver.seed",
               "--log-seed-file",
               "/home/you/.config/inkan/keys/log.seed"]
    }
  }
}
```

## Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "inkan": {
      "command": "/path/to/inkan/.venv/bin/inkan",
      "args": ["mcp", "/path/to/policy.inkan", "--approve", "pending"]
    }
  }
}
```

## Generic stdio MCP client

Command: `/path/to/inkan/.venv/bin/inkan`
Args: `mcp /path/to/policy.inkan --approve pending`
Transport: stdio, newline-delimited JSON-RPC 2.0.
Protocol versions: 2025-06-18, 2025-03-26, 2024-11-05.

## Approval modes: pending vs tty

- `--approve pending` (default): ask-actions queue in
  `~/.local/state/inkan/pending` (override `--queue-dir DIR` /
  `$INKAN_PENDING_DIR`; the operator CLI must use the same directory).
  The queue directory is created 0700; keep it under the operator's
  OS user, unwritable by the agent/host user. Approving commits the
  exact action in the running server; if the server exited, the
  request is stale and `inkan pending` refuses to decide it.
- `--approve tty`: prompt on `/dev/tty`. This needs a real terminal
  separate from the MCP client's stdio pipes. Headless clients have
  no tty and Inkan refuses (fail closed, never auto-approves) -- use
  pending mode there.

## Capturing an existing server's tools/list

```sh
inkan capture -- python3 your_mcp_server.py > tools.json
inkan autogen tools.json -o policy.inkan --repo owner/repo
inkan check policy.inkan    # warnings name every placeholder
inkan doctor policy.inkan   # live vs sink verdict per resource
```

Accepted `tools.json` shapes: `{"tools": [...]}`, a full JSON-RPC
`{"result": {"tools": [...]}}` response, or one tool object. Each
tool needs `name` and usually `inputSchema.properties`. Autogen
output is not production-ready until its printed checklist is done
(keys, classification/selectors, real resources; `Local.record`
actions are NOT WIRED and record only).
