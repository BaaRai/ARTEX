# C2 adapter reference

The kit ships a dependency-free C2 adapter framework in `c2/`:

- `c2/c2_adapter.py` — CLI and importable library.
- `c2/adapters/sliver.py` — Sliver client resource-script adapter.
- `c2/adapters/adaptix.py` — AdaptixC2 HTTP/CLI adapter.
- `c2/adapters/cobaltstrike.py` — Cobalt Strike HTTP/CLI bridge adapter.
- `c2/adapters/generic_http.py` — generic REST bridge for other frameworks (Mythic, Havoc, Metasploit, custom).
- `c2/c2_mcp_server.py` — MCP stdio server exposing C2 operations to ARTEX agents.
- `c2/c2-config.example.json` — multi-framework configuration example.
- `c2/configs/*.example.json` — per-framework examples.

## Common actions

| Action | CLI | MCP tool |
| --- | --- | --- |
| Health/status | `c2_adapter.py ... status` | `c2_status` |
| List sessions/beacons | `... sessions` | `c2_sessions` |
| List listeners | `... listeners` | `c2_listeners` |
| Execute command | `... execute --session S --command C` | `c2_execute` |
| Upload file | `... upload --session S --local L --remote R` | `c2_upload` |
| Download file | `... download --session S --remote R --local L` | `c2_download` |
| Generate payload | `... generate --protocol P --host H --port N --os O --arch A --save F` | `c2_generate` |
| Kill session | `... kill --session S` | `c2_kill` |

Every operation returns JSON and appends an audit entry to `audit_log` (default `c2-audit.jsonl`) with timestamp, framework, action, arguments (secrets masked) and result summary. Use it as the C2 cleanup ledger.

## Configuration

- Copy `c2/c2-config.example.json` to a private path readable only by the operator/runner.
- Expand secrets from environment variables: `${C2_TOKEN}` style placeholders are resolved at load time; never commit tokens.
- `timeout_seconds` bounds each adapter call; `audit_log` points to a path inside the workspace or task archive.

## Adding a framework

1. Create `c2/adapters/<name>.py` implementing the base adapter interface (or configure `generic_http` with endpoint templates).
2. Add a config block in `c2/c2-config.example.json` and a reference in `skills/c2-operations/references/`.
3. Optionally add a matching MCP preset or runner profile.
4. Keep all actions authorized, logged and reversible; never auto-execute destructive tasks.
