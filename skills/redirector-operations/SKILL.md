---
name: redirector-operations
description: "Invoke this skill to run authorized ARTEX operations through a redirector hop: direct MCP/HTTP agent in front of the target or a C2-style reverse long-poll tunnel via relay, executing exec/http/tcp/dns on the redirector host, filtering output server-side to cut latency and tokens, and enforcing scope/audit."
---

# Redirector operations

Authorized targets only. The redirector executes commands and HTTP/TCP/DNS interactions on a separate host in front of the target, so target traffic and tooling run near the target while ARTEX stays on its own network. It is like a C2 redirector for ARTEX tools, with MCP and HTTP APIs.

## References

- `references/redirector-playbook.md` — deployment, direct vs reverse mode, scope/security, token-saving patterns and troubleshooting.
- `../redirector/README.md` (kit root) — full config/API reference.
- `${SKILL_DIR}/references/redirector-playbook.md` — resolved absolute path inside the worker.

## Tools (MCP server `redirector` / `redirector-relay`)

- `redirector_status` — host, PID, configured scope and allowed commands.
- `redirector_exec` — run `command` or `argv` on the redirector; supports `timeout_s`, `max_bytes`, `include_regex`, `exclude_regex`, `head_lines`, `tail_lines`.
- `redirector_http` — send HTTP from the redirector; returns status, headers and filtered/truncated body.
- `redirector_tcp` — connect/banner/send to an in-scope host:port.
- `redirector_dns` — DNS lookups from the redirector.

## Operating rules

1. Confirm the redirector host, target scope (`scope_domains`/`scope_cidrs`), allowed commands and authorization before use. Keep `allow_private=false` unless the engagement explicitly covers private ranges.
2. Prefer structured tools (`redirector_http`, `redirector_tcp`, `redirector_dns`) over shell for scope enforcement; use `argv` instead of `command` where possible.
3. **Save tokens**: request filtered output (`include_regex`, `exclude_regex`, `head_lines`, `tail_lines`, `max_bytes`) and compact status/headers instead of dumping full scan/HTML output. Record evidence quotes and facts in ARTEX.
4. Keep the redirector token in environment/secret storage; use TLS/reverse proxy/VPN; never expose the agent/relay unauthenticated.
5. Every action is written to the redirector/relay audit JSONL — use it as the cleanup ledger and include it in reporting.
6. ARTEX target gate, scope and intercept approvals still apply to the agent's decisions; the redirector is an execution hop, not an authorization bypass.
7. On shutdown, stop the agent/relay, remove temporary files/payloads and review the audit log.
