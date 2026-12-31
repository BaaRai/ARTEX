---
name: c2-operations
description: "Invoke this skill for authorized command-and-control operations with Sliver, Adaptix, Cobalt Strike or other C2 frameworks: architecture and redirectors, listeners and profiles, implant generation, session/task management, OPSEC and detection, ARTEX adapter/MCP usage, audit logging and cleanup."
---

# C2 operations

Authorized red-team engagements only. C2 infrastructure, listeners, implants and tasking must stay inside the written scope, approved hosts and impact budget. Never deploy persistence, lateral movement or beaconing outside the authorization. Keep an audit/cleanup ledger for every action.

## References

- `references/c2-checklist.md` — planning, OPSEC, detection, operational and cleanup checklist.
- `references/sliver.md` — Sliver adapter config, CLI/resource-script commands and MCP bridge.
- `references/adaptix.md` — AdaptixC2 adapter config (HTTP bridge/CLI) and operational notes.
- `references/cobaltstrike.md` — Cobalt Strike adapter config (HTTP bridge/CLI), profiles and OPSEC notes.
- `references/adapter-reference.md` — kit C2 adapter CLI/MCP reference, config format, audit logging and adding new frameworks.
- `${SKILL_DIR}/references/` — resolved absolute path inside the worker.

## Workflow

1. **Authorize and plan**: approved C2 frameworks, teamserver/redirector hosts, domains/certs, allowed listeners/protocols, implant OS/arch, session rules and cleanup owner.
2. **Isolate infrastructure**: dedicated teamserver, redirectors, domain fronting/categorization as allowed, TLS certificates, logging and access control. Never expose teamserver directly to untrusted networks.
3. **Configure through the kit adapters**: copy `c2/c2-config.example.json` to a private path, set endpoints/tokens via environment placeholders (`${ENV_VAR}`), and verify with `c2_adapter.py --config ... --c2 sliver status` or the MCP tools (`c2_status`, `c2_sessions`, `c2_listeners`, `c2_execute`, `c2_generate`).
4. **Listeners and implants**: match the approved protocol/profile (Sliver implant profiles, Cobalt Strike Malleable C2 profile, Adaptix listener config). Keep sleep/jitter, kill dates and user-agent/host headers consistent with the emulated threat.
5. **Task and track**: use session/task operations through the adapter; log every command, upload/download and generated payload in the audit log; mask secrets in reports.
6. **OPSEC and detection**: prefer in-memory/quiet primitives, avoid noisy process trees, note EDR/network telemetry produced, and document detection opportunities for the blue team.
7. **Cleanup**: kill sessions, remove implants/listeners/payloads, revoke tokens/certs, archive audit logs and confirm no residual access remains. Report the C2 chain, artifacts produced/consumed and cleanup status.
