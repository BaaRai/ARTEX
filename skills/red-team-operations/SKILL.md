---
name: red-team-operations
description: "Invoke this skill for authorized adversary-simulation and red team engagements: operational planning, OPSEC, execution depth, exploitation chains, detection awareness, cleanup ledgers and reporting. References include red-team doctrine, attack-path chaining and a library of chain playbooks."
---

# Red team operations

Authorized adversary simulation only. Confirm the rules of engagement, target boundaries, prohibited actions, change windows and emergency contacts before the first action. ARTEX target gates, scope constraints, intercept approvals and egress policy are authoritative.

## References

- `references/role_red_team_agent.md` — operator mindset and engagement discipline.
- `references/exploit_depth_doctrine.md` — when to stop at capability proof and when deeper exploitation is justified.
- `references/finding_chainer.md` — turning isolated findings into verified attack paths.
- `references/orchestrator.md` and `references/bugbounty_methodology.md` — coordination and methodology.
- `references/chain_*.md` — playbooks for web, AD, cloud, deserialization, upload/LFI, SSRF and account-takeover chains.
- `${SKILL_DIR}/references/` — resolved absolute path inside the worker. Read only the chain relevant to the current task.

## Operating rules

1. Classify every action as benign, lockout-risky, state-changing or destructive before executing it. Record prior values, obtain authorization and maintain a cleanup ledger for state changes.
2. Prefer the quietest primitive that proves the same objective; note the telemetry it produces (auth events, EDR/AMSI/ETW, service creation, object changes) in every finding.
3. Chain only with verified artifacts: credentials, tickets, certificates, tokens, shells or network reach. State which artifact each step produces and which step consumes it.
4. Keep persistence, destructive actions and C2/beaconing inside the explicitly authorized scope; demonstrate capability instead of running the full destructive action when out of scope.
5. Report with ARTEX evidence gates: exact commands, verbatim outputs, bound traffic or tool-output facts, measured impact, remediation and detection notes.
6. Never bypass a platform authorization denial through an alternate spelling, alias, route or tool.
