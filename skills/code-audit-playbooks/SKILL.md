---
name: code-audit-playbooks
description: "Invoke this skill for authorized white-box source code audits: source-to-sink taint review, authentication/authorization flaws, injection, deserialization, SSRF, secrets, crypto, race conditions, prototype pollution and language/framework-specific sink playbooks. Reference notes live in references/."
---

# Code audit playbooks

Authorized source review only. Use with ARTEX's built-in `codeaudit` and `third-party-code-review` skills.

## References

- `references/` — focused source-audit playbooks by vulnerability class and language/framework (Go, Java, Python, PHP, Node, .NET, Ruby, Rails, GraphQL, crypto, secrets, TOCTOU, ReDoS, mass assignment and more).
- `${SKILL_DIR}/references/` — resolved absolute path inside the worker.

## Workflow

1. Map entry points and trust boundaries first; identify every user-controllable input.
2. Trace forward from source to dangerous sink with concrete file/line references and data-flow proof.
3. Grep the reference library for the sink or framework class when you need a checklist or payload shape.
4. Verify each candidate with a minimal PoC or deterministic reasoning that rules out sanitizers and framework defaults; drop speculative findings.
5. Report root cause, reachable path, impact, reproduction and remediation through ARTEX's finding workflow with quoted evidence.
