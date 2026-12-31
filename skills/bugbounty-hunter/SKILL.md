---
name: bugbounty-hunter
description: "Invoke this skill when hunting an authorized bug bounty or responsible-disclosure program: scope discipline, high-impact triage, zero false positives, clear root cause, practical reproducible PoC, realistic business impact and report-ready findings. Includes report-quality brief in references/."
---

# Bug bounty hunting

Authorized bug bounty / responsible-disclosure programs only. This skill adapts a senior bug-bounty brief focused on real, reportable vulnerabilities with minimal false positives and report-quality evidence.

## References

- `references/bugbounty.md` — the complete bug bounty brief: scope and analysis rules, verification discipline, PoC and impact requirements, report sections.
- `${SKILL_DIR}/references/bugbounty.md` — resolved absolute path inside the worker.

## Operating rules

1. Confirm the program's policy, in-scope assets, forbidden techniques and impact budget from the operator/task brief. ARTEX scope, target-gate and intercept approvals are authoritative.
2. Prefer high-impact, in-scope classes: broken access control (IDOR/BOLA/BFLA), business logic and state manipulation, API abuse, injection (SQLi/NoSQLi/SSTI/XSS/XXE/SSRF), authentication/session and file-handling flaws.
3. Assume normal attacker capabilities only; drop findings that need insider access, unrealistic assumptions or pure theory.
4. Verify each finding with a reproducible PoC and the confirming action (not just a scanner or tool message). Use ARTEX fact/finding tools and exact evidence quotes; a lead is not a finding.
5. Report only real impact and quantify it: who is affected, what they lose, preconditions and the minimal fix. No DoS or data exfiltration beyond the minimum authorized proof.
6. Avoid out-of-scope or third-party targets; a redirect, DNS alias or proxy route to a denied host remains denied.

Companion skills: `pentest-web-methodology`, `web-payloads-advanced`, `api-security`, `api-recon` and `finding-evidence` for ARTEX evidence gates and reporting.
