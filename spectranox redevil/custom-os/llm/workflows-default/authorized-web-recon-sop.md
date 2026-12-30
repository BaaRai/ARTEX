# Authorized Web Reconnaissance Standard Operating Workflow (SOP)

## Purpose
Standard end-to-end defensive reconnaissance workflow for assessing an **owned or explicitly authorized** web domain using `sudo spectranox`, Spectranox Security AI, and Spectranox Redevil.

## Step-by-Step Procedure
1. **Verify Written Authorization & Rules of Engagement (RoE)**:
   - Confirm signed permission, exact in-scope domains/IPs, testing window, and emergency contact.
   - Check `https://<target>/.well-known/security.txt` if working under a VDP / Bug Bounty Safe Harbor.
2. **Lock Spectranox Guardrails to Scope**:
   - Run `sudo spectranox guardrails preset strict` (or `balanced`).
   - Whitelist only approved domains: `sudo spectranox guardrails allow-domain <target>` and `sudo spectranox guardrails set network_scope.require_allowlist true`.
   - For confidential client assessments, disable training logging: `sudo spectranox guardrails set privacy_and_persistence.auto_log_training_jsonl false`.
3. **Passive-First Intelligence Gathering**:
   - Run BuiltWith/WhatWeb tech profiling, TLS/X.509 inspection, 6-source CT/OSINT subdomain discovery, and WHOIS/RDAP/DNS (`SPF`, `DMARC`, `NS`, `MX`).
4. **Controlled Service Discovery**:
   - After guardrail confirmation (`[y/N]`), run non-intrusive `nmap` service discovery (`quick` top-100 or `web` profile) to map exposed ports and service versions.
5. **Browser Passive Audit (Optional)**:
   - Open the authorized site in **Spectranox Redevil** to collect DOM metadata, cookie security flags (values redacted), and 152-rule OWASP ZAP passive audit findings.
6. **AI Defensive Synthesis & Hardening Delivery**:
   - Review Spectranox Security AI's structured 6-section analysis, prioritize Critical/High exposures (exposed DBs, dangling CNAMEs, expiring certs, missing CSP/HSTS/DMARC), and export the redacted report.
7. **Post-Engagement Audit & Cleanup**:
   - Verify `sudo spectranox guardrails audit` shows zero out-of-scope calls and retain evidence strictly within the agreed retention window (default 30 days).
