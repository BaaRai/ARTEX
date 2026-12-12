# Skill enhancement candidates from an external cybersecurity skills library

Date: 2026-12-11
Source compared: [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)
(818 skills, Apache-2.0, agentskills.io format, mapped to MITRE ATT&CK / NIST CSF 2.0 /
ATLAS / D3FEND / AI RMF / F3). Comparison done against the actual cloned files, not just
the README (frontmatter parses to 46 distinct `domain` values; several are duplicate
spellings of the same domain, e.g. `red-teaming`/`red-team`, `identity-access-management`/
`identity-and-access-management`).

Purpose: identify skills from that library that would enhance ARTEX's planner/worker
agents, with a reason for each, and note what should deliberately NOT be adopted.

## 1. What ARTEX has today (14 shipped skills)

| Skill | Role in the hunt |
| --- | --- |
| `api-recon` | Map API surface (paths, methods, params, UI triggers); recon only, stops there |
| `api-security` | Attack the mapped API surface: BOLA/IDOR/BFLA, JWT/OAuth, GraphQL, business logic, rate-limit trust |
| `bbot-recon` | Breadth-first recon: subdomains, takeover surface, archived URLs, param mining, ASN enrichment |
| `nuclei-scan` | Template-based breadth sweep for known CVEs/misconfigs; matches are leads, not findings |
| `codeaudit` | White-box source audit of operator-provided/fetched code |
| `gsc-sast` | SAST/SCA/secret scanning via the GSC MCP instance |
| `finding-evidence` | Facts vs findings discipline, verbatim evidence binding, anti-fabrication rules |
| `playwright-cli` | Browser automation |
| `ghidra` | Static RE of native binaries via the Ghidra sidecar |
| `rea` | RE of binaries/packages (APK, IPA, WASM, JS bundles) via the rea MCP server |
| `patch-diff` | N-day recovery from vendor fixes |
| `edr-bypass-re` | EDR telemetry analysis for authorized adversary simulation (Windows lab only) |
| `third-party-code-review` | Mandatory pre-audit gate before running any third-party code |
| `scopesentry` | ScopeSentry MCP integration |

Strengths: API recon→exploitation chain, recon, RE, code audit, and a strong
evidence/gating culture (program-policy gates, egress politeness, approval layer,
evidence binding).

## 2. What the external library is

818 knowledge-base-style skills across ~34 domains. Each is a `SKILL.md` with
`name`/`description` frontmatter (same agentskills.io standard ARTEX's skill parser
uses — `server/server_mgmt.go` builds spec-compliant SKILL.md files), plus `references/`
and `scripts/` subdirectories. Most carry a per-skill `LICENSE`.

Two structural differences from ARTEX skills matter for adoption:

1. **Style.** Library skills are analyst knowledge bases ("what technique X is, when to
   use it, steps, verification"). ARTEX skills are operational playbooks with hard gates
   (authorization, program policy, egress, evidence). Adoption means porting the technique
   content and wrapping it in ARTEX's gates, not copying files verbatim.
2. **Orientation.** A large share of the library is defensive (SOC, forensics, IR, threat
   hunting, compliance). Those do not fit ARTEX's offensive, authorized-testing mission.

## 3. Recommended additions

### Tier 1 — directly fills gaps in the core mission

#### 3.1 Web exploitation deep-dives (from `web-application-security`, 42 skills)

Adopt a curated set, consolidated into 1–2 ARTEX-style playbooks (e.g.
`web-injection-hunting`, `web-protocol-and-client-side`), from these library skills:

- `exploiting-server-side-request-forgery`, `performing-blind-ssrf-exploitation`
- `testing-for-xxe-injection-vulnerabilities`, `testing-for-xml-injection-vulnerabilities`
- `exploiting-template-injection-vulnerabilities`
- `exploiting-insecure-deserialization`
- `exploiting-prototype-pollution-in-javascript`
- `exploiting-race-condition-vulnerabilities` (TOCTOU; keep ARTEX's "handful of concurrent
  requests, never load tools" rule)
- `exploiting-http-request-smuggling`
- `performing-web-cache-poisoning-attack`, `performing-web-cache-deception-attack`
- `performing-web-application-firewall-bypass`
- `performing-content-security-policy-bypass`
- `testing-for-host-header-injection`, `testing-cors-misconfiguration`,
  `testing-for-open-redirect-vulnerabilities`, `performing-http-parameter-pollution-attack`
- `performing-second-order-sql-injection`, `exploiting-nosql-injection-vulnerabilities`,
  `exploiting-type-juggling-vulnerabilities`
- `bypassing-authentication-with-forced-browsing`, `testing-for-sensitive-data-exposure`,
  `testing-for-email-header-injection`

**Reason:** ARTEX's `api-security` concentrates on API authorization/JWT/GraphQL flaws and
`api-recon` explicitly stops before vulnerability hunting; `nuclei-scan` only surfaces
known-template leads. There is currently no skill guiding workers through classic web
vulnerability classes (SSRF, XXE, SSTI, deserialization, prototype pollution, race
conditions, request smuggling, cache attacks, WAF/CSP bypass). These are among the most
common bounty payout classes, and the library skills provide detect→exploit→verify
workflows that map cleanly onto `finding-evidence`'s proof requirements.

**Integration notes:** rewrite tool references (the library assumes Burp Intruder/Repeater
and similar) to ARTEX's recording proxy, custom HTTP tool, and playwright-cli; WAF-bypass
content must stay manual/polite and inside the program policy (no DoS, no brute force);
race-condition and smuggling tests must respect the egress gates.

#### 3.2 Mobile application security (from `mobile-security`, 13 skills)

Adopt the offensive subset:

- `conducting-mobile-app-penetration-test`
- `performing-android-app-static-analysis-with-mobsf`
- `performing-dynamic-analysis-of-android-app` (Frida)
- `performing-ios-app-security-assessment`, `analyzing-ios-app-security-with-objection`
- `exploiting-deeplink-vulnerabilities`, `testing-android-intents-for-vulnerabilities`
- `performing-mobile-app-certificate-pinning-bypass`
- `exploiting-insecure-data-storage-in-mobile`
- `testing-mobile-api-authentication`
- `intercepting-mobile-traffic-with-burpsuite` (rewrite to ARTEX's traffic proxy)

**Reason:** ARTEX has zero mobile coverage today. `rea` and `ghidra` can open an APK/IPA
container statically, but nothing guides dynamic analysis or mobile-specific test cases
(deep links, exported intents, pinning bypass, local storage, mobile API auth). Bug-bounty
programs routinely include iOS/Android apps, and mobile findings (deeplink takeover,
exported components, weak local storage) are a distinct, high-yield category.

**Integration notes:** Frida/MobSF/emulators are not in the worker image. Follow the
`edr-bypass-re` pattern: state the lab/device requirement up front, report the gap and
stop if unmet, never simulate observations. Decide separately whether to add tooling to
the image or keep these as knowledge-only playbooks.

#### 3.3 AI/LLM security (from `ai-security`, 14 skills)

Adopt the offensive subset, plus two skills that protect ARTEX itself:

- `orchestrating-llm-attacks-with-pyrit` (multi-turn, scorer-driven red-teaming)
- `red-teaming-llms-with-garak` (probe suites: jailbreak, prompt injection, data leakage)
- `testing-for-system-prompt-leakage`
- `testing-prompt-injection-in-rag-pipelines`
- `detecting-indirect-prompt-injection`
- `assessing-vector-and-embedding-weaknesses` (RAG store probing)
- `auditing-mcp-servers-for-tool-poisoning` (Invariant Labs mcp-scan + manual checks)
- `securing-agentic-ai-tool-invocation` (defense-in-depth for agent tool call gates)

**Reason:** three distinct benefits. (1) LLM apps, chatbots, and RAG features are an
increasing bug-bounty target class, and ARTEX has no skill for testing them — prompt
injection, system-prompt leakage, and RAG poisoning are the equivalent of IDOR for AI
targets. (2) ARTEX itself is an LLM-agent platform that integrates MCP servers (`rea`,
`scopesentry`); `auditing-mcp-servers-for-tool-poisoning` and
`securing-agentic-ai-tool-invocation` inform hardening of ARTEX's own tool-invocation
layer (prompt-injection-resistant tool approval, description pinning). (3) Target content
flowing into planner/worker context is an indirect-prompt-injection surface for ARTEX's
own agents; this knowledge doubles as internal safety guidance.

**Integration notes:** PyRIT/garak are not in the image; treat as gap-reporting skills or
add tooling deliberately. Rate limits matter — multi-turn red-teaming against a live
third-party LLM endpoint must stay inside the program's authorized envelope and egress
budgets.

#### 3.4 Cloud attack surface (offensive subset of `cloud-security`, 66 skills)

Adopt only the attacker-side skills:

- `conducting-cloud-penetration-testing` (methodology)
- `enumerating-cloud-with-cloudfox` (read-only Describe/List/Get enumeration)
- `auditing-aws-s3-bucket-permissions`
- `performing-cloud-penetration-testing-with-pacu`, `exploiting-aws-with-pacu`
- `performing-gcp-penetration-testing-with-gcpbucketbrute`
- `performing-aws-privilege-escalation-assessment`
- `performing-serverless-function-security-review`
- `detecting-aws-credential-exposure-with-trufflehog` (used offensively: scan target-exposed
  repos, JS bundles, mobile apps, leaked configs for live cloud creds)

**Reason:** ARTEX has no cloud skills at all, yet many programs scope cloud assets
(S3 buckets, metadata endpoints, serverless, cloud-stored PII). CloudFox read-only
enumeration and S3 permission auditing are natural complements to `bbot-recon`/`api-recon`
for mapping cloud-exposed surface; credential-exposure scanning turns any source leak into
an in-scope asset lead.

**Integration notes:** Pacu is an exploitation framework — it must pass the
`third-party-code-review` gate, need explicit program-policy authorization, and operator
sign-off before use against a live target (same treatment as a max-aggression preset).
The remaining ~50 cloud skills are defensive/CSPM/forensics and should be skipped.

### Tier 2 — worthwhile, situational fit

#### 3.5 Vulnerability triage and prioritization

- `performing-cve-prioritization-with-kev-catalog` (CISA KEV)
- `implementing-epss-score-for-vulnerability-prioritization` (FIRST EPSS API)

**Reason:** gives the planner an evidence-based ranking layer for CVE leads produced by
`nuclei-scan` and version fingerprinting: which known-vulnerable components are actually
being exploited in the wild (KEV) or have high exploitation probability (EPSS) versus
theoretical CVSS noise. This reduces wasted worker cycles and sharpens the
"leads are not findings" discipline. Pure HTTP/API knowledge skills, no new tooling
required.

#### 3.6 Stateful API fuzzing

- `performing-api-fuzzing-with-restler`

**Reason:** complements the `api-recon` → `api-security` chain with automated *stateful*
fuzzing (compile an OpenAPI spec, walk the dependency graph, mutate in sequence) — a
capability neither current skill has. **Caveat:** RESTler is chatty and stateful; it
conflicts with polite-noise program policies that ban automated scanning. Use only where
the program allows, inside egress caps, and after RESTler itself passes the
third-party-code-review gate.

#### 3.7 Secret hunting on target-exposed artifacts

- `implementing-secret-scanning-with-gitleaks` (plus the trufflehog skill from 3.4)

**Reason:** sensitive-data-exposure is a top bounty class, and `gsc-sast` covers
operator-provided source, not artifacts discovered *on* the target (public repos, JS
bundles, `.git` exposure, mobile apps, config files). A small secret-hunting playbook
would close that gap. Tooling (gitleaks/trufflehog) is not in the image.

#### 3.8 Kubernetes/container offensive subset

- `performing-kubernetes-penetration-testing` (kube-hunter, Kubescape, peirates, manual)
- `auditing-kubernetes-rbac-privilege-escalation`
- `escaping-containers-to-host`

**Reason:** only when a target exposes container/k8s infrastructure or the engagement
includes cloud infra testing. The rest of the 33-skill container domain is defensive
detection/hardening and should be skipped. Tools are not in the image.

#### 3.9 Passive OSINT recon complement

- `conducting-external-reconnaissance-with-osint`
- `implementing-attack-surface-management` (Shodan/Censys-style EASM)

**Reason:** `bbot-recon` is technical and tool-driven; these add the passive-profiling
phase (certificate transparency, code repos, search-engine surface, asset graphs) that
feeds the planner's target model. **Caveat:** parts of both skills cover employee/email
harvesting for social engineering — that is on ARTEX's refuse list; adopt only the
asset-mapping portions.

#### 3.10 Cryptographic audit of the application

- `performing-cryptographic-audit-of-application`

**Reason:** extends `api-security`'s JWT/crypto-weakness focus to a whole-application
review (weak ciphers, bad IV/nonce handling, predictable tokens, mixed encoding). Low
tooling requirement (openssl), high signal for bounty classes like predictable reset
tokens.

### Conditional / niche

- `analyzing-ethereum-smart-contract-vulnerabilities`, `auditing-foundry-smart-contract-security`
  — only if engagements include web3/DeFi targets (Slither/Foundry tooling needed).
- `performing-graphql-depth-limit-attack`, `performing-graphql-introspection-attack`,
  `testing-api-for-broken-object-level-authorization`, `testing-oauth2-implementation-flaws`,
  `testing-websocket-api-security` — valuable specifics, but better folded as deep-dive
  references *inside* the existing `api-security` skill than shipped as standalone skills
  (ARTEX skills are already broad by design).

## 4. Deliberately NOT recommended

- **Defensive domains** — `soc-operations`, `threat-hunting`, `threat-intelligence`,
  `incident-response`, `digital-forensics`, `ransomware-defense`, `phishing-defense`,
  `endpoint-security`, `zero-trust-architecture`, `compliance-governance`, `purple-team`,
  `deception-technology`, `ot-ics-security`, `hardware-firmware-security`,
  `wireless-security`, `privacy-compliance`, `data-protection` (~350 skills). ARTEX is an
  offensive authorized-testing platform; planner/worker intents never run blue-team
  playbooks, and loading them would dilute skill discovery.
- **Red-teaming domain** (`red-teaming`, `red-team`, ~35 skills: AD/BloodHound, Sliver/
  Havoc/Covenant C2, NTLM relay, Kerberoasting, DCSync, ADCS ESC chains, physical
  intrusion, phishing simulation). Out of mission scope for web/app bug-bounty
  engagements, requires Windows AD labs and C2 infrastructure ARTEX does not have, and
  several techniques conflict with the standing refuse list (social engineering, C2
  infrastructure). `edr-bypass-re` remains the single RE-adjacent exception, already
  gated behind a lab VM.
- **Vulnerability-management defensive tooling** (DefectDojo, OpenVAS/Nessus deployment,
  SLA dashboards, BAS platforms). ARTEX's equivalents are `nuclei-scan` +
  `finding-evidence`; scanner-deployment skills add nothing to an autonomous hunter.
- **DevSecOps CI/CD integration skills** (GitHub Actions, GitLab pipelines, CodeQL).
  These target the *customer's* pipeline, not ARTEX's testing workflow; `gsc-sast`
  already covers SAST/SCA needs.

## 5. Adoption path

1. **Format is compatible, content is not drop-in.** The library uses the same
   agentskills.io frontmatter ARTEX's parser expects. Port technique content into
   ARTEX-style playbooks: add hard gates (authorization, program policy, egress
   politeness), bind results to `finding-evidence` requirements, and rewrite tool
   references to ARTEX's installed toolset.
2. **Scripts stay out by default.** Every library skill ships a `scripts/` directory.
   Under `third-party-code-review`, any script execution is operator-gated; prefer
   knowledge-only adoption and delete or rewrite scripts.
3. **Tool availability is the real constraint.** Frida, MobSF, pacu, RESTler, kube-hunter,
   gitleaks, trufflehog, PyRIT, and garak are not in the worker image. Either add them
   deliberately to the Dockerfile (image-change decision) or adopt the `edr-bypass-re`
   pattern: state the requirement, report the gap, stop — never fabricate output.
4. **Validate demand before and after.** ARTEX already tracks evidence-backed skill
   gaps: `GET /api/skill-gaps` (skills agents asked for but the platform did not have)
   and `GET /api/skills/missing` (invoked-but-nonexistent names), plus per-skill usage
   rows (`db/skill_usage.go`). Check those endpoints first to confirm a gap is real, then
   re-check after adoption to confirm the new skill is actually being invoked.
5. **License and attribution.** Library is Apache-2.0; ARTEX is AGPL-3.0. Porting with
   attribution and the per-skill LICENSE retained is compatible. Keep the attribution
   line in each adapted skill's frontmatter/notes, matching how `api-security`,
   `patch-diff`, and `edr-bypass-re` credit `zhaoxuya520/reverse-skill`.
6. **Spot-review before shipping.** This is a community-generated library (245 commits,
   self-described "not affiliated with Anthropic"); verify each adopted skill for
   correctness, stale tool versions, and safety before it reaches workers.
