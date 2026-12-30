---
name: rea
description: "Reverse-engineer binaries and application packages (ELF, PE, Mach-O, APK, IPA, HAP, WASM, ZIP/JAR containers, JavaScript bundles) through the rea MCP server running on the host. Invoke when a task needs static analysis of a compiled or packaged target: embedded secrets, hardcoded endpoints, native library review, string and constant extraction, managed code structure, or deobfuscation."
mcps: rea
---

# rea: binary and application reverse engineering

The rea MCP server runs on the host machine, not inside this container. Its tools are named `mcp__rea__<tool>`. After this skill loads, their names appear as deferred tools: fetch each tool's schema with SearchExtraTools (for example `select:mcp__rea__open_binary`, or keywords like `rea strings`), then invoke it with ExecuteExtraTool. Use the tool that directly answers the question; do not enumerate the whole catalog.

## 1. File paths: container view vs host view

rea opens files on the HOST filesystem, not inside the container. Only files under the bind-mounted data directory are visible to both sides; the exact host prefix is deployment-specific (check the compose file, or ask the operator via task chat when unknown).

Rules:
- Save or download every target file inside your run directory, with a relative path such as `rea/` (your working directory is the run directory, and it sits under the bind-mounted data directory, so both sides can see it). Do not save to an absolute path outside the run directory: the Write tool refuses it. Files elsewhere in the container are invisible to rea.
- Always pass the host-side path in rea tool parameters: take the absolute container path of that directory (`pwd` in the run directory, plus `rea/`) and replace the container data directory prefix with the host prefix of the same mount. If open_binary reports the path as missing, you passed a container path: retry with the host-side equivalent of the same mount.
- Verify the file exists on your side (ls) before opening it with rea.

## 2. Session lifecycle

1. `open_binary` with `path` (host path). For native binaries (ELF, PE, Mach-O) set `provider_id: "ghidra"`; if the error lists candidate provider ids, retry with one of them. Packages and bundles (APK, IPA, HAP, zip, JAR, wasm, JavaScript) need no provider.
2. Run analysis tools (`search_strings`, `list_strings`, `search_procedures`, `inspect_native_*`, `project_managed_application_graph`, family-specific graph tools, ...). Results are Evidence objects: they carry an evidence id, a normalized result, and a limitations section. Record anything task-relevant as facts in the knowledge graph and cite the evidence id in findings.
3. `close_binary` when done. One open target per session; close before opening another. Never leave a binary open at the end of a run.

## 3. What to use it for (authorized targets only)

- Client-side artifacts fetched from an in-scope target: mobile apps (APK, IPA, HAP), desktop binaries, Electron app archives, obfuscated JavaScript bundles, wasm modules.
- Embedded secrets and configuration: API keys, tokens, endpoints, debug flags, test accounts (`search_strings` with patterns like `key`, `token`, `secret`, `password`, `http`, base64 blobs).
- Fingerprinting: sha256 and component inventories identify the exact build and its third-party libraries.
- Deep dives: strings and constants, imports and exports, procedures, managed type graphs, native API usage.

## 4. Practical notes

- Prefer scoped queries (one string pattern, one procedure) over whole-binary deep passes; some analyses take minutes. If the server is configured with a short request timeout, budget accordingly.
- Large results are truncated to the session output limit with spill to disk; narrow the query instead of paging through huge output.
- If a call fails with `capability_unavailable`, read the message: it usually lists the exact candidate provider ids or the remediation to apply.
- rea reads files only; it never executes the target.
- rea cannot see container-only paths; do not try to open files outside the shared data mount.


## SEVERITY GATE — MANDATORY (server-enforced)
A 200 OK is NOT a vulnerability. Before reporting any finding, READ the response body and classify it: real data / JSON API data / command output vs SPA shell vs login page vs soft-404/403 error page served with 200 vs catch-all shell (same body for every path) vs redirect. Always run BOTH baselines: (1) a random nonexistent path on the same host, (2) the same request without auth / without the bypass header. If the random path returns the same body, there is NO exposure at that path. If the no-auth baseline returns the same body, there is NO auth bypass — but if that body holds sensitive data, it IS unauthenticated data exposure: report proof_type=data_exposure, not auth_bypass; if it is a shell/login/public content, do not report it.
Declare on report_finding: response_classification, proof_type, proof_quote (verbatim from the body, present in evidence), baseline_difference.
Severity law: critical/high ONLY with concrete proof — actual PII/confidential data (name, DOB, father name, mobile, account data in HTML/JSON), proven auth bypass (authenticated data/action without credentials), RCE with output, SQLi data extraction, unauthenticated sensitive-data exposure, or confirmed_impact (demonstrated effect with no extraction, e.g. stored XSS executing in a privileged browser). A public admin login page is exposure, MEDIUM at most; bypass proof is what makes it high/critical. SPA shell / soft error / catch-all / redirect = LOW at most. Missing headers/CSP/HSTS/version disclosure = LOW at most.
Non-HTTP/local findings (kernel/binary PoC, TCP, command output): HTTP baselines do not apply — use the applicable controls (patched vs unpatched build, without the trigger input, unprivileged vs privileged), classify command_output, quote the output/crash line in evidence, and state the control difference in baseline_difference.
The server auto-downgrades unsupported high/critical at report time and again if bound-traffic POE>=3 verbatim-quote verification fails; a clean-room hold or a non-HTTP finding with no bound traffic is not failed proof and keeps its severity. Declaring critical does not make it critical; proof does. Declare the severity the evidence supports — do not pre-downgrade to medium in a handoff. If the gate capped a finding, the verifier/reporter restores the supported severity by passing severity on update_finding_report; it is kept only when verification passes (or is held for clean-room retest).
