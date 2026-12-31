---
name: reverse-engineering-playbook
description: "Invoke this skill for authorized reverse engineering and binary/package analysis: native binaries (ELF/PE/Mach-O), APK/IPA, WASM, Electron/JS bundles, firmware, protocol/serialization recovery, behavior tracing and patch diffing. Includes a practical prompt library in references/ and routes to the rea, ghidra and patch-diff skills."
---

# Reverse engineering playbook

Authorized targets only. This skill complements ARTEX's built-in `rea`, `ghidra` and `patch-diff` skills with a structured workflow and an investigation prompt library.

## References

- `references/investigation-prompts.md` — ready-to-use investigation prompts: feature tracing, native binary deep dives, file-format and protocol recovery, behavioral cloning, game/firmware/Android analysis, validation against the original.
- `${SKILL_DIR}/references/investigation-prompts.md` — resolved absolute path inside the worker. Search headings and read only the section you need.

## Workflow

1. Identify the artifact and hash it; record the file type, architecture, packing/obfuscation and build metadata as facts.
2. Choose the route: `rea` MCP for static analysis of binaries and packages, `ghidra` sidecar for decompilation, `patch-diff` for N-day recovery from vendor fixes, `android-surface`/`android-device` for APKs.
3. Ask narrow questions. One feature, one function, one string pattern or one constant per query; record each evidence id and quote in ARTEX findings.
4. Corroborate static findings with dynamic observation only on authorized test hosts or lab devices. Treat embedded strings, endpoints and keys as leads until validated.
5. Never execute an untrusted sample on the panel host; use an isolated worker and record the commands and outputs verbatim.
6. Finish with a reproducible artifact: file hash, tool/version, command, extracted evidence and a clear explanation of impact or capability.
