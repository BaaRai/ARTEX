---
name: mobile-security-playbooks
description: "Invoke this skill for authorized mobile application security testing (Android and iOS): manifest/exported components, storage, crypto, network security/TLS, WebViews and deep links, runtime instrumentation, binary analysis and backend endpoints. Reference playbooks live in references/."
---

# Mobile security playbooks

Authorized mobile targets only. Use with ARTEX's `android-surface`, `android-device` and `pentest-mobile` skills.

## References

- `references/` — Android/iOS playbooks: exported components, insecure storage, network security config, WebView/deep links, runtime instrumentation, binary secrets/strings, binary attack-surface and hardening reviews, third-party SDKs and backend endpoint discovery.
- `${SKILL_DIR}/references/` — resolved absolute path inside the worker.

## Workflow

1. Hash and record the app build; extract the static surface first with `android-surface` or `rea`.
2. Read the relevant reference playbook for each class before testing; test on an authorized device/emulator only.
3. Record runtime commands, outputs, storage paths, traffic and screenshots as evidence; treat TLS pinning, root/emulator detection and anti-instrumentation as observed controls unless explicitly in scope to bypass.
4. Report with ARTEX evidence gates; never exfiltrate real user data.
