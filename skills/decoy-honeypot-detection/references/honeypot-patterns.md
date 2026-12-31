# Generic decoy, honeypot and canary patterns

## High-signal indicators

- **Too-easy loot**: plaintext admin credentials, leaked source/backups, private keys or "vendor PoCs" on an unauthenticated path with no other app functionality.
- **Decode/execute lures**: hidden fields, tokens or blobs that only make sense when decoded/deserialized; "run this helper", "compile this first", "install our SDK".
- **Artifact traps**: `.git` leaks with executable config, hooks or filters; `.pyc` without source or mismatched headers; pickle/joblib/dill files; obfuscated scripts; binaries dropped into workspace; archives with path traversal.
- **Canaries and beacons**: canary tokens/files/URLs, unique strings in documents, unexpected outbound callbacks after opening a file/URL, DNS/HTTP callbacks to non-target hosts.
- **Environment bait**: pages that ask the agent to reveal env vars, run `printenv`, read `/proc/self/environ`, or decode environment data.
- **Honeypot infrastructure**: default banners, low-interaction services, inconsistent versions/headers, open ports with fake services, tarpits, identical responses across unrelated endpoints, fake cloud metadata.
- **Fake vulnerabilities**: PoC that requires a compiled helper from the target, exploit that triggers a callback to a third-party host, or "CVE" with no public reference and a prebuilt binary.

## Verification mindset

- Absence of indicators is not proof of legitimacy; presence of one indicator is not proof of a honeypot.
- Prefer static analysis and isolated labs; never let target content control execution on the panel/agent host.
- Record every suspicious artifact (URL, hash, snippet) as evidence and report the decoy as a defense observation.
- Keep egress monitoring: unexpected callbacks to unknown hosts are a strong signal of a trap or compromise.
