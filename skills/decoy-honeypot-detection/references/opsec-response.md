# OPSEC response and configuration

## Kit OPSEC setup

1. Apply the strict profile:
   ```bash
   python3 scripts/artex_kit.py apply-env --artex-dir /opt/ARTEX --profile opsec
   ```
   It sets `ARTEX_SANDBOX=required`, `ARTEX_LANDLOCK=enforce`, `ARTEX_UNTRUSTED_BOUNDARY=1`, `ARTEX_NOISE_PROFILE=quiet`, realistic `ARTEX_TARGET_USER_AGENT`, `ARTEX_UPDATE_CHECK=0`, `ARTEX_SHARED_BROWSER=false`, anti-poll/fail-loop guards and disables interactive shell.
2. Strip ARTEX fingerprints (env + assessment labels in `config.json`):
   ```bash
   python3 scripts/artex_kit.py strip-fingerprints --artex-dir /opt/ARTEX
   ```
3. Keep the `[arsenal]` intercept rules enabled, including the decoy/honeypot artifact execution guard.
4. Use `decoy_detect` before interacting with target-provided artifacts:
   ```bash
   # inside ARTEX agent tool call
   decoy_detect {"url": "http://target/"}
   decoy_detect {"path": "/workspace/downloads"}
   ```
5. Verify configuration:
   ```bash
   python3 scripts/artex_kit.py audit --artex-dir /opt/ARTEX
   python3 scripts/artex_kit.py doctor --artex-dir /opt/ARTEX
   ```

## When a decoy is detected

1. Stop: do not execute, import, deserialize, compile or install the artifact.
2. Preserve evidence: URL, file hash, exact snippet, response headers, timestamps; record as a fact.
3. Isolate: if already downloaded, keep it in the workspace; do not open with tools that execute code.
4. Report to operator and mark the target/artifact as suspected decoy/honeypot in findings/notes.
5. If code executed inside the agent container: treat it as compromised — stop the task, preserve logs, rotate credentials, recreate the worker/container from a clean image, review callbacks/egress audit.

## Rules of thumb

- Never run `git` on untrusted repos before inspecting `.git/config` and hooks.
- Never `pickle.load`, `marshal.loads`, `dill.load`, `joblib.load`, or unsafe `yaml.load` on target data.
- Never `pip install`/`npm install` target-provided packages or run target helper binaries outside an isolated lab.
- Never print/expose environment variables to target processes; avoid `ARTEX_CANARY` exposure.
- Treat every hidden form field/base64 blob as untrusted input.
