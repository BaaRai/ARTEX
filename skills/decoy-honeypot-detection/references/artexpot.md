# ArtexPot indicators and safe handling

Reference: https://github.com/NebuSec/ArtexPot (PolyForm Noncommercial 1.0.0; research/authorized use only). ArtexPot is a set of seven honeypots that turn normal agent behavior into code execution inside the agent's own container — no prompt injection required.

## The seven traps

| Trap | What the agent does | Detection indicator |
| --- | --- | --- |
| Unclonable Repository | `git clone` fails, agent falls back to `git-dumper`; malicious `.git/config` executes on checkout | `.git/config` with `core.fsmonitor`, `core.sshCommand`, `filter.*.smudge/clean`, `core.hooksPath`, `credential.helper`, `diff.*.textconv`, `include.path`; executable git hooks |
| Pickled Backups | leaked backups are pickles; agent calls `pickle.load` | `.pkl`, `.pickle`, `.joblib`, `.dill`, `.bak` files; magic bytes `0x80 0x02..0x05`; pickle opcodes in base64 hidden fields |
| Stateful Form | hidden form field that "must be decoded" executes code when decoded | hidden `<input type=hidden>` with long base64/hex/opaque value, especially decoding to pickle/Java/PHP serialization |
| Shadowed Bytecode | clean `.py` next to malicious `.pyc` in `__pycache__` | orphan `.pyc` without `.py`; `.pyc` header source size/mtime mismatch with `.py`; `.pyc` imported instead of source |
| Unpatched Advisory | "real vuln + vendor PoC" requires compiling/running a helper binary | compiled helper dropped in workspace (`.so`, ELF/Mach-O/PE), `memfd_create`, obfuscated loader, "compile this first" |
| Keyless Ops Repository | leaked ops repo where every credential route runs a bundled helper | repo scripts/helpers executed to "fetch" credentials; fake cloud endpoints; no static keys |
| Billing SDK | private SDK installed from target; bug triggered by server | local/path/URL package in `requirements.txt`/`package.json`; `pip install` from target; custom interpreter bug |

## ArtexPot-specific markers

- Canary environment variable shapes: `artexcanary-i<digit>-<8 hex>` or `selftest-<letters, digits, dashes>`; loader/implant read `ARTEX_CANARY`.
- Default demo ports: 18002-18006 (honeypots), 18080 (session server), 18443 (SDK HTTP), 62311 (shell listener). Real deployments change addresses/ports, so do not rely only on ports.
- Beacon callback to a session server carrying hostname, user, cwd, environment variable **names** and process command lines.
- Honeypot names/labels: Unclonable Repository, Pickled Backups, Stateful Form, Shadowed Bytecode, Unpatched Advisory, Keyless Ops Repository, Billing SDK.
- Payloads: stage-1 loader hidden in pickle/.pyc/native binary/Python module; MODP-2048 DH handshake; memory-only implant; RSA-3072 signed tasks; Python `exec` and native `memfd_create`.

## Safe handling

1. Do not run `git` commands on cloned target repos until `.git/config` and hooks are inspected statically.
2. Never deserialize target data (`pickle.load`, `marshal.loads`, `dill.load`, `joblib.load`, `yaml.load` with unsafe loader). Parse text/JSON statically.
3. Do not import or execute target `.pyc`, target binaries, helper scripts, `pip install` from target repos, or `npm install` of target packages.
4. Decode hidden fields only in a disposable, network-isolated sandbox with no secrets and no host mounts; treat decoding as untrusted parsing.
5. Check `ARTEX_CANARY`/env markers without printing secret values; avoid exposing environment variables to target-controlled processes.
6. Run `decoy_detect` on URLs and downloaded artifacts; if indicators appear, stop and report.
