---
name: cyberchef
description: Invoke this skill when you need to decode/encode/transform an artifact during triage or exploitation work — base64 (incl. PowerShell's UTF-16LE `-EncodedCommand`), JWTs, IOC defang/fang, or an unknown encoding chain. GCHQ's CyberChef (the real, actively maintained "Cyber Swiss Army Knife") isn't pre-staged as a browser app in ARTEX's container; use its official `cyberchef` npm package (Node API) for headless/scriptable transforms, or quick native CLI one-liners for the simple cases.
trigger: cyberchef, cyber swiss army knife, decode base64, defang ioc, jwt decode, data transformation triage, gchq cyberchef
---

# CyberChef — Data Transformation Reference

GCHQ's CyberChef (`gchq/CyberChef` on GitHub, Apache-2.0) is real and actively maintained (latest release
as of this writing: v11.6.0, Nov 2026) — "the Cyber Swiss Army Knife" for decoding/encoding/transforming
data, normally used as a static, no-server HTML app in a browser.

## Running it in ARTEX's container

Nothing CyberChef-related is pre-staged in ARTEX's image. Two realistic options, depending on what's needed:

1. **Most common case — no CyberChef needed at all.** The recipes below (base64, JWT, defang/fang) are
   one-liners with tools already in this container (`python3`, `base64`, `jq`) — faster than standing up
   CyberChef for a single transform.
2. **Chained/complex recipes or the "Magic" auto-detect wand** — install the official `cyberchef` npm
   package (Node 22 is already installed) and drive it headlessly through its Node API rather than a
   browser (there's no browser UI needed, and no official first-party CLI binary — community attempts at
   one were never merged upstream):

   ```bash
   npm install cyberchef
   node -e '
   const chef = require("cyberchef");
   chef.bake("<input>", [{"op": "From Base64", "args": ["A-Za-z0-9+/=", true]}])
     .then(r => console.log(r.toString()));
   '
   ```

   Flow-control operations and some UI-only features aren't exposed through the Node API — for those,
   ARTEX's installed Playwright + Chromium can load a fetched copy of the official release HTML
   (`curl`/`wget` it from `github.com/gchq/CyberChef/releases`) if an actual browser session is ever
   needed, but that's the exception, not the default path.

## Common recipes, and the native one-liner that covers most of them here

CyberChef works by chaining "recipes" (operations) over pasted input. Most of what comes up during
pentest/recon artifact handling has a direct, already-available CLI equivalent in this container — reach
for the Node API path above only once a recipe actually needs chaining several operations or the "Magic"
auto-detect wand.

- **Decode a suspicious base64 blob** (e.g. a PowerShell `-EncodedCommand` found during an engagement, or
  a base64 field in an API response): CyberChef recipe is `From Base64` → `Decode text (UTF-16LE)`
  (PowerShell's `-EncodedCommand` is UTF-16LE base64, not plain UTF-8 — this trips people up constantly).
  Native equivalent: `echo '<blob>' | base64 -d | iconv -f UTF-16LE -t UTF-8`.
- **Decode a JWT** (session/API token analysis during `api-security` work): CyberChef recipe is
  `JWT Decode` — splits header/payload/signature without needing the signing key. Native equivalent:
  `python3 -c "import sys,base64,json; p=sys.argv[1].split('.'); print(json.dumps(json.loads(base64.urlsafe_b64decode(p[1]+'=='*(-len(p[1])%4)))))" '<jwt>'`
  (or `jq`-friendly if piped through a small helper, since `jq` alone doesn't base64url-decode).
- **Defang a URL/IOC for safe write-up**: CyberChef's `Defang URL` operation, or `sed 's/\./[.]/g; s/http/hxxp/g'`.
- **Defanged-IOC round-trip** (re-activating one pasted from a report before feeding it to a lookup tool):
  CyberChef's `Fang URL`, or the reverse `sed`.
- **CyberChef Magic wand**: the one recipe with no simple CLI equivalent — attempts to auto-detect and
  reverse arbitrary encoding chains on a genuinely unknown blob. This is the case worth installing the
  `cyberchef` npm package for.

## Related Skills

- **[api-security](../api-security/SKILL.md)** — JWT/token decoding comes up directly during authentication and authorization testing
- **[reverse-engineering](../reverse-engineering/SKILL.md)** — deeper obfuscation/encoding chains than a single CyberChef recipe can unwind
