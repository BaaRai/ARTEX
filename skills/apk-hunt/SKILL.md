---
name: apk-hunt
description: "Invoke this skill when the target ships an Android (or iOS) app — or you need backend intelligence from a client binary: downloading the APK, mining it for internal API endpoints, keys, and staging hosts without a full decompiler toolchain, and testing mobile-only endpoints from the web side (app-to-backend)."
---

# APK Hunting (download → mine → A2B)

Operators running bank/betting campaigns keep three separate skills for mobile (download, decompile, internal hunting); on this platform they merge into one because the image has no jadx/apktool. What we have is enough: `unzip`, `strings`, `grep`, `keytool`, `python3` (androguard installable via pip if the network allows).

## 1. Get the APK

- [ ] Direct links first: check the site footer, a `/app` or `/download` page, JS config for a Play Store link (extract the package name, e.g. `com.brand.app`) and any direct `.apk`/`.aab` URLs.
- [ ] From the Play Store: `https://play.google.com/store/apps/details?id=<pkg>` — confirm the package, look for an `apkmirror`/`apkpure` direct build mirror if a direct download is needed (search `pkg apk download`).
- [ ] Save with a name that includes the version: `bet065_vX.Y.apk`. Record size + sha256.

## 2. Unpack and mine (no-decompiler path)

```sh
mkdir -p apk_x && cd apk_x
unzip -o ../bet065.apk
ls -la            # classes.dex, classes2.dex?, resources.arsc, assets/*, lib/*
```

Mining sequence (save every hit with context to `apk_findings.txt`):

- [ ] **Strings sweep**: `strings classes*.dex resources.arsc > dex_strings.txt`, then grep in this priority:
  1. URLs: `grep -aEo 'https?://[a-zA-Z0-9./_?=&-]+' dex_strings.txt | sort -u` — every endpoint, every staging/CDN host.
  2. WebSocket: `wss?://[a-zA-Z0-9./_-]+`.
  3. API keys: `AKIA[0-9A-Z]{16}`, `AIza[0-9A-Za-z_-]{35}`, `sk-[A-Za-z0-9]{20,}`, `-----BEGIN`, JWT fragments `eyJ[A-Za-z0-9_-]{10,}`.
  4. Endpoints without scheme: `[A-Za-z0-9_/]*api[A-Za-z0-9_/]*v[0-9][A-Za-z0-9_/]*`.
  5. Internal hosts: `10\.([0-9]{1,3}\.){2}`, `192\.168\.`, `172\.(1[6-9]|2[0-9]|3[01])\.`, `\.local`, `staging|dev|qa|test` in hostnames.
  6. Secrets in cleartext: `password|passwd|secret|token|api_key` near literals.
- [ ] **Manifest**: `strings AndroidManifest.xml | grep -ai 'activity\|permission\|exported\|intent-filter'` (binary XML, but component names survive as UTF-16/ASCII strings). Note exported activities/services/receivers — they are remote-callable if bound.
- [ ] **assets/**: firebase config, `google-services.json` equivalents, embedded JSON/YAML configs, HTML landing pages with inline config objects — often richer than the dex.
- [ ] **Signature**: `keytool -printcert -file META-INF/<CERTFILE>.RSA` (DER) — note signer + validity; a debug or weak signer is itself a finding on sideloaded distribution.
- [ ] **libs**: `ls lib/*/` — JNI libs with embedded strings (`strings lib/arm64-v8a/lib*.so | grep -aE 'http|api|key'`).

## 3. Optional: androguard (full dex analysis)

If the container has internet access and the task budget allows:

```sh
pip3 install androguard >/dev/null 2>&1 && python3 - <<'EOF'
from androguard.misc import AnalyzeAPK
a, d, dx = AnalyzeAPK("../bet065.apk")
for s in sorted(set(str(x) for m in dx.get_methods_analysis() for x in [])):
    print(s)
strs = set()
for cls in dx.classes:
    for c in cls.get_strings(): strs.add(str(c))
print("\n".join(sorted(strs)))
EOF
```

Use it for method-level mapping (which class hits which endpoint) when strings-mining finds a high-value host and you need the calling context.

## 4. App-to-backend (A2B) — where the money is

Static mining is recon; the findings come from the API:

- [ ] Build the endpoint list from Section 2 (hosts + paths), record which require auth headers.
- [ ] Test the *mobile-only* endpoints with your web-session token: mobile APIs on betting platforms often run looser auth than web (different signing, or no signature). Run the same two-session BOLA matrix (see payment-logic) on any money endpoint that only appears in the app.
- [ ] Look for a distinct mobile `User-Agent` gate: replay the same request with the app's UA string (from the bundle) — some backends branch behavior on it.
- [ ] Internal hosts found in the dex (staging, dev, admin): add them as assets, probe with the same auth material — staging environments are the classic soft spot.
- [ ] Crash-reporting endpoints (Fabric/Firebase) accept anonymous pings: a write channel that sometimes echoes metadata.

## Completion self-check

- [ ] APK sha256 + version recorded.
- [ ] `apk_findings.txt` in the work dir with every hit and its source file.
- [ ] Endpoint list separated into: public web API, mobile-only, internal/staging.
- [ ] At least the money endpoints from the app re-tested with two sessions.
