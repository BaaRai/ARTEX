---
name: android-surface
description: "Deterministic static surface extraction for an Android APK from an authorized target: manifest components (activities, services, receivers, providers), exported flags, intent filters and deep links, permissions, network security config, embedded hosts/URLs/secrets and native libraries, without running the app or using the network. Invoke when a task has an APK artifact and needs its attack surface enumerated or an Android testing plan."
---

# android-surface: offline APK surface extraction

`artex-android-surface` is a deterministic, offline worker helper. It reads one
APK and writes a versioned JSON document (`artex.android_surface.v1`). It never
executes package code and makes no network connections, so it runs inside the
sandbox like any other local tool.

```sh
artex-android-surface -o /workspace/android_surface.json /workspace/app.apk
jq '{app, permissions, components, network_security_config, hosts}' \
  /workspace/android_surface.json
```

The JSON contains:

- `app`: package, versionName/versionCode, min/target SDK, debuggable,
  allowBackup, usesCleartextTraffic, testOnly, network security config ref.
- `permissions`: uses-permission entries.
- `components`: activity, activity-alias, service, receiver and provider with
  `exported` (explicit declaration), `exported_effective` (legacy default:
  an intent filter makes it exported), `has_intent_filter`, `permission`,
  provider `authorities`/`read_permission`/`write_permission`, and
  `intent_filters` (`actions`, `categories`, `data` schemes/hosts/ports/paths).
- `network_security_config`: parsed `res/xml/*` configs with base and
  per-domain cleartext flags and certificate pins.
- `urls`, `hosts` (with `third_party: true` tagged for known SDK/analytics/XML
  hosts and the files that mention each host), `secrets` (high-confidence
  patterns emitted as redacted `preview` + `sha256` fingerprint, never raw
  values, alongside their source files), `native_libs` (paths, sizes, SHA-256),
  `assets`.
- `apk`: path, SHA-256, size.

## Workflow

1. Get the APK into `/workspace` from an in-scope source, then hash it
   (`sha256sum`) and run `artex-android-surface` as above.
2. Treat the extracted hosts as **candidate observations**, not scope:
   - a host under the task's declared scope may be registered with
     `insert_assets` as usual;
   - third-party SDK hosts (Firebase, Google Analytics/Crashlytics, ad and
     attribution SDKs, CDNs, cloud endpoints) are intel only. Never add them to
     `task_scope`, never open intents on them, and note them as third-party in
     a fact if relevant;
   - never call `add_task_scope` for every host in the JSON.
3. For each exported component and deep link, record the static surface with
   `record_coverage` (risk areas such as exported component, deep link,
   provider traversal, webview bridge) and dispatch intents that test them.
   Intent filters whose `exported_effective` is true without an explicit
   `exported` flag are especially worth checking on Android 12+ builds.
4. Use the `rea` skill (or other available static tools) to decompile the
   classes behind an interesting component; use this JSON to choose what to
   decompile instead of reading the whole APK.
5. This tool closes static facts only. Anything that needs a live device or
   emulator (runtime intent delivery, provider access, WebView behavior,
   storage/crypto, root or emulator detection, TLS pinning bypass) is a
   device-required direction: record it as such and do not mark it tested
   without device evidence.

## Safety and evidence

- Do not paste secret values into notes, findings or chat; reference the
  `secrets[].sources` file and exchange evidence instead, and report a secret
  as a finding only when it is in scope and reportable.
- The JSON file stays in `/workspace`; read the fields you need with `jq`
  instead of printing the whole document into context.
- Run the tool only on APKs from the authorized engagement scope.
