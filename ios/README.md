# ARTEX iOS

English · [简体中文](README.zh-CN.md)

This SwiftUI client lives in the ARTEX monorepo. It displays tasks, task conversations, findings, assets and archives from HTTPS sources. The interface follows the device language in English or Simplified Chinese. Server content and API identifiers retain their original values.

## Server compatibility

- The app checks `GET /api/health` for `{"ok":true}`, then uses `POST /api/auth/login` or a supplied bearer token. It verifies the authenticated service name `artex` and access to `GET /api/tasks` before saving a credential in this device’s Keychain. Passwords are never saved.
- **Local data** is isolated by source, verified server address and login. Credentials without a matching address or cache identifier require a new login. Signing out removes the credential and attempts to delete that source’s drafts and cache. If deletion fails, unlock the device and select **Retry** in **Remote sources**. The retry preserves data from a later login. Reconnecting with the same supplied token keeps them. Password sign-in keeps them only when both the username and positive account ID returned by `GET /api/me` match the prior login. Differences in the entered name’s case or surrounding spaces do not matter. A changed supplied token or an incomplete profile starts with an empty cache. Push registration requires explicit consent for each source and login identity. The old global setting does not enable any sources.
- **Sessions** shows task conversations through `/api/exploration/activity/history` for main segments, planner and worker intents. The separate `/api/me/sessions` API manages device logins. This client signs out the current JWT with `POST /api/auth/logout`. A successful logout can leave legacy tokens without a session valid until expiry. On failure, the app clears local credentials and reports that remote revocation is unconfirmed.
- **Task findings** include inherited records and are filtered and paged locally. The server returns up to 200 records per task, including each direct source separately. The global Findings tab uses server-side pagination.
- **Model status** requires `model_telemetry_v1` in authenticated health. `GET /api/llm/telemetry` accepts 1, 6 or 24 hours. Only task views send a positive decimal `task_id`. The response groups calls by model in `providers`. Missing TTFT samples are excluded from timing statistics.
- **Archives** uses `POST /api/tasks/{id}/archive` and `POST /api/task-archives/{id}/restore`. The app follows the queued job through `/api/task-archives/{id}`. Evidence-preserving deletion stays disabled without `preserve_delete_v1`.
- **Optional extensions** are off unless the authenticated source explicitly advertises them. Upstream does not provide mobile app tokens (`mobile_tokens_v1`), APNs registration (`mobile_push_v1`) or the aggregate interception dashboard (`mobile_intercepts_v1`). Compatible extensions may exchange a password login for an app token and revoke it with `DELETE /api/mobile-tokens/self`. Removing a source or changing its address clears local credentials and drafts. Push cleanup is best effort. Sign out first to request remote revocation.

## Build and test

Open `ios/ARTEX.xcodeproj` with Xcode 26.3 or later. The deployment target is iOS 26. Run the following from the repository root with the iOS platform and simulator runtime installed.

```sh
cd ios
swift test
python3 scripts/generate_project.py
xcodebuild -project ARTEX.xcodeproj -scheme ARTEX -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

The bundled addresses are invalid examples. Add a trusted HTTPS server from the source menu. For device builds, replace the placeholder bundle ID `com.example.artex` and configure your signing team and provisioning profile. Retaining existing credentials requires the original app identity and Keychain service. For optional APNs support, enable Push Notifications for your App ID and use a matching profile. Debug uses the development entitlement and sandbox server. Release uses production for both.

Launch a Debug build with `--demo` for isolated example data. Each launch uses memory-only storage and skips Keychain, enrollment and APNs. Debug file enrollment requires an explicit `--enroll-device` launch argument outside demo mode. The project excludes credentials, device receipts, screenshots and deployment scripts.

Live UI checks require a configured test device, an existing login on a test server and `ARTEX_RUN_LIVE_TESTS=1` in the test runner. Prepare synthetic data with at least one root-domain asset and one task. The first task in the list needs a worker session (an identifier beginning with `intent:`) with at least one activity record. The checks disable push synchronization and attach no screenshots. Notification permission and delivery are outside this suite. Use synthetic data because Xcode can still include diagnostics in test results.

## License

ARTEX iOS is part of ARTEX and is licensed under the GNU Affero General Public License v3.0. See the repository root [`LICENSE`](../LICENSE) for the full license text.
