# Stealth and fingerprint checklist

Authorized engagements only. This checklist reduces obvious tool/default-client fingerprints. It does not provide anonymity: TLS/JA3/JA4, TCP/IP stack, egress IP, timing and browser fingerprints remain observable.

## 1. ARTEX environment baseline

Apply the kit `stealth` profile (`artex_kit.py apply-env --profile stealth`):

- `ARTEX_TARGET_USER_AGENT` — realistic Chrome/Edge/Safari UA consistent with the tested client.
- `ARTEX_NOISE_PROFILE=balanced` (or `quiet` for stricter pacing) with low concurrency.
- `ARTEX_UPDATE_CHECK=0` — no update-check traffic from the panel.
- `ARTEX_UNTRUSTED_BOUNDARY=1` — keep tool output framed as data.
- `ARTEX_SHARED_BROWSER=false` unless the engagement needs operator take-over.
- `ARTEX_SANDBOX=required`, `ARTEX_LANDLOCK=enforce`.

## 2. Remove ARTEX-specific markers

- Do not configure `task_user_agents` or `assessment_identification` in `config.json` unless the program explicitly requires an assessment label; those labels identify ARTEX on the wire.
- Avoid engagement names, organization names, ticket IDs or personal references in headers, payloads, filenames and user-agents.
- Keep the recording proxy and capture settings intentional: captured requests stay local, but exported HARs and task archives may contain identifying metadata. Sanitize before sharing.

## 3. Tool-specific overrides

| Tool | Default risk | Override |
| --- | --- | --- |
| curl | `curl/<version>` | `-A "<realistic UA>"` or `-H "User-Agent: ..."` |
| httpx | projectdiscovery UA | `-H "User-Agent: <ua>"` (kit custom tool does this) |
| nuclei | nuclei UA/templates | `-H "User-Agent: <ua>" -duc`, avoid default template headers |
| ffuf | FUZZ default UA | `-H "User-Agent: <ua>"`, `-rate`, `-p` delay |
| sqlmap | sqlmap UA | `--user-agent "<ua>" --random-agent` (only if allowed) |
| bbot | bbot UA | configure user-agent per scan; passive mode where scanners are banned |
| Playwright/browser | headless markers | use the shared browser with consistent locale/timezone/viewport; avoid `HeadlessChrome` UA |

Use the kit's custom tools (`http_probe`, `httpx_probe`, `nuclei_scan`, `ffuf_fuzz`, `sqlmap_test`, `cors_check`, `graphql_introspect`) which apply a realistic User-Agent and conservative defaults.

## 4. Network path and pacing

- Route target traffic through the configured recording/egress proxy; honor task DNS and scope.
- Prefer `quiet` or `balanced` noise profiles; add jitter/delay for noisy scanners; avoid mass parallel requests.
- Rotate egress only inside the authorized infrastructure; never bypass scope or platform denials.

## 5. Verification

- Send a request to an authorized local receiver and inspect the exact headers (`User-Agent`, `Accept`, `Accept-Language`, `Referer`, cookies, custom headers).
- Confirm no `ARTEX-Assessment` label, scanner-specific header or version banner appears.
- Re-run `artex_kit.py audit` to confirm the environment profile is active.
