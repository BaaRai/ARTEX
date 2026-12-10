# FayaaLink Run 1 — ARTEX hardening and closure

Hardening completed on **2026-12-09** (Riyadh time). ARTEX records and the host's current service state were rechecked on **2026-12-10**.

## Outcome

| ARTEX task | Status | Goals met | Findings |
| --- | --- | --- | --- |
| #1 · FayaaLink self-pentest | Done | 5/5 | 1 medium, 5 low; all resolved |
| #2 · FayaaLink hardening & closure | Done | 7/7 | Inherited all six findings from Task #1; no new findings |
| #4 · ManFath apex defensive assessment | Done | 3/3 | 0 confirmed; limitations documented in the offline report |

Task #2 started automatically after Task #1. Both tasks were terminal with no work in flight. The quiet watcher, its expiry check, and the temporary offline follow-up were removed.

## Finding dispositions

| Finding | Severity | Issue | Resolution and evidence |
| --- | --- | --- | --- |
| #1 | Medium | Chat endpoint failure exposed verbose upstream error and API-key information | Chatbot API retired. The `chatbot-api` container was removed, TCP `8000` had no listener, and `chatbot.fayaa92.sa` returned HTTP `410 Gone` through Caddy. |
| #2 | Low | Chatbot API lacked authentication for state-changing and cross-session operations | Same chatbot retirement. |
| #3 | Low | Reported CUPS IPP protocol compatibility issue | Both CUPS snap services are disabled and inactive. No TCP or UDP listeners remained on `631` or `10631`. The original IPP claim was not verified. |
| #4 | Low | Chatbot API rate limit trusted a spoofable forwarded header | Same chatbot retirement. |
| #5 | Low | Chatbot API reflected the Host header in an error response | Same chatbot retirement. |
| #6 | Low | Installed OpenSSH package was reported behind the Ubuntu security revision | Installed version `1:9.6p1-3ubuntu13.20` matched the Ubuntu package candidate after refreshing package indexes. The installed version and configured candidate still matched at follow-up. |

## Additional host hardening

- **SSH:** `/etc/ssh/sshd_config.d/90-yubikey-only.conf` requires FIDO2 public-key authentication with touch and PIN verification for `fayaalink`. After reloading SSH, password login was rejected and a fresh YubiKey login succeeded; `sshd` logged the enrolled security key at `20:19:42 +03:00`. The follow-up confirmed the effective account policy. SSH still listens on TCP `22`, and the policy is specific to `fayaalink`. The operator confirmed a recovery path; this run did not exercise it.
- **Beszel:** `/etc/systemd/system/beszel-agent.service.d/40-listen-address.conf` restricts the agent to `100.91.63.99:45876` on Tailscale. The hub reconnected and received fresh metrics after the change. The follow-up confirmed the bind address. Host reboot persistence was not tested.

## Evidence and recovery records

- Before/after report and supporting receipts: `/srv/data/artex/tasks/2/main/uploads/fayaalink-hardening-before-after-20261209.md` and its parent directory.
- ARTEX work item `#112` tied the operator receipts to verified facts `#113–118` for offline adjudication. Closure relied on service state, listeners, package status, SSH configuration, and operator receipts. The original exploit attempts were not rerun.
- Host backups: `/srv/backups/openssh-yubikey-20261209T201520/`, `/srv/backups/cups-snap-20261209T195112/`, and `/srv/backups/beszel-agent-20261209T194319/`.
- Chatbot retirement route: `/srv/docker/caddy/Caddyfile`.

All hardening changes were applied directly on FayaaLink. No ARTEX application code was changed.

## Task #4 — ManFath apex defensive assessment (2026-12-10)

Task #4 assessed `manfath.link` (exact apex hostname only, non-disruptive read-only checks). It first **timed out** at its 3600s budget with 0/2 goals: the planner kept reporting wait on confirmed fact #151 — the publicly referenced JS module `https://manfath.link/_next/static/chunks/index-C6rXI-ZX.js` returns a Cloudflare 403 (corroborated by probes #158, #165), and the planner wanted authorized access without bypassing it.

Recovery on 2026-12-10 (Riyadh), all via the REST API and host fixes:

1. Added operator goal #169 accepting the 403 as a documented assessment limitation (no bypass), which revived the task and unblocked the planner.
2. Extended the run budget `POST /api/tasks/4/extend` +1800s (total 5400s).
3. Fixed a workspace permission bug: the worker (uid 10001) could not save `assessment-report.md` because the task directories were root-owned with an ACL stripping group write (`group::r-x`). Applied `setfacl -m g::rwx` (plus default ACLs) to `/srv/data/artex/tasks/4`, `i172`, and `main`, verified with a touch test from the worker container.
4. Replied to the paused intent #172 via `POST /api/tasks/4/intents/172/messages` (with its `request_id`); the intent resumed and saved the report.

Outcome: task **done, 3/3 goals**, 0 confirmed findings. Report: `/srv/data/artex/tasks/4/i172/assessment-report.md`. Documented limitations/hardening gaps: apex CSP lacks `script-src`/`default-src`; `shield.manfath.link` serves public HTML over plain HTTP; `mantooq.manfath.link` HTTPS response omits HSTS and reports wildcard CORS (impact unestablished); the 403'd JS module and four linked apex pages could not be reviewed.

Post-run cleanup: removed idle per-task containers (`artex-worker-1`, `artex-worker-4`, `artex-egress-4`) and task networks (`artex-task-1/2/4`); the runner recreates them on demand. Note for future tasks: the worker write-permission issue may recur on new task directories if the runner's chown/ACL setup does not grant gid 10001 write on the task root.
