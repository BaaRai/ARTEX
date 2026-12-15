# ARTEX quick start — testfire.net example

This walks through a real first task end to end using **`http://testfire.net/`**
(Altoro Mutual, a deliberately vulnerable demo published by HCL). Use it as the
example, then repeat the same flow with your own authorized target.

> Only test systems you own or are explicitly permitted to test. `testfire.net`
> is published as a vulnerability demo; still keep testing non-destructive and
> rate-limited because it is a shared instance.

## 1. Start and log in

The stack includes the panel, PostgreSQL, runner, Ghidra and bbot:

```powershell
cd C:\path\to\ARTEX
.\start-artex.cmd
```

Open **http://127.0.0.1:8787**. Your account already exists; log in with your
password. If the stack is already running, skip this section.

If you ever need the first-run setup token:

```powershell
docker logs artex-artex-1 2>&1 | Select-String "Setup token"
```

## 2. Check the model before creating a task

Go to **AI & Tools → LLM**.

- The active profile must pass **Test**.
- If it fails (for example `401 invalid API key`), fix the key/base URL or
  activate another profile.
- A task cannot plan without a working model.

Do this before creating the task; otherwise the task sits without progress.

## 3. The four concepts you need

| Concept | What it means |
|---|---|
| **Task** | One engagement: a goal, a target scope, a model chain, and a planner/worker loop. |
| **Test Scope / Target** | The hosts you are authorized to test. **Operator-approved rows are the worker's egress allowlist.** No approved row = no connection. |
| **Target gate** | Approves the target a *tool call* declares. It clears the tool call but **does not** widen network egress. |
| **Turbo mode** | Automatically accepts approval requests for the task. It does not widen scope or bypass block rules. |

Two independent checks:

1. Target gate: "may the agent attempt this call?"
2. Test Scope: "may the worker connect to this host?"

You need both where each applies.

## 4. Create the task

**Engagements → Tasks → New task.** The drawer is, top to bottom:

| Field | What to do for this example |
|---|---|
| **Task template** | Leave empty (`No task templates yet`). Optional. |
| **Name (optional)** | `Altoro Mutual test` |
| **Task category** | Leave empty. Categories only organize the list. |
| **Description** | **Required even though it is not marked as such.** Paste the text below. |
| **Goal** | **Required.** Paste the goal below. |
| **Linked tasks** | Leave empty. |
| **Linked company asset scope** | Leave empty for this simple task. A company is optional. |
| **Task-level asset intercept / allow rules** | Leave empty. |
| **LLM config chain** | Leave empty to use the active profile, or pick the profile that passed Test. |
| **Test accounts (optional)** | Optional: add `testfire.net` / `jsmith` / `Demo1234` for authenticated coverage. These public demo credentials are commonly published; confirm they work on `/login.jsp`. Values declared here are sent to the model provider. |
| **Advanced settings** | Expand it and **turn Turbo mode off** for this shared demo. Keep target gate on `Auto` (it will be off for this task because nothing is scoped yet). Leave timeout/heartbeat empty. |

**Description** (copy):

> Altoro Mutual (AltoroJ) intentionally vulnerable demo published by HCL.
> Authorized scope: `testfire.net` and `www.testfire.net`, HTTP only — the HTTPS
> certificate is expired. Non-destructive testing only: no denial-of-service, no
> password brute force, no destructive SQL. Verify findings with recorded
> requests/responses.

**Goal** (copy):

> Test http://testfire.net/ (Altoro Mutual, a deliberately vulnerable demo) for
> OWASP Top 10 issues: authentication/session flaws, SQL injection, XSS, CSRF,
> access control and exposed API endpoints. Use HTTP only — the HTTPS
> certificate is expired. Stay on testfire.net and www.testfire.net.
> Non-destructive, rate-limited testing; no denial-of-service, no password brute
> force. Verify every finding with a recorded request/response and report only
> what the evidence supports.

Click **Create**.

### Why the previous attempt failed

The **Description** field is required by the create handler even though the UI
does not put an asterisk on it. With only the Goal filled, **Create** produces a
red error toast at the bottom right: *"Please fill in the description and goal"*.
Fill both and it succeeds.

## 5. What you see next

You are returned to **Engagements → Tasks**. The row shows **Created**, the name,
and the Goal. The banner may say:

> Target approvals are off for 1 unfinished tasks … Turbo mode accepts approvals
> automatically for 1 unfinished tasks.

That is expected:

- **Target approvals are off** because the task is not linked to a company or
  asset rules, so the target gate defaults to off. Egress is still controlled by
  Test Scope.
- **Created** is the list status; the planner can already be working. Use
  **Sessions** and **Overview** to see real progress.
- **Turbo** may be on in this UI build. Turn it off in the task Overview if you
  want to review approvals manually.

Click the **eye icon** on the task row to open it. The task view opens with the
**Sessions** tab. The tabs are: **Sessions, Overview, Exploration graph,
Broadcast, Dreamer, Findings, Retests, Test assets, Credentials, Asset coverage,
Interception approval, Report**.

- **Sessions** — the Main Agent, Planner and each Worker; click a worker to see
  its live execution, the `resume` control and the “Message Worker #…” box.
- **Overview** — Test scope, Task egress, running/blocked intents and findings.

## 6. Add the target — the most important step

Open **Overview → Test scope** and add:

- **kind:** `root_domain`
- **value:** `testfire.net`

Click **Add**.

This authorizes `testfire.net` and its subdomains at the egress proxy and
promotes any auto-added coverage row for `testfire.net` to
**operator-approved**. Confirm on the **Task egress** card that `testfire.net`
appears in the allowlist.

### The yellow “Scope approval needed” banner

After the task starts, the agent may discover `www.testfire.net` and add it as a
coverage-only row. The task view then shows a yellow banner:

> **Scope approval needed** — Unapproved scope entries: 1. Worker egress is
> deny-by-default, and an unapproved entry grants nothing until an operator
> approves it.  `www.testfire.net`  **[Approve]**

Click **Approve** next to the host. That promotes the row to operator-approved
and clears the banner. You can also add `subdomain` / `www.testfire.net` manually
in **Test scope**.

`root_domain testfire.net` already authorizes subdomains at the proxy, but the
auto-added `www` coverage row still appears as unapproved until you approve it —
that is exactly the “1 unapproved entry” in the screenshot. Approving it is the
safe, explicit choice.

### If the workers already paused

Workers that hit the missing scope call `ask_operator` and pause. Approving scope
does **not** automatically resume them. In **Sessions**, select the paused
worker and either click **resume** in the session header, or type in the
**Message Worker #…** box at the bottom:

> Scope is approved: testfire.net is now in Test Scope. Egress works. Continue
> the assigned intent, HTTP only, non-destructive.

Sending a message resumes the worker immediately and gives it the context.

## 7. Let the testing run

With the scope approved, workers use `httpx`, `curl`, `katana`, `nuclei` and
Bash in the sandbox. All target traffic goes through the per-task egress proxy
and is recorded.

Watch:

- **Overview → Running intents** — current work.
- **Overview → Blocked/errored intents** — re-runnable failures.
- **Sessions** — per-worker activity; resume/message paused workers.
- **Findings** — reported issues and proof strength.
- **Traffic** — recorded requests/responses.
- **Activity** — the full step log.

For this target use **HTTP URLs only**; the HTTPS certificate is expired. A tool
that upgrades to HTTPS will fail for a target reason, not an ARTEX bug.

## 8. Passive recon with bbot

bbot is a **separate service** (`artex-bbot`) with its own API and network. It is
not an automatic stage: it runs when you start a scan or when the agent calls the
tool. It is passive only — seeds, no target contact.

### Operator scan (quick intel)

**Engagements → Recon:**

1. Seeds: `testfire.net` (one per line or comma-separated).
2. Optional scan name; otherwise a timestamped name is used.
3. **Start passive scan**.
4. Watch the log; when `done`, preview/download `output.json`.

The sidecar runs one scan at a time. An operator scan is **not task-scoped** and
is not automatically ingested into the task; it is for quick intel.

### Task scan (ties results to assets/facts)

1. Make sure `testfire.net` is approved in **Test scope**.
2. Ask the agent:

   > Run `bbot_recon` on `testfire.net` with scan name `testfire-passive`.
   > Poll it with `bbot_recon_status`, fetch it with `bbot_recon_fetch`, then
   > call `ingest_bbot` on the returned path. Summarize in-scope discoveries
   > before continuing.

The tool chain is:

```
bbot_recon(seeds)
  → bbot_recon_status(scan_id, wait_seconds)
  → bbot_recon_fetch(scan_id)     # writes bbot-output/<scan>/output.json
  → ingest_bbot(path)             # in-scope assets; other events become intel
```

Notes:

- `bbot_recon` refuses seeds that are not in the task's operator-approved scope.
  Target-gate approval does not change this.
- If the sidecar is busy with the operator scan, the tool returns
  "a scan is already running"; wait for it to finish.
- The bbot tools work without the skill, but enabling **`bbot-recon`** for the
  Worker/Auto/Penetration agents (**AI & Tools → Agent → Worker → Skills**) helps the model
  choose them.
- Use the tools, not the `bbot` CLI in the worker: the sandbox has no DNS; the
  sidecar is the component with DNS.

## 9. Verify findings

Open **Engagements → Findings**. A finding is only `verified` when the bound
traffic/evidence supports it. For each candidate:

- open its traffic and confirm the request/response,
- check the evidence quotes,
- use the retest loop if you fix/retest something.

Scanner output is a lead; the recorded exchange is the proof.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Create shows a red error, nothing happens | **Description** is required (even without `*`). Fill Description and Goal. |
| Task row stays **Created** | The list status can lag; check **Activity/Sessions**. If nothing moves, check the model test and the panel log. |
| Workers paused / “operator input” | They called `ask_operator` (often the missing scope). Approve scope, then **Sessions → Resume** or send a message. |
| `egress denied: domain "…" is not in task scope` | Add the host to **Test scope** as an operator. Target-gate approval alone does not fix this. |
| Target gate prompt appears | Approve the call, then also ensure the host is in Test Scope. The two are independent. |
| bbot: `seed(s) not in the task's operator-approved scope` | Add/promote the seed in **Test scope** first. |
| bbot: `a scan is already running` | Finish the operator scan on **Engagements → Recon**; the sidecar runs one at a time. |
| `https://testfire.net` certificate error | Expected: the demo certificate is expired. Use `http://`. |
| First task fails with `No such image` | Build the worker/egress images: `docker compose --profile build-only build artex-worker artex-egress-proxy`. |
| Panel won’t start after a reboot | Use `.\start-artex.cmd` (desktop + Ghidra + bbot overlays), not a bare `docker compose up`. |

## 11. Optional add-ons

- Local LLM: AI & Tools → LLM + `ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434`.
- Telegram/notifications: Administration → Chat bot and Administration → Notifications.
- Ghidra: already enabled; use the `ghidra_*` tools on downloaded binaries.
- Mobile/APK: REA MCP + ADB (see `docs/MCP-CONTAINERS.md`).
- Backups: `scripts/backup.sh` (see `docs/OPS.md`).

Full topology and service URLs: [Architecture.md](Architecture.md). Priorities and
follow-ups: [ROADMAP.md](ROADMAP.md).
