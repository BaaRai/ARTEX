# Design: local analyst accounts (#77) and finding assignee (#78)

Status: proposal for owner review. No implementation is part of this change.
Basis: `main` at commit `46c4557f`. Issues: #77 (local analyst accounts with a restricted role) and #78 (finding assignee, depends on #77).

#77 states that it needs a design step, a privilege-escalation threat model and a full endpoint inventory before implementation. This document is that step. Section 8 lists the decisions that only the owner can take; every decision has a recommendation, and sections 2 to 7 are written on the assumption that the recommendations are accepted.

## Contents

1. [Endpoint inventory](#1-endpoint-inventory)
2. [Authentication today, and the account model](#2-authentication-today-and-the-account-model)
3. [Privilege-escalation threat model](#3-privilege-escalation-threat-model)
4. [UI plan](#4-ui-plan)
5. [Finding assignee (#78)](#5-finding-assignee-78)
6. [Test plan](#6-test-plan)
7. [Staged delivery](#7-staged-delivery)
8. [Owner decisions](#8-owner-decisions)

## Summary of what the code review found

These findings changed the design; each is detailed in the section named.

1. The server has **277 API routes** (inventory, section 1). 4 are public, 103 are classified admin-only, 170 any-authenticated; 81 of those 277 are judgement calls.
2. `requireAuth` exempts the **whole prefix `/api/auth/`**. Admin routes for user management must not live there, and the exemption must become an exact list (2.3).
3. A token is verified in **three places** (`requireAuth`, `requireBearerHeader` for the Signal routes, and `authChangePassword`). The account check has to run in all three (2.3).
4. `requireAuth` wraps the whole mux and runs before routing, so it cannot see which route matched. The class check therefore belongs in a registrar that every route goes through (1.1, 6.1).
5. **Approvals are an escalation path.** The six platform tools that create or change skills, custom tools and MCP servers are gated only by a human approval, and any authenticated user can decide approvals today (3.6).
6. **Workspace serves the whole data directory** (`NewManager(*dataDir, ...)` in `cmd/artex/main.go`, `s.m.dir`) as the server user, including the directories the tool-isolation feature closes to tools (`traffic`, `transcripts`, `evidence`, `archives`, `export-staging`). The page is not a shell, but it is a bigger hole than the shell for analysts (3.7).
7. **Asset Sync writes an MCP row.** `POST /api/sync/scopesentry/datasource` stores a URL and an API key in the MCP table; with only a URL it re-points the key the admin stored (1.4, 3.3).
8. Functions pages call System routes today: Dashboard, Chat, Tasks (profile picker and concurrency dialog) and the sidebar badge. Secret-free variants are needed (1.3).
9. Existing identity facts that make the upgrade simple: comments already store `author_subject` (the token subject, `ARTEX` for old rows), the migration runner has landed (next fork number is `5005`), and tool isolation keeps `jwt.key` and the database away from tool processes when its status is active.

---

## 1. Endpoint inventory

### 1.1 How the inventory was produced

The inventory is derived from the router registration code, not from the UI or from memory.

1. **Registration points.** `grep` for `HandleFunc` and `Handle(` over `server/` (non-test files) finds five files that register on a `*http.ServeMux`: `server.go` (the `Handler()` method), `finding_comments.go`, `finding_traffic.go`, `side_questions.go` and `signal_api.go`. `cmd/` and the other packages register nothing on the API mux (`cmd/artex-runner` and `cmd/artex-egress-proxy` run their own, separate listeners; see 3.5).
2. **Extraction.** A throwaway Go program (kept outside the repository, not committed) parses every non-test `server/*.go` with `go/parser` and walks each function body with `go/ast`. For each call `X.HandleFunc(pattern, handler)` or `X.Handle(pattern, handler)` it evaluates `pattern` (string literals, `+` concatenation, and local `base := "..."` variables, which is how `registerFindingComments` and `registerFindingTraffic` build their routes) and prints pattern, file:line, enclosing function and handler expression.
3. **Result:** 271 registrations. Two of them are not API routes (`root.Handle("/api/", api)` and `root.Handle("/", s.webuiHandler())`) and are dropped. One cannot be evaluated statically: `registerSideRoutes` registers `method + " " + route.path + "/side-questions"` inside two nested loops (3 paths x `GET`/`POST`/`DELETE`); it is expanded by hand into 9 routes. 271 - 2 - 1 + 9 = **277**.
4. **Classification** is a separate, ordered rule list (regular expression on `METHOD path`, first match wins; last rule is `any`) applied by a second throwaway script. Rules were written from reading the handlers (what the response contains, what the write changes) and from the web UI (which pages call which route). The classification column below is the output of that script.
5. **Re-running.** To refresh the inventory for a later commit, repeat steps 2 to 4. The implementation replaces this process by the registrar and a golden file (6.1); after that, this table is generated from code and this document stops being the source of truth.

The UI side of the classification (which Functions page calls which route) was audited by searching `web/src` for each client method name, not only for `api.<name>(` on one line, and by reading the shared components (`approval-records`, `approval-execution-focus`, `transcript`). That is how the approval-detail dependency, the LLM Recording switch and the task detail page's profile call were found.

Handler locations in the table are `file:line` of the registration call at the commit above. Several routes share a handler (for example four finding-traffic routes use `editFindingTraffic`).

### 1.2 Classes and legend

| Class | Meaning |
|---|---|
| `public` | No token needed. Exactly four routes, listed by exact path. |
| `any` | Any authenticated, enabled account (admin or analyst). |
| `admin` | Only the admin role; an analyst session receives 403. |
| `(J)` | Judgement call. The classification is a choice, not forced by the issue text; 1.4 explains each group. |

Counts: public 4; any 170 (of which 75 are judgement calls); admin 103 (of which 6 are judgement calls). All 277 rows were reviewed one by one: the classifier's last rule (`any`) is only the fallback for routes that no earlier rule names, and every row in 1.5 was read against its handler or its UI caller. The inventory is therefore a classification, not a default; the design itself is default deny (below).

Two rules apply to every route:

- **Default deny.** A route has no class by default. The registrar (6.1) takes the class as a required argument; there is no overload without one. A new route therefore does not compile (or, if the check is a test, fails CI) until someone writes a class, and the helper that is easiest to type is `admin`.
- **Classification is per pattern.** One pattern cannot be admin-only and analyst-safe at the same time. A secret-free read variant is a **separate route** (1.3), never a query parameter on the admin route.

### 1.3 Routes that do not exist yet

Secret-free read variants (class `any`). They return names and identifiers only, never a key hint, base URL, proxy, environment value or prompt text.

| Route | Replaces, for analysts | Fields | Callers (current UI) |
|---|---|---|---|
| `GET /api/options/llm-profiles` | `GET /api/llm/profiles` (leaks `api_key_hint`, `base_url`, `proxy`) | `id`, `name`, `model`, `format`, `is_default` (the same fields the `list_llm_profiles` agent tool already returns) | Chat page, Dashboard, Tasks create dialog (`function/tasks/page.tsx:3098`), task detail page (`function/tasks/detail/page.tsx:221`) |
| `GET /api/options/agents` | `GET /api/agents` | `key`, `name`, `description`, `role`, `enabled`, `builtin` | Chat page, Dashboard |
| `GET /api/options/summary` | `GET /api/settings`, `/api/mcp`, `/api/skills`, `/api/tools` as the Dashboard uses them | `traffic_capture` and `llm_record` (bool), `task_concurrency_enabled`/`_limit` (read only), counts of agents, MCP servers, skills and tools | Dashboard (`dashboard/page.tsx:188,224-228`), LLM Recording page (`function/llm-records/page.tsx:169`), Tasks page (`function/tasks/page.tsx:1076`) |
| `GET /api/options/users` (#78) | none | `id`, `name`, `is_me` of active accounts | Finding detail picker |

Skills and MCP options are not needed: no Functions page lists them. Add one only when a page needs it.

Account routes (new):

| Route | Class | Purpose |
|---|---|---|
| `GET /api/auth/me` | any | The authoritative current user: `id`, `username`, `display_name`, `role`, `must_change_password`. The UI takes the role from here, never from the token. |
| `GET /api/users` | admin | List accounts (including disabled). |
| `POST /api/users` | admin | Create an analyst (username, display name, temporary password or generate). |
| `PATCH /api/users/{id}` | admin | Display name, disable or re-enable. |
| `POST /api/users/{id}/password` | admin | Reset the password (sets `must_change_password`). |
| `DELETE /api/users/{id}` | admin | Delete (tombstone, 2.2). |

`POST /api/auth/change-password` stays at its path and becomes a normal authenticated route that acts on the caller's own account. `/api/users` is deliberately not under `/api/auth/` (see 2.3).

### 1.4 Judgement calls, grouped

The 81 routes marked (J) fall into these groups. Each says what was decided and what would flip it.

| Group | Routes | Decision and reason |
|---|---|---|
| Settings read and write | `GET`/`PUT /api/settings` | **admin**. The payload has no keys (only `*_set` booleans) but includes `global_proxy` and `web_search_proxy`, which may carry credentials in the URL. Three Functions pages use it: Dashboard (reads `traffic_capture`), LLM Recording (reads and **writes** `llm_record`, the recording switch) and Tasks (reads and writes `task_concurrency_*`). Reads move to `/api/options/summary`. The two writes become admin-only controls and are hidden for analysts (decision 10). The alternative is a field allow-list on `PUT /api/settings`, which splits one pattern into two classes and is rejected. |
| Approvals | `GET /api/intercept/pending[/{id}]`, `POST .../decide`, `GET /api/intercept/task/{taskID}` | **any, with a rule**: the six platform tools (3.6) are decided by admins only, checked by tool name on the server, and their `tool_input` is redacted for analysts. All other approvals (a Bash command awaiting a human, for example) are part of running a task and stay with analysts. |
| Approval history | `GET /api/intercept/history` (list) | **admin**. This is the System "Approval Records" page. Analysts get the task-scoped list from `/api/intercept/task/{taskID}`. |
| Approval detail | `GET /api/intercept/history/{id}` and `.../execution` | **any, with redaction**. The shared `approval-records.tsx` component calls both when a row of the task Intercept tab is expanded, and `transcript.tsx` and `approval-execution-focus.tsx` call them from the chat transcript, so an admin-only class would break the Tasks page for analysts. For the six platform tools the response omits `tool_input` and the execution output for non-admins (3.6). |
| Asset Sync datasource | `POST /api/sync/scopesentry/datasource` | **admin**. The route writes URL and API key into an MCP row. The other four sync routes are `any`: they use the stored key but never return it (`status` returns the URL only). |
| Workspace | `/api/workspace/*` (7 routes) | **any, with confinement** (3.7). |
| Chat and sessions | `/api/chat*`, `/api/conversations*`, side-question routes | **any**. The judgement is ownership: conversations are shared between accounts (3.6, decision 6). |
| Tool Execution and LLM Recording | `GET /api/commands*`, `GET /api/llm/records*` | **any** (both are in the issue's Functions list). Command lines can contain values handed to tools, and recorded LLM requests contain agent system prompts. Neither is expected to store API keys (a search of `llmrec/` and `llmpool/` found no header storage; test 6.3 pins it). Accepted exposure, stated in the documentation. |
| Global wipes | `DELETE /api/traffic`, `/hosts`, `/all`, `DELETE /api/llm/records`, `DELETE /api/assets` | **any**. They sit on Functions pages. See decision 7. |
| Destructive task operations | `DELETE /api/tasks/{id}`, archive delete and restore, finding delete | **any**. AC10 needs archive and restore for both roles. |
| Task data that looks secret | `/api/tasks/{id}/credentials` | **any**. These are test accounts of the target, entered by the operator for the task, not platform secrets. |
| Task-level asset rules | `/api/tasks/{id}/intercept-rules*`, `intercept_rules` in `POST /api/tasks` | **any**. They allow or deny assets for that task only; the global rules remain admin. |
| Task creation and profile chain | `POST /api/tasks`, `PUT /api/tasks/{id}/llm`, task templates | **any**. The body names profile ids; the server rejects unknown ids (`validateTaskProfileIDs`). Analysts cannot read what the profile contains. |
| Global pointer | `POST /api/active` | **any**, but it is global state: the "active task" is one pointer for the whole server, shared by every account. Documented as a limit. |
| Stats | `GET /api/stats` | **any**. It includes the tool-isolation status shown in the banner. |
| Traffic ingest | `POST /api/traffic/ingest` | **any**. Fed by the browser extension with the user's token. |
| Unused stubs | `POST /api/gc`, `GET /api/skill-gaps` | **admin** by default. No Functions page calls them; if one is found later, reclassify. |

### 1.5 The table

Generated by the script described in 1.1, in registration order (file order, then line order). 277 rows.

| # | Route | Handler | Class | Note |
|--:|---|---|---|---|
| 1 | `GET /api/exploration/findings/{id}/comments` | `listFindingComments` (finding_comments.go:31) | any |  |
| 2 | `POST /api/exploration/findings/{id}/comments` | `createFindingComment` (finding_comments.go:32) | any |  |
| 3 | `GET /api/exploration/findings/{id}/traffic` | `getFindingTraffic` (finding_traffic.go:84) | any |  |
| 4 | `POST /api/exploration/findings/{id}/traffic` | `bindFindingTraffic` (finding_traffic.go:85) | any |  |
| 5 | `PATCH /api/exploration/findings/{id}/traffic/{binding_id}` | `editFindingTraffic` (finding_traffic.go:86) | any |  |
| 6 | `DELETE /api/exploration/findings/{id}/traffic/{binding_id}` | `editFindingTraffic` (finding_traffic.go:87) | any |  |
| 7 | `PUT /api/exploration/findings/{id}/traffic/order` | `editFindingTraffic` (finding_traffic.go:88) | any |  |
| 8 | `GET /api/exploration/findings/{id}/traffic/{binding_id}` | `getFindingTrafficDetail` (finding_traffic.go:89) | any |  |
| 9 | `GET /api/exploration/findings/{id}/traffic/{binding_id}/body` | `getFindingTrafficBody` (finding_traffic.go:90) | any |  |
| 10 | `GET /api/auth/status` | `authStatus` (server.go:707) | public | initialized flag only |
| 11 | `POST /api/auth/init` | `authInit` (server.go:708) | public | setup token gated; becomes "no admin row exists" |
| 12 | `POST /api/auth/login` | `authLogin` (server.go:709) | public | username+password; throttled |
| 13 | `POST /api/auth/change-password` | `authChangePassword` (server.go:710) | any | own account only; today authenticates itself because /api/auth/ is exempt |
| 14 | `GET /api/health` | `health` (server.go:712) | public | liveness, exempt by exact path |
| 15 | `GET /api/stats` | `stats` (server.go:713) | any (J) | includes tool isolation status |
| 16 | `GET /api/logs` | `getLogs` (server.go:714) | admin | server log; see 3.8 |
| 17 | `GET /api/logs/history` | `getLogsHistory` (server.go:715) | admin | server log; see 3.8 |
| 18 | `GET /api/logs/stream` | `streamLogs` (server.go:716) | admin | server log; see 3.8 |
| 19 | `GET /api/tasks` | `listTasks` (server.go:718) | any |  |
| 20 | `POST /api/tasks` | `createTask` (server.go:719) | any (J) | body carries llm_profile_ids, intercept_rules, credentials |
| 21 | `GET /api/skill-gaps` | `skillGaps` (server.go:720) | admin (J) | no Functions page calls it |
| 22 | `GET /api/task-categories` | `pgListTaskCategories` (server.go:721) | any |  |
| 23 | `POST /api/task-categories` | `pgCreateTaskCategory` (server.go:722) | any |  |
| 24 | `PATCH /api/task-categories/{id}` | `pgRenameTaskCategory` (server.go:723) | any |  |
| 25 | `DELETE /api/task-categories/{id}` | `pgDeleteTaskCategory` (server.go:724) | any |  |
| 26 | `POST /api/tasks/category/batch` | `updateTasksCategoryBatch` (server.go:725) | any |  |
| 27 | `GET /api/task-templates` | `pgListTaskTemplates` (server.go:726) | any (J) | templates can hold a profile chain; ids only |
| 28 | `POST /api/task-templates` | `pgCreateTaskTemplate` (server.go:727) | any (J) | templates can hold a profile chain; ids only |
| 29 | `PATCH /api/task-templates/{id}` | `pgUpdateTaskTemplate` (server.go:728) | any (J) | templates can hold a profile chain; ids only |
| 30 | `DELETE /api/task-templates/{id}` | `pgDeleteTaskTemplate` (server.go:729) | any (J) | templates can hold a profile chain; ids only |
| 31 | `GET /api/tasks/{id}` | `getTask` (server.go:730) | any |  |
| 32 | `GET /api/tasks/{id}/outcome` | `taskOutcome` (server.go:731) | any |  |
| 33 | `GET /api/tasks/{id}/lessons` | `taskLessons` (server.go:732) | any |  |
| 34 | `POST /api/tasks/{id}/lessons/extract` | `extractTaskLessons` (server.go:733) | any |  |
| 35 | `PATCH /api/tasks/{id}` | `updateTaskMetadata` (server.go:734) | any |  |
| 36 | `PATCH /api/tasks/{id}/category` | `updateTaskCategory` (server.go:735) | any |  |
| 37 | `GET /api/tasks/{id}/intercept-rules` | `taskInterceptListRules` (server.go:737) | any (J) | task-level allow/deny of assets for that task only |
| 38 | `POST /api/tasks/{id}/intercept-rules` | `taskInterceptCreateRule` (server.go:738) | any (J) | task-level allow/deny of assets for that task only |
| 39 | `PUT /api/tasks/{id}/intercept-rules/{rid}` | `taskInterceptUpdateRule` (server.go:739) | any (J) | task-level allow/deny of assets for that task only |
| 40 | `DELETE /api/tasks/{id}/intercept-rules/{rid}` | `taskInterceptDeleteRule` (server.go:740) | any (J) | task-level allow/deny of assets for that task only |
| 41 | `POST /api/tasks/{id}/intercept-rules/{rid}/toggle` | `taskInterceptToggleRule` (server.go:741) | any (J) | task-level allow/deny of assets for that task only |
| 42 | `POST /api/tasks/control/batch` | `controlTasksBatch` (server.go:742) | any |  |
| 43 | `GET /api/task-archives` | `listTaskArchives` (server.go:743) | any |  |
| 44 | `GET /api/task-archives/{id}` | `getTaskArchive` (server.go:744) | any |  |
| 45 | `GET /api/tasks/{id}/credentials` | `listTaskCredentials` (server.go:745) | any (J) | target test accounts incl. passwords; task data, not platform secrets |
| 46 | `POST /api/tasks/{id}/credentials` | `addTaskCredential` (server.go:746) | any (J) | target test accounts incl. passwords; task data, not platform secrets |
| 47 | `DELETE /api/tasks/{id}/credentials/{cid}` | `deleteTaskCredential` (server.go:747) | any (J) | target test accounts incl. passwords; task data, not platform secrets |
| 48 | `POST /api/tasks/{id}/archive` | `queueTaskArchive` (server.go:748) | any |  |
| 49 | `POST /api/tasks/archive/batch` | `queueTaskArchivesBatch` (server.go:749) | any |  |
| 50 | `POST /api/task-archives/{id}/restore` | `queueTaskArchiveRestore` (server.go:750) | any (J) | archive, restore, delete (AC10) |
| 51 | `POST /api/task-archives/restore/batch` | `restoreTaskArchivesBatch` (server.go:751) | any (J) | archive, restore, delete (AC10) |
| 52 | `DELETE /api/task-archives/{id}` | `queueTaskArchiveDelete` (server.go:752) | any (J) | archive, restore, delete (AC10) |
| 53 | `POST /api/task-archives/delete/batch` | `deleteTaskArchivesBatch` (server.go:753) | any (J) | archive, restore, delete (AC10) |
| 54 | `GET /api/tasks/{id}/coverage` | `taskCoverage` (server.go:754) | any |  |
| 55 | `GET /api/tasks/{id}/coverage-graph` | `taskCoverageGraph` (server.go:755) | any |  |
| 56 | `GET /api/tasks/{id}/asset-refs` | `taskAssetRefs` (server.go:756) | any |  |
| 57 | `POST /api/tasks/{id}/assets` | `attachTaskAssets` (server.go:757) | any |  |
| 58 | `DELETE /api/tasks/{id}/assets/{assetID}` | `detachTaskAsset` (server.go:758) | any |  |
| 59 | `GET /api/tasks/{id}/intent-assets` | `taskIntentAssets` (server.go:759) | any |  |
| 60 | `GET /api/workspace/list` | `wsList` (server.go:762) | any (J) | R-workspace: root is the data dir; see 3.7 |
| 61 | `GET /api/workspace/read` | `wsRead` (server.go:763) | any (J) | R-workspace: root is the data dir; see 3.7 |
| 62 | `POST /api/workspace/write` | `wsWrite` (server.go:764) | any (J) | R-workspace: root is the data dir; see 3.7 |
| 63 | `POST /api/workspace/mkdir` | `wsMkdir` (server.go:765) | any (J) | R-workspace: root is the data dir; see 3.7 |
| 64 | `DELETE /api/workspace/delete` | `wsDelete` (server.go:766) | any (J) | R-workspace: root is the data dir; see 3.7 |
| 65 | `GET /api/workspace/download` | `wsDownload` (server.go:767) | any (J) | R-workspace: root is the data dir; see 3.7 |
| 66 | `POST /api/workspace/upload` | `wsUpload` (server.go:768) | any (J) | R-workspace: root is the data dir; see 3.7 |
| 67 | `GET /api/tasks/{id}/scope` | `taskScopeList` (server.go:769) | any |  |
| 68 | `POST /api/tasks/{id}/scope` | `taskScopeAdd` (server.go:770) | any |  |
| 69 | `DELETE /api/tasks/{id}/scope/{sid}` | `taskScopeDelete` (server.go:771) | any |  |
| 70 | `GET /api/tasks/{id}/goals` | `listGoals` (server.go:772) | any |  |
| 71 | `POST /api/tasks/{id}/goals` | `addGoal` (server.go:773) | any |  |
| 72 | `PATCH /api/tasks/{id}/goals/{gid}` | `editGoal` (server.go:774) | any |  |
| 73 | `DELETE /api/tasks/{id}/goals/{gid}` | `deleteGoal` (server.go:775) | any |  |
| 74 | `GET /api/tasks/{id}/constraints` | `listConstraints` (server.go:776) | any |  |
| 75 | `POST /api/tasks/{id}/constraints` | `addConstraint` (server.go:777) | any |  |
| 76 | `PATCH /api/tasks/{id}/constraints/{cid}` | `editConstraint` (server.go:778) | any |  |
| 77 | `DELETE /api/tasks/{id}/constraints/{cid}` | `deleteConstraint` (server.go:779) | any |  |
| 78 | `POST /api/tasks/{id}/control` | `control` (server.go:780) | any |  |
| 79 | `PUT /api/tasks/{id}/llm` | `updateTaskLLMProfiles` (server.go:781) | any (J) | chooses among existing profile ids; rejects unknown ids |
| 80 | `GET /api/tasks/{id}/llm/resolution` | `taskLLMResolutionHandler` (server.go:782) | any | name/format/model only (checked) |
| 81 | `POST /api/tasks/{id}/intents/{iid}/control` | `controlIntent` (server.go:783) | any |  |
| 82 | `POST /api/tasks/{id}/intents/{iid}/messages` | `sendWorkerMessage` (server.go:784) | any |  |
| 83 | `POST /api/tasks/{id}/intents/{iid}/rerun` | `rerunIntent` (server.go:785) | any |  |
| 84 | `POST /api/tasks/{id}/intents/rerun-blocked` | `rerunBlocked` (server.go:786) | any |  |
| 85 | `POST /api/active` | `setActive` (server.go:787) | any (J) | global "active task" pointer shared by all users |
| 86 | `GET /api/llm` | `getLLM` (server.go:789) | admin | LLM runtime config; returns base_url/proxy |
| 87 | `POST /api/llm` | `setLLM` (server.go:790) | admin | LLM runtime config; returns base_url/proxy |
| 88 | `POST /api/llm/test` | `testLLM` (server.go:791) | admin | sends a stored key to a host |
| 89 | `GET /api/assets` | `listAssets` (server.go:794) | any |  |
| 90 | `GET /api/assets/counts` | `assetCounts` (server.go:795) | any |  |
| 91 | `POST /api/assets` | `insertAssets` (server.go:796) | any |  |
| 92 | `DELETE /api/assets` | `deleteAssets` (server.go:797) | any (J) | bulk delete |
| 93 | `GET /api/companies` | `listCompanies` (server.go:800) | any |  |
| 94 | `POST /api/companies` | `createCompany` (server.go:801) | any |  |
| 95 | `GET /api/companies/{id}` | `getCompany` (server.go:802) | any |  |
| 96 | `DELETE /api/companies/{id}` | `deleteCompany` (server.go:803) | any |  |
| 97 | `POST /api/companies/{id}/scope` | `addCompanyScope` (server.go:804) | any |  |
| 98 | `POST /api/companies/reattribute` | `reattribute` (server.go:805) | any |  |
| 99 | `GET /api/exploration/frontier` | `frontier` (server.go:807) | any |  |
| 100 | `GET /api/exploration/findings` | `findings` (server.go:808) | any |  |
| 101 | `GET /api/exploration/findings/groups` | `findingGroups` (server.go:809) | any |  |
| 102 | `GET /api/exploration/findings/asset-tree` | `findingAssetTree` (server.go:810) | any |  |
| 103 | `GET /api/exploration/findings/stats` | `findingStats` (server.go:811) | any |  |
| 104 | `GET /api/exploration/findings/export` | `findingsExport` (server.go:812) | any |  |
| 105 | `GET /api/exploration/findings/{id}` | `getFinding` (server.go:815) | any |  |
| 106 | `GET /api/exploration/findings/{id}/lineage` | `findingLineage` (server.go:816) | any |  |
| 107 | `POST /api/exploration/findings/{id}/deepen` | `deepenFinding` (server.go:817) | any |  |
| 108 | `GET /api/exploration/findings/{id}/retests` | `listFindingRetests` (server.go:818) | any |  |
| 109 | `GET /api/exploration/findings/retests/active` | `listActiveFindingRetests` (server.go:819) | any |  |
| 110 | `POST /api/exploration/findings/{id}/retests` | `startFindingRetest` (server.go:820) | any |  |
| 111 | `PATCH /api/exploration/findings/{id}` | `patchFinding` (server.go:821) | any |  |
| 112 | `DELETE /api/exploration/findings/{id}` | `deleteFinding` (server.go:822) | any (J) | destructive |
| 113 | `GET /api/exploration/intents` | `intents` (server.go:823) | any |  |
| 114 | `GET /api/exploration/graph` | `explorationGraph` (server.go:824) | any |  |
| 115 | `GET /api/exploration/nodes` | `explorationNodes` (server.go:825) | any |  |
| 116 | `GET /api/exploration/activity` | `activity` (server.go:826) | any |  |
| 117 | `GET /api/exploration/activity/history` | `activityHistory` (server.go:827) | any |  |
| 118 | `GET /api/exploration/main-sessions` | `mainSessions` (server.go:828) | any |  |
| 119 | `POST /api/exploration/main-session/new` | `newMainSession` (server.go:829) | any |  |
| 120 | `GET /api/exploration/activity/stream` | `streamActivity` (server.go:830) | any |  |
| 121 | `GET /api/exploration/activity/{seq}` | `activityDetail` (server.go:831) | any |  |
| 122 | `GET /api/exploration/tokens` | `tokenStats` (server.go:832) | any |  |
| 123 | `GET /api/tokens/daily` | `tokenDailyStats` (server.go:833) | any |  |
| 124 | `GET /api/tokens/conversations` | `conversationTokens` (server.go:834) | any |  |
| 125 | `GET /api/tokens/dimensions` | `pgUsageDimensions` (server.go:835) | any |  |
| 126 | `GET /api/tokens/usage` | `pgUsageStats` (server.go:836) | any |  |
| 127 | `GET /api/audit` | `getAudit` (server.go:838) | any |  |
| 128 | `POST /api/gc` | `gc` (server.go:839) | admin (J) | no-op stub; no Functions caller; default-deny |
| 129 | `GET /api/traffic` | `getTraffic` (server.go:840) | any |  |
| 130 | `GET /api/traffic/hosts` | `getTrafficHosts` (server.go:841) | any |  |
| 131 | `DELETE /api/traffic` | `deleteTraffic` (server.go:842) | any (J) | bulk delete |
| 132 | `DELETE /api/traffic/hosts` | `deleteTrafficHosts` (server.go:843) | any (J) | bulk delete |
| 133 | `DELETE /api/traffic/all` | `deleteAllTraffic` (server.go:844) | any (J) | bulk delete |
| 134 | `GET /api/traffic/exchange` | `getTrafficExchange` (server.go:845) | any |  |
| 135 | `GET /api/traffic/blob` | `getTrafficBlob` (server.go:846) | any |  |
| 136 | `POST /api/traffic/ingest` | `ingestTraffic` (server.go:847) | any (J) | browser extension feed |
| 137 | `GET /api/commands` | `pgListCommands` (server.go:848) | any (J) | Tool Execution page; command lines can contain values handed to tools |
| 138 | `GET /api/commands/stats` | `pgToolStats` (server.go:849) | any (J) | Tool Execution page; command lines can contain values handed to tools |
| 139 | `GET /api/llm/records` | `pgListLLMRecords` (server.go:850) | any (J) | LLM Recording page; raw prompts include agent system prompts; no key stored (checked: llmrec stores bodies, not request headers) |
| 140 | `DELETE /api/llm/records` | `pgDeleteLLMRecords` (server.go:851) | any (J) | bulk delete |
| 141 | `GET /api/llm/records/tasks` | `pgLLMTasks` (server.go:852) | any (J) | LLM Recording page; raw prompts include agent system prompts; no key stored (checked: llmrec stores bodies, not request headers) |
| 142 | `GET /api/llm/records/by-model` | `pgTokenByModel` (server.go:853) | any (J) | LLM Recording page; raw prompts include agent system prompts; no key stored (checked: llmrec stores bodies, not request headers) |
| 143 | `GET /api/llm/records/{id}` | `pgGetLLMRecord` (server.go:854) | any (J) | LLM Recording page; raw prompts include agent system prompts; no key stored (checked: llmrec stores bodies, not request headers) |
| 144 | `GET /api/settings` | `getSettings` (server.go:855) | admin (J) | dashboard reads traffic_capture, Tasks page writes concurrency; see 1.4 |
| 145 | `PUT /api/settings` | `putSettings` (server.go:856) | admin (J) | dashboard reads traffic_capture, Tasks page writes concurrency; see 1.4 |
| 146 | `GET /api/notify/meta` | `notifyMeta` (server.go:859) | admin | channel secrets, webhook URLs, delivery payloads |
| 147 | `GET /api/notify/channels` | `notifyListChannels` (server.go:860) | admin | channel secrets, webhook URLs, delivery payloads |
| 148 | `POST /api/notify/channels` | `notifyCreateChannel` (server.go:861) | admin | channel secrets, webhook URLs, delivery payloads |
| 149 | `PATCH /api/notify/channels/{id}` | `notifyUpdateChannel` (server.go:862) | admin | channel secrets, webhook URLs, delivery payloads |
| 150 | `DELETE /api/notify/channels/{id}` | `notifyDeleteChannel` (server.go:863) | admin | channel secrets, webhook URLs, delivery payloads |
| 151 | `POST /api/notify/channels/{id}/test` | `notifyTestChannel` (server.go:864) | admin | channel secrets, webhook URLs, delivery payloads |
| 152 | `GET /api/notify/deliveries` | `notifyListDeliveries` (server.go:865) | admin | channel secrets, webhook URLs, delivery payloads |
| 153 | `POST /api/notify/deliveries/{id}/retry` | `notifyRetryDelivery` (server.go:866) | admin | channel secrets, webhook URLs, delivery payloads |
| 154 | `POST /api/settings/web-search/test` | `testWebSearch` (server.go:868) | admin |  |
| 155 | `GET /api/report` | `getReport` (server.go:869) | any |  |
| 156 | `GET /api/tasks/{id}/report/export` | `taskReportExport` (server.go:870) | any |  |
| 157 | `GET /api/chat/mentions` | `searchChatMentions` (server.go:871) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 158 | `POST /api/chat` | `chat` (server.go:872) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 159 | `POST /api/chat/upload` | `chatUpload` (server.go:873) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 160 | `GET /api/tasks/{id}/chat/status` | `taskChatStatus` (server.go:874) | any |  |
| 161 | `POST /api/tasks/{id}/chat/stop` | `stopChat` (server.go:875) | any |  |
| 162 | `DELETE /api/tasks/{id}` | `pgDeleteTask` (server.go:878) | any (J) | destructive |
| 163 | `GET /api/conversations` | `pgListConversations` (server.go:881) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 164 | `POST /api/conversations` | `pgCreateConversation` (server.go:882) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 165 | `POST /api/conversations/delete/batch` | `pgDeleteConversationsBatch` (server.go:883) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 166 | `PATCH /api/conversations/{id}` | `pgRenameConversation` (server.go:884) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 167 | `PATCH /api/conversations/{id}/profile` | `pgUpdateConversation` (server.go:885) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 168 | `DELETE /api/conversations/{id}` | `pgDeleteConversation` (server.go:886) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 169 | `GET /api/conversations/{id}/messages` | `pgConversationMessages` (server.go:887) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 170 | `POST /api/conversations/{id}/messages` | `pgSendConversationMessage` (server.go:888) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 171 | `POST /api/conversations/{id}/stop` | `pgStopConversation` (server.go:889) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 172 | `GET /api/conversations/{id}/messages/{seq}` | `pgConversationMsgDetail` (server.go:890) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 173 | `GET /api/agents` | `pgListAgents` (server.go:892) | admin | prompts, bindings; use /api/options/agents |
| 174 | `POST /api/agents` | `pgCreateAgent` (server.go:893) | admin | prompts, bindings; use /api/options/agents |
| 175 | `GET /api/agents/{key}` | `pgGetAgent` (server.go:894) | admin | prompts, bindings; use /api/options/agents |
| 176 | `PATCH /api/agents/{key}` | `pgUpdateAgent` (server.go:895) | admin | prompts, bindings; use /api/options/agents |
| 177 | `DELETE /api/agents/{key}` | `pgDeleteAgent` (server.go:896) | admin | prompts, bindings; use /api/options/agents |
| 178 | `PUT /api/agents/{key}/config` | `pgSaveAgentConfig` (server.go:897) | admin | prompts, bindings; use /api/options/agents |
| 179 | `PUT /api/agents/{key}/prompt` | `pgSavePrompt` (server.go:898) | admin | prompts, bindings; use /api/options/agents |
| 180 | `POST /api/agents/{key}/prompt/reset` | `pgResetPrompt` (server.go:899) | admin | prompts, bindings; use /api/options/agents |
| 181 | `PUT /api/agents/{key}/wrapup` | `pgSaveWrapup` (server.go:900) | admin | prompts, bindings; use /api/options/agents |
| 182 | `POST /api/agents/{key}/wrapup/reset` | `pgResetWrapup` (server.go:901) | admin | prompts, bindings; use /api/options/agents |
| 183 | `PUT /api/agents/{key}/wrapup/task-timeout` | `pgSaveTaskTimeoutWrapup` (server.go:902) | admin | prompts, bindings; use /api/options/agents |
| 184 | `POST /api/agents/{key}/wrapup/task-timeout/reset` | `pgResetTaskTimeoutWrapup` (server.go:903) | admin | prompts, bindings; use /api/options/agents |
| 185 | `GET /api/agents/{key}/triggers` | `pgListTriggers` (server.go:904) | admin | prompts, bindings; use /api/options/agents |
| 186 | `POST /api/agents/{key}/triggers` | `pgCreateTrigger` (server.go:905) | admin | prompts, bindings; use /api/options/agents |
| 187 | `PATCH /api/triggers/{id}` | `pgUpdateTrigger` (server.go:906) | admin |  |
| 188 | `DELETE /api/triggers/{id}` | `pgDeleteTrigger` (server.go:907) | admin |  |
| 189 | `GET /api/agents/{key}/prompts` | `pgListPromptVersions` (server.go:908) | admin | prompts, bindings; use /api/options/agents |
| 190 | `GET /api/agents/{key}/variables` | `pgPromptVars` (server.go:909) | admin | prompts, bindings; use /api/options/agents |
| 191 | `POST /api/agents/{key}/prompt/preview` | `pgPreviewPrompt` (server.go:910) | admin | prompts, bindings; use /api/options/agents |
| 192 | `GET /api/agents/{key}/visibility` | `pgGetAgentVisibility` (server.go:911) | admin | prompts, bindings; use /api/options/agents |
| 193 | `PUT /api/agents/{key}/visibility` | `pgSetAgentVisibility` (server.go:912) | admin | prompts, bindings; use /api/options/agents |
| 194 | `GET /api/tools` | `pgListTools` (server.go:914) | admin | custom tools hold scripts/headers/env; custom/test executes |
| 195 | `PUT /api/tools/{key}` | `pgUpdateTool` (server.go:915) | admin | custom tools hold scripts/headers/env; custom/test executes |
| 196 | `POST /api/tools/custom` | `pgCreateCustomTool` (server.go:916) | admin | custom tools hold scripts/headers/env; custom/test executes |
| 197 | `POST /api/tools/custom/test` | `pgTestCustomTool` (server.go:917) | admin | custom tools hold scripts/headers/env; custom/test executes |
| 198 | `PUT /api/tools/custom/{key}` | `pgUpdateCustomTool` (server.go:918) | admin | custom tools hold scripts/headers/env; custom/test executes |
| 199 | `DELETE /api/tools/custom/{key}` | `pgDeleteCustomTool` (server.go:919) | admin | custom tools hold scripts/headers/env; custom/test executes |
| 200 | `POST /api/settings/python/detect` | `pgDetectPython` (server.go:920) | admin |  |
| 201 | `POST /api/tools/{key}/reset` | `pgResetTool` (server.go:921) | admin | custom tools hold scripts/headers/env; custom/test executes |
| 202 | `GET /api/mcp` | `pgListMCP` (server.go:923) | admin | env returned in clear; refresh spawns a process |
| 203 | `POST /api/mcp` | `pgSaveMCP` (server.go:924) | admin | env returned in clear; refresh spawns a process |
| 204 | `DELETE /api/mcp/{id}` | `pgDeleteMCP` (server.go:925) | admin | env returned in clear; refresh spawns a process |
| 205 | `GET /api/mcp/{id}/tools` | `pgMCPTools` (server.go:926) | admin | env returned in clear; refresh spawns a process |
| 206 | `POST /api/mcp/{id}/refresh` | `pgRefreshMCP` (server.go:927) | admin | env returned in clear; refresh spawns a process |
| 207 | `GET /api/sync/scopesentry/status` | `syncSSStatus` (server.go:929) | any (J) | uses the stored key; analyst cannot read it (status returns url only) |
| 208 | `POST /api/sync/scopesentry/datasource` | `syncSSDatasource` (server.go:930) | admin (J) | writes URL+API key into an MCP row; with only a URL it re-points the stored key |
| 209 | `GET /api/sync/scopesentry/projects` | `syncSSProjects` (server.go:931) | any (J) | uses the stored key; analyst cannot read it (status returns url only) |
| 210 | `GET /api/sync/scopesentry/tasks` | `syncSSTasks` (server.go:932) | any (J) | uses the stored key; analyst cannot read it (status returns url only) |
| 211 | `POST /api/sync/scopesentry/sync` | `syncSSRun` (server.go:933) | any (J) | uses the stored key; analyst cannot read it (status returns url only) |
| 212 | `GET /api/skills` | `fsListSkills` (server.go:935) | admin | skill content and files |
| 213 | `POST /api/skills` | `fsCreateSkill` (server.go:936) | admin | skill content and files |
| 214 | `POST /api/skills/upload` | `fsUploadSkill` (server.go:937) | admin | skill content and files |
| 215 | `DELETE /api/skills/{name}` | `fsDeleteSkill` (server.go:938) | admin | skill content and files |
| 216 | `GET /api/skills/missing` | `fsMissingSkills` (server.go:939) | admin | skill content and files |
| 217 | `GET /api/skills/{name}/usage` | `fsSkillUsage` (server.go:940) | admin | skill content and files |
| 218 | `PUT /api/skills/{name}/meta` | `fsUpdateSkillMeta` (server.go:941) | admin | skill content and files |
| 219 | `POST /api/skills/{name}/dirs` | `fsCreateDir` (server.go:942) | admin | skill content and files |
| 220 | `GET /api/skills/{name}/files` | `fsListFiles` (server.go:943) | admin | skill content and files |
| 221 | `GET /api/skills/{name}/files/{file...}` | `fsReadFile` (server.go:945) | admin | skill content and files |
| 222 | `PUT /api/skills/{name}/files/{file...}` | `fsWriteFile` (server.go:946) | admin | skill content and files |
| 223 | `DELETE /api/skills/{name}/files/{file...}` | `fsDeletePath` (server.go:947) | admin | skill content and files |
| 224 | `GET /api/visibility/{kind}/{id}` | `pgResourceVisibility` (server.go:949) | admin |  |
| 225 | `POST /api/visibility/toggle` | `pgToggleVisibility` (server.go:950) | admin |  |
| 226 | `GET /api/visibility/skill/{name}` | `pgSkillVisibility` (server.go:952) | admin |  |
| 227 | `POST /api/visibility/skill/toggle` | `pgToggleSkillVisibility` (server.go:953) | admin |  |
| 228 | `GET /api/llm/profiles` | `pgListProfiles` (server.go:955) | admin | api_key_hint, base_url, proxy; use /api/options/llm-profiles |
| 229 | `POST /api/llm/profiles` | `pgSaveProfile` (server.go:956) | admin |  |
| 230 | `DELETE /api/llm/profiles/{id}` | `pgDeleteProfile` (server.go:957) | admin |  |
| 231 | `POST /api/llm/profiles/active` | `pgActivateProfile` (server.go:958) | admin |  |
| 232 | `GET /api/llm/retry-policy` | `pgGetLLMRetryPolicy` (server.go:959) | admin |  |
| 233 | `POST /api/llm/retry-policy` | `pgSaveLLMRetryPolicy` (server.go:960) | admin |  |
| 234 | `GET /api/llm/pool` | `pgLLMPoolStatus` (server.go:961) | admin |  |
| 235 | `POST /api/llm/pool/reset` | `pgLLMPoolReset` (server.go:962) | admin |  |
| 236 | `POST /api/llm/models` | `pgListModels` (server.go:963) | admin | takes key+base_url: key exfiltration/SSRF if open |
| 237 | `GET /api/intercept/rules` | `interceptListRules` (server.go:966) | admin |  |
| 238 | `POST /api/intercept/rules` | `interceptCreateRule` (server.go:967) | admin |  |
| 239 | `PUT /api/intercept/rules/{id}` | `interceptUpdateRule` (server.go:968) | admin |  |
| 240 | `DELETE /api/intercept/rules/{id}` | `interceptDeleteRule` (server.go:969) | admin |  |
| 241 | `POST /api/intercept/rules/{id}/toggle` | `interceptToggleRule` (server.go:970) | admin |  |
| 242 | `GET /api/asset-intercept/rules` | `assetInterceptListRules` (server.go:973) | admin |  |
| 243 | `POST /api/asset-intercept/rules` | `assetInterceptCreateRule` (server.go:974) | admin |  |
| 244 | `PUT /api/asset-intercept/rules/{id}` | `assetInterceptUpdateRule` (server.go:975) | admin |  |
| 245 | `DELETE /api/asset-intercept/rules/{id}` | `assetInterceptDeleteRule` (server.go:976) | admin |  |
| 246 | `POST /api/asset-intercept/rules/{id}/toggle` | `assetInterceptToggleRule` (server.go:977) | admin |  |
| 247 | `GET /api/intercept/pending` | `interceptListPending` (server.go:979) | any (J) | R-approval (3.6): redact tool_input of the six platform tools |
| 248 | `GET /api/intercept/pending/{id}` | `interceptGetOne` (server.go:980) | any (J) | R-approval (3.6): redact tool_input of the six platform tools |
| 249 | `POST /api/intercept/pending/{id}/decide` | `interceptDecide` (server.go:981) | any (J) | R-approval (3.6): deciding a platform-tool approval is admin only, checked by tool name |
| 250 | `GET /api/intercept/history` | `interceptHistory` (server.go:982) | admin (J) | global approval list (System page); analysts use /api/intercept/task/{taskID} |
| 251 | `GET /api/intercept/history/{id}` | `interceptDetail` (server.go:983) | any (J) | R-approval (3.6): the task Intercept tab and chat transcript call these; redact tool_input and output of the six platform tools |
| 252 | `GET /api/intercept/history/{id}/execution` | `interceptExecution` (server.go:984) | any (J) | R-approval (3.6): the task Intercept tab and chat transcript call these; redact tool_input and output of the six platform tools |
| 253 | `GET /api/intercept/task/{taskID}` | `interceptListTaskItems` (server.go:985) | any (J) | R-approval (3.6) |
| 254 | `GET /api/intercept/tool-config` | `interceptGetToolConfig` (server.go:986) | admin | judge config may name a model/profile |
| 255 | `PUT /api/intercept/tool-config` | `interceptSetToolConfig` (server.go:987) | admin | judge config may name a model/profile |
| 256 | `GET /api/intercept/judge` | `interceptGetJudgeConfig` (server.go:988) | admin | judge config may name a model/profile |
| 257 | `PUT /api/intercept/judge` | `interceptSetJudgeConfig` (server.go:989) | admin | judge config may name a model/profile |
| 258 | `GET /api/intercept/judge/usage` | `interceptJudgeUsage` (server.go:990) | admin |  |
| 259 | `GET /api/conversations/{id}/side-questions` | `sideParent+handleSideQuestions` (side_questions.go:276) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 260 | `POST /api/conversations/{id}/side-questions` | `sideParent+handleSideQuestions` (side_questions.go:276) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 261 | `DELETE /api/conversations/{id}/side-questions` | `sideParent+handleSideQuestions` (side_questions.go:276) | any (J) | R-chat: session ownership and agent selection; see 3.6 |
| 262 | `GET /api/tasks/{id}/chat/side-questions` | `sideParent+handleSideQuestions` (side_questions.go:276) | any (J) | R-chat (3.6) |
| 263 | `POST /api/tasks/{id}/chat/side-questions` | `sideParent+handleSideQuestions` (side_questions.go:276) | any (J) | R-chat (3.6) |
| 264 | `DELETE /api/tasks/{id}/chat/side-questions` | `sideParent+handleSideQuestions` (side_questions.go:276) | any (J) | R-chat (3.6) |
| 265 | `GET /api/tasks/{id}/intents/{iid}/side-questions` | `sideParent+handleSideQuestions` (side_questions.go:276) | any (J) | R-chat (3.6) |
| 266 | `POST /api/tasks/{id}/intents/{iid}/side-questions` | `sideParent+handleSideQuestions` (side_questions.go:276) | any (J) | R-chat (3.6) |
| 267 | `DELETE /api/tasks/{id}/intents/{iid}/side-questions` | `sideParent+handleSideQuestions` (side_questions.go:276) | any (J) | R-chat (3.6) |
| 268 | `GET /api/side-questions/{requestID}/events` | `sideEvents` (side_questions.go:284) | any (J) | R-chat (3.6); SSE: close on revocation |
| 269 | `POST /api/side-questions/{requestID}/cancel` | `cancelSideRequest` (side_questions.go:285) | any (J) | R-chat (3.6); SSE: close on revocation |
| 270 | `GET /api/notify/signal/account` | `signalRoute(s.signalAccount)` (signal_api.go:278) | admin | Signal link/unlink; bearer-header wrapper |
| 271 | `POST /api/notify/signal/link` | `signalRoute(s.signalLink)` (signal_api.go:279) | admin | Signal link/unlink; bearer-header wrapper |
| 272 | `GET /api/notify/signal/link` | `signalRoute(s.signalLinkURI)` (signal_api.go:280) | admin | Signal link/unlink; bearer-header wrapper |
| 273 | `DELETE /api/notify/signal/link` | `signalRoute(s.signalCancelLink)` (signal_api.go:281) | admin | Signal link/unlink; bearer-header wrapper |
| 274 | `POST /api/notify/signal/account/confirm` | `signalRoute(s.signalConfirm)` (signal_api.go:282) | admin | Signal link/unlink; bearer-header wrapper |
| 275 | `POST /api/notify/signal/unlink` | `signalRoute(s.signalUnlink)` (signal_api.go:283) | admin | Signal link/unlink; bearer-header wrapper |
| 276 | `GET /api/notify/signal/groups` | `signalRoute(s.signalGroups)` (signal_api.go:284) | admin | Signal link/unlink; bearer-header wrapper |
| 277 | `POST /api/notify/signal/groups/refresh` | `signalRoute(s.signalGroupsRefresh)` (signal_api.go:285) | admin | Signal link/unlink; bearer-header wrapper |



---

## 2. Authentication today, and the account model

### 2.1 What the code does today

| Topic | Today (file) |
|---|---|
| Accounts | One. The user name is the constant `ARTEX`: `authLogin` compares `req.Username != "ARTEX"` (`server/auth.go`) and the login page sends the literal `"ARTEX"` (`web/src/app/(auth)/login/page.tsx`). |
| Password storage | bcrypt hash (`bcrypt.DefaultCost`) in the `settings` table under the key `auth.password_hash` (`db/settings.go`). Rules: at least 8 runes, at most 72 bytes (bcrypt's limit). |
| Where the admin password is set | First run only: `POST /api/auth/init` with the one-time **setup token** that `initSetupToken` generates and writes to the server log while no password exists. The "first set only" guarantee is `InsertSettingIfAbsent` (primary key), not the read check. After that, `POST /api/auth/change-password` (needs a valid token and the old password). |
| Signing key | `jwt.key`: 32 random characters generated on first start, mode 0600, stored **next to the executable** (`config.BaseDir()`), never in the data directory (a legacy copy there is renamed aside and ignored). With tool isolation active, tool processes cannot read it. |
| Token | HS256 JWT, claims `sub` (always `ARTEX`), `iat`, `exp` (7 days). No role, no user id, no id for the token, no server-side state. A password change does not invalidate tokens. |
| Transport | `Authorization: Bearer`, or the cookie `artex_token`, or the query parameter `?token=` (for `EventSource`, which cannot set headers: logs stream, activity stream). `extractToken` accepts all three. The Signal routes use `requireBearerHeader`, which accepts the header only. |
| Browser session | The **browser** stores the token: `localStorage["artex_token"]` and a non-`HttpOnly` cookie `artex_token` (`SameSite=Lax`, 7 days, `Secure` on https), both written by `web/src/lib/auth.ts`. The server never sets this cookie. The Next.js `proxy.ts` that would read the cookie is disabled in the static export; the guard is client-side. `auth.getCurrentUser()` decodes the token payload without verifying it and returns the constant role `"operator"`. |
| Device cookie | `artex_device`: `HttpOnly`, `SameSite=Strict`, HMAC-signed with a key derived from `jwt.key`, 90 days. It identifies a browser for login throttling only; it is not a session. |
| Login throttling | In memory, shared by login and change-password. Key: the device (valid cookie) or the source IP (local sources are one key, IPv6 sources their /64; forwarded headers are never used). 5 free failures, then a lockout of 1 s doubling per failure up to 15 min; LRU bound of 10 000 keys; reservation before the bcrypt check so parallel requests get no extra guesses. No per-user lockout, no global lockout. A wrong user name costs the same as a wrong password (the hash is compared first). |
| Request authentication | `requireAuth` wraps the whole mux and **skips the prefix `/api/auth/` and the exact path `/api/health`**. It verifies the token, then puts the subject into the request context (`operatorSubject`). Consumers: finding comments (`author_subject`), the report export audit field, and the Signal routes. |
| Identity used for attribution | `finding_comments.author_kind` and `author_subject` (text, 1 to 200 characters). Existing rows hold `operator` and `ARTEX`. |
| Other places that verify a token | `requireBearerHeader` (Signal routes) and `authChangePassword` (calls `verifyJWT` itself because `/api/auth/` is exempt). Three verification sites in total. |

### 2.2 Target account model

**Roles.** `admin` and `analyst`. There is exactly one admin (the existing account); analysts are created by the admin. Custom roles and teams are out of scope. The role is a column, so a future second admin or a third role does not change the mechanism (decision 8).

**Table `users`** (new migration, shape only; no SQL is written here):

| Column | Notes |
|---|---|
| `id` | `BIGSERIAL` primary key. |
| `username` | 1 to 64 characters, `[A-Za-z0-9._-]`. Unique **case-insensitively** (unique index on `lower(username)`). Immutable. The admin's is `ARTEX`. |
| `display_name` | Free text shown in the UI; defaults to the username. |
| `password_hash` | bcrypt, same scheme and rules as today (min 8 runes, max 72 bytes). |
| `role` | `CHECK (role IN ('admin','analyst'))`. A partial unique index allows one non-deleted admin. |
| `disabled_at` | `NULL` when active. |
| `deleted_at` | `NULL` unless deleted (tombstone). |
| `token_version` | `INT NOT NULL DEFAULT 0`; bumped to end every session of the account at once. |
| `must_change_password` | Set by admin create and reset. |
| `password_changed_at`, `created_at`, `created_by`, `last_login_at` | Bookkeeping. `created_by` references `users(id)`. |

**Deleting is a tombstone.** Delete sets `deleted_at`, clears the password hash, bumps `token_version` and keeps the row and the user name reserved forever. The reasons: (a) comments store the user name as their author, so a reused name would inherit another person's history (decision 8); (b) #78 needs a stable row to point at until the assignments are cleared; (c) it lets `author_subject` stay the plain user name, so the existing `ARTEX` rows need no change.

**Migration shape** (next fork number is `5005`; the first line must be `-- downgrade-safe: yes|no: <reason>`; `db/schema.sql` is frozen, so everything goes in the numbered file):

1. Create `users` with the constraints above.
2. Seed the admin from the old setting: insert `ARTEX`, role `admin`, `password_hash` copied from `settings.auth.password_hash` **when that value is non-empty**; do nothing otherwise (fresh install: the admin row is created by `POST /api/auth/init`).
3. Do not delete the `auth.password_hash` setting. A binary from before the upgrade then still finds its password, so the migration is downgrade-safe: yes. The cost is that a password changed after the upgrade is not seen by the old binary; to avoid a surprise credential rollback on downgrade, `change-password` writes the legacy setting as well for one release (decision 2), then the dual write is removed.
4. `GET /api/auth/status` reports `initialized` as "an admin row exists". `POST /api/auth/init` inserts the admin row with `ON CONFLICT DO NOTHING` against the partial unique index, which is the same first-set-only guarantee the primary key gives today, and still requires the setup token. A read error still answers 503, never `initialized:false` (the comment on `authStatus` explains why).

Tests for the migration are in 6.5; the page `docs/schema-upgrade.md` gets a "Migration 5005" section like the earlier ones.

### 2.3 Tokens, per-request check, invalidation

**Claims.** `sub` = the user name (kept, so tokens and comment authors stay readable and legacy `ARTEX` maps to the admin row), `uid` = numeric account id, `tv` = `token_version`, `iat`, `exp` (7 days, unchanged). **No role claim is used for authorization.** The issue says the token "carries the account identity and role". The design **departs from that wording on purpose** (decision 8): the identity is in the token, the role is not, so nothing can ever be trusted from the token. The UI gets the role from `GET /api/auth/me`.

**One authentication function.** `s.authenticate(r) (*Principal, error)` does the following, and **all three verification sites call it** (`requireAuth` or its replacement, `requireBearerHeader`, `authChangePassword`):

1. Extract and verify the token (HS256 only, as today).
2. Load the row: `SELECT role, disabled_at, deleted_at, token_version, must_change_password FROM users WHERE id = $uid`. One primary-key read. Dashboard polls about a dozen routes every 5 s per browser; on a table of a few rows this is negligible, so version 1 has **no cache**. If it ever shows up in profiles, a cache in the server process invalidated synchronously by every `users` write, with a 2 s time limit as a backstop, is safe because there is one server process.
3. Refuse with 401 when the row is missing, disabled or deleted, or when `tv` differs from `token_version`. A database error answers 503 and never lets the request through (same rule `authStatus` states today).
4. The role comes from the row. A role changed in the database applies to the next request.
5. When `must_change_password` is set, only `GET /api/auth/me`, `POST /api/auth/change-password` and logout are served; everything else answers 403 with the code `password_change_required`.
6. Put a `Principal{ID, Username, DisplayName, Role}` into the context. `operatorSubject(r)` stays as a thin wrapper returning `Principal.Username`, so the finding-comment and export code keep working unchanged.

**Exempt paths become an exact list**: `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/init`, `POST /api/auth/login`. The prefix rule `strings.HasPrefix(p, "/api/auth/")` is removed. With the prefix in place, any route someone adds under `/api/auth/` is silently unauthenticated, and that includes `me`.

**What bumps `token_version`** (ends every session of that account on the next request): disable, delete, role change, admin password reset, the account's own password change (the response carries a fresh token, so the current browser stays signed in and the others do not). Enabling does not bump it.

**Open streams.** A request authenticated once would otherwise stay authenticated for as long as it is open. The streams are `GET /api/logs/stream`, `GET /api/exploration/activity/stream`, the side-question event streams and the streaming chat responses. Two measures: (a) a small registry `account id -> cancel funcs` that every stream handler registers with, and that the bump calls, so streams close at once; (b) each stream re-runs `authenticate` on its keep-alive tick (15 s), so a missed notification cannot leave a stream open for long. Acceptance criterion 7 ("disabling an account ends its sessions") is only true with these.

**Running work does not belong to a user.** Tasks, agent runs and conversations started by an analyst keep running when the account is disabled. Only the ability to call the API ends. This is stated in the documentation and in the Users page confirmation.

**Legacy tokens (the upgrade).** A token issued before the upgrade has `sub = ARTEX` and no `uid` or `tv`. It is accepted when `sub` equals the admin's user name and `uid`/`tv` are both absent; it is then treated as `tv = 0` for that row. So the existing session of the existing user keeps working without action (issue: "say which"), until it expires (at most 7 days). The first admin password change, reset or role change bumps `tv` to 1 and ends them. The legacy branch is removed two releases later; no migration is needed to remove it. The alternative, forcing one login by rotating `jwt.key`, is decision 2.

**Login.** Body `{username, password}`. Look up `lower(username)`. For an unknown or deleted user, compare against a precomputed dummy bcrypt hash, so every failure costs the same (today's code has this property for the single user and it must survive). A disabled account is compared as well and then answers the same generic 401 `Incorrect username or password`; the reply never says that an account exists, is disabled or is deleted. The throttle stays as it is (source or device), shared by login and change-password; no per-user lockout is added because one would let anyone lock the admin out by guessing. The log line written when a lockout starts keeps containing the source address only, never a user name.

**Password handling.** Admin creates an analyst with a temporary password they type or the server generates (16 random characters, returned **once** in the create or reset response and never logged). `must_change_password` is set until the user changes it. A user changes their own password with `POST /api/auth/change-password` (old password required, throttled).

**Guards.** The admin cannot be disabled, deleted or demoted (the handlers refuse the admin row and a test pins that); nobody can delete their own account; the last-admin rule falls out of "one admin, never deletable".

**Cookie and CSRF.** The server accepts the `artex_token` cookie as a credential and the browser writes it from JavaScript, so it is readable by script and a stolen token is a stolen session. This is unchanged by the design. What changes is the damage: with analysts, stored content written by one user is rendered to another (3.9). Recommended as a separate issue: move the browser session to a server-set `HttpOnly` cookie and give the streams a short-lived single-use ticket instead of `?token=` (3.8). `SameSite=Lax` plus the JSON `Content-Type` requirement on state-changing routes is today's CSRF defence; the design does not weaken it.

### 2.4 Attribution

Finding comments already store the verified subject. After the change the subject is the user name, so rows written before the upgrade (`ARTEX`) and rows written by the admin afterwards are the same author, and an analyst's rows carry the analyst's name. Because names are never reused (tombstone), no comment can ever be re-attributed. No schema change is needed for comments. The UI shows the display name resolved at read time (join on `lower(username)`, falling back to the stored subject for a name that has no row). Ticket-ID changes, status changes and task creation do not record an author today and the issue lists no audit log, so nothing new is recorded for them.

---

## 3. Privilege-escalation threat model

### 3.1 Actors, assets, principles

- **Actors.** Unauthenticated network user; analyst (authenticated, restricted); admin; agent (an LLM run, whose tool calls are driven by prompts that include untrusted target content and by whoever types into a shared session); a process started by an agent (the host shell).
- **Assets worth escalating to.** Admin session; LLM API keys; MCP and custom-tool credentials; notification channel secrets and webhook URLs; the database; `jwt.key` (anyone holding it can mint an admin token); agent prompts and skills (code that agents run); other users' chats and archives.
- **Principles.** (1) The role lives only in the `users` row, is read on every request, and is never taken from the token or the browser. (2) Default deny: unclassified routes are refused, and a test fails. (3) Secrets leave the server only through admin-only routes and only as the existing masked forms. (4) An analyst must not be able to do through an agent what the API refuses (3.6). (5) Hiding menu entries is cosmetics; the 403 is the control.

### 3.2 Role storage and token forgery

| Attack | Why it fails, or what limits it |
|---|---|
| Edit the role in `localStorage`, the cookie or the token payload | No code path reads a role from them. The UI role comes from `/api/auth/me`; the server role comes from the row. A forged payload also fails the HS256 signature. |
| Use an old token after disable, delete or role change | `tv` and the row check on every request (2.3). Streams are closed by the registry. |
| Mint a token with a stolen `jwt.key` | The key is outside the data directory and, with tool isolation active, unreadable by tool processes. **With isolation off, `unavailable` (binary install) or `degraded`, tool processes run with the server's access** (`docs/tool-isolation.md`, "Limits"): a shell can read `jwt.key` and forge an admin token (`uid` of the admin, `tv` 0 is guessable). The separation between analysts and admin therefore **only holds when the isolation status is `active`**. See decision 1: the Users page shows the status, and creating analysts is refused unless it is `active` (override by an explicit environment variable). |
| Guess a token or password | Unchanged: HS256 with a 32-character key; bcrypt; throttling per source and device. A per-user counter is deliberately not added (lockout DoS). |
| Timing difference reveals which accounts exist | Dummy-hash comparison and one generic message (2.3). |
| Disabled account keeps working through an open stream or a running request | Registry plus keep-alive re-check (2.3). |
| An analyst escalates through `/api/auth/` | The prefix exemption is removed (2.3). The route test lists the four public routes exactly. |
| Race: demote or disable while a request is in flight | The check runs at request start; a request that began before a disable may complete. Accepted; the window is one request. Handlers that perform a security-relevant action (decide an approval, create a user) check the role inside the handler too, from the same `Principal`. |

### 3.3 Secret-bearing endpoints

Everything below is `admin`. The analyst gets none of it, and gets a secret-free variant only where a Functions page needs one (1.3).

| Route | What it exposes today | Analyst replacement |
|---|---|---|
| `GET /api/llm` | provider, model, `base_url`, `proxy` (URLs may embed credentials) | none |
| `GET /api/llm/profiles` | per profile: `base_url`, `proxy`, `api_key_hint` (the key itself is `json:"-"`) | `/api/options/llm-profiles` |
| `POST /api/llm/models`, `POST /api/llm/test`, `POST /api/llm` | take or use a key and a base URL; open to an analyst they send a stored key to an attacker-chosen host (key exfiltration) and probe internal hosts (SSRF) | none |
| `GET /api/mcp` and `/api/mcp/{id}/tools` | **`env` returned in clear** (headers, tokens), command and arguments | none (`mcp_status` tool is name/transport/last error only) |
| `POST /api/mcp`, `/api/mcp/{id}/refresh`, `POST /api/tools/custom[/test]`, `PUT /api/tools/custom/{key}` | create or start a process or script on the host, or an outbound request, with stored environment | none |
| `GET`/`PUT /api/settings` | `global_proxy`, `web_search_proxy`; key fields only as `*_set` | `/api/options/summary` |
| `/api/notify/*` (including `signal`) | channel secrets and URLs, delivery payloads (finding content) | none |
| `GET /api/tools` | custom tool definitions, which can hold scripts, headers and environment | none |
| `/api/agents/*`, `/api/skills/*`, `/api/visibility/*` | prompts, bindings, skill code | `/api/options/agents` |
| `GET /api/intercept/history` (list) and, for the six platform tools, `.../history/{id}` and `.../execution` | `tool_input` of approvals, which for the six platform tools is the whole MCP or custom-tool definition including environment | task-scoped list and detail with redaction |
| `GET /api/logs*` | server log (3.8) | none |
| `POST /api/sync/scopesentry/datasource` | writes the Asset Sync API key into an MCP row; with only a URL it re-points the key already stored | none |

Two further rules: (a) error responses in the new account code never echo request bodies or driver details (the finding-comments code already reduces a database error to the SQLSTATE and constraint name; copy that); (b) the secret-leak test in 6.3 seeds a distinctive secret into every place above and fails if any `any`-class route returns it.

### 3.4 Exports and archives

- `GET /api/exploration/findings/export`, `GET /api/report`, `GET /api/tasks/{id}/report/export` return task and finding content, no platform secrets. The report export writes an audit field from the subject (`task_report_export.go`), which now carries the real user name.
- **Task archives** are written to `data/archives/tasks` (a closed directory) and no route streams their contents: `GET /api/task-archives[/{id}]` returns metadata and counts. The snapshot, however, includes `intercept_pending` (tool inputs), `llm_records`, `llm_usage` and `tool_usage`. Restore re-inserts them. Analysts may archive and restore (AC10); they cannot read the snapshot, **provided Workspace cannot read `archives/`** (3.7). Restore must not create a path to anything admin-only: it re-creates history, it does not re-run it.
- Export formats must never include an admin-only value. The route test (6.3) calls every export with an analyst token against seeded secrets.

### 3.5 Mock, debug and other listeners

- **Server debug routes.** None. A search of the Go code finds no `net/http/pprof`, `expvar` or `/debug` or `/metrics` handler. The route test (6.1) fails if one is added without a class.
- **Mock mode** is the web UI's, not the server's: `NEXT_PUBLIC_MOCK=1` makes `auth.getToken()` return `"mock-demo"`, makes `web/src/proxy.ts` allow every page and routes every call to `web/src/lib/mock/handler.ts`. It is a build-time switch. The design requires: the mock handler learns roles (a `?role=analyst` switch stored in `sessionStorage`) so the UI can be demonstrated and tested; the production export (`NEXT_EXPORT=1 next build`, `web/next.config.mjs`) never sets it, and CI greps the exported `out/` for `mock-demo` and fails if found. A mock build served by mistake grants a UI, but the server still refuses every call, because no server code reads the mock flag.
- **Other listeners** (out of scope for the API, listed so nobody assumes they are covered): `artex-runner` (bearer `ARTEX_RUNNER_TOKEN`, internal `runner-net`), the per-task egress proxy (HTTP CONNECT 3128, SOCKS5 1080, internal), the recording proxy and credential-free forwarder that tool processes use, and the Signal sidecar socket. None of them accepts a user token. `mcphttp/` is a client.

### 3.6 Agent and chat tools

**Inventory of the tools an agent can call** (derived by running `agent.BuiltinToolSeeds()` and reading the server-side tool constructors):

| Group | Tools | Touches configuration? |
|---|---|---|
| Task domain (`agent/`, 27 seeds) | `graph_overview`, `list_findings`, `list_facts`, `node_detail`, `expand_digest`, `get_worker_output`, `get_worker_trace`, `search_all_worker_traces`, `add_hint`, `add_intent`, `steer_work`, `set_goals`, `set_constraints`, `insert_assets`, `add_company_scope`, `list_assets`, `report_finding`, `record_fact`, `add_task_scope`, `list_untested_assets`, `list_goals`, `prove_goal`, `goal_met`, `kill_work`, `list_companies`, `save_task_credential`, `list_task_credentials` | No. They read and write task data only. |
| Platform (`server/platform_tools.go`) | `create_skill`, `update_skill_file`, `create_custom_tool`, `update_custom_tool`, `create_mcp`, `update_mcp` | **Yes: skills, custom tools, MCP servers.** Bound to the `auto` agent by default (also the default agent of the Chat page). |
| Platform, other | `mcp_status` (read: name, transport, last connect error, no environment), `delete_assets_by_host` (task data), `ask_operator` | `mcp_status` is read-only. |
| Orchestration (`server/orchestration.go`) | `list_tasks`, `list_llm_profiles` (id, name, model, format; **never keys**), `spawn_task` (takes a profile id), `pause_task`, `get_task_graph`, `list_task_findings`, `add_task_hint`, `get_task_worker_trace`, `list_task_worker_traces`, `search_task_worker_traces`, `get_task_node_detail`, `update_finding_report`, `get_finding_traffic`, `bind_finding_traffic` | LLM profiles read-only without secrets; no write to LLM settings. |
| Retest | `get_finding_retest_context`, `record_finding_retest_result` | No. |
| Traffic | `traffic_search`, `traffic_get` (and siblings), when capture is on | No. |
| SDK general tools in **every** agent, including `ChatAgent` | `Bash`, `Read`, `Write`, `Edit`, `MultiEdit`, `LS`, `Glob`, `Grep`, `Monitor`, the interactive shell family | Host execution (3.7). |
| Admin-defined | Custom command, script and http tools; MCP server tools; skills | They run with the environment the admin stored. |

No tool reads or edits **notification channels** or **LLM settings**, and none writes an LLM profile. The tools that touch **skills, MCP servers and custom tools** are exactly the six platform tools. (The generic `Write` tool can write into a skill directory only if the directory is writable by the tool user; tool isolation and the "verified snapshot" load of skills are the control, and 6.4 tests that the skill directory is not under the data directory or a workspace.)

**Restriction for analyst sessions**, in order of strength:

1. **Approval authority (the real control).** The six platform tools stop at `requirePlatformApproval`, which calls `HandleAsk` and waits for a human to `POST /api/intercept/pending/{id}/decide`. Today any authenticated user can. After the change, **deciding a pending item whose tool name is one of the six requires the admin role**, checked in `interceptDecide` by looking up the pending row's `tool_name`, not by looking at who started the session. `GET .../pending`, `/task/{taskID}`, `/history/{id}` and `/history/{id}/execution` return the six items to analysts with `tool_input` and execution output replaced by a placeholder and a flag, so the UI can show "waiting for administrator approval". An item nobody approves times out and is denied (1800 s today).
2. **Why the session is not the principal.** Sessions have no owner: any authenticated user can post into any conversation (`POST /api/conversations/{id}/messages`), the main chat of a task (`POST /api/chat`), a worker (`POST .../intents/{iid}/messages`) or add a hint (`add_task_hint`). An analyst can therefore steer an agent that an admin started, and an admin can approve something an analyst's text provoked. That is why the control is on the approver and on the exact content shown (the record says "A human must approve exactly the content shown"), and why a per-session "analyst mode" is not relied on.
3. **Defence in depth: the initiating principal.** The chat handler passes the role of the caller who sent the message into the run context. The six platform tools check it before even raising an approval: if the initiating message came from an analyst the tool answers "an administrator is required" and writes nothing. Runs with no human origin (scheduled, trigger-driven) are treated as not admin. This reduces approval noise; it is not the security boundary.
4. **`spawn_task` and `list_llm_profiles`** stay available: choosing among existing profiles is allowed by the issue; the tool validates ids.
5. **Admin-defined tools and MCP servers remain usable** by analysts through agents; that is what "Functions" means. What an analyst can learn about them is bounded by 3.7.
6. **Chat agent selection.** Any analyst may chat with any enabled agent. Agents do not hold secrets; their tool bindings are admin configuration. Changing a binding is admin-only.

### 3.7 Workspace and Tool Execution pages, and the host shell

**What the two pages are.** *Tool Execution* (`function/commands/page.tsx`) is a read-only history of tool calls (`GET /api/commands`, `/api/commands/stats`); it runs nothing. *Workspace* (`function/workspace/page.tsx`) is a file manager (list, read, write, mkdir, delete, upload, download) implemented in `server/workspace.go`. It runs in the server process, confined with `os.Root` and without following links, to **`s.m.dir`, which is the whole data directory**. It does not execute anything either.

**Where host execution really is.** Every agent, including the Chat page's `ChatAgent`, has `Bash`, the file tools, `Monitor` and (by default) the interactive shell; custom command and script tools and MCP stdio servers also start processes. Under the shipped Docker image these run as the unprivileged `artex-tool` user (uid 30002) through the drop chain in `docs/tool-isolation.md`; task workers run in per-task containers when `ARTEX_SANDBOX=required` (default; `docs/SANDBOX.md`). The sandbox is per task, so a Chat session, which has no task, is expected to run as `artex-tool` on the panel host; confirm this in the implementation PR, because it decides what a chat shell can see. "Functions is available to analysts" therefore means **analysts keep an unprivileged host shell**.

**What that shell can and cannot reach** (from `docs/tool-isolation.md`):

- Cannot read: `jwt.key`, `config.json`, the server environment, the database (reached only through a root-only socket), and the directories `traffic`, `transcripts`, `evidence`, `archives`, `export-staging` (root `0700`).
- **Can read**: the workspaces of all tasks and chats (one tool uid for all of them); the command lines and environment of other running tool processes, "including values the operator gave to MCP servers and custom tools"; and everything on the network the panel host can reach.
- With isolation `degraded` or `unavailable`, or `ARTEX_SANDBOX=off`, none of the first bullet holds: a shell can read the signing key and the database credentials.

**Consequences for the separation from System.**

1. With isolation `active`, a shell cannot reach the database or `jwt.key`, so it cannot turn into an admin session or read a stored LLM key. **It can still read MCP and custom-tool environment values while the server process using them runs.** The issue's wording "an analyst cannot see MCP credentials" is therefore true for the API and false for a determined analyst with an agent shell. This must be written in the user documentation as a stated limit (the issue asks for exactly that).
2. With isolation not `active`, the separation does not exist.
3. **Workspace is the larger problem.** It is the server user reading the data directory, with no deny list: it can list, read, download, overwrite and delete `transcripts/` (every chat, including the admin's), `archives/` (task snapshots including approval inputs and recorded prompts), `evidence/`, `traffic/` and `export-staging/`. These are exactly the directories that tool isolation closes to the shell. Letting analysts into Workspace without change would give them more than the shell has.

**Options.**

| Option | Effect | Cost |
|---|---|---|
| A. Remove Workspace and shell from analysts | Strongest separation | Contradicts the issue ("Functions is available"); Chat and Tasks lose most of their value. Rejected. |
| B. Keep both unchanged | Matches the issue literally | Leaves the closed directories readable and writable (above) and the MCP environment limit. Rejected. |
| **C. Keep the shell; confine Workspace for analysts; require isolation `active`** (recommended) | Analysts keep Chat, Tasks, Workspace for their own files. Workspace for non-admins is restricted to the directories tools may traverse (`tasks`, `sessions`, `spill`, `drafts`, `noa`) and refuses the closed ones; the admin's view is unchanged. Creating analysts is refused while isolation is not `active`, unless an explicit environment variable overrides it, and the Users page and the banner say so. | A small deny list in `server/workspace.go` driven by the same constant the permission code uses (`dataClosedDirs`), plus the Users-page check. The MCP-environment limit remains and is documented. |
| D. As C, plus a per-analyst run user or per-user workspaces | Fixes the one-uid limit | Large change in `sandbox/`; out of scope for #77. Possible follow-up. |

Recommendation: **C**.

### 3.8 Log hygiene

Rules, each with a test (6.4):

- Passwords, temporary passwords, tokens, password hashes and the setup token never appear in a log line, an error response or a panic message. The setup token is written to the log exactly once while no admin exists (existing behaviour, needed for first-run) and is not written again.
- The login-failure log line keeps naming the source address only, not the user name, the password or the device id (existing rule in `throttleFailure`).
- New account lines name account **ids**: `[users] created id=7 by id=1`, `[users] disabled id=7 by id=1 sessions_ended=1 findings_unassigned=12`. User names are not secrets but are personal data; ids are enough to trace an action.
- Database errors in the account code are reduced to SQLSTATE and constraint name (copy `logFindingCommentFailure`). The existing pattern `writeErr(w, 500, "Save failed: "+err.Error())` must not be used in the new handlers, because a driver error can quote a row.
- Account responses carry `Cache-Control: no-store`.
- **Tokens in URLs.** The logs and activity streams take the token as `?token=` because `EventSource` cannot send a header. A reverse proxy in front of ARTEX logs that URL. The design records this as a known issue and recommends a follow-up: a single-use stream ticket (`POST /api/auth/stream-ticket`, 30 s, accepted only on stream routes) or `fetch` streaming with the header. It is not a blocker for #77 but gets worse with more accounts.
- The server log itself is admin-only (`GET /api/logs*`), because log lines can contain task and target data.

### 3.9 Other escalation paths considered

| Path | Assessment |
|---|---|
| **Stored XSS from analyst to admin.** Finding comments, task names, goals and agent output written by one account are rendered to another; the admin's token is in `localStorage` and a script-readable cookie. | `Markdown` uses `react-markdown` without raw HTML, so script injection is not possible there, and the only `dangerouslySetInnerHTML` uses are the chart styles and the theme boot script, which take no user input. This is what stops a comment becoming an admin takeover, so the design adds a test that rendering a comment containing `<script>` and `javascript:` links yields no executable markup, and a lint rule against new `dangerouslySetInnerHTML`. The `HttpOnly` cookie follow-up (2.3) removes the remaining impact. |
| Analyst edits admin-visible text to mislead the admin into approving. | The approval record shows the exact content, and the six platform tools are decided by the admin who reads it. Cannot be fully solved by software; mentioned in the user documentation. |
| Analyst reaches System data through task data: `llm_records`, `commands`, archives, traffic. | Accepted exposure for LLM Recording and Tool Execution (1.4); archives and traffic closed to Workspace (3.7). |
| Shared global state: the "active task" pointer (`POST /api/active`), the LLM pool state. | `active` is any-class and global; one account's change moves everyone's pointer. Documented limit; the pool is admin-only. |
| Registration bypass: a developer adds a handler with `mux.HandleFunc` directly. | The route test fails on any direct call outside the registrar (6.1). |
| Privilege confusion between `public` routes and the SPA. | The embedded UI (`/`) is served without a token; it contains no data. The API is the only data surface. |

---

## 4. UI plan

The web UI is a Next.js **static export** (`output: "export"`, no Node runtime, `proxy.ts` disabled), so every guard is client-side. That is acceptable only because the server is the control (section 3). The plan is by file under `web/src/`.

| File | Change |
|---|---|
| `lib/auth.ts` | Stop deriving the user from the token payload. Add `loadMe()` (calls `GET /api/auth/me`) and keep the result in a small client store (`stores/`). `getCurrentUser()` keeps its name but returns the stored result; `role` is `"admin"`, `"analyst"` or `null` while loading. `setToken`/`clearToken` unchanged (the cookie hand-off is a separate issue). |
| `lib/api.ts` | `login(username, password)`; `me()`; `changePassword`; `users*` calls; `optionsLlmProfiles()`, `optionsAgents()`, `optionsSummary()`, `optionsUsers()`. In `http()`: **403 is not 401.** `logoutOnUnauthorized` stays tied to 401 only; a 403 with code `forbidden_role` shows the not-allowed state or a toast and does not clear the session. A 403 with `password_change_required` opens the change-password dialog. |
| `lib/types.ts` | `CurrentUser.role` becomes `"admin" \| "analyst"`; add `UserAccount`, the option types, and (later) `FindingAssignee`. |
| `app/(auth)/login/page.tsx` | The username field becomes an editable input (today it is a read-only `ARTEX`); the call sends it. After login, call `loadMe()`. The generic error text stays ("Incorrect username or password"). The terms-of-use gate stays. |
| `app/(auth)/setup/page.tsx` | Unchanged in behaviour: first-run creates the admin `ARTEX`. Add one line saying so. |
| `navigation/sidebar/sidebar-items.ts` | Add `roles?: Array<"admin" \| "analyst">` to `NavGroup` (and optionally per item). The System group is `["admin"]`. Add the item "Users" (`/system/users`, lucide `Users`) to System. |
| `app/(main)/_components/sidebar/nav-main.tsx` | Filter groups and items by the loaded role. **Fail closed:** while the role is unknown, render the Functions group only. `InterceptPendingBadge` keeps polling `/api/intercept/pending` (any-class). |
| `app/(main)/layout.tsx`, `app/(main)/_components/main-content.tsx` | After the token check, load `/me`; if `pathname` starts with `/system` and the role is not admin, render `NotAllowed` instead of the page (and do not mount the page, so it makes no System calls). |
| `app/(main)/not-allowed/page.tsx` (new) and a shared `components/not-allowed.tsx` | The "not allowed" page: explains that the page needs the administrator role, with a link to Tasks. Used for direct URL navigation and for 403 responses. |
| `app/(main)/system/users/page.tsx` (new) and `system/users/_components/*` | The Users page (admin): list with role, status, last login; create analyst (username, display name, temporary password or "generate", shown once with a copy button); reset password; disable and re-enable; delete with a confirmation that states what happens ("sessions end; running tasks continue; N findings become unassigned" once #78 lands). The page also shows the tool-isolation status and the analyst-creation restriction (3.7). |
| `app/(main)/_components/sidebar/nav-user.tsx`, `account-switcher.tsx`, `change-password-dialog.tsx` | Show the display name and a role badge; "Change password" opens the existing dialog; "Log out" as today. After a successful own password change, store the fresh token the server returns. |
| `app/(main)/dashboard/page.tsx` | Replace `api.settings()`, `api.agents()`, `api.mcpServers()`, `api.skills()`, `api.tools()`, `api.llmProfiles()` by `optionsSummary()` and `optionsLlmProfiles()`. Without this, the Dashboard is broken for analysts (every call would 403). |
| `app/(main)/chat/page.tsx` | `api.agents()` and `api.llmProfiles()` (lines about 1086 to 1100) become `optionsAgents()` and `optionsLlmProfiles()`. |
| `app/(main)/function/tasks/page.tsx`, `function/tasks/detail/page.tsx` | The create dialog's profile picker (about line 3098) and the task detail page (line 221) use `optionsLlmProfiles()`. The task-concurrency dialog reads `optionsSummary()` and its write (`api.setSettings`, about line 1091) is shown only to admin. |
| `app/(main)/function/llm-records/page.tsx` | Reads `llm_record` from `optionsSummary()`; the recording switch (`api.setSettings({llm_record})`, line 179) is shown only to admin. |
| `app/(main)/function/sync/page.tsx` | The datasource form is hidden for analysts; status and sync-run stay. |
| `app/(main)/function/workspace/page.tsx` | Handle the 403 on closed directories gracefully (the server filters the root listing for analysts, so the directories simply do not appear). |
| `components/transcript.tsx`, `components/approval-records.tsx`, `components/approval-execution-focus.tsx` | Render a redacted approval item ("administrator approval required") and disable Allow/Deny for analysts on the six platform tools; handle the redacted detail and execution responses. |
| `lib/mock/handler.ts`, `lib/mock/data.ts`, `lib/mock/enabled.ts` | Mock `GET /api/auth/me`, `/api/users*`, `/api/options/*`; a `?role=analyst` switch (3.5). |
| Tests | `lib/*.test.mjs` style (as `finding-ticket.test.mjs`): the nav filter function (fails closed; System hidden for analyst; Users only for admin); the 401/403 handling in `http()`; the login payload. `tsc`, `biome` and the production export check for `mock-demo` (3.5). |

Not changed: the Functions pages' own data calls; they are any-class and need no edit for #77.

---

## 5. Finding assignee (#78)

Depends on #77 (accounts exist, `users` table, `GET /api/options/users`). The model is the existing **ticket ID**: operator metadata on the finding row, `json:"-"` on the database struct, kept out of everything an agent reads.

### 5.1 Column and migration

`5006_finding_assignee.sql` (next free fork number after `5005`; header `-- downgrade-safe: yes: old binaries ignore the column`):

- `ALTER TABLE findings ADD COLUMN assignee_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL`. Nullable without a default, so the change is metadata-only on a large table; existing findings are unassigned (AC1) and the migration runs once, so a second start changes nothing.
- No index in this issue (filtering by assignee is out of scope). The follow-up adds a partial index `WHERE assignee_id IS NOT NULL`.

### 5.2 API

- **`PATCH /api/exploration/findings/{id}`** (class `any`, as today) accepts `assignee_id`. The current body uses `*string`, which cannot tell "absent" from "null"; the new field needs a tri-state decode (a small type with `Set`, `Null`, `Value`), because **clearing is `null` and leaving alone is absent**. Accept a number or a numeric string (the DTOs write ids as strings; follow the neighbours). The "nothing to update" check includes the new field.
- Validation: the account must exist, be active (not disabled, not deleted). Unknown or inactive: **400** `assignee_id: unknown or inactive account`, stored value unchanged (AC3).
- Race with disable: assign takes `SELECT ... FOR SHARE` on the user row in the same transaction as the update; disable takes the row lock first and clears assignments before commit. A finding can never be assigned to an account that is being disabled.
- Responses: the finding DTO gains `assignee: {id, name} | null` (name is the display name; the list and detail routes both return it, AC10 for mock mode too). The list queries join `users` (`LEFT JOIN`), as `f.ticket_id` is selected today in `db/findings.go`.
- **Read-only for inherited findings** (issue: like the other fields of the Status card): the UI marks it read-only, as for the other fields. Recommended server-side addition: `PATCH` accepts the optional `context_task` query the comment routes use (`findingTrafficAccess`) and refuses writes when the finding is inherited there.
- `GET /api/options/users` supplies the picker: active accounts, `id`, `name`, `is_me`; "Assign to me" sets `is_me`. No usernames of disabled accounts, no roles.

### 5.3 Rules

- Operator metadata only. `Finding.Assignee*` is `json:"-"` on the database struct; it is not written to the exploration node payload, chat mentions, retest snapshots, `list_findings`, `list_task_findings`, `get_finding_retest_context` or any other tool output (AC8). A test seeds an assignee and calls every finding-producing agent tool and the mention builder, and asserts neither the id nor the name appears, in the pattern of `server/finding_ticket_test.go`.
- Changing the assignee changes nothing else: status, severity and the other fields are untouched, and the handler does not call the status-change notifier, so no `notify_deliveries` row appears (AC9, a test counts rows before and after).
- Any authenticated user may assign any finding to any active account, including themselves, and clear it.

### 5.4 Exports

Every export format includes the assignee **display name** (empty when unassigned): the findings export (`findingsExport`, all formats), the task report export (`colsFindings` in `server/task_report_export_build.go` and the query in `db/report_export.go`, next to `ticket_id`), and the report markdown. `docs/report-export.md` documents the column list and is updated with it. The export resolves the name at export time; since an inactive account never keeps assignments (5.6), there is no "former user" case in an export.

### 5.5 Archives

- The snapshot of the `findings` table is `SELECT * FROM findings`, so `assignee_id` is already carried. The restore uses `json_populate_recordset` into the table type, so an `assignee_id` that no longer exists would **violate the foreign key and fail the whole restore**; the issue requires it never to.
- Add `normalizeArchivedFindingAssignees` next to `normalizeArchivedFindingTicketIDs` (`db/task_archives_restore.go`): before the insert, set `assignee_id` to `NULL` for every row whose account is missing, disabled or deleted, and add one warning to the restore warnings: "N findings were restored unassigned because their account is no longer active".
- Cross-instance safety: ids are only stable inside one instance. The snapshot query also writes `assignee_username` (join), and the restore keeps the assignment only when **id and name both match** an active account; otherwise unassigned plus the warning. This costs nothing within one instance and prevents a wrong assignment when an archive is restored into another one. The archive `format_version` does not change (added keys are ignored by `json_populate_recordset`); confirm with the existing restore tests.

### 5.6 Disabling and deleting an account

In the same transaction as the account change: `UPDATE findings SET assignee_id = NULL WHERE assignee_id = $1`; the number is returned to the Users page ("12 findings were unassigned") and logged by id (3.8). Re-enabling does not restore assignments. Deleting is a tombstone, so the foreign key never dangles and `ON DELETE SET NULL` is only a backstop. This satisfies "must not point at a login that can no longer exist" (AC7). A "former user" label is not recommended (decision 3): it needs a second column and a rule for names that no longer exist anywhere.

### 5.7 Mock mode and UI files

`web/src/lib/types.ts` (`Finding.assignee`), `lib/api.ts` (`patchFinding` accepts `assignee_id`; `optionsUsers`), `app/(main)/function/findings/detail/page.tsx` (the Status card row **Assignee** next to "Triage status" and "Ticket ID": name or "Unassigned", picker, "Assign to me", read-only when inherited), `app/(main)/function/findings/page.tsx` (the Assignee column in all three presentations: all findings, by task, by asset; truncate with the full name in `title`; the table keeps its own horizontal scroll; no page-level horizontal scroll at 390 px and 1024 px), `lib/mock/handler.ts` and `lib/mock/data.ts` (read and PATCH of the assignee, a small user list). README or the relevant docs page and `CHANGELOG` describe the field (AC11).

---

## 6. Test plan

### 6.1 The route table and the registrar

Design: one registrar owns the mux.

```
s.handle(mux, "GET /api/x", classAdmin, s.handler)   // class is a required argument
```

It records `pattern, class, handler name` in a table, wraps the handler (authenticate, check class, then call), and is the only code allowed to call `ServeMux.Handle`/`HandleFunc`. The four helper files (`finding_comments.go`, `finding_traffic.go`, `side_questions.go`, `signal_api.go`) are converted to take the registrar. `signalRoute`'s header-only wrapper composes with it. The side-question loop becomes nine `s.handle` calls. Unmatched `/api/` requests get a catch-all that answers 401 or 404 without leaking which routes exist.

Tests (`server/routes_test.go`):

1. **Every registered route is classified.** The test builds the server the way the existing server tests do (see `core_test.go`), reads the registrar's table and fails on any entry without a class in `{public, any, admin}`.
2. **No registration bypasses the registrar.** A `go/ast` test parses every non-test `server/*.go` and fails on any call to `HandleFunc` or `Handle` on a `*http.ServeMux` outside the registrar. (This is the same walk that produced the inventory in 1.1.)
3. **Golden file.** `server/testdata/route_classes.txt` lists `class METHOD path` sorted. The test compares it with the table; a new route shows up as a diff the reviewer must read. Updating it is an explicit `-update` run.
4. **Generated enforcement test, per route.** For every pattern, substitute each `{name}` with `1` (and `{file...}` with `a`), then:
   - no token: 401 for every non-public route;
   - analyst token: **403 for every `admin` route**; for `any` routes anything except 401 and a 403 whose JSON `code` is `forbidden_role` (a handler may still return 403 for business reasons; the registrar's refusal always carries that code);
   - admin token: anything except 401 and a `forbidden_role` 403;
   - token of a disabled account, a deleted account, a stale `tv`: 401 everywhere.
5. **Public list is exact.** Exactly `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/init`, `POST /api/auth/login` answer without a token; a route added under `/api/auth/` without a class fails (test 1).

### 6.2 Authentication and sessions

- Login: unknown user, wrong password, disabled and deleted users all return the same status and body; the bcrypt comparison runs once in each case (use the existing `loginCompare` counter hook); throttle behaviour unchanged (`auth_throttle_test.go`, `auth_race_test.go`).
- Per-request: disable then next request 401; role changed with a direct SQL update takes effect on the next request; password reset, own password change, delete each bump `tv`; the own-change response token works and the old one does not.
- Legacy token (`sub=ARTEX`, no `uid`/`tv`): accepted for the admin, not for any other name, ended by the first password change.
- Streams: open the logs stream and an activity stream, disable the account, assert the stream ends within the keep-alive interval (2.3).
- `must_change_password`: everything except `me`, `change-password` and logout answers 403 `password_change_required`.
- DB outage: 503, never a pass.
- Guards: the admin cannot be disabled or deleted; nobody deletes themselves; username uniqueness is case-insensitive; a deleted name cannot be reused.

### 6.3 Secret exposure and exports

- Seed a distinctive marker into: an LLM profile key, base URL and proxy credentials; an MCP `env`; a notification channel secret; `global_proxy`; a custom tool header; the ScopeSentry API key. As analyst, call **every `any`-class `GET` route** (from the table) and every export format, and assert no response body contains a marker. Include the four option routes and `GET /api/tasks/{id}/llm/resolution`.
- Admin-only routes contain the markers only in the masked forms that exist today (regression guard: `GET /api/mcp` currently returns `env` in clear, so either the test documents that as admin-only data, or a separate change masks it).
- Recorder: make a recorded LLM call with a known key and assert the key is in no `llm_records` column.
- Approval records: a pending `create_mcp` with an environment value is returned to an analyst with `tool_input` redacted, and an analyst's `decide` on it answers 403; the admin's succeeds.

### 6.4 Agents, Workspace, logs, UI hygiene

- Platform tools with an analyst-initiated context return the "administrator required" error and create no pending row; with an admin context they raise the approval as today. Existing `platform_approval_test.go` cases stay green.
- `BuiltinToolSeeds()` plus the server tool constructors are enumerated and compared with the table in 3.6; a new tool that is not in the list fails, so someone has to decide whether it touches configuration.
- Workspace: for an analyst, listing the root omits `traffic`, `transcripts`, `evidence`, `archives`, `export-staging`; direct paths and `..` forms into them answer 403/404 on every workspace route (read, write, delete, download, upload, mkdir); the admin still sees them. The skill directory is asserted not to be under the data directory or any workspace.
- Log hygiene: capture the log output while creating a user, resetting a password, failing a login, hitting a database error in the account code, and an expired token; assert none of the password, temporary password, token, hash or setup token strings appears, and no response body contains them.
- UI: a rendering test that a comment with `<script>` and `[x](javascript:...)` produces no executable markup; the CI step that greps the production export for `mock-demo`.

### 6.5 Migrations

- `5005`: from a database with `auth.password_hash` the admin row is created with the same hash and can log in; from a fresh database no row exists and `status` reports not initialized; running the migration runner twice changes nothing; the settings key is untouched; the file's first line is the `downgrade-safe` header; the baseline-frozen and ledger tests still pass.
- `5006`: existing findings have `assignee_id IS NULL`; a second open changes nothing; foreign key behaviour on delete.
- Archive round trip with an assignee, with a disabled account, with a missing account (warning, no failure) and with a name mismatch.

### 6.6 #78 acceptance criteria map

| AC | Test |
|---|---|
| 1 | migration test 6.5 |
| 2 | web test of the detail page actions plus API round trip (assign, reassign, assign to me, clear) |
| 3 | PATCH with unknown, disabled and deleted ids: 400, row unchanged; `null` clears; absent leaves |
| 4 | column present in the three list presentations (web test), truncation and tooltip, 390 px and 1024 px layout check |
| 5 | one test per export format |
| 6 | archive tests above |
| 7 | disable and delete tests: no finding keeps the id; FK never dangles |
| 8 | agent-facing output test (5.3) |
| 9 | field-isolation and notification-count test |
| 10 | mock handler test |
| 11 | docs and `CHANGELOG` present (CI link check as for the other docs) |

---

## 7. Staged delivery

Small PRs, each green on its own and each safe to merge before the next. Estimates are engineering days including tests and review changes, for one developer who knows the code.

| PR | Content | Needs | Days |
|---|---|---|---|
| **A. Route registrar and classification** | `s.handle` registrar, all 277 routes converted with a class, catch-all, golden file, tests 6.1 (1 to 3). **No behaviour change**: with one admin the enforcement is a no-op. Also removes nothing yet. This PR makes every later PR reviewable. | none | 2 |
| **B. Accounts core** | Migration `5005`, `db/users.go`, `Principal`, `authenticate` at the three sites, exact exemption list, token claims, legacy-token path, login by username, `GET /api/auth/me`, change-password on the account, `tv` bumps, stream registry, `must_change_password`, `docs/schema-upgrade.md`. Only the admin exists, so no visible change except `me`. Tests 6.2, 6.5 (`5005`). | A | 4 |
| **C. Enforcement for analysts** | The enforcement test (6.1 test 4) turned on with analyst tokens; option routes; approval rule and redaction; platform tool initiating-principal check; Workspace deny list and root filtering; datasource admin-only; isolation check for analyst creation. Tests 6.3 and 6.4. Lands before any analyst can be created, so no window exists in which an analyst has too much. | B | 3 |
| **D. Account management API** | `/api/users*`, temporary password, guards, log lines, user documentation page (roles, what each can do, upgrade notes, stated limits from 3.7). | B | 2 |
| **E. Web: login, Users, gating** | Section 4 end to end, including mock mode, the not-allowed page, nav filtering, Dashboard, Chat and Tasks moved to option routes. | C, D | 3 |
| **F. Attribution and hardening** | Comment author display name, `CHANGELOG`, README, CI export check, XSS render test. Optional follow-ups filed as issues: `HttpOnly` cookie session, stream tickets. | E | 1.5 |
| **G. #78 server** | Migration `5006`, `db` and API, DTO, exports, archives, disable and delete hook, agent-output and notification tests. | D | 2.5 |
| **H. #78 web** | Detail page, three list presentations, picker, mock, docs. | E, G | 2 |

Total about 20 days. Order: A, B, then C and D in parallel, E, F; G after D and H after E and G. A and B can be merged before the owner answers the decisions (they change nothing observable); C needs decisions 1, 4, 5 and 10; D needs decision 11.

---

## 8. Owner decisions

Each item is the question and the recommendation.

1. **Do analysts keep host shell access (Chat and task agents' `Bash`, `Monitor`, interactive shell)?** Yes, as the issue says, but the separation from System is promised only when tool isolation is `active`: creating analysts is refused otherwise unless an explicit environment variable overrides it. MCP and custom-tool environment values stay readable to an agent shell and are documented as a limit (3.7, option C).
2. **Existing sessions after upgrade?** Keep them valid until they expire (at most 7 days) via the legacy-token path; the first admin password change ends them. Also keep and dual-write `auth.password_hash` for one release so a downgrade brings back no old password.
3. **Assignee when its account is disabled or deleted?** Unassign in the same transaction; no "former user" label; the Users page reports how many findings were unassigned.
4. **Who decides approvals?** Any authenticated user, except the six platform tools (`create_skill`, `update_skill_file`, `create_custom_tool`, `update_custom_tool`, `create_mcp`, `update_mcp`): admin only, checked by tool name on the server, `tool_input` redacted for analysts.
5. **Workspace for analysts?** Keep it, with write access, but only for `tasks`, `sessions`, `spill`, `drafts`, `noa`; the closed directories (`traffic`, `transcripts`, `evidence`, `archives`, `export-staging`) are refused to analysts. The admin keeps the whole tree.
6. **Chats shared or per user?** Shared in version 1, as tasks and findings are; documented. A `created_by` column and a filter are a follow-up.
7. **Destructive global deletes and task-level asset rules for analysts?** Allow both (they sit on Functions pages; the rules affect one task). Revisit when an audit log exists.
8. **Roles.** One admin (partial unique index), no role-change API, usernames never reused (delete is a tombstone). The token carries identity but **not the role**, which departs from the issue's wording; the role is re-read from the database on every request. Consequence: AC7's "role change takes effect on the next request" is met by mechanism and tested with a direct SQL update, because the product has no way to change a role.
9. **Asset Sync datasource?** Admin-only to configure; analysts may run sync with the stored key and cannot read it.
10. **Settings writes on Functions pages** (LLM Recording switch, Tasks concurrency limit): admin-only, hidden for analysts, no field-level allow-list. The LLM Recording and Tool Execution pages stay visible to analysts and show raw prompts and command lines; accepted and documented, the recorder stores no API keys.
11. **Temporary passwords.** The admin types or generates one (shown once, never logged); the user must change it at first login, enforced server-side.
