# Enterprise hardening: what is shipped and what is open

Status: **assessment plus additive ops tooling**. This document maps the
Phase 6 plan (enterprise hardening: scope, RBAC, sandbox, audit) to the code on
`main` of this fork, as verified on 2026-12-24. It changes no runtime
behavior. The files it adds are listed under [What this adds](#what-this-adds).

Related design record: [managed-execution-scope-and-audit.md](managed-execution-scope-and-audit.md),
which already states that the execution foundation shipped while full audit
durability and independent action authorization remain open.

## Plan-vs-code matrix

| Plan item | Status | Evidence in the code |
| --- | --- | --- |
| 1. Audit `db/users.go`: sources `local`, `oidc`, `saml`, `ldap`, `scim`, `ErrLastBreakGlass` | **Shipped (storage + helpers)** | [db/users.go](../db/users.go) lines 21-25 (`UserSource*`) and line 37 (`ErrLastBreakGlass`); [db/migrations/0029_users.sql](../db/migrations/0029_users.sql) `users_source_valid` CHECK and break-glass seed. |
| 1. Granular RBAC / multi-tenant by company or project | **Open** | No `role` column or role table in any migration (`db/migrations/` ends at 0049). [server/perm/perm.go](../server/perm/perm.go) defines only `Public` and `Authenticated`: "Finer permissions come with user accounts and roles." [server/principal.go](../server/principal.go) `Principal` carries `UserID`, `Username`, `SessionID`, `Method`, timestamps; no role. `companies` has no owner/member link to `users`. See [RBAC decision](#rbac-decision). |
| 2. Sandbox (`docker-compose.sandbox.yml`) | **Shipped in the base compose** | [sandbox/types.go](../sandbox/types.go) `ModeFromEnv`: unset/empty `ARTEX_SANDBOX` means `required`. [docker-compose.yml](../docker-compose.yml) sets `ARTEX_SANDBOX: ${ARTEX_SANDBOX:-required}` and defines `artex-runner`, `artex-worker`, `artex-egress-proxy`. [docker-compose.sandbox.yml](../docker-compose.sandbox.yml) is a compatibility overlay kept for old `-f` commands; it is no longer required. |
| 2. Scope cannot drift outside `task_scope` | **Shipped, with regression tests** | `approved_by_operator` on `task_scope` ([0023](../db/migrations/0023_task_scope_operator_approval.sql)); [server/sandbox_scope_drift_test.go](../server/sandbox_scope_drift_test.go), [server/sandbox_company_egress_test.go](../server/sandbox_company_egress_test.go). |
| 2. Egress allowlist (`docker-compose.egress.yml`) | **Shipped, opt-in** | [docker-compose.egress.yml](../docker-compose.egress.yml) adds `egress-guard` (host network, `NET_ADMIN`); [egress-guard/README.md](../egress-guard/README.md), [egress-guard/selftest.sh](../egress-guard/selftest.sh). Mode defaults to enforce only when a scope list has entries, otherwise monitor. |
| 2. Landlock worker filesystem policy | **Shipped, on by default** | [landlock/worker_policy.go](../landlock/worker_policy.go) `WorkerPolicy`; applied by `artex-exec-wrap` inside the worker ([cmd/artex-exec-wrap/main.go](../cmd/artex-exec-wrap/main.go)); mode chosen by the runner from `ARTEX_LANDLOCK` ([sandbox/landlock_policy.go](../sandbox/landlock_policy.go) `ParseLandlockMode`: empty means `enforce`). `enforce` degrades with a warning when the kernel cannot enforce; `required` fails closed; `off` disables. [docs/LANDLOCK.md](LANDLOCK.md). |
| 3. Approval policies in `intercept/` and audit via `/api/intercept/history` | **Partial** | Rules and history exist: `intercept_rules`, `intercept_pending` ([db/schema.sql](../db/schema.sql)), `GET /api/intercept/history`, `/history/{id}`, `/history/{id}/execution` ([server/intercept.go](../server/intercept.go)). Human decisions record the approver (session subject) and address in the row's `audit` JSON ([db/intercept_detail.go](../db/intercept_detail.go) `ResolveInterceptBy`); `decided_by` stores only the actor class (`human`, `rule`, `model`, `system`, `turbo`). Opt-in approval for third-party code: [hardening/](../hardening/README.md). The exact action-to-approval-to-evidence provenance graph is still open (design record, row "Exact task/run/tool/action/policy/approval provenance"). |
| 3. Immutable audit trail | **Open** | `intercept_pending` is an ordinary table: rows of a conversation are deleted with it (`conversation_id ... ON DELETE CASCADE`), and restoring a task archive replaces that task's rows ([db/task_archives_restore.go](../db/task_archives_restore.go)). Unpaged `/api/intercept/history` returns at most 200 rows. No append-only or durable coverage ledger exists (#553 stays open). |
| 4. Backup and key rotation | **Shipped as scripts, not automated** | [scripts/backup.sh](../scripts/backup.sh) (dump, optional `data/` archive, `--keep` rotation), [scripts/rotate-secrets.sh](../scripts/rotate-secrets.sh); tests [scripts/test-backup-env.sh](../scripts/test-backup-env.sh), [scripts/test-rotate-secrets.sh](../scripts/test-rotate-secrets.sh); [docs/OPS.md](OPS.md) sections 3-4. No scheduler (cron/timer) is provided by the repository. |
| 4. Alerts in `notify/` | **Partial** | [notify/notify.go](../notify/notify.go) defines only `finding_created` and `finding_status_changed` events. There are no notification events for backup failure, key rotation or audit gaps. |

## RBAC decision

**Document only. No RBAC code or migration in this change.**

Reasons:

- The permission model has exactly two levels, `Public` and `Authenticated`,
  and `requirePerm` ([server/routes.go](../server/routes.go)) checks the
  permission recorded per route. Every route is registered through
  `Server.handle` with one of them.
- `Principal` has no role, and the `users` table has no role column. A role
  gate would need a role lookup per request, a role on the principal, and a
  mapping from roles to permissions that do not exist yet (there is no
  read-only permission to give a `viewer`).
- Adding `admin`/`operator`/`viewer` on top of this would either be
  cosmetic (every authenticated user maps to the same permissions) or require
  redesigning `perm` and `requirePerm`, which is the opposite of an additive
  change.

Proposed schema sketch, **not applied**, for a later design change:

```sql
-- Sketch only. Needs a design decision on permission granularity first.
CREATE TABLE roles (
    name TEXT PRIMARY KEY CHECK (name IN ('admin', 'operator', 'viewer'))
);
CREATE TABLE user_roles (
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT   NOT NULL REFERENCES roles(name),
    company_id BIGINT REFERENCES companies(id) ON DELETE CASCADE, -- NULL = global
    PRIMARY KEY (user_id, role, company_id)
);
```

Before that, `perm` would need finer permissions (for example read vs.
mutate vs. administer), and `requirePerm` would map the principal's roles to
them. Multi-tenant separation by company/project also needs an ownership link
between users and companies, which does not exist today.

## Turning the containment layers on

- **Sandbox:** nothing to add. `docker compose up -d` runs the runner and
  per-task workers; keep `ARTEX_SANDBOX` unset or `required`. `off` is an
  explicit degraded mode and logs a startup warning.
- **Egress allowlist (Linux only):** fill `egress-guard/lists/` scope files,
  then `docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d`.
  Risk from the plan: an allowlist that omits the model endpoint (for example
  a Colab/Cloudflare tunnel host) blocks LLM calls. Add that host to the scope
  list before enforcing.
- **Landlock:** on by default (`ARTEX_LANDLOCK` empty = `enforce`). Set
  `ARTEX_LANDLOCK=required` to refuse commands the kernel cannot confine.
  Needs Linux 5.13+ with `CONFIG_SECURITY_LANDLOCK`; in Docker the kernel is
  the host/WSL2 kernel. Check with
  `grep landlock /sys/kernel/security/lsm` or the ABI printed by the ops check.

## Offline ops self-check

```bash
scripts/ops/self-check.sh                 # no Docker, no PostgreSQL needed
scripts/ops/self-check.sh --with-docker   # also runs egress-guard/selftest.sh
bash scripts/ops/test-ops-self-check.sh   # tests of the check itself
go run ./cmd/artex-ops-check              # print the Landlock worker policy
```

The self-check runs `bash -n` on `backup.sh`, `rotate-secrets.sh` and the
egress-guard scripts, runs their `--help`, checks that unknown options are
rejected, parses the compose files and confirms the sandbox services and the
`required` default in the base compose and `egress-guard` in the egress
overlay, and runs `cmd/artex-ops-check`. That helper prints
`landlock.WorkerPolicy()` (29 rules in this revision) and fails if the policy
is invalid, if `/app`, `/data`, `/keys`, `/root`, `/proc`, `/sys` or
`/mnt/extra` is writable, if `/keys`, `/root` or `/data` is readable, or if
an advertised writable directory is not writable. It prints the policy only;
it does not prove that a worker kernel enforced it.

Exit codes: 0 all passed, 1 at least one failure (listed), 2 usage error.

The live egress-guard self-test needs Docker with `NET_ADMIN`/`NET_RAW`, so it
only runs with `--with-docker`. Backup and rotation themselves are exercised
by the existing `scripts/test-backup-env.sh` and
`scripts/test-rotate-secrets.sh`.

## Audit export and retention

```bash
scripts/ops/export-intercept-audit.sh --output audit-$(date +%F).jsonl
scripts/ops/export-intercept-audit.sh --since 2026-12-01 --task 42
scripts/ops/export-intercept-audit.sh --print-query   # SQL only, for piping into the postgres container
```

The export copies the `intercept_pending` rows behind
`/api/intercept/history` as JSON Lines, including the `audit` payload with
the approver for human decisions, and the rule name. It is read-only: the
session sets `default_transaction_read_only = on` and runs one `SELECT`.
Pending rows are skipped unless `--include-pending` is given. Filter values
are passed as psql variables, not spliced into SQL. The output file is mode
0600 because tool inputs and outputs can contain credentials.

Retention guidance:

- Run the export on a schedule and store the files outside the ARTEX host,
  together with `scripts/backup.sh` dumps. `backup.sh` already captures these
  rows inside the database dump.
- Export before deleting conversations or restoring task archives, because
  those operations remove or replace intercept rows.
- This is a copy for retention, not an immutable ledger. Durable,
  tamper-evident audit and complete coverage intervals remain open (#553).

## What this adds

- `docs/ENTERPRISE_HARDENING.md` (this file)
- `cmd/artex-ops-check/` (Landlock policy dump and invariant check)
- `scripts/ops/self-check.sh`, `scripts/ops/test-ops-self-check.sh`
- `scripts/ops/export-intercept-audit.sh`

No existing file is modified.

## Remaining open items

- RBAC and multi-tenant authorization (see above).
- Durable, immutable audit ledger and exact action/approval/evidence
  provenance (#553).
- Scheduled backup/rotation and notification events for ops failures.
- Whole-task network quotas and cross-path budget enforcement (design record).
