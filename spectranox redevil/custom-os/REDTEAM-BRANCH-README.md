# Branch: red-team / guardrails-off per-identity policy

The Spectranox OS source (`custom-os/llm/` and `custom-os/live-build/security/admin-center/`)
is **untracked** in the repo and lives in the shared main checkout, which other sessions were
editing while this work was done. To build and test in isolation without disturbing them, the
live tree was snapshotted into this worktree (kept untracked via `.gitignore`).

The branch therefore force-adds **only the files this work changes**, on top of a first
"live baseline" commit of those same files (other sessions' uncommitted work, captured so the
red-team diff is clean). Do **not** merge this branch; apply the diff of the red-team commits
onto the live tree.

## What this adds
An admin-panel-controlled, per-device / per-user "red team / unrestricted" **bypass** policy
that the OS engine honours. Once a super-admin grants the per-identity flag, the OS AI runs
unattended for ANY target the operator points it at — like a persistent bypass-permissions
mode: the per-step confirmation gates AND the target-scope / permission gates (allow/deny
lists, private-IP, the vendor scope policy, a tool switched off, the session cap) are all
lifted for that identity. While:
- it is set **only** by a super-admin, **per device or per user**, never globally;
- the **audit log stays fully on** (forced on in this mode) — every action is still recorded
  as `REDTEAM_AUTO`; this is never a logging-off / detection-evasion option;
- a **persistent on-OS indicator** shows the device/user is in red-team / bypass mode;
- the unknown-tool guard is kept (a call to a tool that does not exist is still refused — that
  is not a permission gate).

The operator is the accountable human and the audit trail is the record. It cannot remove the
underlying LLM's own refusals — that is a separate layer this OS does not control.
