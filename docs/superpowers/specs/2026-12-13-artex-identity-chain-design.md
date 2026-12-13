# Identity chain: making ARTEX_IDENTITY_* reach the bins

Status: proposal (spec + plan, no code yet).
Scope of this document: the follow-up PR that makes the identity lane real.
Depends on (for the code it describes): #1333 (god-file split), #1378 (sharedbrowser
package), #1382 (opt-in browser User-Agent), #1305 (validators, for the victim-goto
validator PR2b wires later — unrelated to this chain).

## Problem, measured

The fork shipped an identity lane (onda 8 E3): a per-task `ARTEX_IDENTITY_*` env
contract plus an argv rewrite in `artex-exec-wrap`. Neither part reaches a binary in
production, in the fork or upstream:

1. `agent.ExecInSandbox` passes the panel env through `sandbox.FilterPanelEnv`
   (`agent/sandbox.go:193`). `FilterPanelEnv` (`sandbox/validate.go:143`) drops every
   entry failing `IsForbiddenEnvName`, and `IsForbiddenEnvName`
   (`sandbox/validate.go:86`) forbids the whole `ARTEX_*` prefix (CONTRACT.md §3,
   secret/cloud patterns). `ARTEX_IDENTITY_*` dies here, before the container.
2. The Bash tool runs `artex-exec-wrap -- bash -c "<cmd>"`. The wrap inspects its own
   argv (`cmd/artex-exec-wrap/main.go:45-55`), sees `bash` as `argv[0]`, and passes
   through. It never sees the real tool.
3. On the local (no-sandbox) path there is no wrap at all: the vars reach bash and
   nothing reads them.
4. The fork's tests called `BindIdentity` directly, so none of this was ever caught.

Separate finding from the #1382 review: `Browser.Stop()` exists
(`sharedbrowser/browser.go:596`) but nothing in `server` calls it, and
`SetOperator(on bool)` (`sharedbrowser/browser.go:887`) is the operator-handoff hook.
After a task run the Chromium keeps the task's label, so an operator who opens the
Browser panel and navigates to an unrelated host sends the task's engagement label to
a host that has nothing to do with the task.

## Scope

### 1. Env carve-out (allowlist, not prefix)

Let exactly `ARTEX_IDENTITY_USER_AGENT` and `ARTEX_IDENTITY_ORIGINS` through
`FilterPanelEnv`. The repo carries ~40 other `ARTEX_*` env names (ARTEX_BIN,
ARTEX_BIND_ADDR, ARTEX_CONFIG, …) that must keep being dropped from the panel env, so
a prefix carve-out (`ARTEX_IDENTITY_*`) would be looser than needed; an explicit
allowlist keeps CONTRACT.md §3 intact and self-documenting. The allowlist lives next
to `IsForbiddenEnvName` in `sandbox/validate.go` with the reason in a comment.
Rejected alternative: renaming the vars (loses the family name in docs and tests).

### 2. Shims on the worker PATH

The precedent already in the repo: `cmd/artex-nmap` is installed as
`/usr/local/bin/nmap` on the worker (`Dockerfile.worker:63-65`), and
`artex-exec-wrap` itself at `/usr/local/bin/artex-exec-wrap` (`Dockerfile.worker:60`).
One thin Go binary, installed once per tool name on the worker PATH (busybox style,
behaviour keyed by `argv[0]`), reads `ARTEX_IDENTITY_*` and injects the per-tool flags
from the T1 evidence table (`docs/bin-identity-flags.md`): `-H` for
nuclei/httpx/katana/ffuf, `--user-agent` for dalfox, passthrough for sqlmap/subfinder.
`bash -c "nuclei …"` then finds the shim by name and the real tool keeps its own
argv. This is why the wrap cannot be fixed instead: `bash -c` hides the tool from it.

### 3. E2E that the fork never had

A fixture binary that echoes its argv and env, installed under a test tool name, run
through the real sandbox exec path. The test asserts the identity flags arrived. This
is the piece that replaces "tests called BindIdentity directly".

### 4. Port T2 + T3 (UA + origins version)

The server side emits `ARTEX_IDENTITY_USER_AGENT` / `ARTEX_IDENTITY_ORIGINS` per task
(the emitter half of fork commit 8c9ac7ed, restricted to what upstream has:
`ApplyAssessmentUserAgent` is UA-only, no headers). The shim side consumes them (the
consumer half of cb5dee06, rebuilt as shims per item 2). Headers stay out until the
onda 4.1 decision below.

### 5. Chromium lifecycle (the #1382 finding 2)

Recommended: clear the label on operator handoff (`SetOperator(true)` drops the task
label until the agent holder returns) and rely on the existing restart-on-scope-change
behaviour (`TestEnsureRestartsWhenIdentityChanges`, `sharedbrowser/browser_test.go`).
Rejected alternative: `Stop()` at run end — the browser is shared by design, killing
it between tasks would bounce the operator's panel session for no gain. The label
still leaks for opt-in tasks while an operator browses; that stays a declared review
point, same as #1382.

### 6. Onda 4.1: out of this PR

Headers (`AssessmentIdentity.Headers()`, `ApplyTargetIdentity`, WebFetch via Norma
`third_party/normo` + a `ci.yml` seed) are a different dependency and a different
surface: Go-side requests, not the shell lane. Keeping them out keeps this PR about
one thing — the chain that makes the shell lane real. Onda 4.1 gets its own PR.

## Open questions for maintainers

1. Allowlist of exact names vs a `ARTEX_IDENTITY_*` prefix carve-out.
2. Shim layout: one binary installed N times (busybox style) vs N binaries.
3. Lifecycle: handoff-clears-label (recommended) vs `Stop()` at run end.
4. Onda 4.1 placement: own PR after this one (recommended).

## Out of scope

- Headers / `ApplyTargetIdentity` / WebFetch (onda 4.1).
- Victim-goto wiring (PR2b): its validator already ships in #1305.
- Any further server package split: the next candidates are `server/manager.go`
  (2,510 lines) and `server/engine.go` (1,990) — a later wave, gated by the
  `TestPackageLineBudget` guard, not by this chain.