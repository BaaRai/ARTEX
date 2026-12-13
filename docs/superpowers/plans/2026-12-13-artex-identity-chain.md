# Identity chain — plan (TDD steps)

Spec: `docs/superpowers/specs/2026-12-13-artex-identity-chain-design.md`.
Base for the code: the stack head (`9c060a34`, PR #1382) or main after #1333/#1378/#1382
merge, whichever is current when this plan starts.

## T0 — Baseline (measure, no code)

- Record `TestPackageLineBudget` counts for `sandbox`, `cmd/artex-exec-wrap`, `server`,
  `sharedbrowser` before the change (the register rows that move).
- Record the failing E2E shape: run the fixture tool through `ExecInSandbox` and show
  the identity env absent (RED first, item T3).

## T1 — Env allowlist (RED→GREEN)

- `sandbox/validate.go`: add the exact-name allowlist (`ARTEX_IDENTITY_USER_AGENT`,
  `ARTEX_IDENTITY_ORIGINS`) next to `IsForbiddenEnvName`; `FilterPanelEnv` keeps those
  two and keeps dropping the rest of `ARTEX_*`.
- Tests: panel env with the two identity vars + three other `ARTEX_*` vars → the two
  survive, the three drop. Comment cites CONTRACT.md §3.

## T2 — Shims (RED→GREEN)

- New `cmd/artex-identity-shim/`: reads `argv[0]` (the tool name) +
  `ARTEX_IDENTITY_*`, prints/execs the real tool with the per-tool flags from
  `docs/bin-identity-flags.md` (`-H` nuclei/httpx/katana/ffuf, `--user-agent` dalfox,
  passthrough sqlmap/subfinder).
- `Dockerfile.worker`: build it in the `wrap-build` stage and install it once per tool
  name into `/usr/local/bin` (same COPY pattern as `artex-nmap` → `/usr/local/bin/nmap`).
- Tests: per-tool flag injection, unknown tool = passthrough, empty env = passthrough.

## T3 — E2E through the sandbox (the fork's missing piece)

- Fixture binary echoing argv + env, installed under a test tool name.
- Test drives `agent.ExecInSandbox` end to end: identity env set on the task → shim
  output contains the injected flags. RED before T1/T2 exist (T0 captured this).

## T4 — Port the emitter (T2 of the fork, UA + origins only)

- `server/execenv_unix.go`: emit `ARTEX_IDENTITY_USER_AGENT` /
  `ARTEX_IDENTITY_ORIGINS` from the task's `AssessmentIdentity` (UA + origins; no
  headers). Unit tests for the emission incl. the opt-in-free case.

## T5 — Chromium lifecycle (finding 2 of #1382)

- `SetOperator(true)` clears the task label; the agent holder's return restores it.
- Test: run a task with the label, hand off to the operator, assert the label is gone
  from the profile scope; hand back, assert it returns.

## T6 — Docs + register

- `docs/scanner-user-agent.md`: describe the chain (env → shim → bin) and the
  lifecycle rule.
- `docs/ARCHITECTURE.md` register: recount the rows T0 touched (same commit, with the
  reason in the message — the budget guard's own rule).

## Gates (every step)

- `gofmt -w` on the touched files; `go build ./...` + `go vet ./...` for
  GOOS=linux/darwin/windows.
- `go test ./...` locally; server/traffic may exceed the 10-minute local timeout with
  no failing test — CI is the proof there.
- Declaration-diff against the base for T4/T5 (moves only, as in #1333/#1378/#1382).