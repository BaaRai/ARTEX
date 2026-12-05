# Norma SDK behaviour review (issue 102, scope 4), refreshed for v0.22.0

This replaces the scope-4 table posted on issue #102 when `main` was on `mkilijanek/Norma` v0.10.1. It is a
documentation-only change: nothing in the code, `docker-compose.yml` or the CI scripts changes with it. Two items are
**proposals** for the owner to accept or reject (sections "Proposal A" and "Proposal B"); neither is implemented.

Method: the module source of `github.com/mkilijanek/Norma` v0.22.0 (the version in `go.mod` on `origin/main`) was read
from the Go module cache and compared with ARTEX's call sites. No live-model run was made, so token, latency and memory
under load are still unmeasured (see "Still open"). Test names below were run or located in this tree.

## What changed since the v0.10.1 review

| Area | v0.10.1 review | v0.22.0 as used by ARTEX |
|---|---|---|
| Permission modes | All sessions run `ModeBypass`; the SDK's read/edit guards are not reached. | Unchanged. `permission.Evaluate` still returns `Allowed()` for `ModeBypass` after the two absolute stages (a deny rule, or a tool that hard-denies in its own `CheckPermissions`); ARTEX sets no deny rules and no approval callback (`agent/{worker,planner,chat,mainagent,goals,provider,restricted_chat}.go`). New in the SDK: an input rewritten by a hook or approval is validated and permission-checked again (`harness/tools.go`, `prepare`); with bypass and no callback this adds no refusal. |
| Deferred tools | Deferred call authorized and hooked under its own name; may be reviewed twice. Open decision. | Confirmed and unchanged in v0.22.0; see "Proposal A". `ExecuteExtraTool` is built by `tool.NewExecuteExtraTool`, and `execOne` gives it `tc.Dispatch`; without a dispatcher it fails closed. Pinned by `TestDeferredToolRunsUnderTheSessionModeAndIsHookedByItsOwnName` (`agent/deferred_dispatch_test.go`). |
| Output caps, spill | Complete Bash copy up to 50 MiB; cap overshoot of a few characters (Norma#81). | Norma#81 is fixed (v0.18.0): with `ARTEX_UNTRUSTED_BOUNDARY` on, the head budget is reduced by the framing reserve (`boundaryCap`, `boundaryReserve` in `harness/untrusted.go`, never more than half the cap), so a framed result no longer exceeds `MaxToolOutputChars`. Task output file limit is still 50 MiB (`maxTaskOutputBytes`, `tool/task.go`). |
| File tools | Not covered. | Write, Edit and MultiEdit replace the target atomically (temporary file in the target directory, then rename); ownership, hard links and extended attributes are not preserved (v0.11.1; recorded in the ARTEX changelog entry for v0.17.1, not re-read in the SDK source). Relevant only where the file tools run in the `artex` process (`ARTEX_SANDBOX=off`); under `required` they run through the toolfs helper (`agent/sandbox_tools.go`). |
| Grep and ripgrep | ARTEX sets `NORMA_RIPGREP_NO_INSTALL=1`. | The SDK no longer installs ripgrep by default: `resolveRipgrep` (`tool/ripgrep.go`) calls `npm install -g` only when `NORMA_RIPGREP_INSTALL` is set and `NORMA_RIPGREP_NO_INSTALL` is not. ARTEX's `os.Setenv("NORMA_RIPGREP_NO_INSTALL", "1")` in `agent/sandbox_tools.go` is now redundant but harmless (it also wins if an operator sets `NORMA_RIPGREP_INSTALL`); keep it. |
| Background tasks, Monitor | Per-user task directory `norma-<uid>`; lease and recreate. | Unchanged (`taskBaseName` in `tool/task_unix.go`). With `ARTEX_SANDBOX=required` (the compose default) Bash runs in the worker container, not in the panel process. Not exercised live. |
| MCP stdio | Env names that redirect loading are refused unless listed in `NORMA_MCP_ENV_ALLOW`. | Same list in `mcp/envcheck.go` (`PATH`, `IFS`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`, `NODE_PATH`, `PYTHON*`, `PERL5*`, `RUBY*`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `GCONV_PATH`, `LD_*`, `DYLD_*`). New: `initialize` accepts only protocol `2024-11-05` (v0.19.0); a server that does not declare `tools` lists none; `tools/list` follows `nextCursor` up to 100 pages and 10000 tools and may return the tools read so far with `ErrIncompleteDiscovery` (v0.20.0); `tools/call` arguments must be a JSON object of at most 4 MiB (`maxArgumentBytes`) and are validated against `inputSchema`, results become one text block with markers for non-text content (v0.21.0); a cancelled call or list sends `notifications/cancelled` (v0.22.0). ARTEX starts stdio servers only through `connectStdioMCP` (`server/mcpdiscover.go`, guarded by an architecture test) with the default legacy era; the MCP 2026-07-28 profile (`StdioOptions.Era`) is not switched on. In `required` mode stdio MCP is refused by ARTEX anyway. |
| MCP over HTTP and SSE | Not covered. | These transports use ARTEX's own `mcphttp` package, not the SDK client, so the v0.19.0-v0.22.0 protocol checks above do not apply to them. The tools they return are still wrapped as deferred tools and pass through the SDK harness. |
| WebFetch, WebSearch | SSRF guard inactive because ARTEX installs its dialer. | Unchanged. `attachWebFetchPolicy` (`agent/webfetch_policy.go`) always sets `DialContext` and `CheckRedirect`; the SDK's default guard (loopback, private, link-local, CGNAT, multicast, unspecified) is only built when the host supplies neither a dialer nor a proxy, so in-scope private targets are not blocked by it. `NORMA_WEBFETCH_ALLOW_PRIVATE` is therefore moot for ARTEX. New and not switched on: `NORMA_WEBFETCH_STRICT` / `WebFetchConfig.Strict` (v0.13.0) ignores environment proxy variables and requires a host proxy or dialer; ARTEX does not set it. |
| Environment scrubbing | `NORMA_SCRUB_ENV`, `NORMA_ENV_ALLOW` are SDK-side. | Unchanged. Default is no scrubbing; `NORMA_SCRUB_ENV=secrets` drops secret-looking names and URL-embedded passwords from what Bash tasks and MCP servers inherit. ARTEX's own allow-list in the tool-user chain is stricter and unchanged (`TestChainEnvironmentIsTheAllowListOnly`, `cmd/artex/stages_test.go`). |
| Memory guard | Defaults from the container's cgroup; compose sets none; not measured. | Unchanged. `NORMA_TASK_MEM_CAP` (default 50% of the budget), `NORMA_TASK_MEM_RESERVE` (5% of the budget, at least 256 MiB, at most a quarter), `NORMA_TASK_CGROUP` (`off` disables the kernel tier) are read from the process environment of whoever runs the task (`tool/memguard.go`, `tool/cgroup_linux.go`). Empty values are treated as unset. Tasks run in the `artex` process only with `ARTEX_SANDBOX=off`. Not measured. |
| Resource enforcement | Not covered. | New (v0.14.0): `NORMA_RESOURCE_ENFORCEMENT=required` makes a missing mandatory memory control a refusal instead of best effort, and a local MCP stdio server then fails at connect (`mcp/stdio.go`). Off by default; ARTEX does not set it and `docker-compose.yml` does not forward it. |
| Execution backends | Not covered. | PTY, file-system and stdio execution backends (v0.15.0-v0.17.0) exist in the SDK. ARTEX sets no `Exec` backend on its sessions (its own sandbox runner is separate), so none of them is active. |
| Compaction, NOA, thinking replay | Exercised by replay and agent suites; no live run. | Unchanged status. Not re-measured; `docs/token-benchmark.md` stays NOT RUN. |
| Supply chain | Unsigned tag, module guard. | The guard (`scripts/check-norma-module.sh`) now also requires an annotated tag signed by a key in `norma-tag-signers`, whose commit equals the proxy's origin commit (since v0.17.1). |

### Environment variables the SDK reads, and what ARTEX does with them

`docker-compose.yml` lists the `artex` service's variables explicitly. No `NORMA_*` name appears in it, so any
`NORMA_*` variable an operator sets in `.env` or the shell does **not** reach the panel process. ARTEX itself sets only
`NORMA_RIPGREP_NO_INSTALL`.

| Variable | Read by | Effect when set | Matters for ARTEX when |
|---|---|---|---|
| `NORMA_TASK_MEM_CAP`, `NORMA_TASK_MEM_RESERVE` | task memory guard | per-task cap and host headroom floor (size, percent or `off`) | `ARTEX_SANDBOX=off` |
| `NORMA_TASK_CGROUP` | kernel memory tier | `off` disables it | `ARTEX_SANDBOX=off` |
| `NORMA_SCRUB_ENV`, `NORMA_ENV_ALLOW` | env scrubbing for Bash tasks and MCP servers | drop secret-looking variables except the allow list | `ARTEX_SANDBOX=off`, or a stdio MCP server in the panel |
| `NORMA_MCP_ENV_ALLOW` | MCP stdio env check | permits listed loader-redirecting names | a user-defined stdio server that sets one |
| `NORMA_RESOURCE_ENFORCEMENT` | Bash and MCP stdio | `required` refuses without a memory control | not wanted: it would break local stdio MCP and `off` mode Bash |
| `NORMA_WEBFETCH_STRICT`, `NORMA_WEBFETCH_ALLOW_PRIVATE` | SDK WebFetch | strict network mode, SSRF opt-out | not wanted: ARTEX's dialer already decides, and strict ignores environment proxies |
| `NORMA_RIPGREP_INSTALL`, `NORMA_DISABLE_RIPGREP` | Grep | opt-in npm install, force pure-Go grep | not wanted |

## Proposal A: exempt `ExecuteExtraTool` from the intercept review (recommended, not implemented)

**Current behaviour.** In v0.22.0 `execOne` runs the pre-tool hook for `ExecuteExtraTool` (input
`{"tool_name": ..., "params": ...}`), then the invoker's `Dispatch` calls `prepare` for the target, which runs the
pre-tool hook again under the target's own name. ARTEX's guard (`guard/guard.go`, `applyIntercept`) evaluates rules and the
LLM fallback judge per tool name against the full input. Whether a call is reviewed twice therefore depends on
`intercept_enabled_tools`:

- The default list is `Bash, WebFetch, web_search, shell_open, shell_send, Write, Edit, MultiEdit`
  (`defaultEnabledTools` in `intercept/intercept.go`). It contains neither `ExecuteExtraTool` nor any `mcp__*` name, so
  a default install does not review deferred calls at all: the target name is not enabled, and the invoker is not either.
- The list is operator-editable (`PUT` of `enabled_tools`, `server/intercept.go`). An operator who adds MCP tool names gets
  one review of the target. An operator who adds `ExecuteExtraTool` as well gets a second review of the same action,
  and with the LLM judge enabled a second model call, a second possible "ask" prompt and two log rows.
- An operator who adds only `ExecuteExtraTool` gets rule matching against the wrapper's JSON, not the target's
  arguments, which is a weaker and surprising form of coverage.

**Proposal.** Treat `ExecuteExtraTool` as a transport, not an action: in `guard.preToolUse`, still record the audit
entry, but return without `applyIntercept` when `ev.ToolName == actool.ExecuteExtraToolName`. The target is always
reviewed under its own name because the SDK dispatcher is the only way `ExecuteExtraTool` runs a tool and it fails closed
without one (`tool/deferred.go`: "deferred tools run only through the harness").

**Benefit.** One review per action; no double judge cost or double approval prompt; rules written for the real tool name
cannot be bypassed by or duplicated through the wrapper; the model-facing block message names the real tool.

**Risk.**
- The exemption is sound only while the SDK keeps the "dispatch back through `prepare`" contract. A future SDK version
  that runs the target inside the invoker would let deferred calls skip review entirely. Mitigation: keep
  `TestDeferredToolRunsUnderTheSessionModeAndIsHookedByItsOwnName` (it already asserts pre- and post-hooks fire for the
  target's own name) and make the new test fail if the target's pre-hook is missing.
- Operators who relied on a rule that matches the wrapper (tool name `ExecuteExtraTool`) lose it. This is a behaviour
  change to document; since the default list does not contain the wrapper, only customised installs are affected.
- The target must be in the enabled list to be reviewed at all; the exemption does not change that. Whether MCP tool
  names should be enabled by default is a separate decision and is not proposed here.

**Files that would change** (none changed by this PR):
- `guard/guard.go` (skip `applyIntercept` for the wrapper, keep `record`)
- `guard/guard_test.go` (wrapper not reviewed, target reviewed once; audit still records the wrapper)
- `agent/deferred_dispatch_test.go` (extend the existing test to count intercept evaluations: target once, wrapper zero)
- `CHANGELOG.md` and the intercept section of `docs/` that describes tool scope, if one exists
- optionally the UI hint for the enabled-tools list in `web/src` to say deferred tools are reviewed under their own name

## Proposal B: forward selected `NORMA_*` variables in compose as opt-in (not implemented)

**Current behaviour.** The `artex` service of `docker-compose.yml` has an explicit `environment:` list with no
`NORMA_*` entry, so SDK tuning set in `.env` is silently ignored. With the default `ARTEX_SANDBOX=required` that is
usually right, because Bash runs in the worker container and stdio MCP is refused; the knobs matter for the degraded
`ARTEX_SANDBOX=off` mode and for env scrubbing of any stdio MCP server in the panel process.

**Proposal.** Add pass-through lines with empty defaults, in the same style as the existing optional variables, for a
short allow-list only:

```yaml
      NORMA_TASK_MEM_CAP: ${NORMA_TASK_MEM_CAP:-}
      NORMA_TASK_MEM_RESERVE: ${NORMA_TASK_MEM_RESERVE:-}
      NORMA_TASK_CGROUP: ${NORMA_TASK_CGROUP:-}
      NORMA_SCRUB_ENV: ${NORMA_SCRUB_ENV:-}
      NORMA_ENV_ALLOW: ${NORMA_ENV_ALLOW:-}
      NORMA_MCP_ENV_ALLOW: ${NORMA_MCP_ENV_ALLOW:-}
```

Do **not** forward `NORMA_WEBFETCH_STRICT`, `NORMA_WEBFETCH_ALLOW_PRIVATE`, `NORMA_RESOURCE_ENFORCEMENT`,
`NORMA_RIPGREP_*` or `NORMA_DISABLE_RIPGREP`.

**Benefit.** Operators can tune the memory guard for `off` mode and scrub secrets from children without building a
custom compose file. An empty value is the same as unset for all six variables (memory guard and `NORMA_TASK_CGROUP`
trim and ignore empty; scrub mode and the allow lists treat empty as off), so default behaviour does not change.

**Risk.**
- `NORMA_ENV_ALLOW` and `NORMA_MCP_ENV_ALLOW` are security-relevant: the second re-enables `PATH`, `LD_PRELOAD` and
  similar for MCP servers, i.e. code execution through a server's env map. It needs a warning in `.env.example` and must
  never be set for servers whose env a model can edit.
- `NORMA_SCRUB_ENV=secrets` also strips variables ARTEX's own children might need (for example a proxy URL with
  credentials); ARTEX's explicit tool-user environment chain is unaffected, but the interaction is untested.
- More variables to document and support; the value of the memory knobs is limited to `off` mode, which is already a
  documented degraded mode.
- Forwarding to the `artex` service does not reach the worker container; sandboxed Bash would still use defaults.

**Files that would change:** `docker-compose.yml` (six lines, `artex` service), `.env.example` (commented examples
and the `NORMA_MCP_ENV_ALLOW` warning), `docs/SANDBOX.md` or the compose section of the README (one paragraph),
`CHANGELOG.md`. `docker-compose.desktop.yml` only if the desktop profile should offer the same.

## Still open

- Live comparison against a real model: tokens, latency, and the memory guard under load (not measured; the numbers in
  `docs/token-benchmark.md` stay NOT RUN).
- Background task, Monitor and spill behaviour with `ARTEX_SANDBOX=required` not exercised live.
- SDK tests at the tag run in the fork's CI, not here.
- Signed fork tags on GitHub's "Verified" badge (Norma#40); the ARTEX-side signature check is already in CI.
- Owner decisions: Proposal A and Proposal B above.
