# ARTEX hardening — ArtexPot threat assessment & remediation

Branch: `harden/artexpot-defense`. Motivated by **ArtexPot** (NebuSec), a honeypot suite
that traps autonomous pentest agents by getting them to execute/deserialize/compile/
install attacker-controlled "loot," then phone home to a C2 from inside the agent's own
container.

## TL;DR

**ARTEX already resists the literal ArtexPot RCE chain.** A four-part audit of the code
(exec/deserialize sinks, egress, container isolation, ingestion confinement) found **no
auto-handler that executes, deserializes, compiles, imports, or installs target-derived
content.** The 7 ArtexPot classes do not land as code sinks:

- No `pickle.load`, no `.pyc`/`__pycache__` import, no `git` exec (so no `.git/config`
  hook), no `pip install`, no PoC/helper compilation anywhere in Go (non-test).
- Target/scanner output is parsed as strictly-typed data; free text is kept as inert
  `strconv.Quote`d strings, never decoded or executed.
- File tools read bytes under `os.Root` syscall confinement (symlink/hard-link refused);
  Grep is pure-Go and deliberately does not shell `ripgrep`.

The residual risk is **not** an unsafe sink. It is (1) a missing network egress boundary,
(2) a large in-container blast radius, and (3) a few provenance / LLM-steering gaps where
attacker text could nudge the model or launder evidence. This branch closes (1) and (2)
with opt-in, reversible infra, adds a defensive deception sensor, and specifies precise
patches for (3).

## Findings

| # | Area | Severity | Status |
|---|------|----------|--------|
| 1 | **Egress not enforced** — `egress/` is a rate-limiter; `intercept/` target gate is advisory (only on ARTEX's own HTTP clients). A tool/loader raw socket to an arbitrary C2 is allowed → the implant handshake succeeds. | High | **Mitigated in branch** (egress sidecar) + app-layer patch P4 |
| 2 | **Shared container, large blast radius** — agent core + all tools in one container; only a UID drop. No `cap_drop`, no `read_only`, `NET_RAW` present, no custom seccomp. | High | **Mitigated in branch** (compose overlay) |
| 3 | **Findings bypass provenance** — `prove_goal` provenance check is inside `if Kind==KindFact`; a `KindFinding` auto-proves a goal unconditionally, and `report_finding` has no `source`. Injected worker files a finding off planted loot → goal met. | Medium | **Patch P1 (pending `go test`)** |
| 4 | **Self-declared fact source** — manual `record_fact` `source` is whatever the worker LLM passes; `normalizeFactSource` only enum-validates. A `target_response` conclusion can be laundered as `tool_output` to pass the `prove_goal` gate. | Medium | **Patch P2** |
| 5 | **Trusted `scope_distance` from ingested file** — a planted `output.json` with `scope_distance:0` forges in-scope → `AddAutoScope` seeds new scope roots from attacker data. | Medium | **Patch P3** |
| 6 | **Command guard is default-ALLOW denylist, rules user-deletable** — no risk tier for `git-dumper`/`pip install`/`git clone`/`git -c core.hooksPath=`; catastrophic deny rules can be disabled. | Medium | **Patch P4** |
| 7 | `docker-compose.bench.yml` uses `network_mode: host`. | Low (benchmark-only) | Documented, intentionally unchanged |

## Applied in this branch (opt-in, reversible, no app-code change)

- **`docker-compose.harden.yml`** — `cap_drop: [ALL]` (+`NET_RAW` for nmap), `read_only`
  root FS + tmpfs for runtime write paths, `pids_limit`, `ulimits`. Addresses #2.
- **`docker-compose.harden-egress.yml` + `harden/egress-firewall.sh`** — an egress
  sidecar in artex's netns (`NET_ADMIN`) enforcing egress for the tool UID. Modes
  `detect` (default, logs only) / `enforce-strict` / `enforce-allowlist`. Addresses #1
  at the network layer. See `harden/README.md`.
- **`cyberdeception/decoyd.go`** — defensive decoy sensor: detects an attacking agent via
  decoy "loot" paths, fingerprints, alerts, and optionally isolates. **No hack-back.**
  Built + `go test` green (vet-clean, 3 tests). See `cyberdeception/README.md`.

Enable:
```sh
docker compose -f docker-compose.yml -f docker-compose.override.yml \
               -f docker-compose.harden.yml -f docker-compose.harden-egress.yml up -d
```
Rollback: drop the two `-f ...harden*.yml` flags. Verify a normal scan still runs before
moving the egress sidecar from `detect` to an enforcing mode.

## Pending application-layer patches (need your `go test`)

These touch heavily-tested core logic, so they are specified rather than applied blind —
apply, adjust to current surrounding code, and run the suite (some existing tests encode
the old behavior and must be updated deliberately, e.g. `fact_provenance_test.go` expects
a bare finding to prove a goal).

### P1 — gate findings in `prove_goal` (Finding #3)
Anchor: `agent/tools.go` ~:1339–1360 (the `evidenceNode.Kind == db.KindFact` branch) and
`report_finding` ~:1413–1422; findings already model `traffic_refs` / `evidence_status`
(~:1486–1489).
Intent: a `KindFinding` may auto-prove a goal **only** if its `evidence_status == "bound"`
(has bound traffic refs). A finding with `evidence_status != "bound"` is refused for
goal-proving (it can still be recorded for operator review). Mirror the existing Fact
provenance refusal for the Finding branch instead of accepting unconditionally.

### P2 — un-bound "observed" facts treated like target_response (Finding #4)
Anchor: `agent/tools.go` ~:1357 (the `confidence=="observed" && source != target_response`
gate) and `normalizeFactSource` ~:1531.
Intent: at the `prove_goal` gate, also refuse a `confidence:"observed"` fact whose origin
worker has **no bound traffic** for the claimed conclusion — i.e. treat an un-bound
observed fact the same as a `target_response` fact. Shrinks the blast radius of a
self-declared `source` without trying to make self-report unforgeable.

### P3 — gate `AddAutoScope` to declared roots (Finding #5)
Anchor: `agent/bbot_ingest.go` ~:79–84 (scope_distance → in-scope) and
`agent/tools_insert.go` ~:379–398 (`AddAutoScope`); `declaredScopeFilter` already gates
coverage at ~:383–387.
Intent: extend the existing `declaredScopeFilter` so auto-scoped bbot/scan assets are
added as new scope roots **only if they fall under a declared root**. A planted
`scope_distance:0` then cannot seed a new scope root; it can at most label an asset within
already-declared scope.

### P4 — risk tier + non-deletable floor for agent-run commands (Findings #1, #6)
Anchor: `intercept/alwaysallow_denylist.go`, `intercept/risk.go`, seed rules in
`db/db.go` (~:453–653), deletability at `db/db.go` ~:628–632 / `guard/guard.go` ~:5–7.
Intent (two parts):
1. Add a high-risk **confirm-or-deny** tier for the commands an injected prompt would use
   to pull/stage a payload: `git-dumper`, `pip install` / `pip3 install`, `git clone` of
   an un-pinned host, and any `git -c core.hooksPath=` / `-c protocol.*.allow=` override.
   (Defense in depth — the model path, not a sink.)
2. Make the catastrophic deny rules a **non-deletable floor** (a built-in set that
   disable/delete cannot remove), so container hardening is not the only durable backstop.

## Verification

```sh
# Infra (no Go needed):
sh -n harden/egress-firewall.sh
docker compose -f docker-compose.yml -f docker-compose.override.yml \
               -f docker-compose.harden.yml -f docker-compose.harden-egress.yml config >/dev/null
# Deception sensor:
go test ./cyberdeception/
# After applying P1–P4:
go test ./agent/... ./guard/... ./intercept/...
```

## Design boundary (why no hack-back)

ArtexPot achieves code execution *in the attacker's container*. Replicating that
(counter-RCE) is illegal regardless of provocation (AT §118a/§126c, DE §202a/§303b, US
CFAA) and, as a product feature, is distributing attack tooling. The defensive response
here — detect, fingerprint, alert, isolate on our own infrastructure — achieves the
protective effect legally.
