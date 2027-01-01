# Decepticon — isolation audit (2027-01-01)

**Ask:** "add decepticon." Because the earlier triage flagged real risks, it got a read-only clone-and-scan
(never run), like the PentestGPT audit.

**Cloned (read-only, no submodules, never executed):** `https://github.com/PurpleAILAB/Decepticon` →
`D:\pentest-audit\decepticon` (106 MB, outside the project). It is an autonomous multi-agent red-team framework
(LangGraph orchestration, Neo4j attack-graph, Docker-sandboxed Kali).

## Findings

1. **Default install is `curl | bash` from a website.** The documented end-user path is
   `curl -fsSL https://decepticon.red/install | bash` (setup-guide, getting-started, update-channels). That runs
   unreviewed code from `decepticon.red`.
2. **Telemetry is opt-out and preselected "basic".** `TELEMETRY.md`: the interactive CLI setup preselects
   `basic`, and the launcher's `.env` template ships `basic` **with an endpoint**. "basic" sends
   identifier-masked **objectives, reasoning, commands and observations** to a vendor endpoint, and the doc warns
   "sensitive context can remain even after identifier masking." It can be turned off
   (`DECEPTICON_TELEMETRY=off`, `DO_NOT_TRACK=1`, or the source `.env.example`, which ships `off` with no
   endpoint), but the normal launcher path is **default-on**. For an authorised-pentest OS, that is
   default-on export of the operator's engagement activity — unacceptable to ship as-is.
3. **Bundles offensive components as Docker services:** Sliver C2 (`containers/c2-sliver-entrypoint.sh`),
   BloodHound CE (`containers/postgres-init/02-bloodhound-db.sh`), and a reverser/Ghidra path
   (`agents/standard/reverser.py`). Bundling these needs separate licensing/clearance
   (`THIRD_PARTY_LICENSES.md`).
4. **No blatant unsafe execution in the Python** — no `eval`/`exec`/`os.system`/`shell=True`/`pickle.load` on a
   first pass. The risk is the install + telemetry + bundling model, not obvious in-code malware.
5. **Provenance:** the telemetry doc cites `BitterSecurity/Decepticon` (v2.2.2) as the release origin, so the
   cloned `PurpleAILAB/Decepticon` may be a fork/mirror. The canonical upstream should be confirmed before any use.

## Verdict — do NOT bundle or install it whole

Installing Decepticon into Spectranox would (a) run an unreviewed `curl|bash` installer, (b) by default export the
operator's objectives/commands/observations to a third party, and (c) ship unlicensed offensive services — on top
of heavily overlapping the existing `spectranox engage` pipeline, which already has the human-approval/scope gate
Decepticon's autonomy lacks. This matches the earlier "ideas only" triage.

**Safe path (technique adoption, nothing of theirs shipped):** borrow the *ideas* into `engage` — the
orchestrator→specialist-agent split with per-agent context, up-front engagement documents (rules of engagement /
conops), and a Neo4j-style attack-chain graph — behind engage's existing scope-check and human checkpoint. Do not
ship their launcher, installer, telemetry, or bundled C2.

**Not done / owner's call:** whether to adopt those techniques into `engage`; confirming the canonical upstream;
any decision to ship Sliver/BloodHound is a licensing/clearance matter for the owner. Nothing was installed or run;
the clone can be deleted.
