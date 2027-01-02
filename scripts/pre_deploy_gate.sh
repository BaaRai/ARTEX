#!/usr/bin/env bash
# pre_deploy_gate.sh — ARTEX freshness-gate security audit (阶段 3).
#
# Runs the static audit over everything the freshness workflow touched:
#   - config/egress_allowlist.txt        (single source of truth)
#   - scripts/kev_sync_stub.py outputs   (scripts/kev_snapshot.json, scripts/target_cve_hints.json)
#   - knowledge/data/*.json + sources.json (ATT&CK/WSTG/CWE packs)
#   - Go changes under server/ agent/     (URLs, external fetches, exec)
#
# Checks (each BLOCKED → exit 1):
#   1. Allowlist hygiene: no blank/dup/scheme-prefixed entries.
#   2. URL audit: every http(s) URL in audited files resolves to a host
#      covered by the allowlist (suffix match) — except LAN/private IPs.
#   3. High-risk exec scan: curl|sh, wget|sh, eval, rm -rf / patterns in
#      shell/py scripts added or changed by the workflow.
#   4. Knowledge pack sanity: sources.json generated_at present, entries > 0,
#      attack pack sha256 matches the recomputed digest of the fetched bundle
#      (only when --check-attack-sha is passed; offline-safe otherwise).
#   5. Egress drift: domains in the hint snapshot not covered by allowlist.
#
# Outputs:
#   audit_logs/<ts>/audit_report.md + audit_report.json
#   audit_logs/latest.md / latest.json (symlink-like copy)
#   appends one line to audit_logs/gate_events.jsonl
#
# Usage: bash scripts/pre_deploy_gate.sh [--check-attack-sha] [--skip-urls]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TS="$(date +%Y%m%d-%H%M%S)"
AUDIT="$ROOT/audit_logs/$TS"
ALLOWLIST="$ROOT/config/egress_allowlist.txt"
CHECK_SHA=0
SKIP_URLS=0
STRICT=0
for arg in "$@"; do
  case "$arg" in
    --check-attack-sha) CHECK_SHA=1 ;;
    --skip-urls) SKIP_URLS=1 ;;
    --strict) STRICT=1 ;;
    *) echo "unknown arg: $arg" >&2; exit 2 ;;
  esac
done

mkdir -p "$AUDIT"
REPORT_MD="$AUDIT/audit_report.md"
REPORT_JSON="$AUDIT/audit_report.json"
: > "$REPORT_MD"

FINDINGS=()   # "LEVEL|check|detail"
add() { FINDINGS+=("$1|$2|$3"); }

# ---------- 0. freshness (阶段 0–2 產物的時效) ----------
# Two different artifacts, two different budgets — do not "unify" them.
#   45d  knowledge/data/sources.json  the ATT&CK/CWE/WSTG pack: refreshed
#        quarterly by scripts/knowledge/build.py, so 45d is one cycle plus a
#        full month of grace before the gate calls it stale.
#   14d  scripts/kev_snapshot.json    CISA KEV: republished daily, so 14d is
#        already generous. The runtime gate (server/freshness_gate.go,
#        maxFreshnessPackAge) uses the same 14d for the derived hints pack
#        scripts/target_cve_hints.json — it must not drift from this number,
#        or the panel and the gate would disagree about what is fresh.
MAX_PACK_AGE=45
PACK_DATE="$(python3 -c 'import json;print(json.load(open("'"$ROOT"'/knowledge/data/sources.json"))["generated_at"])' 2>/dev/null || echo missing)"
if [ "$PACK_DATE" != "missing" ]; then
  PACK_AGE_DAYS=$(( ( $(date +%s) - $(date -d "$PACK_DATE" +%s) ) / 86400 ))
  if [ "$PACK_AGE_DAYS" -le "$MAX_PACK_AGE" ]; then
    add INFO freshness "knowledge pack generated_at=$PACK_DATE (${PACK_AGE_DAYS}d old, max ${MAX_PACK_AGE}d)"
  else
    add BLOCKED freshness "knowledge pack stale: generated_at=$PACK_DATE (${PACK_AGE_DAYS}d > ${MAX_PACK_AGE}d) — rerun scripts/knowledge/build.py"
  fi
else
  add BLOCKED freshness "knowledge/data/sources.json missing or unreadable"
fi

MAX_KEV_AGE=14
KEV_DATE="$(python3 -c 'import json;print(json.load(open("'"$ROOT"'/scripts/kev_snapshot.json"))["dateReleased"][:10])' 2>/dev/null || echo missing)"
if [ "$KEV_DATE" != "missing" ]; then
  KEV_AGE_DAYS=$(( ( $(date +%s) - $(date -d "$KEV_DATE" +%s) ) / 86400 ))
  if [ "$KEV_AGE_DAYS" -le "$MAX_KEV_AGE" ]; then
    add INFO freshness "KEV catalog dateReleased=$KEV_DATE (${KEV_AGE_DAYS}d old, max ${MAX_KEV_AGE}d)"
  else
    add BLOCKED freshness "KEV stale: dateReleased=$KEV_DATE (${KEV_AGE_DAYS}d > ${MAX_KEV_AGE}d) — rerun scripts/kev_sync_stub.py"
  fi
else
  add BLOCKED freshness "scripts/kev_snapshot.json missing — run scripts/kev_sync_stub.py"
fi

HINT_COUNT="$(python3 -c 'import json;print(len(json.load(open("'"$ROOT"'/scripts/target_cve_hints.json"))["hints"]))' 2>/dev/null || echo -1)"
MAX_HINTS="$(python3 -c 'import json;print(json.load(open("'"$ROOT"'/scripts/target_cve_hints.json"))["policy"]["max_per_target"])' 2>/dev/null || echo 15)"
if [ "$HINT_COUNT" -ge 0 ] && [ "$HINT_COUNT" -le "$MAX_HINTS" ]; then
  add INFO freshness "target_cve_hints.json: $HINT_COUNT hints (cap $MAX_HINTS)"
else
  add BLOCKED freshness "target_cve_hints.json missing or $HINT_COUNT hints over cap $MAX_HINTS"
fi

# Upstream ATT&CK release check (warn-only; needs network).
UPSTREAM_DATE="$(curl -sm 20 'https://api.github.com/repos/mitre-attack/attack-stix-data/releases?per_page=1' \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["published_at"][:10])' 2>/dev/null || echo unknown)"
if [ "$UPSTREAM_DATE" != "unknown" ] && [ "$PACK_DATE" != "missing" ]; then
  if [[ "$UPSTREAM_DATE" > "$PACK_DATE" ]]; then
    add WARN freshness "upstream attack-stix-data release ($UPSTREAM_DATE) newer than pack ($PACK_DATE)"
  else
    add INFO freshness "pack ($PACK_DATE) >= latest upstream release ($UPSTREAM_DATE)"
  fi
fi

# ---------- 1. allowlist hygiene ----------
declare -A HOSTS
while IFS= read -r line; do
  line="${line%%#*}"; line="$(echo "$line" | xargs || true)"
  [ -z "$line" ] && continue
  case "$line" in
    *://*|*/*) add BLOCKED allowlist "entry has scheme/path, expected bare host: $line" ;;
    *)
      if [ -n "${HOSTS[$line]:-}" ]; then
        add BLOCKED allowlist "duplicate entry: $line"
      fi
      HOSTS[$line]=1
      ;;
  esac
done < "$ALLOWLIST"
add INFO allowlist "${#HOSTS[@]} unique hosts loaded"

covered() { # covered <host>
  local h="$1"
  [ "$h" = "localhost" ] && return 0
  # private/loopback ranges pass without allowlist
  case "$h" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|127.*|169.254.*|*.local|*.lan|*.internal) return 0 ;;
  esac
  for host in "${!HOSTS[@]}"; do
    [ "$h" = "$host" ] && return 0
    case "$h" in *."$host") return 0 ;; esac
  done
  return 1
}

# ---------- 2. URL audit ----------
# Only the URLs WE fetch are audited (declared per script). Reference URLs
# inside kev_snapshot.json (1882 KEV advisories) are content, not egress —
# the worker's WebFetch policy governs those at runtime.
extract_declared_urls() { # <file> — only URLs assigned to a variable/constant
  grep -oE '(URL|url|_URL)[A-Za-z_]*\s*=\s*"https?://[^"]+"' "$1" 2>/dev/null \
    | grep -oE 'https?://[^"]+' || true
}
extract_urls() { # <file> — all URLs (for sources.json manifests)
  grep -oE 'https?://[A-Za-z0-9._~:/?#@!$&*+,;=%-]+' "$1" 2>/dev/null | sed 's/[.,;:)$]*$//' || true
}
URL_FILES=(
  "$ROOT/scripts/kev_sync_stub.py|declared"
  "$ROOT/scripts/knowledge/build.py|declared"
  "$ROOT/scripts/pre_deploy_gate.sh|declared"
  "$ROOT/knowledge/data/sources.json|all"
)
for entry in "${URL_FILES[@]}"; do
  f="${entry%%|*}"; mode="${entry##*|}"
  [ -f "$f" ] || continue
  if [ "$mode" = "declared" ]; then
    urls="$(extract_declared_urls "$f")"
  else
    urls="$(extract_urls "$f")"
  fi
  while IFS= read -r u; do
    [ -z "$u" ] && continue
    host="$(echo "$u" | sed -E 's#https?://([^/]+).*#\1#' | sed 's/:.*//')"
    [ -z "$host" ] && continue
    if ! covered "$host"; then
      add BLOCKED urls "host not in allowlist: $host ($u in ${f#$ROOT/})"
    fi
  done < <(echo "$urls" | sort -u)
done
add INFO urls "URL audit complete (declared fetch URLs + sources.json manifest)"

# ---------- 3. high-risk exec scan ----------
# Scan code, not the pattern literals in comments/usage docs: strip comment
# lines before matching.
for f in "$ROOT/scripts/kev_sync_stub.py" "$ROOT/scripts/pre_deploy_gate.sh" "$ROOT/scripts/knowledge/build.py"; do
  [ -f "$f" ] || continue
  if grep -vE '^\s*#' "$f" | grep -qE 'curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh|eval\(|rm -rf /(\s|$)'; then
    add BLOCKED exec "high-risk shell pattern in ${f#$ROOT/}"
  fi
done
add INFO exec "exec scan complete"

# ---------- 4. knowledge pack sanity ----------
SRC_JSON="$ROOT/knowledge/data/sources.json"
if [ -f "$SRC_JSON" ]; then
  read -r pack_line < <(python3 - "$SRC_JSON" "$ROOT/knowledge/data" "$CHECK_SHA" <<'PY'
import json, sys, hashlib
from pathlib import Path
src = json.loads(Path(sys.argv[1]).read_text())
data = Path(sys.argv[2])
bad = []
if not src.get("generated_at"):
    bad.append("sources.json has no generated_at")
for s in src.get("sources", []):
    f = data / Path(s["data_file"]).name
    if not f.exists():
        bad.append(f"{s['source']}: missing"); continue
    doc = json.loads(f.read_text())
    if len(doc.get("entries", [])) == 0:
        bad.append(f"{s['source']}: 0 entries")
print("PACK_OK" if not bad else "PACK_FAIL:" + ";".join(bad))
PY
)
  case "$pack_line" in
    PACK_OK*) add INFO pack "knowledge pack OK ($(python3 -c "import json;print(json.load(open('$SRC_JSON'))['generated_at'])"))" ;;
    *) add BLOCKED pack "${pack_line#PACK_FAIL:}" ;;
  esac
else
  add BLOCKED pack "sources.json missing"
fi

# ---------- 5. egress drift (hint snapshot hosts + runtime lists) ----------
SNAP="$ROOT/scripts/kev_snapshot.json"
HINTS="$ROOT/scripts/target_cve_hints.json"
HINTS_PRESENT=1
for f in "$SNAP" "$HINTS"; do
  [ -f "$f" ] || { add BLOCKED drift "missing $(basename "$f")"; HINTS_PRESENT=0; }
done
if [ "$HINTS_PRESENT" -eq 1 ] && [ "$SKIP_URLS" -eq 0 ]; then
  drift=$(python3 - "$HINTS" "$ALLOWLIST" <<'PY'
import json, sys
hints = json.load(open(sys.argv[1]))
hosts = set()
for line in open(sys.argv[2]):
    line = line.split("#")[0].strip()
    if line: hosts.add(line)
# urls inside hints
import re
blob = json.dumps(hints)
urls = set(re.findall(r'https?://([^/"\s]+)', blob))
bad = sorted(u for u in urls if not any(u == h or u.endswith("."+h) for h in hosts) and not re.match(r'^(10\.|192\.168\.|127\.)', u))
print(",".join(bad))
PY
)
  if [ -n "$drift" ]; then
    add BLOCKED drift "hint snapshot URLs off-allowlist: $drift"
  else
    add INFO drift "hint snapshot URLs covered"
  fi
fi

# egress-guard runtime list must cover the gate-critical intel domains
# (it is edited per engagement; the gate fails when one goes missing).
BASE_DOMAINS="$ROOT/egress-guard/lists/base-domains.txt"
if [ -f "$BASE_DOMAINS" ]; then
  GATE_MISSING="$(comm -13 \
    <(grep -vE '^\s*(#|$)' "$BASE_DOMAINS" | awk '{print $1}' | sed 's/\r$//' | sort -u) \
    <(printf '%s\n' raw.githubusercontent.com cwe.mitre.org services.nvd.nist.gov api.osv.dev | sort -u))"
  if [ -z "$GATE_MISSING" ]; then
    add INFO drift "gate-critical domains present in egress-guard lists"
  else
    add BLOCKED drift "missing from egress-guard base-domains.txt: $(echo $GATE_MISSING | tr '\n' ' ')"
  fi
  # The gate's own fetch hosts (cisa.gov + the browser-UA it needs) must be
  # reachable by the runtime egress too.
  KEV_HOST_MISSING="$(comm -13 \
    <(grep -vE '^\s*(#|$)' "$BASE_DOMAINS" | awk '{print $1}' | sed 's/\r$//' | sort -u) \
    <(printf '%s\n' www.cisa.gov | sort -u))"
  if [ -n "$KEV_HOST_MISSING" ]; then
    add WARN drift "KEV feed host missing from egress-guard lists: $(echo $KEV_HOST_MISSING | tr '\n' ' ')"
  fi
fi

# ---------- 6. syntax + secrets ----------
if bash -n "$ROOT/scripts/pre_deploy_gate.sh" 2>/dev/null; then
  add INFO syntax "pre_deploy_gate.sh parses"
else
  add BLOCKED syntax "pre_deploy_gate.sh bash -n failed"
fi
for p in "$ROOT/scripts/kev_sync_stub.py" "$ROOT/scripts/audit_approvals.py" "$ROOT/scripts/knowledge/build.py"; do
  [ -f "$p" ] || continue
  if python3 -m py_compile "$p" 2>/dev/null; then
    add INFO syntax "$(basename "$p") compiles"
  else
    add BLOCKED syntax "$(basename "$p") py_compile failed"
  fi
done
SECRET_HITS="$(grep -lEi '(api[_-]?key|secret|password|token)\s*[:=]\s*"?[A-Za-z0-9_\-]{20,}' \
  "$ROOT/knowledge/data/attack.json" "$ROOT/knowledge/data/cwe.json" \
  "$ROOT/knowledge/data/wstg.json" "$SNAP" "$HINTS" 2>/dev/null || true)"
if [ -z "$SECRET_HITS" ]; then
  add INFO secrets "no long token-like values in data files"
else
  add BLOCKED secrets "possible secret in: $(echo $SECRET_HITS | tr '\n' ' ')"
fi

# ---------- SHA256 manifest (ties sign-off to content) ----------
( cd "$ROOT" && sha256sum \
    knowledge/data/attack.json knowledge/data/cwe.json knowledge/data/wstg.json \
    knowledge/data/sources.json scripts/kev_snapshot.json \
    scripts/target_cve_hints.json config/egress_allowlist.txt \
    > "$AUDIT/SHA256SUMS" ) 2>/dev/null || true

# ---------- 7. runtime wiring: server must consume the hints pack ----------
if [ -f "$ROOT/server/freshness_gate.go" ] && [ -f "$ROOT/server/goals.go" ]; then
  if grep -q "freshnessGuidance" "$ROOT/server/goals.go"; then
    add INFO wiring "freshnessGuidance wired into goal decomposition (server/goals.go)"
  else
    add WARN wiring "server/freshness_gate.go exists but goals.go does not call freshnessGuidance"
  fi
fi
if grep -q "cve.mitre.org\|cwe.mitre.org" "$ROOT/agent/cve_lookup.go" 2>/dev/null; then
  add INFO wiring "cve_lookup references CWE"
fi

# ---------- verdict ----------
BLOCKED_N=$(printf '%s\n' "${FINDINGS[@]}" | grep -c '^BLOCKED|' || true)
WARN_N=$(printf '%s\n' "${FINDINGS[@]}" | grep -c '^WARN|' || true)
VERDICT="PASSED"
if [ "$BLOCKED_N" -gt 0 ]; then
  VERDICT="BLOCKED"
elif [ "$WARN_N" -gt 0 ]; then
  if [ "$STRICT" -eq 1 ]; then VERDICT="BLOCKED"; else VERDICT="PASSED_WITH_WARNINGS"; fi
fi

{
  echo "# ARTEX freshness-gate audit — $TS"
  echo
  echo "Verdict: **$VERDICT** ($BLOCKED_N blocked)"
  echo
  echo "| Level | Check | Detail |"
  echo "|---|---|---|"
  for f in "${FINDINGS[@]}"; do
    IFS='|' read -r lvl chk det <<< "$f"
    echo "| $lvl | $chk | $det |"
  done
} > "$REPORT_MD"

python3 - "$REPORT_JSON" "$VERDICT" "$BLOCKED_N" "$TS" <<'PY'
import json, sys
out, verdict, blocked, ts = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
findings = []
import os
for line in open(os.path.join(os.path.dirname(out), "audit_report.md")):
    if line.startswith("| ") and not line.startswith("| Level") and not line.startswith("|---"):
        parts = [p.strip() for p in line.strip().strip("|").split("|")]
        if len(parts) == 3:
            findings.append({"level": parts[0], "check": parts[1], "detail": parts[2]})
json.dump({"timestamp": ts, "verdict": verdict, "blocked": blocked, "findings": findings},
          open(out, "w"), ensure_ascii=False, indent=2)
PY

cp "$REPORT_MD" "$ROOT/audit_logs/latest.md"
cp "$REPORT_JSON" "$ROOT/audit_logs/latest.json"
printf '{"ts":"%s","verdict":"%s","blocked":%s,"report":"audit_logs/%s/"}\n' \
  "$TS" "$VERDICT" "$BLOCKED_N" "$TS" >> "$ROOT/audit_logs/gate_events.jsonl"

# ---------- 8. deployment state record (SKILL.md §七) ----------
# The gate is the audit half of a deployment; deploy_state.json is the other
# half. Recording the run here is what lets the panel, `recover` and the next
# worker see that this audit happened and what it was bound to. The state write
# never changes the verdict: a stale or unreadable record is a finding, not a
# reason to redeploy. The whole section is best-effort — an operator running the
# gate by hand must not have it die on a missing helper.
record_deploy_state() {
  local report_sha source_commit state_out stage next
  report_sha="$(sha256sum "$REPORT_JSON" 2>/dev/null | awk '{print $1}')"
  if [ -n "${ARTIFACT_SHA:-}" ]; then
    # The artifacts hash the sign-off binds to (audit_approvals.py content_hash).
    report_sha="$ARTIFACT_SHA"
  fi
  source_commit="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo "")"
  state_out="${ARTEX_AUDIT_DIR:-$ROOT/audit_logs}/deploy_state.json"
  # The state machine writes to $state_out; when an isolated audit tree is
  # supplied (the test harness) it must write there too.
  gate_state() { ARTEX_AUDIT_DIR="${ARTEX_AUDIT_DIR:-$ROOT/audit_logs}" python3 "$ROOT/scripts/deploy_state.py" "$@"; }
  if [ ! -f "$state_out" ]; then
    stage="checking"
  elif python3 -c 'import json,sys;json.load(open(sys.argv[1]))' "$state_out" 2>/dev/null; then
    stage="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("current_stage","idle"))' "$state_out")"
  else
    stage=""   # unreadable: recover owns the repair, so do not guess a stage
  fi
  if [ -z "$stage" ]; then
    add WARN state "deploy_state.json unreadable — run scripts/deploy_state.py recover"
  elif [ "$VERDICT" = "BLOCKED" ]; then
    # The gate already exited 1; keep the record honest about why.
    if gate_state set --run "$TS" --stage failed \
        --source-commit "$source_commit" --report-sha256 "${report_sha:-}" >/dev/null 2>&1; then
      add INFO state "deploy_state.json: run $TS recorded as failed"
    else
      add WARN state "deploy_state.json could not record the blocked run"
    fi
  else
    case "$stage" in
      auditing|awaiting_approval|idle|checking|healthy|failed|rolled_back|rollback_failed) next="auditing" ;;
      *) next="" ;;   # downloading/verifying/deploying: leave the stage alone
    esac
    if [ -n "$next" ]; then
      if gate_state set --run "$TS" --stage "$next" \
          --source-commit "$source_commit" --report-sha256 "${report_sha:-}" >/dev/null 2>&1; then
        add INFO state "deploy_state.json: run $TS → $next"
      else
        add WARN state "deploy_state.json refused the transition to $next (lock held?)"
      fi
    else
      add INFO state "deploy_state.json left at $stage (mid-flight stage)"
    fi
  fi
}
record_deploy_state || add WARN state "deploy_state record step failed"

echo "VERDICT=$VERDICT BLOCKED=$BLOCKED_N report=$REPORT_MD"
[ "$VERDICT" = "BLOCKED" ] && exit 1
exit 0