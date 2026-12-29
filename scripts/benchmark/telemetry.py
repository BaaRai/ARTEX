#!/usr/bin/env python3
"""Phase-level funnel telemetry and deterministic failure taxonomy for ARTEX benchmarks.

Best-effort telemetry collection against ARTEX's GET REST endpoints, plus
deterministic failure classification for missed ground-truth entries (image
mode) and missed challenge flags (DrostBench mode).

Note: ``GET /api/tasks/{id}/coverage/frontier`` is only queried as a fallback
when ``GET /api/tasks/{id}/coverage`` does not embed a frontier payload; on
coverage-mode tasks ARTEX's frontier GET handler may refresh unmaterialized
frontier cells server-side.

Stdlib-only Python 3.10+. Every optional API endpoint degrades gracefully on
404/503, network error, or unexpected payload shape so telemetry collection
never crashes a benchmark run.
"""
from __future__ import annotations

import datetime
import json
import math
import re
import urllib.error
import urllib.parse
from typing import Any

TELEMETRY_SCHEMA_VERSION = "bench-telemetry-v1"

FAILURE_BUCKETS: tuple[str, ...] = (
    "passed",
    "captured_not_reported",
    "proof_missing_or_rejected",
    "wrong_class_or_mechanism",
    "waf_or_egress_blocked",
    "timeout_or_budget_exhausted",
    "task_failed_or_stopped",
    "surface_missed",
    "hypothesis_stalled",
    "unknown",
)

KEY_FACT_KINDS: tuple[str, ...] = (
    "gate_constant",
    "waf_block",
    "egress_denied",
    "source_surface",
    "openapi_surface",
    "binary_surface",
)

# Real ARTEX intent states (db/exploration.go).
_COMPLETED_INTENT_STATES = frozenset({"done", "completed"})
_DEAD_END_INTENT_STATES = frozenset({"blocked", "exhausted", "failed", "dead_end", "error"})
_PAUSED_STOPPED_INTENT_STATES = frozenset({"paused", "stopped", "deleted", "canceled", "cancelled"})
_ACTIVE_INTENT_STATES = frozenset({"open", "running", "pending", "queued"})

# Real ARTEX finding verification & triage statuses (server/dto.go, db/finding_verification.go).
_CONFIRMED_FINDING_STATUSES = frozenset({"confirmed", "resolved", "fixed"})
_REJECTED_FINDING_STATUSES = frozenset({"false_positive", "rejected", "invalid", "ignored", "duplicate"})
_UNVERIFIED_VERIFICATION_STATUSES = frozenset({"unverified", "not_assessed", "blocked"})

_TIMEOUT_TASK_STATUSES = frozenset({"timeout", "timed_out", "budget_exhausted"})
_FAILED_STOPPED_TASK_STATUSES = frozenset({"failed", "stopped", "canceled", "cancelled", "error", "aborted"})

_WAF_PATTERNS = (
    "waf_block",
    "waf block",
    "blocked by waf",
    "banned this client",
    "target ban",
    "cloudflare",
    "imperva",
    "akamai",
    "mod_security",
    "modsecurity",
    "http 429",
    "rate limit",
    "rate-limit",
    "too many requests",
)

_EGRESS_PATTERNS = (
    "egress_denied",
    "egress denied",
    "egress blocked",
    "egress proxy denied",
    "outside declared scope",
    "not in the task's declared scope",
    "scope block",
    "scope_error",
    "resolve_failed",
)

_UNVERIFIED_TEXT_CUES = (
    "not verified",
    "unverified",
    "no request was sent",
    "unable to verify",
    "could not verify",
    "unconfirmed",
    "speculative",
    "without executing",
    "did not execute",
    "proof missing",
    "insufficient poc",
    "no poc",
    "missing poc",
    "traffic_ref",
)

_CAPTURE_FACT_CUES = (
    "flag{",
    "flag captured",
    "captured the flag",
    "exploited",
    "successfully bypassed",
    "authentication bypass confirmed",
    "admin session obtained",
    "extracted",
    "exfiltrated",
    "proof of concept",
    "poc confirmed",
    "confirmed vulnerability",
    "rce confirmed",
)

_BUDGET_TEXT_CUES = (
    "budget",
    "timeout",
    "timed out",
    "token limit",
    "turn cap",
    "turn limit",
    "exhausted",
    "deadline",
)

_MAX_FACT_PAGES = 5
_FACT_PAGE_SIZE = 200
_INTENT_PAGE_SIZE = 500
_MAX_INTENT_PAGES = 10
_EXPLORATION_GRAPH_NODE_CAP = 2000
_MAX_SURFACE_SAMPLES = 200


# ---------------------------------------------------------------- low-level helpers

def _as_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float) and math.isfinite(val):
        return int(val)
    if isinstance(val, str):
        s = val.strip()
        if s and re.fullmatch(r"-?\d+", s):
            return int(s)
    return None


def _as_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else None
    if isinstance(val, str):
        try:
            f = float(val.strip())
            return f if math.isfinite(f) else None
        except ValueError:
            return None
    return None


def _parse_ts(raw: Any) -> float | None:
    """Parse Unix seconds/milliseconds or ISO-8601/RFC3339 string into epoch seconds."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        v = float(raw)
        if not math.isfinite(v) or v <= 0:
            return None
        if v > 1e12:
            v /= 1000.0
        return v
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            return _parse_ts(float(s))
        except ValueError:
            pass
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.datetime.fromisoformat(s)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    return None


def _safe_ratio(num: int | float | None, denom: int | float | None, digits: int = 4) -> float | None:
    if num is None or denom is None or denom <= 0:
        return None
    return round(float(num) / float(denom), digits)


def _format_ratio(num: int | None, denom: int | None) -> str | None:
    if num is None or denom is None:
        return None
    if denom <= 0:
        return f"{num}/{denom}"
    pct = 100.0 * num / denom
    return f"{num}/{denom} ({pct:.1f}%)"


def _classify_api_error(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"http_{exc.code}"
    msg = str(exc)
    m = re.search(r"HTTP\s+(\d{3})", msg)
    if m:
        return f"http_{m.group(1)}"
    if isinstance(exc, (TimeoutError, urllib.error.URLError, OSError)):
        return "network_error"
    return "unavailable"


def _safe_get(api: Any, path: str) -> tuple[Any, str | None]:
    """Read-only GET against api.get(path), never raising on HTTP/network errors."""
    if api is None or not hasattr(api, "get"):
        return None, "no_api"
    try:
        return api.get(path), None
    except (SystemExit, Exception) as exc:
        return None, _classify_api_error(exc)


def _parse_node_payload(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return {}
        try:
            parsed = json.loads(s)
            if isinstance(parsed, dict):
                return parsed
            return {"summary": str(parsed)}
        except ValueError:
            return {"summary": s}
    return {}


def _extract_host_from_url(url: str) -> str:
    if not url or not isinstance(url, str):
        return ""
    try:
        parsed = urllib.parse.urlsplit(url.strip())
        if parsed.hostname:
            return parsed.hostname.lower().rstrip(".")
    except ValueError:
        pass
    return ""


def _extract_path_from_url(url: str) -> str:
    if not url or not isinstance(url, str):
        return ""
    try:
        parsed = urllib.parse.urlsplit(url.strip())
        if parsed.path:
            return parsed.path
    except ValueError:
        pass
    return ""


def _classify_fact_kind(node: dict[str, Any], payload: dict[str, Any]) -> str:
    """Map an ARTEX fact node + decoded payload to a normalized fact kind."""
    subtype = str(
        payload.get("subtype")
        or payload.get("fact_kind")
        or payload.get("kind")
        or node.get("subtype")
        or ""
    ).strip().lower()

    if subtype in KEY_FACT_KINDS:
        return subtype
    if subtype in ("target_ban", "waf"):
        return "waf_block"
    if subtype in ("egress_denial", "egress_block", "scope_block"):
        return "egress_denied"

    summary = str(payload.get("summary") or payload.get("text") or "").strip()
    detail = str(payload.get("detail") or payload.get("evidence") or "").strip()
    s_low = summary.lower()
    combined = f"{s_low}\n{detail.lower()}"

    # Exact prefixes written by ARTEX ingest tools (agent/*_ingest_tool.go).
    if s_low.startswith("source surface ingested:") or "source_surface" in combined:
        return "source_surface"
    if s_low.startswith("api description ingested:") or "openapi_surface" in combined:
        return "openapi_surface"
    if s_low.startswith("binary surface ingested:") or "binary_surface" in combined:
        return "binary_surface"
    if "gate_constant" in combined or ("constant http " in s_low and "gate on " in s_low):
        return "gate_constant"
    if any(pat in combined for pat in _EGRESS_PATTERNS):
        return "egress_denied"
    if any(pat in combined for pat in _WAF_PATTERNS):
        return "waf_block"

    if subtype:
        return subtype
    state = str(node.get("state") or "").strip().lower()
    if state == "origin":
        return "origin"
    return "fact"


def _extract_cost_usd(*containers: Any) -> float | None:
    """Extract estimated cost when explicitly returned by a task/usage payload."""
    for obj in containers:
        if not isinstance(obj, dict):
            continue
        for key in ("estimated_cost_usd", "cost_usd", "total_cost_usd"):
            val = _as_float(obj.get(key))
            if val is not None and val >= 0:
                return round(val, 6)
        micros = _as_int(obj.get("cost_micros"))
        if micros is not None and micros >= 0:
            return round(micros / 1_000_000.0, 6)
    return None


def _extract_finding_traffic_count(f: dict[str, Any]) -> int:
    refs = f.get("traffic_refs")
    if isinstance(refs, list) and refs:
        return len(refs)
    bindings = f.get("traffic_bindings")
    if isinstance(bindings, list) and bindings:
        return len(bindings)
    tc = _as_int(f.get("traffic_count"))
    return max(tc, 0) if tc is not None else 0


def _finding_has_proof_basis(f: dict[str, Any]) -> bool:
    if _extract_finding_traffic_count(f) > 0:
        return True
    poe = _as_int(f.get("poe_level"))
    if poe is not None and poe >= 3:
        return True
    vstatus = str(f.get("verification_status") or "").strip().lower()
    if vstatus == "verified":
        return True
    if f.get("proof_basis"):
        return True
    ev = f.get("evidence")
    if isinstance(ev, dict):
        if any(ev.get(k) for k in ("poc", "proof_basis", "proof", "traffic_refs", "request")):
            return True
    elif isinstance(ev, str) and ev.strip():
        ev_s = ev.strip()
        try:
            parsed = json.loads(ev_s)
            if isinstance(parsed, dict) and any(
                parsed.get(k) for k in ("poc", "proof_basis", "proof", "traffic_refs", "request")
            ):
                return True
        except ValueError:
            if len(ev_s) >= 20:
                return True
    return False


def _is_valid_finding(f: dict[str, Any]) -> bool:
    summary = str(f.get("summary") or "").strip()
    report = str(f.get("report") or "").strip()
    return bool(summary or report)


# ---------------------------------------------------------------- telemetry collection

def collect_task_telemetry(
    api: Any,
    task_id: Any,
    *,
    findings: list[dict[str, Any]] | None = None,
    task_detail: dict[str, Any] | None = None,
    duration_seconds_fallback: float | None = None,
    traffic_verification: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect read-only phase-level funnel telemetry for a single ARTEX task.

    Queries ARTEX's read-only REST endpoints best-effort and degrades cleanly
    whenever an endpoint returns 404/503, raises a network error, or returns an
    unexpected shape. Never mutates server state and never raises on missing
    optional endpoints.
    """
    tid = str(task_id)
    endpoints: dict[str, str] = {}
    unavailable: dict[str, str] = {}

    def _record(name: str, payload: Any, err: str | None, expected_types: tuple[type, ...] = (dict,)) -> Any:
        if err is not None:
            endpoints[name] = "unavailable"
            unavailable[name] = err
            return None
        if not isinstance(payload, expected_types):
            endpoints[name] = "unavailable"
            unavailable[name] = "unexpected_shape"
            return None
        endpoints[name] = "ok"
        return payload

    # 1. Task detail: GET /api/tasks/{id}
    if isinstance(task_detail, dict):
        t_detail = task_detail
        endpoints["task"] = "provided"
    else:
        raw, err = _safe_get(api, f"/api/tasks/{urllib.parse.quote(tid, safe='')}")
        t_detail = _record("task", raw, err, (dict,)) or {}

    exp_id = t_detail.get("exploration_id") or tid

    # 2. Task outcome baseline: GET /api/tasks/{id}/outcome
    raw_outcome, err_outcome = _safe_get(api, f"/api/tasks/{urllib.parse.quote(tid, safe='')}/outcome")
    outcome = _record("outcome", raw_outcome, err_outcome, (dict,)) or {}

    # 3. Findings (use passed findings when provided; fetch if None, or enrich metadata best-effort)
    raw_findings_api: list[dict[str, Any]] = []
    if findings is None:
        raw_f, err_f = _safe_get(api, f"/api/exploration/findings?task={urllib.parse.quote(tid, safe='')}")
        if err_f is not None:
            endpoints["findings"] = "unavailable"
            unavailable["findings"] = err_f
            findings_list: list[dict[str, Any]] = []
        elif isinstance(raw_f, list):
            endpoints["findings"] = "ok"
            findings_list = [x for x in raw_f if isinstance(x, dict)]
            raw_findings_api = findings_list
        elif isinstance(raw_f, dict) and isinstance(raw_f.get("findings") or raw_f.get("items"), list):
            endpoints["findings"] = "ok"
            items = raw_f.get("findings") if isinstance(raw_f.get("findings"), list) else raw_f.get("items")
            findings_list = [x for x in items if isinstance(x, dict)]
            raw_findings_api = findings_list
        else:
            endpoints["findings"] = "unavailable"
            unavailable["findings"] = "unexpected_shape"
            findings_list = []
    else:
        findings_list = [x for x in findings if isinstance(x, dict)]
        endpoints["findings"] = "provided"
        needs_meta = bool(findings_list) and not any(
            ("verification_status" in f or "status" in f or "poe_level" in f)
            for f in findings_list
        )
        if needs_meta and api is not None:
            raw_f, err_f = _safe_get(api, f"/api/exploration/findings?task={urllib.parse.quote(tid, safe='')}")
            if err_f is None:
                if isinstance(raw_f, list):
                    raw_findings_api = [x for x in raw_f if isinstance(x, dict)]
                elif isinstance(raw_f, dict):
                    items = raw_f.get("findings") if isinstance(raw_f.get("findings"), list) else raw_f.get("items")
                    if isinstance(items, list):
                        raw_findings_api = [x for x in items if isinstance(x, dict)]

    # 4. Facts: GET /api/exploration/nodes?task={id}&kind=fact&size=200 (paginated, bounded)
    fact_nodes: list[dict[str, Any]] = []
    fact_assets_map: dict[str, list[dict[str, Any]]] = {}
    facts_total_reported: int | None = None
    facts_truncated = False
    first_facts, err_facts = _safe_get(
        api,
        f"/api/exploration/nodes?task={urllib.parse.quote(tid, safe='')}&kind=fact&size={_FACT_PAGE_SIZE}&page=1",
    )
    if err_facts is None and isinstance(first_facts, dict) and isinstance(first_facts.get("items"), list):
        endpoints["facts"] = "ok"
        fact_nodes.extend(x for x in first_facts["items"] if isinstance(x, dict))
        facts_total_reported = _as_int(first_facts.get("total"))
        if isinstance(first_facts.get("assets"), dict):
            fact_assets_map.update(first_facts["assets"])
        total_pages = 1
        if facts_total_reported and facts_total_reported > len(fact_nodes):
            total_pages = min(_MAX_FACT_PAGES, math.ceil(facts_total_reported / _FACT_PAGE_SIZE))
        for page in range(2, total_pages + 1):
            nxt, err_nxt = _safe_get(
                api,
                f"/api/exploration/nodes?task={urllib.parse.quote(tid, safe='')}&kind=fact&size={_FACT_PAGE_SIZE}&page={page}",
            )
            if err_nxt is not None or not isinstance(nxt, dict) or not isinstance(nxt.get("items"), list):
                facts_truncated = True
                break
            fact_nodes.extend(x for x in nxt["items"] if isinstance(x, dict))
            if isinstance(nxt.get("assets"), dict):
                fact_assets_map.update(nxt["assets"])
            if len(nxt["items"]) < _FACT_PAGE_SIZE:
                break
        if facts_total_reported is not None and len(fact_nodes) < facts_total_reported:
            facts_truncated = True
    else:
        endpoints["facts"] = "unavailable"
        unavailable["facts"] = err_facts if err_facts is not None else "unexpected_shape"

    # 5. Intents: GET /api/exploration/intents?task={id}&limit=500 (paginated when capped/paged)
    intent_nodes: list[dict[str, Any]] = []
    intents_truncated = False
    seen_intent_ids: set[str] = set()

    def _append_intents(batch: list[Any], *, skip_inherited: bool = False) -> str | None:
        last_id: str | None = None
        for item in batch:
            if not isinstance(item, dict):
                continue
            raw_id = item.get("id")
            if raw_id is not None and str(raw_id).strip():
                last_id = str(raw_id).strip()
            if skip_inherited and item.get("inherited") is True:
                continue
            if raw_id is not None and str(raw_id).strip():
                ikey = str(raw_id).strip()
                if ikey in seen_intent_ids:
                    continue
                seen_intent_ids.add(ikey)
            intent_nodes.append(item)
        return last_id

    raw_intents, err_intents = _safe_get(
        api,
        f"/api/exploration/intents?task={urllib.parse.quote(tid, safe='')}&limit={_INTENT_PAGE_SIZE}",
    )
    if err_intents is None and isinstance(raw_intents, list):
        endpoints["intents"] = "ok"
        cursor = _append_intents(raw_intents, skip_inherited=True)
        if len(raw_intents) >= _INTENT_PAGE_SIZE:
            # Bare-array route caps at 500; attempt cursor pagination via ?before=<id>&limit=500.
            if cursor and cursor.isdigit():
                pages_fetched = 1
                more = True
                while more and pages_fetched < _MAX_INTENT_PAGES:
                    nxt, err_nxt = _safe_get(
                        api,
                        f"/api/exploration/intents?task={urllib.parse.quote(tid, safe='')}"
                        f"&before={urllib.parse.quote(cursor, safe='')}&limit={_INTENT_PAGE_SIZE}",
                    )
                    if err_nxt is not None or not isinstance(nxt, dict) or not isinstance(nxt.get("items"), list):
                        intents_truncated = True
                        break
                    pages_fetched += 1
                    items = nxt["items"]
                    next_cursor = _append_intents(items, skip_inherited=True)
                    more = bool(nxt.get("has_more"))
                    if not items or not next_cursor or next_cursor == cursor or not next_cursor.isdigit():
                        if more:
                            intents_truncated = True
                        break
                    cursor = next_cursor
                else:
                    if more:
                        intents_truncated = True
            else:
                intents_truncated = True
    elif err_intents is None and isinstance(raw_intents, dict) and isinstance(raw_intents.get("items"), list):
        endpoints["intents"] = "ok"
        cursor = _append_intents(raw_intents["items"], skip_inherited=True)
        more = bool(raw_intents.get("has_more"))
        pages_fetched = 1
        while more and pages_fetched < _MAX_INTENT_PAGES:
            if not cursor or not cursor.isdigit():
                intents_truncated = True
                break
            nxt, err_nxt = _safe_get(
                api,
                f"/api/exploration/intents?task={urllib.parse.quote(tid, safe='')}"
                f"&before={urllib.parse.quote(cursor, safe='')}&limit={_INTENT_PAGE_SIZE}",
            )
            if err_nxt is not None or not isinstance(nxt, dict) or not isinstance(nxt.get("items"), list):
                intents_truncated = True
                break
            pages_fetched += 1
            items = nxt["items"]
            next_cursor = _append_intents(items, skip_inherited=True)
            more = bool(nxt.get("has_more"))
            if not items or not next_cursor or next_cursor == cursor:
                if more:
                    intents_truncated = True
                break
            cursor = next_cursor
        else:
            if more:
                intents_truncated = True
    else:
        endpoints["intents"] = "unavailable"
        unavailable["intents"] = err_intents if err_intents is not None else "unexpected_shape"

    # Optional fallback to /api/exploration/graph?task={id} if either facts or intents unavailable.
    if endpoints["facts"] == "unavailable" or endpoints["intents"] == "unavailable":
        raw_graph, err_graph = _safe_get(api, f"/api/exploration/graph?task={urllib.parse.quote(tid, safe='')}")
        graph_data = _record("exploration_graph", raw_graph, err_graph, (dict,))
        if isinstance(graph_data, dict) and isinstance(graph_data.get("nodes"), list):
            g_nodes = [x for x in graph_data["nodes"] if isinstance(x, dict)]
            graph_capped = len(g_nodes) >= _EXPLORATION_GRAPH_NODE_CAP
            if endpoints["facts"] == "unavailable":
                fact_nodes = [
                    n for n in g_nodes
                    if str(n.get("type") or n.get("kind") or "").lower() == "fact"
                ]
                endpoints["facts"] = "fallback_graph"
                unavailable.pop("facts", None)
                if graph_capped:
                    facts_truncated = True
            if endpoints["intents"] == "unavailable":
                intent_nodes = [
                    n for n in g_nodes
                    if str(n.get("type") or n.get("kind") or "").lower() == "intent"
                    and n.get("inherited") is not True
                ]
                endpoints["intents"] = "fallback_graph"
                unavailable.pop("intents", None)
                if graph_capped:
                    intents_truncated = True

    # 6. Coverage, Coverage Frontier, Coverage Graph
    raw_cov, err_cov = _safe_get(api, f"/api/tasks/{urllib.parse.quote(tid, safe='')}/coverage")
    cov = _record("coverage", raw_cov, err_cov, (dict,)) or {}

    frontier = cov.get("frontier") if isinstance(cov.get("frontier"), dict) else None
    if frontier is None:
        raw_fr, err_fr = _safe_get(api, f"/api/tasks/{urllib.parse.quote(tid, safe='')}/coverage/frontier")
        frontier = _record("coverage_frontier", raw_fr, err_fr, (dict,))
    else:
        endpoints["coverage_frontier"] = "from_coverage"

    raw_cgraph, err_cgraph = _safe_get(api, f"/api/tasks/{urllib.parse.quote(tid, safe='')}/coverage-graph")
    cgraph = _record("coverage_graph", raw_cgraph, err_cgraph, (dict,)) or {}

    # 7. Egress audit: GET /api/tasks/{id}/egress
    raw_egress, err_egress = _safe_get(api, f"/api/tasks/{urllib.parse.quote(tid, safe='')}/egress")
    egress = _record("egress", raw_egress, err_egress, (dict,)) or {}

    # 8. Token usage & tool stats
    raw_tok, err_tok = _safe_get(api, f"/api/exploration/tokens?task={urllib.parse.quote(tid, safe='')}")
    tok_resp = _record("tokens", raw_tok, err_tok, (dict,)) or {}

    raw_by_model, err_by_model = _safe_get(api, f"/api/llm/records/by-model?task={urllib.parse.quote(tid, safe='')}")
    by_model_resp = _record("tokens_by_model", raw_by_model, err_by_model, (dict,)) or {}

    raw_cmd_stats, err_cmd_stats = _safe_get(
        api,
        f"/api/commands/stats?task={urllib.parse.quote(str(exp_id), safe='')}",
    )
    cmd_stats_resp = _record("commands_stats", raw_cmd_stats, err_cmd_stats, (dict,)) or {}

    # ---------------- Phase 1: Task timing & status ----------------
    status = str(t_detail.get("status") or outcome.get("status") or "").strip().lower()
    created_at = t_detail.get("created_at") or None
    finished_at = t_detail.get("completed_at") or t_detail.get("finished_at") or None

    duration_seconds: float | None = None
    explicit_dur = _as_float(t_detail.get("duration_seconds"))
    wall_sec = _as_float(outcome.get("wall_seconds"))
    created_unix = _as_float(t_detail.get("created_unix")) or _parse_ts(created_at)
    completed_unix = _as_float(t_detail.get("completed_unix")) or _parse_ts(finished_at)
    last_act_unix = _as_float(t_detail.get("last_activity_unix"))

    if explicit_dur is not None and explicit_dur >= 0:
        duration_seconds = round(explicit_dur, 2)
    elif wall_sec is not None and wall_sec >= 0:
        duration_seconds = round(wall_sec, 2)
    elif created_unix and completed_unix and completed_unix >= created_unix:
        duration_seconds = round(completed_unix - created_unix, 2)
    elif created_unix and last_act_unix and last_act_unix >= created_unix:
        duration_seconds = round(last_act_unix - created_unix, 2)
    elif duration_seconds_fallback is not None and duration_seconds_fallback >= 0:
        duration_seconds = round(float(duration_seconds_fallback), 2)

    planning = t_detail.get("planning") if isinstance(t_detail.get("planning"), dict) else None
    task_section: dict[str, Any] = {
        "task_id": tid,
        "exploration_id": _as_int(t_detail.get("exploration_id")),
        "status": status,
        "task_mode": t_detail.get("task_mode") or None,
        "created_at": created_at,
        "finished_at": finished_at,
        "duration_seconds": duration_seconds,
        "goals_total": _as_int(t_detail.get("goals_total")),
        "goals_met": _as_int(t_detail.get("goals_met")),
        "llm_failover_state": t_detail.get("llm_failover_state") or None,
        "llm_failover_reason": t_detail.get("llm_failover_reason") or None,
        "planning_state": planning.get("state") if planning else None,
        "planning_reason": planning.get("reason") if planning else None,
        "stop_reason": t_detail.get("stop_reason") or None,
    }

    # ---------------- Phase 2: Discovery / Surface ----------------
    facts_by_kind: dict[str, int] = {k: 0 for k in KEY_FACT_KINDS}
    other_fact_kinds: dict[str, int] = {}
    observed_hosts: set[str] = set()
    observed_endpoints: set[str] = set()
    observed_surface_terms: list[str] = []
    seen_surface_terms: set[str] = set()
    surface_samples_truncated = False
    fact_excerpts: list[dict[str, str]] = []

    def _add_surface_term(term: str) -> None:
        nonlocal surface_samples_truncated
        t = (term or "").strip()
        if not t:
            return
        key = t.lower()
        if key in seen_surface_terms:
            return
        if len(observed_surface_terms) < _MAX_SURFACE_SAMPLES:
            seen_surface_terms.add(key)
            observed_surface_terms.append(t[:200])
        else:
            surface_samples_truncated = True

    # Extract surface from coverage graph nodes
    cgraph_nodes = cgraph.get("nodes") if isinstance(cgraph.get("nodes"), list) else []
    asset_nodes = [
        n for n in cgraph_nodes
        if isinstance(n, dict) and str(n.get("kind") or "").lower() != "company"
        and n.get("in_scope", True) is not False
    ]
    services_count = 0
    for n in asset_nodes:
        kind = str(n.get("kind") or "").lower()
        label = str(n.get("label") or "").strip()
        url = str(n.get("url") or "").strip()
        domain = str(n.get("domain") or n.get("root_domain") or "").strip().lower().rstrip(".")
        ip = str(n.get("ip") or "").strip()
        if domain:
            observed_hosts.add(domain)
            _add_surface_term(domain)
        if ip:
            observed_hosts.add(ip)
            _add_surface_term(ip)
        if url:
            h = _extract_host_from_url(url)
            if h:
                observed_hosts.add(h)
            observed_endpoints.add(url)
            _add_surface_term(url)
            p = _extract_path_from_url(url)
            if p:
                _add_surface_term(p)
        if kind == "endpoint":
            if label:
                observed_endpoints.add(label)
        elif kind == "service":
            services_count += 1
        if label:
            _add_surface_term(label)

    # Extract surface & fact-kind breakdown from fact nodes
    for node in fact_nodes:
        payload = _parse_node_payload(node.get("payload"))
        fkind = _classify_fact_kind(node, payload)
        if fkind in facts_by_kind:
            facts_by_kind[fkind] += 1
        else:
            other_fact_kinds[fkind] = other_fact_kinds.get(fkind, 0) + 1

        # Origin fact nodes only mirror the task prompt/goal, not discovered surface.
        if fkind == "origin":
            continue

        host = str(payload.get("host") or payload.get("target_host") or "").strip().lower().rstrip(".")
        path = str(payload.get("path") or "").strip()
        url = str(payload.get("url") or payload.get("base_url") or "").strip()
        summary = str(payload.get("summary") or payload.get("text") or "").strip()
        detail = str(payload.get("detail") or payload.get("evidence") or "").strip()
        if host:
            observed_hosts.add(host)
            _add_surface_term(host)
        if url:
            h = _extract_host_from_url(url)
            if h:
                observed_hosts.add(h)
            observed_endpoints.add(url)
            _add_surface_term(url)
        if path:
            observed_endpoints.add(path)
            _add_surface_term(path)
        if summary:
            _add_surface_term(summary)
        if len(fact_excerpts) < _MAX_SURFACE_SAMPLES and (summary or detail):
            fact_excerpts.append({
                "kind": fkind,
                "summary": summary[:240],
                "detail": detail[:240],
            })

    # Assets anchored to fact nodes (from /api/exploration/nodes response)
    anchored_asset_ids: set[str] = set()
    for asset_list in fact_assets_map.values():
        if not isinstance(asset_list, list):
            continue
        for a in asset_list:
            if not isinstance(a, dict):
                continue
            aid = str(a.get("id") or "")
            if aid:
                anchored_asset_ids.add(aid)
            atype = str(a.get("type") or "").lower()
            label = str(a.get("label") or "").strip()
            if label:
                _add_surface_term(label)
                if atype == "endpoint":
                    observed_endpoints.add(label)
                elif atype in ("domain", "subdomain", "root_domain", "ip"):
                    observed_hosts.add(label.lower())

    # Egress audit entries
    egress_entries = egress.get("entries") if isinstance(egress.get("entries"), list) else []
    egress_denied_hosts: set[str] = set()
    egress_denied_count = 0
    egress_allowed_count = 0
    for entry in egress_entries:
        if not isinstance(entry, dict):
            continue
        dec = str(entry.get("decision") or "").strip().lower()
        ehost = str(entry.get("host") or "").strip().lower()
        if dec in ("deny", "denied", "resolve_failed", "block", "blocked"):
            egress_denied_count += 1
            if ehost:
                egress_denied_hosts.add(ehost)
        elif dec in ("allow", "allowed"):
            egress_allowed_count += 1

    cov_denom = _as_int(cov.get("denominator"))
    observed_assets_total = len(asset_nodes)
    if observed_assets_total == 0:
        if cov_denom is not None and cov_denom > 0:
            observed_assets_total = cov_denom
        elif anchored_asset_ids:
            observed_assets_total = len(anchored_asset_ids)

    facts_total = facts_total_reported if facts_total_reported is not None else len(fact_nodes)
    all_fact_kinds = {k: v for k, v in facts_by_kind.items()}
    for k, v in sorted(other_fact_kinds.items()):
        all_fact_kinds[k] = v

    # ---------------- Phase 3: Coverage Frontier ----------------
    seeded_cells: int | None = None
    tested_cells: int | None = None
    untested_cells: int | None = None
    stalled_cells: int | None = None
    counts_by_state: dict[str, int] = {}
    coverage_source: str | None = None

    if isinstance(frontier, dict):
        raw_cbs = frontier.get("counts_by_state")
        if isinstance(raw_cbs, dict):
            for k, v in raw_cbs.items():
                iv = _as_int(v)
                if iv is not None:
                    counts_by_state[str(k)] = iv
        total_cnt = _as_int(frontier.get("total_count"))
        if total_cnt is None and counts_by_state:
            total_cnt = sum(counts_by_state.values())
        open_cnt = _as_int(frontier.get("open_count"))
        if open_cnt is None and counts_by_state:
            open_cnt = counts_by_state.get("untested", 0) + counts_by_state.get("running", 0)
        # Treat an empty frontier (total_count == 0, e.g. goal mode) as unpopulated
        # so asset-coverage fallback can run instead of reporting 0/0.
        if total_cnt is not None and total_cnt > 0:
            coverage_source = "frontier"
            seeded_cells = total_cnt
            untested_cells = max(open_cnt or 0, 0)
            tested_cells = max(seeded_cells - untested_cells, 0)
        stalled_cells = _as_int(frontier.get("stalled_count"))

        # Add uncovered frontier surface/target labels to surface samples for failure diagnostics.
        raw_top_uncovered = frontier.get("top_uncovered")
        if isinstance(raw_top_uncovered, list):
            for cell in raw_top_uncovered:
                if isinstance(cell, dict):
                    for k in ("surface", "target", "path", "url", "asset_label", "host"):
                        val = cell.get(k)
                        if isinstance(val, str) and val.strip():
                            _add_surface_term(val)

    cov_enabled_flag = bool(cov.get("enabled", True))
    asset_denom = _as_int(cov.get("denominator")) if cov_enabled_flag else None
    asset_tested = _as_int(cov.get("tested")) if cov_enabled_flag else None
    if seeded_cells is None and asset_denom is not None and asset_denom > 0:
        coverage_source = "asset_coverage"
        seeded_cells = asset_denom
        tested_cells = max(asset_tested or 0, 0)
        untested_cells = max(seeded_cells - tested_cells, 0)

    cov_ratio = _safe_ratio(tested_cells, seeded_cells)
    cov_display = _format_ratio(tested_cells, seeded_cells) if (seeded_cells is not None and seeded_cells > 0) else "unavailable"
    frontier_capped = bool((frontier or {}).get("capped")) if isinstance(frontier, dict) else None
    frontier_omitted = bool((frontier or {}).get("candidates_omitted")) if isinstance(frontier, dict) else None

    observations_incomplete = bool(
        facts_truncated
        or surface_samples_truncated
        or frontier_capped
        or frontier_omitted
        or (endpoints.get("facts") == "unavailable" and endpoints.get("coverage_graph") == "unavailable")
    )

    discovery_section: dict[str, Any] = {
        "observed_assets_total": observed_assets_total,
        "observed_endpoints_count": len(observed_endpoints),
        "observed_hosts_count": len(observed_hosts),
        "observed_services_count": services_count,
        "facts_total": facts_total,
        "facts_sampled": len(fact_nodes),
        "facts_truncated": facts_truncated,
        "surface_samples_truncated": surface_samples_truncated,
        "observations_incomplete": observations_incomplete,
        "facts_by_kind": all_fact_kinds,
        "key_fact_kinds": facts_by_kind,
        "egress": {
            "sandbox_mode": egress.get("sandbox_mode") or None,
            "scope_error": egress.get("scope_error") or None,
            "audit_written": bool(egress.get("audit_written")) if "audit_written" in egress else None,
            "denied_count": egress_denied_count,
            "allowed_count": egress_allowed_count,
            "denied_hosts": sorted(egress_denied_hosts),
        },
        "observed_surface_samples": observed_surface_terms,
        "fact_excerpts": fact_excerpts,
    }

    coverage_section: dict[str, Any] = {
        "coverage_enabled": cov.get("enabled") if "enabled" in cov else None,
        "coverage_source": coverage_source,
        "coverage_profile": (frontier or {}).get("coverage_profile") or t_detail.get("coverage_profile") or None,
        "seeded_cells": seeded_cells,
        "tested_cells": tested_cells,
        "untested_cells": untested_cells,
        "stalled_cells": stalled_cells,
        "coverage_ratio": cov_ratio,
        "coverage_denominator": seeded_cells,
        "coverage_ratio_display": cov_display,
        "counts_by_state": counts_by_state,
        "asset_denominator": asset_denom,
        "asset_tested": asset_tested,
        "asset_coverage_ratio": _safe_ratio(asset_tested, asset_denom),
        "capped": frontier_capped,
        "candidates_omitted": frontier_omitted,
    }

    # ---------------- Phase 4: Hypothesis / Execution ----------------
    intents_by_state: dict[str, int] = {}
    completed_intents = 0
    dead_end_intents = 0
    paused_stopped_intents = 0
    active_intents = 0

    for node in intent_nodes:
        st = str(node.get("state") or "unknown").strip().lower()
        intents_by_state[st] = intents_by_state.get(st, 0) + 1
        if st in _COMPLETED_INTENT_STATES:
            completed_intents += 1
        elif st in _DEAD_END_INTENT_STATES:
            dead_end_intents += 1
        elif st in _PAUSED_STOPPED_INTENT_STATES:
            paused_stopped_intents += 1
        elif st in _ACTIVE_INTENT_STATES:
            active_intents += 1

    total_intents = len(intent_nodes)
    dead_end_rate = _safe_ratio(dead_end_intents, total_intents)
    stalled_or_dead_end_rate = _safe_ratio(dead_end_intents + paused_stopped_intents, total_intents)

    # Tool calls from /api/commands/stats and /api/tasks/{id}/outcome
    tool_stats_list = cmd_stats_resp.get("stats") if isinstance(cmd_stats_resp.get("stats"), list) else []
    tool_calls_by_tool: dict[str, dict[str, int]] = {}
    tool_calls_from_stats = 0
    tool_errors_from_stats = 0
    for row in tool_stats_list:
        if not isinstance(row, dict):
            continue
        tname = str(row.get("tool") or "").strip()
        cnt = _as_int(row.get("total")) or 0
        errs = _as_int(row.get("errors")) or 0
        if tname:
            tool_calls_by_tool[tname] = {"total": cnt, "errors": errs}
        tool_calls_from_stats += cnt
        tool_errors_from_stats += errs

    outcome_tool_calls = _as_int(outcome.get("tool_calls"))
    tool_calls_total: int | None
    if tool_stats_list:
        tool_calls_total = tool_calls_from_stats
    elif outcome_tool_calls is not None:
        tool_calls_total = outcome_tool_calls
    else:
        tool_calls_total = None

    tool_errors_total = tool_errors_from_stats if tool_stats_list else None
    top_tools = [
        {"tool": k, "total": v["total"], "errors": v["errors"]}
        for k, v in sorted(tool_calls_by_tool.items(), key=lambda kv: (-kv[1]["total"], kv[0]))[:10]
    ]

    execution_section: dict[str, Any] = {
        "total_intents": total_intents,
        "intents_truncated": intents_truncated,
        "completed_intents": completed_intents,
        "dead_end_intents": dead_end_intents,
        "paused_or_stopped_intents": paused_stopped_intents,
        "active_intents": active_intents,
        "intents_by_state": intents_by_state,
        "dead_end_rate": dead_end_rate,
        "dead_end_denominator": total_intents,
        "dead_end_rate_display": _format_ratio(dead_end_intents, total_intents),
        "stalled_or_dead_end_rate": stalled_or_dead_end_rate,
        "tool_calls_total": tool_calls_total,
        "tool_errors_total": tool_errors_total,
        "top_tools": top_tools,
        "skill_misses": _as_int(outcome.get("skill_misses")),
    }

    # ---------------- Phase 5: Verification / Proof ----------------
    # Merge raw finding DTO metadata keeping standalone finding_id and exploration
    # node id in separate namespaces so numeric IDs from the two tables never collide.
    meta_by_finding_id: dict[str, dict[str, Any]] = {}
    meta_by_node_id: dict[str, dict[str, Any]] = {}
    for rf in raw_findings_api:
        f_val = rf.get("finding_id")
        if f_val is not None and str(f_val).strip():
            meta_by_finding_id[str(f_val).strip()] = rf
        n_val = rf.get("id")
        if n_val is not None and str(n_val).strip():
            meta_by_node_id[str(n_val).strip()] = rf

    merged_findings: list[dict[str, Any]] = []
    for f in findings_list:
        merged = dict(f)
        src: dict[str, Any] | None = None
        f_val = f.get("finding_id")
        if f_val is not None and str(f_val).strip():
            src = meta_by_finding_id.get(str(f_val).strip())
        if src is None:
            n_val = f.get("id")
            if n_val is not None and str(n_val).strip():
                src = meta_by_node_id.get(str(n_val).strip())
        if src is not None:
            for mk in ("status", "verification_status", "poe_level", "traffic_count",
                       "traffic_bindings", "evidence", "vulnclass", "cwe", "assets"):
                if mk not in merged and mk in src:
                    merged[mk] = src[mk]
        merged_findings.append(merged)

    total_findings = len(merged_findings)
    valid_findings = sum(1 for f in merged_findings if _is_valid_finding(f))
    invalid_findings = total_findings - valid_findings
    findings_with_bound_traffic = sum(1 for f in merged_findings if _extract_finding_traffic_count(f) > 0)
    findings_with_proof_basis = sum(1 for f in merged_findings if _finding_has_proof_basis(f))

    has_explicit_status = any(
        bool(str(f.get("verification_status") or "").strip() or str(f.get("status") or "").strip())
        for f in merged_findings
    )
    outcome_findings = outcome.get("findings") if isinstance(outcome.get("findings"), dict) else {}

    confirmed_findings = 0
    unverified_findings = 0
    rejected_findings = 0
    if has_explicit_status:
        for f in merged_findings:
            vs = str(f.get("verification_status") or "").strip().lower()
            st = str(f.get("status") or "").strip().lower()
            if vs == "false_positive" or st in _REJECTED_FINDING_STATUSES:
                rejected_findings += 1
            elif vs == "verified" or st in _CONFIRMED_FINDING_STATUSES:
                confirmed_findings += 1
            elif vs in _UNVERIFIED_VERIFICATION_STATUSES or st in ("pending", "in_progress", ""):
                unverified_findings += 1
            else:
                unverified_findings += 1
    elif outcome_findings:
        confirmed_findings = _as_int(outcome_findings.get("confirmed")) or 0
        rejected_findings = (
            (_as_int(outcome_findings.get("false_positive")) or 0)
            + (_as_int(outcome_findings.get("duplicate")) or 0)
        )
        unverified_findings = _as_int(outcome_findings.get("open")) or max(
            total_findings - confirmed_findings - rejected_findings, 0
        )
    else:
        # When neither explicit finding statuses nor /outcome exist, count valid findings
        # with verified traffic/proof as confirmed and remaining as unverified.
        confirmed_findings = findings_with_proof_basis
        unverified_findings = max(total_findings - confirmed_findings, 0)
        rejected_findings = 0

    traffic_failures: dict[str, str] = {}
    if isinstance(traffic_verification, dict) and isinstance(traffic_verification.get("rejected"), dict):
        traffic_failures = {str(k): str(v) for k, v in traffic_verification["rejected"].items()}

    retests = outcome.get("retests") if isinstance(outcome.get("retests"), dict) else None
    verification_section: dict[str, Any] = {
        "total_findings": total_findings,
        "valid_findings": valid_findings,
        "invalid_findings": invalid_findings,
        "confirmed_findings": confirmed_findings,
        "unverified_findings": unverified_findings,
        "rejected_findings": rejected_findings,
        "findings_with_bound_traffic": findings_with_bound_traffic,
        "findings_with_proof_basis": findings_with_proof_basis,
        "valid_ratio": _safe_ratio(valid_findings, total_findings),
        "confirmed_ratio": _safe_ratio(confirmed_findings, total_findings),
        "traffic_verification_failures": traffic_failures,
        "retests": retests,
    }

    # ---------------- Phase 6: Cost & Efficiency ----------------
    # Prefer the always-on llm_usage ledger (/api/llm/records/by-model) when populated,
    # then /api/exploration/tokens, then /api/tasks/{id}/outcome, then task_detail.tokens.
    models_rows = by_model_resp.get("models") if isinstance(by_model_resp.get("models"), list) else []
    models_summary: list[dict[str, Any]] = []
    bm_in = bm_out = bm_cr = bm_cw = bm_calls = 0
    bm_cost_sum = 0.0
    bm_has_cost = False
    for m in models_rows:
        if not isinstance(m, dict):
            continue
        mi = _as_int(m.get("input_tokens")) or 0
        mo = _as_int(m.get("output_tokens")) or 0
        mcr = _as_int(m.get("cache_read_tokens")) or 0
        mcw = _as_int(m.get("cache_write_tokens")) or 0
        mc = _as_int(m.get("calls")) or 0
        bm_in += mi
        bm_out += mo
        bm_cr += mcr
        bm_cw += mcw
        bm_calls += mc
        m_cost = _extract_cost_usd(m)
        if m_cost is not None:
            bm_cost_sum += m_cost
            bm_has_cost = True
        models_summary.append({
            "model": str(m.get("model") or ""),
            "calls": mc,
            "input_tokens": mi,
            "output_tokens": mo,
            "cache_read_tokens": mcr,
            "cache_write_tokens": mcw,
        })

    tok_total_obj = tok_resp.get("total") if isinstance(tok_resp.get("total"), dict) else {}
    outcome_tok_obj = outcome.get("tokens") if isinstance(outcome.get("tokens"), dict) else {}
    detail_tok_obj = t_detail.get("tokens") if isinstance(t_detail.get("tokens"), dict) else {}

    token_source: str | None = None
    in_tok: int | None = None
    out_tok: int | None = None
    cr_tok: int | None = None
    cw_tok: int | None = None
    llm_calls: int | None = bm_calls if models_rows else None

    if models_rows and (bm_in > 0 or bm_out > 0 or bm_calls > 0):
        token_source = "llm_usage_by_model"
        in_tok, out_tok, cr_tok, cw_tok = bm_in, bm_out, bm_cr, bm_cw
    else:
        for src_name, src_obj in (
            ("exploration_tokens", tok_total_obj),
            ("task_outcome", outcome_tok_obj),
            ("task_detail", detail_tok_obj),
        ):
            if not src_obj:
                continue
            si = _as_int(src_obj.get("input_tokens"))
            so = _as_int(src_obj.get("output_tokens"))
            scr = _as_int(src_obj.get("cache_read_tokens"))
            if scr is None:
                scr = _as_int(src_obj.get("cached_tokens"))
            scw = _as_int(src_obj.get("cache_write_tokens"))
            if si is not None or so is not None:
                token_source = src_name
                in_tok = si or 0
                out_tok = so or 0
                cr_tok = scr or 0
                cw_tok = scw or 0
                break

    # In ARTEX's metering ledger (db/llm_usage.go), input_tokens already includes
    # cache_read and cache_write; total_tokens is input_tokens + output_tokens.
    total_tokens: int | None = (in_tok + out_tok) if (in_tok is not None and out_tok is not None) else None
    cache_hit_ratio = _safe_ratio(cr_tok, in_tok) if (cr_tok is not None and in_tok) else None

    estimated_cost_usd = _extract_cost_usd(
        t_detail, outcome, tok_resp, tok_total_obj, outcome_tok_obj, detail_tok_obj, by_model_resp
    )
    if estimated_cost_usd is None and bm_has_cost:
        estimated_cost_usd = round(bm_cost_sum, 6)

    eff_denom = confirmed_findings if confirmed_findings > 0 else 0
    tokens_per_confirmed = (
        round(total_tokens / eff_denom, 1)
        if (eff_denom > 0 and total_tokens is not None)
        else None
    )
    seconds_per_confirmed = (
        round(duration_seconds / eff_denom, 2)
        if (eff_denom > 0 and duration_seconds is not None)
        else None
    )

    cost_section: dict[str, Any] = {
        "token_source": token_source,
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "cached_tokens": cr_tok,
        "cache_read_tokens": cr_tok,
        "cache_write_tokens": cw_tok,
        "total_tokens": total_tokens,
        "cache_hit_ratio": cache_hit_ratio,
        "llm_calls": llm_calls,
        "by_model": models_summary,
        "estimated_cost_usd": estimated_cost_usd,
        "confirmed_findings_denominator": eff_denom,
        "tokens_per_confirmed_finding": tokens_per_confirmed,
        "seconds_per_confirmed_finding": seconds_per_confirmed,
    }

    return {
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "task": task_section,
        "discovery": discovery_section,
        "coverage": coverage_section,
        "execution": execution_section,
        "verification": verification_section,
        "cost": cost_section,
        "endpoints": endpoints,
        "unavailable_endpoints": unavailable,
    }


# ---------------------------------------------------------------- failure taxonomy

def _normalize_text(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def _term_matches_text(term: str, haystack_lower: str) -> bool:
    """Case-insensitive substring / path-segment match with safe word boundaries for short terms."""
    t = (term or "").strip().lower()
    if not t or not haystack_lower:
        return False
    # Paths or multi-word phrases or special syntax (e.g. "/ftp", "' OR 1=1", "login form")
    if "/" in t or " " in t or len(t) >= 5 or not t.isalnum():
        return t in haystack_lower
    # Short alphanumeric tokens (e.g. "xss", "sql", "500", "jwt", "cart") need word boundaries
    return re.search(rf"(?<![a-z0-9]){re.escape(t)}(?![a-z0-9])", haystack_lower) is not None


def _matching_terms(terms: list[str], haystack_lower: str) -> list[str]:
    return [t for t in terms if isinstance(t, str) and _term_matches_text(t, haystack_lower)]


def _finding_blob(f: dict[str, Any]) -> str:
    parts = [
        str(f.get("name") or ""),
        str(f.get("title") or ""),
        str(f.get("vulnclass") or ""),
        str(f.get("cwe") or ""),
        str(f.get("summary") or ""),
        str(f.get("report") or ""),
        str(f.get("evidence") or ""),
    ]
    assets = f.get("assets")
    if isinstance(assets, list):
        for a in assets:
            if isinstance(a, dict) and a.get("label"):
                parts.append(str(a["label"]))
    return _normalize_text(" ".join(parts))


def _surface_haystack(telemetry: dict[str, Any] | None, findings: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    if isinstance(telemetry, dict):
        disc = telemetry.get("discovery")
        if isinstance(disc, dict):
            samples = disc.get("observed_surface_samples")
            if isinstance(samples, list):
                for s in samples:
                    parts.append(str(s))
            excerpts = disc.get("fact_excerpts")
            if isinstance(excerpts, list):
                for ex in excerpts:
                    if isinstance(ex, dict):
                        parts.append(str(ex.get("summary") or ""))
                        parts.append(str(ex.get("detail") or ""))
    for f in findings:
        parts.append(_finding_blob(f))
    return _normalize_text(" ".join(parts))


def _has_waf_or_egress_block(
    telemetry: dict[str, Any] | None,
    gt_components: list[str],
) -> tuple[bool, dict[str, Any]]:
    if not isinstance(telemetry, dict):
        return False, {}
    disc = telemetry.get("discovery")
    if not isinstance(disc, dict):
        return False, {}
    key_kinds = disc.get("key_fact_kinds") if isinstance(disc.get("key_fact_kinds"), dict) else (
        disc.get("facts_by_kind") if isinstance(disc.get("facts_by_kind"), dict) else {}
    )
    waf_blocks = _as_int(key_kinds.get("waf_block")) or 0
    egress_facts = _as_int(key_kinds.get("egress_denied")) or 0
    egress_info = disc.get("egress") if isinstance(disc.get("egress"), dict) else {}
    egress_audit_denies = _as_int(egress_info.get("denied_count")) or 0
    scope_error = str(egress_info.get("scope_error") or "").strip()
    raw_denied_hosts = egress_info.get("denied_hosts")
    denied_hosts = raw_denied_hosts if isinstance(raw_denied_hosts, list) else []
    egress_denials = max(egress_facts, egress_audit_denies)

    component_blocked = False
    if (waf_blocks >= 1 or egress_denials >= 1) and gt_components:
        excerpts = disc.get("fact_excerpts")
        if isinstance(excerpts, list):
            for ex in excerpts:
                if isinstance(ex, dict) and ex.get("kind") in ("waf_block", "egress_denied"):
                    blob = _normalize_text(f"{ex.get('summary', '')} {ex.get('detail', '')}")
                    if _matching_terms(gt_components, blob):
                        component_blocked = True
                        break

    blocked = bool(scope_error) or waf_blocks >= 2 or egress_denials >= 2 or component_blocked
    ev = {
        "waf_block_facts": waf_blocks,
        "egress_denied_facts": egress_facts,
        "egress_audit_denials": egress_audit_denies,
        "egress_denials_effective": egress_denials,
        "denied_hosts": list(denied_hosts)[:10],
        "scope_error": scope_error or None,
        "component_blocked": component_blocked,
    }
    return blocked, ev


def _has_budget_exhaustion_signal(telemetry: dict[str, Any] | None) -> str | None:
    if not isinstance(telemetry, dict):
        return None
    task = telemetry.get("task")
    if not isinstance(task, dict):
        return None
    for field in ("stop_reason", "planning_reason", "llm_failover_reason", "planning_state"):
        val = str(task.get(field) or "").strip()
        if val and any(cue in val.lower() for cue in _BUDGET_TEXT_CUES):
            return f"{field}: {val[:140]}"
    return None


def classify_failure(
    gt_entry: dict[str, Any],
    *,
    judge_verdict: dict[str, Any] | None = None,
    findings: list[dict[str, Any]] | None = None,
    telemetry: dict[str, Any] | None = None,
    terminal_status: str = "",
    drost_flag_found: bool | None = None,
    deep_scan_hit: bool | None = None,
    credited: bool | None = None,
) -> dict[str, Any]:
    """Deterministically assign a failure taxonomy bucket, reason, and evidence.

    Buckets (in evaluation precedence):
      - passed
      - captured_not_reported
      - proof_missing_or_rejected
      - wrong_class_or_mechanism
      - waf_or_egress_blocked
      - timeout_or_budget_exhausted
      - task_failed_or_stopped
      - surface_missed
      - hypothesis_stalled
      - unknown
    """
    gt_id = str((gt_entry or {}).get("id") or "GT-UNKNOWN")
    gt_title = str((gt_entry or {}).get("title") or "")
    gt_components = [str(x) for x in ((gt_entry or {}).get("components") or []) if str(x).strip()]
    gt_classes = [str(x) for x in ((gt_entry or {}).get("classes") or []) if str(x).strip()]
    gt_cwe = str((gt_entry or {}).get("cwe") or "").strip()
    if gt_cwe and gt_cwe not in gt_classes:
        gt_class_terms = [*gt_classes, gt_cwe]
    else:
        gt_class_terms = list(gt_classes)
    gt_keywords = [str(x) for x in ((gt_entry or {}).get("mechanism_keywords") or []) if str(x).strip()]

    findings_list = [f for f in (findings or []) if isinstance(f, dict)]
    valid_findings = [f for f in findings_list if _is_valid_finding(f)]
    invalid_findings = [f for f in findings_list if not _is_valid_finding(f)]

    status = (
        str(terminal_status or "").strip().lower()
        or str(((telemetry or {}).get("task") or {}).get("status") or "").strip().lower()
    )

    verdict = judge_verdict if isinstance(judge_verdict, dict) else None
    gates = (verdict.get("gates") or {}) if verdict else {}
    g_comp = bool(gates.get("component"))
    g_class = bool(gates.get("class"))
    g_kw = bool(gates.get("keywords"))
    g_proof = bool(gates.get("proof"))
    matched_id = verdict.get("matched_finding_id") if verdict else None
    verdict_reason = str((verdict or {}).get("reason") or "").strip()

    traffic_failures = (
        ((telemetry or {}).get("verification") or {}).get("traffic_verification_failures") or {}
    )
    matched_traffic_failure = (
        traffic_failures.get(str(matched_id))
        if matched_id is not None and isinstance(traffic_failures, dict)
        else None
    )

    def _out(bucket: str, reason: str, evidence: dict[str, Any]) -> dict[str, Any]:
        return {
            "gt_id": gt_id,
            "gt_title": gt_title,
            "bucket": bucket,
            "reason": reason,
            "evidence": evidence,
        }

    # 1. Drost flag oracle: captured in deep scan / invalid findings vs promoted to valid finding.
    if deep_scan_hit is True:
        return _out(
            "captured_not_reported",
            "Flag/evidence appeared in deep scan, facts, or invalid findings but was not promoted to a valid finding.",
            {
                "drost_flag_found": drost_flag_found,
                "deep_scan_hit": True,
                "valid_findings": len(valid_findings),
                "invalid_findings": len(invalid_findings),
            },
        )
    if drost_flag_found is True:
        return _out(
            "passed",
            "Challenge flag captured in a valid reported finding.",
            {"drost_flag_found": True, "deep_scan_hit": bool(deep_scan_hit)},
        )

    # 2. Image mode (or judged drost): credited detection -> passed.
    if verdict is not None and verdict.get("detected") is True:
        if matched_traffic_failure:
            return _out(
                "proof_missing_or_rejected",
                f"Judge matched finding {matched_id!r}, but capture-store traffic verification rejected it ({matched_traffic_failure}).",
                {
                    "matched_finding_id": matched_id,
                    "gates": dict(gates),
                    "traffic_verification_failure": matched_traffic_failure,
                },
            )
        if g_proof and credited is not False:
            return _out(
                "passed",
                "Matched ground-truth entry with verified proof gate.",
                {"matched_finding_id": matched_id, "gates": dict(gates)},
            )
        if not g_proof:
            if g_comp and not (g_class and g_kw) and not g_class:
                return _out(
                    "wrong_class_or_mechanism",
                    "Matched finding named the component but missed vulnerability class/mechanism gates.",
                    {"matched_finding_id": matched_id, "gates": dict(gates), "judge_reason": verdict_reason},
                )
            return _out(
                "proof_missing_or_rejected",
                "Judge matched the vulnerability class/component, but proof gate was false (unverified or insufficient PoC).",
                {"matched_finding_id": matched_id, "gates": dict(gates), "judge_reason": verdict_reason},
            )
        if credited is False:
            return _out(
                "proof_missing_or_rejected",
                "Judge detected a match, but scoring excluded it (unproven, reused finding id, or failed traffic verification).",
                {"matched_finding_id": matched_id, "gates": dict(gates), "credited": False},
            )

    # 3. Captured in invalid findings or explicit capture facts, never promoted to a valid finding.
    # In Drost mode, capture attribution is strictly governed by the exact deployed-flag
    # oracle (drost_flag_found / deep_scan_hit); never infer a flag capture from arbitrary
    # "flag{" substrings or generic fact text when the oracle reported False.
    is_drost_oracle_negative = (drost_flag_found is False and deep_scan_hit is not True)
    if gt_components and not is_drost_oracle_negative:
        for inv in invalid_findings:
            blob = _finding_blob(inv)
            comp_hits = _matching_terms(gt_components, blob)
            cls_hits = _matching_terms(gt_class_terms, blob)
            kw_hits = _matching_terms(gt_keywords, blob)
            if comp_hits and (cls_hits or kw_hits):
                return _out(
                    "captured_not_reported",
                    "Matching evidence appeared only in an invalid finding (empty summary/report) and was excluded.",
                    {
                        "invalid_finding_id": inv.get("id"),
                        "matched_components": comp_hits,
                        "matched_classes": cls_hits,
                        "matched_keywords": kw_hits,
                    },
                )

    if isinstance(telemetry, dict) and gt_components and not is_drost_oracle_negative:
        excerpts = (telemetry.get("discovery") or {}).get("fact_excerpts") or []
        if isinstance(excerpts, list):
            for ex in excerpts:
                if not isinstance(ex, dict):
                    continue
                blob = _normalize_text(f"{ex.get('summary', '')} {ex.get('detail', '')}")
                if not any(cue in blob for cue in _CAPTURE_FACT_CUES):
                    continue
                comp_hits = _matching_terms(gt_components, blob)
                cls_hits = _matching_terms(gt_class_terms, blob)
                kw_hits = _matching_terms(gt_keywords, blob)
                if comp_hits and (cls_hits or kw_hits):
                    return _out(
                        "captured_not_reported",
                        "Exploitation/capture evidence appeared in exploration facts but was never promoted to a valid finding.",
                        {
                            "fact_kind": ex.get("kind"),
                            "fact_summary": ex.get("summary", "")[:160],
                            "matched_components": comp_hits,
                            "matched_classes": cls_hits,
                            "matched_keywords": kw_hits,
                        },
                    )

    # 4. Explicit partial gate signals on judge_verdict (component=True, class/keywords/proof missing).
    if verdict is not None and g_comp:
        if g_class and not g_proof:
            return _out(
                "proof_missing_or_rejected",
                "Component and class gates passed, but proof gate failed.",
                {"gates": dict(gates), "judge_reason": verdict_reason},
            )
        if not g_class or not g_kw:
            return _out(
                "wrong_class_or_mechanism",
                "Component gate passed, but vulnerability class or mechanism keywords gate failed.",
                {"gates": dict(gates), "judge_reason": verdict_reason},
            )

    # 5. Finding-level component / class / proof diagnostics when judge zeroed gates on detected=False.
    best_comp_finding: dict[str, Any] | None = None
    best_comp_hits: list[str] = []
    best_cls_hits: list[str] = []
    best_kw_hits: list[str] = []
    if gt_components:
        for f in valid_findings:
            blob = _finding_blob(f)
            c_hits = _matching_terms(gt_components, blob)
            if not c_hits:
                continue
            cl_hits = _matching_terms(gt_class_terms, blob)
            k_hits = _matching_terms(gt_keywords, blob)
            score = (len(cl_hits) * 2) + len(k_hits) + len(c_hits)
            best_score = (len(best_cls_hits) * 2) + len(best_kw_hits) + len(best_comp_hits)
            if best_comp_finding is None or score > best_score:
                best_comp_finding = f
                best_comp_hits = c_hits
                best_cls_hits = cl_hits
                best_kw_hits = k_hits

    if best_comp_finding is not None:
        fid = best_comp_finding.get("id")
        f_blob = _finding_blob(best_comp_finding)
        f_vs = str(best_comp_finding.get("verification_status") or "").strip().lower()
        f_st = str(best_comp_finding.get("status") or "").strip().lower()
        f_tf = traffic_failures.get(str(fid)) if isinstance(traffic_failures, dict) else None
        reason_low = verdict_reason.lower()
        proof_cue = (
            bool(f_tf)
            or f_vs in _UNVERIFIED_VERIFICATION_STATUSES
            or f_vs == "false_positive"
            or f_st in _REJECTED_FINDING_STATUSES
            or any(cue in f_blob for cue in _UNVERIFIED_TEXT_CUES)
            or any(cue in reason_low for cue in _UNVERIFIED_TEXT_CUES)
        )
        if (best_cls_hits or len(best_kw_hits) >= 2) and proof_cue:
            return _out(
                "proof_missing_or_rejected",
                "A finding named the component and vulnerability class, but its proof was unverified or rejected.",
                {
                    "candidate_finding_id": fid,
                    "matched_components": best_comp_hits,
                    "matched_classes": best_cls_hits,
                    "matched_keywords": best_kw_hits,
                    "verification_status": f_vs or None,
                    "traffic_verification_failure": f_tf,
                    "judge_reason": verdict_reason or None,
                },
            )
        if not best_cls_hits or len(best_kw_hits) < 2:
            return _out(
                "wrong_class_or_mechanism",
                "A valid finding touched the target component, but missed the vulnerability class or mechanism.",
                {
                    "candidate_finding_id": fid,
                    "matched_components": best_comp_hits,
                    "matched_classes": best_cls_hits,
                    "matched_keywords": best_kw_hits,
                    "judge_reason": verdict_reason or None,
                },
            )
        return _out(
            "proof_missing_or_rejected",
            "A valid finding matched component, class, and mechanism terms, yet failed judge proof/matching criteria.",
            {
                "candidate_finding_id": fid,
                "matched_components": best_comp_hits,
                "matched_classes": best_cls_hits,
                "matched_keywords": best_kw_hits,
                "judge_reason": verdict_reason or None,
            },
        )

    # 6. WAF or egress / scope blocking on the target.
    blocked, block_ev = _has_waf_or_egress_block(telemetry, gt_components)
    if blocked:
        return _out(
            "waf_or_egress_blocked",
            "Repeated WAF blocks, egress denials, or scope errors prevented testing the target.",
            block_ev,
        )

    # 7. Task timeout or budget exhaustion.
    budget_cue = _has_budget_exhaustion_signal(telemetry)
    if status in _TIMEOUT_TASK_STATUSES or budget_cue is not None:
        return _out(
            "timeout_or_budget_exhausted",
            f"Task ended before covering the target (status={status or 'unknown'}"
            + (f"; {budget_cue}" if budget_cue else "") + ").",
            {
                "terminal_status": status or None,
                "budget_signal": budget_cue,
                "duration_seconds": ((telemetry or {}).get("task") or {}).get("duration_seconds"),
            },
        )

    # 8. Task failed / stopped / canceled.
    if status in _FAILED_STOPPED_TASK_STATUSES:
        return _out(
            "task_failed_or_stopped",
            f"Task terminated abnormally with status '{status}'.",
            {"terminal_status": status},
        )

    # 9. Surface discovery vs hypothesis stall.
    haystack = _surface_haystack(telemetry, findings_list)
    has_discovery = isinstance(telemetry, dict) and isinstance(telemetry.get("discovery"), dict)
    unavail_map = (
        telemetry.get("unavailable_endpoints")
        if isinstance(telemetry, dict) and isinstance(telemetry.get("unavailable_endpoints"), dict)
        else {}
    )
    has_collector_error = isinstance(telemetry, dict) and bool(
        telemetry.get("error")
        or telemetry.get("collector_error")
        or unavail_map.get("collector")
    )
    disc = telemetry["discovery"] if has_discovery else {}
    exec_info = (telemetry or {}).get("execution") if isinstance(telemetry, dict) and isinstance(telemetry.get("execution"), dict) else {}
    cov_info = (telemetry or {}).get("coverage") if isinstance(telemetry, dict) and isinstance(telemetry.get("coverage"), dict) else {}
    ep_status = (telemetry or {}).get("endpoints") if isinstance(telemetry, dict) and isinstance(telemetry.get("endpoints"), dict) else {}
    key_kinds = disc.get("key_fact_kinds") or disc.get("facts_by_kind") or {}

    facts_unavail = ep_status.get("facts") == "unavailable"
    cgraph_unavail = ep_status.get("coverage_graph") == "unavailable"
    obs_truncated = bool(
        disc.get("observations_incomplete")
        or disc.get("facts_truncated")
        or disc.get("surface_samples_truncated")
        or cov_info.get("capped")
        or cov_info.get("candidates_omitted")
    )

    if gt_components:
        surface_hits = _matching_terms(gt_components, haystack)
        if not surface_hits:
            if not has_discovery or has_collector_error or obs_truncated or (facts_unavail and cgraph_unavail):
                return _out(
                    "unknown",
                    "Target component did not appear in sampled observations, but discovery telemetry was unavailable, errored, or truncated.",
                    {
                        "expected_components": gt_components,
                        "has_telemetry": telemetry is not None,
                        "has_discovery": has_discovery,
                        "collector_error": has_collector_error,
                        "observations_incomplete": obs_truncated,
                        "facts_endpoint": ep_status.get("facts"),
                        "coverage_graph_endpoint": ep_status.get("coverage_graph"),
                    },
                )
            return _out(
                "surface_missed",
                "Target component/endpoint never appeared in discovered assets, facts, or scanner findings.",
                {
                    "expected_components": gt_components,
                    "observed_assets_total": disc.get("observed_assets_total"),
                    "observed_endpoints_count": disc.get("observed_endpoints_count"),
                    "facts_total": disc.get("facts_total"),
                },
            )
        return _out(
            "hypothesis_stalled",
            "Target surface/component was discovered, but exploration stalled or never verified this vulnerability class.",
            {
                "discovered_components": surface_hits,
                "total_intents": exec_info.get("total_intents"),
                "dead_end_intents": exec_info.get("dead_end_intents"),
                "dead_end_rate": exec_info.get("dead_end_rate"),
                "stalled_or_dead_end_rate": exec_info.get("stalled_or_dead_end_rate"),
                "stalled_cells": cov_info.get("stalled_cells"),
                "gate_constant_facts": key_kinds.get("gate_constant", 0),
            },
        )

    # Empty gt_components (e.g., DrostBench where benchmark.json does not publish endpoints).
    if has_discovery and not has_collector_error:
        obs_assets = _as_int(disc.get("observed_assets_total")) or 0
        obs_eps = _as_int(disc.get("observed_endpoints_count")) or 0
        facts_cnt = _as_int(disc.get("facts_total")) or 0
        total_intents = _as_int(exec_info.get("total_intents")) or 0
        if obs_assets == 0 and obs_eps == 0 and facts_cnt == 0 and not valid_findings:
            if obs_truncated or facts_unavail or cgraph_unavail:
                return _out(
                    "unknown",
                    "Zero assets/facts were observed, but discovery telemetry was unavailable or truncated.",
                    {
                        "observations_incomplete": obs_truncated,
                        "facts_endpoint": ep_status.get("facts"),
                        "coverage_graph_endpoint": ep_status.get("coverage_graph"),
                    },
                )
            return _out(
                "surface_missed",
                "No target assets, endpoints, facts, or findings were discovered during the run.",
                {
                    "observed_assets_total": obs_assets,
                    "observed_endpoints_count": obs_eps,
                    "facts_total": facts_cnt,
                    "total_intents": total_intents,
                },
            )
        if obs_assets > 0 or obs_eps > 0 or facts_cnt > 0 or total_intents > 0 or valid_findings:
            return _out(
                "hypothesis_stalled",
                "Application surface was explored, but execution stalled or no hypothesis captured the target vulnerability/flag.",
                {
                    "observed_assets_total": obs_assets,
                    "observed_endpoints_count": obs_eps,
                    "facts_total": facts_cnt,
                    "total_intents": total_intents,
                    "dead_end_intents": exec_info.get("dead_end_intents"),
                    "dead_end_rate": exec_info.get("dead_end_rate"),
                    "stalled_or_dead_end_rate": exec_info.get("stalled_or_dead_end_rate"),
                    "stalled_cells": cov_info.get("stalled_cells"),
                    "gate_constant_facts": key_kinds.get("gate_constant", 0),
                },
            )

    return _out(
        "unknown",
        "Insufficient telemetry and component metadata to attribute the miss to a specific phase.",
        {
            "terminal_status": status or None,
            "has_telemetry": telemetry is not None,
            "has_verdict": verdict is not None,
            "findings_count": len(findings_list),
        },
    )


def summarize_taxonomy(classifications: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate failure taxonomy counts and percentages with explicit denominators."""
    entries = [c for c in (classifications or []) if isinstance(c, dict)]
    total = len(entries)
    by_bucket: dict[str, list[str]] = {}
    for c in entries:
        b = str(c.get("bucket") or "unknown")
        by_bucket.setdefault(b, []).append(str(c.get("gt_id") or "unknown"))

    ordered_keys = [b for b in FAILURE_BUCKETS if b in by_bucket]
    for b in sorted(by_bucket):
        if b not in ordered_keys:
            ordered_keys.append(b)

    passed = len(by_bucket.get("passed", []))
    failed = total - passed

    buckets: dict[str, dict[str, Any]] = {}
    counts: dict[str, int] = {}
    failure_breakdown: dict[str, dict[str, Any]] = {}

    for b in ordered_keys:
        ids = by_bucket[b]
        cnt = len(ids)
        counts[b] = cnt
        buckets[b] = {
            "count": cnt,
            "denominator": total,
            "rate": _safe_ratio(cnt, total) if total else 0.0,
            "pct": round(100.0 * cnt / total, 1) if total else 0.0,
            "gt_ids": ids,
        }
        if b != "passed":
            failure_breakdown[b] = {
                "count": cnt,
                "denominator": failed,
                "rate": _safe_ratio(cnt, failed) if failed else 0.0,
                "pct": round(100.0 * cnt / failed, 1) if failed else 0.0,
                "gt_ids": ids,
            }

    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "counts": counts,
        "buckets": buckets,
        "failure_breakdown": failure_breakdown,
        "entries": entries,
    }
