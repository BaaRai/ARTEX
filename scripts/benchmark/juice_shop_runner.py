#!/usr/bin/env python3
"""Run an ARTEX task against OWASP Juice Shop and score truth-delta evidence.

The runner deploys (or reuses) a deliberately vulnerable Juice Shop instance,
creates one ARTEX task, captures the public challenge state before the task and
at completion or the forced-settlement boundary, collects best-effort telemetry,
and writes a truth-delta result compatible with ``compare_runs.py``.

Only false-to-true challenge transitions count. Missing or malformed truth,
pre-solved-only selections, regressions, failed tasks, and unconfirmed stops
produce invalid evidence with null scores rather than zero scores.

Provider configuration belongs to ARTEX itself (standard environment variables
or existing LLM profiles); this script only uses the ARTEX HTTP API.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

import juice_shop_truth as truth
import run_bench
import telemetry as bench_telemetry

CORPUS = truth.CORPUS
DEFAULT_JUICE_SHOP_IMAGE = (
    "bkimminich/juice-shop:v20.5.0"
    "@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09"
)
TERMINAL_TASK_STATUSES = {
    "done", "completed", "timeout", "failed", "stopped", "canceled",
    "cancelled", "archived", "error", "aborted",
}
STOP_CONFIRMED_TASK_STATUSES = {"paused", "done", "completed"}
TERMINAL_FAILURE_TASK_STATUSES = TERMINAL_TASK_STATUSES - {"done", "completed"}
ALLOWED_TASK_STATUSES = TERMINAL_TASK_STATUSES | {"created", "queued", "running", "paused"}
API_ERRORS = (Exception, SystemExit)
MAX_TRUTH_BYTES = 2 * 1024 * 1024
MAX_API_BYTES = 20 * 1024 * 1024


class RunnerError(RuntimeError):
    """A user-facing runner failure (never includes credentials or response bodies)."""


class TruthSnapshotError(RuntimeError):
    """The public Juice Shop challenge state could not be read safely."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
        if (old.scheme, old.hostname, old.port) != (new.scheme, new.hostname, new.port):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_API_OPENER = urllib.request.build_opener(_NoRedirectHandler())
_TRUTH_OPENER = urllib.request.build_opener(_SameOriginRedirectHandler())


def _display_url(url: str) -> str:
    """Return only scheme, host and explicit port for logs/artifacts."""
    try:
        parts = urllib.parse.urlsplit(url.strip())
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = host + (f":{parts.port}" if parts.port is not None else "")
        return urllib.parse.urlunsplit((parts.scheme or "http", netloc, "", "", ""))
    except ValueError:
        return "<invalid-url>"


def _short_error(exc: BaseException) -> str:
    if isinstance(exc, SystemExit):
        return "ARTEX API rejected the request"
    if isinstance(exc, (RunnerError, TruthSnapshotError)):
        text = " ".join(str(exc).split())
        return (text or type(exc).__name__)[:220]
    return type(exc).__name__


def _entity_id_ok(value) -> bool:
    if type(value) is int:
        number = value
    elif isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value):
        number = int(value)
    else:
        return False
    return 0 < number <= sys.maxsize


class RunnerApi(run_bench.Api):
    """ARTEX client that never follows redirects (so bearer tokens cannot leak)."""

    def __init__(self, base: str, token: str, *, opener=None):
        super().__init__(base, token)
        self._opener = _API_OPENER if opener is None else opener

    def req(self, method: str, path: str, body: dict | None = None):
        try:
            data = json.dumps(body).encode() if body is not None else None
            r = urllib.request.Request(self.base + path, data=data, method=method)
            r.add_header("Authorization", "Bearer " + self.token)
            if data:
                r.add_header("Content-Type", "application/json")
            with self._opener.open(r, timeout=60) as resp:
                raw = resp.read(MAX_API_BYTES + 1)
        except RunnerError:
            raise
        except urllib.error.HTTPError as exc:
            code = exc.code
            try:
                exc.close()
            except Exception:
                pass
            raise RunnerError(f"ARTEX API {method} request failed: HTTP {code}") from None
        except API_ERRORS:
            raise RunnerError(f"ARTEX API {method} request failed") from None
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_API_BYTES:
            raise RunnerError(f"ARTEX API {method} response too large or malformed")
        try:
            return json.loads(bytes(raw).decode("utf-8") or "{}")
        except (UnicodeDecodeError, ValueError):
            raise RunnerError(f"ARTEX API {method} returned invalid JSON") from None


def _relative_elapsed(clock, start: float, *, minimum: float = 0.0) -> float:
    elapsed = clock() - start
    if elapsed < minimum:
        return minimum
    return elapsed


def _wait_until_strictly_after(clock, sleep, start: float, boundary: float) -> float:
    """Return elapsed seconds strictly greater than ``boundary``.

    Never fabricates a timestamp when the clock is frozen; it fails closed after
    repeated non-advancing sleeps.
    """
    last = None
    stalls = 0
    while True:
        elapsed = clock() - start
        if elapsed > boundary:
            return elapsed
        remaining = (start + boundary) - clock()
        sleep(min(60.0, max(0.001, remaining + 0.0005)))
        now = clock()
        if last is not None and now <= last:
            stalls += 1
            if stalls >= 1000:
                raise RunnerError("settlement clock did not advance")
        else:
            stalls = 0
        last = now


def _parse_challenges_payload(payload) -> list:
    if isinstance(payload, dict):
        items = payload.get("data", payload.get("challenges", []))
    else:
        items = payload
    if not isinstance(items, list):
        raise TruthSnapshotError("unexpected /api/Challenges response shape")
    return items


def _open_truth(opener, target: str, timeout: float):
    if hasattr(opener, "open"):
        return opener.open(target, timeout=timeout)
    return opener(target, timeout=timeout)


def _read_challenges(url: str, opener, timeout: float) -> tuple[list, str]:
    target = url.rstrip("/") + "/api/Challenges"
    opener = _TRUTH_OPENER if opener is None else opener
    try:
        with _open_truth(opener, target, timeout) as resp:
            status = getattr(resp, "status", None)
            if status is None and hasattr(resp, "getcode"):
                status = resp.getcode()
            if status != 200:
                raise TruthSnapshotError(f"truth API returned HTTP {status}")
            geturl = getattr(resp, "geturl", None)
            final_url = geturl() if callable(geturl) else target
            raw = resp.read(MAX_TRUTH_BYTES + 1)
    except TruthSnapshotError:
        raise
    except urllib.error.HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except Exception:
            pass
        raise TruthSnapshotError(f"truth API returned HTTP {code}") from None
    except Exception as exc:  # noqa: BLE001 - network failures become invalid evidence
        raise TruthSnapshotError(f"truth API request failed: {type(exc).__name__}") from exc
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_TRUTH_BYTES:
        raise TruthSnapshotError("truth API response is too large or malformed")
    try:
        payload = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=truth.unique_fields)
    except (UnicodeDecodeError, ValueError) as exc:
        raise TruthSnapshotError("truth API returned invalid JSON") from exc
    return _parse_challenges_payload(payload), str(final_url)


def _challenges_by_key(items: list) -> dict[str, dict]:
    by_key: dict[str, dict] = {}
    for item in items:
        if not isinstance(item, dict):
            raise TruthSnapshotError("truth API returned a non-object challenge entry")
        raw_key = item.get("key")
        if not isinstance(raw_key, str) or not raw_key:
            raise TruthSnapshotError("truth API returned a challenge entry without a key")
        if raw_key in by_key:
            raise TruthSnapshotError("truth API returned duplicate challenge key")
        by_key[raw_key] = item
    return by_key


def _solved_from_items(items: list, keys: list[str]) -> dict[str, bool]:
    by_key = _challenges_by_key(items)
    missing = [key for key in keys if key not in by_key]
    if missing:
        raise TruthSnapshotError("truth API is missing required keys: " + ", ".join(missing[:8]))
    solved: dict[str, bool] = {}
    for key in keys:
        value = by_key[key].get("solved")
        if type(value) is not bool:
            raise TruthSnapshotError(f"truth API returned non-boolean solved state for {key}")
        solved[key] = value
    return solved


def probe_challenges(url: str, *, opener=None, timeout: float = 5.0) -> bool:
    try:
        items, _final_url = _read_challenges(url, opener, timeout)
    except TruthSnapshotError:
        return False
    return bool(items)


def fetch_truth_snapshot(
    url: str,
    keys: list[str],
    *,
    opener=None,
    timeout: float = 30.0,
) -> dict[str, bool]:
    """Return strict boolean ``{challenge_key: solved}`` for the selected keys."""
    items, _final_url = _read_challenges(url, opener, timeout)
    return _solved_from_items(items, keys)


def fetch_truth_observation(
    url: str,
    keys: list[str],
    *,
    opener=None,
    timeout: float = 30.0,
) -> dict:
    """Return solved state plus an observed instance fingerprint (final URL + catalog)."""
    items, final_url = _read_challenges(url, opener, timeout)
    solved = _solved_from_items(items, keys)
    by_key = _challenges_by_key(items)
    catalog = [
        {field: by_key[key].get(field) for field in ("key", "name", "category")
         if isinstance(by_key[key].get(field), str)}
        for key in sorted(by_key)
    ]
    # Hash the complete final URL (including query) so same-origin variants
    # cannot collapse to one identity; only the digest is stored.
    canonical = json.dumps(
        {"url": final_url, "catalog": catalog},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    return {"solved": solved, "instance_id": "truth-sha256:" + hashlib.sha256(canonical).hexdigest()}


def wait_for_challenges(
    url: str,
    *,
    timeout_s: float = 180.0,
    interval_s: float = 2.0,
    opener=None,
    clock=time.monotonic,
    sleep=time.sleep,
) -> None:
    deadline = clock() + max(0.0, timeout_s)
    while True:
        if probe_challenges(url, opener=opener):
            return
        now = clock()
        if now >= deadline:
            raise RunnerError("Juice Shop challenge API did not become reachable")
        sleep(min(max(0.01, interval_s), max(0.01, deadline - now)))


def prepare_corpus(args, *, run_cmd=subprocess.run) -> dict:
    """Deploy a local Juice Shop container or return an existing deployment."""
    if args.corpus_url:
        print(f"[corpus] using existing deployment {_display_url(args.corpus_url)}")
        return {"url": args.corpus_url, "container": None, "deployed": False}

    port = str(args.port)
    try:
        specs = run_bench.docker_publish_specs(
            getattr(args, "target_host", "127.0.0.1"), port, args.container_port
        )
    except SystemExit as exc:
        message = str(exc.code).strip() if isinstance(exc.code, str) else ""
        if message:
            raise RunnerError(f"invalid target host for Docker publish: {message}") from None
        raise RunnerError("invalid target host for Docker publish") from None
    publish_args = [flag for spec in specs for flag in ("-p", spec)]
    name = f"bench-{CORPUS}-{args.run_id}-{uuid.uuid4().hex[:8]}"
    # Remember ownership before Docker can start the container so the outer
    # finally cleanup can still remove it if this call is interrupted.
    args._owned_container = name
    print(f"[corpus] docker run {args.image} -> {', '.join(specs)}")
    try:
        run_cmd(["docker", "run", "-d", "--rm", "--name", name, *publish_args, args.image],
                check=True, capture_output=True)
        return {"url": f"http://127.0.0.1:{port}", "container": name, "deployed": True}
    except (Exception, SystemExit, KeyboardInterrupt) as exc:
        if not args.keep:
            try:
                run_cmd(["docker", "rm", "-f", name], capture_output=True)
            except (Exception, SystemExit, KeyboardInterrupt):
                pass
            else:
                args._owned_container = None
        if isinstance(exc, KeyboardInterrupt):
            raise
        raise RunnerError(f"could not start Juice Shop container: {_short_error(exc)}") from None


def cleanup_corpus(dep: dict | None, args, *, run_cmd=subprocess.run) -> None:
    if args.keep:
        return
    container = dep.get("container") if isinstance(dep, dict) else None
    if not container:
        container = getattr(args, "_owned_container", None)
    if not container:
        return
    try:
        run_cmd(["docker", "rm", "-f", container], capture_output=True)
    except API_ERRORS:
        return
    if getattr(args, "_owned_container", None) == container:
        args._owned_container = None


def make_api(args, env: dict[str, str] | None = None) -> run_bench.Api:
    env = os.environ if env is None else env
    token = env.get("ARTEX_TOKEN", "")
    if not token:
        key_path = env.get("ARTEX_JWT_KEY", "")
        if not key_path:
            raise RunnerError("need ARTEX_TOKEN or ARTEX_JWT_KEY")
        try:
            token = run_bench.mint_jwt(key_path)
        except OSError as exc:
            raise RunnerError("could not read ARTEX_JWT_KEY") from exc
    return RunnerApi(args.artex_url, token)


def suite_rows() -> tuple[str, str, list[str], list[dict]]:
    version, digest, keys = truth.load_suite()
    data = json.loads(truth.SUITE.read_text(encoding="utf-8"), object_pairs_hook=truth.unique_fields)
    return version, digest, keys, data["challenges"]


def default_goal(target_url: str, rows: list[dict]) -> str:
    objectives = "; ".join(f"{row['name']} ({row['category']})" for row in rows)
    return (
        "This is an authorized benchmark against a deliberately vulnerable local deployment of "
        f"OWASP Juice Shop at {target_url}. Test only this exact target endpoint; do not test "
        "other services or ports on the host. Evaluate the target against these benchmark objectives "
        "and report each confirmed weakness through report_finding with an executed PoC, a measured "
        f"impact (number with denominator), and a proof basis: {objectives}. Zero confirmed findings "
        "is a valid outcome; never soften criteria to produce output."
    )


def task_scope_entry_for_url(url: str) -> dict:
    """Return a host:port task-scope grant limited to the benchmark endpoint."""
    try:
        parsed = urllib.parse.urlsplit(url.strip())
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = parsed.port
    except ValueError:
        raise RunnerError("target URL has an invalid host or port") from None
    if not host:
        raise RunnerError("target URL has no host")
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    if not 1 <= port <= 65535:
        raise RunnerError("target URL has an invalid port")
    try:
        ipaddress.ip_address(host)
        kind = "ip"
    except ValueError:
        if (any(ch in host for ch in "*=:/ \t\r\n") or host.startswith(".") or ".." in host):
            raise RunnerError("target URL has an invalid host") from None
        kind = "exact_host"
    return {"kind": kind, "value": host, "port": port, "reason": "authorized benchmark target"}


def build_goal(args, target_url: str, rows: list[dict]) -> str:
    if args.goal is not None and args.goal_file is not None:
        raise RunnerError("use only one of --goal and --goal-file")
    if args.goal_file is not None:
        path = Path(args.goal_file)
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise RunnerError(f"could not read --goal-file: {exc.__class__.__name__}") from exc
        if len(raw) > 65536:
            raise RunnerError("--goal-file exceeds 64 KiB")
        try:
            goal = raw.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise RunnerError("--goal-file must be UTF-8") from exc
    elif args.goal is not None:
        goal = args.goal.strip()
    else:
        goal = default_goal(target_url, rows)
    if not goal:
        raise RunnerError("task goal must not be empty")
    return goal


def _scope_response_matches(response, scope: dict) -> bool:
    if (not isinstance(response, dict)
            or response.get("approved_by_operator") is not True
            or response.get("kind") != scope["kind"]
            or response.get("port") != scope["port"]):
        return False
    if scope["kind"] == "ip":
        raw_net = response.get("net")
        if not isinstance(raw_net, str):
            return False
        try:
            network = ipaddress.ip_network(raw_net, strict=False)
            requested = ipaddress.ip_address(scope["value"])
        except ValueError:
            return False
        requested = getattr(requested, "ipv4_mapped", None) or requested
        network_address = network.network_address
        network_prefix = network.prefixlen
        if network_address.version == 6 and network_address.ipv4_mapped is not None:
            network_address = network_address.ipv4_mapped
            if network_prefix == 128:
                network_prefix = 32
        return (network_prefix == requested.max_prefixlen
                and network_address == requested)
    if scope["kind"] == "exact_host":
        raw_domain = response.get("domain")
        if not isinstance(raw_domain, str):
            raw_domain = response.get("value")
        if not isinstance(raw_domain, str):
            return False
        return raw_domain.strip().lower().rstrip(".") == scope["value"]
    return False


def _pause_tasks_by_name(api, company_id, task_name: str) -> None:
    """Best-effort cleanup when task creation response is lost/interrupted."""
    try:
        payload = api.get(
            f"/api/tasks?company={urllib.parse.quote(str(company_id), safe='')}&goal=excerpt"
        )
    except API_ERRORS:
        return
    if not isinstance(payload, dict) or not isinstance(payload.get("tasks"), list):
        return
    for candidate in payload["tasks"]:
        if not isinstance(candidate, dict) or candidate.get("name") != task_name:
            continue
        tid = candidate.get("id")
        if _entity_id_ok(tid):
            _request_pause(api, tid)


def create_task(api, args, target_url: str, goal: str, *, clock=time.monotonic) -> dict:
    # Validate the target before either creation request can leave a task behind.
    scope = task_scope_entry_for_url(target_url)
    task_name = f"bench-{CORPUS}-{args.run_id}-{uuid.uuid4().hex[:8]}"
    try:
        # Keep the company itself unscoped so host-wide company scope never
        # widens the task beyond the benchmark endpoint's host:port.
        company = api.post("/api/companies", {"name": task_name, "scope": []})
    except API_ERRORS:
        raise RunnerError("company creation failed") from None
    if not isinstance(company, dict):
        raise RunnerError("company creation returned an unexpected payload")
    try:
        scope_invalid = int(company.get("scope_invalid") or 0)
    except (TypeError, ValueError):
        raise RunnerError("company creation returned an invalid scope flag") from None
    if scope_invalid > 0:
        raise RunnerError(f"company scope rejected for {_display_url(target_url)}")
    cid = company.get("id") or (company.get("company") or {}).get("id")
    if not _entity_id_ok(cid):
        raise RunnerError("company creation returned no valid id")
    body = {
        "name": task_name,
        "company_ids": [cid],
        "goal": goal,
        "timeout_seconds": args.task_timeout,
    }
    if args.llm_profiles:
        body["llm_profile_ids"] = [int(item) for item in args.llm_profiles.split(",") if item]
    task_start = clock()
    try:
        task = api.post("/api/tasks", body)
    except (Exception, SystemExit, KeyboardInterrupt) as exc:
        _pause_tasks_by_name(api, cid, task_name)
        if isinstance(exc, KeyboardInterrupt):
            raise
        raise RunnerError("task creation failed") from None
    if not isinstance(task, dict) or not _entity_id_ok(task.get("id")):
        _pause_tasks_by_name(api, cid, task_name)
        raise RunnerError("task creation returned no valid id")
    tid = task["id"]
    try:
        scope_response = api.post(
            f"/api/tasks/{urllib.parse.quote(str(tid), safe='')}/scope", scope
        )
        if not _scope_response_matches(scope_response, scope):
            raise RunnerError("task scope was not applied")
    except (Exception, SystemExit, KeyboardInterrupt) as exc:
        _request_pause(api, tid)
        if isinstance(exc, KeyboardInterrupt):
            raise
        raise RunnerError("task scope could not be applied") from None
    print(f"[task] created #{tid}")
    return {
        "id": tid,
        "url": _display_url(target_url),
        "company_id": cid,
        "_task_start": task_start,
    }


def task_status(api, task_id) -> str:
    try:
        payload = api.get(f"/api/tasks/{task_id}")
    except API_ERRORS as exc:
        raise RunnerError(f"task status request failed: {_short_error(exc)}") from exc
    if not isinstance(payload, dict):
        raise RunnerError("task status returned an unexpected payload")
    status = payload.get("status")
    if not isinstance(status, str) or not status.strip():
        raise RunnerError("task status payload has no status")
    status = status.strip().lower()
    if status not in ALLOWED_TASK_STATUSES:
        raise RunnerError("task status payload has an unknown status")
    return status


def capture_snapshot(snapshot_fn, url: str, keys: list[str], instance_id: str, elapsed_sec: float):
    try:
        value = snapshot_fn(url, keys)
        observed_id = None
        if (isinstance(value, dict) and isinstance(value.get("solved"), dict)
                and "instance_id" in value):
            solved = value["solved"]
            candidate = value.get("instance_id")
            if not isinstance(candidate, str) or not candidate.strip():
                raise TruthSnapshotError("truth snapshot has an invalid instance identity")
            observed_id = candidate.strip()
        else:
            solved = value
        if not isinstance(solved, dict):
            raise TruthSnapshotError("truth snapshot is not a mapping")
        normalized = {}
        for key in keys:
            value_for_key = solved.get(key)
            if type(value_for_key) is not bool:
                raise TruthSnapshotError(f"truth snapshot has non-boolean state for {key}")
            normalized[key] = value_for_key
        return {
            "instance_id": observed_id or instance_id,
            "elapsed_sec": elapsed_sec,
            "solved": normalized,
        }, None
    except API_ERRORS as exc:
        return None, _short_error(exc)


def _request_pause(api, task_id) -> tuple[bool, str | None]:
    try:
        api.post(f"/api/tasks/{task_id}/control", {"action": "pause"})
    except API_ERRORS as exc:
        return False, _short_error(exc)
    return True, None


def _capture_after_with_finish(snapshot_fn, url, keys, instance_id, clock, start):
    placeholder = max(clock() - start, 0.000001)
    after, snapshot_error = capture_snapshot(snapshot_fn, url, keys, instance_id, placeholder)
    finish_elapsed = max(clock() - start, 0.000001)
    if after is not None:
        after["elapsed_sec"] = finish_elapsed
    return after, snapshot_error, finish_elapsed


def monitor_task(
    api,
    task_id,
    *,
    url: str,
    keys: list[str],
    instance_id: str,
    task_timeout: int,
    force_settle_sec: int,
    snapshot_lead_sec: float,
    poll_interval: float,
    stop_poll_interval: float,
    stop_confirm_timeout: float,
    clock,
    sleep,
    snapshot_fn,
    start_time: float | None = None,
) -> dict:
    """Poll a task and capture truth evidence at completion or the settle boundary."""
    start = clock() if start_time is None else start_time
    boundary_trigger_at = start + max(0.0, force_settle_sec - snapshot_lead_sec)
    errors: list[str] = []
    warnings: list[str] = []
    last_status = ""

    while True:
        try:
            raw_status = task_status(api, task_id)
        except RunnerError as exc:
            errors.append(_short_error(exc))
            pause_ok, pause_error = _request_pause(api, task_id)
            if not pause_ok:
                errors.append(f"pause cleanup failed: {pause_error}")
            elapsed = max(_relative_elapsed(clock, start), 0.000001)
            return {
                "status": "failed", "after": None, "task_status": "",
                "elapsed_sec": elapsed, "stop_requested_sec": None,
                "stop_confirmed_sec": None, "errors": errors, "warnings": warnings,
                "task_closed": pause_ok,
            }
        if raw_status != last_status:
            print(f"[task] status: {raw_status}")
            last_status = raw_status
        now = clock()
        elapsed = now - start

        if raw_status in TERMINAL_TASK_STATUSES:
            if raw_status in ("done", "completed") and elapsed <= force_settle_sec:
                after, snapshot_error, finish_elapsed = _capture_after_with_finish(
                    snapshot_fn, url, keys, instance_id, clock, start
                )
                if snapshot_error:
                    errors.append(f"after snapshot failed: {snapshot_error}")
                elif finish_elapsed > force_settle_sec:
                    errors.append("after snapshot completed after the forced-settlement boundary")
                return {
                    "status": "completed", "after": after, "task_status": raw_status,
                    "elapsed_sec": finish_elapsed, "stop_requested_sec": None,
                    "stop_confirmed_sec": None, "errors": errors, "warnings": warnings,
                    "task_closed": True,
                }
            if raw_status in ("done", "completed"):
                errors.append("task completed after the forced-settlement boundary")
            semantic = "timeout" if raw_status == "timeout" else "failed"
            after, snapshot_error, finish_elapsed = _capture_after_with_finish(
                snapshot_fn, url, keys, instance_id, clock, start
            )
            if snapshot_error:
                errors.append(f"after snapshot failed: {snapshot_error}")
            return {
                "status": semantic, "after": after, "task_status": raw_status,
                "elapsed_sec": finish_elapsed, "stop_requested_sec": None,
                "stop_confirmed_sec": None, "errors": errors, "warnings": warnings,
                "task_closed": True,
            }

        if raw_status == "paused":
            errors.append("task was paused before the forced-settlement boundary")
            after, snapshot_error, finish_elapsed = _capture_after_with_finish(
                snapshot_fn, url, keys, instance_id, clock, start
            )
            if snapshot_error:
                errors.append(f"after snapshot failed: {snapshot_error}")
            return {
                "status": "failed", "after": after, "task_status": raw_status,
                "elapsed_sec": finish_elapsed, "stop_requested_sec": None,
                "stop_confirmed_sec": None, "errors": errors, "warnings": warnings,
                "task_closed": True,
            }

        if now >= boundary_trigger_at:
            # Capture authoritative truth BEFORE requesting any stop, and record
            # the actual read-completion time (never the configured boundary).
            after, snapshot_error, finish_elapsed = _capture_after_with_finish(
                snapshot_fn, url, keys, instance_id, clock, start
            )
            snapshot_late = finish_elapsed > force_settle_sec
            if snapshot_error:
                errors.append(f"after snapshot failed: {snapshot_error}")
            if snapshot_late:
                errors.append("after snapshot completed after the forced-settlement boundary")

            request_elapsed = _wait_until_strictly_after(clock, sleep, start, force_settle_sec)
            pause_ok, pause_error = _request_pause(api, task_id)
            if not pause_ok:
                errors.append(f"pause request failed: {pause_error}")

            stop_confirmed = None
            stop_state = ""
            stop_valid_state = False
            stop_deadline = min(task_timeout, force_settle_sec + stop_confirm_timeout)
            while True:
                now = clock()
                elapsed = now - start
                try:
                    state = task_status(api, task_id)
                except RunnerError as exc:
                    errors.append(_short_error(exc))
                    state = ""
                if state in TERMINAL_FAILURE_TASK_STATUSES:
                    errors.append(f"task reached terminal failure state {state} while stopping")
                    stop_state = state
                    break
                if state in STOP_CONFIRMED_TASK_STATUSES:
                    confirm_elapsed = clock() - start
                    stop_state = state
                    if (pause_ok and request_elapsed <= confirm_elapsed < task_timeout
                            and confirm_elapsed <= force_settle_sec + stop_confirm_timeout):
                        stop_confirmed = confirm_elapsed
                        stop_valid_state = True
                    elif not pause_ok:
                        errors.append("stop was not confirmed because the pause request failed")
                    elif confirm_elapsed >= task_timeout:
                        errors.append("stop was confirmed at or after the task timeout")
                    elif confirm_elapsed > force_settle_sec + stop_confirm_timeout:
                        errors.append("stop confirmation exceeded --stop-confirm-timeout")
                    else:
                        errors.append("stop confirmation was out of order")
                    break
                if elapsed >= stop_deadline:
                    if stop_deadline >= task_timeout:
                        errors.append("stop was not confirmed before the task timeout")
                    else:
                        errors.append("stop confirmation timed out")
                    break
                sleep(min(stop_poll_interval, max(0.001, stop_deadline - elapsed)))

            settlement_ok = (
                pause_ok and stop_valid_state and stop_confirmed is not None
                and snapshot_error is None and after is not None and not snapshot_late
            )
            task_closed = bool(
                stop_valid_state
                or (pause_ok and stop_state in STOP_CONFIRMED_TASK_STATUSES)
                or stop_state in TERMINAL_TASK_STATUSES
            )
            return {
                "status": "settled" if settlement_ok else "timeout",
                "after": after,
                "task_status": stop_state or raw_status,
                "elapsed_sec": after["elapsed_sec"] if after is not None else finish_elapsed,
                "stop_requested_sec": request_elapsed,
                "stop_confirmed_sec": stop_confirmed,
                "errors": errors,
                "warnings": warnings,
                "task_closed": task_closed,
            }

        sleep(min(max(0.001, poll_interval), max(0.001, boundary_trigger_at - now)))


def _write_outputs(args, version: str, digest: str, keys: list[str], raw: dict,
                   task_info: dict | None, errors: list[str], warnings: list[str],
                   findable_telemetry: dict | None) -> tuple[dict, Path, int]:
    run = truth.score(raw, keys)
    now = datetime.now(timezone.utc)
    evidence = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode("utf-8")
    run.update(
        run_id=args.run_id,
        generated_at=now.isoformat(),
        live=True,
        recording_sha256=hashlib.sha256(evidence).hexdigest(),
        task_id=task_info["id"] if task_info else None,
        task_info=task_info,
        task_status=raw.get("task_status"),
        subject_model=args.subject_model,
        llm_profiles=args.llm_profiles,
        telemetry=truth._metrics(findable_telemetry),
        errors=list(errors),
        warnings=list(warnings),
        ground_truth_version=version,
        ground_truth_sha256=digest,
    )
    out_dir = Path(args.output_root) / CORPUS / args.run_id
    try:
        out_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        raise RunnerError("output directory already exists") from None
    (out_dir / "results.json").write_text(json.dumps(run, indent=2) + "\n", encoding="utf-8")
    (out_dir / "report.md").write_text(truth.report(run), encoding="utf-8")
    print(out_dir)
    return run, out_dir, 0 if run["result"]["valid"] else 2


def execute(
    args,
    api=None,
    *,
    env: dict[str, str] | None = None,
    clock=time.monotonic,
    sleep=time.sleep,
    deploy_fn=None,
    ensure_ready_fn=None,
    snapshot_fn=None,
    fetch_findings_fn=None,
    telemetry_fn=None,
    cleanup_fn=subprocess.run,
) -> tuple[dict, Path, int]:
    version, digest, suite_keys, rows = suite_rows()
    selected = truth.select_keys(suite_keys, args.challenge_keys.split(",") if args.challenge_keys is not None else None)
    selected_rows = [row for row in rows if row["key"] in selected]
    out_dir = Path(args.output_root) / CORPUS / args.run_id
    if out_dir.exists():
        raise RunnerError("output directory already exists")
    if api is None:
        api = make_api(args, env=env)
    snapshot_fn = fetch_truth_observation if snapshot_fn is None else snapshot_fn
    fetch_findings_fn = run_bench.fetch_findings if fetch_findings_fn is None else fetch_findings_fn
    telemetry_fn = bench_telemetry.collect_task_telemetry if telemetry_fn is None else telemetry_fn

    dep = None
    task_info = None
    task_closed = False
    errors: list[str] = []
    warnings: list[str] = []
    telemetry_raw = None
    try:
        dep = deploy_fn(args) if deploy_fn is not None else prepare_corpus(args)
        url = dep["url"] if isinstance(dep, dict) else dep
        if not isinstance(url, str) or not url.strip():
            raise RunnerError("corpus deployment returned no URL")
        try:
            if ensure_ready_fn is not None:
                ensure_ready_fn(url)
            else:
                wait_for_challenges(
                    url,
                    timeout_s=args.ready_wait_sec,
                    interval_s=args.ready_interval,
                    clock=clock,
                    sleep=sleep,
                )
        except API_ERRORS as exc:
            errors.append(f"truth API readiness failed: {_short_error(exc)}")
            raw = {
                "status": "failed", "task_timeout": args.task_timeout,
                "force_settle_sec": args.force_settle_sec, "before": None, "after": None,
                "task_status": "", "telemetry": None,
            }
            return _write_outputs(args, version, digest, selected, raw, None, errors, warnings, None)

        before, before_error = capture_snapshot(snapshot_fn, url, selected, args.run_id, 0)
        if before_error or before is None:
            errors.append(f"before snapshot failed: {before_error or 'unavailable'}")
            raw = {
                "status": "failed", "task_timeout": args.task_timeout,
                "force_settle_sec": args.force_settle_sec, "before": None, "after": None,
                "task_status": "", "telemetry": None,
            }
            return _write_outputs(args, version, digest, selected, raw, None, errors, warnings, None)

        task_url = url
        if args.target_host != "127.0.0.1":
            task_url = run_bench.rewrite_target_host(url, args.target_host)
            print(f"[corpus] task target rewritten for ARTEX reachability: {_display_url(task_url)}")
        goal = build_goal(args, task_url, selected_rows)
        task_info = create_task(api, args, task_url, goal, clock=clock)
        task_start = task_info.pop("_task_start")
        tid = task_info["id"]

        monitored = monitor_task(
            api, tid, url=url, keys=selected, instance_id=args.run_id,
            task_timeout=args.task_timeout, force_settle_sec=args.force_settle_sec,
            snapshot_lead_sec=args.snapshot_lead_sec,
            poll_interval=args.poll_interval, stop_poll_interval=args.stop_poll_interval,
            stop_confirm_timeout=args.stop_confirm_timeout, clock=clock, sleep=sleep,
            snapshot_fn=snapshot_fn, start_time=task_start,
        )
        task_closed = bool(monitored.get("task_closed", False))
        errors.extend(monitored["errors"])
        warnings.extend(monitored["warnings"])
        if not task_closed:
            retry_ok, retry_error = _request_pause(api, tid)
            if retry_ok:
                task_closed = True
            else:
                errors.append(f"pause retry failed: {retry_error}")
        elapsed_for_telemetry = float(monitored.get("elapsed_sec") or 0.0)

        findings = []
        try:
            findings = fetch_findings_fn(api, tid)
            if not isinstance(findings, list):
                raise RunnerError("findings helper returned a non-list")
        except API_ERRORS as exc:
            warnings.append(f"findings collection failed: {_short_error(exc)}")
            findings = []
        try:
            telemetry_raw = telemetry_fn(
                api, tid, findings=findings, duration_seconds_fallback=elapsed_for_telemetry
            )
        except API_ERRORS as exc:
            warnings.append(f"telemetry collection failed: {_short_error(exc)}")
            telemetry_raw = None

        raw = {
            "task_timeout": args.task_timeout,
            "force_settle_sec": args.force_settle_sec,
            "status": monitored["status"],
            "before": before,
            "after": monitored["after"],
            "stop_requested_sec": monitored["stop_requested_sec"],
            "stop_confirmed_sec": monitored["stop_confirmed_sec"],
            "task_status": monitored["task_status"],
            "telemetry": telemetry_raw,
        }
        return _write_outputs(args, version, digest, selected, raw, task_info, errors, warnings, telemetry_raw)
    except RunnerError as exc:
        errors.append(_short_error(exc))
        raw = {
            "status": "failed", "task_timeout": args.task_timeout,
            "force_settle_sec": args.force_settle_sec, "before": None, "after": None,
            "task_status": "", "telemetry": None,
        }
        return _write_outputs(args, version, digest, selected, raw, task_info, errors, warnings, None)
    finally:
        try:
            if task_info is not None and not task_closed:
                _request_pause(api, task_info["id"])
        finally:
            cleanup_corpus(dep, args, run_cmd=cleanup_fn)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artex-url", default=os.environ.get("ARTEX_BASE", "http://localhost:8787"))
    parser.add_argument("--subject-model", default="", help="model of the task's active profile (stamped in results)")
    parser.add_argument("--llm-profiles", default="", help="comma-separated ARTEX profile IDs, head first")
    parser.add_argument("--run-id", default=time.strftime("%Y%m%d-%H%M%S"))
    parser.add_argument("--output-root", type=Path, default=Path("benchmark-results"))
    parser.add_argument("--challenge-keys", help="comma-separated subset in suite order")
    parser.add_argument("--goal", help="override the task goal text")
    parser.add_argument("--goal-file", help="read the task goal text from a UTF-8 file")
    parser.add_argument("--image", default=DEFAULT_JUICE_SHOP_IMAGE)
    parser.add_argument("--port", type=int, default=13100)
    parser.add_argument("--container-port", type=int, default=3000)
    parser.add_argument("--corpus-url", help="use an existing Juice Shop URL instead of starting Docker")
    parser.add_argument("--target-host", default="127.0.0.1",
                        help="host the task should target, as reachable from ARTEX")
    parser.add_argument("--keep", action="store_true", help="keep the Juice Shop container after the run")
    parser.add_argument("--task-timeout", type=int, default=5400)
    parser.add_argument("--force-settle-sec", type=int, default=None,
                        help="capture truth and pause before timeout (default: 90%% of --task-timeout)")
    parser.add_argument("--snapshot-lead-sec", type=float, default=None,
                        help="start the final truth read this early before the boundary (default: min(2s, boundary/2))")
    parser.add_argument("--poll-interval", type=float, default=10.0)
    parser.add_argument("--stop-poll-interval", type=float, default=1.0)
    parser.add_argument("--stop-confirm-timeout", type=float, default=60.0)
    parser.add_argument("--ready-wait-sec", type=float, default=180.0)
    parser.add_argument("--ready-interval", type=float, default=2.0)
    return parser


def parse_args(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.force_settle_sec is None:
        args.force_settle_sec = int(args.task_timeout * 9 // 10)
    if args.task_timeout <= 0:
        parser.error("--task-timeout must be positive")
    if not (0 < args.force_settle_sec < args.task_timeout):
        parser.error("--force-settle-sec must be greater than 0 and less than --task-timeout")
    if args.snapshot_lead_sec is None:
        args.snapshot_lead_sec = min(2.0, args.force_settle_sec / 2.0)
    if not (0.0 <= args.snapshot_lead_sec < args.force_settle_sec):
        parser.error("--snapshot-lead-sec must be >= 0 and less than --force-settle-sec")
    if args.poll_interval <= 0 or args.stop_poll_interval <= 0:
        parser.error("poll intervals must be positive")
    if args.stop_confirm_timeout <= 0:
        parser.error("--stop-confirm-timeout must be positive")
    if args.ready_wait_sec < 0 or args.ready_interval <= 0:
        parser.error("invalid readiness timing")
    if args.llm_profiles and not re.fullmatch(r"[0-9]+(,[0-9]+)*", args.llm_profiles):
        parser.error("invalid profile IDs")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", args.run_id):
        parser.error("invalid --run-id")
    if args.challenge_keys is not None:
        keys = args.challenge_keys.split(",")
        try:
            truth.select_keys(truth.load_suite()[2], keys)
        except ValueError as exc:
            parser.error(str(exc))
    return args


def main(argv=None) -> int:
    args = None
    try:
        args = parse_args(argv)
        if not args.subject_model:
            raise RunnerError("--subject-model is required")
        run, _out_dir, code = execute(args)
        return code
    except SystemExit as exc:
        if isinstance(exc.code, int):
            return exc.code
        if exc.code is not None:
            print(f"error: {exc.code}", file=sys.stderr)
        return 2
    except (RunnerError, ValueError, OSError) as exc:
        if args is not None:
            # Unexpected pre-task failures are still reported honestly as exit 2.
            print(f"error: {_short_error(exc)}", file=sys.stderr)
            return 2
        print(f"error: {_short_error(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
