#!/usr/bin/env python3
"""Replay a small, operator-authored HTTP authorization matrix.

The runner deliberately sends no guessed IDs or payloads. Every request,
profile, expected access decision, and in-scope origin must be supplied in the
input file. Credentials are read from per-profile environment variables and
never copied into the report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_CASES = 100
MAX_PROFILES = 8
MAX_REQUESTS = 200
MAX_RESPONSE_BYTES = 1024 * 1024
DEFAULT_TIMEOUT = 8
MAX_TIMEOUT = 30
DEFAULT_DELAY_MS = 250
MAX_DELAY_MS = 5000
SAFE_METHODS = {"GET", "HEAD"}
WRITE_METHODS = {"POST", "PUT", "PATCH"}


class MatrixError(ValueError):
    """Invalid matrix configuration or an unsafe request."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N803
        return None


@dataclass(frozen=True)
class Response:
    status: int
    size: int
    digest: str
    content_type: str
    truncated: bool


def _origin(value: str) -> str:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise MatrixError("invalid URL origin") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise MatrixError("scope origins must be absolute HTTP(S) origins")
    if parsed.username is not None or parsed.password is not None:
        raise MatrixError("scope origins must not contain user information")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise MatrixError("scope entries must be origins without paths or queries")
    host = parsed.hostname.lower().rstrip(".")
    default_port = 443 if parsed.scheme == "https" else 80
    return f"{parsed.scheme}://{host}:{port or default_port}"


def _request_origin(value: str) -> str:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise MatrixError("invalid request URL") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise MatrixError("request URLs must be absolute HTTP(S) URLs")
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise MatrixError("request URLs must not contain user information or fragments")
    host = parsed.hostname.lower().rstrip(".")
    default_port = 443 if parsed.scheme == "https" else 80
    return f"{parsed.scheme}://{host}:{port or default_port}"


def _headers(raw: Any, profile: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    static = raw.get("headers", {})
    if not isinstance(static, dict):
        raise MatrixError(f"profile {profile}: headers must be an object")
    env_name = raw.get("headers_env")
    if env_name:
        if not isinstance(env_name, str) or not env_name.startswith("ARTEX_AUTH_"):
            raise MatrixError(f"profile {profile}: headers_env must start with ARTEX_AUTH_")
        secret_json = os.environ.get(env_name)
        if not secret_json:
            raise MatrixError(f"profile {profile}: required credential environment variable is unset")
        try:
            secret_headers = json.loads(secret_json)
        except json.JSONDecodeError as exc:
            raise MatrixError(f"profile {profile}: credential environment variable must be JSON") from exc
        if not isinstance(secret_headers, dict):
            raise MatrixError(f"profile {profile}: credential JSON must be an object")
        static = {**static, **secret_headers}
    for key, value in static.items():
        if not isinstance(key, str) or not isinstance(value, (str, int, float)):
            raise MatrixError(f"profile {profile}: header names and values must be strings")
        if key.lower() in {"host", "content-length", "connection", "transfer-encoding"}:
            raise MatrixError(f"profile {profile}: header {key} cannot be overridden")
        text = str(value)
        if not key or any(c in key for c in "\r\n:") or any(c in text for c in "\r\n"):
            raise MatrixError(f"profile {profile}: invalid header")
        headers[key] = text
    return headers


def validate_matrix(data: Any, allow_write: bool = False) -> tuple[list[str], list[dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(data, dict):
        raise MatrixError("matrix root must be a JSON object")
    scopes = data.get("scope_origins")
    profiles = data.get("profiles")
    cases = data.get("cases")
    if not isinstance(scopes, list) or not scopes:
        raise MatrixError("scope_origins must contain at least one approved origin")
    normalized_scopes = sorted({_origin(item) for item in scopes if isinstance(item, str)})
    if len(normalized_scopes) != len(scopes):
        raise MatrixError("every scope origin must be a valid string")
    if not isinstance(profiles, list) or not profiles or len(profiles) > MAX_PROFILES:
        raise MatrixError(f"profiles must contain between 1 and {MAX_PROFILES} entries")
    if not isinstance(cases, list) or not cases or len(cases) > MAX_CASES:
        raise MatrixError(f"cases must contain between 1 and {MAX_CASES} entries")
    if len(profiles) * len(cases) > MAX_REQUESTS:
        raise MatrixError(f"matrix exceeds the {MAX_REQUESTS}-request limit")

    names: set[str] = set()
    for profile in profiles:
        if not isinstance(profile, dict):
            raise MatrixError("each profile must be an object")
        name = profile.get("name")
        if not isinstance(name, str) or not name or name in names:
            raise MatrixError("profile names must be unique, non-empty strings")
        names.add(name)
        _headers(profile, name)

    case_ids: set[str] = set()
    for case in cases:
        if not isinstance(case, dict):
            raise MatrixError("each case must be an object")
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id or case_id in case_ids:
            raise MatrixError("case ids must be unique, non-empty strings")
        case_ids.add(case_id)
        method = str(case.get("method", "GET")).upper()
        if method not in SAFE_METHODS and method not in WRITE_METHODS:
            raise MatrixError(f"case {case_id}: only GET, HEAD, POST, PUT and PATCH are supported")
        if method not in SAFE_METHODS and (not allow_write or case.get("safe_mutation") is not True):
            raise MatrixError(f"case {case_id}: writes require --allow-write and safe_mutation: true")
        url = case.get("url")
        if not isinstance(url, str) or _request_origin(url) not in normalized_scopes:
            raise MatrixError(f"case {case_id}: request URL is outside the exact approved origins")
        allowed = case.get("allow", [])
        denied = case.get("deny", [])
        if not isinstance(allowed, list) or not isinstance(denied, list):
            raise MatrixError(f"case {case_id}: allow and deny must be profile-name lists")
        if any(not isinstance(name, str) for name in allowed + denied):
            raise MatrixError(f"case {case_id}: allow and deny entries must be profile names")
        if not allowed and not denied:
            raise MatrixError(f"case {case_id}: set at least one expected allow or deny profile")
        if set(allowed) & set(denied) or (set(allowed) | set(denied)) - names:
            raise MatrixError(f"case {case_id}: allow/deny names must be known, disjoint profiles")
        body = case.get("body")
        if body is not None and not isinstance(body, str):
            raise MatrixError(f"case {case_id}: body must be a string")
        if method in SAFE_METHODS and body:
            raise MatrixError(f"case {case_id}: safe requests cannot include a body")
        case["method"] = method
        case["allow"] = allowed
        case["deny"] = denied
    return normalized_scopes, profiles, cases


def _fetch(url: str, method: str, headers: dict[str, str], body: str | None, timeout: int) -> Response:
    opener = urllib.request.build_opener(NoRedirect())
    request = urllib.request.Request(
        url,
        data=body.encode("utf-8") if body is not None else None,
        headers=headers,
        method=method,
    )
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    except Exception as exc:  # Do not return exceptions that may include a secret URL.
        raise MatrixError(f"request failed ({type(exc).__name__})") from None
    try:
        payload = response.read(MAX_RESPONSE_BYTES + 1)
        truncated = len(payload) > MAX_RESPONSE_BYTES
        payload = payload[:MAX_RESPONSE_BYTES]
        return Response(
            status=int(response.code),
            size=len(payload),
            digest=hashlib.sha256(payload).hexdigest(),
            content_type=response.headers.get("Content-Type", "")[:120],
            truncated=truncated,
        )
    finally:
        response.close()


def run_matrix(data: Any, *, allow_write: bool = False, timeout: int = DEFAULT_TIMEOUT,
               delay_ms: int = DEFAULT_DELAY_MS) -> dict[str, Any]:
    if timeout < 1 or timeout > MAX_TIMEOUT:
        raise MatrixError(f"timeout must be between 1 and {MAX_TIMEOUT} seconds")
    if delay_ms < 0 or delay_ms > MAX_DELAY_MS:
        raise MatrixError(f"delay_ms must be between 0 and {MAX_DELAY_MS}")
    _, profiles, cases = validate_matrix(data, allow_write=allow_write)
    profile_headers = {p["name"]: _headers(p, p["name"]) for p in profiles}
    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "results": [],
        "issues": [],
        "warnings": [],
    }
    sent = 0
    for case in cases:
        result = {"case": case["id"], "method": case["method"], "profiles": {}}
        response_by_profile: dict[str, tuple[int | None, Response | None]] = {}
        expected = {"allow": set(case["allow"]), "deny": set(case["deny"])}
        for profile in profiles:
            name = profile["name"]
            if name not in expected["allow"] | expected["deny"]:
                continue
            sent += 1
            if sent > MAX_REQUESTS:
                raise MatrixError(f"matrix exceeds the {MAX_REQUESTS}-request limit")
            if delay_ms and sent > 1:
                time.sleep(delay_ms / 1000)
            try:
                response = _fetch(case["url"], case["method"], profile_headers[name],
                                  case.get("body"), timeout)
                status = response.status
                response_by_profile[name] = (status, response)
                item = {
                    "status": status,
                    "bytes": response.size,
                    "sha256": response.digest,
                    "content_type": response.content_type,
                    "truncated": response.truncated,
                }
            except MatrixError as exc:
                status = None
                response_by_profile[name] = (None, None)
                item = {"error": str(exc)}
            result["profiles"][name] = item
            if status is None:
                report["issues"].append({"case": case["id"], "profile": name,
                                         "expected": "allow" if name in expected["allow"] else "deny",
                                         "result": "request_error"})
            elif name in expected["allow"] and not (200 <= status < 300):
                report["issues"].append({"case": case["id"], "profile": name,
                                         "expected": "allow", "status": status})
            elif name in expected["deny"] and 200 <= status < 300:
                report["issues"].append({"case": case["id"], "profile": name,
                                         "expected": "deny", "status": status})
        allowed_responses = [(name, response) for name, (status, response) in response_by_profile.items()
                             if name in expected["allow"] and status is not None and 200 <= status < 300
                             and response is not None and response.size > 0]
        denied_responses = [(name, response) for name, (status, response) in response_by_profile.items()
                            if name in expected["deny"] and status is not None and not 200 <= status < 300
                            and response is not None and response.size > 0]
        for denied_name, denied_response in denied_responses:
            for allowed_name, allowed_response in allowed_responses:
                if denied_response.digest == allowed_response.digest:
                    report["warnings"].append({
                        "case": case["id"],
                        "denied_profile": denied_name,
                        "allowed_profile": allowed_name,
                        "signal": "denied_response_body_matches_allowed_response",
                    })
                    break
        report["results"].append(result)
    report["requests_sent"] = sent
    return report


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MatrixError(f"cannot read matrix JSON ({type(exc).__name__})") from None


def _write_report(path: Path, report: dict[str, Any]) -> None:
    root = Path.cwd().resolve()
    resolved = (root / path).resolve() if not path.is_absolute() else path.resolve()
    if not resolved.is_relative_to(root):
        raise MatrixError("report path must remain inside the current working directory")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("matrix", type=Path, help="operator-authored JSON matrix")
    parser.add_argument("--allow-write", action="store_true",
                        help="allow explicitly marked POST/PUT/PATCH safe mutations")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--delay-ms", type=int, default=DEFAULT_DELAY_MS)
    parser.add_argument("--output", type=Path, default=Path("authz-matrix-report.json"))
    args = parser.parse_args(argv)
    try:
        report = run_matrix(_read_json(args.matrix), allow_write=args.allow_write,
                            timeout=args.timeout, delay_ms=args.delay_ms)
        _write_report(args.output, report)
    except MatrixError as exc:
        print(f"authz matrix: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"requests_sent": report["requests_sent"],
                      "issues": len(report["issues"]), "report": str(args.output)}))
    return 1 if report["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
