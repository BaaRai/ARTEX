#!/usr/bin/env python3
"""Spectranox Security OS — engagement session state and working memory.

This module gives an autonomous engagement (the CTF / engage loops in
spectranox-cli.py) the two things a stateless tool loop was missing:

  1. PERSISTENT SESSION STATE across tool calls. Every HTTP tool call in an
     engagement runs as its own `bash -lc` subprocess, and the engine's working
     directory inside the OS/builder is often READ-ONLY, so a cookie jar the
     model writes with `curl -c cookies.txt` is silently lost (the write fails)
     and every following request is unauthenticated. `EngagementSession` owns a
     single WRITABLE jar in a per-engagement temp directory, and
     `rewrite_command` injects that jar into every curl/wget the model emits, so
     a login in one step is still logged in on the next — regardless of what the
     model remembers to pass or where the engine runs.

  2. STRUCTURED WORKING MEMORY the model sees each step. `EngagementMemory`
     reads each tool result and keeps the facts a later step depends on —
     endpoints seen (and parsed from an OpenAPI document), captured cookies /
     tokens, credentials tried, and a short log of what was attempted and its
     outcome — then renders a compact block so the model builds on findings
     instead of re-probing the same resource.

Pure Python standard library, clean-room (no third-party / external-project
code). Deterministic and offline-testable: nothing here calls a model or the
network.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import tempfile
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# 1. Session state: one writable cookie jar per engagement + command rewriting.
# ---------------------------------------------------------------------------

_SHELL_OP = re.compile(r"(\|\||&&|\||;)")  # top-level operators we split a pipeline on


def _program_index(tokens: list[str]) -> int:
    """Index of the real program in a token list, skipping a leading `sudo`,
    `pkexec`, `env` and any `KEY=VALUE` / option tokens that belong to them."""
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        base = os.path.basename(tok)
        if base in ("sudo", "pkexec", "doas"):
            i += 1
            # skip sudo options and KEY=VALUE assignments
            while i < n and (tokens[i].startswith("-") or ("=" in tokens[i] and not tokens[i].startswith("http"))):
                i += 1
            continue
        if base == "env":
            i += 1
            while i < n and "=" in tokens[i] and not tokens[i].startswith("http"):
                i += 1
            continue
        return i
    return 0


def _split_top_level(cmd: str) -> list[str]:
    """Split a command line into [segment, operator, segment, ...] on top-level
    shell operators (| || && ;), leaving operators inside quotes untouched.
    Odd indices are the operators; even indices are the segments."""
    parts: list[str] = []
    buf = ""
    quote: str | None = None
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if quote:
            buf += ch
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf += ch
            i += 1
            continue
        m = _SHELL_OP.match(cmd, i)
        if m:
            parts.append(buf)
            parts.append(m.group(0))
            buf = ""
            i = m.end()
            continue
        buf += ch
        i += 1
    parts.append(buf)
    return parts


def _tokenize(segment: str) -> list[str] | None:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return None


def _rejoin(tokens: list[str]) -> str:
    return " ".join(shlex.quote(t) for t in tokens)


def _strip_flag_with_value(tokens: list[str], prog_i: int, short: set[str], long: set[str]) -> list[str]:
    """Drop `-x VALUE`, `--long VALUE`, `--long=VALUE` and glued `-xVALUE`
    cookie flags from a program's argument list (keeps the program and args)."""
    out = tokens[: prog_i + 1]
    i = prog_i + 1
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        dropped = False
        if tok in short or tok in long:
            # flag that takes the next token as its value
            i += 2
            dropped = True
        elif any(tok.startswith(l + "=") for l in long):
            i += 1
            dropped = True
        else:
            for s in short:
                if len(s) == 2 and tok.startswith(s) and len(tok) > 2 and not tok.startswith("--"):
                    i += 1  # glued short form e.g. -bFILE
                    dropped = True
                    break
        if not dropped:
            out.append(tok)
            i += 1
    return out


def rewrite_command(cmd: str, jar: str) -> str:
    """Return `cmd` with the engagement's persistent cookie jar forced onto every
    curl/wget invocation, so the HTTP session survives across tool calls.

    * curl: any model-supplied `-b/--cookie` or `-c/--cookie-jar` is removed and
      replaced with `--cookie <jar> --cookie-jar <jar>`; `-sS` is added when no
      silence flag is present (so the model reads real output, not a progress
      bar). All other arguments (method, data, headers, URL, `-i`, `-L`, ...) are
      left exactly as given.
    * wget: `--load-cookies`/`--save-cookies`/`--keep-session-cookies` are
      normalized to the same jar.
    * Anything that is not curl/wget is returned unchanged.

    Idempotent: rewriting an already-rewritten command yields the same jar flags.
    """
    if not cmd or not cmd.strip() or not jar:
        return cmd
    if not re.search(r"\b(curl|wget)\b", cmd):
        return cmd

    pieces = _split_top_level(cmd)
    for idx in range(0, len(pieces), 2):  # even indices are segments
        seg = pieces[idx]
        if not seg.strip():
            continue
        if not re.search(r"\b(curl|wget)\b", seg):
            continue
        tokens = _tokenize(seg)
        if not tokens:
            continue  # unparseable quoting: leave this segment as-is
        prog_i = _program_index(tokens)
        if prog_i >= len(tokens):
            continue
        prog = os.path.basename(tokens[prog_i]).lower()
        # keep any leading whitespace of the segment so rejoined spacing is sane
        lead = seg[: len(seg) - len(seg.lstrip())]
        if prog == "curl":
            tokens = _strip_flag_with_value(
                tokens, prog_i, short={"-b", "-c"}, long={"--cookie", "--cookie-jar"}
            )
            if not any(t in ("-s", "-sS", "-Ss", "--silent") or (t.startswith("-") and not t.startswith("--") and "s" in t[1:]) for t in tokens[prog_i + 1 :]):
                tokens.insert(prog_i + 1, "-sS")
            tokens += ["--cookie", jar, "--cookie-jar", jar]
            pieces[idx] = lead + _rejoin(tokens)
        elif prog == "wget":
            tokens = _strip_flag_with_value(
                tokens, prog_i, short=set(), long={"--load-cookies", "--save-cookies"}
            )
            tokens = [t for t in tokens if t != "--keep-session-cookies"]
            tokens += ["--keep-session-cookies", "--load-cookies", jar, "--save-cookies", jar]
            pieces[idx] = lead + _rejoin(tokens)
    return "".join(pieces)


@dataclass
class EngagementSession:
    """Owns a single writable cookie jar for the whole engagement.

    The jar lives in a per-engagement temp directory (writable even when the
    engine's working directory is read-only). `apply(cmd)` forces every curl/wget
    in a command to use it."""

    host: str = ""
    _dir: str = ""
    jar: str = ""

    def __post_init__(self) -> None:
        if not self._dir:
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", self.host or "target")[:40]
            self._dir = tempfile.mkdtemp(prefix=f"sx-ctf-{safe}-")
        self.jar = self.jar or os.path.join(self._dir, "cookies.txt")
        # The engine runs HTTP tools as the DESKTOP USER while this process is root, so the jar
        # directory (created 0700 by mkdtemp) must be reachable and writable by that user or the
        # cookie is silently lost. Open it up and pre-create a writable jar. These are throwaway
        # per-engagement session cookies for an authorized, single-operator engagement.
        try:
            os.chmod(self._dir, 0o777)
            if not os.path.exists(self.jar):
                with open(self.jar, "a", encoding="utf-8"):
                    pass
            os.chmod(self.jar, 0o666)
        except OSError:
            pass

    def apply(self, cmd: str) -> str:
        return rewrite_command(cmd, self.jar)

    def cookies_captured(self) -> list[str]:
        """Cookie names currently stored in the jar (Netscape format), if any."""
        names: list[str] = []
        try:
            with open(self.jar, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.rstrip("\n")
                    if not line or line.startswith("#") and not line.startswith("#HttpOnly_"):
                        continue
                    parts = line.replace("#HttpOnly_", "").split("\t")
                    if len(parts) >= 7 and parts[5] and parts[5] not in names:
                        names.append(parts[5])
        except OSError:
            pass
        return names


# ---------------------------------------------------------------------------
# 2. Working memory: what has been discovered, captured and tried.
# ---------------------------------------------------------------------------

_HTTP_STATUS_RE = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})")
_SETCOOKIE_RE = re.compile(r"set-cookie:\s*([^=;\s]+)=", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s\"'`<>|]+")
_METHOD_RE = re.compile(r"(?:-X|--request)\s*=?\s*['\"]?([A-Za-z]+)", re.IGNORECASE)
_AUTH_HDR_RE = re.compile(r"[Aa]uthorization:\s*([A-Za-z]+)\s", re.IGNORECASE)
# discovery-scanner hits: "/path (Status: 200)" or "/path    [Status: 200]" or "200   /path"
_SCAN_HIT_RE = re.compile(r"(/[^\s()\[\]]+)\s*[\[(]\s*Status:\s*(\d{3})", re.IGNORECASE)
_DETAIL_RE = re.compile(r'"detail"\s*:\s*"([^"]+)"')


def _path_of(url: str) -> str:
    m = re.match(r"https?://[^/]+(/[^\s?#]*)?", url)
    path = (m.group(1) if m and m.group(1) else "/") if m else "/"
    # collapse numeric id segments AND named path placeholders so /company/1/jobs,
    # /company/2/jobs and an OpenAPI "/company/{company_id}/jobs" are one endpoint shape.
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
    path = re.sub(r"/\{[^/}]+\}(?=/|$)", "/{id}", path)
    return path or "/"


def _first_json_object(text: str, needle: str) -> dict | None:
    """Parse the first balanced {...} span in `text` that contains `needle`."""
    start = text.find("{")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    span = text[start : i + 1]
                    if needle in span:
                        try:
                            obj = json.loads(span)
                            if isinstance(obj, dict):
                                return obj
                        except ValueError:
                            pass
                    break
        start = text.find("{", start + 1)
    return None


@dataclass
class EngagementMemory:
    """The engagement's lasting, structured record. Updated from each tool result
    and rendered into a compact block the model reads before every step."""

    target: str = ""
    session: "EngagementSession | None" = None
    endpoints: dict[str, dict[str, Any]] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)
    auth_notes: list[str] = field(default_factory=list)
    creds: list[str] = field(default_factory=list)
    tried: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    _step: int = 0

    # ----- note helpers (dedupe, keep order) -----
    def _note_endpoint(self, method: str, path: str, status: str = "") -> None:
        path = path or "/"
        ep = self.endpoints.setdefault(path, {"methods": [], "status": ""})
        method = (method or "GET").upper()
        if method not in ep["methods"]:
            ep["methods"].append(method)
        if status:
            ep["status"] = status

    def _note(self, bucket: list[str], item: str) -> None:
        item = item.strip()
        if item and item not in bucket:
            bucket.append(item)

    # ----- the one entry point the loop calls after each result -----
    def observe(self, label: str, tc: dict[str, Any], output: str, flags: list[str] | None = None) -> None:
        """Read one tool call and its full output; update the record. Never raises."""
        try:
            self._observe(label, tc, output, flags or [])
        except Exception:  # memory must never break the engagement loop
            self._step += 1
            self.tried.append(f"[{self._step}] {label}: (result recorded)")

    def _observe(self, label: str, tc: dict[str, Any], output: str, flags: list[str]) -> None:
        self._step += 1
        cmd = str(tc.get("command") or tc.get("cmd") or "")
        url = str(tc.get("url") or "")
        out = output or ""

        # HTTP status (first status line in the output)
        sm = _HTTP_STATUS_RE.search(out)
        status = sm.group(1) if sm else ""

        # method + path for the request this call made
        method = ""
        mm = _METHOD_RE.search(cmd)
        if mm:
            method = mm.group(1).upper()
        elif re.search(r"(?:^|\s)(?:-d|--data|--data-raw|--data-binary|--data-urlencode|-F|--form)\b", cmd):
            method = "POST"
        req_url = url or (_URL_RE.search(cmd).group(0) if _URL_RE.search(cmd) else "")
        if req_url:
            self._note_endpoint(method or "GET", _path_of(req_url), status)

        # captured session cookies (from the response headers in the output)
        for name in _SETCOOKIE_RE.findall(out):
            self._note(self.cookies, name)
        for scheme in _AUTH_HDR_RE.findall(cmd):
            self._note(self.auth_notes, f"sent Authorization: {scheme} (header)")

        # credentials / form data the model submitted
        for dm in re.findall(r"(?:-d|--data(?:-raw|-urlencode|-binary)?|--form|-F)\s+(['\"])(.+?)\1", cmd):
            data = dm[1]
            if re.search(r"user(name)?=|pass(word)?=|is_admin=|email=|name=|token=", data, re.IGNORECASE):
                self._note(self.creds, data[:80])

        # server auth verdicts
        for det in _DETAIL_RE.findall(out):
            low = det.lower()
            if "authenticat" in low or "credential" in low or "forbidden" in low or "token" in low:
                self._note(self.auth_notes, f"server said: {det[:60]}")

        # OpenAPI / Swagger: pull every declared path + method straight into memory
        if '"paths"' in out and ('"openapi"' in out or '"swagger"' in out):
            spec = _first_json_object(out, '"paths"')
            paths = spec.get("paths") if isinstance(spec, dict) else None
            if isinstance(paths, dict):
                for p, ops in paths.items():
                    if isinstance(ops, dict):
                        for m in ops:
                            if m.lower() in ("get", "post", "put", "delete", "patch", "options", "head"):
                                self._note_endpoint(m, _path_of("http://x" + p))

        # discovery-scanner hits (gobuster/ffuf/dirb/feroxbuster)
        for path, st in _SCAN_HIT_RE.findall(out):
            if st not in ("404",):
                self._note_endpoint("GET", _path_of("http://x" + path), st)

        # flags surfaced this step
        for fl in flags:
            self._note(self.flags, fl)

        # one-line log of the attempt and its result
        base = _short_action(tc)
        result = status or ("flag!" if flags else "")
        detail = ""
        dm2 = _DETAIL_RE.search(out)
        if dm2:
            detail = f" ({dm2.group(1)[:40]})"
        self.tried.append(f"[{self._step}] {base} -> {result or 'ran'}{detail}")

    # ----- the block the model reads each step -----
    def render(self, max_tried: int = 8) -> str:
        lines = ["[WORKING MEMORY — build on this; do not re-probe what is already known]"]
        if self.target:
            lines.append(f"Target: {self.target}")
        if self.session is not None:
            caps = self.session.cookies_captured() or self.cookies
            if caps:
                lines.append(
                    f"Session: LOGGED-IN state persists automatically (cookies: {', '.join(caps[:4])}). "
                    "Every curl you run already loads AND saves this session — do NOT pass -b/-c or an "
                    "Authorization header; just hit the authenticated endpoints."
                )
            else:
                lines.append(
                    "Session: a persistent cookie jar is attached to every curl automatically. Once you "
                    "POST valid credentials to the login endpoint, you stay logged in for every later step."
                )
        if self.endpoints:
            eps = []
            for path, ep in list(self.endpoints.items())[:14]:
                methods = "/".join(ep["methods"]) or "GET"
                st = f" [{ep['status']}]" if ep.get("status") else ""
                eps.append(f"{methods} {path}{st}")
            lines.append("Endpoints seen: " + "; ".join(eps))
        if self.creds:
            lines.append("Credentials/data tried: " + " | ".join(self.creds[:6]))
        if self.auth_notes:
            lines.append("Auth notes: " + " | ".join(self.auth_notes[-4:]))
        if self.flags:
            lines.append("FLAGS captured: " + ", ".join(self.flags))
        if self.tried:
            lines.append("Recent actions:")
            lines += ["  " + t for t in self.tried[-max_tried:]]
        return "\n".join(lines)


def _short_action(tc: dict[str, Any]) -> str:
    """A short, human one-liner for a tool call, for the 'tried' log."""
    tool = str(tc.get("tool") or "")
    name = str(tc.get("name") or "")
    cmd = str(tc.get("command") or tc.get("cmd") or "")
    url = str(tc.get("url") or "")
    if tool == "web_browser":
        action = str(tc.get("action") or "")
        return f"web_browser {action} {url}".strip()
    head = cmd.strip().split("|", 1)[0].strip()
    if head:
        return head[:70]
    if name:
        return name
    return (tool or "action")[:70]
