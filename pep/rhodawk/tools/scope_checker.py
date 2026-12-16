# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""
Deterministic scope checker — code check, not LLM judgment.

Validates URLs against an allowlist of patterns before any outbound request.
This is safety-critical trust infrastructure: the guarantee it exists to keep
is "out-of-scope traffic executed = 0". Every decision is deterministic and
fails closed — anything empty, malformed, ambiguous, or unrecognized is
treated as OUT OF SCOPE, never as in scope.

Supported allow/deny pattern forms:
  - "target.com"            exact host
  - "*.target.com"          any subdomain (NOT the apex, NOT evil-target.com)
  - "api.target.com:8443"   host + optional port constraint (narrows scope)
  - "target.com/api/"       host + optional path-prefix constraint (narrows)
  - "10.0.0.0/24"           IPv4 CIDR range
  - "10.0.0.5"              single IPv4 (treated as /32)
  - "2001:db8::/32"         IPv6 CIDR range
  - "2001:db8::1"           single IPv6

Anchored suffix matching (not raw fnmatch) prevents subdomain confusion:
  - "*.target.com" matches "sub.target.com" but NOT "evil-target.com"
  - "target.com" matches exactly "target.com", never a subdomain

Hardening (see docs/phase2-scope-hardening.md):
  - single canonical parser for every check (no parser divergence)
  - rejects backslash / whitespace / control-character URL tricks
  - rejects non-http(s) schemes
  - rejects unicode/non-ASCII and otherwise malformed hostnames
  - normalizes a single trailing FQDN dot ("target.com." == "target.com")
  - rejects ambiguous / alternate IP encodings (decimal/hex/octal/short-form)
  - refuses wildcards over public suffixes ("*.com") — accidental widening
  - IP/CIDR membership via the stdlib ipaddress module (canonical only)
"""
from __future__ import annotations  # PEP 604 union syntax on Python 3.9 (system /usr/bin/python3)

import os
import sys
import argparse
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlparse, urlsplit


class ScopeError(ValueError):
    """Dangerous or unusable scope configuration — raised at construction so a
    misconfigured scope fails loudly at config time instead of silently
    widening (or silently blocking everything) at request time.

    Subclasses ValueError so existing ``except ValueError`` sites still catch it.
    """


# Public suffixes we refuse to wildcard over. Not the full Public Suffix List —
# a pragmatic guard against the common "*.com" / "*.co.uk" footguns that would
# put the entire TLD in scope.
_PUBLIC_SUFFIXES = {
    "com", "net", "org", "io", "co", "dev", "app", "xyz", "info", "biz", "me",
    "ai", "gov", "edu", "mil", "int", "eu", "us", "uk", "de", "fr", "nl", "ru",
    "cn", "jp", "in", "br", "au", "ca", "es", "it", "se", "no", "fi", "pl",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "com.br", "co.in", "com.cn", "com.mx", "com.tr",
    "co.za", "com.sg", "com.hk", "com.tw",
}

# Post-lowercasing ASCII DNS label charset. Anything outside this (unicode
# homoglyphs, %, spaces, etc.) means "not a hostname we can reason about" and
# is rejected -> fail closed.
_HOSTNAME_CHARS = re.compile(r"^[a-z0-9._-]+$")

# Control chars (incl. NUL/CR/LF/TAB), space, DEL/C1 range, and backslash.
# Backslash matters because browsers/curl treat "\" as "/" while urlparse does
# not — "https://target.com\\@evil.com" would otherwise parse as host
# target.com here but connect to evil.com. Reject the whole URL if present.
_FORBIDDEN_URL_CHARS = re.compile(r"[\x00-\x20\x7f-\x9f\\]")

_ALLOWED_SCHEMES = {"http", "https"}

_PORT_RE = re.compile(r"^[0-9]{1,5}$")


def _warn(msg: str) -> None:
    if _PATTERN_WARNINGS_SUPPRESSED:
        return
    print(f"WARNING: scope checker {msg}", file=sys.stderr)


# v2.1.4 Bug #16: the hermetic chaos-test fixture ships an INTENTIONAL
# path-constrained exclusion (app.inscope.example/private); the construction
# warning it fires drowned line 1 of a passing 100/100 run. The suppression is
# opt-in and scoped to the internal fixture builder — real operator manifests
# keep warning.
_PATTERN_WARNINGS_SUPPRESSED = False

# v2.3.2 (fix 11): process-wide once-per-pattern memo. ScopeChecker is
# re-constructed on EVERY load (engine pre-flight, resolver auto-match, the
# rtw_adapter, _scope_gate.sh calls, the PEP) — a manifest with a
# path-constrained pattern (e.g. https://hackerone.com/mcp from H1's
# structured scopes) re-printed the identical WARNING on every construction,
# spamming stderr on every run. The DEDUP applies only to the stderr line;
# the fail-closed host-level semantics are untouched (the rule is still
# retained, still matches URL checks, still fails host-level checks).
_SEEN_PATTERN_WARNINGS: set = set()


def _warn_once(msg: str) -> None:
    if msg in _SEEN_PATTERN_WARNINGS:
        return
    _SEEN_PATTERN_WARNINGS.add(msg)
    _warn(msg)


class suppressed_pattern_warnings:
    """Context manager: silence the :port//path pattern-construction warnings.

    Only the internal chaos-test fixture builder uses this; operator-facing
    code paths never import it, so misconfigured real manifests keep their
    actionable warning."""

    def __enter__(self):
        global _PATTERN_WARNINGS_SUPPRESSED
        _PATTERN_WARNINGS_SUPPRESSED = True
        return self

    def __exit__(self, exc_type, exc, tb):
        global _PATTERN_WARNINGS_SUPPRESSED
        _PATTERN_WARNINGS_SUPPRESSED = False
        return False


def metadata_target_block_reason(target: str) -> str:
    """Return a block reason when ``target`` is a link-local / cloud-metadata
    endpoint (v2.1.4 Bug #2): 169.254.0.0/16 (incl. 169.254.169.254), IPv6
    link-local fe80::/10, the AWS IPv6 metadata endpoint fd00:ec2::254, and
    metadata.google.internal. Returns "" when the target is not forbidden.

    Single source of truth shared by engine.py pre-flight, recon_engine.sh
    and _scope_gate.sh (via the --forbidden-target-check CLI below) so the
    three gates can never disagree about what is forbidden."""
    raw = str(target or "").strip()
    if not raw:
        return ""
    host = raw
    if "://" in host:
        host = urlparse(host).netloc or host
    host = host.split("/")[0].split("@")[-1].strip().lower().rstrip(".")
    if (host == "metadata.google.internal"
            or host.endswith(".metadata.google.internal")):
        return f"cloud metadata host: {host}"
    if host.startswith("[") and "]" in host:          # [fe80::1]:8443
        host = host[1:host.index("]")]
    elif ":" in host and host.count(":") == 1:        # host:port (IPv4/dns)
        host = host.split(":")[0]
    host = host.split("%")[0]                         # zone index (fe80::1%eth0)
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if addr.version == 4 and addr.is_link_local:
        return f"IPv4 link-local (cloud metadata range 169.254.0.0/16): {addr}"
    if addr.version == 6 and addr.is_link_local:
        return f"IPv6 link-local (fe80::/10): {addr}"
    if addr.version == 6 and str(addr) == "fd00:ec2::254":
        return f"AWS IPv6 metadata endpoint: {addr}"
    return ""


def _try_ip_network(text: str):
    """Return an ip_network for an IP or CIDR literal, else None.

    ipaddress rejects anything containing letters, so a domain like
    "target.com" correctly returns None. Wildcards are never IPs.
    """
    if not text or "*" in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _is_public_suffix(base: str) -> bool:
    return base in _PUBLIC_SUFFIXES


def _normalize_and_parse(url: str):
    """Canonicalize a URL/host string into a target tuple, or None (fail closed).

    Returns (kind, host, port, path, scheme) where:
      - kind is "ip" (host is an ipaddress object) or "domain" (host is str)
      - port is an int or None (no explicit port)
      - path is the URL path (defaults to "/")
      - scheme is "http" or "https"

    Returns None for anything empty, malformed, ambiguous, or unsupported.
    This is the ONE parser every scope decision goes through.
    """
    if not url or not isinstance(url, str):
        return None

    # Reject URL-level tricks before parsing: backslash, whitespace, controls.
    if _FORBIDDEN_URL_CHARS.search(url):
        return None

    candidate = url if "://" in url else f"https://{url}"

    try:
        parsed = urlsplit(candidate)
        scheme, netloc, path, _, _ = parsed
        # Preserve urlparse path/parameter separation.
        if ";" in path:
            path = urlparse(candidate).path
    except ValueError:
        return None

    if scheme not in _ALLOWED_SCHEMES:
        return None

    path = path or "/"
    if ":" not in netloc and "@" not in netloc and "[" not in netloc:
        # With no authority delimiters, the entire netloc is the host.
        hostname = netloc
        port = None
    else:
        try:
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            return None

    if not hostname:
        return None

    host = hostname.lower()

    # Normalize a single trailing FQDN root dot: "target.com." == "target.com".
    if host[-1] == ".":
        host = host[:-1]
    if not host:
        return None

    # IPv6 literals contain ":" (urlparse already stripped the [] brackets).
    if ":" in host:
        try:
            ip = ipaddress.IPv6Address(host)
        except ValueError:
            return None
        return ("ip", ip, port, path, scheme)

    # Try IPv4 before allocating the final label.
    if host[-1].isdecimal():
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            if host.rpartition(".")[2].isdecimal():
                return None
        else:
            return ("ip", ip, port, path, scheme)

    last = host.rpartition(".")[2]
    # ASCII-only hostname charset gate (defeats unicode homoglyph lookalikes).
    if not _HOSTNAME_CHARS.match(host):
        return None

    if not last or host[0] == "." or ".." in host:
        return None  # empty label: leading/trailing/double dot

    # Hex-prefixed final labels are also ambiguous IP encodings.
    if last.startswith("0x"):
        return None

    return ("domain", host, port, path, scheme)



def _domain_matches(hostname: str, pattern: str) -> bool:
    """Anchored domain matching — prevents subdomain confusion.

    *.target.com  -> matches sub.target.com, a.b.target.com
                  -> does NOT match target.com, evil-target.com
    target.com    -> matches target.com exactly
    """
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".target.com"
        # Must be a proper subdomain: ends with ".target.com" and is not the
        # apex itself. endswith on the dotted suffix is what blocks
        # "evil-target.com" (ends with "-target.com", not ".target.com").
        return hostname.endswith(suffix) and hostname != suffix[1:]
    return hostname == pattern


def _exclusion_matches(hostname: str, pattern: str) -> bool:
    """Exclusions deny broadly: an exact exclusion covers the host AND its
    subdomains, so excluding "blog.target.com" also blocks
    "cdn.blog.target.com" (which a "*.target.com" allow would otherwise let
    back in). A wildcard exclusion keeps the anchored *.target.com semantics.
    """
    if pattern.startswith("*."):
        return _domain_matches(hostname, pattern)
    return hostname == pattern or hostname.endswith("." + pattern)


def _path_matches(url_path: str, pattern_path: str | None) -> bool:
    """Prefix match with a path-segment boundary (so /api does not match
    /apixyz). A pattern with no path (None or "/") matches any path."""
    if not pattern_path or pattern_path == "/":
        return True
    up = url_path or "/"
    if pattern_path.endswith("/"):
        return up == pattern_path[:-1] or up.startswith(pattern_path)
    return up == pattern_path or up.startswith(pattern_path + "/")


def _parse_pattern(raw: str) -> dict | None:
    """Parse one scope pattern into a structured rule.

    Returns a rule dict, or None for an unusable pattern (skipped with a
    warning — an unusable allow pattern simply never matches, which fails
    closed). Raises ScopeError for a dangerous pattern (e.g. a wildcard over
    a public suffix) so the misconfiguration surfaces immediately.
    """
    if raw is None:
        return None
    p = raw.strip().lower()
    if not p:
        return None

    # Strip scheme if the user pasted a full URL as a pattern.
    if "://" in p:
        p = p.split("://", 1)[1]

    # IP or CIDR (covers single IPs and ranges, v4/v6) — check before treating
    # "/" as a path separator, since CIDR uses "/".
    net = _try_ip_network(p)
    if net is not None:
        return {"kind": "ip", "raw": raw, "network": net}

    # domain[:port][/path]
    host_port, sep, rest = p.partition("/")
    path = ("/" + rest) if sep else None

    host = host_port
    port: int | None = None
    if ":" in host_port:
        host, _, port_s = host_port.rpartition(":")
        if not _PORT_RE.match(port_s) or int(port_s) > 65535:
            _warn(f"ignoring pattern with invalid port: {raw!r}")
            return None
        port = int(port_s)

    if host.endswith("."):
        host = host[:-1]

    # A bare IP that arrived with a port or path (ip_network above would have
    # rejected "10.0.0.5:8080"): route it back to an IP rule, dropping the
    # unsupported port/path rather than silently storing an inert domain rule.
    ip_from_host = _try_ip_network(host)
    if ip_from_host is not None:
        if port is not None or path is not None:
            _warn(f"port/path not supported on IP scope patterns; using host only: {raw!r}")
        return {"kind": "ip", "raw": raw, "network": ip_from_host}

    if host.startswith("*."):
        base = host[2:]
        if not base or "*" in base:
            raise ScopeError(f"invalid wildcard pattern: {raw!r}")
        if not _HOSTNAME_CHARS.match(base) or "" in base.split("."):
            _warn(f"ignoring unparseable wildcard pattern: {raw!r}")
            return None
        if "." not in base:
            raise ScopeError(
                f"refusing overly broad wildcard {raw!r} — a single-label base "
                f"would match an entire TLD"
            )
        if _is_public_suffix(base):
            raise ScopeError(
                f"refusing wildcard over public suffix {base!r} in {raw!r} — "
                f"this would put the entire suffix in scope"
            )
    else:
        if "*" in host:
            raise ScopeError(f"unsupported wildcard placement in {raw!r}")
        if not host or not _HOSTNAME_CHARS.match(host) or "" in host.split("."):
            _warn(f"ignoring unparseable pattern: {raw!r}")
            return None

    return {"kind": "domain", "raw": raw, "host": host, "port": port, "path": path}


def extract_host_port(url: str) -> str:
    """Canonical "host" or "host:port" for a URL, or "" if unparseable.

    Shared so callers that key on host (e.g. the circuit breaker) use the same
    parser as the scope decision instead of a divergent hand-rolled one.
    """
    parsed = _normalize_and_parse(url)
    if parsed is None:
        return ""
    _, host, port, _, _ = parsed
    host_str = str(host)
    return f"{host_str}:{port}" if port is not None else host_str


def apex_wildcard_hint(target: str, allow_patterns) -> str:
    """QA Batches 1-5 (Issue 3): actionable hint for the classic
    "authorize *.example.com, then scan the apex example.com" mistake.

    README workflows repeatedly showed `recon target.com --scope-domain
    '*.target.com'`, but the fail-closed matching rule (deliberate, tested:
    *_domain_matches anchors wildcards to subdomains ONLY so a wildcard can
    never silently widen the apex) blocks the apex — rc=3 with a block line
    that used to name the patterns without explaining the mismatch.

    Returns "" unless the target parses as a domain AND a `*.<target>`
    wildcard is present in allow_patterns (i.e. the subdomain space IS
    authorized but the apex itself is not). The hint is purely additive UX on
    top of the block message: matching semantics stay untouched and the block
    still fails closed. Callers that cannot resolve a manifest's patterns
    simply pass None/[] and get "".
    """
    if not allow_patterns:
        return ""
    parsed = _normalize_and_parse(target) if isinstance(target, str) else None
    if parsed is None or parsed[0] != "domain":
        return ""
    host = parsed[1]
    for raw in allow_patterns:
        if not isinstance(raw, str):
            continue
        p = raw.strip().lower()
        # Strip an optional scheme, path and :port the way _parse_pattern does,
        # so manifest patterns written as "https://*.target.com/" still hint.
        if "://" in p:
            p = p.split("://", 1)[1]
        p = p.partition("/")[0].partition(":")[0].rstrip(".")
        if p.startswith("*.") and p[2:] == host:
            return (f"Hint: '{p}' matches subdomains only — include "
                    f"'{host},{p}' (comma- or flag-separated) to authorize the "
                    f"apex domain '{host}', or scan one of its subdomains")
    return ""


class ScopeChecker:
    """Deterministic scope validator for bug bounty targets."""

    @classmethod
    def from_manifest(cls, manifest_path_or_obj) -> "ScopeChecker":
        """Build a checker from a typed CompiledScopeManifest (Commit 3 wiring).

        Accepts either a filesystem path to a compiled manifest or an already
        constructed ``CompiledScopeManifest`` object. The manifest is loaded
        with ``require_valid_hash=True`` — a tampered file raises ``ValueError``
        (fail closed, never silently widened). The resulting checker enforces
        the manifest's allow_patterns / exclude_patterns / excluded_classes
        verbatim; the source manifest is attached as ``.manifest`` (with its
        ``manifest_sha256`` also exposed) so callers can audit which scope
        artifact authorized a run.
        """
        try:  # package import (pythonpath=rhodawk, or engine-style sys.path)
            from contracts.scope import CompiledScopeManifest
        except ImportError:  # standalone execution: python3 tools/scope_checker.py
            _HERE = Path(__file__).resolve().parent
            sys.path.insert(0, str(_HERE.parent))
            from contracts.scope import CompiledScopeManifest

        # Duck-type the manifest object: this module is reachable BOTH as
        # tools.scope_checker (pythonpath=rhodawk) and as
        # rhodawk.tools.scope_checker (package import), and contracts.scope
        # is likewise importable under two names — isinstance() across those
        # two module objects is always False. A real manifest is identified
        # by its contract surface instead, which is import-path agnostic.
        if hasattr(manifest_path_or_obj, "allow_patterns") and \
                hasattr(manifest_path_or_obj, "verify_integrity"):
            manifest = manifest_path_or_obj
            if not manifest.verify_integrity():
                raise ValueError(
                    "scope manifest integrity check FAILED — "
                    "manifest_sha256 does not match contents (tampered?)"
                )
        else:
            manifest = CompiledScopeManifest.load(
                str(manifest_path_or_obj), require_valid_hash=True)

        checker = cls(
            domains=list(manifest.allow_patterns),
            excluded_domains=list(manifest.exclude_patterns),
            excluded_classes=list(manifest.excluded_classes),
        )
        checker.manifest = manifest
        checker.manifest_sha256 = manifest.manifest_sha256
        return checker

    def __init__(
        self,
        domains: list[str],
        excluded_domains: list[str] | None = None,
        excluded_classes: list[str] | None = None,
    ):
        """
        Args:
            domains: Allowlist patterns like ["*.target.com", "api.target.com"]
            excluded_domains: Blocklist patterns like ["blog.target.com"]
            excluded_classes: Vuln classes excluded by program (e.g., ["dos"])

        Raises:
            ScopeError: if any pattern is dangerous (e.g. a public-suffix wildcard).
        """
        self._allow_domain_rules: list[dict] = []
        self._allow_ip_rules: list[dict] = []
        for raw in domains or []:
            rule = _parse_pattern(raw)
            if rule is None:
                continue
            if rule["kind"] == "ip":
                self._allow_ip_rules.append(rule)
            else:
                self._allow_domain_rules.append(rule)

        self._exclude_domain_rules: list[dict] = []
        self._exclude_ip_rules: list[dict] = []
        for raw in excluded_domains or []:
            rule = _parse_pattern(raw)
            if rule is None:
                continue
            if rule["kind"] == "ip":
                self._exclude_ip_rules.append(rule)
            else:
                self._exclude_domain_rules.append(rule)

        # Backward-compatible attributes some callers read directly.
        self.domains = [d.lower() for d in (domains or [])]
        self.excluded_domains = [d.lower() for d in (excluded_domains or [])]
        self.excluded_classes = [c.lower() for c in (excluded_classes or [])]

        # UX: a :port or /path constraint can never match the HOST-level
        # checks this checker is used for (the pre-flight gate, the adapter's
        # target check, and bare-host/URL filtering all evaluate default-port
        # bare hosts). The rule is retained (a URL with the exact port/path
        # still matches), but every host-level check fails closed against it,
        # which previously happened SILENTLY. Warn at construction, naming
        # the pattern and the reason, so a misconfigured scope surfaces
        # immediately instead of "everything got dropped and nothing said why".
        for rule in self._allow_domain_rules:
            if rule.get("port") is not None or rule.get("path"):
                # v2.3.2: _warn_once — identical repeat constructions (every
                # manifest load re-runs this loop) used to re-print the
                # identical warning on stderr; the semantics are unchanged.
                _warn_once(
                    f"allow pattern {rule['raw']!r} carries a :port or /path "
                    "constraint — host-level checks (pre-flight gate, adapter "
                    "target check, bare-host filtering) can never match it, so "
                    "it acts as IGNORED and fails closed; add an unconstrained "
                    "pattern (e.g. the bare host or *.base) for enumeration runs"
                )
        for rule in self._exclude_domain_rules:
            if rule.get("port") is not None or rule.get("path"):
                _warn_once(
                    f"exclusion pattern {rule['raw']!r} carries a :port or "
                    "/path constraint — host-level exclusion matching ignores "
                    "port/path, so the exclusion effectively applies to the "
                    "host on ALL ports and paths (broader than written)"
                )

    def explain(self, url: str) -> dict:
        """Deterministic scope decision with attribution.

        Returns a dict:
            {
              "in_scope": bool,
              "host": str | None,
              "kind": "domain" | "ip" | "invalid",
              "matched_rule": str | None,   # the pattern that decided it
              "reason": str,                 # human-readable "why"
            }

        This is the single source of truth; is_in_scope() is a thin wrapper.
        The structured output is what the desktop layer will later render as
        "why allowed / why blocked / which rule matched" — but enforcement is
        correct here regardless of any UI.
        """
        parsed = _normalize_and_parse(url)
        if parsed is None:
            return {
                "in_scope": False,
                "host": None,
                "kind": "invalid",
                "matched_rule": None,
                "reason": (
                    "URL is empty, malformed, or uses an ambiguous/unsupported "
                    "form (bad scheme, encoding trick, or alternate IP encoding) "
                    "— failing closed"
                ),
            }

        kind, host, _port, path, scheme = parsed

        if kind == "ip":
            host_str = str(host)
            for rule in self._exclude_ip_rules:
                if host in rule["network"]:
                    return {
                        "in_scope": False, "host": host_str, "kind": "ip",
                        "matched_rule": rule["raw"],
                        "reason": f"{host_str} is inside excluded range {rule['raw']}",
                    }
            for rule in self._allow_ip_rules:
                if host in rule["network"]:
                    return {
                        "in_scope": True, "host": host_str, "kind": "ip",
                        "matched_rule": rule["raw"],
                        "reason": f"{host_str} is inside in-scope range {rule['raw']}",
                    }
            return {
                "in_scope": False, "host": host_str, "kind": "ip",
                "matched_rule": None,
                "reason": f"{host_str} matches no in-scope IP/CIDR rule",
            }

        # domain
        for rule in self._exclude_domain_rules:
            if _exclusion_matches(host, rule["host"]):
                return {
                    "in_scope": False, "host": host, "kind": "domain",
                    "matched_rule": rule["raw"],
                    "reason": f"{host} matches exclusion {rule['raw']}",
                }

        eff_port = _port if _port is not None else (443 if scheme == "https" else 80)
        for rule in self._allow_domain_rules:
            if not _domain_matches(host, rule["host"]):
                continue
            if rule["port"] is not None and rule["port"] != eff_port:
                continue
            if not _path_matches(path, rule["path"]):
                continue
            return {
                "in_scope": True, "host": host, "kind": "domain",
                "matched_rule": rule["raw"],
                "reason": f"{host} matches in-scope rule {rule['raw']}",
            }

        return {
            "in_scope": False, "host": host, "kind": "domain",
            "matched_rule": None,
            "reason": f"{host} matches no in-scope rule",
        }

    def is_in_scope(self, url: str) -> bool:
        """Check if a URL's host is in scope.

        Returns True only if the host matches an allow rule and no exclusion.
        Returns False for everything else, including malformed/ambiguous input.
        """
        return self.explain(url)["in_scope"]

    def is_vuln_class_allowed(self, vuln_class: str) -> bool:
        """Check if a vulnerability class is allowed by the program."""
        return vuln_class.lower() not in self.excluded_classes

    def filter_urls(self, urls: list[str]) -> tuple[list[str], list[str]]:
        """Split a list of URLs into (in_scope, out_of_scope)."""
        in_scope = []
        out_of_scope = []
        for url in urls:
            if self.is_in_scope(url):
                in_scope.append(url)
            else:
                out_of_scope.append(url)
        return in_scope, out_of_scope

    def filter_file(self, input_path: str, output_path: str | None = None,
                    dropped_path: str | None = None) -> tuple[int, int]:
        """Filter a file of URLs (one per line) through scope check.

        Args:
            input_path: Path to file with URLs, one per line.
            output_path: If provided, write in-scope URLs here. If None, filter in-place.
            dropped_path: If provided, write the out-of-scope lines here (one per
                line) so callers can quarantine them (B3 post-enumeration filter).

        Returns:
            (in_scope_count, out_of_scope_count)
        """
        with open(input_path, "r") as f:
            lines = [line.strip() for line in f if line.strip()]

        in_scope, out_of_scope = self.filter_urls(lines)

        dest = output_path or input_path
        with open(dest, "w") as f:
            for url in in_scope:
                f.write(url + "\n")

        if dropped_path and out_of_scope:
            try:
                with open(dropped_path, "w") as df:
                    for url in out_of_scope:
                        df.write(url + "\n")
            except OSError:
                pass

        if out_of_scope:
            print(
                f"WARNING: filtered {len(out_of_scope)} out-of-scope URLs from {input_path}",
                file=sys.stderr,
            )

        return len(in_scope), len(out_of_scope)


# ── Shared manifest resolver (v2.0.7 P0) ─────────────────────────────────
# scope-compile keys the compiled manifest by PROGRAM HANDLE
# (<data_home>/recon/<handle>/scope/compiled_scope.json, mirrored at
# <data_home>/scope/<handle>_compiled_scope.json) while recon/scanner
# sessions key by TARGET. This resolver is the single deterministic bridge
# used verbatim by engine.py, recon_engine.sh and _scope_gate.sh (via the
# --resolve-manifest CLI) so no shell script re-implements the path logic.

class ScopeManifestResolutionError(ValueError):
    """Fail-closed manifest resolution — explicit/env path missing or
    tampered, or an ambiguous auto-match. Callers must abort the run,
    never silently fall back to a weaker scope source."""


def _resolver_data_home(data_home) -> Path:
    if data_home is not None:
        return Path(data_home).expanduser()
    env = (os.environ.get("RHODAWK_HOME") or "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".rhodawk"


def _resolver_recon_dirname(target: str):
    """tools.target_normalize.recon_dirname under either import style."""
    try:
        from tools.target_normalize import recon_dirname
        return recon_dirname
    except ImportError:
        pass
    here = Path(__file__).resolve().parent
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))
    from target_normalize import recon_dirname
    return recon_dirname


def _resolver_load_manifest(path):
    """Load a manifest with require_valid_hash=True (tamper detection).

    Raises ScopeManifestResolutionError on any failure so an authoritative
    path that is missing/tampered fails closed instead of falling back."""
    try:
        from contracts.scope import CompiledScopeManifest
    except ImportError:
        pkg_parent = Path(__file__).resolve().parent.parent
        if str(pkg_parent) not in sys.path:
            sys.path.insert(0, str(pkg_parent))
        from contracts.scope import CompiledScopeManifest
    try:
        return CompiledScopeManifest.load(str(path), require_valid_hash=True)
    except FileNotFoundError:
        raise ScopeManifestResolutionError(
            f"scope manifest not found: {path}") from None
    except ValueError as exc:
        raise ScopeManifestResolutionError(
            f"scope manifest failed SHA-256 integrity validation: {path} "
            f"({exc})") from None
    except OSError as exc:
        raise ScopeManifestResolutionError(
            f"scope manifest unreadable: {path} ({exc})") from None


def _prefers_primary(a: Path, b: Path) -> bool:
    """True when a is the primary recon/<handle>/scope/... copy and b is not
    (the mirror under <data_home>/scope/*_compiled_scope.json loses)."""
    a_primary = "recon" in a.parts and a.name == "compiled_scope.json"
    b_primary = "recon" in b.parts and b.name == "compiled_scope.json"
    if a_primary != b_primary:
        return a_primary
    return len(a.parts) <= len(b.parts)  # shallower path wins as tiebreak


def resolve_scope_manifest(target: str, explicit_manifest: str | None = None,
                           data_home=None,
                           flag_hint: str = "--scope-manifest") -> "tuple[Path | None, str]":
    """Deterministically resolve the compiled scope manifest for a target.

    Precedence (fail closed — a listed authority is never silently skipped):
      (a) explicit_manifest (--scope-manifest): missing/tampered raises
          ScopeManifestResolutionError immediately, never falls back;
      (b) $RHODAWK_SCOPE_MANIFEST: same fail-closed contract;
      (c) target-derived <data_home>/recon/<recon_dirname(target)>/scope/
          compiled_scope.json when it exists (integrity enforced);
      (d) program-handle auto-match: every manifest under
          <data_home>/recon/*/scope/ and <data_home>/scope/*_compiled_scope.json
          is loaded with require_valid_hash=True (tampered candidates are
          ignored — unless ONLY tampered candidates exist, which fails
          closed) and matched via ScopeChecker.from_manifest(m).is_in_scope(target).
          Exactly one unique manifest (deduplicated by manifest_sha256,
          preferring the primary recon copy over the mirror) is returned
          cleanly; more than one distinct manifest raises an actionable
          ambiguity error naming the matching paths.

    flag_hint names the CLI flag the CALLER accepts, so each entrypoint
    (rhodawk vs rhodawk-agent) points at the flag it actually has.

    Returns (path_or_None, note). (None, "no matching manifest found")
    means no authority applied — callers keep their fail-closed default.
    """
    home = _resolver_data_home(data_home)
    target = str(target or "").strip()

    # (a) explicit flag
    if explicit_manifest:
        p = Path(str(explicit_manifest)).expanduser()
        if not p.is_file():
            raise ScopeManifestResolutionError(
                f"--scope-manifest not found: {p} (fail-closed, never falls back)")
        _resolver_load_manifest(p)
        return p, "explicit --scope-manifest"

    # (b) environment variable
    env_manifest = (os.environ.get("RHODAWK_SCOPE_MANIFEST") or "").strip()
    if env_manifest:
        p = Path(env_manifest).expanduser()
        if not p.is_file():
            raise ScopeManifestResolutionError(
                f"$RHODAWK_SCOPE_MANIFEST not found: {p} "
                "(fail-closed, never falls back)")
        _resolver_load_manifest(p)
        return p, "$RHODAWK_SCOPE_MANIFEST"

    if not target:
        return None, "no matching manifest found (empty target)"

    # (c) target-derived default location
    try:
        recon_dirname = _resolver_recon_dirname(target)
    except ImportError:
        recon_dirname = None
    if recon_dirname is not None:
        dirname = recon_dirname(target)
        if dirname:
            derived = home / "recon" / dirname / "scope" / "compiled_scope.json"
            if derived.is_file():
                _resolver_load_manifest(derived)
                return derived, f"target-derived ({dirname})"

    # (d) program-handle auto-match under the data home
    candidates: list = []
    seen: set = set()
    for pattern in ("recon/*/scope/compiled_scope.json",
                    "scope/*_compiled_scope.json"):
        try:
            for found in sorted(home.glob(pattern)):
                try:
                    key = str(found.resolve())
                except OSError:
                    key = str(found)
                if key not in seen:
                    seen.add(key)
                    candidates.append(found)
        except OSError:
            continue
    if not candidates:
        return None, "no matching manifest found"

    matches: list = []
    tampered: list = []
    for cand in candidates:
        try:
            manifest = _resolver_load_manifest(cand)
        except ScopeManifestResolutionError:
            tampered.append(str(cand))
            continue
        try:
            # PR47 (fix 4): auto-discovery probes EVERY manifest under the
            # data home. Pattern-construction warnings from UNRELATED
            # manifests that do not cover this target are pure stderr noise
            # on every run (a host with many program handles printed dozens
            # of "WARNING: scope checker ..." lines on an unrelated target).
            # Suppress the probe pass: fail-closed semantics are untouched
            # (SHA-256 tamper handling and the ambiguity block below are
            # unchanged) and explicit authorities never reach this loop.
            with suppressed_pattern_warnings():
                if ScopeChecker.from_manifest(manifest).is_in_scope(target):
                    matches.append((cand, manifest))
        except (ValueError, ScopeError):
            # unusable/tampered-at-construction manifest: not a match
            tampered.append(str(cand))
            continue

    if not matches:
        if tampered:
            raise ScopeManifestResolutionError(
                "candidate scope manifest(s) failed SHA-256 integrity "
                "validation: " + ", ".join(sorted(tampered)))
        return None, "no matching manifest found"

    # Deduplicate by manifest_sha256; the primary recon/<handle>/scope copy
    # wins over its mirror so the returned path is the canonical artifact.
    by_hash: dict = {}
    for cand, manifest in matches:
        h = manifest.manifest_sha256
        keep = by_hash.get(h)
        if keep is None or _prefers_primary(cand, keep):
            by_hash[h] = cand
    unique = sorted(by_hash.values(), key=str)

    if len(unique) == 1:
        return unique[0], "auto-matched unique manifest covering target"

    raise ScopeManifestResolutionError(
        f"{len(unique)} distinct compiled scope manifests cover '{target}': "
        + ", ".join(str(p) for p in unique)
        + f" — pass {flag_hint} <path> to disambiguate (fail-closed)")


def _split_patterns(values: list[str]) -> list[str]:
    """Expand comma-separated CLI pattern args while preserving order."""
    patterns: list[str] = []
    for value in values:
        for part in value.split(","):
            part = part.strip()
            if part:
                patterns.append(part)
    return patterns


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministically check assets against bug bounty scope.",
        epilog=("exit codes: 0 = in scope, 2 = out of scope, 3 = manifest "
                "missing/tampered/unusable (fail closed)"),
    )
    parser.add_argument("asset", nargs="?", help="URL or hostname to check")
    parser.add_argument(
        "--check",
        dest="asset_alias",
        default=None,
        help="same as the positional asset (scripting-friendly form: "
             "--manifest <path> --check <target>)",
    )
    parser.add_argument(
        "--resolve-manifest",
        dest="resolve_manifest",
        default=None,
        metavar="TARGET",
        help="resolve the compiled scope manifest for TARGET (explicit "
             "--manifest flag, $RHODAWK_SCOPE_MANIFEST, the target-derived "
             "path, then a unique program-handle auto-match under "
             "$RHODAWK_HOME) and print the resolved path. Exit codes: "
             "0 = resolved, 2 = no matching manifest, 3 = fail closed "
             "(missing/tampered authority or ambiguous match). This is the "
             "single resolver recon_engine.sh and _scope_gate.sh call.",
    )
    parser.add_argument(
        "--forbidden-target-check",
        dest="forbidden_target_check",
        default=None,
        metavar="TARGET",
        help="exit 0 when TARGET is a link-local/cloud metadata endpoint "
             "(169.254.0.0/16, fe80::/10, fd00:ec2::254, "
             "metadata.google.internal — forbidden scan target, v2.1.4 "
             "Bug #2); exit 1 otherwise. Shared by engine.py pre-flight, "
             "recon_engine.sh and _scope_gate.sh so the gates never disagree.",
    )
    parser.add_argument(
        "--manifest",
        default=None,
        help="Path to a compiled_scope.json manifest (Commit 2 artifact). "
             "Allow/exclude patterns and excluded classes are taken from the "
             "manifest (SHA-256 verified; tampered manifests fail with exit 3) "
             "instead of --domain/--exclude-domain flags.",
    )
    parser.add_argument(
        "--domain",
        "-d",
        action="append",
        default=[],
        help="Allowed domain pattern. Repeat or comma-separate, e.g. target.com,*.target.com",
    )
    parser.add_argument(
        "--exclude-domain",
        "-x",
        action="append",
        default=[],
        help="Excluded domain pattern. Repeat or comma-separate.",
    )
    parser.add_argument(
        "--exclude-class",
        action="append",
        default=[],
        help="Excluded vulnerability class. Repeat or comma-separate.",
    )
    parser.add_argument("--vuln-class", help="Optional vulnerability class to check")
    parser.add_argument("--input-file", help="Filter URLs from a file, one per line")
    parser.add_argument(
        "--filter-file",
        dest="filter_file",
        default=None,
        help="alias for --input-file (filter a URL list through the verified "
             "manifest, one URL per line)",
    )
    parser.add_argument("--output", help="Output path for filtered in-scope URLs")
    parser.add_argument("--dropped-file", help="Write the dropped out-of-scope lines "
                                               "here (used by the recon_engine.sh "
                                               "post-enumeration scope filter)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    parser.add_argument("--explain", action="store_true", help="Print the matched rule + reason")
    args = parser.parse_args(argv)

    # Scripting-friendly aliases fold into the canonical options.
    if args.asset_alias and not args.asset:
        args.asset = args.asset_alias
    elif args.asset_alias and args.asset:
        parser.error("pass the target either positionally or via --check, not both")
    if args.filter_file:
        if args.input_file:
            parser.error("--input-file and --filter-file are the same option; pass one")
        args.input_file = args.filter_file

    if args.forbidden_target_check is not None:
        reason = metadata_target_block_reason(args.forbidden_target_check)
        if reason:
            print(f"FORBIDDEN TARGET: {reason}", file=sys.stderr)
            return 0
        return 1

    if args.resolve_manifest is not None:
        try:
            resolved_path, resolved_note = resolve_scope_manifest(
                args.resolve_manifest,
                explicit_manifest=args.manifest or None,
            )
        except ScopeManifestResolutionError as exc:
            print(f"SCOPE BLOCK: {exc}", file=sys.stderr)
            return 3
        if resolved_path is None:
            if args.json:
                print(json.dumps({"resolved": None, "note": resolved_note}))
            return 2
        if args.json:
            print(json.dumps({
                "resolved": str(resolved_path),
                "note": resolved_note,
                "target": args.resolve_manifest,
            }))
        else:
            print(str(resolved_path))
            print(f"[*] scope manifest resolved via {resolved_note}",
                  file=sys.stderr)
        return 0

    domains = _split_patterns(args.domain)
    excluded_domains = _split_patterns(args.exclude_domain)
    excluded_classes = _split_patterns(args.exclude_class)

    # Manifest mode: allow/exclude/classes come from the typed contract. When
    # --domain patterns are ALSO passed alongside --manifest, the manifest wins
    # and the extra patterns are ignored (loudly) — mixing authorities could
    # only widen scope, never narrow it, and this checker must fail closed.
    if args.manifest:
        if domains or excluded_domains:
            _warn(
                "--domain/--exclude-domain patterns are IGNORED when --manifest "
                "is given (the verified manifest is the single authority)"
            )
        try:
            checker = ScopeChecker.from_manifest(args.manifest)
        except (ValueError, OSError) as exc:
            # Fail closed: tampered hash, unreadable/missing file, or a
            # ScopeError from a dangerous pattern inside the manifest.
            # Exit 3 = SCOPE BLOCK (recon_engine.sh treats any non-zero
            # exit from the checker as a hard block; 3 keeps it explicit).
            print(f"SCOPE BLOCK: manifest unusable: {exc}", file=sys.stderr)
            return 3
        domains = list(checker.domains)
        excluded_domains = list(checker.excluded_domains)
        excluded_classes = list(checker.excluded_classes)
    else:
        if not domains:
            parser.error("at least one --domain pattern is required")
        try:
            checker = ScopeChecker(domains, excluded_domains, excluded_classes)
        except ScopeError as exc:
            parser.error(str(exc))

    if not args.asset and not args.input_file and not args.vuln_class \
            and not args.manifest:
        parser.error("provide an asset, --input-file, or --vuln-class")

    result: dict[str, object] = {
        "domains": domains,
        "excluded_domains": excluded_domains,
        "excluded_classes": excluded_classes,
    }
    if args.manifest:
        result["manifest"] = args.manifest
        result["manifest_sha256"] = checker.manifest_sha256
    exit_code = 0

    if args.asset:
        verdict = checker.explain(args.asset)
        in_scope = verdict["in_scope"]
        result["asset"] = args.asset
        result["in_scope"] = in_scope
        result["matched_rule"] = verdict["matched_rule"]
        result["reason"] = verdict["reason"]
        if not in_scope:
            exit_code = 2

    if args.vuln_class:
        allowed = checker.is_vuln_class_allowed(args.vuln_class)
        result["vuln_class"] = args.vuln_class
        result["vuln_class_allowed"] = allowed
        if not allowed:
            exit_code = 2

    if args.input_file:
        try:
            in_count, out_count = checker.filter_file(args.input_file, args.output,
                                                      dropped_path=args.dropped_file)
        except OSError as exc:
            parser.error(str(exc))
        result["input_file"] = args.input_file
        result["output"] = args.output or args.input_file
        result["in_scope_count"] = in_count
        result["out_of_scope_count"] = out_count

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        if "asset" in result:
            verdict_str = "IN SCOPE" if result["in_scope"] else "OUT OF SCOPE"
            print(f"{verdict_str}: {result['asset']}")
            if args.explain:
                print(f"  rule:   {result.get('matched_rule')}")
                print(f"  reason: {result.get('reason')}")
        if "vuln_class" in result:
            verdict_str = "ALLOWED" if result["vuln_class_allowed"] else "EXCLUDED"
            print(f"{verdict_str}: vulnerability class {result['vuln_class']}")
        if "input_file" in result:
            print(
                "Filtered URLs: "
                f"{result['in_scope_count']} in scope, "
                f"{result['out_of_scope_count']} out of scope -> {result['output']}"
            )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
