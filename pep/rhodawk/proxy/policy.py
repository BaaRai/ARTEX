# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""policy.py — the 9-gate pure-Python policy engine (Component 3).

Authorization is loaded STRICTLY from a SHA-256-verified
``CompiledScopeManifest`` (loaded via the shared
``tools.scope_checker`` engine — no scope logic is duplicated here) plus
an optional ``ProxyPolicyOverlay``:

  Gate 0 — scheme / port / Host-header vs URL vs SNI anti-smuggling
  Gate 1 — explicit host & CIDR exclusion precedence (always wins)
  Gate 2 — L7 path exclusions (global, host-scoped, manifest-derived)
  Gate 3 — passive static-CDN read-only gate (GET/HEAD/OPTIONS only)
  Gate 4 — structured allowlist match (ScopeChecker / manifest CIDRs)
  Gate 5 — destructive HTTP method firewall (default: DELETE)
  Gate 6 — pre-flight DNS / CNAME / IP classification + IP pinning
  Gate 7 — per-host token-bucket rate limiting (effective_rps)
  Gate 8 — mandatory header stamping (manifest + overlay)
  Gate 9 — response redirect jailbreak prevention

Pure stdlib — runs cleanly without mitmproxy and without dnspython.
"""

from __future__ import annotations

import ipaddress
import posixpath
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

try:  # package import (repo root / installed package on sys.path)
    from rhodawk.proxy.config import (ProxyConfig, ProxyPolicyOverlay,
                                      DEFAULT_PASSIVE_INTEL_HOSTS)
    from rhodawk.proxy.dns_guard import DnsGuard, METADATA_HOSTNAMES
    from rhodawk.tools.scope_checker import ScopeChecker
    from rhodawk.contracts.scope import CompiledScopeManifest
except ImportError:  # flat layout (pythonpath=rhodawk)
    from config import ProxyConfig, ProxyPolicyOverlay, \
        DEFAULT_PASSIVE_INTEL_HOSTS
    from dns_guard import DnsGuard, METADATA_HOSTNAMES
    from tools.scope_checker import ScopeChecker
    from contracts.scope import CompiledScopeManifest

__all__ = [
    "TokenBucket",
    "ProxyRequestContext",
    "PolicyDecision",
    "ProxyPolicyEngine",
    "normalize_request_path",
    "path_prefix_denies",
    "ALLOWED_SCHEMES",
    "REDIRECT_STATUS_CODES",
]

ALLOWED_SCHEMES = {"http", "https", "ws", "wss"}
REDIRECT_SCHEMES = {"http", "https"}
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
_PASSIVE_READ_METHODS = {"GET", "HEAD", "OPTIONS"}
# Plane 1b (v2.2.0): passive-intel OSINT APIs are strictly GET/HEAD — even
# OPTIONS is refused (it is never needed for read-only recon feeds).
_PASSIVE_INTEL_READ_METHODS = {"GET", "HEAD"}
_DEFAULT_PORT = {"https": 443, "wss": 443, "http": 80, "ws": 80}
_L4_WEB_PORTS = (80, 443)


def normalize_request_path(raw_path: str) -> str:
    """Canonical L7 path for prefix matching.

    Strips query+fragment, iteratively URL-decodes (2 passes — defeats
    ``%252e%252e`` double encoding), collapses ``//`` and normalizes via
    ``posixpath.normpath`` while preserving the leading slash and trailing
    slash semantics, so ``/./admin``, ``/public/../admin``, ``/%61dmin``
    and ``//admin`` all become ``/admin``.
    """
    if raw_path is None:
        return "/"
    p = str(raw_path)
    if "://" in p and not p.startswith("/"):
        # Full URL pasted in: reduce to its path.
        try:
            p = urllib.parse.urlsplit(p).path or "/"
        except ValueError:
            p = "/"
    p = p.split("?", 1)[0].split("#", 1)[0]
    prev = None
    for _ in range(2):  # catch double-encoded payloads
        if p == prev:
            break
        prev = p
        p = urllib.parse.unquote(p)
    while "//" in p:
        p = p.replace("//", "/")
    if not p.startswith("/"):
        p = "/" + p
    had_trailing = p.endswith("/")
    p = posixpath.normpath(p)
    if not p.startswith("/"):
        p = "/" + p
    if had_trailing and not p.endswith("/"):
        p += "/"
    return p


def path_prefix_denies(path: str, prefix: str) -> bool:
    """Segment-boundary prefix match: ``/admin`` denies ``/admin`` and
    ``/admin/x`` but never ``/admincorp``."""
    prefix = str(prefix or "").strip()
    if not prefix:
        return False
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    prefix = prefix.rstrip("/") or "/"
    if prefix == "/":
        return True  # an explicit "/" prefix denies everything
    return path == prefix or path.startswith(prefix + "/")


class TokenBucket:
    """Thread-safe per-host token bucket (monotonic clock).

    ``try_consume()`` returns ``(allowed, retry_after_sec)``.
    """

    def __init__(self, rate: float, capacity: float):
        self.rate = max(float(rate), 0.000001)
        self.capacity = max(1.0, float(capacity))
        self._tokens = self.capacity
        self._updated = time.monotonic()
        self._lock = threading.Lock()

    def try_consume(self, tokens: float = 1.0) -> tuple:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._updated
            self._tokens = min(self.capacity,
                               self._tokens + elapsed * self.rate)
            self._updated = now
            if self._tokens >= tokens:
                self._tokens -= tokens
                return (True, 0.0)
            retry_after = (tokens - self._tokens) / self.rate
            return (False, max(retry_after, 0.001))

    @property
    def tokens(self) -> float:
        with self._lock:
            return self._tokens


@dataclass
class ProxyRequestContext:
    """One inbound request as observed by the PEP (headers lowercase-keyed)."""

    method: str
    scheme: str
    host: str
    port: int
    path: str                      # raw path (+query) exactly as received
    full_url: str = ""
    headers: dict = field(default_factory=dict)
    client_ip: str = ""
    sni_host: str = ""

    def __post_init__(self):
        self.method = str(self.method or "GET").upper()
        self.scheme = str(self.scheme or "https").lower()
        self.host = str(self.host or "").strip().strip("[]").lower()
        # Substitute the scheme default ONLY for a missing port — a literal
        # 0/-1/70000 must reach Gate 0 verbatim so it fails closed there.
        if self.port is None or self.port == "":
            self.port = _DEFAULT_PORT.get(self.scheme, 443)
        else:
            self.port = int(self.port)
        self.path = str(self.path or "/")
        if not self.full_url:
            self.full_url = f"{self.scheme}://{self.host}{self.path}"


@dataclass
class PolicyDecision:
    """Outcome of a policy evaluation (one gate or the full chain)."""

    allowed: bool
    action: str = "BLOCK"          # ALLOW | BLOCK | BLOCK_REDIRECT | RATE_LIMITED
    status_code: int = 403
    reason: str = ""
    pinned_ip: str | None = None
    cname_chain: list = field(default_factory=list)
    inject_headers: dict = field(default_factory=dict)
    retry_after: float | None = None
    extra: dict = field(default_factory=dict)

    @classmethod
    def allow(cls, reason: str = "IN_SCOPE_VERIFIED", **kw) -> "PolicyDecision":
        return cls(True, "ALLOW", 200, reason, **kw)

    @classmethod
    def block(cls, reason: str, status_code: int = 403, **kw) -> "PolicyDecision":
        return cls(False, "BLOCK", status_code, reason, **kw)


def _is_literal_ip(host: str) -> bool:
    bare = host.strip("[]")
    if not bare:
        return False
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        return False
    return True


def _exclusion_host_part(raw) -> str:
    """The host part of an exclusion pattern, without scheme/port/path —
    used to tell path-bearing exclusions (handled surgically by Gate 2)
    apart from plain host exclusions (handled by the shared checker)."""
    text = str(raw or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    try:
        ipaddress.ip_network(text, strict=False)
        return text  # a CIDR exclusion — verbatim host part
    except ValueError:
        pass
    return text.partition("/")[0].split(":")[0].strip()


class ProxyPolicyEngine:
    """The authoritative 9-gate authorization engine for the PEP."""

    def __init__(self, config: ProxyConfig,
                 overlay: ProxyPolicyOverlay | None = None,
                 allow_doc_ranges: bool = False,
                 resolver=None):
        # ── Manifest integrity enforcement (fail closed at init) ────────
        self.manifest = CompiledScopeManifest.load(
            str(config.manifest_path), require_valid_hash=True)
        self.checker = ScopeChecker.from_manifest(self.manifest)
        self.manifest_path = Path(str(config.manifest_path))
        self.config = config
        self.overlay = overlay if overlay is not None else config.load_overlay()
        if isinstance(self.overlay, dict):
            self.overlay = ProxyPolicyOverlay.from_dict(self.overlay)

        # ── CIDRs: manifest allow + manifest exclude + overlay extras ───
        self.allow_cidrs = _extract_cidrs(self.manifest.allow_patterns)
        self.excluded_cidrs = _extract_cidrs(self.manifest.exclude_patterns) \
            + _extract_cidrs(self.overlay.extra_cidr_exclusions)

        # ── L7 path exclusions already present in the compiled manifest ─
        # Path-bearing exclusion patterns ("app.example/private") are enforced
        # surgically at Gate 2 as host-scoped denied PATH prefixes; the plain
        # host-level checker below therefore receives only the NON-path-bearing
        # exclusions (ScopeChecker's documented host-level semantics would
        # otherwise exclude the whole host, making the L7 gate dead code).
        self.manifest_host_path_exclusions = _extract_host_path_exclusions(
            self.manifest.exclude_patterns)
        self.host_checker = ScopeChecker(
            domains=list(self.manifest.allow_patterns),
            excluded_domains=[raw for raw in self.manifest.exclude_patterns
                              if _exclusion_host_part(raw)
                              not in self.manifest_host_path_exclusions],
        )

        # ── RPS: the overlay can only ever TIGHTEN the manifest ─────────
        manifest_rps = float(self.manifest.max_rps)
        if self.overlay.max_rps_override is not None:
            self.effective_rps = min(manifest_rps,
                                     float(self.overlay.max_rps_override))
        else:
            self.effective_rps = manifest_rps
        self._bucket_capacity = max(
            1.0, self.effective_rps * float(self.overlay.burst_multiplier))

        # ── headers: manifest takes precedence on key conflict ──────────
        self.effective_mandatory_headers = {
            **self.overlay.extra_mandatory_headers,
            **dict(self.manifest.mandatory_headers or {}),
        }

        # ── gates ───────────────────────────────────────────────────────
        self.passive_cdn_hosts = {h.strip().lower()
                                  for h in self.overlay.passive_cdn_hosts
                                  if h.strip()}
        self.destructive_methods = set(self.overlay.destructive_methods)
        self.dns_guard = DnsGuard(
            scope_checker=self.host_checker,
            excluded_cidrs=self.excluded_cidrs,
            cname_denylist=self.overlay.effective_cname_denylist,
            allow_loopback=bool(self.overlay.allow_loopback_targets),
            allow_doc_ranges=bool(allow_doc_ranges),
            max_cname_hops=config.max_cname_hops,
            dns_timeout=config.dns_timeout,
            resolver=resolver,
        )
        self._buckets: dict = {}
        self._bucket_lock = threading.Lock()

        # ── v2.2.0 3-Plane sets (Plane 1b / 2 / 3) ──────────────────────
        # Effective passive-intel allowlist: the curated preset (or the
        # operator's explicit replacement) plus overlay additions. Never
        # widened by an environment variable — the manifest/overlay only.
        if self.overlay.allow_passive_intel:
            preset = (self.overlay.replace_passive_intel_hosts
                      if self.overlay.replace_passive_intel_hosts is not None
                      else list(DEFAULT_PASSIVE_INTEL_HOSTS))
            self.passive_intel_hosts_all: tuple = tuple(
                dict.fromkeys([*(h.strip().lower() for h in preset if h.strip()),
                               *self.overlay.passive_intel_hosts]))
        else:
            self.passive_intel_hosts_all = ()
        self.collab_hosts_all: tuple = tuple(
            dict.fromkeys(self.overlay.collab_hosts))
        self._cdn_edge_cidrs = _extract_cidrs(self.overlay.cdn_edge_cidrs)

    # ── rate limiting ────────────────────────────────────────────────────

    def _bucket_for(self, host: str) -> TokenBucket:
        with self._bucket_lock:
            bucket = self._buckets.get(host)
            if bucket is None:
                bucket = TokenBucket(self.effective_rps, self._bucket_capacity)
                self._buckets[host] = bucket
            return bucket

    # ── shared gate helpers ──────────────────────────────────────────────

    def _gate1_excluded(self, host: str) -> str | None:
        """Explicit exclusion match → the exclusion pattern (else None)."""
        host = host.strip().strip("[]").lower()
        if _is_literal_ip(host):
            ip = ipaddress.ip_address(host.strip("[]"))
            for net in self.excluded_cidrs:
                try:
                    if ip in net:
                        return str(net)
                except TypeError:
                    continue
            return None
        try:
            expl = self.host_checker.explain(f"https://{host}/")
        except Exception:
            return "unparseable-host"
        if expl.get("in_scope"):
            return None
        rule = expl.get("matched_rule")
        if rule and "matches exclusion" in (expl.get("reason") or ""):
            return str(rule)
        return None

    def _gate4_allowlisted(self, scheme: str, host: str, path: str) -> bool:
        """Structured allowlist: ScopeChecker on the full URL, or a literal
        IP inside a manifest allow CIDR."""
        host = host.strip().strip("[]").lower()
        if _is_literal_ip(host):
            ip = ipaddress.ip_address(host)
            for net in self.allow_cidrs:
                try:
                    if ip in net:
                        return True
                except TypeError:
                    continue
            return False
        return bool(self.host_checker.is_in_scope(f"{scheme}://{host}{path}"))

    def _gate2_denied_prefix(self, host: str, raw_path: str) -> str | None:
        """Normalized-path exclusion across global, host-scoped and
        manifest-derived prefix sets. Returns the matched prefix."""
        norm = normalize_request_path(raw_path)
        host = host.strip().strip("[]").lower()
        for prefix in self.overlay.denied_path_prefixes:
            if path_prefix_denies(norm, prefix):
                return str(prefix)
        for prefix in self.manifest_host_path_exclusions.get(host, []):
            if path_prefix_denies(norm, prefix):
                return str(prefix)
        for prefix in self.overlay.host_denied_path_prefixes.get(host, []):
            if path_prefix_denies(norm, prefix):
                return str(prefix)
        return None

    def _gate0_valid(self, ctx: ProxyRequestContext) -> str | None:
        """Scheme, port and Host/SNI anti-smuggling checks (None = ok)."""
        if ctx.scheme not in ALLOWED_SCHEMES:
            return f"SCHEME_NOT_ALLOWED:{ctx.scheme}"
        if not (1 <= int(ctx.port) <= 65535):
            return f"INVALID_PORT:{ctx.port}"
        host_header = (ctx.headers or {}).get("host") or ""
        if host_header.strip():
            hh = host_header.strip().lower()
            if hh.startswith("["):
                hh_host = hh.split("]", 1)[0].lstrip("[")
            elif ":" in hh and hh.rsplit(":", 1)[1].isdigit():
                hh_host = hh.rsplit(":", 1)[0]
            else:
                hh_host = hh
            if hh_host.strip("[]") != ctx.host:
                return f"HOST_HEADER_MISMATCH:{hh_host}"
        sni = (ctx.sni_host or "").strip().strip("[]").lower()
        if sni and sni != ctx.host:
            return f"SNI_HOST_MISMATCH:{sni}"
        return None

    def _authorize_target(self, ctx: ProxyRequestContext,
                          do_dns: bool = True,
                          allow_connect_planes: bool = False) -> PolicyDecision:
        """Gates 1→2→3→4→6 for a target (used by CONNECT and redirects).

        v2.3.3 follow-up 2: ``allow_connect_planes=True`` — set ONLY by
        :meth:`evaluate_connect` — additionally exempts the read-only
        recon planes (passive-CDN hosts, Plane 1b passive-intel hosts,
        Plane 1b/3c collab hosts) from the Gate 4 allowlist rejection.
        Without it every HTTPS passive-intel call died AT the CONNECT
        tunnel (``CONNECT crt.sh:443`` → ``HOST_NOT_IN_ALLOWLIST``) before
        Gate 3b could enforce its read-only rules on the decrypted request.
        Invariants:
          * Gate 1 (exclusions) already returned above — an EXCLUDED host
            can never ride the passive-intel/collab exemption;
          * redirects call with ``allow_connect_planes=False`` — an in-scope
            target can NEVER 30x into crt.sh / api.github.com / a collab
            host;
          * Gate 6 (DNS guard) below STILL runs for every exempt host —
            the exemption only opens the allowlist gate, never the
            private/IMDS/CNAME/IP-safety gate."""
        # Gate 1 — exclusions always win.
        excl = self._gate1_excluded(ctx.host)
        if excl:
            return PolicyDecision.block(f"EXPLICIT_SCOPE_EXCLUSION:{ctx.host}",
                                        extra={"matched_rule": excl})
        # Gate 2 — L7 path exclusions.
        denied = self._gate2_denied_prefix(ctx.host, ctx.path)
        if denied:
            return PolicyDecision.block(f"EXCLUDED_L7_PATH:{denied}")
        # Gate 3 — passive CDN hosts skip the allowlist (read-only enforced
        # per-request by the caller's Gate 3). CONNECT-only: passive-intel
        # and collab hosts join the exemption (category recorded for audit).
        connect_extra: dict | None = None
        connect_exempt = ctx.host in self.passive_cdn_hosts
        if not connect_exempt and allow_connect_planes:
            pi_rule = self._passive_intel_match(ctx.host)
            if pi_rule:
                connect_exempt = True
                connect_extra = {"category": "passive_intel",
                                 "matched_rule": pi_rule}
            else:
                col_rule = self._collab_match(ctx.host)
                if col_rule:
                    connect_exempt = True
                    connect_extra = {"category": "collab",
                                     "matched_rule": col_rule}
        if not connect_exempt:
            # Gate 4 — structured allowlist.
            if not self._gate4_allowlisted(ctx.scheme, ctx.host, ctx.path):
                return PolicyDecision.block(f"HOST_NOT_IN_ALLOWLIST:{ctx.host}")
        # Gate 6 — pre-flight DNS/CNAME/IP safety + pinning (ALSO for the
        # CONNECT-exempt planes — fail closed on SSRF/rebinding).
        if do_dns:
            dns_res = self.dns_guard.verify_host(ctx.host)
            if not dns_res.allowed:
                return PolicyDecision.block(
                    dns_res.reason,
                    cname_chain=list(dns_res.cname_chain),
                    extra=dict(connect_extra or {},
                               **{"cname_chain": list(dns_res.cname_chain),
                                  "resolved_ips": list(dns_res.resolved_ips)}))
            return PolicyDecision.allow(
                "IN_SCOPE_VERIFIED",
                pinned_ip=dns_res.pinned_ip,
                cname_chain=list(dns_res.cname_chain),
                extra=connect_extra)
        return PolicyDecision.allow("IN_SCOPE_VERIFIED")

    # ── v2.2.0 Plane 1b / 2 / 3 shared matchers & gates ──────────────────

    @staticmethod
    def _host_matches(host: str, entries) -> str | None:
        """Anchored host match: exact or subdomain-of. Returns the matched
        entry (else None). Never a substring match."""
        host_n = str(host or "").strip().strip("[]").lower().rstrip(".")
        if not host_n:
            return None
        for entry in entries or ():
            base = str(entry).strip().strip("[]").lower().rstrip(".")
            if base and (host_n == base or host_n.endswith("." + base)):
                return str(entry)
        return None

    def _passive_intel_match(self, host: str) -> str | None:
        if not self.overlay.allow_passive_intel:
            return None
        return self._host_matches(host, self.passive_intel_hosts_all)

    def _collab_match(self, host: str) -> str | None:
        return self._host_matches(host, self.collab_hosts_all)

    def _cdn_edge_match(self, host: str, pinned_ip: str | None) -> bool:
        """True when host/pinned IP is a shared CDN edge (overlay suffixes,
        CIDRs, or the read-only passive-CDN host list)."""
        if not self.overlay.cdn_block_non_web_ports:
            return False
        host_n = str(host or "").strip().strip("[]").lower().rstrip(".")
        if host_n and host_n in self.passive_cdn_hosts:
            return True
        if host_n:
            for suffix in self.overlay.cdn_host_suffixes:
                base = str(suffix).strip().lower().lstrip(".")
                if base and (host_n == base or host_n.endswith("." + base)):
                    return True
        if pinned_ip:
            try:
                ip = ipaddress.ip_address(str(pinned_ip).strip("[]"))
            except ValueError:
                ip = None
            if ip is not None:
                for net in self._cdn_edge_cidrs:
                    try:
                        if ip in net:
                            return True
                    except TypeError:
                        continue
        return False

    def is_dns_query_allowed(self, qname: str) -> tuple:
        """Plane 2 (v2.2.0) query-time gate — runs BEFORE any upstream DNS
        packet leaves the proxy.

        Returns ``(allowed, block_reason)``. Manifest exclusions ALWAYS win
        (REFUSED even when the name also appears in passive intel or collab
        hosts); allowed sets are: manifest allow_patterns, the enabled
        passive-intel allowlist, passive CDN hosts, and explicitly
        configured collab hosts. Anything else (including DNS-exfil domains)
        is REFUSED with reason ``OUT_OF_SCOPE_DNS:<qname>``."""
        qname = str(qname or "").strip().strip("[]").lower().rstrip(".")
        if not qname:
            return (False, "OUT_OF_SCOPE_DNS:empty")
        if qname in METADATA_HOSTNAMES:
            return (False, f"BLOCKED_METADATA_HOST:{qname}")
        # Exclusions ALWAYS win.
        excl = self._gate1_excluded(qname)
        if excl:
            return (False, f"EXPLICIT_SCOPE_EXCLUSION:{qname}")
        # Structured allowlist (manifest allow_patterns, wildcard-aware).
        try:
            if self.host_checker.is_in_scope(f"https://{qname}/"):
                return (True, "")
        except Exception:
            pass
        if self._passive_intel_match(qname):
            return (True, "")
        if qname in self.passive_cdn_hosts:
            return (True, "")
        if self.collab_hosts_all and self._collab_match(qname):
            return (True, "")
        return (False, f"OUT_OF_SCOPE_DNS:{qname}")

    def evaluate_l4_connect(self, host: str, port,
                            client_ip: str = "") -> PolicyDecision:
        """Plane 3 (v2.2.0) pre-connect gate for SOCKS5 CONNECT — runs
        BEFORE any outbound TCP socket is opened.

        Gate order: exclusions ALWAYS win → allowlist (manifest patterns /
        allow CIDRs, or passive-intel/collab hosts on their allowed ports)
        → DNSGuard verification + IP pinning (the caller connects to
        ``(pinned_ip, port)`` so L4 DNS rebinding is impossible) →
        origin-only CDN non-web-port protection → per-host token bucket."""
        host = str(host or "").strip().strip("[]").lower().rstrip(".")
        try:
            port = int(port)
        except (TypeError, ValueError):
            return PolicyDecision.block(f"INVALID_PORT:{port}", extra={"plane": "l4"})
        if not (1 <= port <= 65535):
            return PolicyDecision.block(f"INVALID_PORT:{port}", extra={"plane": "l4"})
        if not host:
            return PolicyDecision.block("EMPTY_L4_AUTHORITY", extra={"plane": "l4"})
        plane_extra = {"plane": "l4"}
        # Exclusions ALWAYS win (handles literal IPs via excluded CIDRs).
        excl = self._gate1_excluded(host)
        if excl:
            return PolicyDecision.block(
                f"EXPLICIT_SCOPE_EXCLUSION:{host}",
                extra={**plane_extra, "matched_rule": excl})
        # Cheap allowlist-class checks BEFORE any DNS resolution.
        pi_rule = self._passive_intel_match(host)
        col_rule = self._collab_match(host)
        if pi_rule:
            allowed_ports = set(_L4_WEB_PORTS) | set(
                self.overlay.passive_intel_l4_extra_ports)
            if port not in allowed_ports:
                return PolicyDecision.block(
                    f"PASSIVE_INTEL_L4_PORT_FORBIDDEN:{port}",
                    extra={**plane_extra, "category": "passive_intel",
                           "matched_rule": pi_rule})
        elif col_rule:
            if port not in _L4_WEB_PORTS:
                return PolicyDecision.block(
                    f"COLLAB_L4_PORT_FORBIDDEN:{port}",
                    extra={**plane_extra, "category": "collab",
                           "matched_rule": col_rule})
        elif not self._gate4_allowlisted("https", host, "/"):
            return PolicyDecision.block(
                f"HOST_NOT_IN_ALLOWLIST:{host}", extra=plane_extra)
        # DNSGuard verification + pinning (literal IPs classify without
        # DNS; domains resolve through the injectable resolver seam).
        dns_res = self.dns_guard.verify_host(host)
        if not dns_res.allowed:
            return PolicyDecision.block(
                dns_res.reason,
                cname_chain=list(dns_res.cname_chain),
                extra={**plane_extra,
                       "cname_chain": list(dns_res.cname_chain),
                       "resolved_ips": list(dns_res.resolved_ips)})
        pinned_ip = dns_res.pinned_ip
        # Origin-only port protection: nmap/tlsx/testssl must never scan a
        # shared CDN edge on a non-web port.
        if port not in _L4_WEB_PORTS and self._cdn_edge_match(host, pinned_ip):
            return PolicyDecision.block(
                "CDN_NON_WEB_PORT_FORBIDDEN",
                extra={**plane_extra, "pinned_ip": pinned_ip})
        # Per-host rate cap (same buckets as Plane 1, L4-namespaced).
        allowed, retry_after = self._bucket_for(f"l4:{host}").try_consume()
        if not allowed:
            return PolicyDecision(
                False, "RATE_LIMITED", 429,
                f"RATE_LIMIT_EXCEEDED:{self.effective_rps:g}_RPS",
                pinned_ip=pinned_ip, retry_after=retry_after,
                extra=plane_extra)
        return PolicyDecision.allow(
            "L4_IN_SCOPE_VERIFIED",
            pinned_ip=pinned_ip,
            cname_chain=list(dns_res.cname_chain),
            extra=plane_extra)

    # ── CONNECT (pre-TLS) ────────────────────────────────────────────────

    def evaluate_connect(self, host: str, port: int,
                         client_ip: str = "") -> PolicyDecision:
        """Authorize a CONNECT tunnel BEFORE any upstream TCP SYN."""
        host = str(host or "").strip().strip("[]").lower()
        port = int(port or 443)
        if not (1 <= port <= 65535):
            return PolicyDecision.block(f"INVALID_PORT:{port}")
        if not host:
            return PolicyDecision.block("EMPTY_CONNECT_AUTHORITY")
        ctx = ProxyRequestContext(method="CONNECT", scheme="https", host=host,
                                  port=port, path="/", headers={},
                                  client_ip=client_ip)
        # v2.3.3 follow-up 2: CONNECT is the ONLY entry that may exempt the
        # read-only recon planes from the Gate 4 allowlist — the decrypted
        # requests inside the tunnel still run the full evaluate_request()
        # chain (Gate 3b: GET/HEAD only for passive-intel, POST/PUT/… →
        # PASSIVE_INTEL_MUTATION_FORBIDDEN; Gate 3c for collab hosts; X-Bug-
        # Bounty headers are NEVER stamped on third-party hosts).
        return self._authorize_target(ctx, do_dns=True,
                                      allow_connect_planes=True)

    # ── full request chain ───────────────────────────────────────────────

    def evaluate_request(self, ctx: ProxyRequestContext) -> PolicyDecision:
        """The full 9-gate request evaluation."""
        # Gate 0
        g0 = self._gate0_valid(ctx)
        if g0:
            return PolicyDecision.block(g0)
        # Gate 1
        excl = self._gate1_excluded(ctx.host)
        if excl:
            return PolicyDecision.block(f"EXPLICIT_SCOPE_EXCLUSION:{ctx.host}",
                                        extra={"matched_rule": excl})
        # Gate 2
        denied = self._gate2_denied_prefix(ctx.host, ctx.path)
        if denied:
            return PolicyDecision.block(f"EXCLUDED_L7_PATH:{denied}")
        # Gate 3 — passive CDN read-only
        if ctx.host in self.passive_cdn_hosts:
            if ctx.method not in _PASSIVE_READ_METHODS:
                return PolicyDecision.block(
                    f"PASSIVE_CDN_MUTATION_FORBIDDEN:{ctx.method}")
        else:
            # Gate 3b — passive intel read-only allowlist (v2.2.0 Plane 1b).
            # Runs AFTER Gates 0/1/2, so an excluded host can NEVER be
            # allowed even if an operator lists it in passive intel.
            pi_rule = self._passive_intel_match(ctx.host)
            if pi_rule:
                if ctx.method not in _PASSIVE_INTEL_READ_METHODS:
                    return PolicyDecision.block(
                        f"PASSIVE_INTEL_MUTATION_FORBIDDEN:{ctx.method}",
                        extra={"category": "passive_intel",
                               "matched_rule": pi_rule})
                # DNSGuard STILL runs — a passive-intel host must never
                # become an SSRF/rebinding primitive (fail closed).
                dns_res = self.dns_guard.verify_host(ctx.host)
                if not dns_res.allowed:
                    return PolicyDecision.block(
                        dns_res.reason,
                        cname_chain=list(dns_res.cname_chain),
                        extra={"category": "passive_intel",
                               "matched_rule": pi_rule,
                               "cname_chain": list(dns_res.cname_chain),
                               "resolved_ips": list(dns_res.resolved_ips)})
                allowed, retry_after = self._bucket_for(ctx.host).try_consume()
                if not allowed:
                    return PolicyDecision(
                        False, "RATE_LIMITED", 429,
                        f"RATE_LIMIT_EXCEEDED:{self.effective_rps:g}_RPS",
                        pinned_ip=dns_res.pinned_ip,
                        retry_after=retry_after,
                        extra={"category": "passive_intel"})
                # NO mandatory-header stamping: X-Bug-Bounty never leaks to
                # third-party OSINT APIs (inject_headers stays empty).
                return PolicyDecision.allow(
                    "PASSIVE_INTEL_READ_OK",
                    pinned_ip=dns_res.pinned_ip,
                    cname_chain=list(dns_res.cname_chain),
                    extra={"category": "passive_intel",
                           "matched_rule": pi_rule})
            # Gate 3c — explicitly-configured OOB collab hosts (default
            # empty; populated only via overlay/CLI/env).
            col_rule = self._collab_match(ctx.host)
            if col_rule:
                dns_res = self.dns_guard.verify_host(ctx.host)
                if not dns_res.allowed:
                    return PolicyDecision.block(
                        dns_res.reason,
                        cname_chain=list(dns_res.cname_chain),
                        extra={"category": "collab",
                               "matched_rule": col_rule,
                               "cname_chain": list(dns_res.cname_chain),
                               "resolved_ips": list(dns_res.resolved_ips)})
                allowed, retry_after = self._bucket_for(ctx.host).try_consume()
                if not allowed:
                    return PolicyDecision(
                        False, "RATE_LIMITED", 429,
                        f"RATE_LIMIT_EXCEEDED:{self.effective_rps:g}_RPS",
                        pinned_ip=dns_res.pinned_ip,
                        retry_after=retry_after,
                        extra={"category": "collab"})
                return PolicyDecision.allow(
                    "COLLAB_HOST_OK",
                    pinned_ip=dns_res.pinned_ip,
                    cname_chain=list(dns_res.cname_chain),
                    extra={"category": "collab", "matched_rule": col_rule})
            # Gate 4 — structured allowlist
            if not self._gate4_allowlisted(ctx.scheme, ctx.host, ctx.path):
                return PolicyDecision.block(f"HOST_NOT_IN_ALLOWLIST:{ctx.host}")
        # Gate 5 — destructive method firewall
        if ctx.method in self.destructive_methods:
            return PolicyDecision.block(f"DESTRUCTIVE_HTTP_VERB_BLOCKED:{ctx.method}")
        # Gate 6 — pre-flight DNS / CNAME / IP pinning
        dns_res = self.dns_guard.verify_host(ctx.host)
        if not dns_res.allowed:
            return PolicyDecision.block(
                dns_res.reason,
                cname_chain=list(dns_res.cname_chain),
                extra={"cname_chain": list(dns_res.cname_chain),
                       "resolved_ips": list(dns_res.resolved_ips)})
        # Gate 7 — per-host token-bucket rate limit
        allowed, retry_after = self._bucket_for(ctx.host).try_consume()
        if not allowed:
            return PolicyDecision(
                False, "RATE_LIMITED", 429,
                f"RATE_LIMIT_EXCEEDED:{self.effective_rps:g}_RPS",
                pinned_ip=dns_res.pinned_ip,
                cname_chain=list(dns_res.cname_chain),
                retry_after=retry_after)
        # Gate 8 — mandatory header stamping
        return PolicyDecision.allow(
            "IN_SCOPE_VERIFIED",
            pinned_ip=dns_res.pinned_ip,
            cname_chain=list(dns_res.cname_chain),
            inject_headers=dict(self.effective_mandatory_headers))

    # ── Gate 9 — redirect jailbreak prevention ───────────────────────────

    def evaluate_redirect(self, source_url: str, status_code: int,
                          location_header: str) -> PolicyDecision:
        status_code = int(status_code or 0)
        location = str(location_header or "").strip()
        if status_code not in REDIRECT_STATUS_CODES or not location:
            return PolicyDecision.allow("NO_REDIRECT_TO_EVALUATE")

        resolved = urllib.parse.urljoin(str(source_url), location)
        try:
            parsed = urllib.parse.urlsplit(resolved)
        except ValueError as exc:
            return PolicyDecision(
                False, "BLOCK_REDIRECT", 403,
                f"OUT_OF_SCOPE_REDIRECT_TARGET:UNPARSEABLE:{type(exc).__name__}",
                extra={"redirect_location": resolved})

        scheme = (parsed.scheme or "").lower()
        if scheme not in REDIRECT_SCHEMES:
            return PolicyDecision(
                False, "BLOCK_REDIRECT", 403,
                f"OUT_OF_SCOPE_REDIRECT_SCHEME:{scheme or 'empty'}",
                extra={"redirect_location": resolved})

        target_host = (parsed.hostname or "").strip().strip("[]").lower()
        if not target_host:
            return PolicyDecision(
                False, "BLOCK_REDIRECT", 403,
                "OUT_OF_SCOPE_REDIRECT_TARGET:NO_HOST",
                extra={"redirect_location": resolved})
        target_port = parsed.port or _DEFAULT_PORT.get(scheme, 80)
        target_path = normalize_request_path(parsed.path or "/")

        ctx = ProxyRequestContext(
            method="GET", scheme=scheme, host=target_host,
            port=target_port, path=target_path, full_url=resolved)
        # allow_connect_planes=False (default, EXPLICIT here): redirects are
        # NEVER exempted — an in-scope target cannot 30x into crt.sh /
        # api.github.com / a collab host and inherit their read-only
        # treatment (Gate 9 stays strict).
        decision = self._authorize_target(ctx, do_dns=True,
                                          allow_connect_planes=False)
        if not decision.allowed:
            return PolicyDecision(
                False, "BLOCK_REDIRECT", 403,
                f"OUT_OF_SCOPE_REDIRECT_TARGET:{decision.reason}",
                extra={"redirect_location": resolved})
        return PolicyDecision.allow(
            "REDIRECT_TARGET_IN_SCOPE",
            pinned_ip=decision.pinned_ip,
            cname_chain=list(decision.cname_chain),
            extra={"redirect_location": resolved})


# ── manifest pattern helpers ─────────────────────────────────────────────────

def _extract_cidrs(patterns) -> tuple:
    """IPv4/IPv6 networks among manifest/overlay patterns (CIDR or single
    IP forms). ``ipaddress.ip_network`` itself rejects anything with letters
    (domains/paths) or an ambiguous encoding — mirroring the shared parser
    semantics in tools/scope_checker._try_ip_network."""
    nets: list = []
    for raw in patterns or ():
        text = str(raw).strip().lower()
        if not text or "*" in text:
            continue
        if "://" in text:
            text = text.split("://", 1)[1]
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def _extract_host_path_exclusions(patterns) -> dict:
    """Host-scoped denied path prefixes from manifest exclude_patterns with
    a path component, e.g. ``app.example/private`` → ``/private`` on
    ``app.example`` (so compiled-manifest L7 exclusions work automatically)."""
    out: dict = {}
    for raw in patterns or ():
        text = str(raw).strip().lower()
        if not text or "*" in text:
            continue
        if "://" in text:
            text = text.split("://", 1)[1]
        if "/" not in text:
            continue
        try:
            ipaddress.ip_network(text, strict=False)
            continue  # a CIDR, not a host/path exclusion
        except ValueError:
            pass
        host, sep, rest = text.partition("/")
        if not sep or not rest:
            continue
        host = host.split(":")[0].strip()
        if not host:
            continue
        path = "/" + rest.lstrip("/")
        out.setdefault(host, [])
        if path not in out[host]:
            out[host].append(path)
    return out
