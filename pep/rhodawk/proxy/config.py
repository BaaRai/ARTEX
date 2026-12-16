# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""config.py — scope-proxy configuration & policy overlay (Component 1).

Everything is dynamic: targets come from the SHA-256-verified
``CompiledScopeManifest``, engagement-specific rules from an optional
``ProxyPolicyOverlay`` JSON (``--policy <path>`` or
``$RHODAWK_PROXY_POLICY_FILE``), deployment knobs from environment
variables / CLI flags. There are ZERO hardcoded real brands, domains,
paths, subnets or RPS values in this module — the default CNAME denylist
holds only generic multi-tenant SaaS base domains kept in sync with
``recon_engine.sh``'s SaaS quarantine list (``SAAS`` tuple), and generic
CDNs that routinely host first-party sites are deliberately NOT defaults
(they can only be added via an explicit overlay).

This module imports cleanly with Python stdlib only (no mitmproxy, no
dnspython) so ``tests/check_wheel_clean.py`` and lightweight core installs
stay clean.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, fields
from pathlib import Path

try:  # package import (pip install / repo root on sys.path)
    from rhodawk._compat import data_home
except ImportError:  # flat layout (pythonpath=rhodawk)
    try:
        from _compat import data_home
    except ImportError:
        def data_home() -> Path:  # last-resort contract mirror
            env = os.environ.get("RHODAWK_HOME") or ""
            if env:
                return Path(env).expanduser()
            return Path.home() / ".rhodawk"

__all__ = [
    "DEFAULT_THIRD_PARTY_CNAME_DENYLIST",
    "DEFAULT_PASSIVE_INTEL_HOSTS",
    "DEFAULT_DNS_UPSTREAM_POOL",
    "ProxyPolicyOverlay",
    "ProxyConfig",
    "PolicyOverlayError",
    "load_policy_overlay",
    "PROXY_TRANSPORT_ENV_VARS",
]

# Multi-tenant SaaS base domains kept in sync with recon_engine.sh's
# `SAAS` quarantine tuple (recon_engine.sh:915-917). Wildcards are anchored
# in dns_guard._matches_denylist: "*.zendesk.com" matches foo.zendesk.com and
# a.b.zendesk.com, never "evilzendesk.com". Generic first-party CDNs
# (*.cloudfront.net, *.amazonaws.com buckets, ...) are NOT defaults — an
# operator must opt in via ProxyPolicyOverlay, because they also host
# legitimate first-party assets of in-scope programs.
DEFAULT_THIRD_PARTY_CNAME_DENYLIST: tuple = (
    "zendesk.com",
    "statuspage.io",
    "freshdesk.com",
    "myworkdayjobs.com",
    "greenhouse.io",
    "lever.co",
    "salesforce.com",
    "shopify.com",
    "github.io",
    "marketo.com",
)

# Transport vars the enclave runner images export and every child needs.
# credentials.safe_scanner_env() preserves them (exact-name allowlist) so a
# proxy-pointed scanner child actually uses the PEP.
PROXY_TRANSPORT_ENV_VARS: tuple = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
)

# v2.2.0 Plane 1b: curated read-only passive-intel / OSINT API preset. These
# hosts are reachable ONLY for GET/HEAD (mutations -> 403
# PASSIVE_INTEL_MUTATION_FORBIDDEN), never receive the mandatory X-Bug-Bounty
# header stamping, and always pass DNSGuard (fail-closed). Operators override
# the whole preset via ``replace_passive_intel_hosts`` or append via
# ``passive_intel_hosts``; ``allow_passive_intel=False`` disables the plane
# entirely. Hosts match anchored (exact or subdomain-of), like the CNAME
# denylist.
DEFAULT_PASSIVE_INTEL_HOSTS: tuple = (
    "crt.sh",
    "web.archive.org",
    "api.github.com",
    "raw.githubusercontent.com",
    "internetdb.shodan.io",
    "api.shodan.io",
    "urlscan.io",
    "otx.alienvault.com",
    "chaos-data.projectdiscovery.io",
    "dns.projectdiscovery.io",
    "index.commoncrawl.org",
    "api.hackertarget.com",
    "rapiddns.io",
    "anubisdb.com",
    "jldc.me",
    "sonar.omnisint.io",
    "ipinfo.io",
    "rdap.arin.net",
    "rdap.ripe.net",
    "rdap.apnic.net",
    "rdap.lacnic.net",
    "rdap.afrinic.net",
)

# v2.2.0 Plane 2 fallback upstream resolver pool, used ONLY when no
# non-loopback upstream can be derived from /etc/resolv.conf (e.g. the
# dual-homed PEP container whose resolv.conf points at a Docker bridge).
# Configurable via $RHODAWK_PROXY_DNS_UPSTREAMS (comma-separated).
DEFAULT_DNS_UPSTREAM_POOL: tuple = ("1.1.1.1", "8.8.8.8", "9.9.9.9")

_ALLOWED_SCHEMES = {"http", "https", "ws", "wss"}
_READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}


class PolicyOverlayError(ValueError):
    """A policy overlay file is unreadable, malformed, or semantically
    invalid. Fail closed: the caller must abort, never run unpoliced."""


def _coerce_str_list(value, key: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
        raise PolicyOverlayError(
            f"policy overlay field {key!r} must be a list of strings")
    return [v.strip() for v in value if v.strip()]


def _coerce_str_dict(value, key: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict) or any(
            not isinstance(k, str) or not isinstance(v, (str, int, float))
            for k, v in value.items()):
        raise PolicyOverlayError(
            f"policy overlay field {key!r} must be an object of string->string")
    # Header names are case-insensitive on the wire but are kept verbatim
    # here so manifest-vs-overlay merging and header stamping preserve the
    # operator's spelling (manifest values still win on conflicts).
    return {str(k).strip(): str(v) for k, v in value.items() if str(k).strip()}


def _coerce_host_path_dict(value, key: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyOverlayError(
            f"policy overlay field {key!r} must be an object of host->list")
    out: dict = {}
    for host, prefixes in value.items():
        host_n = str(host).strip().lower()
        if not host_n:
            continue
        out[host_n] = _coerce_str_list(prefixes, key)
    return out


@dataclass
class ProxyPolicyOverlay:
    """Optional engagement overlay layered on top of the compiled manifest.

    The manifest is ALWAYS the authority: the overlay can only NARROW or
    decorate — it can never raise ``max_rps`` above the manifest value, can
    never add allow hosts, and loopback targets can never be re-enabled
    through a file or env var (only programmatically, for hermetic tests).
    """

    # Static-asset hosts permitted strictly for read-only GET/HEAD/OPTIONS
    # (browser DOM rendering) — never active mutations. e.g. "cdn.example".
    passive_cdn_hosts: list[str] = field(default_factory=list)
    # Global L7 path prefixes blocked across ALL origins. e.g. ["/admin"].
    denied_path_prefixes: list[str] = field(default_factory=list)
    # Host-specific L7 exclusions on shared origins.
    # e.g. {"app.example": ["/admin", "/internal/"]}.
    host_denied_path_prefixes: dict = field(default_factory=dict)
    # HTTP methods blocked by Gate 5. Default ["DELETE"]; an explicit empty
    # list disables the method block (operator's explicit choice).
    destructive_methods: list[str] = field(
        default_factory=lambda: ["DELETE"])
    # Extra IPv4/IPv6 CIDRs blocked alongside manifest-derived exclusions.
    extra_cidr_exclusions: list[str] = field(default_factory=list)
    # Appended to DEFAULT_THIRD_PARTY_CNAME_DENYLIST unless replaced.
    extra_third_party_cname_denylist: list[str] = field(default_factory=list)
    # Operator override replacing the default SaaS denylist entirely.
    replace_third_party_cname_denylist: list = None
    # Extra mandatory request headers; merged with manifest.mandatory_headers
    # (manifest values win on key conflict).
    extra_mandatory_headers: dict = field(default_factory=dict)
    # Optional stricter RPS ceiling — NEVER a loosening:
    # effective_rps = min(manifest.max_rps, override) when both are set.
    max_rps_override: float | None = None
    # Token-bucket capacity multiplier: capacity = max(1.0, effective_rps*b).
    burst_multiplier: float = 1.0
    # STRICTLY False in production. Not env-var honorable: an agent env var
    # must never be able to weaken SSRF protection — only an explicit
    # programmatic ProxyConfig(allow_loopback_targets=True) (hermetic test
    # fixtures) may enable it.
    allow_loopback_targets: bool = False

    # ── v2.2.0 Plane 1b: read-only passive-intel allowlist ──────────────
    # Extra passive-intel hosts APPENDED to the curated default preset
    # (DEFAULT_PASSIVE_INTEL_HOSTS). GET/HEAD only; mutations -> 403.
    passive_intel_hosts: list[str] = field(default_factory=list)
    # Operator override replacing the default passive-intel preset entirely
    # (None = keep the curated default). Never widened by env vars.
    replace_passive_intel_hosts: list = None
    # Master switch for the whole Plane 1b passive-intel allowlist.
    allow_passive_intel: bool = True
    # ── v2.2.0 Plane 1b/3c: explicit OOB collaboration hosts ────────────
    # DEFAULT EMPTY. Populated ONLY via policy overlay / CLI --collab-host /
    # $RHODAWK_COLLAB_HOST (interactsh-style OOB polling). Never a default.
    collab_hosts: list[str] = field(default_factory=list)
    # Extra non-web ports passive-intel hosts may be reached on for L4
    # (Plane 3), e.g. [43] for RDAP/WHOIS. Empty = HTTP ports only.
    passive_intel_l4_extra_ports: list[int] = field(default_factory=list)
    # ── v2.2.0 Plane 3: origin-only non-web-port protection ─────────────
    # Block non-web ports (anything outside 80/443) toward CDN edges.
    cdn_block_non_web_ports: bool = True
    # Extra IPv4/IPv6 CIDRs classified as shared CDN edges (beyond
    # passive_cdn_hosts hosts) for the Plane 3 origin-only port check.
    cdn_edge_cidrs: list[str] = field(default_factory=list)
    # Anchored host suffixes classified as CDN edges, e.g.
    # ["cdn.example.net"] matches x.cdn.example.net.
    cdn_host_suffixes: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.passive_cdn_hosts = _coerce_str_list(
            self.passive_cdn_hosts, "passive_cdn_hosts")
        self.denied_path_prefixes = _coerce_str_list(
            self.denied_path_prefixes, "denied_path_prefixes")
        self.host_denied_path_prefixes = _coerce_host_path_dict(
            self.host_denied_path_prefixes, "host_denied_path_prefixes")
        self.destructive_methods = [m.strip().upper()
                                    for m in _coerce_str_list(
                                        self.destructive_methods,
                                        "destructive_methods")]
        self.extra_cidr_exclusions = _coerce_str_list(
            self.extra_cidr_exclusions, "extra_cidr_exclusions")
        self.extra_third_party_cname_denylist = _coerce_str_list(
            self.extra_third_party_cname_denylist,
            "extra_third_party_cname_denylist")
        if self.replace_third_party_cname_denylist is not None:
            self.replace_third_party_cname_denylist = _coerce_str_list(
                self.replace_third_party_cname_denylist,
                "replace_third_party_cname_denylist")
        self.extra_mandatory_headers = _coerce_str_dict(
            self.extra_mandatory_headers, "extra_mandatory_headers")
        if self.max_rps_override is not None:
            try:
                self.max_rps_override = float(self.max_rps_override)
            except (TypeError, ValueError) as exc:
                raise PolicyOverlayError(
                    "policy overlay max_rps_override must be a number") from exc
            if self.max_rps_override <= 0:
                raise PolicyOverlayError(
                    "policy overlay max_rps_override must be > 0")
        try:
            self.burst_multiplier = float(self.burst_multiplier)
        except (TypeError, ValueError) as exc:
            raise PolicyOverlayError(
                "policy overlay burst_multiplier must be a number") from exc
        if self.burst_multiplier <= 0:
            raise PolicyOverlayError(
                "policy overlay burst_multiplier must be > 0")
        self.allow_loopback_targets = bool(self.allow_loopback_targets)
        # ── v2.2.0 field normalization (fail-closed coercion) ───────────
        self.passive_intel_hosts = [h.strip().lower() for h in _coerce_str_list(
            self.passive_intel_hosts, "passive_intel_hosts") if h.strip()]
        if self.replace_passive_intel_hosts is not None:
            self.replace_passive_intel_hosts = [h.strip().lower() for h in
                                                _coerce_str_list(
                                                    self.replace_passive_intel_hosts,
                                                    "replace_passive_intel_hosts")
                                                if h.strip()]
        self.allow_passive_intel = bool(self.allow_passive_intel)
        self.collab_hosts = [h.strip().lower() for h in _coerce_str_list(
            self.collab_hosts, "collab_hosts") if h.strip()]
        extra_l4 = []
        for port in (self.passive_intel_l4_extra_ports or []):
            try:
                port = int(port)
            except (TypeError, ValueError) as exc:
                raise PolicyOverlayError(
                    "policy overlay passive_intel_l4_extra_ports must be a "
                    "list of integers") from exc
            if not 1 <= port <= 65535:
                raise PolicyOverlayError(
                    f"policy overlay passive_intel_l4_extra_ports entry "
                    f"{port} is not a valid port")
            extra_l4.append(port)
        self.passive_intel_l4_extra_ports = sorted(set(extra_l4))
        self.cdn_block_non_web_ports = bool(self.cdn_block_non_web_ports)
        self.cdn_edge_cidrs = _coerce_str_list(
            self.cdn_edge_cidrs, "cdn_edge_cidrs")
        self.cdn_host_suffixes = [h.strip().lower() for h in _coerce_str_list(
            self.cdn_host_suffixes, "cdn_host_suffixes") if h.strip()]

    @property
    def effective_cname_denylist(self) -> tuple:
        if self.replace_third_party_cname_denylist is not None:
            return tuple(self.replace_third_party_cname_denylist)
        return tuple(DEFAULT_THIRD_PARTY_CNAME_DENYLIST) + tuple(
            self.extra_third_party_cname_denylist)

    def to_dict(self) -> dict:
        return {f.name: getattr(self, f.name) for f in fields(self)}

    @classmethod
    def from_dict(cls, raw: dict) -> "ProxyPolicyOverlay":
        if not isinstance(raw, dict):
            raise PolicyOverlayError("policy overlay JSON must be an object")
        known = {f.name for f in fields(cls)}
        unknown = sorted(set(raw) - known)
        if unknown:
            raise PolicyOverlayError(
                f"unknown policy overlay key(s): {', '.join(unknown)}")
        return cls(**{k: v for k, v in raw.items() if k in known})


def load_policy_overlay(path) -> ProxyPolicyOverlay:
    """Load + validate a ProxyPolicyOverlay JSON file. Fail closed."""
    p = Path(str(path)).expanduser()
    if not p.is_file():
        raise PolicyOverlayError(f"policy overlay file not found: {p}")
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyOverlayError(
            f"policy overlay {p} is not valid JSON: {exc}") from exc
    return ProxyPolicyOverlay.from_dict(raw)


@dataclass
class ProxyConfig:
    """Deployment configuration for one PEP instance.

    ``manifest_path`` is REQUIRED and always re-verified (SHA-256) when the
    policy engine boots — a missing or tampered manifest fails closed.
    All host paths derive from ``rhodawk._compat.data_home()`` (``$RHODAWK_HOME``,
    default ``~/.rhodawk``); Docker deployment overrides them purely via
    environment variables through :meth:`from_env`.
    """

    manifest_path: Path                      # REQUIRED, fail-closed
    policy_path: Path | None = None
    audit_log_path: Path = None              # default set in __post_init__
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    dns_timeout: float = 2.0
    max_cname_hops: int = 8
    fsync_audit: bool = True
    # ── v2.2.0 3-Plane supervisor knobs ─────────────────────────────────
    # Plane 2 upstream resolvers (empty = derive from /etc/resolv.conf
    # non-loopback nameservers, else DEFAULT_DNS_UPSTREAM_POOL).
    dns_upstreams: tuple = ()
    dns_listen_port: int = 53
    socks_listen_port: int = 1080

    def __post_init__(self):
        self.manifest_path = Path(str(self.manifest_path)).expanduser()
        if not str(self.manifest_path):
            raise ValueError("ProxyConfig.manifest_path is required")
        if self.policy_path is not None:
            self.policy_path = Path(str(self.policy_path)).expanduser()
        if self.audit_log_path is None:
            handle = self.program_handle() or "default"
            self.audit_log_path = (data_home() / "proxy" / handle
                                   / "audit" / "audit_chain.jsonl")
        self.audit_log_path = Path(str(self.audit_log_path)).expanduser()
        self.listen_host = str(self.listen_host)
        self.listen_port = int(self.listen_port)
        self.dns_timeout = float(self.dns_timeout)
        self.max_cname_hops = int(self.max_cname_hops)
        self.fsync_audit = bool(self.fsync_audit)
        self.dns_upstreams = tuple(
            str(u).strip() for u in (self.dns_upstreams or ()) if str(u).strip())
        self.dns_listen_port = int(self.dns_listen_port)
        self.socks_listen_port = int(self.socks_listen_port)

    def program_handle(self) -> str:
        """Program handle inferred from the manifest filename conventions:
        ``<data_home>/recon/<handle>/scope/compiled_scope.json`` or
        ``<data_home>/scope/<handle>_compiled_scope.json``; else ""."""
        try:
            parts = self.manifest_path.parts
            if "recon" in parts:
                i = parts.index("recon")
                if i + 1 < len(parts):
                    return parts[i + 1]
            name = self.manifest_path.name
            if name.endswith("_compiled_scope.json"):
                return name[: -len("_compiled_scope.json")]
        except (ValueError, OSError):
            pass
        return ""

    @classmethod
    def from_env(cls, manifest_path=None, policy_path=None,
                 audit_log_path=None) -> "ProxyConfig":
        """Environment-driven factory for the Docker PEP container.

        Zero hardcoded paths: everything comes from
        ``$RHODAWK_SCOPE_MANIFEST`` / ``$RHODAWK_PROXY_POLICY_FILE`` /
        ``$RHODAWK_PROXY_AUDIT_LOG`` / ``$RHODAWK_PROXY_BIND_HOST`` /
        ``$RHODAWK_PROXY_PORT`` (with generic, loopback-safe defaults).
        """
        env = os.environ.get
        manifest = manifest_path or env("RHODAWK_SCOPE_MANIFEST") or ""
        if not str(manifest).strip():
            raise ValueError(
                "no scope manifest configured — set $RHODAWK_SCOPE_MANIFEST "
                "or pass manifest_path (fail-closed: the PEP refuses to "
                "boot without a verified manifest)")
        policy = policy_path or env("RHODAWK_PROXY_POLICY_FILE") or None
        audit = audit_log_path or env("RHODAWK_PROXY_AUDIT_LOG") or None
        upstreams_raw = (env("RHODAWK_PROXY_DNS_UPSTREAMS") or "").strip()
        upstreams = tuple(u.strip() for u in upstreams_raw.split(",")
                          if u.strip()) if upstreams_raw else ()
        return cls(
            manifest_path=Path(str(manifest).strip()),
            policy_path=Path(str(policy).strip()) if policy else None,
            audit_log_path=Path(str(audit).strip()) if audit else None,
            listen_host=(env("RHODAWK_PROXY_BIND_HOST") or "127.0.0.1").strip(),
            listen_port=int((env("RHODAWK_PROXY_PORT") or "8080").strip()),
            dns_timeout=float((env("RHODAWK_PROXY_DNS_TIMEOUT") or "2.0").strip()),
            max_cname_hops=int((env("RHODAWK_PROXY_MAX_CNAME_HOPS") or "8").strip()),
            fsync_audit=(env("RHODAWK_PROXY_FSYNC_AUDIT") or "1").strip()
                        not in ("0", "false", "FALSE", "no"),
            dns_upstreams=upstreams,
            dns_listen_port=int(
                (env("RHODAWK_PROXY_DNS_PORT") or "53").strip()),
            socks_listen_port=int(
                (env("RHODAWK_PROXY_SOCKS_PORT") or "1080").strip()),
        )

    def load_overlay(self) -> ProxyPolicyOverlay:
        """Load the configured overlay, or a default empty overlay when
        none is configured.

        Precedence: explicit ``policy_path`` (strict — a missing file is a
        hard error) → ``$RHODAWK_PROXY_POLICY_FILE`` (strict) →
        ``$RHODAWK_PROXY_POLICY_DIR/overlay.json`` (the Docker compose
        mount; an empty mounted dir means the operator chose no overlay,
        which only ever NARROWS — never a fail-open risk)."""
        if self.policy_path is not None:
            return load_policy_overlay(self.policy_path)
        env_policy = (os.environ.get("RHODAWK_PROXY_POLICY_FILE") or "").strip()
        if env_policy:
            return load_policy_overlay(env_policy)
        env_dir = (os.environ.get("RHODAWK_PROXY_POLICY_DIR") or "").strip()
        if env_dir:
            candidate = Path(env_dir).expanduser() / "overlay.json"
            if candidate.is_file():
                return load_policy_overlay(candidate)
            return ProxyPolicyOverlay()   # mounted empty dir = no overlay
        return ProxyPolicyOverlay()
