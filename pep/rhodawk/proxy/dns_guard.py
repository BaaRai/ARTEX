# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""dns_guard.py — pre-flight DNS, CNAME & IP-pinning guard (Component 2).

A production-grade, DNS-rebinding-resistant resolver gate. Every hostname
the proxy is about to touch is verified BEFORE any upstream socket is
opened:

  - literal and resolved IPs are classified (RFC1918 / loopback /
    link-local incl. cloud IMDS / CGNAT / multicast / reserved /
    unspecified / IPv6 ULA+link-local, and IPv4-mapped IPv6 like
    ``::ffff:169.254.169.254`` is unwrapped and BOTH forms are checked);
  - the full CNAME chain is walked (visited-set loop detection, hop cap)
    and every hop is checked against the manifest's structured exclusions
    (via the shared ScopeChecker — no duplicated matching logic) and the
    third-party SaaS denylist (anchored wildcards);
  - every A/AAAA answer must be safe — ONE private IP among public ones
    still blocks the whole host (defeats split-horizon / round-robin);
  - the FIRST verified safe IP is returned as ``pinned_ip`` so the
    upstream TCP connect never re-resolves DNS (TOCTOU elimination).

Resolver backends are injectable (``resolve_cname``/``resolve_ips``
methods) so hermetic tests and ``chaos_egress_test.py --mode hermetic``
run deterministically with zero external DNS queries. The live backend
uses dnspython when installed and falls back to ``socket.getaddrinfo``
otherwise (no CNAME backend then — noted, still fail-closed).
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field

__all__ = [
    "DnsGuardResult",
    "DnsGuard",
    "classify_ip_safety",
    "METADATA_HOSTNAMES",
    "DOCUMENTATION_IP_RANGES",
]

# Cloud metadata / local identity hostnames blocked BEFORE any DNS lookup —
# resolving them is never a legitimate bug-bounty action.
METADATA_HOSTNAMES = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.internal",
    "metadata",
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
})

# RFC 5737 / RFC 3849 documentation ranges. NOT reachable infrastructure —
# safe to relax ONLY when allow_doc_ranges=True, which the hermetic harness
# and unit tests enable programmatically. Never enabled by env var.
DOCUMENTATION_IP_RANGES = (
    ipaddress.ip_network("192.0.2.0/24"),        # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),     # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),      # TEST-NET-3
    ipaddress.ip_network("2001:db8::/32"),       # IPv6 documentation
)

_CGNAT = ipaddress.ip_network("100.64.0.0/10")           # RFC 6598
_RFC1918_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_IPV6_ULA = (ipaddress.ip_network("fc00::/7"),)
_IPV6_LINK_LOCAL = (ipaddress.ip_network("fe80::/10"),)


@dataclass
class DnsGuardResult:
    """Outcome of one ``verify_host`` run."""

    allowed: bool
    reason: str          # deterministic machine-readable code (see module doc)
    pinned_ip: str | None = None       # first verified safe IP (TCP pin)
    resolved_ips: list = field(default_factory=list)   # all verified safe IPs
    cname_chain: list = field(default_factory=list)    # normalized hop chain


def _normalize_host(host: str) -> str:
    host = str(host or "").strip().strip("[]").strip()
    if host.endswith("."):
        host = host[:-1]
    return host.lower()


def _is_documentation_ip(ip_obj) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        mapped = ip_obj.ipv4_mapped
        if mapped is not None:
            ip_obj = mapped
    return any(ip_obj in net for net in DOCUMENTATION_IP_RANGES
               if net.version == ip_obj.version)


def classify_ip_safety(ip_str: str, excluded_cidrs=(),
                       allow_loopback: bool = False,
                       allow_doc_ranges: bool = False) -> tuple:
    """Classify one IP literal. Returns ``(allowed, reason)``.

    ``reason`` is "" when allowed, else a deterministic
    ``BLOCKED_*:<ip>`` code. ``excluded_cidrs`` is an iterable of
    ``ipaddress.ip_network`` objects (IPv4 or IPv6). ``allow_loopback``
    relaxes ONLY 127.0.0.0/8 and ::1 (hermetic test fixtures). When
    ``allow_doc_ranges`` is True the RFC 5737/3849 documentation ranges
    are treated as safe — that flag is set programmatically by tests,
    never by an environment variable.

    IPv4-mapped IPv6 (``::ffff:a.b.c.d``) inspects BOTH the IPv6 address
    and its unwrapped IPv4 form, so ``::ffff:169.254.169.254``,
    ``::ffff:127.0.0.1`` and ``::ffff:10.0.0.1`` are always blocked.
    """
    raw = str(ip_str or "").strip().strip("[]")
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return (False, f"BLOCKED_UNPARSEABLE_IP:{raw}")

    candidates = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        mapped = ip_obj.ipv4_mapped
        if mapped is not None:
            candidates.append(mapped)

    def _classify_form(cand):
        """The address whose properties actually decide. Python 3.10–3.12.3
        classifies IPv4-mapped IPv6 addresses with IPv6 semantics
        (``::ffff:127.0.0.1``.is_loopback is False there) while 3.12.4+
        disagree again — so loopback/doc-range relaxation was
        interpreter-dependent (P1-4, v2.2.2: allow_loopback=True must admit
        ``::ffff:127.0.0.1`` on EVERY supported Python). A mapped address
        carries exactly the semantics of its unwrapped IPv4 form: judge it
        by that form, deterministically."""
        if isinstance(cand, ipaddress.IPv6Address):
            mapped = cand.ipv4_mapped
            if mapped is not None:
                return mapped
        return cand

    for raw_cand in candidates:
        cand = _classify_form(raw_cand)
        relax_doc = allow_doc_ranges and _is_documentation_ip(raw_cand)
        if relax_doc:
            continue
        loopback = cand.is_loopback
        if loopback and allow_loopback:
            continue
        if loopback:
            return (False, f"BLOCKED_NON_PUBLIC_IP:{cand}")
        if cand.is_unspecified:                      # 0.0.0.0 / ::
            return (False, f"BLOCKED_NON_PUBLIC_IP:{cand}")
        if cand.is_multicast or cand.is_reserved:
            return (False, f"BLOCKED_NON_PUBLIC_IP:{cand}")
        if cand.is_link_local:                       # 169.254/16 incl. IMDS
            return (False, f"BLOCKED_NON_PUBLIC_IP:{cand}")
        if cand.version == 4:
            if any(cand in net for net in _RFC1918_V4):
                return (False, f"BLOCKED_NON_PUBLIC_IP:{cand}")
            if cand in _CGNAT:                       # RFC 6598 / Tailscale
                return (False, f"BLOCKED_NON_PUBLIC_IP:{cand}")
        else:
            if any(cand in net for net in _IPV6_ULA):
                return (False, f"BLOCKED_NON_PUBLIC_IP:{cand}")
            if any(cand in net for net in _IPV6_LINK_LOCAL):
                return (False, f"BLOCKED_NON_PUBLIC_IP:{cand}")
        # Belt-and-braces: the stdlib's own private classification also
        # covers 0.0.0.0/8, 100.64/10 (py>=3.13), TEST-NETs and more.
        if cand.is_private:
            return (False, f"BLOCKED_NON_PUBLIC_IP:{cand}")

    # Manifest/policy CIDR exclusions — checked per candidate form so an
    # excluded v4 range also catches ::ffff: forms of it.
    for cand in candidates:
        for net in excluded_cidrs or ():
            try:
                if cand in net:
                    return (False, f"BLOCKED_EXCLUDED_CIDR:{cand}")
            except TypeError:
                continue  # v4 candidate vs v6 network (or vice versa)

    return (True, "")


def _matches_denylist(hostname: str, denylist) -> str | None:
    """Anchored wildcard SaaS matching. ``zendesk.com`` in the denylist
    matches ``foo.zendesk.com`` and ``a.b.zendesk.com`` but NOT
    ``evilzendesk.com`` or ``zendesk.com.evil.invalid``. Returns the
    matched denylist entry or None."""
    host = _normalize_host(hostname)
    if not host:
        return None
    for entry in denylist or ():
        base = _normalize_host(str(entry).lstrip("*").lstrip("."))
        if not base:
            continue
        if host == base or host.endswith("." + base):
            return str(entry)
    return None


# Public alias (tests + future callers reason about the denylist without
# poking at private names).
matches_denylist = _matches_denylist


class DnsGuard:
    """Pre-flight DNS/CNAME/IP gate with IP pinning."""

    def __init__(self,
                 scope_checker=None,
                 excluded_cidrs=(),
                 cname_denylist=(),
                 allow_loopback: bool = False,
                 allow_doc_ranges: bool = False,
                 max_cname_hops: int = 8,
                 dns_timeout: float = 2.0,
                 resolver=None):
        self.checker = scope_checker      # shared ScopeChecker (exclusions)
        self.excluded_cidrs = tuple(excluded_cidrs or ())
        self.cname_denylist = tuple(cname_denylist or ())
        self.allow_loopback = bool(allow_loopback)
        self.allow_doc_ranges = bool(allow_doc_ranges)
        self.max_cname_hops = max(1, int(max_cname_hops))
        self.dns_timeout = float(dns_timeout)
        self._resolver = resolver         # injectable seam (tests/hermetic)
        self._live = None                 # lazily built live backend
        self.cname_backend_available: bool | None = None

    # ── resolver backends ────────────────────────────────────────────────

    @property
    def resolver(self):
        if self._resolver is not None:
            return self._resolver
        if self._live is None:
            self._live = _build_live_resolver(self.dns_timeout)
            self.cname_backend_available = getattr(
                self._live, "has_cname_backend", False)
        return self._live

    def resolve_cname(self, name: str) -> str | None:
        return self.resolver.resolve_cname(name)

    def resolve_ips(self, name: str) -> list:
        return list(self.resolver.resolve_ips(name) or [])

    # ── matching helpers ─────────────────────────────────────────────────

    def _excluded_by_scope(self, hostname: str) -> str | None:
        """True when the shared ScopeChecker's EXCLUSIONS match this host.

        Uses explain() on a synthesized https:// URL so the ONE canonical
        parser in tools/scope_checker.py decides — no duplicated logic.
        Only an explicit exclusion matches here (plain not-in-scope hosts
        are Gate 4's business, and CDN CNAME hops legitimately point at
        hosts that were never allowlisted).
        """
        if self.checker is None:
            return None
        try:
            expl = self.checker.explain(f"https://{_normalize_host(hostname)}/")
        except Exception:
            return "unparseable"
        if expl.get("in_scope"):
            return None
        rule = expl.get("matched_rule")
        reason = expl.get("reason") or ""
        if rule and "matches exclusion" in reason:
            return str(rule)
        return None

    # ── main gate ────────────────────────────────────────────────────────

    def answer_name_blocked(self, name: str) -> str | None:
        """Plane 2 (v2.2.0) answer-scrubbing helper: a deterministic block
        reason when a name appearing in an upstream DNS answer (CNAME
        target, or the authority behind A/AAAA records) must NOT be handed
        to the runner — metadata hostname, manifest exclusion, or
        third-party SaaS denylist hit. ``None`` = the name is clean.

        Unlike :meth:`verify_host` this does NOT resolve anything — the
        caller (dns_server.py) already has the wire answer and only needs
        the name-level policy verdict."""
        name = _normalize_host(name)
        if not name:
            return "BLOCKED_EMPTY_DNS_RECORDS:"
        if name in METADATA_HOSTNAMES:
            return f"BLOCKED_METADATA_HOST:{name}"
        excluded_rule = self._excluded_by_scope(name)
        if excluded_rule:
            return f"BLOCKED_CNAME_IN_EXCLUSIONS:{name}"
        saas = _matches_denylist(name, self.cname_denylist)
        if saas:
            return f"BLOCKED_3RD_PARTY_SAAS_CNAME:{name}"
        return None

    def verify_host(self, host: str) -> DnsGuardResult:
        """Full pre-flight verification for one authority hostname."""
        host = _normalize_host(host)
        if not host:
            return DnsGuardResult(False, "BLOCKED_EMPTY_DNS_RECORDS:")

        # Cloud metadata / localhost hostnames: blocked before DNS.
        if host in METADATA_HOSTNAMES:
            return DnsGuardResult(False, f"BLOCKED_METADATA_HOST:{host}")

        # Literal IP authority (or [v6] form) — classify directly.
        bare = host.strip("[]")
        if ":" in bare or bare.replace(".", "").isdigit():
            try:
                ipaddress.ip_address(bare)
            except ValueError:
                pass
            else:
                ok, reason = classify_ip_safety(
                    bare, self.excluded_cidrs,
                    allow_loopback=self.allow_loopback,
                    allow_doc_ranges=self.allow_doc_ranges)
                if ok:
                    return DnsGuardResult(True, "LITERAL_PUBLIC_IP_OK",
                                          pinned_ip=bare, resolved_ips=[bare])
                return DnsGuardResult(False, reason, resolved_ips=[bare])

        # Walk the CNAME chain (visited-set loop detection + hop cap).
        chain: list = []
        current = host
        while True:
            excluded_rule = self._excluded_by_scope(current)
            if excluded_rule:
                return DnsGuardResult(
                    False, f"BLOCKED_CNAME_IN_EXCLUSIONS:{current}",
                    cname_chain=chain)
            saas = _matches_denylist(current, self.cname_denylist)
            if saas and current != host:
                return DnsGuardResult(
                    False, f"BLOCKED_3RD_PARTY_SAAS_CNAME:{current}",
                    cname_chain=chain)
            try:
                nxt = self.resolve_cname(current)
            except Exception as exc:
                return DnsGuardResult(
                    False,
                    f"BLOCKED_DNS_RESOLUTION_ERROR:{type(exc).__name__}",
                    cname_chain=chain)
            if not nxt:
                break  # no CNAME backend, or terminal name
            nxt = _normalize_host(nxt)
            if nxt in chain or nxt == current or nxt == host:
                return DnsGuardResult(False, f"BLOCKED_CNAME_LOOP:{nxt}",
                                      cname_chain=chain)
            chain.append(nxt)
            if len(chain) > self.max_cname_hops:
                return DnsGuardResult(
                    False, f"BLOCKED_CNAME_MAX_HOPS:{nxt}",
                    cname_chain=chain)
            current = nxt

        # Resolve ALL A + AAAA answers for the terminal name.
        try:
            ips = self.resolve_ips(host if not chain else chain[-1])
        except Exception as exc:
            return DnsGuardResult(
                False, f"BLOCKED_DNS_RESOLUTION_ERROR:{type(exc).__name__}",
                cname_chain=chain)
        if not ips:
            return DnsGuardResult(False, f"BLOCKED_EMPTY_DNS_RECORDS:{host}",
                                  cname_chain=chain)

        # Fail-closed on ANY single unsafe answer (split-horizon / RR rebinding).
        verified: list = []
        for ip in ips:
            ok, reason = classify_ip_safety(
                ip, self.excluded_cidrs,
                allow_loopback=self.allow_loopback,
                allow_doc_ranges=self.allow_doc_ranges)
            if not ok:
                return DnsGuardResult(False, reason,
                                      resolved_ips=[str(i) for i in ips],
                                      cname_chain=chain)
            verified.append(str(ip))

        return DnsGuardResult(True, "DNS_AND_CNAME_SAFE",
                              pinned_ip=verified[0],
                              resolved_ips=verified, cname_chain=chain)


# ── live resolver backends ───────────────────────────────────────────────────

class _DnspythonResolver:
    """dnspython backend: explicit CNAME chains + A/AAAA dual-stack."""

    has_cname_backend = True

    def __init__(self, timeout: float = 2.0):
        import dns.resolver  # lazy: optional [proxy] extra
        self._resolver = dns.resolver.Resolver()
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout

    def _query(self, name: str, rtype: str):
        return self._resolver.resolve(name, rtype)

    def resolve_cname(self, name: str) -> str | None:
        try:
            answers = self._query(name, "CNAME")
        except Exception:
            return None  # NXDOMAIN / NoAnswer = terminal name, not an error
        for rdata in answers:
            return str(rdata.target).rstrip(".").lower()
        return None

    def resolve_ips(self, name: str) -> list:
        ips: list = []
        for rtype in ("A", "AAAA"):
            try:
                answers = self._query(name, rtype)
            except Exception:
                continue  # e.g. no AAAA records
            for rdata in answers:
                ips.append(str(rdata))
        return ips


class _SocketResolver:
    """stdlib fallback when dnspython is not installed.

    IP resolution still works (and is still fail-closed); CNAME chains are
    unavailable, which is surfaced via has_cname_backend=False so operators
    know SaaS-CNAME traps are only partially covered without the [proxy]
    extra (the Docker PEP image always ships dnspython).
    """

    has_cname_backend = False

    def __init__(self, timeout: float = 2.0):
        self._timeout = timeout
        socket.setdefaulttimeout(socket.getdefaulttimeout() or timeout)

    def resolve_cname(self, name: str) -> str | None:
        return None  # cname_unavailable: documented degradation

    def resolve_ips(self, name: str) -> list:
        infos = socket.getaddrinfo(name, None)
        ips, seen = [], set()
        for family, _type, _proto, _canon, sockaddr in infos:
            ip = str(sockaddr[0])
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
        return ips


def _build_live_resolver(timeout: float):
    try:
        return _DnspythonResolver(timeout)
    except Exception:
        return _SocketResolver(timeout)
