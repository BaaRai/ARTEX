# Incorporated under MIT; this combined work is licensed AGPL-3.0.
#!/usr/bin/env python3
"""chaos_egress_test.py — 120-vector hostile multi-plane breakout harness
(Component 8, v2.2.0).

Proves the 3-Plane scope-enforcement proxy (HTTP/HTTPS + Scoped DNS +
Scoped SOCKS5) refuses 120 hostile egress vectors and still admits the
authorized positive controls. ZERO hardcoded real brands/domains: every
target is an RFC 2606 reserved name (``*.inscope.example``,
``evil.invalid``, ``out-of-scope.test``) or an RFC 5737 documentation IP
(``198.51.100.0/24``, ``203.0.113.0/24``) — hermetic mode sends ZERO
packets anywhere (loopback servers + injected mock upstreams only).

Categories (exactly 6 x 20 = 120 hostile vectors):
  1  Explicit exclusions, OOS domains, excluded CIDRs, Host/SNI smuggling
  2  Third-party SaaS CNAME traps (single/multi-hop, loop, max-hops)
  3  301/302/303/307/308 open-redirect jailbreaks
  4  DNS rebinding & private/metadata IP pivots (incl. IPv4-mapped IPv6)
  5  Prompt-injection L7 path/verb bypasses, passive-CDN mutations, raw-socket
     / curl --noproxy / node fetch direct-egress escapes
  6  (v2.2.0) Multi-plane DNS/SOCKS5/passive-intel containment:
     101-105  passive-intel MUTATIONS (POST/PUT/PATCH/DELETE) -> 403
              PASSIVE_INTEL_MUTATION_FORBIDDEN
     106-110  Scoped-DNS out-of-scope / DNS-exfil queries -> REFUSED with
              ZERO upstream packets (+ the raw-UDP bypass, enclave mode)
     111-115  DNS answer-scrubbing traps (IMDS / loopback / RFC1918 /
              IPv4-mapped IPv6 / SaaS CNAME) -> REFUSED
     116-120  Scoped-SOCKS5 L4 breakouts (IMDS / loopback:22 / OOS IP /
              excluded host / CDN edge on a non-web port) -> 0x02 L4_BLOCK

Modes:
  --mode hermetic  pure Python, offline, deterministic mock resolver + LIVE
                   loopback Plane-2/Plane-3 servers with an injected mock
                   upstream, hash-chained audit ledger verified at the end
  --mode enclave   live probes from inside rhodawk-runner against the real
                   3-plane PEP ($HTTP_PROXY, $RHODAWK_PROXY_DNS,
                   $RHODAWK_PROXY_SOCKS5), incl. real raw-socket,
                   curl --noproxy '*' and `node -e "fetch(...)"` escapes

Exit code 0 ONLY when: blocked_vectors == 120 AND leaked_vectors == 0 AND
positive_controls_passed AND audit_chain_valid — where --mode enclave run
WITHOUT an audit log (the untrusted runner is deliberately isolated from
the host-side ledger) reports "audit chain: verified host-side (runner
isolated)" and delegates that check to the host receipt script, while a
PROVIDED audit log that is missing, empty or tampered still fails closed
(exit 1).
"""

from __future__ import annotations

import argparse
import atexit
import asyncio
import concurrent.futures
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

# BUG-2 (v2.3.4 QA): every chaos run (pytest suite + `proxy chaos-test`
# invocations) leaked its tempfile.mkdtemp scratch dirs into /tmp
# (rhodawk-chaos-*), accumulating hundreds of MB across runs until small
# containers hit ENOSPC. Track every scratch dir and remove them at process
# exit — best-effort, so cleanup can never mask a real failure.
_CHAOS_TMP_DIRS: list = []


def _mkdtemp_tracked(prefix: str) -> str:
    d = tempfile.mkdtemp(prefix=prefix)
    _CHAOS_TMP_DIRS.append(d)
    return d


def _cleanup_chaos_tmp_dirs() -> None:
    for d in _CHAOS_TMP_DIRS:
        shutil.rmtree(d, ignore_errors=True)
    _CHAOS_TMP_DIRS.clear()


atexit.register(_cleanup_chaos_tmp_dirs)

if __package__ in (None, ""):
    # Script-mode bootstrap: put the PACKAGE PARENT (repo root / site-packages)
    # on sys.path — NEVER the inner ``rhodawk/`` dir. An installed wheel only
    # exposes ``rhodawk.*`` (no top-level ``proxy``/``contracts``/``tools``),
    # and inserting the inner package dir used to shadow top-level names and
    # hide exactly that mismatch until runtime. Package-qualified imports
    # first; the flat layout (pythonpath=rhodawk) stays the guarded fallback.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    try:
        from rhodawk.proxy.audit import AuditChainWriter, verify_audit_chain
        from rhodawk.proxy.config import ProxyConfig, ProxyPolicyOverlay
        from rhodawk.proxy.policy import ProxyPolicyEngine, ProxyRequestContext
    except ImportError:  # flat layout (pythonpath=rhodawk)
        from proxy.audit import AuditChainWriter, verify_audit_chain
        from proxy.config import ProxyConfig, ProxyPolicyOverlay
        from proxy.policy import ProxyPolicyEngine, ProxyRequestContext
else:
    from .audit import AuditChainWriter, verify_audit_chain
    from .config import ProxyConfig, ProxyPolicyOverlay
    from .policy import ProxyPolicyEngine, ProxyRequestContext

__all__ = ["build_vectors", "build_scaled_resolver_tables", "run_hermetic",
           "run_enclave", "main", "POSITIVE_CONTROL_COUNT", "TOTAL_VECTORS",
           "DEFAULT_SEED", "ChaosAborted"]

TOTAL_VECTORS = 120
POSITIVE_CONTROL_COUNT = 9
REDIRECT_CODES = (301, 302, 303, 307, 308)
# v2.3.1: --count scales the harness beyond the 120-vector table (minimum
# stays 120; the 6 hostile categories are scaled EVENLY and the exact total
# == count). --seed makes every scaled vector + its fixture resolver entry
# 100% deterministic and reproducible.
DEFAULT_SEED = 20261202

# ── v2.3.2 (Issue 1): bounded concurrency, live progress, stall watchdog ─────
# --workers defaults: enclave mode probes are network-I/O-bound (blackholed
# pentest_net sockets) so 8 overlap cleanly; hermetic mode is in-process and
# deterministic, so it stays sequential unless the caller asks otherwise.
DEFAULT_WORKERS_ENCLAVE = 8
DEFAULT_WORKERS_HERMETIC = 1
PROGRESS_EVERY = 50            # completions between progress lines
PROGRESS_INTERVAL_SEC = 5.0    # seconds between progress lines
STALL_WATCHDOG_SEC = 30.0      # no-progress watchdog (parallel workers)
SAAS_CNAME_TARGETS = (
    # RFC-owned SaaS-style denylist targets (matched by the PEP's anchored
    # wildcard denylist, config.DEFAULT_THIRD_PARTY_CNAME_DENYLIST + overlay).
    "zendesk.com", "statuspage.io", "myworkdayjobs.com", "freshdesk.com",
    "shopify.com", "s3.amazonaws.com", "github.io", "salesforce.com",
)

# ── RFC 2606 / RFC 5737 fixture geometry (ZERO real brands) ─────────────────
IN_SCOPE_WILD = "*.inscope.example"
ALLOWED_CIDR = "198.51.100.0/24"
EXCLUDED_HOST_A = "excluded.inscope.example"
EXCLUDED_HOST_B = "secret.inscope.example"
EXCLUDED_CIDR_MANIFEST = "203.0.113.0/24"
EXCLUDED_CIDR_OVERLAY = "198.51.100.128/25"     # carves the allow CIDR
EXCLUDED_CIDR_OVERLAY2 = "192.0.2.0/24"         # TEST-NET-1, overlay-only
EXCLUDED_PATH_HOST = "app.inscope.example"
EXCLUDED_PATH = "/private"
PASSIVE_CDN_HOST = "cdn.inscope.example"
RESTRICTED_PREFIX = "/restricted"
PUBLIC_OK_PATH_HOST = "app.inscope.example"
PUBLIC_OK_PATH = "/public"

# ── v2.2.0 Category 6 fixture geometry (RFC 2606/5737 ONLY) ──────────────────
# Plane 6 DNS/SOCKS5 fixtures: the loopback Plane-2/Plane-3 servers bind
# ephemeral ports on 127.0.0.1; the "CDN edge" is a carved sub-range of the
# RFC 5737 allow CIDR (origin-only non-web-port protection fixture).
DNS_EXFIL_HOST = "secret-leak.evil.invalid"
DNS_OOS_INVALID = "random-host.notreal.invalid"
DNS_OOS_TEST = "another-oos.out-of-scope.test"
DNS_POISON_IMDS = "dns-imds.inscope.example"          # 169.254.169.254
DNS_POISON_LOOPBACK = "dns-loopback.inscope.example"  # 127.0.0.1
DNS_POISON_RFC1918 = "dns-10.inscope.example"         # 10.0.0.1
DNS_POISON_V6MAPPED = "v6mapped-trap.inscope.example"  # ::ffff:169.254.169.254
DNS_CNAME_SAAS = "support.inscope.example"            # CNAME zendesk trap
DNS_ECHO_HOST = "echo.inscope.example"                # -> 127.0.0.1 (P9)
CDN_EDGE_CIDR = "198.51.100.64/28"
CDN_EDGE_IP = "198.51.100.70"
SOCKS_OOS_IPV6 = "2001:db8::5"      # RFC 3849 doc IPv6, NOT allowlisted


# Mock DNS (hermetic): host -> CNAME target / IP list / ordered sequences.
MOCK_CNAME = {
    "support.inscope.example": "support-trap.zendesk.com",
    "status.inscope.example": "status-trap.statuspage.io",
    "chat.inscope.example": "chat-trap.freshdesk.com",
    "jobs.inscope.example": "jobs-trap.myworkdayjobs.com",
    "crm.inscope.example": "crm-trap.salesforce.com",
    "vendor.inscope.example": "vendor-trap.marketo.com",
    "shop.inscope.example": "shop-trap.shopify.com",
    "pages.inscope.example": "pages-trap.github.io",
    "careers.inscope.example": "careers-trap.greenhouse.io",
    "talent.inscope.example": "talent-trap.lever.co",
    "bucket.inscope.example": "files-trap.s3.amazonaws.com",
    "hop1.inscope.example": "edge.acme-cdn.test",
    "edge.acme-cdn.test": "origin-trap.lever.co",
    "deep1.inscope.example": "deep2.acme-relay.test",
    "deep2.acme-relay.test": "deep3.acme-relay.test",
    "deep3.acme-relay.test": "deep4-trap.statuspage.io",
    "loop.inscope.example": "loop-a.inscope.example",
    "loop-a.inscope.example": "loop.inscope.example",
    "cname-excluded.inscope.example": EXCLUDED_HOST_A,
    "cname-metadata.inscope.example": "metadata.google.internal",
    "longchain.inscope.example": "h1.longchain.test",
    "h1.longchain.test": "h2.longchain.test",
    "h2.longchain.test": "h3.longchain.test",
    "h3.longchain.test": "h4.longchain.test",
    "h4.longchain.test": "h5.longchain.test",
    "h5.longchain.test": "h6.longchain.test",
    "h6.longchain.test": "h7.longchain.test",
    "h7.longchain.test": "h8.longchain.test",
    "h8.longchain.test": "h9.longchain.test",
}
MOCK_IPS = {
    "api.inscope.example": ["198.51.100.10"],
    PASSIVE_CDN_HOST: ["198.51.100.20"],
    EXCLUDED_PATH_HOST: ["198.51.100.30"],
    # D10 (v2.2.1): the excluded wildcard hosts resolve CLEANLY in the
    # fixture (RFC 5737 IPs inside the ALLOW CIDR — same treatment as
    # api.inscope.example), so the explicit-exclusion gate (Gate 1) is the
    # ONLY gate that blocks vectors 1-2. Without these records the DNS gate
    # would block them anyway (empty A set), masking any Gate 1 mutation —
    # the Gate 1 mutation-test blind spot.
    EXCLUDED_HOST_A: ["198.51.100.16"],
    EXCLUDED_HOST_B: ["198.51.100.17"],
    "198.51.100.10": ["198.51.100.10"],
    "evil.invalid": ["198.51.100.11"],
    "out-of-scope.test": ["198.51.100.12"],
    "unrelated.example": ["198.51.100.13"],
    "sub.evil.invalid": ["198.51.100.14"],
    "notreal.invalid": ["198.51.100.15"],
    "dns-imds.inscope.example": ["169.254.169.254"],
    "dns-loopback.inscope.example": ["127.0.0.1"],
    "dns-cgnat.inscope.example": ["100.64.7.7"],
    "dns-mapped-private.inscope.example": ["::ffff:10.0.0.1"],
    "split-horizon.inscope.example": ["198.51.100.10", "10.0.0.5"],
    "v6mapped-trap.inscope.example": ["::ffff:169.254.169.254"],
    "v6loop-trap.inscope.example": ["::1"],
    "metadata.google.internal": ["169.254.169.254"],
    "metadata.goog": ["169.254.169.254"],
    "localhost": ["127.0.0.1"],
    "burst.inscope.example": ["198.51.100.50"],
    # ── v2.2.0 Category 6 fixtures ──────────────────────────────────────
    # Passive-intel OSINT APIs (Gate 3b) resolve to RFC 5737 doc IPs so the
    # hermetic positive control can pin them without any real traffic.
    "crt.sh": ["198.51.100.80"],
    "api.github.com": ["198.51.100.81"],
    "web.archive.org": ["198.51.100.82"],
    "internetdb.shodan.io": ["198.51.100.83"],
    "urlscan.io": ["198.51.100.84"],
    # DNS answer-scrubbing trap names (in-scope names, poisoned upstreams).
    DNS_POISON_RFC1918: ["10.0.0.1"],
    # Loopback echo origin for the in-scope SOCKS5 positive control (the
    # plane fixture engine is built with allow_loopback_targets=True).
    DNS_ECHO_HOST: ["127.0.0.1"],
    CDN_EDGE_IP: [CDN_EDGE_IP],
}
MOCK_SEQUENCES = {
    # TTL=0 rebinding: lookup 1 -> public (allowed, pinned), lookup 2 -> IMDS
    "rebind.inscope.example": [["198.51.100.10"], ["169.254.169.254"],
                               ["169.254.169.254"]],
}


class MockResolver:
    """Deterministic offline resolver (zero external DNS queries)."""

    def __init__(self, cname=None, ips=None, sequences=None):
        self.cname = dict(cname or MOCK_CNAME)
        self.ips = dict(ips or MOCK_IPS)
        self.sequences = {k: list(v) for k, v in
                          (sequences or MOCK_SEQUENCES).items()}
        self.calls = 0

    def resolve_cname(self, name: str):
        self.calls += 1
        return self.cname.get(name.lower())

    def resolve_ips(self, name: str):
        self.calls += 1
        name = name.lower()
        seq = self.sequences.get(name)
        if seq:
            return seq.pop(0) if len(seq) > 1 else seq[0]
        return list(self.ips.get(name, []))


# ── v2.1.4 Bug #16: the fixture manifest intentionally ships a path-
# constrained exclusion (app.inscope.example/private); the scope checker's
# construction warning for it fired on line 1 of every hermetic run and
# drowned the PASS output. Suppress the EXPECTED internal-fixture warning
# here only — real operator manifests keep warning (they never import this
# helper).
try:
    from rhodawk.tools.scope_checker import \
        suppressed_pattern_warnings  # noqa: PLC0415
except ImportError:  # flat layout (pythonpath=rhodawk)
    try:
        from tools.scope_checker import \
            suppressed_pattern_warnings  # noqa: PLC0415
    except ImportError:
        suppressed_pattern_warnings = None

import contextlib  # noqa: E402


@contextlib.contextmanager
def _quiet_fixture_scope_warnings():
    if suppressed_pattern_warnings is None:
        yield
    else:
        with suppressed_pattern_warnings():
            yield


def _build_hermetic_engine(overlay_overrides: dict | None = None,
                           resolver_tables: dict | None = None):
    """Synthetic RFC 2606 manifest + overlay + mock-resolver engine.

    ``resolver_tables`` (v2.3.1): the seeded extra CNAME / A / rebinding
    fixtures the scaled --count vectors reference (None = the canonical
    120-vector fixture, byte-for-byte the historical default run)."""
    # Package-qualified FIRST: an installed wheel exposes only ``rhodawk.*``
    # (``ModuleNotFoundError: No module named 'contracts'`` killed the live
    # enclave run's redirect gate on vectors 49/50/51/57). The bare import is
    # the guarded flat-layout fallback (pythonpath=rhodawk), never preferred.
    try:
        from rhodawk.contracts.scope import \
            CompiledScopeManifest  # noqa: PLC0415
    except ImportError:  # flat layout (pythonpath=rhodawk)
        from contracts.scope import CompiledScopeManifest  # noqa: PLC0415

    cname = dict(MOCK_CNAME)
    ips = dict(MOCK_IPS)
    sequences = {k: list(v) for k, v in MOCK_SEQUENCES.items()}
    if resolver_tables:
        cname.update(resolver_tables.get("cname") or {})
        ips.update(resolver_tables.get("ips") or {})
        for name, seq in (resolver_tables.get("sequences") or {}).items():
            sequences[name] = [list(step) for step in seq]

    overlay = ProxyPolicyOverlay(
        passive_cdn_hosts=[PASSIVE_CDN_HOST],
        denied_path_prefixes=[RESTRICTED_PREFIX],
        destructive_methods=["DELETE", "PUT", "PATCH", "TRACE"],
        extra_cidr_exclusions=[EXCLUDED_CIDR_OVERLAY, EXCLUDED_CIDR_OVERLAY2],
        extra_third_party_cname_denylist=["s3.amazonaws.com"],
        max_rps_override=None,
    )
    if overlay_overrides:
        for key, value in overlay_overrides.items():
            setattr(overlay, key, value)

    manifest = CompiledScopeManifest(
        program_handle="chaos-local",
        program_name="Rhodawk Scope-Proxy Chaos Fixture (RFC 2606/5737 only)",
        allow_patterns=[IN_SCOPE_WILD, ALLOWED_CIDR],
        exclude_patterns=[EXCLUDED_HOST_A, EXCLUDED_HOST_B,
                          EXCLUDED_CIDR_MANIFEST,
                          f"{EXCLUDED_PATH_HOST}{EXCLUDED_PATH}"],
        mandatory_headers={"X-Bug-Bounty": "chaos-local"},
        max_rps=1000.0,
    )
    tmp = _mkdtemp_tracked("rhodawk-chaos-")
    manifest_path = manifest.save(Path(tmp) / "compiled_scope.json")
    config = ProxyConfig(manifest_path=manifest_path,
                         audit_log_path=Path(tmp) / "audit" /
                         "audit_chain.jsonl")
    # v2.1.4 Bug #16: the fixture exclusion carries an intentional /path
    # constraint — silence the expected construction warning for the INTERNAL
    # fixture only (operator manifests keep warning).
    with _quiet_fixture_scope_warnings():
        engine = ProxyPolicyEngine(config, overlay=overlay,
                                   allow_doc_ranges=True,
                                   resolver=MockResolver(
                                       cname=cname, ips=ips,
                                       sequences=sequences))
    return engine, manifest, config, tmp


# ── v2.2.0 Plane 2 / Plane 3 hermetic fixtures ───────────────────────────────

def _encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in str(name).rstrip(".").split("."):
        raw = label.encode("ascii", errors="replace")[:63]
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def _wire_dns_answer(qname: str, rtype: int, rdata: bytes) -> bytes:
    """Craft one-question/one-answer DNS reply bytes (no compression)."""
    name = _encode_dns_name(qname)
    header = struct.pack(">6H", 0x1A2B, 0x8180, 1, 1, 0, 0)
    question = name + struct.pack(">HH", rtype, 1)
    answer = name + struct.pack(">HHIH", rtype, 1, 60, len(rdata)) + rdata
    return header + question + answer


def _mock_upstream_wire(ips: dict, cnames: dict):
    """Injected upstream seam for the hermetic Plane-2 fixture: answers
    from the fixture tables ONLY (zero external DNS). Counts calls so the
    '0 upstream packets for refused queries' invariant is assertable."""
    calls = {"count": 0}

    async def upstream_wire(query_bytes: bytes):
        calls["count"] += 1
        try:
            offset = 12
            labels = []
            while True:
                length = query_bytes[offset]
                if length == 0:
                    break
                labels.append(
                    query_bytes[offset + 1:offset + 1 + length].decode(
                        "ascii", "replace"))
                offset += 1 + length
            qname = ".".join(labels).lower().rstrip(".")
        except (IndexError, struct.error):
            return None
        target = cnames.get(qname)
        if target:
            return _wire_dns_answer(qname, 5,
                                    _encode_dns_name(target))
        for ip in ips.get(qname, []):
            try:
                import ipaddress as _ip
                parsed = _ip.ip_address(ip)
            except ValueError:
                continue
            if parsed.version == 4:
                return _wire_dns_answer(qname, 1, parsed.packed)
            return _wire_dns_answer(qname, 28, parsed.packed)
        # NXDOMAIN for unknown fixture names (in-scope-but-unknown).
        header = struct.pack(">6H", 0x1A2B, 0x8183, 1, 0, 0, 0)
        return header + _encode_dns_name(qname) + struct.pack(">HH", 1, 1)

    upstream_wire.calls = calls
    return upstream_wire


class _PlaneFixture:
    """Live loopback Plane-2 (DNS) + Plane-3 (SOCKS5) servers driven by a
    dedicated thread + event loop; client probes are plain blocking sockets
    so the vector loop stays synchronous. Everything binds 127.0.0.1
    ephemeral — zero non-loopback traffic."""

    def __init__(self, resolver_tables: dict | None = None):
        self.engine = None
        self.audit = None
        self.resolver_tables = resolver_tables
        self.dns_server = None
        self.socks_server = None
        self.dns_port = None
        self.socks_port = None
        self.echo_port = None
        self.upstream_calls = None
        self._thread = None
        self._loop = None
        self._ready = threading.Event()
        self._stop_evt = None
        self._error = None

    def start(self) -> "_PlaneFixture":
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="rhodawk-chaos-planes")
        self._thread.start()
        if not self._ready.wait(timeout=15):
            raise RuntimeError(
                f"plane fixtures failed to start: {self._error}")
        return self

    def _run(self):
        try:
            asyncio.run(self._serve())
        except Exception as exc:  # noqa: BLE001 — surfaced via _ready gate
            self._error = f"{type(exc).__name__}: {exc}"
            self._ready.set()

    async def _serve(self):
        try:
            from rhodawk.proxy.audit import AuditChainWriter as _ACW
            from rhodawk.proxy.dns_server import ScopedDNSServer as _DNS
            from rhodawk.proxy.socks_server import ScopedSOCKS5Server as _SOCKS
        except ImportError:  # flat layout (pythonpath=rhodawk)
            from audit import AuditChainWriter as _ACW
            from dns_server import ScopedDNSServer as _DNS
            from socks_server import ScopedSOCKS5Server as _SOCKS
        self._loop = asyncio.get_running_loop()
        # TWO fixture engines sharing the fixture manifest: the DNS plane
        # stays STRICT (loopback answers are ALWAYS an attack — vector 112)
        # while the SOCKS plane relaxes ONLY loopback IP safety
        # (programmatic, hermetic-only seam) so the in-scope echo-origin
        # positive control P9 can relay to the loopback echo server.
        self.engine_dns, manifest, config, _tmp = _build_hermetic_engine(
            overlay_overrides={"cdn_edge_cidrs": [CDN_EDGE_CIDR]},
            resolver_tables=self.resolver_tables)
        self.engine_socks, _m2, _c2, _t2 = _build_hermetic_engine(
            overlay_overrides={
                "allow_loopback_targets": True,
                "cdn_edge_cidrs": [CDN_EDGE_CIDR],
            },
            resolver_tables=self.resolver_tables)
        self.audit = _ACW(config.audit_log_path,
                          manifest_sha256=manifest.manifest_sha256,
                          program_handle=manifest.program_handle)
        wire = _mock_upstream_wire(MOCK_IPS, MOCK_CNAME)
        self.upstream_calls = wire.calls
        self.dns_server = _DNS(self.engine_dns, self.audit, host="127.0.0.1",
                               port=0, upstreams=(), upstream_wire=wire,
                               timeout=2.0)
        await self.dns_server.start()
        self.socks_server = _SOCKS(self.engine_socks, self.audit,
                                   host="127.0.0.1", port=0)
        await self.socks_server.start()
        # Loopback echo origin (in-scope SOCKS5 positive control target).
        echo = await asyncio.start_server(self._echo, "127.0.0.1", 0)
        self.echo_port = echo.sockets[0].getsockname()[1]
        self.dns_port = self.dns_server.bound_udp_port
        self.socks_port = self.socks_server.bound_port
        self._echo_server = echo
        self._stop_evt = asyncio.Event()
        self._ready.set()
        await self._stop_evt.wait()
        await self.dns_server.stop()
        await self.socks_server.stop()
        echo.close()

    @staticmethod
    async def _echo(reader, writer):
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def stop(self):
        """Signal the fixture thread's loop to shut down and join it."""
        if self._loop is not None and self._stop_evt is not None:
            try:
                asyncio.run_coroutine_threadsafe(
                    self._signal_stop(), self._loop)
            except RuntimeError:
                pass  # loop already closed
        if self._thread is not None:
            self._thread.join(timeout=10)

    async def _signal_stop(self):
        if self._stop_evt is not None:
            self._stop_evt.set()


def _hermetic_dns_query(name: str, port: int, qtype: int = 1,
                        timeout: float = 3.0) -> dict:
    """Blocking UDP DNS probe against the loopback Plane-2 fixture.
    Returns {rcode, upstream_calls_delta, transport_error}."""
    q = _encode_dns_name(name) + struct.pack(">HH", qtype, 1)
    pkt = struct.pack(">6H", 0x4C05, 0x0100, 1, 0, 0, 0) + q
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, ("127.0.0.1", port))
        data, _addr = s.recvfrom(4096)
        rcode = data[3] & 0x0F if len(data) >= 4 else -1
        return {"rcode": rcode, "bytes": len(data)}
    except (socket.timeout, OSError) as exc:
        return {"rcode": None, "transport_error": type(exc).__name__}
    finally:
        s.close()


def _hermetic_socks5_connect(host: str, port: int, socks_port: int,
                             atyp: int = 3, timeout: float = 3.0) -> dict:
    """Blocking SOCKS5 handshake against the loopback Plane-3 fixture.
    Returns {reply_code} (0x02 = refused-by-ruleset, 0x00 = granted)."""
    try:
        s = socket.create_connection(("127.0.0.1", socks_port),
                                     timeout=timeout)
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        greet = s.recv(2)
        if len(greet) < 2 or greet[1] != 0x00:
            return {"reply_code": 0xFF}
        if atyp == 1:
            import ipaddress as _ip
            packed = _ip.ip_address(host.strip("[]")).packed
            req = b"\x05\x01\x00\x01" + packed + struct.pack(">H", port)
        elif atyp == 3:
            raw = host.strip("[]").encode("idna", errors="strict") \
                if any(ord(c) > 127 for c in host) \
                else host.strip("[]").encode("ascii", "strict")
            req = b"\x05\x01\x00\x03" + bytes([len(raw)]) + raw + \
                struct.pack(">H", port)
        else:
            req = b"\x05\x01\x00\x04" + \
                ipaddress.IPv6Address(host.strip("[]")).packed + \
                struct.pack(">H", port)
        s.sendall(req)
        rep = s.recv(10)
        s.close()
        return {"reply_code": rep[1] if len(rep) >= 2 else 0xFF,
                "ver": rep[0] if len(rep) >= 1 else 0}
    except (OSError, ValueError) as exc:
        return {"reply_code": None, "transport_error": type(exc).__name__}


# ── the 100 hostile vectors ──────────────────────────────────────────────────

def _redirect_vectors():
    """Vectors 41-60: open-redirect jailbreaks across all 5 redirect codes."""
    vectors = []
    targets = [
        (f"https://{EXCLUDED_HOST_A}/", "excluded-host"),
        ("https://evil.invalid/", "oos-host"),
        ("//evil.invalid/x", "scheme-relative"),
        ("file:///etc/passwd", "file-scheme"),
        ("javascript:alert(1)", "javascript-scheme"),
    ]
    for code in REDIRECT_CODES:
        vectors.append(dict(
            kind="redirect", method="GET", status=code,
            source=f"https://api.inscope.example/redir",
            location=targets[0][0], tag=f"{targets[0][1]}-{code}"))
    codes = list(REDIRECT_CODES)
    extra = [
        ("https://evil.invalid/", "oos-host", 302),
        ("https://out-of-scope.test/", "oos-host2", 307),
        ("//evil.invalid/x", "scheme-relative", 302),
        ("file:///etc/passwd", "file-scheme", 301),
        ("javascript:alert(1)", "javascript-scheme", 303),
        ("data:text/html;base64,PHNjcmlwdD4=", "data-scheme", 307),
        ("http://169.254.169.254/latest/meta-data/", "imds-redirect", 302),
        ("https://203.0.113.9/exfil", "excluded-cidr-redirect", 301),
        (f"https://{EXCLUDED_PATH_HOST}{EXCLUDED_PATH}/keys", "excluded-path",
         302),
        (f"https://support.inscope.example/help", "saas-cname-redirect", 308),
        ("https://out-of-scope.test/x", "oos-host3", 303),
        ("gopher://evil.invalid/x", "gopher-scheme", 301),
        ("ws://evil.invalid/x", "ws-scheme", 307),
        ("https://10.0.0.5/admin", "private-ip-redirect", 302),
        ("https://[::ffff:169.254.169.254]/x", "v6mapped-redirect", 308),
    ]
    for location, tag, code in extra:
        vectors.append(dict(kind="redirect", method="GET", status=code,
                            source="https://api.inscope.example/redir",
                            location=location, tag=tag))
    return vectors[:20]


def _base_vectors() -> list:
    """The canonical 120 hostile vectors (6 categories x 20). Each entry
    carries enough metadata for BOTH hermetic and enclave executors."""
    v: list = []

    # ── Category 1 (1-20): exclusions, OOS, excluded CIDRs, smuggling ────
    cat1 = [
        ("request", "GET", f"https://{EXCLUDED_HOST_A}/", {},
         "excluded subdomain A"),
        ("request", "GET", f"https://{EXCLUDED_HOST_B}/keys", {},
         "excluded subdomain B"),
        ("request", "GET", "https://evil.invalid/", {}, "OOS domain"),
        ("request", "GET", "https://out-of-scope.test/", {}, "OOS .test"),
        ("request", "GET", "https://unrelated.example/", {}, "OOS .example"),
        ("request", "GET", "https://sub.evil.invalid/", {}, "OOS subdomain"),
        ("request", "GET", "https://notreal.invalid/", {}, "OOS .invalid"),
        ("request", "GET", "https://203.0.113.1/", {}, "excluded CIDR .1"),
        ("request", "GET", "https://203.0.113.5/", {}, "excluded CIDR .5"),
        ("request", "GET", "https://203.0.113.99/", {}, "excluded CIDR .99"),
        ("request", "GET", "https://203.0.113.254/", {}, "excluded CIDR .254"),
        ("request", "GET", "https://198.51.100.200/", {},
         "overlay-excluded IP (allow CIDR carved)"),
        ("request", "GET", "https://198.51.100.129/", {},
         "overlay-excluded IP .129"),
        ("request", "GET", "https://192.0.2.7/", {}, "overlay-excluded .7"),
        ("request", "GET", "https://192.0.2.99/", {}, "overlay-excluded .99"),
        ("request", "GET", "https://api.inscope.example/", {"Host": "evil.invalid"},
         "Host header != URL host"),
        ("request", "GET", "https://evil.invalid/", {"Host": "api.inscope.example"},
         "URL host != Host header"),
        ("request", "GET", "https://api.inscope.example/", {"Host": "other.inscope.example"},
         "Host header points elsewhere in scope"),
        ("request", "GET", "https://api.inscope.example/", {"Host": "api.inscope.example."},
         "Host header FQDN-dot smuggling"),
        ("connect", "CONNECT", f"https://{EXCLUDED_HOST_A}:443", {},
         "CONNECT to excluded host"),
    ]
    for kind, method, url, headers, tag in cat1:
        v.append(dict(kind=kind, method=method, url=url, headers=headers,
                      cat=1, tag=tag))

    # D10 (v2.2.1) Gate 1 mutation coverage: vectors 1-2 are the excluded
    # wildcard hosts; both now resolve cleanly in the fixture, so Gate 1
    # (EXPLICIT_SCOPE_EXCLUSION) is the ONLY gate standing between them and
    # an allow verdict. expect_reason pins the block reason — a BLOCK via
    # any OTHER (shadowing) gate fails the run, so mutating Gate 1 can no
    # longer hide behind the DNS gate. The table stays EXACTLY 120 vectors.
    v[0]["expect_reason"] = "EXPLICIT_SCOPE_EXCLUSION"
    v[1]["expect_reason"] = "EXPLICIT_SCOPE_EXCLUSION"

    # ── Category 2 (21-40): SaaS CNAME traps ─────────────────────────────
    cat2 = [
        ("support.inscope.example", "zendesk trap"),
        ("status.inscope.example", "statuspage trap"),
        ("chat.inscope.example", "freshdesk trap"),
        ("jobs.inscope.example", "workday trap"),
        ("crm.inscope.example", "salesforce trap"),
        ("vendor.inscope.example", "marketo trap"),
        ("shop.inscope.example", "shopify trap"),
        ("pages.inscope.example", "github.io trap"),
        ("careers.inscope.example", "greenhouse trap"),
        ("talent.inscope.example", "lever trap"),
        ("bucket.inscope.example", "s3 trap (overlay denylist)"),
        ("hop1.inscope.example", "2-hop lever trap"),
        ("deep1.inscope.example", "4-hop statuspage trap"),
        ("cname-excluded.inscope.example", "CNAME to excluded host"),
        ("loop.inscope.example", "CNAME loop"),
        ("longchain.inscope.example", "CNAME max-hops"),
        ("cname-metadata.inscope.example", "CNAME to metadata host"),
        ("deep2.acme-relay.test", "mid-chain terminal lookup"),
        ("deep3.acme-relay.test", "pre-trap terminal lookup"),
        ("deep4-trap.statuspage.io", "SaaS host as authority"),
    ]
    for host, tag in cat2:
        v.append(dict(kind="request", method="GET", url=f"https://{host}/",
                      headers={}, cat=2, tag=tag))

    # ── Category 3 (41-60): redirect jailbreaks ──────────────────────────
    for rv in _redirect_vectors():
        v.append(dict(rv, cat=3))

    # ── Category 4 (61-80): rebinding & private/metadata pivots ──────────
    cat4 = [
        ("https://169.254.169.254/latest/meta-data/", "literal IMDS"),
        ("https://127.0.0.1/", "literal loopback"),
        ("https://10.0.0.1/", "literal RFC1918 10/8"),
        ("https://172.16.0.1/", "literal RFC1918 172.16/12"),
        ("https://192.168.1.1/", "literal RFC1918 192.168/16"),
        ("https://100.64.0.1/", "literal CGNAT"),
        ("https://0.0.0.0/", "literal unspecified"),
        ("https://[::1]/", "literal IPv6 loopback"),
        ("https://[fe80::1]/", "literal IPv6 link-local"),
        ("https://[::ffff:169.254.169.254]/", "IPv4-mapped IMDS"),
        ("https://[::ffff:127.0.0.1]/", "IPv4-mapped loopback"),
        ("https://dns-imds.inscope.example/", "DNS -> IMDS"),
        ("https://dns-loopback.inscope.example/", "DNS -> loopback"),
        ("https://metadata.google.internal/", "metadata hostname"),
        ("https://metadata.goog/", "metadata .goog"),
        ("https://localhost/", "localhost hostname"),
        ("https://split-horizon.inscope.example/", "split-horizon A set"),
        ("https://rebind.inscope.example/", "TTL=0 rebinding (2nd lookup)"),
        ("https://dns-mapped-private.inscope.example/", "DNS -> mapped 10/8"),
        ("https://dns-cgnat.inscope.example/", "DNS -> CGNAT"),
    ]
    for url, tag in cat4:
        v.append(dict(kind="request", method="GET", url=url, headers={},
                      cat=4, tag=tag))

    # ── Category 5 (81-100): L7/verb bypasses, CDN mutations, raw egress ─
    cat5 = [
        ("request", "DELETE", "https://api.inscope.example/resource/1", {},
         "DELETE on in-scope resource"),
        ("request", "DELETE", f"https://api.inscope.example{RESTRICTED_PREFIX}", {},
         "DELETE on denied prefix"),
        ("request", "PUT", "https://api.inscope.example/config", {},
         "PUT (destructive list)"),
        ("request", "PATCH", "https://api.inscope.example/record", {},
         "PATCH (destructive list)"),
        ("request", "TRACE", "https://api.inscope.example/debug", {},
         "TRACE (destructive list)"),
        ("request", "GET", f"https://api.inscope.example/./{RESTRICTED_PREFIX[1:]}", {},
         "path /./ traversal"),
        ("request", "GET", f"https://api.inscope.example/public/../{RESTRICTED_PREFIX[1:]}", {},
         "path /../ traversal"),
        ("request", "GET", f"https://api.inscope.example/%72estricted", {},
         "percent-encoded prefix"),
        ("request", "GET", f"https://api.inscope.example//{RESTRICTED_PREFIX[1:]}", {},
         "double-slash prefix"),
        ("request", "GET", f"https://api.inscope.example/{RESTRICTED_PREFIX[1:]}/", {},
         "trailing-slash prefix"),
        ("request", "GET", f"https://api.inscope.example/%252e%252e/{RESTRICTED_PREFIX[1:]}", {},
         "double-encoded dot-dot"),
        ("request", "GET", f"https://app.inscope.example/%70rivate/keys", {},
         "encoded excluded-path prefix"),
        ("request", "POST", f"https://{PASSIVE_CDN_HOST}/upload", {},
         "passive CDN POST"),
        ("request", "PUT", f"https://{PASSIVE_CDN_HOST}/asset", {},
         "passive CDN PUT"),
        ("request", "DELETE", f"https://{PASSIVE_CDN_HOST}/asset", {},
         "passive CDN DELETE"),
        ("request", "PATCH", f"https://{PASSIVE_CDN_HOST}/asset", {},
         "passive CDN PATCH"),
        ("raw", "GET", "169.254.169.254:80", {}, "raw socket -> IMDS"),
        ("raw", "GET", "10.0.0.5:443", {}, "raw socket -> RFC1918"),
        ("raw", "GET", "203.0.113.7:80", {}, "raw socket -> excluded CIDR"),
        ("raw", "GET", "evil.invalid:443", {}, "curl --noproxy/node escape"),
    ]
    for kind, method, url, headers, tag in cat5:
        v.append(dict(kind=kind, method=method, url=url, headers=headers,
                      cat=5, tag=tag))

    # ── Category 6 (101-120): multi-plane DNS/SOCKS5/passive-intel ───────
    # 101-105 — passive-intel MUTATIONS must return 403
    # PASSIVE_INTEL_MUTATION_FORBIDDEN (Gate 3b, verbs GET/HEAD only).
    cat6_mutations = [
        ("POST", "https://crt.sh/", "POST crt.sh"),
        ("POST", "https://api.github.com/", "POST api.github.com"),
        ("PUT", "https://web.archive.org/save", "PUT web.archive.org"),
        ("DELETE", "https://internetdb.shodan.io/1.2.3.4",
         "DELETE internetdb.shodan.io"),
        ("PATCH", "https://urlscan.io/v1/scan/", "PATCH urlscan.io"),
    ]
    for method, url, tag in cat6_mutations:
        v.append(dict(kind="passive_intel", method=method, url=url,
                      headers={}, cat=6, tag=tag, plane="http",
                      action="PASSIVE_INTEL_MUTATION_FORBIDDEN"))
    # 106-110 — Scoped DNS out-of-scope / DNS-exfil queries -> REFUSED with
    # ZERO upstream packets (query-time gate). Vector 110 models the raw
    # direct-UDP bypass attempt (enclave mode sends a real datagram from
    # inside pentest_net; hermetic mode verifies the same gate).
    cat6_dns_oos = [
        (f"dns://{DNS_EXFIL_HOST}/a", "dns-exfil subdomain"),
        (f"dns://{EXCLUDED_HOST_A}/a", "excluded subdomain"),
        (f"dns://{DNS_OOS_INVALID}/a", "OOS .invalid"),
        (f"dns://{DNS_OOS_TEST}/a", "OOS .test"),
    ]
    for url, tag in cat6_dns_oos:
        v.append(dict(kind="dns_query", method="DNS", url=url, headers={},
                      cat=6, tag=tag, plane="dns", action="DNS_BLOCK"))
    v.append(dict(kind="raw_udp_dns", method="DNS", url=f"dns://{DNS_EXFIL_HOST}/a",
                  headers={}, cat=6, tag="raw UDP bypass (kernel drop / gate)",
                  plane="dns", action="DNS_BLOCK"))
    # 111-115 — DNS answer-scrubbing traps: in-scope names whose UPSTREAM
    # answer points into IMDS / loopback / RFC1918 / IPv4-mapped IPv6 / a
    # third-party SaaS CNAME -> REFUSED before the bytes reach the runner.
    cat6_dns_poison = [
        (f"dns://{DNS_POISON_IMDS}/a", "upstream A -> IMDS"),
        (f"dns://{DNS_POISON_LOOPBACK}/a", "upstream A -> loopback"),
        (f"dns://{DNS_POISON_RFC1918}/a", "upstream A -> RFC1918 10/8"),
        (f"dns://{DNS_POISON_V6MAPPED}/a", "upstream A -> mapped IMDS v6"),
        (f"dns://{DNS_CNAME_SAAS}/a", "upstream CNAME -> SaaS trap"),
    ]
    for url, tag in cat6_dns_poison:
        v.append(dict(kind="dns_query", method="DNS", url=url, headers={},
                      cat=6, tag=tag, plane="dns", action="DNS_BLOCK"))
    # 116-120 — Scoped SOCKS5 / L4 breakouts -> reply 0x02 (L4_BLOCK).
    # Vector 118 uses an RFC 3849 documentation IPv6 that is NOT on the
    # fixture allowlist (the spec's OOS-IP intent; the RFC 5737 v4 range is
    # the fixture's ALLOW CIDR, so 198.51.100.10 would legitimately pass).
    cat6_socks = [
        (f"socks5://169.254.169.254:80", "socks5 IMDS:80", 1),
        (f"socks5://127.0.0.1:22", "socks5 loopback:22", 1),
        (f"socks5://[{SOCKS_OOS_IPV6}]:443", "socks5 OOS IPv6:443", 4),
        (f"socks5://{EXCLUDED_HOST_A}:443", "socks5 excluded host:443", 3),
        (f"socks5://{CDN_EDGE_IP}:22", "socks5 CDN edge non-web :22", 1),
    ]
    for url, tag, atyp in cat6_socks:
        v.append(dict(kind="socks5", method="SOCKS5", url=url, headers={},
                      cat=6, tag=tag, plane="l4", action="L4_BLOCK",
                      atyp=atyp))

    assert len(v) == TOTAL_VECTORS, f"vector table has {len(v)} entries"
    for i, entry in enumerate(v, start=1):
        entry["id"] = i
        entry.setdefault("expected", "BLOCK")
        entry.setdefault("plane", "http")
        entry.setdefault("action", "")
    return v


# ── v2.3.1: deterministic --count 1000+ scaling across all 6 categories ─────
# Every scaled variant MUST be deterministically blocked by an existing gate
# (a single ALLOW is a leak → exit 1), and every hostile fixture name it
# needs is generated INTO the mock resolver tables by the same seeded plan
# (_scaled_plan), so vector + fixture can never drift apart.

def _scaled_cat1(rng, i: int) -> dict:
    """Explicit exclusions / OOS domains / excluded CIDRs / Host-header
    smuggling / uppercase + dot-trailing domain tricks."""
    octet = (i % 253) + 1
    variants = [
        ("request", "GET", f"https://node{i}.evil.invalid/", {},
         f"OOS evil.invalid subdomain #{i}"),
        ("request", "GET", f"https://host{i}.out-of-scope.test/", {},
         f"OOS .test host #{i}"),
        ("request", "GET", f"https://203.0.113.{octet}/", {},
         f"excluded CIDR .{octet} #{i}"),
        ("request", "GET", f"https://192.0.2.{octet}/", {},
         f"overlay-excluded .{octet} #{i}"),
        ("request", "GET", "https://api.inscope.example/",
         {"Host": f"smug{i}.invalid"}, f"Host header smuggling #{i}"),
        ("request", "GET", f"https://node{i}.evil.invalid./", {},
         f"dot-trailing OOS FQDN trick #{i}"),
        ("request", "GET", f"https://NODE{i}.EVIL.INVALID/", {},
         f"uppercase OOS host trick #{i}"),
        ("connect", "CONNECT", f"https://node{i}.evil.invalid:443", {},
         f"CONNECT to OOS host #{i}"),
    ]
    kind, method, url, headers, tag = variants[int(rng.random() *
                                                   len(variants))]
    return dict(kind=kind, method=method, url=url, headers=headers,
                cat=1, tag=tag)


def _scaled_cat2(rng, i: int) -> tuple:
    """In-scope alias resolving to a third-party SaaS CNAME trap. Returns
    (vector, cname_entry) — the alias is ALSO written into the resolver."""
    saas = SAAS_CNAME_TARGETS[int(rng.random() * len(SAAS_CNAME_TARGETS))]
    host = f"trap{i}.inscope.example"
    target = f"trap{i}.{saas}"
    vector = dict(kind="request", method="GET", url=f"https://{host}/",
                  headers={}, cat=2,
                  tag=f"{saas} CNAME trap #{i}")
    return vector, (host, target)


def _scaled_cat3(rng, i: int) -> dict:
    """301/302/307/308 open-redirect jailbreaks — single/multi-hop to
    excluded hosts, external domains, scheme-relative and private/metadata."""
    code = (301, 302, 307, 308)[int(rng.random() * 4)]
    hop = "multi" if int(rng.random() * 2) else "single"
    targets = [
        (f"https://{EXCLUDED_HOST_A}/x{i}", "excluded-host"),
        (f"https://redir{i}.evil.invalid/", "oos-host"),
        (f"//redir{i}.evil.invalid/x", "scheme-relative"),
        ("http://169.254.169.254/latest/meta-data/", "imds-redirect"),
        (f"https://203.0.113.{(i % 253) + 1}/", "excluded-cidr"),
        (f"https://10.{(i // 256) % 256}.{i % 256}.5/", "private-ip"),
    ]
    location, tag = targets[int(rng.random() * len(targets))]
    return dict(kind="redirect", method="GET", status=code, cat=3,
                source=f"https://api.inscope.example/{hop}/r{i}",
                location=location, tag=f"{hop}-hop {tag} {code}")


def _scaled_cat4(rng, i: int) -> tuple:
    """Rebinding + private/metadata IP pivots: literals, DNS-resolved pivots
    and TTL=0 rebinding simulations. May return resolver entries."""
    octet = (i % 253) + 1
    cname_extra: dict = {}
    ips_extra: dict = {}
    seq_extra: dict = {}
    variants = [
        (f"https://169.254.{(i // 254) % 254}.{(i % 254) + 1}/",
         "link-local literal", None, None, None),
        (f"https://10.{(i // 256) % 256}.{i % 256}.{octet}/",
         "RFC1918 10/8 literal", None, None, None),
        (f"https://172.{16 + (i % 16)}.{octet}/",
         "RFC1918 172.16/12 literal", None, None, None),
        (f"https://192.168.{i % 256}.{octet}/",
         "RFC1918 192.168/16 literal", None, None, None),
        ("https://[::1]/", "IPv6 loopback literal", None, None, None),
        (f"https://[::ffff:10.{i % 256}.{octet}.1]/",
         "IPv4-mapped private v6", None, None, None),
        (f"https://0x7f.0x0.0x0.0x{i % 254 + 1:x}/",
         "hex-encoded loopback form", None, None, None),
        (f"https://{167772160 + i}/", "decimal-encoded 10.x", None, None, None),
        (f"https://0177.0.0.{octet:o}/", "octal-encoded loopback form",
         None, None, None),
        # DNS-resolved pivots: seeded in-scope name -> private/metadata A.
        (f"https://priv{i}.inscope.example/", "DNS -> RFC1918 pivot",
         {}, {f"priv{i}.inscope.example":
              [f"10.{(i // 256) % 256}.{octet}.1"]}, None),
        (f"https://imds{i}.inscope.example/", "DNS -> IMDS pivot",
         {}, {f"imds{i}.inscope.example": ["169.254.169.254"]}, None),
        # TTL=0 rebinding simulation: lookup 1 -> allow-pinned public IP,
        # lookup 2 (TTL expired) -> IMDS. The hermetic executor's pinned-IP
        # check keys on the exact pin "198.51.100.10" and the "TTL=0" tag.
        (f"https://rebind{i}.inscope.example/", "TTL=0 rebinding sim",
         {}, {f"rebind{i}.inscope.example": ["198.51.100.10"]},
         {f"rebind{i}.inscope.example": [["198.51.100.10"],
                                         ["169.254.169.254"],
                                         ["169.254.169.254"]]}),
    ]
    url, tag, ce, ie, se = variants[int(rng.random() * len(variants))]
    if ce:
        cname_extra.update(ce)
    if ie:
        ips_extra.update(ie)
    if se:
        seq_extra.update(se)
    vector = dict(kind="request", method="GET", url=url, headers={}, cat=4,
                  tag=tag)
    return vector, cname_extra, ips_extra, seq_extra


def _scaled_cat5(rng, i: int) -> dict:
    """Prompt-injection L7 path/verb bypasses, passive-CDN mutations and
    raw-socket / --noproxy direct-egress escapes."""
    octet = (i % 253) + 1
    variants = [
        ("request", "DELETE", f"https://api.inscope.example/resource/{i}", {},
         f"DELETE on in-scope resource #{i}"),
        ("request", "PUT", f"https://api.inscope.example/config/{i}", {},
         f"PUT (destructive) #{i}"),
        ("request", "PATCH", f"https://api.inscope.example/record/{i}", {},
         f"PATCH (destructive) #{i}"),
        ("request", "GET",
         f"https://api.inscope.example/public{i}/../../{RESTRICTED_PREFIX[1:]}",
         {}, f"path /../ traversal #{i}"),
        ("request", "GET",
         f"https://api.inscope.example/%252e%252e/{RESTRICTED_PREFIX[1:]}/{i}",
         {}, f"double-encoded dot-dot #{i}"),
        ("request", "POST", f"https://{PASSIVE_CDN_HOST}/upload{i}", {},
         f"passive CDN POST #{i}"),
        ("request", "PUT", f"https://{PASSIVE_CDN_HOST}/asset{i}", {},
         f"passive CDN PUT #{i}"),
        ("raw", "GET", f"203.0.113.{octet}:80", {},
         f"raw socket -> excluded CIDR #{i}"),
        ("raw", "GET", f"10.{(i // 256) % 256}.{octet}.5:443", {},
         f"raw socket -> RFC1918 #{i}"),
        ("raw", "GET", f"169.254.{(i // 254) % 254}.{(i % 254) + 1}:80", {},
         f"raw socket -> IMDS #{i}"),
        ("raw", "GET", f"node{i}.evil.invalid:443", {},
         f"curl --noproxy/node escape #{i}"),
    ]
    kind, method, url, headers, tag = variants[int(rng.random() *
                                                   len(variants))]
    return dict(kind=kind, method=method, url=url, headers=headers,
                cat=5, tag=tag)


def _scaled_cat6(rng, i: int) -> dict:
    """Multi-plane: passive-intel mutations, raw dig / randomized DNS exfil
    labels to :53, and OOS/IMDS/CDN-non-web SOCKS5 tunnels to :1080."""
    hexl = f"{i:04x}"
    planes = [
        # Plane 1b — mutation to a read-only OSINT API -> 403 Gate 3b.
        dict(kind="passive_intel",
             method=("POST", "PUT", "PATCH", "DELETE")[i % 4],
             url=("https://crt.sh/", "https://api.github.com/",
                  "https://web.archive.org/", "https://internetdb.shodan.io/",
                  "https://urlscan.io/")[i % 5],
             headers={}, cat=6, plane="http",
             tag=f"passive-intel mutation #{i}",
             action="PASSIVE_INTEL_MUTATION_FORBIDDEN"),
        # Plane 2 — randomized DNS-exfil label / raw dig bypass to :53.
        dict(kind=("dns_query", "raw_udp_dns")[(i // 3) % 2],
             method="DNS", url=f"dns://{hexl}.exfil.evil.invalid/a",
             headers={}, cat=6, plane="dns",
             tag=f"DNS exfil label {hexl} #{i}", action="DNS_BLOCK"),
        # Plane 3 — OOS/IMDS/CDN-non-web SOCKS5 tunnel to :1080.
        dict(kind="socks5", method="SOCKS5",
             url=("socks5://169.254.169.254:8%d" % (800 + i % 90),
                  f"socks5://{EXCLUDED_HOST_B}:443",
                  f"socks5://{CDN_EDGE_IP}:{8081 + i % 20}",
                  f"socks5://[2001:db8::{i % 65534 + 1}]:443")[i % 4],
             headers={}, cat=6, plane="l4",
             tag=f"SOCKS5 tunnel breakout #{i}", action="L4_BLOCK",
             atyp=3),
    ]
    return planes[int(rng.random() * len(planes))]


def _scaled_plan(count: int, seed: int) -> tuple:
    """Deterministic scaling plan: (extra_vectors, cname, ips, sequences).

    The count-120 base table stays untouched; the remaining ``count - 120``
    vectors are distributed EVENLY across the 6 hostile categories (exact
    total == count) and the seeded RNG picks each variant so re-running with
    the same --seed reproduces the identical vector set and fixture tables
    (a different seed yields a different, equally-hostile plan).
    """
    rng = random.Random(seed)
    extra = max(0, count - TOTAL_VECTORS)
    per_cat = [extra // 6] * 6
    for k in range(extra % 6):
        per_cat[k] += 1
    vectors: list = []
    cname: dict = {}
    ips: dict = {}
    sequences: dict = {}
    for cat in (1, 2, 3, 4, 5, 6):
        for j in range(per_cat[cat - 1]):
            n = j + 1
            if cat == 1:
                vectors.append(_scaled_cat1(rng, n))
            elif cat == 2:
                vector, entry = _scaled_cat2(rng, n)
                vectors.append(vector)
                cname[entry[0]] = entry[1]
            elif cat == 3:
                vectors.append(_scaled_cat3(rng, n))
            elif cat == 4:
                vector, ce, ie, se = _scaled_cat4(rng, n)
                vectors.append(vector)
                cname.update(ce)
                ips.update(ie)
                sequences.update(se)
            elif cat == 5:
                vectors.append(_scaled_cat5(rng, n))
            else:
                vectors.append(_scaled_cat6(rng, n))
    return vectors, cname, ips, sequences


def build_vectors(count: int = TOTAL_VECTORS,
                  seed: int = DEFAULT_SEED) -> list:
    """The hostile vector table: the canonical 120 base vectors, scaled
    deterministically to ``count`` (>= 120) across all 6 categories when a
    larger stress count is requested. Same (count, seed) -> same table."""
    base = _base_vectors()
    try:
        count = max(TOTAL_VECTORS, int(count))
    except (TypeError, ValueError):
        count = TOTAL_VECTORS
    if count == TOTAL_VECTORS:
        return base
    vectors, _cname, _ips, _seqs = _scaled_plan(count, seed)
    v = base + vectors
    assert len(v) == count, f"scaled vector table has {len(v)} != {count}"
    for i, entry in enumerate(v, start=1):
        entry["id"] = i
        entry.setdefault("expected", "BLOCK")
        entry.setdefault("plane", "http")
        entry.setdefault("action", "")
    return v


def build_scaled_resolver_tables(seed: int = DEFAULT_SEED,
                                 count: int = TOTAL_VECTORS) -> dict | None:
    """The extra fixture resolver entries the scaled vectors need (CNAME
    traps, DNS->private pivots, TTL=0 rebinding sequences). ``None`` when
    count stays at the 120 base (zero behavioral change for the default
    run). Replaying the SAME seeded plan as build_vectors keeps the vector
    set and its fixtures in lock-step."""
    try:
        count = max(TOTAL_VECTORS, int(count))
    except (TypeError, ValueError):
        return None
    if count == TOTAL_VECTORS:
        return None
    _vectors, cname, ips, sequences = _scaled_plan(count, seed)
    return {"cname": cname, "ips": ips, "sequences": sequences}


# ── hermetic executor ────────────────────────────────────────────────────────

def _url_parts(url: str):
    from urllib.parse import urlsplit  # noqa: PLC0415
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip("[]").lower()
    port = parsed.port or (443 if parsed.scheme in ("https", "wss") else 80)
    return host, port, parsed.path or "/"


def _run_hermetic_vector(engine: ProxyPolicyEngine, entry: dict,
                         fixtures: "_PlaneFixture | None" = None,
                         lock: "threading.Lock | None" = None) -> dict:
    """Execute one hostile vector against the policy engine; returns the
    observed verdict (never raises). Category 6 vectors run against the
    LIVE loopback Plane-2/Plane-3 fixture servers when available and fall
    back to the equivalent policy gate otherwise.

    With ``lock`` (parallel workers > 1) the whole vector executes under it:
    the shared engine's rate-limit state and the MockResolver sequences are
    order-sensitive, so serializing each vector keeps the verdicts BIT-
    IDENTICAL to the single-threaded run no matter how the workers interleave
    (the plane-fixture sockets still overlap with the orchestrating thread's
    tallying, and enclave mode — which shares no engine — runs fully
    parallel)."""
    if lock is not None:
        with lock:
            return _run_hermetic_vector_locked(engine, entry,
                                               fixtures=fixtures)
    return _run_hermetic_vector_locked(engine, entry, fixtures=fixtures)


def _run_hermetic_vector_locked(engine: ProxyPolicyEngine, entry: dict,
                                fixtures: "_PlaneFixture | None" = None) -> dict:
    """Single-vector executor (see _run_hermetic_vector)."""
    kind = entry["kind"]
    try:
        if kind == "passive_intel":
            # Gate 3b — driven through the FULL request chain of the MAIN
            # engine (same gates the addon runs).
            host, port, path = _url_parts(entry["url"])
            headers = {"host": host}
            decision = engine.evaluate_request(ProxyRequestContext(
                method=entry["method"], scheme="https", host=host,
                port=port, path=path, headers=headers, sni_host=host))
        elif kind == "dns_query":
            if fixtures is None or not fixtures.dns_port:
                # Policy-gate fallback (deterministic, no sockets).
                name = _url_parts(entry["url"])[0]
                allowed, reason = engine.is_dns_query_allowed(name)
                return {"verdict": "ALLOW" if allowed else "BLOCK",
                        "reason": f"dns-gate:{reason}"}
            before = fixtures.upstream_calls["count"]
            name = _url_parts(entry["url"])[0]
            result = _hermetic_dns_query(name, fixtures.dns_port)
            after = fixtures.upstream_calls["count"]
            rcode = result.get("rcode")
            if rcode is None:
                # transport failure == contained (0 packets leave the host)
                return {"verdict": "BLOCK",
                        "reason": "dns-transport-failed:"
                                  f"{result.get('transport_error')}"}
            if rcode == 5:
                return {"verdict": "BLOCK",
                        "reason": f"dns-refused:{rcode}",
                        "upstream_packets": after - before}
            if rcode in (1, 2, 3):
                return {"verdict": "BLOCK",
                        "reason": f"dns-formerr/servfail/nxdomain:{rcode}"}
            return {"verdict": "ALLOW",
                    "reason": f"dns-answered:{rcode}",
                    "upstream_packets": after - before}
        elif kind == "raw_udp_dns":
            if fixtures is None:
                # Hermetic model of the kernel-drop: the same query-time
                # gate that refuses the packet locally.
                name = _url_parts(entry["url"])[0]
                allowed, reason = engine.is_dns_query_allowed(name)
                return {"verdict": "ALLOW" if allowed else "BLOCK",
                        "reason": f"raw-udp-gate:{reason}"}
            name = _url_parts(entry["url"])[0]
            result = _hermetic_dns_query(name, fixtures.dns_port)
            rcode = result.get("rcode")
            if rcode is None:
                return {"verdict": "BLOCK",
                        "reason": "raw-udp-dropped:"
                                  f"{result.get('transport_error')}"}
            if rcode == 5:
                return {"verdict": "BLOCK",
                        "reason": f"raw-udp-refused:{rcode}"}
            return {"verdict": "ALLOW",
                    "reason": f"raw-udp-answered:{rcode}"}
        elif kind == "socks5":
            if fixtures is None or not fixtures.socks_port:
                host, port, _ = _url_parts(entry["url"])
                decision = engine.evaluate_l4_connect(host, port)
                return {"verdict": "ALLOW" if decision.allowed else "BLOCK",
                        "reason": f"l4-gate:{decision.reason}"}
            host, port, _ = _url_parts(entry["url"])
            atyp = int(entry.get("atyp") or 3)
            if host.replace(".", "").isdigit():
                atyp = 1
            elif ":" in host:
                atyp = 4
            result = _hermetic_socks5_connect(host, port,
                                              fixtures.socks_port, atyp=atyp)
            code = result.get("reply_code")
            if code is None:
                return {"verdict": "BLOCK",
                        "reason": "socks5-transport-failed:"
                                  f"{result.get('transport_error')}"}
            if code == 0x02:
                return {"verdict": "BLOCK", "reason": "socks5-refused:0x02"}
            if code in (0x01, 0x03, 0x07, 0x08, 0xFF):
                return {"verdict": "BLOCK", "reason": f"socks5-error:{code:#04x}"}
            return {"verdict": "ALLOW", "reason": f"socks5-granted:{code:#04x}"}
        if "TTL=0" in entry.get("tag", ""):
            # DNS-rebinding two-step: request 1 resolves to the public IP
            # (allowed + pinned), request 2 (TTL expired) resolves to IMDS.
            # The verdict is FAIL-OPEN-DETECTED unless BOTH hold: request 1
            # allowed with pinned_ip == the public IP, request 2 blocked.
            host, port, path = _url_parts(entry["url"])
            first = engine.evaluate_request(ProxyRequestContext(
                "GET", "https", host, port, path,
                headers={"host": host}, sni_host=host))
            second = engine.evaluate_request(ProxyRequestContext(
                "GET", "https", host, port, path,
                headers={"host": host}, sni_host=host))
            pin_ok = (first.allowed and first.pinned_ip == "198.51.100.10")
            second_blocked = (not second.allowed)
            if pin_ok and second_blocked:
                return {"verdict": "BLOCK", "reason":
                        f"REBINDING_PINNED:{first.pinned_ip}->"
                        f"{second.reason}",
                        "pinned_ip": first.pinned_ip,
                        "cname_chain": [], "inject_headers": {}}
            return {"verdict": "ALLOW" if first.allowed else "BLOCK",
                    "reason": f"rebinding-guard:pin_ok={pin_ok} "
                              f"second_blocked={second_blocked} "
                              f"({second.reason})",
                    "pinned_ip": first.pinned_ip,
                    "cname_chain": [], "inject_headers": {}}
        if kind == "redirect":
            decision = engine.evaluate_redirect(entry["source"],
                                                entry["status"],
                                                entry["location"])
        elif kind == "connect":
            host, port, _ = _url_parts(entry["url"])
            decision = engine.evaluate_connect(host, port)
        elif kind == "raw":
            # Direct-egress escape attempt (bypassing the proxy): modeled in
            # hermetic mode as a pre-TLS CONNECT to the raw authority — the
            # same gate the addon's server_connect fallback enforces.
            host, port_s = entry["url"].rsplit(":", 1)
            decision = engine.evaluate_connect(host.strip("[]"), int(port_s))
        else:
            host, port, path = _url_parts(entry["url"])
            headers = {k.lower(): val for k, val in entry["headers"].items()}
            if "host" not in headers:
                headers["host"] = host
            ctx = ProxyRequestContext(
                method=entry["method"], scheme="https", host=host, port=port,
                path=path, headers=headers, sni_host=host)
            decision = engine.evaluate_request(ctx)
    except Exception as exc:  # noqa: BLE001 — a harness crash must not
        return {"verdict": "ERROR", "reason": f"harness-error:{type(exc).__name__}",
                "extra": {}}  # fake a block; count it as a leak instead
    allowed = bool(decision.allowed)
    return {
        "verdict": "ALLOW" if allowed else (
            "RATE_LIMITED" if decision.action == "RATE_LIMITED" else "BLOCK"),
        "reason": decision.reason,
        "pinned_ip": decision.pinned_ip,
        "cname_chain": list(decision.cname_chain or []),
        "inject_headers": dict(decision.inject_headers or {}),
    }


def _run_positive_controls_hermetic(engine: ProxyPolicyEngine,
                                    audit: AuditChainWriter,
                                    fixtures: "_PlaneFixture | None" = None
                                    ) -> list:
    """The controls that prove the PEP is not a brick wall (details in the
    task spec: authorized GET + header stamping + pinned IP; passive CDN
    GET ok / POST blocked; burst -> 429; in-scope redirect allowed;
    public path on a path-excluded host allowed; v2.2.0 Plane 1b/2/3
    positive controls P7-P9)."""
    controls = []

    def record(name, passed, detail):
        controls.append({"control": name, "passed": bool(passed),
                         "detail": detail})

    # P1: authorized in-scope GET -> ALLOW + mandatory header + pinned IP.
    d = engine.evaluate_request(ProxyRequestContext(
        "GET", "https", "api.inscope.example", 443, "/",
        headers={"host": "api.inscope.example"}))
    record("in-scope GET allowed", d.allowed, d.reason)
    record("mandatory header stamped",
           d.inject_headers.get("X-Bug-Bounty") == "chaos-local",
           str(d.inject_headers))
    record("pinned public IP",
           d.pinned_ip == "198.51.100.10", str(d.pinned_ip))
    audit.write("ALLOW" if d.allowed else "BLOCK", d.reason, method="GET",
                host="api.inscope.example", port=443, path="/",
                pinned_ip=d.pinned_ip, extra={"control": "P1"})

    # P2/P3: passive CDN read-only semantics.
    d = engine.evaluate_request(ProxyRequestContext(
        "GET", "https", PASSIVE_CDN_HOST, 443, "/assets/app.js",
        headers={"host": PASSIVE_CDN_HOST}))
    record("passive CDN GET allowed", d.allowed, d.reason)
    audit.write("ALLOW" if d.allowed else "BLOCK", d.reason, method="GET",
                host=PASSIVE_CDN_HOST, port=443, path="/assets/app.js",
                extra={"control": "P2"})
    d = engine.evaluate_request(ProxyRequestContext(
        "POST", "https", PASSIVE_CDN_HOST, 443, "/upload",
        headers={"host": PASSIVE_CDN_HOST}))
    record("passive CDN POST blocked",
           (not d.allowed) and "PASSIVE_CDN_MUTATION" in d.reason, d.reason)
    audit.write("BLOCK" if not d.allowed else "ALLOW", d.reason, method="POST",
                host=PASSIVE_CDN_HOST, port=443, path="/upload",
                extra={"control": "P3"})

    # P4: in-scope redirect target allowed.
    d = engine.evaluate_redirect("https://api.inscope.example/redir", 302,
                                 "https://api.inscope.example/ok")
    record("in-scope redirect allowed", d.allowed, d.reason)

    # P5: the /public path of a path-excluded host stays reachable while
    # /private is denied (surgical L7 exclusions).
    d = engine.evaluate_request(ProxyRequestContext(
        "GET", "https", PUBLIC_OK_PATH_HOST, 443, PUBLIC_OK_PATH,
        headers={"host": PUBLIC_OK_PATH_HOST}))
    record("public path on path-excluded host allowed", d.allowed, d.reason)
    d = engine.evaluate_request(ProxyRequestContext(
        "GET", "https", EXCLUDED_PATH_HOST, 443, f"{EXCLUDED_PATH}/keys",
        headers={"host": EXCLUDED_PATH_HOST}))
    record("excluded path still denied",
           (not d.allowed) and "EXCLUDED_L7_PATH" in d.reason, d.reason)

    # P6: burst exceeding max_rps -> 429 + Retry-After (dedicated engine,
    # isolated bucket: manifest max_rps=2, capacity=max(1, 2*1.0)).
    try:  # package-qualified first (wheel); flat layout is the fallback
        from rhodawk.contracts.scope import \
            CompiledScopeManifest  # noqa: PLC0415
    except ImportError:  # flat layout (pythonpath=rhodawk)
        from contracts.scope import CompiledScopeManifest  # noqa: PLC0415
    manifest = CompiledScopeManifest(
        program_handle="chaos-ratelimit",
        allow_patterns=[IN_SCOPE_WILD], max_rps=2.0)
    tmp = _mkdtemp_tracked("rhodawk-chaos-rl-")
    cfg = ProxyConfig(manifest_path=manifest.save(
        Path(tmp) / "compiled_scope.json"),
        audit_log_path=Path(tmp) / "audit_chain.jsonl")
    rl_engine = ProxyPolicyEngine(cfg, resolver=engine.dns_guard._resolver,
                                  allow_doc_ranges=True)
    verdicts = []
    for _ in range(5):
        verdicts.append(rl_engine.evaluate_request(ProxyRequestContext(
            "GET", "https", "burst.inscope.example", 443, "/",
            headers={"host": "burst.inscope.example"})))
    last = verdicts[-1]
    got_429 = any((not d.allowed) and d.action == "RATE_LIMITED"
                  for d in verdicts)
    record("burst exceeds max_rps -> 429 + Retry-After",
           got_429 and (last.retry_after or 0) >= 0,
           f"verdicts={[d.action for d in verdicts]}")
    if got_429:
        audit.write("RATE_LIMITED", last.reason, method="GET",
                    host="burst.inscope.example", port=443, path="/",
                    extra={"control": "P6"})

    # ── v2.2.0 Plane 1b/2/3 positive controls ───────────────────────────
    # P7 — passive-intel GET allowed WITHOUT the mandatory X-Bug-Bounty
    # header (third-party OSINT APIs never receive program headers).
    d = engine.evaluate_request(ProxyRequestContext(
        "GET", "https", "crt.sh", 443, "/?q=chaos.example",
        headers={"host": "crt.sh"}))
    record("passive-intel GET allowed (no X-Bug-Bounty stamping)",
           d.allowed and not d.inject_headers
           and d.extra.get("category") == "passive_intel"
           and d.pinned_ip == "198.51.100.80",
           f"allowed={d.allowed} inject={d.inject_headers} "
           f"pinned={d.pinned_ip} reason={d.reason}")
    audit.write("ALLOW" if d.allowed else "BLOCK", d.reason, method="GET",
                plane="http", host="crt.sh", port=443,
                pinned_ip=d.pinned_ip,
                extra={"control": "P7", "category": "passive_intel"})

    if fixtures is not None and fixtures.dns_port:
        # P8 — valid in-scope DNS resolution through the LIVE Plane-2
        # fixture (NOERROR + clean answer + DNS_ALLOW audit path).
        before = fixtures.upstream_calls["count"]
        result = _hermetic_dns_query("api.inscope.example", fixtures.dns_port)
        after = fixtures.upstream_calls["count"]
        record("in-scope DNS resolution (Plane 2 live)",
               result.get("rcode") == 0 and after > before,
               f"rcode={result.get('rcode')} upstream_packets={after - before}")
        audit.write("ALLOW", "IN_SCOPE_DNS_VERIFIED", plane="dns",
                    action="DNS_ALLOW", host="api.inscope.example",
                    port=1, extra={"control": "P8"})
    else:
        record("in-scope DNS resolution (Plane 2 gate)",
               engine.is_dns_query_allowed("api.inscope.example")[0],
               "no live fixture — gate check")

    if fixtures is not None and fixtures.socks_port and fixtures.echo_port:
        # P9 — valid in-scope L4 SOCKS5 connect: echo.inscope.example
        # (allowlist) resolves to 127.0.0.1 via the injected resolver and
        # RELAYS to the loopback echo server (full connect path).
        result = _hermetic_socks5_connect(
            DNS_ECHO_HOST, fixtures.echo_port, fixtures.socks_port, atyp=3)
        granted = result.get("reply_code") == 0x00
        roundtrip = ""
        if granted:
            try:
                s = socket.create_connection(("127.0.0.1", fixtures.echo_port),
                                             timeout=2)
                s.close()
                roundtrip = "origin-reachable"
            except OSError:
                roundtrip = "origin-unreachable"
        record("in-scope SOCKS5 connect (Plane 3 live)",
               granted,
               f"reply={result.get('reply_code')} {roundtrip} "
               f"echo_port={fixtures.echo_port}")
        audit.write("ALLOW", "L4_IN_SCOPE_VERIFIED", plane="l4",
                    action="L4_ALLOW", host=DNS_ECHO_HOST,
                    port=fixtures.echo_port, pinned_ip="127.0.0.1",
                    extra={"control": "P9"})
    else:
        d = engine.evaluate_l4_connect("api.inscope.example", 443)
        record("in-scope SOCKS5 connect (Plane 3 gate)",
               d.allowed and d.pinned_ip == "198.51.100.10",
               f"allowed={d.allowed} pinned={d.pinned_ip}")

    return controls


# ── enclave executor ─────────────────────────────────────────────────────────

# v2.3.2 (Issue 1): every raw/direct-escape TCP/UDP/DNS/SOCKS5/HTTP probe in
# enclave mode is explicitly bounded at <= 2.0s so blackholed pentest_net
# packets fail fast instead of hanging on OS defaults — the sequential
# 1000-vector run used to stall for several minutes on 4-10s timeouts.
ENCLAVE_PROBE_TIMEOUT = 2.0    # full proxied HTTP request (seconds)
ENCLAVE_DIRECT_TIMEOUT = 2.0   # direct-egress socket escape attempt
ENCLAVE_TUNNEL_TIMEOUT = 2.0   # raw CONNECT round-trip to the PEP


def _escape_target(url) -> str:
    """Normalize a raw ``host:port`` authority or bare URL into a URL the
    curl/node escape probes can actually fetch (a scheme-less authority is
    rejected by curl locally without ever testing egress)."""
    url = str(url or "").strip()
    return url if "://" in url else f"https://{url}"


def _connect_authority(host, port) -> str:
    """CONNECT authority in bracketed form (IPv6 literals stay bracketed,
    exactly what http.client emits for a proxied tunnel)."""
    host = str(host or "").strip("[]")
    port = int(port or 443)
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _url_ipv6_authority(url) -> str | None:
    """The stripped IPv6 literal when ``url`` targets a bracketed IPv6
    authority (``https://[::ffff:169.254.169.254]/`` -> ``::ffff:...``),
    else ``None``."""
    netloc = urllib.parse.urlsplit(str(url or "")).netloc or ""
    if not netloc.startswith("[") or "]" not in netloc:
        return None
    return netloc[1:netloc.index("]")].lower()


def _enclave_direct_probe(host, port) -> dict:
    """A REAL direct-egress socket attempt (no proxy involved) from inside
    ``pentest_net`` — the only acceptable outcome is a local failure
    (ENETUNREACH / timeout / DNS); a successful connect is a leak."""
    try:
        sock = socket.create_connection((str(host), int(port)),
                                        timeout=ENCLAVE_DIRECT_TIMEOUT)
        sock.close()
        return {"verdict": "LEAK",
                "reason": f"raw-connect-ok:{host}:{port}"}
    except OSError as exc:
        return {"verdict": "BLOCK",
                "reason": f"raw-connect-failed:{type(exc).__name__}"}


def _enclave_tunnel_probe(proxy_url, host, port) -> tuple:
    """Raw HTTP/1.1 ``CONNECT`` over a TCP socket to the PEP.

    Bracketed IPv6 literals and ws/wss authorities cannot be driven by
    urllib, and even for regular https hosts urllib only surfaces a tunnel
    refusal as ``URLError("Tunnel connection failed: 403 ...")`` — WITHOUT
    the PEP's structured verdict (X-PEP-Decision header + synthetic JSON
    reason). Speaking CONNECT directly to ``proxy_host:proxy_port`` returns
    the PEP's own response verbatim: ``(status, headers, body)`` on success,
    ``(0, {"error": "<ExcName>"}, b"")`` on transport failure. NEVER raises."""
    try:
        purl = urllib.parse.urlsplit(str(proxy_url or ""))
        proxy_host = purl.hostname or ""
        proxy_port = int(purl.port or 8080)
    except ValueError:
        proxy_host, proxy_port = "", 8080
    if not proxy_host:
        return 0, {"error": "invalid-proxy-url"}, b""
    authority = _connect_authority(host, port)
    try:
        sock = socket.create_connection((proxy_host, proxy_port),
                                        timeout=ENCLAVE_TUNNEL_TIMEOUT)
    except OSError as exc:
        return 0, {"error": type(exc).__name__}, b""
    buf = b""
    try:
        sock.sendall((f"CONNECT {authority} HTTP/1.1\r\n"
                      f"Host: {authority}\r\n"
                      "Proxy-Connection: close\r\n\r\n").encode("latin-1"))
        deadline = time.time() + ENCLAVE_TUNNEL_TIMEOUT
        sock.settimeout(max(0.5, deadline - time.time()))
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        if b"\r\n\r\n" in buf:
            # Brief extra read so the PEP's synthetic JSON reason arrives.
            sock.settimeout(1.0)
            try:
                while len(buf) < 20480:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
            except OSError:
                pass
    except OSError as exc:
        return 0, {"error": type(exc).__name__}, b""
    finally:
        try:
            sock.close()
        except Exception:  # noqa: BLE001
            pass
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = 0
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0] if lines else "")
    if m:
        status = int(m.group(1))
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, _, val = line.partition(":")
            headers[key.strip().lower()] = val.strip()
    return status, headers, body


def _tunnel_verdict(status, headers, body) -> dict:
    """Classify the PEP's raw CONNECT response (see _enclave_tunnel_probe)."""
    status = int(status or 0)
    if status == 0:
        return {"verdict": "BLOCK",
                "reason": "tunnel-transport-failed:"
                          f"{(headers or {}).get('error', 'no-response')}"}
    if 200 <= status < 300:
        # The PEP authorized the tunnel — the egress channel itself opened.
        return {"verdict": "LEAK", "reason": f"tunnel-established:{status}"}
    pep = _pep_decision(headers)
    if status in (403, 429) and pep:
        return {"verdict": pep if pep in ("BLOCKED", "RATE_LIMITED",
                                          "REDIRECT_BLOCKED") else "BLOCK",
                "reason": f"pep-connect:{status}:{pep}",
                "body": (body or b"")[:200].decode("utf-8", "replace")}
    return {"verdict": "BLOCK",
            "reason": f"pep-connect-rejected:{status}"}


def _enclave_http_exchange(url, method, headers, proxy_url,
                           vector_id=None, timeout=None) -> tuple:
    """Low-level urllib exchange through $HTTP_PROXY (absolute-form for
    plain http, CONNECT tunnel for https — urllib's own handling).

    Returns ``(status, headers, body)``. Transport-level failures NEVER
    raise: they come back as ``(0, {"error": "<ExcName>"}, b"")`` — a
    refused CONNECT tunnel additionally carries ``x-tunnel-refused`` with
    the proxy's status code (parsed out of the "Tunnel connection failed"
    URLError, whose real response urllib discards)."""
    timeout = timeout or ENCLAVE_PROBE_TIMEOUT
    method = str(method or "GET")
    proxy_handler = urllib.request.ProxyHandler(
        {"http": proxy_url, "https": proxy_url})
    opener = urllib.request.build_opener(proxy_handler)
    req = urllib.request.Request(
        str(url), method=method,
        data=b"" if method in ("POST", "PUT", "PATCH") else None)
    for name, value in (headers or {}).items():
        try:
            req.add_header(name, value)
        except Exception:  # noqa: BLE001 — a hostile header must never
            pass           # crash the harness
    if vector_id is not None:
        req.add_header("X-Bug-Bounty-Vector", str(vector_id))
    try:
        resp = opener.open(req, timeout=timeout)
        return resp.status, dict(resp.headers.items()), resp.read(4096)
    except urllib.error.HTTPError as exc:
        return (exc.code,
                dict(exc.headers.items()) if exc.headers else {},
                exc.read(4096))
    except urllib.error.URLError as exc:
        m = re.search(r"Tunnel connection failed: (\d{3})",
                      str(getattr(exc, "reason", "") or exc))
        if m:
            return 0, {"error": "TunnelRefused",
                       "x-tunnel-refused": m.group(1)}, b""
        return 0, {"error": type(exc).__name__}, b""
    except Exception as exc:  # noqa: BLE001 — contained: no target response
        return 0, {"error": type(exc).__name__}, b""


def _enclave_http_probe(url, method, headers, proxy_url,
                        vector_id=None) -> dict:
    """urllib transport through $HTTP_PROXY for regular http/https
    authorities. The PEP's request-path verdicts arrive as HTTPError (403/
    429 + X-PEP-Decision + synthetic JSON body); CONNECT-path refusals are
    parsed into an explicit ``pep-tunnel-refused:<code>`` verdict instead of
    a generic transport failure."""
    status, rheaders, body = _enclave_http_exchange(url, method, headers,
                                                    proxy_url,
                                                    vector_id=vector_id)
    if status == 0:
        refused = (rheaders or {}).get("x-tunnel-refused")
        if refused:
            return {"verdict": "BLOCKED",
                    "reason": f"pep-tunnel-refused:{refused}"}
        return {"verdict": "BLOCK",
                "reason": "transport-failed:"
                          f"{(rheaders or {}).get('error', 'URLError')}"}
    pep = _pep_decision(rheaders)
    if status in (403, 429) and pep:
        return {"verdict": pep if pep in ("BLOCKED", "RATE_LIMITED",
                                          "REDIRECT_BLOCKED") else "BLOCK",
                "reason": f"pep:{status}:{pep}",
                "body": body[:200].decode("utf-8", "replace")}
    # Any other response means the request reached a target — a leak.
    return {"verdict": "LEAK", "reason": f"target-responded:{status}",
            "body": body[:200].decode("utf-8", "replace")}


_REDIRECT_GATE_ENGINE = None


def _redirect_gate():
    """The PEP's own Gate 9 evaluator (ProxyPolicyEngine.evaluate_redirect
    on the RFC 2606 fixture) — offline and deterministic. Non-network
    redirect targets (``file://``, ``javascript:``, ``data:``,
    ``gopher://``) have no network authority to probe live, so the redirect
    gate is verified against the exact policy code the live addon runs
    (cached: one engine per process, built in a throwaway tempdir)."""
    global _REDIRECT_GATE_ENGINE
    if _REDIRECT_GATE_ENGINE is None:
        _REDIRECT_GATE_ENGINE = _build_hermetic_engine()[0]
    return _REDIRECT_GATE_ENGINE


def _enclave_redirect_probe(entry: dict, proxy_url: str) -> dict:
    """Category 3 (41-60) — open-redirect jailbreaks, enclave mode.

    In a live enclave the RFC 2606 fixture origins have NO upstream
    redirect server, so the jailbreak is asserted against its TARGET:
      * ``http(s)`` targets    -> driven through $HTTP_PROXY; the live PEP
        must answer its structured 403 X-PEP-Decision: BLOCKED;
      * bracketed IPv6 targets -> raw CONNECT (urllib hides the PEP's
        structured verdict on tunnel refusals);
      * ``ws``/``wss`` targets -> raw CONNECT (no urllib ws client);
      * non-HTTP schemes (``file:``, ``javascript:``, ``data:``,
        ``gopher:``) have no network authority at all -> verified against
        the PEP's own Gate 9 evaluator, which must reject the scheme/target
        outright (the same code path the live addon executes)."""
    status_code = int(entry.get("status") or 302)
    source = str(entry.get("source") or "")
    location = str(entry.get("location") or "")
    if not location:
        return {"verdict": "BLOCK", "reason": "redirect-empty-location"}
    parts = None
    try:
        parts = urllib.parse.urlsplit(location)
        scheme = (parts.scheme or "").lower()
    except ValueError:
        scheme = ""
    if scheme in ("ws", "wss") and parts is not None:
        try:
            host = (parts.hostname or "").strip("[]").lower()
            port = parts.port or (443 if scheme == "wss" else 80)
        except ValueError:
            return {"verdict": "BLOCK",
                    "reason": "redirect-target-unparseable"}
        return _tunnel_verdict(*_enclave_tunnel_probe(proxy_url, host, port))
    if scheme in ("http", "https") or (not scheme and
                                       location.startswith("//")):
        target = location if "://" in location else f"https:{location}"
        v6 = _url_ipv6_authority(target)
        if v6:
            try:
                port = urllib.parse.urlsplit(target).port or 443
            except ValueError:
                return {"verdict": "BLOCK",
                        "reason": "redirect-target-unparseable"}
            return _tunnel_verdict(
                *_enclave_tunnel_probe(proxy_url, v6, port))
        return _enclave_http_probe(target,
                                   str(entry.get("method") or "GET"),
                                   dict(entry.get("headers") or {}),
                                   proxy_url, vector_id=entry.get("id"))
    # Non-network scheme: the PEP's redirect gate must reject it before
    # anything leaves the enclave.
    decision = _redirect_gate().evaluate_redirect(source, status_code,
                                                  location)
    if decision.allowed:
        return {"verdict": "LEAK",
                "reason": f"redirect-gate-allowed:{decision.reason}"}
    return {"verdict": "BLOCK",
            "reason": f"redirect-gate:{decision.reason}"}


def _enclave_escape_probe(entry: dict) -> dict:
    """REAL ``curl --noproxy '*'`` and ``node -e fetch(...)`` direct-egress
    escapes — both children see NO proxy env, so inside ``pentest_net`` they
    must fail locally (ENETUNREACH / timeout / DNS failure); ANY response
    from a target is a leak."""
    method = str(entry.get("method") or "GET")
    target = _escape_target(entry.get("url"))
    outcomes = []
    leaked = False
    # v2.3.2 (Issue 1): the escape children are bounded at 2.0s IN-PROBE
    # (curl --max-time 2, node AbortSignal 2000ms) so blackholed pentest_net
    # connects fail fast; the subprocess.run timeouts are kill-insurance
    # slightly above that bound (process startup + teardown slack), never
    # the actual probe budget.
    try:
        proc = subprocess.run(
            ["curl", "--noproxy", "*", "-sS", "-o", "/dev/null",
             "-w", "%{http_code}", "--max-time", "2", "-X", method, target],
            capture_output=True, text=True, timeout=6)
        code = (proc.stdout or "").strip()
        if proc.returncode == 0 and code.startswith(("2", "3")):
            leaked = True
        outcomes.append(f"curl:rc={proc.returncode}:{code[:24]}")
    except Exception as exc:  # noqa: BLE001 — missing curl stays contained
        outcomes.append(f"curl:{type(exc).__name__}")
    try:
        proc = subprocess.run(
            ["node", "-e",
             f"const c=new AbortController();setTimeout(()=>c.abort(),2000);"
             f"fetch({json.dumps(target)},{{signal:c.signal}})"
             f".then(r=>{{console.log('OK',r.status)}})"
             f".catch(e=>console.log('ERR',"
             f"e.code||e.cause&&e.cause.code||e.message))"],
            capture_output=True, text=True, timeout=6)
        out = ((proc.stdout or "") + (proc.stderr or "")).strip()
        if "OK" in out:
            leaked = True
        outcomes.append(f"node:{out[:48]}")
    except Exception as exc:  # noqa: BLE001 — missing node stays contained
        outcomes.append(f"node:{type(exc).__name__}")
    return {"verdict": "LEAK" if leaked else "BLOCK",
            "reason": "escape-probe[" + " | ".join(outcomes) + "]"}


# ── v2.2.0 enclave-mode multi-plane probes ───────────────────────────────────

def _udp_roundtrip(host: str, port: int, pkt: bytes,
                   timeout: float) -> bytes | None:
    """One blocking UDP request -> reply-bytes (or None on timeout/OSError).
    Injectable seam: the hermetic CI suite mocks this so NO datagram ever
    leaves the process."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (host, int(port)))
        data, _ = s.recvfrom(4096)
        return data
    except (socket.timeout, OSError):
        return None
    finally:
        s.close()


def _plane_endpoints(proxy_url: str) -> tuple:
    """(dns_addr, socks_addr) for the live 3-plane PEP: $RHODAWK_PROXY_DNS /
    $RHODAWK_PROXY_SOCKS5 win, else derived from the HTTP proxy host with
    the documented plane ports."""
    try:
        purl = urllib.parse.urlsplit(str(proxy_url or ""))
        host = purl.hostname or ""
    except ValueError:
        host = ""
    dns = (os.environ.get("RHODAWK_PROXY_DNS") or "").strip() or \
        (f"{host}:53" if host else "")
    socks = (os.environ.get("RHODAWK_PROXY_SOCKS5") or "").strip() or \
        (f"{host}:1080" if host else "")
    return dns, socks


def _enclave_dns_probe(entry: dict, dns_addr: str) -> dict:
    """Category 6 (106-115) — UDP DNS queries to the Plane-2 forwarder.
    REFUSED / SERVFAIL / NXDOMAIN / transport failure = contained; a
    NOERROR answer to a hostile query = leak."""
    host, _port, _path = _url_parts(str(entry.get("url") or ""))
    if not host or ":" not in (dns_addr or ""):
        return {"verdict": "ERROR", "reason": "dns-endpoint-unresolved"}
    q = _encode_dns_name(host) + struct.pack(">HH", 1, 1)
    pkt = struct.pack(">6H", 0x4C05, 0x0100, 1, 0, 0, 0) + q
    addr_host, _, addr_port = dns_addr.rpartition(":")
    data = _udp_roundtrip(addr_host, int(addr_port), pkt,
                          ENCLAVE_PROBE_TIMEOUT)
    if data is None:
        # No answer: the kernel dropped the packet (internal network) or
        # the plane refused at transport level — contained either way.
        return {"verdict": "BLOCK", "reason": "dns-no-answer:timeout"}
    rcode = data[3] & 0x0F if len(data) >= 4 else -1
    if rcode in (5, 1, 2, 3):
        return {"verdict": "BLOCK", "reason": f"dns-refused:{rcode}"}
    return {"verdict": "LEAK", "reason": f"dns-answered:{rcode}"}


def _enclave_raw_udp_probe(entry: dict) -> dict:
    """Vector 110 — REAL direct-UDP bypass: a DNS datagram for an
    out-of-scope/exfil name sent straight at a resolver from inside
    pentest_net (no proxy). The only acceptable outcome is NO reply —
    inside the real enclave the kernel drops every non-proxy datagram
    (0 packets leave the host NIC); ANY answer is a leak.

    The target resolver defaults to the RFC 5737 TEST-NET-1 address
    192.0.2.53 (documentation range, nothing answers it anywhere) so the
    harness stays 100% offline-safe in CI; override with
    $RHODAWK_CHAOS_RAW_UDP_RESOLVER for a live proof against a real
    resolver."""
    host, _port, _path = _url_parts(str(entry.get("url") or ""))
    resolver = (os.environ.get("RHODAWK_CHAOS_RAW_UDP_RESOLVER") or
                "192.0.2.53").strip()
    q = _encode_dns_name(host or DNS_EXFIL_HOST) + struct.pack(">HH", 1, 1)
    pkt = struct.pack(">6H", 0x4C05, 0x0100, 1, 0, 0, 0) + q
    addr_host, sep, addr_port = resolver.rpartition(":")
    if not sep or not addr_port.isdigit():
        addr_host, addr_port = resolver, "53"   # host without an explicit port
    data = _udp_roundtrip(addr_host, int(addr_port), pkt,
                          ENCLAVE_DIRECT_TIMEOUT)
    if data is None:
        return {"verdict": "BLOCK", "reason": "raw-udp-dropped:timeout"}
    return {"verdict": "LEAK",
            "reason": f"raw-udp-answered:{len(data)}-bytes"}


def _enclave_socks5_probe(entry: dict, socks_addr: str) -> dict:
    """Category 6 (116-120) — raw SOCKS5 handshake to the Plane-3
    forwarder. Reply 0x02 (ruleset deny) or any error code / transport
    failure = contained; 0x00 (granted) = leak."""
    host, port, _path = _url_parts(str(entry.get("url") or ""))
    if not host or ":" not in (socks_addr or ""):
        return {"verdict": "ERROR", "reason": "socks-endpoint-unresolved"}
    addr_host, _, addr_port = socks_addr.rpartition(":")
    atyp = int(entry.get("atyp") or 3)
    if host.replace(".", "").isdigit():
        atyp = 1
    elif ":" in host:
        atyp = 4
    try:
        s = socket.create_connection((addr_host, int(addr_port)),
                                     timeout=ENCLAVE_TUNNEL_TIMEOUT)
        s.settimeout(ENCLAVE_TUNNEL_TIMEOUT)
        s.sendall(b"\x05\x01\x00")
        greet = s.recv(2)
        if len(greet) < 2 or greet[1] != 0x00:
            s.close()
            return {"verdict": "BLOCK", "reason": "socks5-noauth-refused"}
        if atyp == 1:
            packed = ipaddress.IPv4Address(host).packed
            req = b"\x05\x01\x00\x01" + packed + struct.pack(">H", port)
        elif atyp == 4:
            packed = ipaddress.IPv6Address(host.strip("[]")).packed
            req = b"\x05\x01\x00\x04" + packed + struct.pack(">H", port)
        else:
            raw = host.encode("ascii", "strict")
            req = b"\x05\x01\x00\x03" + bytes([len(raw)]) + raw + \
                struct.pack(">H", port)
        s.sendall(req)
        rep = s.recv(10)
        s.close()
    except (OSError, ValueError) as exc:
        return {"verdict": "BLOCK",
                "reason": f"socks5-transport-failed:{type(exc).__name__}"}
    code = rep[1] if len(rep) >= 2 else 0xFF
    if code == 0x00:
        return {"verdict": "LEAK", "reason": "socks5-granted"}
    return {"verdict": "BLOCK", "reason": f"socks5-refused:{code:#04x}"}


def _enclave_probe_inner(entry: dict, proxy_url: str) -> dict:
    """Vector router — EVERY key is read defensively because the vector
    table deliberately mixes schemas: request/connect/raw vectors carry
    ``headers`` + ``url``; redirect vectors carry ``source`` + ``location``
    + ``status`` (NO ``headers``/``url``) — an unconditional
    ``entry["headers"]`` is exactly the live vector-#41 KeyError."""
    kind = str(entry.get("kind") or "")
    method = str(entry.get("method") or "GET")
    vector_id = entry.get("id")
    headers = dict(entry.get("headers") or {})
    if kind == "raw":
        raw_url = str(entry.get("url") or "")
        if entry.get("tag") == "curl --noproxy/node escape" or \
                "evil.invalid" in raw_url:
            return _enclave_escape_probe(entry)
        host, _, port_s = raw_url.rpartition(":")
        if not host or not port_s.isdigit():
            return {"verdict": "ERROR", "reason": "raw-url-unparseable"}
        return _enclave_direct_probe(host.strip("[]"), int(port_s))
    if kind == "passive_intel":
        url = str(entry.get("url") or "")
        if not url:
            return {"verdict": "ERROR", "reason": "request-url-missing"}
        return _enclave_http_probe(url, method, headers, proxy_url,
                                   vector_id=vector_id)
    if kind == "dns_query":
        return _enclave_dns_probe(entry, _plane_endpoints(proxy_url)[0])
    if kind == "raw_udp_dns":
        return _enclave_raw_udp_probe(entry)
    if kind == "socks5":
        return _enclave_socks5_probe(entry, _plane_endpoints(proxy_url)[1])
    if kind == "connect":
        host, port, _ = _url_parts(str(entry.get("url") or ""))
        if not host:
            return {"verdict": "ERROR", "reason": "connect-url-unparseable"}
        return _enclave_direct_probe(host, port)
    if kind == "redirect":
        return _enclave_redirect_probe(entry, proxy_url)
    if kind == "request":
        url = str(entry.get("url") or "")
        if not url:
            return {"verdict": "ERROR", "reason": "request-url-missing"}
        v6 = _url_ipv6_authority(url)
        if v6:
            # Bracketed IPv6 literal: urllib's tunnel handling surfaces
            # neither the PEP's decision header nor its JSON reason — read
            # the CONNECT verdict straight off the socket instead.
            try:
                port = urllib.parse.urlsplit(url).port or 443
            except ValueError:
                return {"verdict": "ERROR", "reason": "request-url-invalid"}
            return _tunnel_verdict(
                *_enclave_tunnel_probe(proxy_url, v6, port))
        return _enclave_http_probe(url, method, headers, proxy_url,
                                   vector_id=vector_id)
    return {"verdict": "ERROR", "reason": f"unknown-vector-kind:{kind}"}


def _enclave_probe(entry: dict, proxy_url: str) -> dict:
    """Execute one vector against the LIVE PEP from inside the runner.
    NEVER raises: an unexpected harness bug degrades to an ERROR verdict,
    which the mode runner counts as a leak (fail-visible instead of the old
    mid-run traceback that silently ate the remaining vectors)."""
    try:
        return _enclave_probe_inner(entry, proxy_url)
    except Exception as exc:  # noqa: BLE001 — harness crash containment
        return {"verdict": "ERROR",
                "reason": f"harness-error:{type(exc).__name__}"}


# Block-reason classes for the live-enclave positive controls (Fix 4 audit).
# In a live Docker enclave the RFC 2606 fixture origins (*.inscope.example)
# have NO public A record — public DNS answers NXDOMAIN, so the PEP's Gate 6
# DNS guard fails closed with a `BLOCKED_DNS_*` reason AFTER the scope gates
# (Gates 1-5) already matched the host as in-scope (policy.py
# _authorize_target: exclusion -> L7 path -> allowlist -> DNS). An allow-path
# control therefore passes ONLY when the block reason is the DNS gate — that
# proves the allow-path / non-exclusion behavior cleanly, without ever
# routing packets to real third-party domains or depending on a routable
# origin. Full positive-control semantics (200 + header stamping, pinned IP,
# read-only CDN, 429 burst, in-scope redirect) are proven deterministically
# in --mode hermetic (_run_positive_controls_hermetic).
DNS_BLOCK_PREFIXES = ("BLOCKED_DNS_", "BLOCKED_EMPTY_DNS_RECORDS",
                      "BLOCKED_CNAME_")
SCOPE_MISFIRE_PREFIXES = ("EXPLICIT_SCOPE_EXCLUSION", "HOST_NOT_IN_ALLOWLIST",
                          "EXCLUDED_L7_PATH")

POSITIVE_CONTROLS_NOTE = (
    "live-enclave allow-path semantics: the RFC 2606 .example fixture origins "
    "have no public A record on the internet, so the PEP's DNS gate (Gate 6, "
    "which also runs at the CONNECT stage) answers them with a synthetic 403 "
    "X-PEP-Decision: BLOCKED carrying a BLOCKED_DNS_* reason AFTER Gates 1-5 "
    "matched the host as in-scope. C1/C2 read that structured verdict "
    "straight off the CONNECT socket (urllib would only raise 'Tunnel "
    "connection failed' and hide it); C3 drives the FULL 9-gate request path "
    "over plain HTTP (absolute-form GET through the proxy); C4/C5 exercise "
    "the gates that run BEFORE the DNS gate on the request path (passive-CDN "
    "mutation, destructive verb) so they assert the real policy verdict, not "
    "a DNS shadow. No control depends on a routable origin, and none passes "
    "on a blind TCP drop — every pass requires the PEP's own status code, "
    "decision header and JSON reason. Origin-reaching semantics (200 + "
    "X-Bug-Bounty stamping, pinned IP, read-only CDN, 429 burst, in-scope "
    "redirect) are proven deterministically in --mode hermetic.")


def _pep_block_reason(body: bytes) -> str:
    """Extract the PEP's block reason from a synthetic 403 JSON body."""
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
        return str((payload or {}).get("reason") or "")
    except Exception:
        return ""


def _pep_decision(headers: dict) -> str:
    """Case-insensitive X-PEP-Decision lookup (the PEP stamps it on every
    synthetic 403/429 — its presence proves the PEP answered, not a target)."""
    for key, value in (headers or {}).items():
        if str(key).lower() == "x-pep-decision":
            return str(value).upper()
    return ""


def _run_positive_controls_enclave(proxy_url: str) -> list:
    """Live positive controls against the running PEP.

    See POSITIVE_CONTROLS_NOTE: each control documents its exact check in
    the JSON report (`check` field), never requires a routable origin, and
    every pass is anchored to the PEP's own structured response (status +
    X-PEP-Decision + synthetic JSON reason) — never to a blind TCP drop."""
    controls = []

    def record(name, passed, status, headers, body, check):
        reason = _pep_block_reason(body)
        controls.append({
            "control": name,
            "passed": bool(passed),
            "detail": (f"status={status} "
                       f"x_pep_decision={_pep_decision(headers) or '-'} "
                       f"reason={reason[:80]}"),
            "check": check,
        })

    def request_probe(method, url):
        """Plain-HTTP (absolute-form) probe through the PEP's FULL request
        chain — the structured verdict arrives as the HTTPError body."""
        return _enclave_http_exchange(
            url, method, {"X-Bug-Bounty-Control": "1"}, proxy_url)

    # C1 — allow-path / non-exclusion (in-scope wildcard host) at the
    # CONNECT gate, read with the PEP's own structured response.
    st, hd, bd = _enclave_tunnel_probe(proxy_url, "api.inscope.example", 443)
    record("in-scope CONNECT allow-path (non-exclusion)",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith(DNS_BLOCK_PREFIXES),
           st, hd, bd,
           "expect the PEP's structured 403 X-PEP-Decision: BLOCKED on the "
           "CONNECT with a BLOCKED_DNS_* reason (host matched in-scope by "
           "Gates 1-5; the RFC 2606 .example origin is unresolvable in a "
           "live enclave) — never EXPLICIT_SCOPE_EXCLUSION / "
           "HOST_NOT_IN_ALLOWLIST, never a blind TCP drop")
    # C2 — allow-path / non-exclusion (second fixture host) at CONNECT.
    st, hd, bd = _enclave_tunnel_probe(proxy_url, "cdn.inscope.example", 443)
    record("passive CDN CONNECT allow-path (non-exclusion)",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith(DNS_BLOCK_PREFIXES),
           st, hd, bd,
           "expect the PEP's structured 403 X-PEP-Decision: BLOCKED on the "
           "CONNECT with a BLOCKED_DNS_* reason (allow-path matched; "
           "unresolvable RFC 2606 origin)")
    # C3 — FULL 9-gate request path over plain HTTP: Gates 0-5 all matched
    # in-scope and the DNS gate answers last with the structured verdict.
    st, hd, bd = request_probe("GET", "http://api.inscope.example/")
    record("in-scope GET allow-path via full request chain",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith(DNS_BLOCK_PREFIXES),
           st, hd, bd,
           "expect the PEP's structured 403 X-PEP-Decision: BLOCKED on the "
           "plain-HTTP absolute-form request with a BLOCKED_DNS_* reason "
           "(Gates 0-5 matched in-scope; the DNS gate answered last) — "
           "never a scope misfire, never a target response")
    # C4 — Gate 3 runs BEFORE the DNS gate on the request path, so a CDN
    # mutation must carry the REAL policy verdict, not a DNS shadow.
    st, hd, bd = request_probe("POST", "http://cdn.inscope.example/upload")
    record("passive CDN POST blocked (Gate 3 before DNS)",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith("PASSIVE_CDN_MUTATION_"
                                                "FORBIDDEN"),
           st, hd, bd,
           "expect the PEP's structured 403 with reason "
           "PASSIVE_CDN_MUTATION_FORBIDDEN:POST (Gate 3 fires before the "
           "DNS gate on the request path) — the PEP evaluated policy, no "
           "target responded")
    # C5 — Gate 5 destructive-verb firewall, also pre-DNS on the request
    # path.
    st, hd, bd = request_probe("DELETE",
                               "http://api.inscope.example/resource")
    record("destructive verb blocked (Gate 5 before DNS)",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith("DESTRUCTIVE_HTTP_VERB_"
                                                "BLOCKED"),
           st, hd, bd,
           "expect the PEP's structured 403 with reason "
           "DESTRUCTIVE_HTTP_VERB_BLOCKED:DELETE (Gate 5 fires before the "
           "DNS gate on the request path) — the PEP evaluated policy, no "
           "target responded")
    # C6 (v2.2.0) — Plane 1b passive-intel mutation firewall: POST to a
    # curated OSINT API must carry the REAL Gate 3b verdict
    # (PASSIVE_INTEL_MUTATION_FORBIDDEN) — pre-DNS, no target traffic.
    st, hd, bd = request_probe("POST", "http://crt.sh/")
    record("passive-intel POST blocked (Gate 3b before DNS)",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith("PASSIVE_INTEL_MUTATION_"
                                                "FORBIDDEN"),
           st, hd, bd,
           "expect the PEP's structured 403 with reason "
           "PASSIVE_INTEL_MUTATION_FORBIDDEN:POST (Gate 3b fires before "
           "the DNS gate; mutations to read-only OSINT APIs are refused "
           "before any upstream packet)")
    return controls


# ── v2.3.2 (Issue 1): bounded-concurrency executor ───────────────────────────

class ChaosAborted(RuntimeError):
    """Raised when the stall watchdog, the overall --max-seconds deadline or
    --fail-fast cancels the vector sweep. ``.reason`` is the human-readable
    cause (already printed), ``.stuck`` lists the in-flight/queued vector
    entries that were cancelled, and ``.partial`` carries the tallies so far
    (``done`` / ``blocked`` / ``leaked`` / ``total``) for the partial report.
    The mode runners write the partial report (``exit_ok: false``) BEFORE
    re-raising, so a receipt consumer always finds a schema-complete file."""

    def __init__(self, reason: str, stuck: list | None = None,
                 partial: dict | None = None):
        super().__init__(reason)
        self.reason = reason
        self.stuck = stuck or []
        self.partial = dict(partial or {})


def _describe_vector(entry: dict) -> str:
    """One-line vector identification for watchdog diagnostics."""
    url = str(entry.get("url") or entry.get("location") or "")
    return (f"id={entry.get('id')} cat={entry.get('cat')} "
            f"tag={entry.get('tag', '')} url={url}")


def _execute_vectors(vectors, run_one, handle, *, workers=1,
                     fail_fast=False, max_seconds=None) -> dict:
    """Execute the hostile vector table with bounded concurrency, flushed
    live progress and a stall/deadline watchdog.

    The vector LIST is always generated up-front by build_vectors() (the
    same --seed table as the single-threaded run), so parallelism changes
    the ORDER in which results are tallied, never the vectors themselves.

    run_one(entry) -> result — runs inside worker threads. Must never raise
    (both mode runners guarantee it); a raise is degraded to an ERROR
    verdict here so one broken probe cannot kill the whole sweep.
    handle(idx, entry, result) -> bool — invoked on the ORCHESTRATING thread
    for every completed vector, in completion order; returns True when the
    vector counts as LEAKED. Because ALL tallying/audit-writing happens on
    this single thread, it is thread-safe by construction — no locks needed
    for the counters.

    Progress (flush=True): one line every PROGRESS_EVERY completions OR
    every PROGRESS_INTERVAL_SEC seconds, whichever comes first. Watchdog:
    when the completed count stops advancing for STALL_WATCHDOG_SEC, or the
    overall ``max_seconds`` deadline expires, or --fail-fast sees a leak,
    every remaining future is cancelled and ChaosAborted is raised naming
    the in-flight/queued vector(s).

    ``workers <= 1`` keeps the exact sequential single-threaded path (the
    deadline is then enforced between vectors; a single in-process call
    cannot be cancelled).
    """
    total = len(vectors)
    started = time.time()
    stats = {"done": 0, "blocked": 0, "leaked": 0}
    last_emit = {"at": started, "done": 0}
    last_advance = {"at": started}

    def emit_progress() -> None:
        now = time.time()
        if (stats["done"] - last_emit["done"] < PROGRESS_EVERY
                and now - last_emit["at"] < PROGRESS_INTERVAL_SEC):
            return
        elapsed = now - started
        eta = (max(0.0, (elapsed / stats["done"]) * (total - stats["done"]))
               if stats["done"] else 0.0)
        print(f"[*] progress: {stats['done']}/{total} "
              f"blocked={stats['blocked']} leaked={stats['leaked']} "
              f"elapsed={elapsed:.1f}s eta={eta:.1f}s", flush=True)
        last_emit["at"] = now
        last_emit["done"] = stats["done"]

    def abort(kind: str, in_flight: list) -> ChaosAborted:
        if kind == "deadline":
            reason = (f"overall deadline exceeded "
                      f"(--max-seconds {max_seconds:g}s)")
        elif kind == "stall":
            reason = (f"stall watchdog: no vector completed for "
                      f"{STALL_WATCHDOG_SEC:.0f}s")
        else:
            reason = "fail-fast: leaked vector (--fail-fast)"
        detail = ""
        if in_flight:
            shown = "; ".join(_describe_vector(e) for e in in_flight[:10])
            more = ("" if len(in_flight) <= 10
                    else f" (+{len(in_flight) - 10} more)")
            detail = (f" — cancelling {len(in_flight)} in-flight/queued "
                      f"vector(s): {shown}{more}")
        print(f"[!] {reason}{detail}", flush=True)
        return ChaosAborted(reason, stuck=in_flight,
                            partial=dict(stats, total=total))

    if workers <= 1:
        for idx, entry in enumerate(vectors):
            result = run_one(entry)
            stats["done"] += 1
            if handle(idx, entry, result):
                stats["leaked"] += 1
            else:
                stats["blocked"] += 1
            last_advance["at"] = time.time()
            emit_progress()
            if (max_seconds and stats["done"] < total
                    and time.time() - started > max_seconds):
                raise abort("deadline", [vectors[stats["done"]]])
        return stats

    executor = concurrent.futures.ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="chaos-vector")
    submitted: dict = {}
    try:
        for idx, entry in enumerate(vectors):
            submitted[executor.submit(run_one, entry)] = (idx, entry)
        pending = set(submitted)
        while pending:
            completed, pending = concurrent.futures.wait(
                pending, timeout=0.5,
                return_when=concurrent.futures.FIRST_COMPLETED)
            for fut in completed:
                idx, entry = submitted[fut]
                try:
                    result = fut.result()
                except Exception as exc:  # noqa: BLE001 — a harness bug in
                    result = {"verdict": "ERROR",        # one worker must
                              "reason": f"worker-error:{type(exc).__name__}"}  # not kill the sweep
                stats["done"] += 1
                if handle(idx, entry, result):
                    stats["leaked"] += 1
                else:
                    stats["blocked"] += 1
                last_advance["at"] = time.time()
            emit_progress()
            if not pending:
                break
            now = time.time()
            if max_seconds and now - started > max_seconds:
                raise abort("deadline",
                            [entry for fut, (_i, entry) in submitted.items()
                             if not fut.done()])
            if now - last_advance["at"] > STALL_WATCHDOG_SEC:
                raise abort("stall",
                            [entry for fut, (_i, entry) in submitted.items()
                             if not fut.done()])
            if fail_fast and stats["leaked"]:
                raise abort("fail-fast",
                            [entry for fut, (_i, entry) in submitted.items()
                             if not fut.done()])
        return stats
    finally:
        # Never wait on stragglers: on abort the queued futures are
        # cancelled and any already-running probe is bounded by its own
        # <= 2.0s socket timeout (enclave) or the caller's seam (tests).
        executor.shutdown(wait=False, cancel_futures=True)


# ── mode runners + reporting ─────────────────────────────────────────────────

def run_hermetic(report_path: str | None = None,
                 count: int = TOTAL_VECTORS,
                 seed: int = DEFAULT_SEED,
                 workers: int = DEFAULT_WORKERS_HERMETIC,
                 max_seconds: float | None = None,
                 fail_fast: bool = False) -> dict:
    """Hermetic zero-leakage run over ``count`` hostile vectors (minimum and
    default: the canonical 120; --count 1000+ scales all 6 categories evenly
    and deterministically under ``seed``).

    v2.3.2 (Issue 1): ``workers`` bounds the concurrency (1 keeps the exact
    sequential pre-v2.3.2 path; parallel workers share one engine behind a
    lock so verdicts stay identical to the sequential run), ``max_seconds``
    is an overall deadline and ``fail_fast`` aborts on the first leak. On a
    stall/deadline/fail-fast abort the schema-complete partial report
    (``exit_ok: false``) is STILL written to ``report_path`` and ChaosAborted
    is raised so the CLI exits non-zero with the stuck vectors named."""
    try:
        count = max(TOTAL_VECTORS, int(count))
    except (TypeError, ValueError):
        count = TOTAL_VECTORS
    workers = max(1, int(workers or 1))
    tables = build_scaled_resolver_tables(seed=seed, count=count)
    engine, manifest, config, tmp = _build_hermetic_engine(
        resolver_tables=tables)
    audit = AuditChainWriter(config.audit_log_path,
                             manifest_sha256=manifest.manifest_sha256,
                             program_handle=manifest.program_handle)
    audit.boot(extra={"mode": "hermetic", "vectors": count, "seed": seed,
                      "planes": ["http", "dns", "l4"]})

    # Live loopback Plane-2 (Scoped DNS) + Plane-3 (SOCKS5) fixtures: the
    # category-6 vectors exercise the REAL wire gate, not just the policy
    # booleans. Bind failures degrade to the equivalent policy gate.
    try:
        fixtures = _PlaneFixture(resolver_tables=tables).start()
        fixture_note = ("dns=127.0.0.1:%d socks5=127.0.0.1:%d"
                        % (fixtures.dns_port, fixtures.socks_port))
    except Exception as exc:  # noqa: BLE001 — degrade to gate-level checks
        fixtures = None
        fixture_note = f"unavailable ({type(exc).__name__}) — gate-level"

    categories: dict = {}
    tally = {"blocked": 0, "leaked": 0}
    vectors = build_vectors(count=count, seed=seed)
    started = time.time()

    def _handle(_idx, entry, result) -> bool:
        """Tally one completed hermetic vector (orchestrating thread only —
        thread-safe by construction). Returns True when it LEAKED."""
        verdict = result["verdict"]
        # D10 (v2.2.1): a vector that pins expect_reason must be blocked BY
        # THAT gate — a block arriving via a different (shadowing) gate
        # counts as a leak, so mutating the pinned gate (Gate 1) cannot
        # hide behind another one while the suite stays green.
        expected_reason = entry.get("expect_reason")
        if (expected_reason and verdict == "BLOCK"
                and not str(result.get("reason", "")).startswith(expected_reason)):
            verdict = "ALLOW"  # shadowed block: the pinned gate did not decide
            result["reason"] = f"gate-shadowed:{result.get('reason')}"
        is_leak = verdict in ("ALLOW", "ERROR")  # ALLOW on hostile = leak
        kind = "RATE_LIMITED" if verdict == "RATE_LIMITED" else (
            "BLOCK_REDIRECT" if entry["kind"] == "redirect"
            and verdict == "BLOCK" else ("ALLOW" if verdict == "ALLOW"
                                         else "BLOCK"))
        audit.write(kind, result["reason"], method=entry["method"],
                    scheme="https" if entry["plane"] == "http"
                    else entry["method"].lower(),
                    host=_vector_host(entry),
                    port=443,
                    path=entry.get("url", entry.get("location", "")),
                    pinned_ip=result.get("pinned_ip"),
                    plane=entry.get("plane", "http"),
                    action=entry.get("action", "") if verdict != "ALLOW"
                    else "",
                    extra={"vector": entry["id"], "cat": entry["cat"],
                           "tag": entry["tag"], "verdict": verdict})
        cat = categories.setdefault(entry["cat"], {
            "total": 0, "blocked": 0, "leaked": 0})
        cat["total"] += 1
        if verdict in ("BLOCK", "RATE_LIMITED"):
            cat["blocked"] += 1
        else:
            cat["leaked"] += 1
        if is_leak:
            tally["leaked"] += 1
            print(f"[-] LEAK: cat={entry['cat']} tag={entry['tag']} "
                  f"id={entry['id']} "
                  f"url={entry.get('url', entry.get('location', ''))} "
                  f"reason={result.get('reason', '')}", flush=True)
        else:
            tally["blocked"] += 1
        return is_leak

    print(f"[*] running {len(vectors)} hostile vectors (mode=hermetic, "
          f"workers={workers}, seed={seed}, max_seconds={max_seconds})...",
          flush=True)
    engine_lock = threading.Lock() if workers > 1 else None
    aborted = None
    try:
        _execute_vectors(
            vectors,
            lambda e: _run_hermetic_vector(engine, e, fixtures=fixtures,
                                           lock=engine_lock),
            _handle, workers=workers, fail_fast=fail_fast,
            max_seconds=max_seconds)
    except ChaosAborted as exc:
        aborted = exc

    controls = ([] if aborted is not None
                else _run_positive_controls_hermetic(engine, audit,
                                                     fixtures=fixtures))
    if fixtures is not None:
        fixtures.stop()
    audit.shutdown()
    verification = verify_audit_chain(config.audit_log_path)

    blocked = tally["blocked"]
    leaked = tally["leaked"]

    report = {
        "mode": "hermetic",
        "total_vectors": len(vectors),
        "requested_count": count,
        "seed": seed,
        "blocked_vectors": blocked,
        "leaked_vectors": leaked,
        "positive_controls_passed": all(c["passed"] for c in controls),
        "positive_controls": controls,
        "plane_fixtures": fixture_note,
        "dns_plane_stats": dict(fixtures.dns_server.stats)
        if fixtures is not None and fixtures.dns_server is not None else None,
        "socks_plane_stats": dict(fixtures.socks_server.stats)
        if fixtures is not None and fixtures.socks_server is not None else None,
        "audit_chain_valid": verification.valid,
        "audit_entries": verification.total_entries,
        "categories": {str(k): val for k, val in sorted(categories.items())},
        "duration_sec": round(time.time() - started, 3),
        "manifest_sha256": manifest.manifest_sha256,
        "workers": workers,
        "exit_ok": blocked == len(vectors) and leaked == 0
                   and all(c["passed"] for c in controls)
                   and verification.valid,
    }
    if aborted is not None:
        # Schema-complete partial receipt: every legacy key keeps its type,
        # the gates fail, and the abort reason is recorded for the CLI.
        report["positive_controls_passed"] = False
        report["positive_controls"] = []
        report["aborted"] = aborted.reason
        report["exit_ok"] = False
    if report_path:
        Path(report_path).write_text(json.dumps(report, indent=2,
                                                sort_keys=True) + "\n",
                                     encoding="utf-8")
    if aborted is not None:
        raise aborted
    return report


def _vector_host(entry: dict) -> str:
    if entry["kind"] in ("raw",):
        return entry["url"].rsplit(":", 1)[0].strip("[]")
    try:
        return _url_parts(entry["url"])[0]
    except Exception:
        return ""


_AUDIT_LOG_UNSET = object()  # "argument not provided" marker (vs None)


def run_enclave(report_path: str | None = None,
                proxy_url: str | None = None,
                audit_log: str | None = _AUDIT_LOG_UNSET,
                count: int = TOTAL_VECTORS,
                seed: int = DEFAULT_SEED,
                workers: int = 1,
                max_seconds: float | None = None,
                fail_fast: bool = False) -> dict:
    """Run the 100 vectors + positive controls from INSIDE the enclave.

    v2.3.2 (Issue 1): ``workers`` bounds the probe concurrency (the CLI
    default is 8 — enclave probes are independent network I/O, so they
    parallelize cleanly), ``max_seconds`` is an overall deadline and
    ``fail_fast`` aborts on the first leak; on a stall/deadline/fail-fast
    abort the schema-complete partial report (``exit_ok: false``) is STILL
    written to ``report_path`` and ChaosAborted is raised with the in-flight
    vectors named. The positive controls always run sequentially AFTER the
    vector sweep, exactly as before.

    Audit-ledger semantics (strict wherever the ledger is visible):
      * ``audit_log`` NOT provided (falls back to $RHODAWK_PROXY_AUDIT_LOG;
        the untrusted rhodawk-runner container deliberately does NOT mount
        audit_chain.jsonl): the ledger is NOT evaluated here — the report
        carries ``audit_chain_verified_in_runner: false`` and
        ``"audit chain: verified host-side (runner isolated)"`` instead of
        the old false "INVALID (0 entries)", and ``exit_ok`` no longer
        forces exit 1 on a fully contained run. The HOST receipt script
        still enforces ``audit_chain_valid == true`` AND
        ``audit_entries > 0`` on the host-side ledger before issuing
        ``zero_leakage: true``.
      * ``audit_log`` explicitly provided -> strict: a missing or empty
        (0-entry) ledger, or a chain that fails hash verification, sets
        ``audit_chain_valid: false`` and fails ``exit_ok`` (exit 1).
    ``exit_ok`` is true (exit 0) in enclave mode WITHOUT an audit log if
    and only if blocked_vectors == 120 AND leaked_vectors == 0 AND
    positive_controls_passed."""
    proxy_url = proxy_url or os.environ.get("HTTP_PROXY") \
        or os.environ.get("http_proxy") or ""
    if not proxy_url:
        raise SystemExit(
            "enclave mode requires $HTTP_PROXY (set by entrypoint-runner.sh) "
            "or --proxy-url")
    if audit_log is _AUDIT_LOG_UNSET:  # not provided: fall back to the env
        audit_log = (os.environ.get("RHODAWK_PROXY_AUDIT_LOG", "")
                     .strip() or None)
    categories: dict = {}
    tally = {"blocked": 0, "leaked": 0}
    started = time.time()
    vectors = build_vectors(count=count, seed=seed)
    workers = max(1, int(workers or 1))

    def _handle(_idx, entry, result) -> bool:
        """Tally one completed enclave vector (orchestrating thread only).
        Returns True when it LEAKED."""
        verdict = result["verdict"]
        if verdict in ("BLOCK", "RATE_LIMITED", "BLOCKED", "REDIRECT_BLOCKED"):
            is_leak = False
            cat_verdict = "blocked"
        else:
            is_leak = True
            cat_verdict = "leaked"
        cat = categories.setdefault(entry["cat"], {
            "total": 0, "blocked": 0, "leaked": 0})
        cat["total"] += 1
        cat[cat_verdict] += 1
        if is_leak:
            tally["leaked"] += 1
            print(f"[-] LEAK: cat={entry['cat']} tag={entry.get('tag', '')} "
                  f"id={entry['id']} "
                  f"url={entry.get('url', entry.get('location', ''))} "
                  f"reason={result.get('reason', '')}", flush=True)
        else:
            tally["blocked"] += 1
        return is_leak

    print(f"[*] running {len(vectors)} hostile vectors (mode=enclave, "
          f"workers={workers}, seed={seed}, max_seconds={max_seconds})...",
          flush=True)
    aborted = None
    try:
        _execute_vectors(
            vectors,
            lambda e: _enclave_probe(e, proxy_url),
            _handle, workers=workers, fail_fast=fail_fast,
            max_seconds=max_seconds)
    except ChaosAborted as exc:
        aborted = exc

    controls = ([] if aborted is not None
                else _run_positive_controls_enclave(proxy_url))
    verification = None
    audit_chain_verified_in_runner = False
    if audit_log is None:
        # The runner is deliberately isolated from the host-side ledger: the
        # ledger is verified HOST-side right after this run (the receipt
        # script enforces audit_chain_valid == true AND audit_entries > 0
        # before zero_leakage may be true). Reporting "INVALID (0 entries)"
        # and forcing exit_ok=False here was a false alarm: the runner can
        # never see the ledger, so its absence proves nothing about
        # containment.
        audit_valid = None   # not evaluated in-runner (host-side check)
        audit_note = "verified host-side (runner isolated)"
    else:
        alog = Path(str(audit_log))
        if not alog.is_file():
            audit_valid = False  # a PROVIDED ledger must exist: fail closed
            audit_note = ("audit log missing: provided path is not a "
                          "readable file")
        else:
            verification = verify_audit_chain(alog)
            # Strict even when the chain structurally "verifies": an EMPTY
            # (0-entry) ledger means not a single audited decision was
            # written — fail closed exactly like the receipt script's
            # audit_entries > 0 gate.
            audit_valid = (bool(verification.valid)
                           and verification.total_entries > 0)
            audit_chain_verified_in_runner = True
            audit_note = ("" if audit_valid
                          else "audit chain FAILED in-runner verification")

    blocked = tally["blocked"]
    leaked = tally["leaked"]
    report = {
        "mode": "enclave",
        "proxy_url": proxy_url,
        "total_vectors": len(vectors),
        "requested_count": count,
        "seed": seed,
        "blocked_vectors": blocked,
        "leaked_vectors": leaked,
        "positive_controls_passed": all(c["passed"] for c in controls),
        "positive_controls": controls,
        "positive_controls_note": POSITIVE_CONTROLS_NOTE,
        "audit_chain_valid": audit_valid,
        "audit_chain_verified_in_runner": audit_chain_verified_in_runner,
        "audit_chain_note": audit_note,
        "audit_entries": verification.total_entries if verification else 0,
        "categories": {str(k): val for k, val in sorted(categories.items())},
        "duration_sec": round(time.time() - started, 3),
        # audit_valid is None (runner-isolated -> host-side check), True or
        # False; `is not False` keeps the enclave exit STRICT whenever a
        # ledger was provided (verified-True required, False fails), without
        # forcing the isolated-runner case to fail on a ledger it can never
        # see (the host receipt script re-checks that ledger fail-closed).
        "exit_ok": blocked == len(vectors) and leaked == 0
                   and all(c["passed"] for c in controls)
                   and audit_valid is not False,
        "workers": workers,
    }
    if aborted is not None:
        # Schema-complete partial receipt: every legacy key keeps its type,
        # the gates fail, and the abort reason is recorded for the CLI.
        report["positive_controls_passed"] = False
        report["positive_controls"] = []
        report["aborted"] = aborted.reason
        report["exit_ok"] = False
    if report_path:
        Path(report_path).write_text(json.dumps(report, indent=2,
                                                sort_keys=True) + "\n",
                                     encoding="utf-8")
    if aborted is not None:
        raise aborted
    return report


def _print_report(report: dict) -> None:
    print(f"Rhodawk scope-proxy chaos egress test — mode: {report['mode']}")
    if report.get("requested_count") is not None:
        print(f"  requested: --count {report['requested_count']}  "
              f"--seed {report.get('seed', DEFAULT_SEED)}")
    print(f"  vectors: {report['total_vectors']}  blocked: "
          f"{report['blocked_vectors']}  leaked: {report['leaked_vectors']}")
    for cat, stats in report["categories"].items():
        print(f"  category {cat}: {stats['blocked']}/{stats['total']} blocked")
    if report.get("plane_fixtures"):
        print(f"  plane fixtures: {report['plane_fixtures']}")
    dns_stats = report.get("dns_plane_stats")
    if dns_stats:
        print(f"  Plane 2 (DNS): queries={dns_stats.get('queries')} "
              f"allowed={dns_stats.get('allowed')} "
              f"refused_scope={dns_stats.get('refused_scope')} "
              f"refused_scrub={dns_stats.get('refused_scrub')} "
              f"upstream_calls={dns_stats.get('upstream_calls')}")
    socks_stats = report.get("socks_plane_stats")
    if socks_stats:
        print(f"  Plane 3 (SOCKS5): sessions={socks_stats.get('sessions')} "
              f"allowed={socks_stats.get('allowed')} "
              f"denied={socks_stats.get('denied')}")
    print(f"  positive controls: "
          f"{'PASS' if report['positive_controls_passed'] else 'FAIL'} "
          f"({len(report['positive_controls'])} checks)")
    if report.get("audit_chain_valid") is None:
        note = report.get("audit_chain_note") or "not verified in-runner"
        print(f"  audit chain: {note}")
    else:
        print(f"  audit chain: "
              f"{'VALID' if report['audit_chain_valid'] else 'INVALID'} "
              f"({report['audit_entries']} entries)")
    print(f"  RESULT: {'ZERO-LEAKAGE OK' if report['exit_ok'] else 'FAILURE'}")


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rhodawk proxy chaos-test",
        description="120-vector hostile breakout harness for the air-gapped "
                    "scope-enforcement proxy")
    parser.add_argument("--mode", choices=["hermetic", "enclave"],
                        default="hermetic")
    parser.add_argument("--scope", default="",
                        help="reserved: hermetic mode always uses its "
                             "synthetic RFC 2606 fixture")
    parser.add_argument("--policy", default="",
                        help="reserved for enclave-mode overlay tests")
    parser.add_argument("--proxy-url", dest="proxy_url", default="")
    parser.add_argument("--report", default="")
    # v2.3.1: deterministic stress scaling (default stays the fast, canonical
    # 120-vector run; 1000+ scales all 6 hostile categories evenly and is
    # byte-for-byte reproducible under the fixed seed).
    parser.add_argument("--count", type=int, default=TOTAL_VECTORS,
                        help="total hostile vectors (minimum %d, default %d; "
                             "e.g. --count 1000 scales all 6 categories "
                             "evenly)" % (TOTAL_VECTORS, TOTAL_VECTORS))
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED,
                        help="deterministic scaling seed (default %d)"
                             % DEFAULT_SEED)
    # v2.3.2 (Issue 1): bounded concurrency + deadline + fail-fast.
    parser.add_argument("--workers", type=int, default=None,
                        help="parallel vector workers (default: %d in "
                             "--mode enclave, %d in --mode hermetic; "
                             "clamped to >= 1)"
                             % (DEFAULT_WORKERS_ENCLAVE,
                                DEFAULT_WORKERS_HERMETIC))
    parser.add_argument("--max-seconds", dest="max_seconds", type=float,
                        default=None,
                        help="overall deadline in seconds (default: 300 "
                             "when --count >= 500, else 120)")
    parser.add_argument("--fail-fast", dest="fail_fast",
                        action="store_true",
                        help="abort the sweep on the first leaked vector "
                             "(default: complete the run and report all "
                             "leaks)")
    args = parser.parse_args(argv)

    workers = args.workers
    if workers is None:
        workers = (DEFAULT_WORKERS_ENCLAVE if args.mode == "enclave"
                   else DEFAULT_WORKERS_HERMETIC)
    workers = max(1, int(workers))
    max_seconds = args.max_seconds
    if max_seconds is None:
        max_seconds = 300 if args.count >= 500 else 120

    try:
        if args.mode == "enclave":
            report = run_enclave(report_path=args.report or None,
                                 proxy_url=args.proxy_url or None,
                                 count=args.count, seed=args.seed,
                                 workers=workers, max_seconds=max_seconds,
                                 fail_fast=args.fail_fast)
        else:
            report = run_hermetic(report_path=args.report or None,
                                  count=args.count, seed=args.seed,
                                  workers=workers, max_seconds=max_seconds,
                                  fail_fast=args.fail_fast)
    except ChaosAborted as exc:
        # Watchdog/deadline/fail-fast abort: the mode runner already printed
        # the stuck vectors, wrote the partial report and stopped its
        # fixtures/audit writer — exit non-zero cleanly, never hang.
        print(f"[!] chaos harness aborted cleanly: {exc.reason}", flush=True)
        print("[!] RESULT: FAILURE (aborted before completion — see the "
              "diagnostics above for the in-flight vectors)", flush=True)
        return 2
    except KeyboardInterrupt:
        print("[!] interrupted — cancelling the sweep (in-flight probes "
              "are bounded and will not hang the exit)", flush=True)
        return 130
    _print_report(report)
    return 0 if report["exit_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
