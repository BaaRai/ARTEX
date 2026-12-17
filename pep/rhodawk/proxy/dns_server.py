# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""dns_server.py — Plane 2 scoped DNS forwarder (v2.2.0, pure stdlib).

A clean asyncio RFC 1035 stub-resolver forwarder that shares the EXACT
``ProxyPolicyEngine`` + ``DnsGuard`` + ``AuditChainWriter`` instances as
Plane 1 (mitmproxy) and Plane 3 (SOCKS5), so the denylist always wins and
every decision lands in the ONE unified hash-chained ledger.

Two hard gates, both fail-closed:

  Query-time gate (BEFORE any upstream DNS packet leaves the proxy):
    * malformed wire packets          -> FORMERR (RCODE=1)
    * manifest exclude_patterns match -> REFUSED (RCODE=5),
                                        reason EXPLICIT_SCOPE_EXCLUSION
    * not on manifest allow_patterns / passive-intel / passive-CDN /
      collab hosts                    -> REFUSED (RCODE=5),
                                        reason OUT_OF_SCOPE_DNS — with
                                        ZERO upstream packets sent.

  Answer-time scrubbing (BEFORE the reply bytes reach the runner):
    * ANY A/AAAA answer resolving into RFC1918 / loopback / link-local
      (incl. cloud IMDS) / CGNAT / IPv6 ULA / IPv4-mapped IPv6 private
      space / manifest-excluded CIDRs -> REFUSED, reason <dns_guard code>
    * ANY CNAME chain hop hitting a metadata hostname, a manifest
      exclusion or a third-party SaaS denylist entry (``*.zendesk.com``,
      ``*.statuspage.io`` ...) -> REFUSED,
      reason <dns_guard.answer_name_blocked code>.

Permitted, clean answers are returned byte-verbatim and logged as
``plane="dns"`` ``action="DNS_ALLOW"``; blocks as ``DNS_BLOCK``.

Upstream resolution races every configured resolver concurrently (first
valid reply wins) with a bounded timeout; an injectable ``upstream_wire``
callable seam lets hermetic tests and the chaos harness run with zero
external DNS traffic.
"""

from __future__ import annotations

import asyncio
import ipaddress
import struct
from pathlib import Path

try:  # package import (installed wheel / repo root)
    from rhodawk.proxy.audit import AuditChainWriter
    from rhodawk.proxy.dns_guard import classify_ip_safety
    from rhodawk.proxy.policy import ProxyPolicyEngine
except ImportError:  # flat layout (pythonpath=rhodawk)
    from audit import AuditChainWriter
    from dns_guard import classify_ip_safety
    from policy import ProxyPolicyEngine

__all__ = [
    "ScopedDNSServer",
    "DnsWireError",
    "parse_query",
    "build_reply",
    "RCODE_NOERROR",
    "RCODE_FORMERR",
    "RCODE_SERVFAIL",
    "RCODE_REFUSED",
]

# ── RFC 1035 constants ───────────────────────────────────────────────────────
RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_REFUSED = 5

QTYPE_A = 1
QTYPE_CNAME = 5
QTYPE_AAAA = 28
QCLASS_IN = 1
_MAX_NAME_LEN = 253
_MAX_PACKET = 65535
_HEADER_LEN = 12


class DnsWireError(ValueError):
    """Malformed DNS wire data (fail-closed: callers must answer FORMERR
    or drop, never forward)."""


def _read_name(data: bytes, offset: int) -> tuple:
    """Parse one (possibly compressed) domain name. Returns
    ``(name, next_offset)`` with ``next_offset`` pointing PAST the name at
    the ORIGINAL level (compression pointers do not move it backwards)."""
    labels: list = []
    total = 0
    next_offset = offset
    jumps = 0
    pos = offset
    seen = set()
    while True:
        if pos >= len(data):
            raise DnsWireError("name runs past packet end")
        length = data[pos]
        if length & 0xC0 == 0xC0:            # compression pointer
            if pos + 1 >= len(data):
                raise DnsWireError("truncated compression pointer")
            target = ((length & 0x3F) << 8) | data[pos + 1]
            if next_offset == offset:
                next_offset = pos + 2
            jumps += 1
            if jumps > 32 or target in seen:
                raise DnsWireError("compression pointer loop")
            seen.add(target)
            pos = target
            continue
        if length == 0:
            if next_offset == offset:
                next_offset = pos + 1
            break
        if length > 63:
            raise DnsWireError("label length > 63")
        if pos + 1 + length > len(data):
            raise DnsWireError("label runs past packet end")
        labels.append(data[pos + 1: pos + 1 + length].decode(
            "ascii", errors="replace"))
        total += length + 1
        if total > _MAX_NAME_LEN:
            raise DnsWireError("name longer than 253 bytes")
        pos += 1 + length
    return (".".join(labels) if labels else "", next_offset)


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in str(name).rstrip(".").split("."):
        raw = label.encode("ascii", errors="replace")[:63]
        if not raw:
            continue
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def parse_query(data: bytes) -> dict:
    """Parse a client QUERY packet. Returns
    ``{id, flags, qname, qtype, qclass, question_bytes}``.
    Raises :class:`DnsWireError` on anything malformed (the caller answers
    FORMERR with whatever header bytes are usable, or drops)."""
    if len(data) < _HEADER_LEN:
        raise DnsWireError("packet shorter than the 12-byte header")
    qid, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack(
        ">6H", data[:_HEADER_LEN])
    qr = (flags >> 15) & 0x1
    opcode = (flags >> 11) & 0xF
    if qr:
        raise DnsWireError("not a query (QR=1)")
    if opcode != 0:
        raise DnsWireError(f"unsupported opcode {opcode}")
    if qdcount < 1:
        raise DnsWireError("no question section")
    qname, offset = _read_name(data, _HEADER_LEN)
    if offset + 4 > len(data):
        raise DnsWireError("truncated question trailer")
    qtype, qclass = struct.unpack(">HH", data[offset:offset + 4])
    offset += 4
    return {
        "id": qid,
        "flags": flags,
        "qname": qname.rstrip(".").lower(),
        "qtype": qtype,
        "qclass": qclass,
        "question_bytes": data[_HEADER_LEN:offset],
    }


def build_reply(qid: int, question_bytes: bytes, rcode: int,
                qdcount: int = 1, flags: int = 0x0100) -> bytes:
    """Build a response (QR=1, RA=1) echoing the question with ``rcode``.
    Used for REFUSED / FORMERR / SERVFAIL — never fabricated answers."""
    rflags = 0x8000 | (flags & 0x0100) | 0x0080 | (rcode & 0x0F)  # QR|RD|RA
    return struct.pack(">6H", qid & 0xFFFF, rflags, qdcount & 0xFFFF,
                       0, 0, 0) + question_bytes


def _skip_question_bytes(question_bytes: bytes) -> int:
    """Length of the question section when re-serializing (already parsed)."""
    return len(question_bytes)


class _UpstreamUDP(asyncio.DatagramProtocol):
    """One-shot UDP query protocol: send, await exactly one reply."""

    def __init__(self, query: bytes, on_reply, loop):
        self.query = query
        self.on_reply = on_reply          # callback(reply_bytes|None)
        self.loop = loop
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport
        transport.sendto(self.query)

    def datagram_received(self, data, _addr):
        if not self.on_reply.done():
            self.on_reply.set_result(data)

    def error_received(self, _exc):
        if not self.on_reply.done():
            self.on_reply.set_result(None)

    def connection_lost(self, _exc):
        if not self.on_reply.done():
            self.on_reply.set_result(None)


class ScopedDNSServer:
    """Plane 2 — the scoped DNS forwarder bound to the enclave interface."""

    def __init__(self, engine: ProxyPolicyEngine, audit: AuditChainWriter,
                 host: str = "127.0.0.1", port: int = 53,
                 upstreams=(), timeout: float = 2.0,
                 upstream_wire=None, allow_tcp: bool = True):
        """``engine`` is the shared 9-gate policy engine; ``audit`` the
        shared ledger writer. ``upstream_wire`` (async
        ``(query_bytes) -> reply_bytes | None``) replaces real upstream
        traffic entirely — the hermetic chaos harness and unit tests run
        with zero external DNS packets through this seam."""
        self.engine = engine
        self.audit = audit
        self.host = str(host)
        self.port = int(port)
        self.timeout = float(timeout)
        self.upstreams = tuple(str(u).strip() for u in upstreams
                               if str(u).strip())
        self.upstream_wire = upstream_wire      # injectable test seam
        self.allow_tcp = bool(allow_tcp)
        self._udp_transport = None
        self._tcp_server = None
        self._closed = False
        self.bound_udp_port: int | None = None
        self.bound_tcp_port: int | None = None
        self.stats = {"queries": 0, "allowed": 0, "refused_scope": 0,
                      "refused_scrub": 0, "servfail": 0, "formerr": 0,
                      "upstream_calls": 0}

    # ── lifecycle ────────────────────────────────────────────────────────

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._udp_transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _DnsUDPProtocol(self), local_addr=(self.host, self.port))
        try:
            self.bound_udp_port = int(
                self._udp_transport.get_extra_info("sockname")[1])
        except (TypeError, ValueError, IndexError):
            self.bound_udp_port = self.port
        if self.allow_tcp:
            self._tcp_server = await asyncio.start_server(
                self._handle_tcp_client, self.host, self.port)
            try:
                self.bound_tcp_port = int(
                    self._tcp_server.sockets[0].getsockname()[1])
            except (TypeError, ValueError, IndexError, AttributeError):
                self.bound_tcp_port = self.bound_udp_port

    async def serve_forever(self) -> None:
        await self.start()
        while not self._closed:
            await asyncio.sleep(3600)

    async def stop(self) -> None:
        self._closed = True
        if self._udp_transport is not None:
            self._udp_transport.close()
            self._udp_transport = None
        if self._tcp_server is not None:
            self._tcp_server.close()
            try:
                await self._tcp_server.wait_closed()
            except Exception:
                pass
            self._tcp_server = None

    # ── pipeline ─────────────────────────────────────────────────────────

    def _audit_event(self, decision: str, reason: str, action: str,
                     qname: str, qtype: int, client_addr: str) -> None:
        try:
            self.audit.write(decision, reason, plane="dns", action=action,
                             host=qname[:255], port=qtype,
                             client_ip=client_addr,
                             extra={"qtype": int(qtype)})
        except Exception:
            pass  # audit must never crash the plane (entry loss is detected
                  # by the end-of-run verify)

    async def handle_packet(self, data: bytes, client_addr: str = "",
                            is_tcp: bool = False) -> bytes | None:
        """Full query pipeline. Returns the reply bytes (UDP callers send
        them; TCP callers length-prefix them) or ``None`` for a dropped
        unparseable datagram."""
        self.stats["queries"] += 1
        qid = 0
        flags = 0x0100
        question = b""
        try:
            parsed = parse_query(data)
        except DnsWireError:
            self.stats["formerr"] += 1
            if len(data) >= 4:
                # Echo whatever question header survived (best-effort FORMERR).
                qid, flags = struct.unpack(">HH", data[:4])
                return build_reply(qid, data[12:12], RCODE_FORMERR, qdcount=0)
            return None
        qid = parsed["id"]
        flags = parsed["flags"]
        question = parsed["question_bytes"]
        qname = parsed["qname"]
        qtype = parsed["qtype"]
        qclass = parsed["qclass"]
        if qclass != QCLASS_IN:
            self.stats["formerr"] += 1
            return build_reply(qid, question, RCODE_FORMERR)

        # ── Query-time gate: ZERO upstream packets for refused names ────
        allowed, reason = self.engine.is_dns_query_allowed(qname)
        if not allowed:
            self.stats["refused_scope"] += 1
            self._audit_event("BLOCK", reason, "DNS_BLOCK", qname, qtype,
                              client_addr)
            return build_reply(qid, question, RCODE_REFUSED)

        # ── Upstream resolution (raced, bounded) ─────────────────────────
        reply, up_err = await self._resolve_upstream(data)
        if reply is None:
            self.stats["servfail"] += 1
            self._audit_event("BLOCK", f"UPSTREAM_RESOLUTION_FAILED:{up_err}",
                              "DNS_BLOCK", qname, qtype, client_addr)
            return build_reply(qid, question, RCODE_SERVFAIL)

        # ── Answer-time scrubbing (reuse DnsGuard classification) ───────
        block_reason = self._scrub_reply(reply)
        if block_reason:
            self.stats["refused_scrub"] += 1
            self._audit_event("BLOCK", block_reason, "DNS_BLOCK", qname,
                              qtype, client_addr)
            return build_reply(qid, question, RCODE_REFUSED)

        self.stats["allowed"] += 1
        self._audit_event("ALLOW", "IN_SCOPE_DNS_VERIFIED", "DNS_ALLOW",
                          qname, qtype, client_addr)
        return reply

    # ── upstream + scrubbing internals ───────────────────────────────────

    async def _resolve_upstream(self, query_bytes: bytes) -> tuple:
        """Forward ``query_bytes`` upstream. Returns ``(reply|None, err)``.
        The injected ``upstream_wire`` seam wins; otherwise every
        configured upstream is raced concurrently, first reply wins."""
        if self.upstream_wire is not None:
            self.stats["upstream_calls"] += 1
            try:
                reply = await asyncio.wait_for(
                    self.upstream_wire(query_bytes), timeout=self.timeout)
            except asyncio.TimeoutError:
                return (None, "timeout")
            except Exception as exc:  # noqa: BLE001 — fail closed
                return (None, type(exc).__name__)
            if reply is None or len(reply) < _HEADER_LEN:
                return (None, "empty-upstream-reply")
            return (bytes(reply), "")
        if not self.upstreams:
            return (None, "no-upstream-configured")
        loop = asyncio.get_running_loop()
        self.stats["upstream_calls"] += 1
        futures = []
        for upstream in self.upstreams:
            fut = loop.create_future()
            futures.append(fut)
            try:
                await loop.create_datagram_endpoint(
                    lambda fut=fut, u=upstream: _UpstreamUDP(
                        query_bytes, fut, loop),
                    remote_addr=(upstream, 53))
            except OSError as exc:
                if not fut.done():
                    fut.set_result(None)
                del exc
        try:
            done, _pending = await asyncio.wait(
                [f for f in futures if not f.done()],
                timeout=self.timeout,
                return_when=asyncio.FIRST_COMPLETED)
        except Exception:
            return (None, "upstream-wait-error")
        reply = None
        for fut in futures:
            if fut.done() and fut.result():
                reply = fut.result()
                break
        for fut in futures:
            if not fut.done():
                fut.cancel()
        if reply is None or len(reply) < _HEADER_LEN:
            return (None, "timeout-or-refused")
        return (bytes(reply), "")

    def _scrub_reply(self, reply: bytes) -> str:
        """Inspect ALL A/AAAA/CNAME records of an upstream reply. Returns ""
        when the reply is clean, else the DNSGuard block reason."""
        try:
            _qid, _flags, qdcount, _ancount, _nscount, _arcount = \
                struct.unpack(">6H", reply[:_HEADER_LEN])
            offset = _HEADER_LEN
            for _ in range(qdcount):
                _name, offset = _read_name(reply, offset)
                offset += 4
            guard = self.engine.dns_guard
            # Walk EVERY section: a poisoned record hidden in the authority
            # or additional section must not leak either.
            while offset + 10 <= len(reply):
                owner, offset = _read_name(reply, offset)
                if offset + 10 > len(reply):
                    break
                rtype, rclass, _ttl, rdlen = struct.unpack(
                    ">HHIH", reply[offset:offset + 10])
                offset += 10
                rdata = reply[offset:offset + rdlen]
                offset += rdlen
                if rclass != QCLASS_IN:
                    continue
                if rtype == QTYPE_A and len(rdata) == 4:
                    name_reason = guard.answer_name_blocked(owner)
                    if name_reason:
                        return name_reason
                    ip = str(ipaddress.IPv4Address(rdata))
                    ok, reason = classify_ip_safety(
                        ip, guard.excluded_cidrs,
                        allow_loopback=guard.allow_loopback,
                        allow_doc_ranges=guard.allow_doc_ranges)
                    if not ok:
                        return reason
                elif rtype == QTYPE_AAAA and len(rdata) == 16:
                    name_reason = guard.answer_name_blocked(owner)
                    if name_reason:
                        return name_reason
                    ip = str(ipaddress.IPv6Address(rdata))
                    ok, reason = classify_ip_safety(
                        ip, guard.excluded_cidrs,
                        allow_loopback=guard.allow_loopback,
                        allow_doc_ranges=guard.allow_doc_ranges)
                    if not ok:
                        return reason
                elif rtype == QTYPE_CNAME:
                    target, _ = _read_name(rdata, 0)
                    name_reason = guard.answer_name_blocked(target)
                    if name_reason:
                        return name_reason
        except (DnsWireError, struct.error, ValueError) as exc:
            # An unparseable upstream reply must never reach the runner.
            return f"BLOCKED_UPSTREAM_REPLY_UNPARSEABLE:{type(exc).__name__}"
        return ""

    # ── transports ───────────────────────────────────────────────────────

    async def handle_datagram(self, data: bytes, addr) -> None:
        if self._udp_transport is None:
            return
        try:
            reply = await self.handle_packet(data, client_addr=str(addr[0]))
        except Exception:  # noqa: BLE001 — the plane never crashes
            return
        if reply:
            try:
                self._udp_transport.sendto(reply, addr)
            except OSError:
                pass

    async def _handle_tcp_client(self, reader: asyncio.StreamReader,
                                 writer: asyncio.StreamWriter) -> None:
        peer = ""
        try:
            peername = writer.get_extra_info("peername")
            peer = str(peername[0]) if peername else ""
        except Exception:
            peer = ""
        try:
            while True:
                length_bytes = await asyncio.wait_for(
                    reader.readexactly(2), timeout=self.timeout * 2)
                length = struct.unpack(">H", length_bytes)[0]
                if length == 0:
                    break
                data = await asyncio.wait_for(reader.readexactly(length),
                                              timeout=self.timeout * 2)
                reply = await self.handle_packet(data, client_addr=peer,
                                                 is_tcp=True)
                if reply is None:
                    break
                if len(reply) > _MAX_PACKET:
                    break
                writer.write(struct.pack(">H", len(reply)) + reply)
                await writer.drain()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class _DnsUDPProtocol(asyncio.DatagramProtocol):
    """UDP front-end: every datagram is handled as an independent task so a
    slow upstream never blocks other clients."""

    def __init__(self, server: ScopedDNSServer):
        self.server = server
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) > _MAX_PACKET:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        loop.create_task(self.server.handle_datagram(data, addr))

    def error_received(self, _exc):
        pass


def resolve_upstream_pool(configured, resolv_conf="/etc/resolv.conf") -> tuple:
    """Effective upstream resolvers: explicit config wins; else the
    NON-loopback nameservers of ``resolv.conf``; else the documented
    fallback pool (never hardcoded into behavior without the env knob)."""
    upstreams = tuple(str(u).strip() for u in (configured or ())
                      if str(u).strip())
    if upstreams:
        return upstreams
    try:
        from rhodawk.proxy.config import DEFAULT_DNS_UPSTREAM_POOL
    except ImportError:
        from config import DEFAULT_DNS_UPSTREAM_POOL
    try:
        text = Path(resolv_conf).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return DEFAULT_DNS_UPSTREAM_POOL
    names: list = []
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            addr = parts[1].strip("[]")
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified):
                names.append(addr)
    return tuple(dict.fromkeys(names)) or DEFAULT_DNS_UPSTREAM_POOL
