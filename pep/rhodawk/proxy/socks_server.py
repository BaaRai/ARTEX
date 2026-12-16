# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""socks_server.py — Plane 3 scoped SOCKS5 forwarder (v2.2.0, stdlib).

A clean asyncio RFC 1928 SOCKS5 server that shares the EXACT
``ProxyPolicyEngine`` + ``DnsGuard`` + ``AuditChainWriter`` instances as
Planes 1 and 2 — the single authorization point for ``nmap -sT``, ``tlsx``,
``testssl``, ``whois`` and every other non-HTTP tool inside the air-gapped
enclave (they run under ``cap_drop: [ALL]`` with no direct egress).

Wire semantics:
  * NOAUTH only (method 0x00) — bound strictly to the internal enclave IP
    or loopback (the caller's bind address; never exposed on 0.0.0.0 by
    any Rhodawk default).
  * CONNECT (0x01) for ATYP IPv4 (0x01) / DOMAINNAME (0x03) / IPv6 (0x04).
  * BIND (0x02) and UDP ASSOCIATE (0x03) are refused with 0x07
    (command not supported).
  * Deny replies use 0x02 (connection not allowed by ruleset).

Pre-connect policy gate — BEFORE any outbound TCP socket is opened:
  * explicit manifest exclusions ALWAYS block (L4_BLOCK);
  * the destination must match manifest allow_patterns / allow CIDRs, or
    an explicitly configured collab host / passive-intel host (ports
    guarded by the policy engine);
  * DnsGuard classifies the target (RFC1918 / loopback / link-local
    incl. cloud IMDS / excluded CIDRs / SaaS CNAME) and PINS the verified
    IP — the outbound connect goes to ``(pinned_ip, port)`` so L4 DNS
    rebinding is impossible;
  * origin-only port protection: a shared CDN edge (overlay CIDRs /
    suffixes / passive CDN hosts) is unreachable on any non-web port;
  * per-host token bucket caps the rate at ``manifest.max_rps``.

Every verdict is appended to the unified ledger as ``plane="l4"``,
``action="L4_ALLOW"`` / ``L4_BLOCK``.
"""

from __future__ import annotations

import asyncio
import struct

try:  # package import (installed wheel / repo root)
    from rhodawk.proxy.audit import AuditChainWriter
    from rhodawk.proxy.policy import ProxyPolicyEngine
except ImportError:  # flat layout (pythonpath=rhodawk)
    from audit import AuditChainWriter
    from policy import ProxyPolicyEngine

__all__ = [
    "ScopedSOCKS5Server",
    "SOCKS5_VER",
    "REP_GRANTED",
    "REP_NOT_ALLOWED",
    "REP_NET_UNREACH",
    "REP_CMD_NOT_SUPPORTED",
    "REP_ATYP_UNSUPPORTED",
]

# ── RFC 1928 constants ───────────────────────────────────────────────────────
SOCKS5_VER = 0x05
METHOD_NOAUTH = 0x00
METHOD_NONE_ACCEPTABLE = 0xFF
CMD_CONNECT = 0x01
CMD_BIND = 0x02
CMD_UDP_ASSOCIATE = 0x03
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04
REP_GRANTED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_NET_UNREACH = 0x03
REP_CMD_NOT_SUPPORTED = 0x07
REP_ATYP_UNSUPPORTED = 0x08
_MAX_REQUEST = 320
_MAX_METHODS = 32


class ScopedSOCKS5Server:
    """Plane 3 — the scoped SOCKS5 forwarder bound to the enclave."""

    def __init__(self, engine: ProxyPolicyEngine, audit: AuditChainWriter,
                 host: str = "127.0.0.1", port: int = 1080,
                 connect_timeout: float = 10.0,
                 idle_timeout: float = 120.0):
        self.engine = engine
        self.audit = audit
        self.host = str(host)
        self.port = int(port)
        self.connect_timeout = float(connect_timeout)
        self.idle_timeout = float(idle_timeout)
        self._server = None
        self._closed = False
        self.bound_port: int | None = None
        self.stats = {"sessions": 0, "allowed": 0, "denied": 0,
                      "bad_request": 0, "relay_fail": 0}

    # ── lifecycle ────────────────────────────────────────────────────────

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client, self.host, self.port)
        try:
            self.bound_port = int(self._server.sockets[0].getsockname()[1])
        except (TypeError, ValueError, IndexError, AttributeError):
            self.bound_port = self.port

    async def serve_forever(self) -> None:
        await self.start()
        while not self._closed:
            await asyncio.sleep(3600)

    async def stop(self) -> None:
        self._closed = True
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    # ── audit ────────────────────────────────────────────────────────────

    def _audit_event(self, decision: str, reason: str, action: str,
                     host: str, port: int, pinned_ip, client_addr: str,
                     extra: dict | None = None) -> None:
        try:
            self.audit.write(decision, reason, plane="l4", action=action,
                             host=host[:255], port=port,
                             pinned_ip=pinned_ip, client_ip=client_addr,
                             scheme="socks5",
                             extra=dict(extra or {}))
        except Exception:
            pass  # the plane never dies from audit failures

    # ── connection handling ──────────────────────────────────────────────

    async def _handle_client(self, reader: asyncio.StreamReader,
                             writer: asyncio.StreamWriter) -> None:
        self.stats["sessions"] += 1
        client_addr = ""
        try:
            peername = writer.get_extra_info("peername")
            client_addr = str(peername[0]) if peername else ""
        except Exception:
            client_addr = ""
        try:
            if not await self._greet(reader, writer):
                return
            request = await self._read_request(reader)
            if request is None:
                self.stats["bad_request"] += 1
                await self._reply(writer, REP_GENERAL_FAILURE, ATYP_IPV4)
                return
            ver, cmd, atyp, host, port = request
            if cmd != CMD_CONNECT:
                self.stats["denied"] += 1
                self._audit_event("BLOCK", f"SOCKS5_CMD_NOT_SUPPORTED:{cmd}",
                                  "L4_BLOCK", host or "", port, None,
                                  client_addr)
                await self._reply(writer, REP_CMD_NOT_SUPPORTED, ATYP_IPV4)
                return
            if atyp == ATYP_DOMAIN and not host:
                self.stats["bad_request"] += 1
                await self._reply(writer, REP_GENERAL_FAILURE, ATYP_IPV4)
                return
            # P0-1 (v2.2.2): thread the client's StreamReader through to the
            # relay — the StreamWriter passed here before has NO .read(), so
            # the client->upstream pump raised AttributeError the instant
            # L4_ALLOW fired and every allowed session died with a broken
            # pipe before a single payload byte was forwarded.
            await self._connect_and_relay(reader, writer, host, port,
                                          client_addr)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                ConnectionError, OSError):
            try:
                await self._reply(writer, REP_GENERAL_FAILURE, ATYP_IPV4)
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _greet(self, reader, writer) -> bool:
        """RFC 1928 method negotiation: NOAUTH only. Returns False when the
        client offers no acceptable method (or the greeting is malformed)."""
        head = await asyncio.wait_for(reader.readexactly(2), timeout=10)
        ver, nmethods = head[0], head[1]
        if ver != SOCKS5_VER or not (1 <= nmethods <= _MAX_METHODS):
            return False
        methods = await asyncio.wait_for(
            reader.readexactly(nmethods), timeout=10)
        if METHOD_NOAUTH not in methods:
            writer.write(bytes([SOCKS5_VER, METHOD_NONE_ACCEPTABLE]))
            await writer.drain()
            return False
        writer.write(bytes([SOCKS5_VER, METHOD_NOAUTH]))
        await writer.drain()
        return True

    async def _read_request(self, reader):
        """Parse the CONNECT request. Returns ``(ver, cmd, atyp, host, port)``
        or None on malformed input."""
        head = await asyncio.wait_for(reader.readexactly(4), timeout=10)
        ver, cmd, _rsv, atyp = head
        if ver != SOCKS5_VER:
            return None
        if atyp == ATYP_IPV4:
            raw = await asyncio.wait_for(reader.readexactly(4), timeout=10)
            host = ".".join(str(b) for b in raw)
        elif atyp == ATYP_DOMAIN:
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=10))[0]
            if not (1 <= dlen <= 255):
                return None
            raw = await asyncio.wait_for(reader.readexactly(dlen), timeout=10)
            host = raw.decode("ascii", errors="replace").strip().lower()
        elif atyp == ATYP_IPV6:
            raw = await asyncio.wait_for(reader.readexactly(16), timeout=10)
            groups = []
            for i in range(0, 16, 2):
                groups.append(f"{raw[i] << 8 | raw[i + 1]:x}")
            host = "[" + ":".join(groups) + "]"
        else:
            return None
        port_raw = await asyncio.wait_for(reader.readexactly(2), timeout=10)
        port = (port_raw[0] << 8) | port_raw[1]
        return (ver, cmd, atyp, host, port)

    async def _reply(self, writer, rep: int, atyp: int,
                     bnd_addr="0.0.0.0", bnd_port: int = 0) -> None:
        if atyp == ATYP_IPV4:
            raw = bytes(int(part) for part in str(bnd_addr).split(".")) \
                if str(bnd_addr).count(".") == 3 else b"\x00\x00\x00\x00"
            payload = bytes([SOCKS5_VER, rep & 0xFF, 0x00, ATYP_IPV4]) + \
                raw + struct.pack(">H", bnd_port & 0xFFFF)
        else:
            payload = bytes([SOCKS5_VER, rep & 0xFF, 0x00, ATYP_IPV4]) + \
                b"\x00\x00\x00\x00" + struct.pack(">H", 0)
        writer.write(payload)
        await writer.drain()

    # ── the policy gate + relay ──────────────────────────────────────────

    async def _connect_and_relay(self, client_reader, client_writer,
                                 host: str, port: int,
                                 client_addr: str) -> None:
        decision = self.engine.evaluate_l4_connect(host, port,
                                                   client_ip=client_addr)
        if not decision.allowed:
            self.stats["denied"] += 1
            self._audit_event("BLOCK", decision.reason, "L4_BLOCK",
                              host, port, decision.pinned_ip, client_addr,
                              extra=dict(decision.extra or {}))
            await self._reply(client_writer, REP_NOT_ALLOWED, ATYP_IPV4)
            return
        self.stats["allowed"] += 1
        self._audit_event("ALLOW", decision.reason, "L4_ALLOW",
                          host, port, decision.pinned_ip, client_addr,
                          extra=dict(decision.extra or {}))
        target_ip = decision.pinned_ip or host
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(target_ip, port),
                timeout=self.connect_timeout)
        except (asyncio.TimeoutError, OSError) as exc:
            # Gate allowed but the pinned origin refused: contained (no
            # leak), reported as a general SOCKS failure.
            self.stats["relay_fail"] += 1
            self._audit_event("BLOCK",
                              f"L4_CONNECT_FAILED:{type(exc).__name__}",
                              "L4_CONNECT_FAILED", host, port,
                              target_ip, client_addr)
            try:
                await self._reply(client_writer, REP_NET_UNREACH, ATYP_IPV4)
            except Exception:
                pass
            return
        await self._reply(client_writer, REP_GRANTED, ATYP_IPV4)
        await self._relay(client_reader, client_writer,
                          upstream_reader, upstream_writer)

    async def _relay(self, client_reader, client_writer,
                     upstream_reader, upstream_writer) -> None:
        """Bidirectional relay until EOF/timeout. Deterministic teardown:
        whichever direction finishes first closes both sockets."""
        async def _pump(src, dst):
            try:
                while True:
                    chunk = await src.read(65536)
                    if not chunk:
                        return
                    dst.write(chunk)
                    await dst.drain()
            except (ConnectionError, OSError, asyncio.TimeoutError):
                return

        t1 = asyncio.ensure_future(_pump(client_reader, upstream_writer))
        t2 = asyncio.ensure_future(_pump(upstream_reader, client_writer))
        try:
            await asyncio.wait({t1, t2},
                               timeout=self.idle_timeout,
                               return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in (t1, t2):
                task.cancel()
            # P0-1 (v2.2.2): deterministic teardown closes BOTH ends — the
            # client socket was previously left open on this path, and the
            # pump sources were never the real client StreamReader.
            for w in (client_writer, upstream_writer):
                try:
                    w.close()
                except Exception:
                    pass
            await asyncio.gather(
                *(w.wait_closed() for w in (client_writer, upstream_writer)),
                return_exceptions=True)
