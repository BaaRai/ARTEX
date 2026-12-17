# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""supervisor.py — unified 3-Plane scope-proxy supervisor (v2.2.0).

ONE entry point (``python3 -m rhodawk.proxy.supervisor``) that runs the
complete Policy Enforcement Point inside the dual-homed PEP container:

  Plane 1 (:8080)  — mitmdump + the scope-enforcement addon (subprocess)
  Plane 2 (:53)    — ScopedDNSServer (asyncio, in-process, UDP + TCP)
  Plane 3 (:1080)  — ScopedSOCKS5Server (asyncio, in-process)

Fail-closed contract:
  * the ``CompiledScopeManifest`` is SHA-256-verified (require_valid_hash)
    BEFORE any socket is bound — a missing/tampered manifest exits 3 and
    nothing ever listens;
  * the hash-chained audit ledger is verified at boot; every plane appends
    to the SAME ledger through the ``fcntl.flock``-protected writer, so the
    SHA-256 chain never forks under concurrent multi-process writes;
  * the supervisor exits non-zero IMMEDIATELY when any plane dies (never
    half-open: a PEP missing one plane is a containment hole, not a
    degraded mode);
  * SIGTERM/SIGINT trigger a graceful, audited shutdown.

Every knob is env/CLI-driven with loopback-safe defaults; zero hardcoded
hosts, subnets, or ports.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import signal
import subprocess
import sys
from pathlib import Path

try:  # package import (installed wheel / repo root)
    from rhodawk.proxy.addon import (MITMDUMP_MISSING_HINT,
                                     resolve_mitmdump, strict_minimal_env)
    from rhodawk.proxy.audit import AuditChainWriter
    from rhodawk.proxy.config import ProxyConfig
    from rhodawk.proxy.dns_server import ScopedDNSServer, resolve_upstream_pool
    from rhodawk.proxy.policy import ProxyPolicyEngine
    from rhodawk.proxy.socks_server import ScopedSOCKS5Server
except ImportError:  # flat layout (pythonpath=rhodawk)
    from addon import (MITMDUMP_MISSING_HINT, resolve_mitmdump,
                       strict_minimal_env)
    from audit import AuditChainWriter
    from config import ProxyConfig
    from dns_server import ScopedDNSServer, resolve_upstream_pool
    from policy import ProxyPolicyEngine
    from socks_server import ScopedSOCKS5Server

__all__ = ["Supervisor", "main", "find_mitmdump", "EXIT_OK",
           "EXIT_BOOT_FAILURE", "EXIT_RUNTIME_FAILURE"]

EXIT_OK = 0
EXIT_BOOT_FAILURE = 3      # matches the MANIFEST_EXIT_CODE convention
EXIT_RUNTIME_FAILURE = 1
_SUPERVISOR_SHUTDOWN_GRACE = 10.0


def find_mitmdump() -> "str | None":
    """v2.3.3 (live-VPS Issue 6): the ONE shared Plane-1 binary resolver for
    the supervisor AND the engine (`rhodawk proxy start`).

    ``rhodawk`` launched via /usr/local/bin/rhodawk -> ~/.rhodawk/venv/bin/
    rhodawk (or under sudo's secure_path) has the venv bin dir OFF $PATH
    even though mitmdump is installed right beside sys.executable — so
    PATH-only resolution died with "mitmdump not found" the moment a user
    installed the [proxy] extra into the managed venv. Delegates to
    addon.resolve_mitmdump(): sys.executable's raw parent first, then the
    resolved parent, then $PATH; ``None`` when absent everywhere."""
    return resolve_mitmdump()


class Supervisor:
    """Owns the three enforcement planes and their shared audit ledger."""

    def __init__(self, config: ProxyConfig, policy_path=None,
                 enable_dns: bool = True, enable_socks: bool = True,
                 mitm_command=None):
        self.config = config
        self.policy_path = policy_path
        self.enable_dns = bool(enable_dns)
        self.enable_socks = bool(enable_socks)
        self.mitm_command = mitm_command      # override for tests/hermetic
        self.engine: ProxyPolicyEngine | None = None
        self.audit: AuditChainWriter | None = None
        self.dns_server: ScopedDNSServer | None = None
        self.socks_server: ScopedSOCKS5Server | None = None
        self.mitm_proc: subprocess.Popen | None = None
        self._mitm_bin: str | None = None   # resolved at boot (P1-1, v2.2.2)
        self._stopping = False

    # ── boot (fail closed BEFORE any socket binds) ───────────────────────

    def boot(self) -> None:
        # 0. P1-1 (v2.2.2): resolve Plane 1's binary BEFORE anything binds —
        #    a half-open PEP (HTTP plane absent) is a containment hole, and
        #    pipx installs never have mitmdump on the operator PATH.
        if not self.mitm_command:
            self._mitm_bin = find_mitmdump()
            if not self._mitm_bin:
                raise BootFailure(MITMDUMP_MISSING_HINT)
        # 1. Manifest integrity + 9-gate engine construction. Any failure
        #    (missing/unreadable/tampered manifest) raises -> exit 3.
        self.engine = ProxyPolicyEngine(self.config)
        # 2. Audit ledger: verify existing chain (fail closed on tamper).
        try:
            self.audit = AuditChainWriter(
                self.config.audit_log_path,
                manifest_sha256=self.engine.manifest.manifest_sha256,
                program_handle=self.engine.manifest.program_handle,
                fsync=self.config.fsync_audit)
        except Exception as exc:
            raise BootFailure(f"audit chain init failed at "
                              f"{self.config.audit_log_path}: {exc}") from exc
        planes = ["http"]
        if self.enable_dns:
            planes.append("dns")
        if self.enable_socks:
            planes.append("socks5")
        self.audit.boot(extra={
            "supervisor": "3-plane",
            "planes": planes,
            "listen_host": self.config.listen_host,
            "http_port": self.config.listen_port,
            "dns_port": self.config.dns_listen_port,
            "socks_port": self.config.socks_listen_port,
            "program_handle": self.engine.manifest.program_handle,
        })

    def _mitm_argv(self) -> list:
        """Plane 1 command: mitmdump + the scope-enforcement addon."""
        if self.mitm_command:
            return list(self.mitm_command)
        addon_path = Path(__file__).resolve().parent / "addon.py"
        argv = [
            self._mitm_bin or find_mitmdump() or "mitmdump",
            "-s", str(addon_path),
            "--listen-host", self.config.listen_host,
            "--listen-port", str(self.config.listen_port),
            "--set", "block_global=false",
            "--set", "command_history=false",
        ]
        confdir = os.environ.get("RHODAWK_PROXY_CA_DIR", "").strip()
        if confdir:
            argv += ["--set", f"confdir={confdir}"]
        return argv

    def _mitm_env(self) -> dict:
        overrides = {
            "RHODAWK_SCOPE_MANIFEST": str(self.config.manifest_path),
            "RHODAWK_PROXY_BIND_HOST": self.config.listen_host,
            "RHODAWK_PROXY_PORT": str(self.config.listen_port),
            "RHODAWK_PROXY_AUDIT_LOG": str(self.config.audit_log_path),
        }
        try:
            from rhodawk.tools.credentials import safe_scanner_env
            return safe_scanner_env(overrides)
        except ImportError:
            # Fail closed: strict minimal allowlist, never raw os.environ.
            return strict_minimal_env(overrides)

    # ── runtime ──────────────────────────────────────────────────────────

    async def run(self) -> int:
        """Run all planes until one dies or a signal arrives. Returns the
        supervisor exit code (never raises)."""
        loop = asyncio.get_running_loop()
        stop_event = asyncio.Event()
        failure: list = []

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass  # non-main loop / platform limitation

        # ── Plane 1: mitmdump subprocess ────────────────────────────────
        self.mitm_proc = subprocess.Popen(
            self._mitm_argv(), env=self._mitm_env(),
            stdout=sys.stderr, stderr=sys.stderr)

        # ── Planes 2 + 3: in-process asyncio servers ────────────────────
        tasks = []
        if self.enable_dns:
            self.dns_server = ScopedDNSServer(
                self.engine, self.audit,
                host=self.config.listen_host,
                port=self.config.dns_listen_port,
                upstreams=resolve_upstream_pool(self.config.dns_upstreams),
                timeout=self.config.dns_timeout)
            tasks.append(asyncio.ensure_future(self.dns_server.serve_forever()))
        if self.enable_socks:
            self.socks_server = ScopedSOCKS5Server(
                self.engine, self.audit,
                host=self.config.listen_host,
                port=self.config.socks_listen_port)
            tasks.append(asyncio.ensure_future(
                self.socks_server.serve_forever()))

        print(f"[supervisor] planes up: http=:{self.config.listen_port}"
              + (f" dns=:{self.config.dns_listen_port}" if self.enable_dns else "")
              + (f" socks5=:{self.config.socks_listen_port}"
                 if self.enable_socks else "")
              + f" audit={self.config.audit_log_path}", file=sys.stderr,
              flush=True)

        monitor = asyncio.ensure_future(self._monitor(stop_event, failure))
        stop_task = asyncio.ensure_future(stop_event.wait())
        done, _pending = await asyncio.wait(
            [monitor, stop_task, *tasks], return_when=asyncio.FIRST_COMPLETED)

        # Any plane task that crashed (bind failure, socket error) fails the
        # supervisor closed — a PEP missing one plane is a containment hole.
        for task in tasks:
            if task.done() and task.exception() is not None:
                failure.append(f"plane task crashed: "
                               f"{task.exception()!r}")
        # Any first-completed path shuts EVERYTHING down (fail-closed, no
        # half-open PEP).
        if failure:
            print(f"[supervisor] FATAL: {failure[0]} — failing closed "
                  "(all planes stop)", file=sys.stderr, flush=True)
        await self.shutdown()
        for task in tasks:
            task.cancel()
        monitor.cancel()
        stop_task.cancel()
        return EXIT_RUNTIME_FAILURE if failure else EXIT_OK

    async def _monitor(self, stop_event: asyncio.Event,
                       failure: list) -> None:
        """Fail closed the moment Plane 1 dies — an HTTP-only PEP without
        its DNS/SOCKS planes (or vice versa) must never keep listening."""
        while not stop_event.is_set():
            rc = self.mitm_proc.poll()
            if rc is not None:
                failure.append(f"plane http (mitmdump) exited rc={rc}")
                stop_event.set()
                return
            if self.dns_server is not None and self.dns_server._udp_transport \
                    is None and self.dns_server._closed:
                failure.append("plane dns stopped unexpectedly")
                stop_event.set()
                return
            if self.socks_server is not None and self.socks_server._closed:
                failure.append("plane socks5 stopped unexpectedly")
                stop_event.set()
                return
            await asyncio.sleep(1.0)

    async def shutdown(self) -> None:
        if self._stopping:
            return
        self._stopping = True
        if self.mitm_proc is not None and self.mitm_proc.poll() is None:
            self.mitm_proc.terminate()
            try:
                self.mitm_proc.wait(timeout=_SUPERVISOR_SHUTDOWN_GRACE)
            except subprocess.TimeoutExpired:
                self.mitm_proc.kill()
                try:
                    self.mitm_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        if self.dns_server is not None:
            try:
                await asyncio.wait_for(self.dns_server.stop(), timeout=5)
            except Exception:
                pass
        if self.socks_server is not None:
            try:
                await asyncio.wait_for(self.socks_server.stop(), timeout=5)
            except Exception:
                pass
        if self.audit is not None:
            try:
                self.audit.shutdown(extra={"supervisor": "graceful"})
            except Exception:
                pass


class BootFailure(RuntimeError):
    """Any boot-time refusal (manifest, ledger, config). Exit 3."""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m rhodawk.proxy.supervisor",
        description="Unified 3-plane scope-proxy supervisor "
                    "(HTTP :8080 + Scoped DNS :53 + Scoped SOCKS5 :1080)")
    parser.add_argument("--manifest", default="",
                        help="CompiledScopeManifest path (default "
                             "$RHODAWK_SCOPE_MANIFEST; REQUIRED either way)")
    parser.add_argument("--policy", default="",
                        help="Optional ProxyPolicyOverlay JSON path")
    parser.add_argument("--listen-host", dest="listen_host", default="",
                        help="Bind host for ALL planes (default "
                             "$RHODAWK_PROXY_BIND_HOST or 127.0.0.1)")
    parser.add_argument("--http-port", dest="http_port", type=int, default=0,
                        help="Plane 1 port (default $RHODAWK_PROXY_PORT "
                             "or 8080)")
    parser.add_argument("--dns-port", dest="dns_port", type=int, default=0,
                        help="Plane 2 port (default $RHODAWK_PROXY_DNS_PORT "
                             "or 53)")
    parser.add_argument("--socks-port", dest="socks_port", type=int,
                        default=0,
                        help="Plane 3 port (default "
                             "$RHODAWK_PROXY_SOCKS_PORT or 1080)")
    parser.add_argument("--audit-log", dest="audit_log", default="",
                        help="Unified audit ledger path (default "
                             "$RHODAWK_PROXY_AUDIT_LOG or $RHODAWK_HOME)")
    parser.add_argument("--disable-dns", dest="disable_dns",
                        action="store_true",
                        help="Run WITHOUT Plane 2 (operator opt-out; HTTP "
                             "plane always on)")
    parser.add_argument("--disable-socks", dest="disable_socks",
                        action="store_true",
                        help="Run WITHOUT Plane 3 (operator opt-out)")
    parser.add_argument("--mitm-cmd", dest="mitm_cmd", default="",
                        help="Override the Plane 1 command (test/hermetic "
                             "seam; default resolves mitmdump from PATH)")
    args = parser.parse_args(argv)

    try:
        config = ProxyConfig.from_env(
            manifest_path=args.manifest or None,
            policy_path=args.policy or None,
            audit_log_path=args.audit_log or None)
        if args.listen_host:
            config.listen_host = args.listen_host
        if args.http_port:
            config.listen_port = int(args.http_port)
        if args.dns_port:
            config.dns_listen_port = int(args.dns_port)
        if args.socks_port:
            config.socks_listen_port = int(args.socks_port)
    except (ValueError, TypeError) as exc:
        print(f"[supervisor] FATAL: config rejected: {exc} (fail-closed)",
              file=sys.stderr, flush=True)
        return EXIT_BOOT_FAILURE

    mitm_command = None
    if args.mitm_cmd:
        import shlex
        mitm_command = shlex.split(args.mitm_cmd)
    else:
        # Resolve mitmdump up-front so a missing Plane 1 binary refuses to
        # boot instead of half-opening the PEP. v2.2.2 P1-1: the active
        # venv/pipx bin dir is checked too (mitmdump is not on PATH there),
        # and a missing binary exits 1 with ONE actionable line — never a
        # traceback.
        if find_mitmdump() is None:
            print(f"[supervisor] FATAL: {MITMDUMP_MISSING_HINT} "
                  "(fail-closed)", file=sys.stderr, flush=True)
            return EXIT_RUNTIME_FAILURE

    supervisor = Supervisor(
        config,
        enable_dns=not args.disable_dns,
        enable_socks=not args.disable_socks,
        mitm_command=mitm_command,
    )
    try:
        supervisor.boot()
    except BootFailure as exc:
        print(f"[supervisor] FATAL: {exc}", file=sys.stderr, flush=True)
        return EXIT_BOOT_FAILURE
    except Exception as exc:  # manifest/ledger/config failures
        print(f"[supervisor] FATAL: boot refused: {exc} (fail-closed)",
              file=sys.stderr, flush=True)
        return EXIT_BOOT_FAILURE
    try:
        return asyncio.run(supervisor.run())
    except KeyboardInterrupt:
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
