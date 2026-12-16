# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""addon.py — thin mitmproxy addon bridging flows to the policy engine
(Component 5).

This is the ONLY module in rhodawk.proxy that imports ``mitmproxy``, and it
does so lazily/guardedly: importing this module without the ``[proxy]``
extra installed never crashes the package import (tests, CLI help, wheel
builds). The flow handlers themselves are deliberately thin — every
decision is made by :class:`proxy.policy.ProxyPolicyEngine` and every
decision is written to the tamper-evident audit ledger.

DNS-rebinding TOCTOU prevention lives in :class:`PinTable`: the pinned IP
verified by Gate 6 is stored per ``(host, port)`` with a short TTL and
``server_connect`` rewrites the upstream address to the pinned IP while
preserving the ORIGINAL host as TLS SNI — so a TTL=0 rebinding answer can
never redirect the socket to ``169.254.169.254`` or ``127.0.0.1``.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

try:  # package import
    from rhodawk.proxy.config import ProxyConfig
    from rhodawk.proxy.policy import ProxyPolicyEngine, ProxyRequestContext
    from rhodawk.proxy.audit import AuditChainWriter
except ImportError:  # flat layout (pythonpath=rhodawk)
    from config import ProxyConfig
    from policy import ProxyPolicyEngine, ProxyRequestContext
    from audit import AuditChainWriter

__all__ = ["ScopeEnforcementAddon", "PinTable", "run_local_proxy",
           "MITMPROXY_AVAILABLE", "strict_minimal_env"]

try:  # lazy, guarded: the [proxy] extra may legitimately be absent
    from mitmproxy import http  # noqa: F401
    MITMPROXY_AVAILABLE = True
except Exception:  # ImportError or broken install
    MITMPROXY_AVAILABLE = False


PIN_TTL_SECONDS = 300.0     # short-TTL pin table for upstream connects


def _fatal(reason: str) -> None:
    """Fail-closed boot abort for the ENTIRE mitmdump process.

    ``sys.exit(3)`` raises ``SystemExit``, which deliberately survives
    mitmproxy's ``except Exception`` wrappers (``addonmanager.safecall``,
    ``script.load_script``): a plain exception would be logged and swallowed,
    leaving mitmdump running WITHOUT the enforcement addon (silent
    fail-open). Exit code 3 matches the fail-closed manifest convention of
    ``rhodawk.proxy.enclave.MANIFEST_EXIT_CODE``.
    """
    print(f"[pep] FATAL: {reason}", file=sys.stderr, flush=True)
    sys.exit(3)


class PinTable:
    """Thread-safe short-TTL ``(host, port) -> pinned_ip`` table."""

    def __init__(self, ttl_seconds: float = PIN_TTL_SECONDS):
        self._ttl = float(ttl_seconds)
        self._lock = threading.Lock()
        self._pins: dict = {}          # (host, port) -> (ip, monotonic_ts)

    def pin(self, host: str, port: int, ip: str) -> None:
        host = str(host or "").strip().strip("[]").lower()
        if not host or not ip:
            return
        with self._lock:
            self._pins[(host, int(port))] = (str(ip), time.monotonic())

    def lookup(self, host: str, port: int) -> str | None:
        host = str(host or "").strip().strip("[]").lower()
        with self._lock:
            hit = self._pins.get((host, int(port)))
            if hit is None:
                return None
            ip, ts = hit
            if time.monotonic() - ts > self._ttl:
                del self._pins[(host, int(port))]
                return None
            return ip

    def clear(self) -> None:
        with self._lock:
            self._pins.clear()


def _synthetic_json_response(status_code: int, payload: dict,
                             headers: dict | None = None):
    """Build a mitmproxy JSON response (guarded import keeps tests alive
    without the [proxy] extra)."""
    from mitmproxy import http  # lazy: only called from flow handlers
    hdrs = {"Content-Type": "application/json",
            "Cache-Control": "no-store"}
    hdrs.update(headers or {})
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    return http.Response.make(status_code, body, hdrs)


def _is_ip_literal(host: str) -> bool:
    """True for IPv4/IPv6 literals (bracketed IPv6 included). Used to tell
    our own pinned-IP address rewrite apart from a client that genuinely
    sent a raw IP in the Host header."""
    try:
        import ipaddress as _ipaddress
        _ipaddress.ip_address(str(host or "").strip().strip("[]"))
        return True
    except ValueError:
        return False


class ScopeEnforcementAddon:
    """mitmproxy addon: every flow crosses the 9-gate policy engine."""

    def __init__(self, config: ProxyConfig | None = None,
                 engine: ProxyPolicyEngine | None = None):
        if config is None:
            try:
                config = ProxyConfig.from_env()
            except ValueError as exc:
                _fatal(f"proxy config rejected: {exc}")
        self.config = config
        if engine is None:
            try:
                engine = ProxyPolicyEngine(config)
            except (ValueError, OSError) as exc:
                _fatal("manifest integrity check failed: "
                       f"{exc} (fail-closed: never run unpoliced)")
        self.engine = engine
        self.overlay = engine.overlay
        self.pins = PinTable()
        # Audit-chain init + BOOT entry MUST complete (flushed + fsync'ed)
        # before the addon is registered — any failure aborts mitmdump.
        try:
            self.audit = AuditChainWriter(
                config.audit_log_path,
                manifest_sha256=engine.manifest.manifest_sha256,
                program_handle=engine.manifest.program_handle,
                fsync=config.fsync_audit)
        except Exception as exc:
            _fatal(f"audit chain init failed at {config.audit_log_path}: "
                   f"{exc} (fail-closed)")
        try:
            self.audit.boot(extra={
                "listen_host": config.listen_host,
                "listen_port": config.listen_port,
                "effective_rps": engine.effective_rps,
                "program_handle": engine.manifest.program_handle,
            })
        except Exception as exc:
            _fatal(f"audit chain BOOT write failed at "
                   f"{config.audit_log_path}: {exc} (fail-closed)")
        # Concise flushed startup line: proves the BOOT entry hit the disk.
        print(f"[pep] ready handle={engine.manifest.program_handle or 'default'} "
              f"manifest={engine.manifest.manifest_sha256[:12]} "
              f"audit={config.audit_log_path}", file=sys.stderr, flush=True)

    def _assert_audit_boot(self) -> None:
        """Defense in depth (load/running hooks): the enforcement addon must
        never keep running without its flushed BOOT entry."""
        path = Path(str(self.config.audit_log_path))
        try:
            if not (path.is_file() and path.stat().st_size > 0):
                raise OSError("audit ledger missing or empty")
        except OSError as exc:
            _fatal(f"audit ledger not initialized: {exc} (fail-closed)")

    # ── mitmproxy lifecycle hooks ────────────────────────────────────────

    def load(self, loader) -> None:
        """Addon registration: re-assert the flushed BOOT entry."""
        self._assert_audit_boot()

    def running(self) -> None:
        """mitmdump is accepting traffic: re-assert the BOOT entry."""
        self._assert_audit_boot()

    # ── helpers ──────────────────────────────────────────────────────────

    def _client_ip(self, flow) -> str:
        try:
            return str(flow.client_conn.peername[0])
        except Exception:
            return ""

    def _ctx_from_flow(self, flow) -> ProxyRequestContext:
        req = flow.request
        sni = ""
        try:
            sni = flow.client_conn.sni or ""
        except Exception:
            sni = ""
        if not sni:
            try:
                sni = flow.server_conn.sni or ""
            except Exception:
                sni = ""
        headers = {}
        try:
            headers = {k.lower(): v for k, v in req.headers.items()}
        except Exception:
            headers = {}
        host = (req.host or "").lower()
        # P0-2 (v2.2.2): server_connect pins server.address to the verified
        # IP while PRESERVING the original hostname as TLS SNI. On the
        # decrypted requests that follow over that pinned connection,
        # req.host reflects the pinned IP — while the LOGICAL HTTP target
        # stays in the Host/:authority header (req.pretty_host). Evaluate
        # the policy against the logical host, or every in-scope HTTPS flow
        # died in Gate 0 with SNI_HOST_MISMATCH:<sni> host=<pinned-ip>.
        # Security: this only fires when req.host is an IP literal the
        # CLIENT did not send (pretty_host is a hostname). A client that
        # explicitly sends `Host: <ip>` yields pretty_host == that same IP,
        # so raw-IP Host smuggling and genuine domain fronting (Host != SNI)
        # still fail closed below.
        try:
            pretty = (req.pretty_host or "").lower()
        except Exception:
            pretty = ""
        if (pretty and host != pretty and _is_ip_literal(host)
                and not _is_ip_literal(pretty)):
            host = pretty
        return ProxyRequestContext(
            method=req.method,
            scheme=req.scheme,
            host=host,
            port=req.port,
            path=req.path,
            full_url=req.pretty_url,
            headers=headers,
            client_ip=self._client_ip(flow),
            sni_host=sni,
        )

    def _audit(self, decision, ctx: ProxyRequestContext) -> None:
        if decision.allowed:
            kind = "ALLOW"
        elif decision.action == "RATE_LIMITED":
            kind = "RATE_LIMITED"
        else:
            kind = "BLOCK"
        self.audit.write(
            kind, decision.reason, client_ip=ctx.client_ip,
            method=ctx.method, scheme=ctx.scheme, host=ctx.host,
            port=ctx.port, path=ctx.path, pinned_ip=decision.pinned_ip,
            extra=dict(decision.extra or {}))

    # ── mitmproxy events ─────────────────────────────────────────────────

    def http_connect(self, flow) -> None:
        """Pre-TLS CONNECT evaluation — refuse unauthorized tunnels before
        a single upstream SYN."""
        if not MITMPROXY_AVAILABLE:
            return
        host = (flow.request.host or "").lower()
        port = int(flow.request.port or 443)
        decision = self.engine.evaluate_connect(host, port,
                                                self._client_ip(flow))
        if not decision.allowed:
            flow.response = _synthetic_json_response(
                403, {"error": "proxy_scope_blocked",
                      "reason": decision.reason},
                {"X-PEP-Decision": "BLOCKED"})
            self.audit.write(
                "BLOCK", decision.reason, client_ip=self._client_ip(flow),
                method="CONNECT", scheme="https", host=host, port=port,
                path="", pinned_ip=None,
                extra=dict(decision.extra or {}))
            return
        flow.metadata["rhodawk_pinned_ip"] = decision.pinned_ip
        flow.metadata["rhodawk_orig_host"] = host
        self.pins.pin(host, port, decision.pinned_ip)

    def request(self, flow) -> None:
        """Full 9-gate request evaluation."""
        if not MITMPROXY_AVAILABLE:
            return
        ctx = self._ctx_from_flow(flow)
        decision = self.engine.evaluate_request(ctx)
        if not decision.allowed:
            if decision.action == "RATE_LIMITED":
                flow.response = _synthetic_json_response(
                    429, {"error": "rate_limited",
                          "reason": decision.reason,
                          "retry_after_sec": round(decision.retry_after or 0, 3)},
                    {"X-PEP-Decision": "RATE_LIMITED",
                     "Retry-After": str(max(1, int((decision.retry_after or 1.0))))})
                self._audit(decision, ctx)
                return
            flow.response = _synthetic_json_response(
                403, {"error": "proxy_scope_blocked",
                      "reason": decision.reason},
                {"X-PEP-Decision": "BLOCKED"})
            self._audit(decision, ctx)
            return
        for name, value in decision.inject_headers.items():
            try:
                flow.request.headers[name] = value
            except Exception:
                pass
        flow.metadata["rhodawk_pinned_ip"] = decision.pinned_ip
        flow.metadata["rhodawk_orig_host"] = ctx.host
        self.pins.pin(ctx.host, ctx.port, decision.pinned_ip)
        self._audit(decision, ctx)

    def server_connect(self, data) -> None:
        """Bind the upstream socket to the PRE-VERIFIED pinned IP (never
        re-resolve DNS) while preserving the original host as TLS SNI."""
        if not MITMPROXY_AVAILABLE:
            return
        try:
            server = data.server
            address = server.address or ("", 0)
            host, port = address[0], int(address[1] or 443)
            orig_host = (getattr(server, "sni", "") or host or "").lower()
            pinned = self.pins.lookup(orig_host, port)
            if pinned is None:
                # No pin yet (e.g. plain-HTTP flow that bypassed CONNECT):
                # re-verify via the DNS guard — fail closed on any doubt.
                dns_res = self.engine.dns_guard.verify_host(orig_host or host)
                if not dns_res.allowed:
                    import mitmproxy.exceptions  # lazy
                    raise mitmproxy.exceptions.ControlException(
                        f"rhodawk-proxy: upstream connect refused "
                        f"({dns_res.reason})")
                pinned = dns_res.pinned_ip
                self.pins.pin(orig_host or host, port, pinned)
            # SNI must stay the ORIGINAL hostname (cert verification!);
            # only the TCP address is bound to the verified IP.
            server.sni = orig_host
            server.address = (pinned, port)
        except SystemExit:
            raise
        except Exception as exc:  # never fail open on an internal error
            import mitmproxy.exceptions  # lazy
            raise mitmproxy.exceptions.ControlException(
                f"rhodawk-proxy: upstream connect failed closed: {exc}") from exc

    def response(self, flow) -> None:
        """Gate 9 — redirect jailbreak prevention."""
        if not MITMPROXY_AVAILABLE:
            return
        resp = flow.response
        if resp is None:
            return
        location = ""
        try:
            location = resp.headers.get("Location", "")
        except Exception:
            location = ""
        decision = self.engine.evaluate_redirect(
            flow.request.pretty_url, resp.status_code, location)
        if not decision.allowed:
            self.audit.write(
                "BLOCK_REDIRECT", decision.reason,
                client_ip=self._client_ip(flow),
                method=flow.request.method, scheme=flow.request.scheme,
                host=(flow.request.host or "").lower(),
                port=flow.request.port, path=flow.request.path,
                pinned_ip=flow.metadata.get("rhodawk_pinned_ip"),
                extra=dict(decision.extra or {}))
            flow.response = _synthetic_json_response(
                403, {"error": "redirect_blocked",
                      "reason": decision.reason,
                      "redirect_location": (decision.extra or {})
                          .get("redirect_location", "")},
                {"X-PEP-Decision": "REDIRECT_BLOCKED"})

    def done(self) -> None:
        try:
            self.audit.shutdown()
        except Exception:
            pass


# Strict child-env allowlist when the shared credentials builder is
# unavailable: os.system basics + RHODAWK_* wiring ONLY. Never a full
# os.environ fallback — an operator shell carrying LLM/platform/VCS secrets
# must never reach the proxy child (v2.2.0 fail-closed fix: the previous
# ``except ImportError: env = os.environ.copy()`` fell back to the RAW
# environment whenever credentials.py could not be imported).
_STRICT_ENV_BASE_KEYS = ("PATH", "HOME", "LANG", "TZ", "TMPDIR",
                         "SHELL", "TERM")


def resolve_mitmdump() -> "str | None":
    """Resolve the Plane 1 ``mitmdump`` binary (v2.2.2 P1-1).

    ``pipx install 'rhodawk-bounty-hunter[proxy]'`` puts ``mitmdump`` inside
    the managed venv's bin dir NEXT TO the ``rhodawk`` entry point — it is
    never on the operator's PATH, so a bare ``shutil.which("mitmdump")``
    broke ``rhodawk proxy start`` for every pipx/standalone-venv install.

    v2.3.3 (live-VPS Issue 6): resolution order —
      1. ``Path(sys.executable).parent / "mitmdump"``  (the raw interpreter
         dir — covers ./install.sh --agent standalone where the launched
         console-script shebang already points at the managed venv);
      2. ``Path(sys.executable).resolve().parent / "mitmdump"`` (symlinked
         entry points / relocatable venvs);
      3. ``shutil.which("mitmdump")`` (system PATH).
    ``None`` when absent everywhere."""
    import shutil
    for cand in (Path(sys.executable).parent / "mitmdump",
                 Path(sys.executable).resolve().parent / "mitmdump"):
        try:
            if cand.is_file() and os.access(str(cand), os.X_OK):
                return str(cand)
        except Exception:
            pass
    try:
        return shutil.which("mitmdump")
    except Exception:
        return None


MITMDUMP_MISSING_HINT = (
    "mitmdump not found — install the [proxy] extra first: "
    "pipx install 'rhodawk-bounty-hunter[proxy]' (or pip install mitmproxy)")


def strict_minimal_env(overrides: dict | None = None) -> dict:
    """Build a strict, minimal, secret-free child environment.

    Allowlist: the OS basics in ``_STRICT_ENV_BASE_KEYS`` (present and
    non-empty in the parent env) plus EVERY ``RHODAWK_*`` variable (the
    proxy/scope/home wiring the PEP needs) plus the explicit overrides.
    Nothing else passes — tokens, API keys and cloud credentials can never
    leak into a mitmdump/supervisor child through this builder."""
    env = {k: os.environ[k] for k in _STRICT_ENV_BASE_KEYS
           if os.environ.get(k)}
    env.update({k: v for k, v in os.environ.items()
                if k.startswith("RHODAWK_")})
    if overrides:
        env.update({k: v for k, v in overrides.items() if v is not None})
    return env


def run_local_proxy(config: ProxyConfig) -> int:
    """Launch ``mitmdump`` with the scope-enforcement addon (host mode).

    Raises a clean, actionable error when the ``[proxy]`` extra (mitmproxy)
    is not installed. Returns the mitmdump process exit code.

    v2.3.2 orphan fix: the child runs in its OWN process group
    (``start_new_session=True``), SIGTERM/SIGINT are FORWARDED to that
    group, and a ``finally`` block guarantees ``os.killpg`` teardown. The
    old ``subprocess.call`` left the ``mitmdump -s .../addon.py`` grandchild
    alive whenever the ``rhodawk proxy start`` wrapper was SIGTERM'd from a
    script (default disposition kills the parent only — the verify scripts
    leaked one orphan mitmdump per run).
    """
    addon_path = Path(__file__).resolve().parent / "addon.py"
    # v2.2.2 P1-1: resolve mitmdump from the active venv/pipx bin dir first
    # (it is not on PATH there), then $PATH — clean RuntimeError when both
    # fail, which the CLI turns into an actionable exit 1.
    mitm_bin = resolve_mitmdump()
    if not mitm_bin:
        raise RuntimeError(MITMDUMP_MISSING_HINT)
    cmd = [
        mitm_bin,
        "-s", str(addon_path),
        "--listen-host", config.listen_host,
        "--listen-port", str(config.listen_port),
        "--set", "block_global=false",
    ]
    import subprocess
    overrides = {
        "RHODAWK_SCOPE_MANIFEST": str(config.manifest_path),
        "RHODAWK_PROXY_BIND_HOST": config.listen_host,
        "RHODAWK_PROXY_PORT": str(config.listen_port),
        "RHODAWK_PROXY_AUDIT_LOG": str(config.audit_log_path),
    }
    if config.policy_path:
        # v2.3.1 fix (live-VPS bug 4): forward the --policy overlay to the
        # addon child. ProxyConfig.from_env() already reads
        # $RHODAWK_PROXY_POLICY_FILE, but the host-mode launcher never set
        # it — `rhodawk proxy start --policy <overlay>` silently ran the
        # PEP un-overlaid (the lab allow-path's loopback relaxation never
        # reached Gate 6).
        overrides["RHODAWK_PROXY_POLICY_FILE"] = str(config.policy_path)
    try:
        from rhodawk.tools.credentials import safe_scanner_env
        env = safe_scanner_env(overrides)
    except ImportError:
        # FAIL CLOSED: never fall back to the raw os.environ. The strict
        # minimal allowlist carries OS basics + RHODAWK_* wiring only, so a
        # missing credentials module can never leak operator secrets into
        # the proxy child.
        env = strict_minimal_env(overrides)

    proc = subprocess.Popen(cmd, env=env, start_new_session=True)

    def _forward_to_pep_group(signum, _frame) -> None:
        """Forward SIGTERM/SIGINT to the mitmdump process group."""
        try:
            os.killpg(os.getpgid(proc.pid), signum)
        except (ProcessLookupError, PermissionError, OSError):
            pass

    _prev_handlers = {}
    if threading.current_thread() is threading.main_thread():
        for _sig in (signal.SIGTERM, signal.SIGINT):
            _prev_handlers[_sig] = signal.signal(_sig, _forward_to_pep_group)
    try:
        return proc.wait()
    finally:
        for _sig, _old in _prev_handlers.items():
            try:
                signal.signal(_sig, _old)
            except (ValueError, OSError):  # not main thread anymore
                pass
        # Belt & braces: stopping the wrapper can NEVER leave the PEP group
        # alive, even when the forwarded signal was ignored by a wedged
        # child (SIGTERM first, SIGKILL after a bounded grace period).
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                proc.wait(timeout=5)
            except (subprocess.TimeoutExpired, ProcessLookupError,
                    PermissionError, OSError):
                pass
        except (ProcessLookupError, PermissionError, OSError):
            pass  # child already reaped — nothing to tear down


# ── `mitmdump -s <this file>` entry point ────────────────────────────────────
# The script MODULE namespace itself is registered as the mitmproxy addon and
# mitmproxy NEVER auto-instantiates classes defined in a script. Without the
# module-level `addons` list below, mitmdump runs as a bare forwarding proxy
# with ZERO enforcement and an empty audit dir while still reporting Healthy
# (the live-Docker bug this fixes — silent fail-open). Instantiating here
# registers the addon AND fails closed BEFORE the listener binds when
# manifest verification or audit-chain init fails: `sys.exit(3)` inside the
# constructor raises SystemExit during module exec, which survives mitmproxy's
# `except Exception` wrappers and kills the whole process with exit 3.
# Guarded on the mitmdump script module name (script.load_script loads `-s`
# scripts as `__mitmproxy_script__.<stem>`) so package imports (tests, wheel
# builds, CLI help) never auto-construct an addon.
if str(globals().get("__name__", "")).startswith("__mitmproxy_script__"):
    addons = [ScopeEnforcementAddon()]
