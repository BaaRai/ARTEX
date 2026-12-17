# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""audit.py — tamper-evident hash-chained audit ledger (Component 4).

Every PEP decision (BOOT / ALLOW / BLOCK / BLOCK_REDIRECT / RATE_LIMITED /
SHUTDOWN) is appended to a JSONL chain where each entry's ``curr_hash`` is
``sha256(canonical_json(entry_without_curr_hash))`` and ``prev_hash`` is the
previous entry's ``curr_hash`` (genesis ``prev_hash = "0"*64``). Any 1-byte
edit, deletion, insertion, swap, or truncation breaks the chain and is
detected by :func:`verify_audit_chain`.

Fail-closed resume: on startup an existing non-empty chain is verified
FIRST — a corrupted/tampered chain raises :class:`AuditChainTamperedError`
and the PEP refuses to append (an attacker must not be able to quietly
reset or continue a poisoned ledger).

Durability: writes are guarded by a threading.Lock, flushed, and
``os.fsync``-ed when ``fsync=True``. The ledger file is created ``0600``
inside a ``0700`` directory under ``$RHODAWK_HOME/proxy/<handle>/audit/``.

Deployment-specific readability (v2.4.0, PR5): the directory and ledger
modes are configurable via ``RHODAWK_PROXY_AUDIT_DIR_MODE`` (default
``0700``) and ``RHODAWK_PROXY_AUDIT_FILE_MODE`` (default ``0600``). The
ARTEX per-task deployment (artex-runner) sets ``0755``/``0644`` so the
artex API server can read the ledger read-only over the shared
egress-audit volume to verify the hash chain (GET
/api/audit/{task}/verify). The modes only ever RELAX reading: writes stay
exclusive to the ledger owner (10003:10003) because the directory is not
writable by others, and the private CA dir keeps its strict ``0700``.

Multi-plane ledger (v2.2.0): every entry carries a ``plane`` field
(``"http"`` Plane 1, ``"dns"`` Plane 2, ``"l4"`` Plane 3) and an optional
``action`` code (e.g. ``DNS_BLOCK`` / ``L4_ALLOW``). The SHA-256 chain
spans ALL planes. Since the mitmdump process (Plane 1) and the asyncio
DNS/SOCKS5 supervisor process (Planes 2+3) append to the SAME ledger
concurrently, each append takes an exclusive ``fcntl.flock`` spanning the
tail re-read + write: the writer re-reads the file tail under the lock and
adopts whatever another process appended, so the hash chain NEVER forks or
corrupts under concurrent multi-process writes.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

try:  # POSIX: cross-process ledger safety (Linux/macOS/Docker PEP)
    import fcntl
    _FCNTL_OK = True
except ImportError:  # pragma: no cover — non-POSIX fallback (single-process)
    fcntl = None
    _FCNTL_OK = False

__all__ = [
    "AUDIT_GENESIS_HASH",
    "AUDIT_DECISIONS",
    "AUDIT_PLANES",
    "AUDIT_PATH_MAX",
    "AuditChainWriter",
    "AuditChainTamperedError",
    "AuditVerificationResult",
    "verify_audit_chain",
    "compute_entry_hash",
]

AUDIT_GENESIS_HASH = "0" * 64
AUDIT_DECISIONS = ("BOOT", "ALLOW", "BLOCK", "BLOCK_REDIRECT",
                   "RATE_LIMITED", "SHUTDOWN")
# v2.2.0 unified 3-plane ledger. An entry WITHOUT a plane field (pre-2.2.0
# chains) is treated as plane="http" — 100% backward compatible.
AUDIT_PLANES = ("http", "dns", "l4")
AUDIT_PATH_MAX = 512   # request paths are truncated to this many chars


def _audit_mode_env(name: str, default: int) -> int:
    """Parse an octal mode from the environment ("0755", "0o755", "755").

    An unset variable keeps `default`; a malformed value warns and keeps
    `default` too (the deployment's readability knob must never crash the
    ledger, and a silent 0600 on a typo shows up as an unreadable ledger at
    the verify endpoint, not as lost integrity)."""
    raw = os.environ.get(name, "")
    if not raw:
        return default
    cleaned = raw.strip().removeprefix("0o").removeprefix("0O").strip()
    try:
        mode = int(cleaned, 8)
    except ValueError:
        print(f"[audit] WARN: {name}={raw!r} is not an octal mode; "
              f"keeping {oct(default)}", file=sys.stderr)
        return default
    if not 0 <= mode <= 0o777:
        print(f"[audit] WARN: {name}={raw!r} out of range; keeping "
              f"{oct(default)}", file=sys.stderr)
        return default
    return mode


class AuditChainTamperedError(RuntimeError):
    """The existing audit chain failed verification — the PEP must not
    append to it. Fail closed."""


def compute_entry_hash(entry: dict) -> str:
    """SHA-256 over the canonical JSON of the entry MINUS ``curr_hash``."""
    payload = {k: v for k, v in entry.items() if k != "curr_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class AuditVerificationResult:
    valid: bool
    total_entries: int
    counts: dict = field(default_factory=dict)
    tip_hash: str = AUDIT_GENESIS_HASH
    manifest_sha256s: list = field(default_factory=list)
    error: str | None = None
    failed_line: int | None = None

    def summary(self) -> str:
        if self.valid:
            counts_str = " ".join(f"{k}={v}" for k, v in sorted(self.counts.items()))
            return f"audit_chain: VALID ({self.total_entries} entries; {counts_str}) " \
                   f"tip={self.tip_hash[:16]}…"
        return (f"audit_chain: TAMPERED (line {self.failed_line}): {self.error}")


def _read_chain(path: Path) -> list:
    """Parse all JSONL entries; raises ValueError on malformed JSON."""
    entries = []
    with open(path, "r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue  # tolerate a trailing newline
            try:
                entries.append((line_no, json.loads(line)))
            except json.JSONDecodeError as exc:
                raise ValueError(f"malformed JSON on line {line_no}: {exc}") from exc
    return entries


def verify_audit_chain(path) -> AuditVerificationResult:
    """Verify a hash-chained audit ledger end-to-end.

    Detects: any 1-byte edit to any field, deleted/inserted/swapped lines,
    truncated JSON, and broken ``seq`` numbering. An empty or absent file
    verifies as an empty (valid) chain.
    """
    path = Path(str(path))
    counts: dict = {}
    manifests: list = []
    prev_hash = AUDIT_GENESIS_HASH
    expected_seq = 1
    tip = AUDIT_GENESIS_HASH
    total = 0

    if not path.is_file():
        return AuditVerificationResult(True, 0, counts, tip,
                                       manifests, None, None)

    try:
        entries = _read_chain(path)
    except ValueError as exc:
        return AuditVerificationResult(False, total, counts, tip, manifests,
                                       str(exc), None)

    for line_no, entry in entries:
        if not isinstance(entry, dict):
            return AuditVerificationResult(
                False, total, counts, tip, manifests,
                f"line {line_no}: entry is not a JSON object", line_no)
        plane = str(entry.get("plane") or "http")
        if plane not in AUDIT_PLANES:
            return AuditVerificationResult(
                False, total, counts, tip, manifests,
                f"line {line_no}: unknown plane {plane!r} "
                f"(expected one of {AUDIT_PLANES})", line_no)
        seq = entry.get("seq")
        if seq != expected_seq:
            return AuditVerificationResult(
                False, total, counts, tip, manifests,
                f"line {line_no}: seq {seq!r} != expected {expected_seq}",
                line_no)
        if entry.get("prev_hash") != prev_hash:
            return AuditVerificationResult(
                False, total, counts, tip, manifests,
                f"line {line_no}: prev_hash does not chain "
                f"(expected {prev_hash[:16]}…, got "
                f"{str(entry.get('prev_hash'))[:16]}…)", line_no)
        stored_hash = entry.get("curr_hash")
        recomputed = compute_entry_hash(entry)
        if stored_hash != recomputed:
            return AuditVerificationResult(
                False, total, counts, tip, manifests,
                f"line {line_no}: curr_hash mismatch — entry was modified "
                f"after being written", line_no)
        decision = str(entry.get("decision") or "?")
        counts[decision] = counts.get(decision, 0) + 1
        m = entry.get("manifest_sha256")
        if m and m not in manifests:
            manifests.append(m)
        prev_hash = stored_hash
        tip = stored_hash
        expected_seq += 1
        total += 1

    return AuditVerificationResult(True, total, counts, tip, manifests,
                                   None, None)


class AuditChainWriter:
    """Append-only, thread-safe AND cross-process-safe, fsync-durable
    hash-chain writer.

    Cross-process safety (v2.2.0): when the ``flock`` module is available,
    every append takes an exclusive ``fcntl.flock`` spanning the tail
    re-read + write. The writer re-reads the file tail under the lock and
    adopts whatever ANOTHER process (e.g. the mitmdump Plane-1 child while
    the supervisor owns Planes 2+3) appended since its last write, so the
    SHA-256 hash chain never forks under concurrent multi-plane writes.
    Without ``fcntl`` (non-POSIX) it degrades to the historical
    single-writer thread lock."""

    def __init__(self, path, manifest_sha256: str = "",
                 program_handle: str = "", fsync: bool = True):
        self.path = Path(str(path)).expanduser()
        self.manifest_sha256 = str(manifest_sha256)
        self.program_handle = str(program_handle)
        self.fsync = bool(fsync)
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = AUDIT_GENESIS_HASH
        self._tail_size = 0          # last-known ledger byte size

        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        # Dir mode: 0700 by default (the PEP is the only reader); the ARTEX
        # per-task deployment sets RHODAWK_PROXY_AUDIT_DIR_MODE=0755 so the
        # artex server can read the ledger over the shared audit volume.
        try:
            os.chmod(parent, _audit_mode_env("RHODAWK_PROXY_AUDIT_DIR_MODE", 0o700))
        except OSError:
            pass  # e.g. filesystem without POSIX perms; fail-open on chmod only

        if self.path.is_file() and self.path.stat().st_size > 0:
            result = verify_audit_chain(self.path)
            if not result.valid:
                raise AuditChainTamperedError(
                    f"existing audit chain at {self.path} failed verification: "
                    f"{result.error} — refusing to append (fail-closed)")
            self._seq = result.total_entries
            self._prev_hash = result.tip_hash
            self._tail_size = self.path.stat().st_size

        # Create with the configured mode from the start (0600 by default —
        # no world-readable window unless the deployment opts in, e.g. 0644
        # for the artex verify endpoint). An existing ledger is normalized
        # too, so a PEP recreated under a new mode does not leave a stale
        # 0600 file unreadable by the API server.
        file_mode = _audit_mode_env("RHODAWK_PROXY_AUDIT_FILE_MODE", 0o600)
        if not self.path.exists():
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT, file_mode)
            os.close(fd)
        try:
            os.chmod(self.path, file_mode)
        except OSError:
            pass  # non-POSIX filesystem; the read side fails closed later

    # ── entry builders ───────────────────────────────────────────────────

    def _entry(self, decision: str, reason: str, client_ip: str = "",
               method: str = "", scheme: str = "", host: str = "",
               port: int | None = None, path: str = "",
               pinned_ip: str | None = None, plane: str = "http",
               action: str = "", extra: dict | None = None) -> dict:
        entry = {
            "seq": self._seq + 1,
            "ts": time.time(),
            "manifest_sha256": self.manifest_sha256,
            "program_handle": self.program_handle,
            "decision": decision,
            "reason": str(reason or "")[:512],
            "client_ip": str(client_ip or ""),
            "method": str(method or ""),
            "scheme": str(scheme or ""),
            "host": str(host or ""),
            "port": int(port) if port is not None else None,
            "path": str(path or "")[:AUDIT_PATH_MAX],
            "pinned_ip": pinned_ip if pinned_ip is None else str(pinned_ip),
            "plane": str(plane or "http"),
            "action": str(action or ""),
            "extra": dict(extra or {}),
        }
        return entry

    # ── cross-process tail reconciliation ────────────────────────────────

    def _read_tail_state(self, fh) -> tuple:
        """Re-read the ledger's last committed entry (seq + curr_hash) while
        holding the flock, so an append by ANOTHER process is adopted before
        this write chains onto it. Raises AuditChainTamperedError on a
        malformed tail (a partially-written last line is corruption — fail
        closed)."""
        fh.seek(0)
        content = fh.read()          # read() (not line iteration) so the
        last_line = ""               # same handle stays writable afterwards
        for raw in content.splitlines():
            if raw.strip():
                last_line = raw.strip()
        size = os.fstat(fh.fileno()).st_size
        if not last_line:
            return (0, AUDIT_GENESIS_HASH, size)
        try:
            entry = json.loads(last_line)
        except json.JSONDecodeError as exc:
            raise AuditChainTamperedError(
                f"audit ledger tail at {self.path} is malformed: {exc} — "
                "refusing to append (fail-closed)") from exc
        return (int(entry.get("seq") or 0),
                str(entry.get("curr_hash") or ""),
                size)

    # ── public API ───────────────────────────────────────────────────────

    def write(self, decision: str, reason: str, **kwargs) -> dict:
        """Append one entry; returns the written entry (with hashes)."""
        if decision not in AUDIT_DECISIONS:
            raise ValueError(
                f"unknown audit decision {decision!r} — expected one of "
                f"{AUDIT_DECISIONS}")
        entry = None
        with self._lock:
            # "a+": O_APPEND writes always land at EOF; reads allow the
            # tail reconcile below on the same handle.
            with open(self.path, "a+", encoding="utf-8") as fh:
                locked = False
                if _FCNTL_OK:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                    locked = True
                try:
                    size = os.fstat(fh.fileno()).st_size
                    if size != self._tail_size:
                        # Another process appended (or the file changed):
                        # adopt the file's true tip before chaining onto it.
                        seq, tip_hash, size = self._read_tail_state(fh)
                        self._seq = seq
                        self._prev_hash = tip_hash or AUDIT_GENESIS_HASH
                    entry = self._entry(decision, reason, **kwargs)
                    entry["prev_hash"] = self._prev_hash
                    entry["curr_hash"] = compute_entry_hash(entry)
                    line = json.dumps(entry, sort_keys=True,
                                      separators=(",", ":"),
                                      ensure_ascii=False)
                    fh.write(line + "\n")
                    fh.flush()
                    if self.fsync:
                        os.fsync(fh.fileno())
                    self._tail_size = os.fstat(fh.fileno()).st_size
                finally:
                    if locked:
                        try:
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                        except OSError:
                            pass
            self._seq += 1
            self._prev_hash = entry["curr_hash"]
        return entry

    def boot(self, extra: dict | None = None, **kwargs) -> dict:
        return self.write("BOOT", "PROXY_BOOT", extra=extra or {}, **kwargs)

    def shutdown(self, extra: dict | None = None, **kwargs) -> dict:
        return self.write("SHUTDOWN", "PROXY_SHUTDOWN", extra=extra or {},
                          **kwargs)

    @property
    def seq(self) -> int:
        return self._seq


if __name__ == "__main__":  # tiny verifier CLI: python3 rhodawk/proxy/audit.py <chain.jsonl> [--json]
    import argparse as _argparse
    _p = _argparse.ArgumentParser(
        prog="audit.py",
        description="Verify a hash-chained audit ledger (exit 0 valid / 1 tampered)")
    _p.add_argument("path", help="Path to audit_chain.jsonl")
    _p.add_argument("--json", action="store_true", help="JSON output")
    _args = _p.parse_args()
    _result = verify_audit_chain(Path(_args.path))
    if _args.json:
        print(json.dumps({
            "valid": _result.valid,
            "total_entries": _result.total_entries,
            "counts": _result.counts,
            "tip_hash": _result.tip_hash,
            "manifest_sha256s": _result.manifest_sha256s,
            "error": _result.error,
            "failed_line": _result.failed_line,
        }, indent=2, sort_keys=True))
    else:
        print(_result.summary())
    sys.exit(0 if _result.valid else 1)
