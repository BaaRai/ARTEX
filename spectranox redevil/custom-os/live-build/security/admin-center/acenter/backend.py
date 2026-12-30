"""The bridge to the vendor console (spectranox-admin.py) and the licence database.

Everything the console can already do (issue a licence, change its edition, credits, suspend,
revoke, notices, the global scan policy, the signed config) is done BY the console's own code,
called in this process: its checks apply, its ledger stays in step, and a signature is made the
one way it has always been made. What the console cannot do yet (group, licence and device
guardrail layers, device records, remote actions for one device) is written here with the same
database object, after the checks in layers.py.

One lock serialises every call: the console's functions share the ledger file.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import re
import shutil
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

HASH_RE = re.compile(r"^[0-9a-f]{32}$")
MACHINE_RE = re.compile(r"^[0-9a-f]{24}$")
SNAPSHOT_TTL = 8.0

_WINDOWS_OPENSSL = (
    r"C:\Program Files\Git\usr\bin\openssl.exe",
    r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    r"C:\msys64\ucrt64\bin\openssl.exe",
    r"C:\msys64\usr\bin\openssl.exe",
    r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
)


class BackendError(Exception):
    """A refusal or failure to show to the administrator as one sentence."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def find_openssl(hint: str | None = None) -> str | None:
    for candidate in (hint, os.environ.get("SPECTRANOX_OPENSSL"), shutil.which("openssl"), *_WINDOWS_OPENSSL):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def _load_console(path: Path):
    name = "spectranox_admin"
    if name in sys.modules and getattr(sys.modules[name], "__file__", None) == str(path):
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def utc_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class Backend:
    def __init__(self, console_path, *, keydir, db_url=None, auth_file=None, secret_file=None,
                 export_dir=None, ledger=None, openssl=None):
        self.console_path = Path(console_path).resolve()
        if not self.console_path.is_file():
            raise BackendError(f"the vendor console was not found at {self.console_path}", 500)
        self.openssl = find_openssl(openssl)
        if self.openssl:
            folder = os.path.dirname(self.openssl)
            if folder not in os.environ.get("PATH", "").split(os.pathsep):
                os.environ["PATH"] = folder + os.pathsep + os.environ.get("PATH", "")
        self.mod = _load_console(self.console_path)
        self.lock = threading.RLock()
        self._lines: list = []
        self.mod.say = self._say
        self.keydir = Path(keydir)
        self.globals = ["--keydir", str(self.keydir)]
        if db_url:
            self.globals += ["--db", str(db_url)]
        if auth_file:
            self.globals += ["--auth", str(auth_file)]
        if secret_file:
            self.globals += ["--db-secret-file", str(secret_file)]
        if export_dir:
            self.globals += ["--export", str(export_dir)]
        if ledger:
            self.globals += ["--ledger", str(ledger)]
        self.parser = self.mod.build_parser()
        try:
            args = self.parser.parse_args([*self.globals, "license", "list"])
            self.ctx = self.mod.Ctx(args)
        except self.mod.AdminError as exc:
            raise BackendError(str(exc), 500) from None
        self._snapshot = None
        self._snapshot_at = 0.0
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="spx-db")

    # ------------------------------------------------------------------ console
    def _say(self, text="") -> None:
        self._lines.append(str(text))

    def console(self, *argv) -> str:
        """Run one console command in this process; returns what it printed."""
        argv = [str(a) for a in argv]
        with self.lock:
            self._lines = []
            errors = io.StringIO()
            try:
                with contextlib.redirect_stderr(errors):
                    args = self.parser.parse_args([*self.globals, *argv])
                    code = args.func(self.ctx, args)
            except self.mod.AdminError as exc:
                raise BackendError(str(exc)) from None
            except SystemExit:
                tail = errors.getvalue().strip().splitlines()[-1:] or ["the request was not understood"]
                raise BackendError("the console refused the request: " + tail[0][-300:]) from None
            finally:
                self.forget()
            text = "\n".join(self._lines)
            if code:
                raise BackendError(text.strip().splitlines()[-1] if text.strip() else "the console reported a failure")
            return text

    def console_result(self, *argv) -> tuple:
        """(exit status, what it printed) for a command whose failure is itself the answer
        (the database check prints FAIL lines and ends with 1)."""
        argv = [str(a) for a in argv]
        with self.lock:
            self._lines = []
            errors = io.StringIO()
            try:
                with contextlib.redirect_stderr(errors):
                    args = self.parser.parse_args([*self.globals, *argv])
                    code = args.func(self.ctx, args)
            except self.mod.AdminError as exc:
                raise BackendError(str(exc)) from None
            except SystemExit:
                raise BackendError("the console refused the request") from None
            finally:
                self.forget()
            return int(code or 0), "\n".join(self._lines)

    def events(self, kind: str | None, limit: int) -> list:
        """The newest device reports, newest first: [{id, kind, ts, machine, version, product, detail}]."""
        m = self.mod
        with self.lock:
            try:
                rows = m._tail(self.ctx, kind or None, limit)
            except m.AdminError as exc:
                raise BackendError(str(exc), 502) from None
        out = []
        for ts, eid, k, ev in reversed(rows):
            text = lambda v, n: v[:n] if isinstance(v, str) else ""          # noqa: E731
            out.append({"id": str(eid)[:120], "kind": str(k)[:64], "ts": text(ts, 40),
                        "machine": text(ev.get("machine"), 24), "version": text(ev.get("version"), 40),
                        "product": text(ev.get("product"), 64), "detail": m.event_detail(ev)})
        return out

    def event_kinds(self) -> list:
        m = self.mod
        with self.lock:
            try:
                top = self.db.get(m.EVENTS, query=None if self.db.exporting else {"shallow": "true"})
            except m.AdminError as exc:
                raise BackendError(str(exc), 502) from None
        return sorted(k for k in top if isinstance(k, str)) if isinstance(top, dict) else []

    # ------------------------------------------------------------------ status
    @property
    def db(self):
        return self.ctx.db

    def mode(self) -> str:
        db = self.db
        if db.exporting:
            return "export"
        if db.auth_file or db.secret:
            return "live"
        if self.mod._loopback(db.url):
            return "test"
        return "readonly"

    def can_write(self) -> bool:
        return self.mode() in ("live", "test", "export")

    def signing(self) -> dict:
        """Whether signed documents can be published from here, and with which key."""
        key = self.keydir / "guard-private.pem"
        info = {"available": False, "fingerprint": "", "reason": ""}
        if not key.is_file():
            info["reason"] = f"the signing key is not on this server ({key})"
            return info
        if not self.openssl:
            info["reason"] = "the openssl command was not found on this server"
            return info
        try:
            with self.lock:
                info["fingerprint"] = self.ctx.fingerprint()
            info["available"] = True
        except self.mod.AdminError as exc:
            info["reason"] = str(exc)
        return info

    def describe(self) -> dict:
        db = self.db
        return {"mode": self.mode(), "database": getattr(db, "url", "") or "",
                "export_dir": str(getattr(db, "export_dir", "") or ""),
                "where": db.describe(), "keydir": str(self.keydir), "ledger": str(self.ctx.ledger_path),
                "openssl": bool(self.openssl), "signing": self.signing()}

    # ------------------------------------------------------------------ reads
    def forget(self) -> None:
        with self.lock:
            self._snapshot = None

    def get(self, path, query=None):
        with self.lock:
            try:
                return self.db.get(path, query=query)
            except self.mod.AdminError as exc:
                raise BackendError(str(exc), 502) from None

    def snapshot(self, fresh: bool = False) -> dict:
        """The licence database as the console sees it now: public documents opened up, licences,
        activations, presence and the ledger. Kept for a few seconds; any write forgets it."""
        with self.lock:
            if not fresh and self._snapshot is not None and time.time() - self._snapshot_at < SNAPSHOT_TTL:
                return self._snapshot
            m = self.mod
            paths = {"public": m.PUBLIC, "licenses": m.LICENSES, "activations": m.ACTIVATIONS,
                     "presence": m.PRESENCE}
            data, errors = {}, []
            if self.db.auth_file:
                try:
                    self.db.access_token()            # one token request, not four at once
                except m.AdminError as exc:
                    errors.append(str(exc))

            def fetch(name):
                try:
                    return name, self.db.get(paths[name]), None
                except m.AdminError as exc:
                    return name, None, str(exc)

            if self.db.exporting:
                results = [fetch(name) for name in paths]
            else:
                results = list(self._pool.map(fetch, paths))
            for name, value, problem in results:
                data[name] = value if isinstance(value, dict) else {}
                if problem and problem not in errors:
                    errors.append(f"{name}: {problem}")
            try:
                ledger = self.ctx.ledger()
            except m.AdminError as exc:
                ledger = {}
                errors.append(f"ledger: {exc}")
            public = data["public"]
            releases = public.get("releases") if isinstance(public.get("releases"), dict) else {}
            snap = {
                "at": time.time(), "errors": errors, "ledger": ledger,
                "licenses": {h: r for h, r in data["licenses"].items() if isinstance(r, dict)},
                "activations": data["activations"], "presence": data["presence"],
                "public": public,
                "config": m.payload_body(public.get("config")) or {},
                "catalog": m.payload_body(public.get("catalog")) or {},
                "releases": {name: m.payload_body(env) or {} for name, env in releases.items()},
                "policy": public.get("policy") if isinstance(public.get("policy"), dict) else {},
                "guardrails": public.get("guardrails") if isinstance(public.get("guardrails"), dict) else {},
                "notices": public.get("notices") if isinstance(public.get("notices"), dict) else {},
                "links": public.get("links") if isinstance(public.get("links"), dict) else {},
            }
            self._snapshot, self._snapshot_at = snap, snap["at"]
            return snap

    # ------------------------------------------------------------------ helpers the pages share
    def control_defaults(self) -> dict:
        return self.mod.control_defaults()

    def editions(self, snap=None) -> dict:
        """Editions as devices see them: the baked defaults with the signed config laid over."""
        snap = snap or self.snapshot()
        hub = self.mod.hub()
        base = self.control_defaults().get("editions") or {}
        over = snap["config"].get("editions") if isinstance(snap["config"].get("editions"), dict) else {}
        out = {}
        for name in self.mod.EDITIONS:
            ed = dict(base.get(name) or {})
            feats = hub.flatten_features(ed.get("features"))
            remote = over.get(name) if isinstance(over.get(name), dict) else {}
            for key in ("label", "rank", "max_tier", "max_devices"):
                if key in remote:
                    ed[key] = remote[key]
            feats.update(hub.flatten_features(remote.get("features")))
            ed["features"] = feats
            out[name] = ed
        # The edition's own layer (scan policy, AI rules, configuration), read by the device's
        # own function from the same merged settings a device has.
        merged = hub._vendor_cfg(self.control_defaults(), snap["config"])
        for name in out:
            out[name].update(hub.edition_layer(merged, name))
        return out

    def edition_name(self, edition, editions=None) -> str:
        """What people call an edition ("Free Edition"); its id is only for commands and records."""
        table = editions if editions is not None else self.editions()
        return str((table.get(edition) or {}).get("label") or str(edition).title() + " Edition")

    def edition_reach(self, edition, editions=None) -> str:
        """Who has at least this edition, in words: "Every edition", "Security Edition and above"
        or "Ultimate Security Edition only"."""
        table = editions if editions is not None else self.editions()
        ranks = sorted((int(v.get("rank") or 0), k) for k, v in table.items())
        if edition not in table or not ranks:
            return "Every edition"
        rank = int(table[edition].get("rank") or 0)
        if rank <= ranks[0][0]:
            return "Every edition"
        name = self.edition_name(edition, table)
        return name + (" only" if rank >= ranks[-1][0] else " and above")

    def tiers(self) -> list:
        return self.mod.tier_table()

    def license_state(self, rec: dict | None, ledger_rec: dict | None = None) -> tuple:
        """(state, reason) of a licence: revoked, expired, suspended, cancelled, active or unpublished."""
        if rec is None:
            return "unpublished", "issued in the ledger but not in the database yet"
        if rec.get("revoked") is True:
            return "revoked", str(rec.get("revoked_reason") or "")
        expires = rec.get("expires")
        if isinstance(expires, str) and expires:
            t = self.mod.hub().parse_time(expires)
            # A plain date is the last valid day: it ends when that day ends (UTC).
            if t is not None and re.fullmatch(r"\d{4}-\d{2}-\d{2}", expires.strip()):
                t += 86400
            if t is not None and t <= time.time():
                return "expired", f"expired on {expires}"
        if rec.get("status") == "suspended":
            return "suspended", str(rec.get("status_reason") or "")
        plan = rec.get("plan") if isinstance(rec.get("plan"), dict) else {}
        if plan.get("status") == "cancelled":
            return "cancelled", f"cancelled, valid until {plan.get('period_end') or 'the period ends'}"
        return "active", ""

    def activation_rows(self, snap: dict, key_hash: str) -> list:
        """[{machine, activated, seen, product, version}] of one licence, oldest first."""
        acts = snap["activations"].get(key_hash)
        rows = []
        for machine, v in (acts.items() if isinstance(acts, dict) else []):
            v = v if isinstance(v, dict) else {}
            seen = v.get("seen")
            has_seen = isinstance(seen, (int, float)) and not isinstance(seen, bool)
            rows.append(((1, seen) if has_seen else (0, 0), str(v.get("activated") or ""), {
                "machine": str(machine), "activated": v.get("activated") if isinstance(v.get("activated"), str) else "",
                "seen": int(seen) if has_seen else None,
                "product": v.get("product") if isinstance(v.get("product"), str) else "",
                "version": v.get("version") if isinstance(v.get("version"), str) else ""}))
        rows.sort(key=lambda r: (r[0], r[1], r[2]["machine"]))
        return [r[2] for r in rows]

    def key_of(self, key_hash: str) -> str | None:
        with self.lock:
            rec = self.ctx.ledger().get(key_hash)
        key = rec.get("key") if isinstance(rec, dict) else None
        return key if isinstance(key, str) and key else None

    # ------------------------------------------------------------------ writes the console does not have
    def patch(self, path: str, mapping: dict) -> None:
        with self.lock:
            try:
                self._lines = []
                self.db.patch(path, mapping)
            except self.mod.AdminError as exc:
                raise BackendError(str(exc), 502 if "cannot reach" in str(exc) else 400) from None
            finally:
                self.forget()

    def put(self, path: str, value) -> None:
        with self.lock:
            try:
                self._lines = []
                self.db.put(path, value)
            except self.mod.AdminError as exc:
                raise BackendError(str(exc), 502 if "cannot reach" in str(exc) else 400) from None
            finally:
                self.forget()

    def import_files(self) -> list:
        """In export mode: the files waiting to be imported by hand."""
        folder = getattr(self.db, "export_dir", None)
        if not folder or not Path(folder).is_dir():
            return []
        return sorted(str(p) for p in Path(folder).glob("*-to-import.json"))

    def close(self) -> None:
        self._pool.shutdown(wait=False)
