"""Figures per day, for the console's graphs: how many security alerts and events there were on
each of the last days, how many licences were issued and devices added, how many people made an
account or claimed a free licence, how many credits were used and how many things administrators
did.

A day is the administrator's own: the browser sends its offset from UTC in minutes, and a day runs
from local midnight to the next. The offset is the one in force today, so a period that crosses a
daylight-saving change counts the days before the change an hour off (India has no such change).

Every figure keeps its parts in a fixed order (severity, edition, outcome, where the account was
made), and a part with nothing in it is still sent, so each part keeps its colour whatever the
period shows."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from .backend import HASH_RE
from .credits import items as credit_items
from .soc import CATEGORIES, DEVICE_EVENTS

RANGES = (7, 14, 30, 90)
TOP = 8                         # how many rows a ranking keeps
TZ_LOW, TZ_HIGH = -720, 840
EVENTS_PER_KIND = 2000          # device reports read per kind, newest first
DEVICE_CACHE = 30               # seconds the device reports are kept between two graphs

SEVERITY_PARTS = (("urgent", "Critical or high", ("critical", "high")),
                  ("medium", "Medium", ("medium",)),
                  ("low", "Low or info", ("low", "info")))
OUTCOME_PARTS = (("ok", "Done", ("ok",)),
                 ("denied", "Refused", ("denied",)),
                 ("failed", "Failed", ("failed",)))
SOURCE_PARTS = (("device", "On a device", ("device",)),
                ("website", "On the website", ("website",)),
                ("admin", "By an administrator", ("admin",)))

# id: (title, what is counted, the permission it needs, whether it can be shown for one licence)
FIGURES = {
    "alerts": ("New security alerts", "alerts", "soc.read", False),
    "events": ("Security events", "events", "soc.read", False),
    "credits": ("Credits used", "credits", "licenses.read", True),
    "devices": ("Devices added", "devices", "devices.read", True),
    "licences": ("Licences issued", "licences", "licenses.read", False),
    "accounts": ("New accounts", "accounts", "directory.read", False),
    "free": ("Free licences claimed", "licences", "licenses.read", False),
    "audit": ("Administrator actions", "actions", "audit.read", False),
}

_MOMENT = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?)?"
                     r"\s*(Z|z|[+-]\d{2}:?\d{2})?")


def _date(day: int) -> str:
    return datetime.fromtimestamp(day * 86400, timezone.utc).strftime("%Y-%m-%d")


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Window:
    """The last `days` local days, today included. Days are numbered from 1970-01-01."""

    def __init__(self, days: int, tz: int, now: float | None = None):
        self.days, self.tz = days, tz
        self.offset = tz * 60
        now = time.time() if now is None else now
        today = int((now + self.offset) // 86400)
        self.first = today - days + 1
        self.start = self.first * 86400 - self.offset          # local midnight of the first day, as UTC
        self.end = (today + 1) * 86400 - self.offset
        self.labels = [_date(self.first + i) for i in range(days)]
        self.since = _iso(self.start)                           # for a first sift in SQL

    def day_of(self, value) -> int | None:
        """The local day a stored moment fell on. Text without a zone is UTC; a date alone is
        that day, wherever it was written; a number is seconds (or milliseconds) since 1970."""
        if isinstance(value, bool):
            return None
        if isinstance(value, (int, float)):
            t = value / 1000 if value > 1e11 else value
            return int((t + self.offset) // 86400)
        if not isinstance(value, str):
            return None
        m = _MOMENT.fullmatch(value.strip())
        if not m:
            return None
        y, mo, d, hh, mm, ss, zone = m.groups()
        try:
            base = datetime(int(y), int(mo), int(d), tzinfo=timezone.utc).timestamp()
        except ValueError:
            return None
        if hh is None:
            return int(base // 86400)
        if int(hh) > 23 or int(mm) > 59 or int(ss or 0) > 60:
            return None
        t = base + int(hh) * 3600 + int(mm) * 60 + int(ss or 0)
        if zone and zone not in ("Z", "z"):
            digits = zone[1:].replace(":", "")
            shift = int(digits[:2]) * 3600 + int(digits[2:]) * 60
            t -= shift if zone[0] == "+" else -shift
        return int((t + self.offset) // 86400)

    def index(self, value) -> int | None:
        day = self.day_of(value)
        if day is None:
            return None
        i = day - self.first
        return i if 0 <= i < self.days else None

    def before(self) -> "Window":
        """The period of as many days just before this one, to compare with."""
        return Window(self.days, self.tz, now=self.start - 1)


def count(window: Window, rows, parts, *, other: bool = False) -> list:
    """rows: (moment, part key, amount). parts: ((id, label, keys), ...) in the order they are
    drawn. With other, a key no part names is counted under "Other", sent only when it has any."""
    lookup = {k: i for i, (_, _, keys) in enumerate(parts) for k in keys}
    values = [[0] * window.days for _ in parts]
    extra = [0] * window.days
    for moment, key, amount in rows:
        i = window.index(moment)
        if i is None:
            continue
        p = lookup.get(key)
        if p is not None:
            values[p][i] += amount
        elif other:
            extra[i] += amount
    out = [{"id": pid, "label": label, "values": vals} for (pid, label, _), vals in zip(parts, values)]
    if other and any(extra):
        out.append({"id": "other", "label": "Other", "values": extra})
    return out


def total(window: Window, rows, parts, *, other: bool = False) -> int:
    """What count() would add up over all its parts, for another period."""
    keys = {k for _, _, ks in parts for k in ks}
    return sum(amount for moment, key, amount in rows if (other or key in keys) and window.index(moment) is not None)


def top(window: Window, rows, labels: dict, limit: int = TOP, uses: bool = False) -> list:
    """What there was most of in the period: rows (moment, key, amount) added up per key, largest
    first, as [{id, label, value}]; with uses, also how many rows (uses) each key had."""
    totals, counts = {}, {}
    for moment, key, amount in rows:
        if key is not None and amount and window.index(moment) is not None:
            totals[key] = totals.get(key, 0) + amount
            counts[key] = counts.get(key, 0) + 1
    order = sorted(totals.items(), key=lambda kv: (-kv[1], str(kv[0])))[:limit]
    out = [{"id": k, "label": labels.get(k) or str(k), "value": v} for k, v in order]
    if uses:
        for row in out:
            row["uses"] = counts[row["id"]]
    return out


def edition_parts(backend, editions: dict) -> tuple:
    order = sorted(editions.items(), key=lambda kv: (kv[1].get("rank") if isinstance(kv[1].get("rank"), int) else 0, kv[0]))
    return tuple((k, backend.edition_name(k, editions), (k,)) for k, _ in order)


def device_reports(app) -> tuple:
    """(reports, problem): the devices' security reports, kept for a few seconds so that the
    graphs of one page read them once."""
    cached = getattr(app, "_stats_reports", None)
    if cached and time.time() - cached[0] < DEVICE_CACHE:
        return cached[1], cached[2]
    rows, problem = app.soc.device_events(kinds=list(DEVICE_EVENTS), limit=EVENTS_PER_KIND)
    app._stats_reports = (time.time(), rows, problem)
    return rows, problem


class Source:
    """What a figure is counted from. The licence database is read once, and only when a figure
    needs it."""

    def __init__(self, app, window: Window, key_hash: str = "", snapshot=None):
        self.app, self.window, self.key_hash = app, window, key_hash
        self.earlier = window.before()                  # read too, for "compared with the days before"
        self._snapshot, self._snap, self._editions = snapshot, None, None

    @property
    def snap(self) -> dict:
        if self._snap is None:
            self._snap = self._snapshot() if callable(self._snapshot) else self.app.backend.snapshot()
        return self._snap

    @property
    def editions(self) -> dict:
        if self._editions is None:
            self._editions = self.app.backend.editions(self.snap)
        return self._editions

    def edition_of(self, h: str) -> str:
        snap = self.snap
        src = snap["licenses"].get(h) or snap["ledger"].get(h) or {}
        edition = src.get("edition") if isinstance(src, dict) else None
        return edition if edition in self.editions else "student"

    def rows(self, sql: str, extra: tuple = ()) -> list:
        return self.app.store.all(sql, (self.earlier.since,) + extra)

    def figure(self, fid: str) -> dict:
        """One figure: its parts per day, what they add up to, the same total for the period just
        before, and for some figures what there was most of."""
        title, unit, _, _ = FIGURES[fid]
        w, problem, ranking, other = self.window, "", None, False
        one = (("all", title, ("all",)),)               # one licence: one series, not split by edition
        if fid == "alerts":
            rows = self.rows("SELECT first_seen, severity, rule, title FROM soc_alerts WHERE first_seen >= ?")
            marks, parts = [(r["first_seen"], r["severity"], 1) for r in rows], SEVERITY_PARTS
            ranking = top(w, ((r["first_seen"], r["rule"], 1) for r in rows), {r["rule"]: r["title"] for r in rows})
        elif fid == "events":
            device, problem = device_reports(self.app)
            events = device + self.app.soc.console_events(since=self.earlier.since, limit=100000)
            marks, parts = [(e["ts"], e["severity"], 1) for e in events], SEVERITY_PARTS
            ranking = top(w, ((e["ts"], e["category"], 1) for e in events), CATEGORIES)
        elif fid == "credits":
            sql, extra = "SELECT ts, edition, amount, kind, item FROM credit_spends WHERE ts >= ?", ()
            if self.key_hash:
                sql, extra = sql + " AND hash = ?", (self.key_hash,)
            rows = self.rows(sql, extra)
            if self.key_hash:
                marks, parts = [(r["ts"], "all", int(r["amount"] or 0)) for r in rows], one
            else:
                marks = [(r["ts"], r["edition"], int(r["amount"] or 0)) for r in rows]
                parts, other = edition_parts(self.app.backend, self.editions), True
            names = {i["kind"] + ":" + i["id"]: i["label"] for i in credit_items(self.app.backend)}
            ranking = top(w, ((r["ts"], r["kind"] + ":" + r["item"], int(r["amount"] or 0)) for r in rows), names, uses=True)
        elif fid == "devices":
            marks = []
            for h, acts in self.snap["activations"].items():
                if (self.key_hash and h != self.key_hash) or not isinstance(acts, dict):
                    continue
                edition = "all" if self.key_hash else self.edition_of(h)
                marks.extend((v.get("activated"), edition, 1) for v in acts.values() if isinstance(v, dict))
            parts = one if self.key_hash else edition_parts(self.app.backend, self.editions)
        elif fid == "licences":
            snap = self.snap
            marks = []
            for h in set(snap["licenses"]) | set(h for h in snap["ledger"] if HASH_RE.fullmatch(h)):
                src = snap["licenses"].get(h) or snap["ledger"].get(h)
                if isinstance(src, dict):
                    marks.append((src.get("created"), self.edition_of(h), 1))
            parts = edition_parts(self.app.backend, self.editions)
        elif fid == "accounts":
            marks = [(r["created"], r["source"], 1) for r in self.rows("SELECT created, source FROM users WHERE created >= ?")]
            parts = SOURCE_PARTS
        elif fid == "free":
            marks = [(r["created"], None, 1) for r in self.rows("SELECT created FROM free_claims WHERE created >= ?")]
            parts = (("free", "Free licences", (None,)),)
        else:   # audit
            marks = [(r["ts"], r["outcome"], 1) for r in self.rows("SELECT ts, outcome FROM audit WHERE ts >= ?")]
            parts = OUTCOME_PARTS
        series = count(w, marks, parts, other=other)
        out = {"id": fid, "title": title, "unit": unit, "series": series,
               "total": sum(sum(s["values"]) for s in series),
               "before": total(self.earlier, marks, parts, other=other)}
        if ranking is not None:
            out["top"] = ranking
        if problem:
            out["problem"] = problem
        return out
