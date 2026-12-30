"""The computers of a licence and their places (docs/COMPUTER-LIMIT.md).

A computer holds a place when it has an activation row and was not removed. The limit is
"max_devices" of the licence. Decided here and never on a laptop, one question at a time
(`lock`), so two computers can never both get the last place:

  - a computer active before this was switched on (meta "places_since"), or one that ever held a
    place, keeps it when the limit gets smaller. Nobody is switched off; a new one waits;
  - rows an older laptop wrote itself after that count in the order of the server's time, "seen";
  - a removed computer stays removed until somebody types the key on it again ("take");
  - a blocked computer keeps its place until it is removed, and removing does not lift the block;
  - a computer without a place also loses the note machines/<machine>. With it a live system, which
    keeps nothing and so cannot prove its licence at a start, would come back without being asked;
  - "changing" in a row (written here only): this computer has no number of its own and counts as
    another one after each start. Its earlier row gives way to the next one (`_ghost`).

The website (api/_licence_engine.php) has the same rules for when no Admin Center is connected.
"""
from __future__ import annotations

import random
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from .backend import BackendError
from .security import Throttle
from .store import now_iso

REMOVALS = 3                    # how many computers the person can remove from one licence ...
REMOVALS_DAYS = 30              # ... in this many days. Administrators have no limit.
GHOST_DAYS = 2                  # the row of a "changing" computer that was quiet so long is of an earlier start
NOTES = 10                      # notes of waiting computers looked at in one go; the others another time
_INDIA = timezone(timedelta(hours=5, minutes=30))


def name_of(machine: str) -> str:
    return "Computer " + machine[:6].upper()


class Places:
    def __init__(self, store, backend, audit, accounts):
        self.store, self.backend, self.audit, self.accounts = store, backend, audit, accounts
        self.lock = threading.RLock()
        self.by_device = Throttle(30, 300)
        self.told_full = Throttle(1, 86400)
        if not store.meta("places_since"):
            store.set_meta("places_since", str(int(time.time() * 1000)))

    # ---- who holds a place
    def marks(self, h: str) -> dict:
        return {r["machine"]: r for r in self.store.all("SELECT * FROM device_places WHERE hash=?", (h,))}

    def limit(self, snap: dict, h: str) -> int:
        rec = snap["licenses"].get(h) or snap["ledger"].get(h) or {}
        n = rec.get("max_devices")
        if isinstance(n, int) and not isinstance(n, bool) and n >= 1:
            return n
        return (self.backend.editions(snap).get(rec.get("edition")) or {}).get("max_devices") or 1

    def holders(self, snap: dict, h: str, marks: dict | None = None) -> set:
        """The computers that hold a place now."""
        marks = self.marks(h) if marks is None else marks
        since, limit = int(self.store.meta("places_since") or 0), self.limit(snap, h)
        hold, wait = set(), []
        for row in self.backend.activation_rows(snap, h):               # oldest first
            old = row["seen"] is None or row["seen"] < since
            if old or (marks.get(row["machine"]) or {}).get("held"):
                hold.add(row["machine"])
            else:
                wait.append(row["machine"])
        for machine in wait:
            if len(hold) >= limit:
                break
            hold.add(machine)
        return hold

    def _mark(self, h: str, machine: str, held: str, removed: str) -> None:
        self.store.run("INSERT INTO device_places (hash, machine, held, removed) VALUES (?,?,?,?) ON CONFLICT(hash, machine) "
                       "DO UPDATE SET held=excluded.held, removed=excluded.removed", (h, machine, held, removed))

    def settle(self, snap: dict, h: str) -> tuple:
        """Note who holds a place, so that a smaller limit later takes nothing away. (holders, marks)"""
        with self.lock:
            marks = self.marks(h)
            hold = self.holders(snap, h, marks)
            for machine in hold:
                mark = marks.get(machine) or {}
                if not mark.get("held"):
                    self._mark(h, machine, now_iso(), mark.get("removed") or "")
            return hold, marks

    def holds(self, h: str, machine: str) -> bool:
        """Does this computer, which has a row, hold a place? The same answer as "check" gives."""
        if (self.marks(h).get(machine) or {}).get("removed"):
            return False
        return (machine in self.holders(self.backend.snapshot(), h)
                or machine in self.holders(self.backend.snapshot(fresh=True), h))

    def _unnote(self, h: str, machines) -> None:
        """Take away the notes with which these computers would restore themselves, where they are about
        this licence. One that could not be taken away now goes with the next question."""
        machines = [m for m in machines if re.fullmatch(r"[0-9a-f]{24}", m)]
        try:
            notes = {m: self.backend.get(f"{self.backend.mod.ROOT}/machines/{m}") for m in machines}
            change = {f"machines/{m}": None for m, n in notes.items() if isinstance(n, dict) and n.get("key_hash") == h}
            if change:
                self.backend.patch(self.backend.mod.ROOT, change)
        except BackendError:
            pass

    @staticmethod
    def _ghost(snap: dict, h: str, machine: str, changing: bool) -> str:
        """The row an earlier start of a computer without a number of its own left behind, or "". For
        another such computer (*changing*) the one quiet longest, else only one quiet for GHOST_DAYS."""
        acts, seen = snap["activations"].get(h) or {}, (snap.get("presence") or {}).get(h) or {}
        last = {}
        for m, row in acts.items():
            if m == machine or not isinstance(row, dict) or row.get("changing") is not True:
                continue
            at = row.get("seen") if isinstance(row.get("seen"), (int, float)) else 0
            ts = seen[m].get("ts") if isinstance(seen.get(m), dict) else None
            try:
                at = max(at / 1000, datetime.strptime(str(ts), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
            except ValueError:
                at = at / 1000
            last[m] = at
        found = min(last, key=last.get) if last else ""
        return found if found and (changing or last[found] < time.time() - GHOST_DAYS * 86400) else ""

    def settle_all(self, snap: dict) -> None:
        for h in list(snap["activations"]):
            if h in snap["licenses"]:
                self.settle(snap, h)

    # ---- what a laptop asks, through the website
    def ask(self, h: str, machine: str, take: bool, version: str = "", actor: dict | None = None, ip: str = "",
            typed_ago: int | None = None, changing: bool = False) -> dict:
        """{"ok": True, "place": bool} or {"ok": False, "reason": ...}. The caller has checked the proof.
        *typed_ago*: the key was typed so many seconds ago, without an answer then; a removal after that
        counts. *changing*: this computer has no number of its own (`_ghost`)."""
        with self.lock:
            snap = self.backend.snapshot(fresh=True)
            if snap["errors"]:
                raise BackendError("The licence database did not answer.", 502)
            rec = snap["licenses"].get(h)
            state, _ = self.backend.license_state(rec, None)
            if state in ("revoked", "unpublished"):
                return {"ok": False, "reason": "revoked"}
            if state == "expired":
                return {"ok": False, "reason": "expired"}
            owner = self.store.user((self.store.license_meta_of(h) or {}).get("user_id") or "")
            if state == "suspended" or (owner and owner["status"] != "active") or self._blocked(rec, machine):
                return {"ok": False, "reason": "blocked"}
            hold, marks = self.settle(snap, h)
            rows = {r["machine"] for r in self.backend.activation_rows(snap, h)}
            mark, limit = marks.get(machine) or {}, self.limit(snap, h)
            self._unnote(h, random.sample(sorted(rows - hold), min(NOTES, len(rows - hold))))
            if mark.get("removed") and (not take or typed_ago is not None and mark["removed"] > (
                    datetime.now(timezone.utc) - timedelta(seconds=typed_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")):
                if machine in rows:
                    # It wrote its row again from something it had kept; nobody typed the key there.
                    self._clear(h, machine)
                    self._mark(h, machine, "", mark["removed"])
                return {"ok": False, "reason": "removed"}
            room = limit
            ghost = self._ghost(snap, h, machine, changing) if take and machine not in hold and len(hold) >= limit else ""
            if ghost:
                self._clear(h, ghost)
                self._mark(h, ghost, "", "")
                self.store.unlink_device(h, ghost)
                self.store.delete_device_meta(h, ghost)
                self._log("device.replaced", h, ghost, f"{name_of(ghost)} gave its place to another start of a computer "
                                                       "without a number of its own", actor, ip)
                # One for one: also where more computers than the limit keep their places, never one more.
                room = max(limit, len(hold)) if changing and ghost in hold else limit
                snap = self.backend.snapshot(fresh=True)
                if snap["errors"]:
                    raise BackendError("The licence database did not answer.", 502)
                hold, marks = self.settle(snap, h)
                rows = {r["machine"] for r in self.backend.activation_rows(snap, h)}
            if machine in hold:
                if ((snap["activations"].get(h) or {}).get(machine) or {}).get("changing") != (True if changing else None):
                    self.backend.patch(f"{self.backend.mod.ACTIVATIONS}/{h}/{machine}", {"changing": True if changing else None})
                if take and mark.get("removed"):
                    self._mark(h, machine, mark.get("held") or now_iso(), "")
                return {"ok": True, "place": True}
            if machine in rows or len(hold) >= room:
                self._unnote(h, [machine])
                if take and not self.told_full.blocked((h, machine)):
                    self.told_full.hit((h, machine))
                    self._log("device.refused", h, machine, f"{name_of(machine)} was refused: its licence is in use on {len(hold)} of {limit}", actor, ip)
                return {"ok": False, "reason": "limit", "limit": limit}
            if not take:
                return {"ok": True, "place": False}
            # The same row an older laptop writes itself; "seen" is the licence database's own clock.
            row = {"machine": machine, "activated": now_iso(), "seen": {".sv": "timestamp"}, "product": "Spectranox Security OS"}
            if version:
                row["version"] = version
            if changing:
                row["changing"] = True
            self.backend.put(f"{self.backend.mod.ACTIVATIONS}/{h}/{machine}", row)
            self._mark(h, machine, now_iso(), "")
            self._log("device.added", h, machine, f"{name_of(machine)} now uses its licence ({len(hold) + 1} of {limit})", actor, ip)
            return {"ok": True, "place": True}

    # ---- removing
    def removals(self, h: str) -> dict:
        since = (datetime.now(timezone.utc) - timedelta(days=REMOVALS_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = self.store.all("SELECT ts FROM device_removals WHERE hash=? AND by_team=0 AND ts>? ORDER BY ts DESC, id DESC LIMIT ?",
                              (h, since, REMOVALS))
        left = REMOVALS - len(rows)
        again = None
        if left < 1:
            again = (datetime.strptime(rows[-1]["ts"], "%Y-%m-%dT%H:%M:%SZ") + timedelta(days=REMOVALS_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"removals_left": left, "removals_from": again}

    def remove(self, h: str, machine: str, *, by_team: bool) -> dict:
        """Frees the place at once: the activation, the note that lets the computer restore itself, its
        own settings, its account link and what waits for it from remote control go. A block stays.
        Raises LookupError when it is not there and OverflowError(day) when the person's removals are used."""
        with self.lock:
            snap = self.backend.snapshot(fresh=True)
            if snap["errors"]:
                raise BackendError("The licence database did not answer.", 502)
            rows = {r["machine"] for r in self.backend.activation_rows(snap, h)}
            rec = snap["licenses"].get(h) or {}
            entries = rec.get("devices") if isinstance(rec.get("devices"), dict) else {}
            if machine not in rows and not (by_team and machine in entries):
                raise LookupError(machine)
            can = self.removals(h)
            if not by_team and can["removals_left"] < 1:
                when = datetime.strptime(can["removals_from"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(_INDIA)
                raise OverflowError(f"{when.day} {when:%B %Y}")
            self.settle(snap, h)
            blocked = self._blocked(rec, machine)
            self._clear(h, machine, None if blocked else {f"licenses/{h}/devices/{machine}": None})
            if not blocked:
                with self.backend.lock:
                    ledger = self.backend.ctx.ledger()
                    devs = ledger[h].get("devices") if isinstance(ledger.get(h), dict) else None
                    if isinstance(devs, dict) and machine in devs:
                        devs.pop(machine, None)
                        self.backend.ctx.save_ledger(ledger)
            with self.store.transaction():
                self._mark(h, machine, "", now_iso())
                self.store.run("INSERT INTO device_removals (hash, machine, by_team, ts) VALUES (?,?,?,?)",
                               (h, machine, 1 if by_team else 0, now_iso()))
                self.store.unlink_device(h, machine)
                self.store.delete_device_meta(h, machine)
            return {"name": name_of(machine), "blocked": blocked, **self.removals(h)}

    # ---- helpers
    @staticmethod
    def _blocked(rec, machine: str) -> bool:
        devices = rec.get("devices") if isinstance(rec, dict) and isinstance(rec.get("devices"), dict) else {}
        entry = devices.get(machine)
        return isinstance(entry, dict) and entry.get("blocked") is True

    def _clear(self, h: str, machine: str, more: dict | None = None) -> None:
        change = {f"activations/{h}/{machine}": None, f"presence/{h}/{machine}": None, **(more or {})}
        uid = self.accounts.uid_for(self.accounts._account_of(h, machine))
        if uid:
            change[f"remote/{uid}/devices/{machine}"] = change[f"remote/{uid}/inbox/{machine}"] = None
        note = self.backend.get(f"{self.backend.mod.ROOT}/machines/{machine}")
        if isinstance(note, dict) and note.get("key_hash") == h:
            change[f"machines/{machine}"] = None
        self.backend.patch(self.backend.mod.ROOT, change)

    def _log(self, action: str, h: str, machine: str, summary: str, actor, ip: str) -> None:
        self.audit.record(action=action, actor=actor, ip=ip, target_type="device", target_id=f"{h}/{machine}",
                          target_label=name_of(machine), summary=summary, detail={"license": h})
