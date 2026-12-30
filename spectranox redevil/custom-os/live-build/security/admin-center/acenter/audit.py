"""The audit log: who did what to which licence, user, device or setting, and when.

Every entry carries the hash of the entry before it, so removing or changing an entry in the
middle breaks the chain and `verify()` says where. Someone who can rewrite the whole database
file can rebuild the whole chain, which is why the newest hash (the "head") is shown in the
console: written down or exported somewhere else, it pins everything before it.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json

from .store import Store, now_iso

GENESIS = "0" * 64
_SECRET_WORDS = ("password", "secret", "token", "recovery", "totp", "private", "pw_hash", "csrf", "cookie")
_HIDDEN_KEYS = ("key", "license_key", "keys", "auth", "code")
DETAIL_LIMIT = 20000


def masked(value, name: str = ""):
    """*value* with anything secret replaced, so the log can be shown and exported safely."""
    low = name.lower()
    if low in _HIDDEN_KEYS or any(word in low for word in _SECRET_WORDS):
        return "(not recorded)" if value not in (None, "", [], {}) else value
    if isinstance(value, dict):
        return {str(k): masked(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [masked(v, name) for v in value]
    return value


def _entry_hash(prev: str, row: dict) -> str:
    body = json.dumps([row["ts"], row["actor_id"], row["actor"], row["role"], row["ip"], row["action"],
                       row["target_type"], row["target_id"], row["target_label"], row["outcome"],
                       row["summary"], row["detail"]], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((prev + "\n" + body).encode("utf-8")).hexdigest()


class Audit:
    def __init__(self, store: Store):
        self.store = store

    def head(self) -> dict:
        row = self.store.one("SELECT seq, hash, ts FROM audit ORDER BY seq DESC LIMIT 1")
        return row or {"seq": 0, "hash": GENESIS, "ts": None}

    def record(self, *, action: str, summary: str, actor: dict | None = None, ip: str = "",
               target_type: str = "", target_id: str = "", target_label: str = "", detail=None,
               outcome: str = "ok") -> int:
        text = json.dumps(masked(detail if detail is not None else {}), ensure_ascii=False, sort_keys=True,
                          default=str)
        if len(text) > DETAIL_LIMIT:
            text = json.dumps({"truncated": True, "length": len(text), "start": text[:DETAIL_LIMIT - 200]},
                              ensure_ascii=False)
        actor = actor or {}
        row = {"ts": now_iso(), "actor_id": actor.get("id") or "", "actor": actor.get("email") or "",
               "role": actor.get("role") or "", "ip": ip or "", "action": action,
               "target_type": target_type or "", "target_id": target_id or "",
               "target_label": (target_label or "")[:200], "outcome": outcome,
               "summary": str(summary)[:500], "detail": text}
        with self.store.transaction():
            prev = self.head()["hash"]
            row["prev"] = prev
            row["hash"] = _entry_hash(prev, row)
            cur = self.store.run(
                "INSERT INTO audit (ts, actor_id, actor, role, ip, action, target_type, target_id, target_label, "
                "outcome, summary, detail, prev, hash) VALUES (:ts, :actor_id, :actor, :role, :ip, :action, "
                ":target_type, :target_id, :target_label, :outcome, :summary, :detail, :prev, :hash)", row)
            return cur.lastrowid

    def query(self, *, actor: str = "", action: str = "", target_type: str = "", target_id: str = "",
              outcome: str = "", text: str = "", since: str = "", until: str = "", before_seq: int = 0,
              limit: int = 100) -> list:
        where, args = [], []
        for column, value in (("actor_id", actor), ("target_type", target_type), ("target_id", target_id),
                              ("outcome", outcome)):
            if value:
                where.append(f"{column}=?")
                args.append(value)
        if action:
            where.append("(action=? OR action LIKE ?)")
            args += [action, action.rstrip(".") + ".%"]
        if text:
            like = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(summary LIKE ? ESCAPE '\\' OR actor LIKE ? ESCAPE '\\' OR target_label LIKE ? ESCAPE '\\' "
                         "OR target_id LIKE ? ESCAPE '\\')")
            args += [like, like, like, like]
        if since:
            where.append("ts>=?")
            args.append(since)
        if until:
            where.append("ts<=?")
            args.append(until)
        if before_seq:
            where.append("seq<?")
            args.append(int(before_seq))
        sql = "SELECT * FROM audit" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY seq DESC LIMIT ?"
        rows = self.store.all(sql, args + [max(1, min(int(limit), 1000))])
        for row in rows:
            try:
                row["detail"] = json.loads(row["detail"])
            except ValueError:
                pass
        return rows

    def actions(self) -> list:
        return [r["action"] for r in self.store.all("SELECT DISTINCT action FROM audit ORDER BY action")]

    def verify(self) -> dict:
        """Walk the whole chain. {"ok", "entries", "head", "broken_at", "reason"}."""
        prev, count = GENESIS, 0
        with self.store.lock:
            cursor = self.store.db.execute("SELECT * FROM audit ORDER BY seq ASC")
            expected_seq = None
            for raw in cursor:
                row = dict(raw)
                count += 1
                if expected_seq is not None and row["seq"] != expected_seq:
                    return {"ok": False, "entries": count, "head": prev, "broken_at": row["seq"],
                            "reason": f"entries {expected_seq} to {row['seq'] - 1} are missing"}
                if row["prev"] != prev:
                    return {"ok": False, "entries": count, "head": prev, "broken_at": row["seq"],
                            "reason": "this entry does not follow the one before it"}
                if _entry_hash(prev, row) != row["hash"]:
                    return {"ok": False, "entries": count, "head": prev, "broken_at": row["seq"],
                            "reason": "this entry was changed after it was written"}
                prev = row["hash"]
                expected_seq = row["seq"] + 1
        return {"ok": True, "entries": count, "head": prev, "broken_at": None, "reason": ""}

    def export_csv(self, rows: list) -> str:
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\r\n")
        columns = ("seq", "ts", "actor", "role", "ip", "action", "target_type", "target_id", "target_label",
                   "outcome", "summary", "detail", "hash")
        writer.writerow(columns)
        for row in rows:
            line = []
            for name in columns:
                value = row.get(name)
                if name == "detail" and not isinstance(value, str):
                    value = json.dumps(value, ensure_ascii=False, sort_keys=True)
                text = "" if value is None else str(value)
                # A cell that starts like a formula would run in a spreadsheet: make it plain text.
                if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
                    text = "'" + text
                line.append(text)
            writer.writerow(line)
        return out.getvalue()
