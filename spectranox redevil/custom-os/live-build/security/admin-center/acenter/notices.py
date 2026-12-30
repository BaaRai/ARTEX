"""Notices for some groups or for one person.

A notice for everyone (or for whole editions, or for one licence) is written into the licence
database by the vendor console, as it always was, and every computer reads it there: nothing here
touches that. A notice for an audience (audience.py: some groups, or one person) cannot travel
that way, because the licence database is the same for everybody. It is kept in the console's own
database (table targeted_notices) and a computer gets it through the website, in the answer made
for that one computer (site_api.py, "for-device").

What a computer is sent, per notice, in the same words as a notice for everyone (public()):

    {"id": "tn-1a2b3c4d5e6f", "title": "...", "body": "...", "severity": "info" | "warning" | "critical",
     "created": "2026-12-28T06:30:00Z", "expires": "2027-01-05T18:30:00Z", "popup": true,
     "url": "https://...", "url_label": "...", "scope": "group" | "user"}

"expires" is the moment the last day ends in India, left out when the notice has no last day;
"url" and "url_label" are left out when there is no link. A notice is taken back, never deleted:
it keeps when and by whom.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from . import audience as audience_mod, security
from .audience import Audiences, RuleError
from .offers import TIMEZONE_MINUTES, _day
from .store import Store, now_iso

SEVERITIES = ("info", "warning", "critical")
DAYS_MAX = 3650
SENT_MAX = 20
FIELDS = ("id", "title", "body", "severity", "popup", "url", "url_label", "ends", "audience", "ended_at", "ended_by",
          "created", "created_by")


class NoticeError(RuleError):
    pass


class Notices:
    def __init__(self, store: Store, audiences: Audiences, offers):
        self.store, self.audiences, self.offers = store, audiences, offers
        self.backend = audiences.backend

    def today(self) -> str:
        return self.offers.today()

    def state(self, row: dict, today: str | None = None) -> str:
        """"active" or "ended" (a notice starts when it is posted)."""
        today = today or self.today()
        return "ended" if row["ended_at"] or (row["ends"] and today > row["ends"]) else "active"

    def rows(self) -> list:
        return self.store.all("SELECT * FROM targeted_notices ORDER BY rowid DESC")

    def row(self, notice_id) -> dict | None:
        if not isinstance(notice_id, str):
            return None
        return self.store.one("SELECT * FROM targeted_notices WHERE id=?", (notice_id,))

    def post(self, raw, by: str) -> dict:
        """raw: {title, body, severity?, popup?, url?, url_label?, days? or ends?, audience}."""
        if not isinstance(raw, dict):
            raise NoticeError("The notice could not be read.")
        m = self.backend.mod
        text = lambda name, limit: raw.get(name).strip()[:limit + 1] if isinstance(raw.get(name), str) else ""  # noqa: E731
        title, body = text("title", m.TITLE_LIMIT), text("body", m.BODY_LIMIT)
        if not audience_mod.without_joiners(title).strip() or not audience_mod.without_joiners(body).strip():
            raise NoticeError("A notice needs a title and a text.", "empty")
        if len(title) > m.TITLE_LIMIT or len(body) > m.BODY_LIMIT:
            raise NoticeError(f"The title can be {m.TITLE_LIMIT} characters long and the text {m.BODY_LIMIT:,}.",
                              "too_long")
        severity = raw.get("severity") or "info"
        if severity not in SEVERITIES:
            raise NoticeError("Choose a severity.", "bad_severity")
        url, url_label = text("url", 500), text("url_label", 60)
        if url and (not url.startswith("https://") or not m.host_of(url) or len(url) > 500
                    or any(c.isspace() for c in url)):
            raise NoticeError("The link must start with https://", "bad_url")
        if len(url_label) > 60:
            raise NoticeError("The text of the link button can be 60 characters long.", "too_long")
        today = self.today()
        ends = _day(raw.get("ends"), "The last day")
        days = raw.get("days")
        if days not in (None, ""):
            if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= DAYS_MAX:
                raise NoticeError(f"The number of days must be a whole number from 1 to {DAYS_MAX}.", "bad_number")
            ends = (datetime.strptime(today, "%Y-%m-%d") + timedelta(days=days - 1)).strftime("%Y-%m-%d")
        if ends and ends < today:
            raise NoticeError("The last day is already over.", "bad_date")
        aud = self.audiences.clean(raw.get("audience"), allow_all=False)
        row = {"id": security.new_id("tn"), "title": title, "body": body, "severity": severity,
               "popup": 0 if raw.get("popup") is False else 1, "url": url, "url_label": url_label if url else "",
               "ends": ends, "audience": audience_mod.dump(aud), "ended_at": "", "ended_by": "",
               "created": now_iso(), "created_by": by}
        self.store.run("INSERT INTO targeted_notices (%s) VALUES (%s)" % (", ".join(FIELDS), ", ".join("?" * len(FIELDS))),
                       tuple(row[f] for f in FIELDS))
        return self.row(row["id"])

    def take_back(self, notice_id: str, by: str) -> dict:
        with self.store.transaction():
            old = self.row(notice_id)
            if not old:
                raise NoticeError("There is no such notice.", "not_found", 404)
            if self.state(old) == "ended":
                raise NoticeError("This notice is not shown any more.", "ended", 409)
            self.store.run("UPDATE targeted_notices SET ended_at=?, ended_by=? WHERE id=?", (now_iso(), by, notice_id))
        return self.row(notice_id)

    def uses_group(self, group_id: str) -> list:
        today = self.today()
        return ["the notice " + r["title"] for r in self.rows()
                if self.state(r, today) != "ended" and self.audiences.uses(audience_mod.load(r["audience"]), group_id)]

    # ------------------------------------------------------------------ what a computer is sent
    @staticmethod
    def expires(row: dict) -> str | None:
        """The moment (UTC) the last day ends in India."""
        if not row["ends"]:
            return None
        end = datetime.strptime(row["ends"], "%Y-%m-%d") + timedelta(days=1) - timedelta(minutes=TIMEZONE_MINUTES)
        return end.strftime("%Y-%m-%dT%H:%M:%SZ")

    def public(self, row: dict) -> dict:
        out = {"id": row["id"], "title": row["title"], "body": row["body"], "severity": row["severity"],
               "created": row["created"], "popup": bool(row["popup"]),
               "scope": audience_mod.scope(audience_mod.load(row["audience"]))}
        if row["ends"]:
            out["expires"] = self.expires(row)
        if row["url"]:
            out["url"] = row["url"]
            if row["url_label"]:
                out["url_label"] = row["url_label"]
        return out

    def answer(self, who: dict) -> list:
        """The notices that are shown today to the one who asks, the newest first."""
        today = self.today()
        out = []
        for row in self.rows():
            if self.state(row, today) == "active" and self.audiences.includes(audience_mod.load(row["audience"]), who):
                out.append(self.public(row))
        return out[:SENT_MAX]
