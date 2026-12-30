"""Banners: a short strip the OS shows to draw attention to something, for some days, for an
audience (everyone, some groups, one person: audience.py).

A banner has a title (at most 60 characters), a text (at most 140), a style ("info", "offer" or
"warning"), the places it shows in (the plans screen, the licence screen, the desktop), optionally
a first and a last day, and optionally one button. The button never carries an address: it names
one of a fixed list of things the OS can open by itself (TARGETS):

    "plans"            the plans screen
    "edition:<id>"     the purchase of that edition
    "notices"          the notices

What a computer is sent, per banner (public()):

    {"id": "b-1a2b3c4d5e6f", "title": "New Year offer", "text": "Security Edition for Rs 4,999 until 5 January.",
     "style": "offer", "places": ["plans", "desktop"], "ends": "2027-01-05", "scope": "all" | "group" | "user",
     "button": {"label": "See the plans", "target": "plans" | "edition" | "notices", "edition": "security"}}

"ends" is left out when there is no last day, "button" when there is none, "edition" unless the
target is "edition". A banner is running, coming up or ended, like an offer; it can be changed
while it is not over, ended early, and is never deleted. Days are days in India (offers.py).
"""
from __future__ import annotations

from . import audience as audience_mod, security
from .audience import Audiences, RuleError, plain
from .offers import _day
from .store import Store, now_iso

TITLE_MAX, TEXT_MAX, BUTTON_MAX = 60, 140, 24
STYLES = ("info", "offer", "warning")
PLACES = ("plans", "licence", "desktop")
TARGETS = ("plans", "edition", "notices")              # what a button may open; never an address
SENT_MAX = 6                                           # banners in one answer
FIELDS = ("id", "title", "text", "button_label", "target", "style", "places", "starts", "ends", "audience",
          "ended_at", "ended_by", "created", "created_by", "updated")


class BannerError(RuleError):
    pass


class Banners:
    def __init__(self, store: Store, audiences: Audiences, offers):
        self.store, self.audiences, self.offers = store, audiences, offers
        self.backend = audiences.backend

    def today(self) -> str:
        return self.offers.today()

    def state(self, row: dict, today: str | None = None) -> str:
        return self.offers.state(row, today)

    def rows(self) -> list:
        return self.store.all("SELECT * FROM banners ORDER BY rowid DESC")

    def row(self, banner_id) -> dict | None:
        if not isinstance(banner_id, str):
            return None
        return self.store.one("SELECT * FROM banners WHERE id=?", (banner_id,))

    # ------------------------------------------------------------------ checking what was entered
    def _target(self, value) -> str:
        """"" (no button), "plans", "notices" or "edition:<id>" of an edition that exists."""
        if value in (None, ""):
            return ""
        if value in ("plans", "notices"):
            return value
        if isinstance(value, str) and value.startswith("edition:") and value[8:] in self.backend.editions():
            return value
        raise BannerError("Choose what the button opens from the list. A banner cannot open a web address.",
                          "bad_opens")

    def _clean(self, raw, old: dict | None) -> dict:
        if not isinstance(raw, dict):
            raise BannerError("The banner could not be read.")
        today = self.today()
        out = dict(old) if old else {"button_label": "", "target": "", "style": "info", "places": "", "starts": "",
                                     "ends": "", "audience": audience_mod.dump(audience_mod.ALL), "ended_at": "",
                                     "ended_by": ""}
        if old is None or "title" in raw:
            out["title"] = plain(raw.get("title"), "The title", TITLE_MAX, code="bad_title")
        if old is None or "text" in raw:
            out["text"] = plain(raw.get("text"), "The text", TEXT_MAX, code="bad_text")
        if "style" in raw or old is None:
            style = raw.get("style", "info")
            if style not in STYLES:
                raise BannerError("Choose a look: information, offer or warning.", "bad_style")
            out["style"] = style
        if old is None or "places" in raw:
            places = raw.get("places")
            if not isinstance(places, list) or not places or any(p not in PLACES for p in places):
                raise BannerError("Choose where the banner shows: the plans screen, the licence screen, "
                                  "the desktop.", "bad_places")
            out["places"] = ",".join(p for p in PLACES if p in places)
        if "target" in raw or "button_label" in raw or old is None:
            target = self._target(raw.get("target", out["target"]))
            label = plain(raw.get("button_label", out["button_label"]), "The text of the button", BUTTON_MAX,
                          required=False, code="bad_button")
            if target and not label:
                raise BannerError("Give the button a text, for example See the plans.", "bad_button")
            if label and not target:
                raise BannerError("Choose what the button opens.", "bad_opens")
            out["target"], out["button_label"] = target, label
        if "starts" in raw:
            out["starts"] = _day(raw.get("starts"), "The first day")
        if "ends" in raw:
            out["ends"] = _day(raw.get("ends"), "The last day")
        if out["starts"] and out["ends"] and out["ends"] < out["starts"]:
            raise BannerError("The last day is before the first day.", "bad_date")
        if out["ends"] and out["ends"] < today and (old is None or "ends" in raw):
            raise BannerError("The last day is already over. To stop a banner, use End now.", "bad_date")
        if "audience" in raw or old is None:
            out["audience"] = audience_mod.dump(self.audiences.clean(raw.get("audience")))
        return out

    # ------------------------------------------------------------------ changing
    def create(self, raw, by: str) -> dict:
        with self.store.transaction():
            row = self._clean(raw, None)
            now = now_iso()
            row.update(id=security.new_id("b"), created=now, created_by=by, updated=now)
            self.store.run("INSERT INTO banners (%s) VALUES (%s)" % (", ".join(FIELDS), ", ".join("?" * len(FIELDS))),
                           tuple(row[f] for f in FIELDS))
        return self.row(row["id"])

    def _open(self, banner_id: str) -> dict:
        old = self.row(banner_id)
        if not old:
            raise BannerError("There is no such banner.", "not_found", 404)
        if self.state(old) == "ended":
            raise BannerError("This banner has ended and cannot be changed. Make a new one.", "ended", 409)
        return old

    def change(self, banner_id: str, raw) -> tuple:
        """(before, after)."""
        with self.store.transaction():
            old = self._open(banner_id)
            new = self._clean(raw, old)
            if all(new[f] == old[f] for f in FIELDS):
                raise BannerError("Nothing to change.", "empty")
            new["updated"] = now_iso()
            self.store.run("UPDATE banners SET %s WHERE id=?" % ", ".join(f + "=?" for f in FIELDS if f != "id"),
                           tuple(new[f] for f in FIELDS if f != "id") + (banner_id,))
        return old, self.row(banner_id)

    def end(self, banner_id: str, by: str) -> dict:
        with self.store.transaction():
            self._open(banner_id)
            now = now_iso()
            self.store.run("UPDATE banners SET ended_at=?, ended_by=?, updated=? WHERE id=?", (now, by, now, banner_id))
        return self.row(banner_id)

    def uses_group(self, group_id: str) -> list:
        today = self.today()
        return ["the banner " + r["title"] for r in self.rows()
                if self.state(r, today) != "ended" and self.audiences.uses(audience_mod.load(r["audience"]), group_id)]

    # ------------------------------------------------------------------ what a computer is sent
    @staticmethod
    def public(row: dict) -> dict:
        aud = audience_mod.load(row["audience"])
        out = {"id": row["id"], "title": row["title"], "text": row["text"], "style": row["style"],
               "places": [p for p in row["places"].split(",") if p in PLACES], "scope": audience_mod.scope(aud)}
        if row["ends"]:
            out["ends"] = row["ends"]
        if row["target"] and row["button_label"]:
            kind, _, edition = row["target"].partition(":")
            if kind in TARGETS:
                out["button"] = {"label": row["button_label"], "target": kind}
                if kind == "edition":
                    out["button"]["edition"] = edition
        return out

    def answer(self, who: dict, for_sale=None) -> list:
        """The banners that run today for the one who asks: their own first, then their groups',
        then the ones for everyone; the newest first. At most SENT_MAX. for_sale: the editions
        that are shown to the one who asks (a button cannot open the purchase of another one)."""
        today = self.today()
        editions = self.backend.editions() if for_sale is None else for_sale
        found = []
        for row in self.rows():
            if self.state(row, today) != "active":
                continue
            aud = audience_mod.load(row["audience"])
            if not self.audiences.includes(aud, who):
                continue
            item = self.public(row)
            if item.get("button", {}).get("target") == "edition" and item["button"]["edition"] not in editions:
                item.pop("button")                    # not sold to them: the banner stays, without a button
            found.append((audience_mod.rank(aud), item))
        found.sort(key=lambda pair: pair[0])           # rows() is newest first, and the sort keeps that order
        return [item for _, item in found[:SENT_MAX]]
