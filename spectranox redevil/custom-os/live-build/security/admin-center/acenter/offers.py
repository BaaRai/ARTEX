"""Offers: a lower price for an edition for some days, for everyone, for some groups or for one person.

An edition has a normal price (the price list). An offer names an edition and a lower price,
optionally the first and the last day it holds, and who it is for:

    scope "all"    everyone ("New Year offer": Security Edition for Rs 4,999 until 5 January)
    scope "group"  everybody in at least one of the named or automatic groups (audience.py)
    scope "user"   one computer (its device id), one licence, or one account: at least one of them

What the plans screens of the OS are sent, per edition and at most one (answer()):

    "offer": {"id": "ny2027", "label": "New Year offer", "price_paise": 499900, "ends": "2027-01-05",
              "scope": "all" | "group" | "user"}

Rules this file keeps:
- An offer is only ever sent, and only ever charged, on a day from its first to its last day, while
  it was not ended by hand, and while its price is lower than the normal price of that moment.
- An offer for one person goes to nobody else. Of several offers that hold for somebody, the one
  for that person wins, then one for a group they are in, then the one for everyone; of equals,
  the lowest price. Who is in an audience is answered in one place: audience.py, includes().
- The normal prices are one list (prices(), set_prices()): the Plans page and the Offers page
  both change this one.
- The price somebody pays is worked out here (check()), from this server's own records: the
  price a page or a link carries is never used.
- Days are days in India (TIMEZONE_MINUTES): an offer "until 5 January" holds until midnight
  there at the end of 5 January.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from . import audience as audience_mod
from .audience import Audiences, AudienceError, RuleError
from .backend import MACHINE_RE, Backend
from .store import Store, now_iso

TIMEZONE_MINUTES = 330                 # India: prices are in rupees and the vendor's day ends there
PRICES_KEY = "edition_prices"          # the price list, in the console's own database
PRICE_MAX = 10 ** 9                    # one crore rupees in paise: what the OS still believes
LABEL_MAX = 40
LABEL_PLAIN = "Special offer"
ID_RE = re.compile(r"[a-z0-9-]{1,32}")
USER_RE = audience_mod.USER_RE
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
# What a plans screen shows as it is: plain letters, digits and a few signs. No markup, no address.
_LABEL_RE = re.compile(r"[A-Za-z0-9 .,:;!?'()/+%-]+")
_ADDRESS_RE = re.compile(r"(?i)\bwww\.|://|\b[a-z0-9-]+\.(?:com|in|net|org|io|co|info|biz|xyz)\b")
STATES = ("active", "scheduled", "ended")
FIELDS = ("id", "edition", "label", "price_paise", "starts", "ends", "scope", "device", "license", "user_id",
          "ended_at", "ended_by", "created", "created_by", "updated", "group_ids")
SCOPES = {"all": "all", "group": "groups", "user": "person"}          # an offer's scope: the audience's kind
# Why an offer is not given, in the words the buyer reads. The code is for the website's own logic.
WHY = {
    "unknown": "This offer is not available.",
    "ended": "This offer has ended.",
    "not_started": "This offer has not started yet.",
    "other_edition": "This offer is for another edition.",
    "not_yours": "This offer is for another account.",
    "not_lower": "This offer is not available at the moment.",
    "no_price": "This edition has no price yet.",
}


class OfferError(RuleError):
    def __init__(self, message: str, code: str = "bad_offer", status: int = 400):
        super().__init__(message, code, status)


def _day(value, what: str) -> str:
    """'' or a real day written as 2027-01-05."""
    if value in (None, ""):
        return ""
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        raise OfferError(f"{what} must look like 2027-01-05.", "bad_date")
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        raise OfferError(f"{what} is not a real date.", "bad_date") from None
    return value


def _paise(value, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= PRICE_MAX:
        raise OfferError(f"{what} must be an amount from Rs 0.01 to Rs 1,00,00,000.", "bad_price")
    return value


def rupees(paise: int) -> str:
    """749900 -> "Rs 7,499" (Indian grouping), 749950 -> "Rs 7,499.50"."""
    whole, rest = divmod(int(paise), 100)
    text = str(whole)
    if len(text) > 3:
        head, tail = text[:-3], text[-3:]
        groups = []
        while len(head) > 2:
            groups.insert(0, head[-2:])
            head = head[:-2]
        text = ",".join(([head] if head else []) + groups + [tail])
    return "Rs " + text + (".%02d" % rest if rest else "")


def slug(label: str) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
    return text[:24].strip("-") or "offer"


class Offers:
    def __init__(self, store: Store, backend: Backend, audiences: Audiences | None = None):
        self.store, self.backend = store, backend
        self.audiences = audiences or Audiences(store, backend)
        self.clock = time.time                         # tests move the day with this

    # ------------------------------------------------------------------ days
    def today(self) -> str:
        moment = datetime.fromtimestamp(self.clock(), timezone.utc) + timedelta(minutes=TIMEZONE_MINUTES)
        return moment.strftime("%Y-%m-%d")

    def state(self, row: dict, today: str | None = None) -> str:
        today = today or self.today()
        if row["ended_at"] or (row["ends"] and today > row["ends"]):
            return "ended"
        if row["starts"] and today < row["starts"]:
            return "scheduled"
        return "active"

    # ------------------------------------------------------------------ the price list
    def prices(self) -> dict:
        """{edition id: normal price in paise} of the editions that have one."""
        raw = self.store.json_meta(PRICES_KEY, {})
        raw = raw if isinstance(raw, dict) else {}
        return {k: v for k, v in raw.items()
                if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= PRICE_MAX}

    def set_prices(self, raw) -> tuple:
        """Replace the prices that are named ({edition: paise, or null for "no price"}).
        Returns (before, after)."""
        if not isinstance(raw, dict) or not raw:
            raise OfferError("Give the price of at least one edition.", "bad_price")
        editions = self.backend.editions()
        before = self.prices()
        after = dict(before)
        for edition, value in raw.items():
            if edition not in editions:
                raise OfferError("There is no such edition.", "not_found", 404)
            label = editions[edition].get("label") or edition
            if value is None:
                after.pop(edition, None)
            else:
                after[edition] = _paise(value, f"The price of the {label}")
        if after == before:
            raise OfferError("Nothing to change.", "empty")
        self.store.set_json_meta(PRICES_KEY, after)
        return before, after

    # ------------------------------------------------------------------ reading
    def rows(self) -> list:
        return self.store.all("SELECT * FROM offers ORDER BY created DESC, id")

    def row(self, offer_id: str) -> dict | None:
        if not isinstance(offer_id, str) or not ID_RE.fullmatch(offer_id):
            return None
        return self.store.one("SELECT * FROM offers WHERE id=?", (offer_id,))

    # ------------------------------------------------------------------ checking what was entered
    def _clean(self, raw: dict, old: dict | None) -> dict:
        """The offer as it will be kept. old: the offer that is being changed (its id and edition stay)."""
        if not isinstance(raw, dict):
            raise OfferError("The offer could not be read.")
        today = self.today()
        editions = self.backend.editions()
        out = dict(old) if old else {"device": "", "license": "", "user_id": "", "starts": "", "ends": "",
                                     "scope": "all", "ended_at": "", "ended_by": "", "group_ids": ""}
        if old is None:
            edition = raw.get("edition")
            if not isinstance(edition, str) or edition not in editions:
                raise OfferError("Choose the edition the offer is for.", "bad_edition")
            out["edition"] = edition
        elif "edition" in raw and raw["edition"] != old["edition"]:
            raise OfferError("An offer stays with its edition. End this one and make a new one.", "bad_edition")
        edition_label = editions.get(out["edition"], {}).get("label") or out["edition"]

        if old is None or "label" in raw:
            label = raw.get("label")
            label = " ".join(label.split()) if isinstance(label, str) else ""
            if not label:
                raise OfferError("Give the offer a name, for example New Year offer.", "bad_label")
            if len(label) > LABEL_MAX:
                raise OfferError(f"The name can be at most {LABEL_MAX} characters long.", "bad_label")
            if not _LABEL_RE.fullmatch(label) or _ADDRESS_RE.search(label) or re.search(r"\d{8,}", label):
                raise OfferError("Use plain letters, numbers and simple punctuation in the name, "
                                 "and no web address or phone number.", "bad_label")
            why = audience_mod.os_refuses(label)
            if why:
                raise OfferError(f"This name cannot be shown on the laptop: {why}.", "bad_label")
            out["label"] = label

        if old is None or "price_paise" in raw:
            out["price_paise"] = _paise(raw.get("price_paise"), "The offer price")
        normal = self.prices().get(out["edition"])
        if normal is None:
            raise OfferError(f"The {edition_label} has no normal price yet. Set it first (Normal prices).", "no_price")
        if out["price_paise"] >= normal:
            raise OfferError(f"The offer price must be lower than the normal price ({rupees(normal)}).", "not_lower")

        if "starts" in raw:
            out["starts"] = _day(raw.get("starts"), "The first day")
        if "ends" in raw:
            out["ends"] = _day(raw.get("ends"), "The last day")
        if out["starts"] and out["ends"] and out["ends"] < out["starts"]:
            raise OfferError("The last day is before the first day.", "bad_date")
        if out["ends"] and out["ends"] < today and (old is None or "ends" in raw):
            raise OfferError("The last day is already over. To stop an offer, use End now.", "bad_date")

        if old is None or any(k in raw for k in ("scope", "device", "license", "user_id", "groups")):
            scope = raw.get("scope", out["scope"])
            if scope not in SCOPES:
                raise OfferError("Choose who the offer is for: everyone, some groups, or one person.", "bad_scope")
            wanted = {"kind": SCOPES[scope]}
            if scope == "group":
                wanted["groups"] = raw["groups"] if "groups" in raw else self.groups_of(out)
            elif scope == "user":
                for name in ("device", "license", "user_id"):
                    wanted[name] = raw.get(name) if (name in raw or old is None) else out[name]
            try:
                kept = self.audiences.clean(wanted)
            except AudienceError as exc:
                raise OfferError(str(exc), exc.code, exc.status) from None
            out["scope"] = scope
            out["device"], out["license"], out["user_id"] = (kept.get(k, "") for k in ("device", "license", "user_id"))
            out["group_ids"] = ",".join(kept.get("groups") or [])
        return out

    def _overlap(self, new: dict) -> dict | None:
        """Another offer that is not over, for the same edition and the same people, on a same day."""
        today = self.today()
        for row in self.rows():
            if row["id"] == new["id"] or row["edition"] != new["edition"] or self.state(row, today) == "ended":
                continue
            if (row["scope"], row["device"], row["license"], row["user_id"], row["group_ids"]) != \
                    (new["scope"], new["device"], new["license"], new["user_id"], new["group_ids"]):
                continue
            first = max(row["starts"] or "0000-00-00", new["starts"] or "0000-00-00")
            last = min(row["ends"] or "9999-99-99", new["ends"] or "9999-99-99")
            if first <= last:
                return row
        return None

    def _refuse_overlap(self, new: dict) -> None:
        other = self._overlap(new)
        if other:
            whom = {"all": "everyone", "group": "the same groups"}.get(new["scope"], "the same person")
            raise OfferError(f"There is already an offer for {whom} on this edition in these days "
                             f"({other['label']}). End it first, or choose other days.", "overlap", 409)

    # ------------------------------------------------------------------ changing
    def create(self, raw: dict, by: str) -> dict:
        with self.store.transaction():
            row = self._clean(raw, None)
            wanted = raw.get("id")
            if wanted in (None, ""):
                base = slug(row["label"])
                wanted, n = base, 1
                while self.row(wanted):
                    n += 1
                    wanted = f"{base[:32 - len(str(n)) - 1]}-{n}"
            elif not isinstance(wanted, str) or not ID_RE.fullmatch(wanted):
                raise OfferError("The short name may hold the letters a to z, digits and the minus sign, "
                                 "at most 32 characters.", "bad_id")
            elif self.row(wanted):
                raise OfferError("Another offer already has this short name.", "id_taken", 409)
            now = now_iso()
            row.update(id=wanted, created=now, created_by=by, updated=now)
            self._refuse_overlap(row)
            self.store.run("INSERT INTO offers (%s) VALUES (%s)" % (", ".join(FIELDS), ", ".join("?" * len(FIELDS))),
                           tuple(row[f] for f in FIELDS))
        return self.row(wanted)

    def change(self, offer_id: str, raw: dict) -> tuple:
        """(before, after)."""
        with self.store.transaction():
            old = self.row(offer_id)
            if not old:
                raise OfferError("There is no such offer.", "not_found", 404)
            if self.state(old) == "ended":
                raise OfferError("This offer has ended and cannot be changed. Make a new one.", "ended", 409)
            new = self._clean(raw, old)
            if all(new[f] == old[f] for f in FIELDS):
                raise OfferError("Nothing to change.", "empty")
            self._refuse_overlap(new)
            new["updated"] = now_iso()
            self.store.run("UPDATE offers SET %s WHERE id=?" % ", ".join(f + "=?" for f in FIELDS if f != "id"),
                           tuple(new[f] for f in FIELDS if f != "id") + (offer_id,))
        return old, self.row(offer_id)

    def end(self, offer_id: str, by: str) -> dict:
        with self.store.transaction():
            old = self.row(offer_id)
            if not old:
                raise OfferError("There is no such offer.", "not_found", 404)
            if self.state(old) == "ended":
                raise OfferError("This offer has already ended.", "ended", 409)
            now = now_iso()
            self.store.run("UPDATE offers SET ended_at=?, ended_by=?, updated=? WHERE id=?", (now, by, now, offer_id))
        return self.row(offer_id)

    # ------------------------------------------------------------------ who is asking
    @staticmethod
    def groups_of(row: dict) -> list:
        return [g for g in (row.get("group_ids") or "").split(",") if g]

    def audience_of(self, row: dict) -> dict:
        """Who an offer is for, as audience.py understands it."""
        if row["scope"] == "group":
            return {"kind": "groups", "groups": self.groups_of(row)}
        if row["scope"] == "user":
            return {"kind": "person", "device": row["device"], "license": row["license"], "user_id": row["user_id"]}
        return dict(audience_mod.ALL)

    def who(self, device: str = "", user_id: str = "", licence: str = "") -> dict:
        """What this server knows about the one who asks (audience.py, who())."""
        return self.audiences.who(device, user_id, licence)

    def _for(self, row: dict, who: dict, paying: bool) -> bool:
        """Is this offer for the one who asks? paying: the answer decides a price, so a device id
        that only came with the request counts only while that computer has no other owner."""
        return self.audiences.includes(self.audience_of(row), who, paying)

    def uses_group(self, group_id: str) -> list:
        """The offers that are not over and are for this group."""
        today = self.today()
        return ["the offer " + r["label"] for r in self.rows()
                if r["scope"] == "group" and group_id in self.groups_of(r) and self.state(r, today) != "ended"]

    def _usable(self, row: dict, normal, today: str) -> str:
        """"" when the offer holds today for this normal price, else why not (a key of WHY)."""
        state = self.state(row, today)
        if state == "ended":
            return "ended"
        if state == "scheduled":
            return "not_started"
        if not isinstance(normal, int) or isinstance(normal, bool) or normal < 1:
            return "no_price"
        if row["price_paise"] >= normal:
            return "not_lower"
        return ""

    @staticmethod
    def public(row: dict) -> dict:
        """One offer as the plans screens get it. A name from before the rule of os_refuses() that
        the OS would not show (and the offer with it) goes out as plain "Special offer"."""
        label = LABEL_PLAIN if audience_mod.os_refuses(row["label"]) else row["label"]
        out = {"id": row["id"], "label": label, "price_paise": row["price_paise"], "scope": row["scope"]}
        if row["ends"]:
            out["ends"] = row["ends"]
        return out

    def _list_prices(self, given) -> dict:
        """The normal prices in force: this server's own list, and over it what the caller (the
        website's server, which keeps the price list people see) says they are right now."""
        prices = self.prices()
        for edition, value in (given.items() if isinstance(given, dict) else []):
            if isinstance(edition, str) and isinstance(value, int) and not isinstance(value, bool) \
                    and 1 <= value <= PRICE_MAX:
                prices[edition] = value
        return prices

    # ------------------------------------------------------------------ what the plans screens get
    def answer(self, device: str = "", user_id: str = "", prices=None, *, who: dict | None = None,
               exact: bool = False) -> dict:
        """{edition id: offer}: for each edition the one offer that holds today for the one who
        asks. An offer for that person wins, then one for a group they are in, then the one for
        everyone; of several, the lowest price. exact: prices is the whole price list as it is
        for the one who asks (plans.py), not something laid over this server's own list."""
        today = self.today()
        normal = dict(prices) if exact else self._list_prices(prices)
        who = who or self.who(device, user_id)
        best = {}
        for row in self.rows():
            if self._usable(row, normal.get(row["edition"]), today) or not self._for(row, who, False):
                continue
            rank = (audience_mod.rank(self.audience_of(row)), row["price_paise"], row["created"], row["id"])
            if row["edition"] not in best or rank < best[row["edition"]][0]:
                best[row["edition"]] = (rank, row)
        return {edition: self.public(row) for edition, (_, row) in best.items()}

    # ------------------------------------------------------------------ what somebody pays
    def check(self, offer_id, edition, *, user_id: str = "", device: str = "", prices=None) -> dict:
        """The price to charge for this edition when the buyer's link named this offer. Decided
        from this server's records at this moment; `valid` False means: charge the normal price."""
        normal = self._list_prices(prices).get(edition) if isinstance(edition, str) else None
        out = {"valid": False, "edition": edition if isinstance(edition, str) else "", "list_paise": normal,
               "price_paise": normal, "offer": None, "reason": "", "message": ""}

        def no(reason: str) -> dict:
            out["reason"], out["message"] = reason, WHY[reason]
            return out

        row = self.row(offer_id)
        if not row:
            return no("unknown")
        if row["edition"] != edition:
            return no("other_edition")
        who = self.who(device, user_id)
        if not self._for(row, who, True):
            # Somebody else's offer is not described: it "is not available", like one that does not exist.
            return no("not_yours" if user_id else "unknown")
        why = self._usable(row, normal, self.today())
        if why:
            return no(why)
        out.update(valid=True, price_paise=row["price_paise"], offer=self.public(row))
        return out

    # ------------------------------------------------------------------ for a website that keeps its own list
    def export(self) -> dict:
        """Everything a website needs to give the same answers by itself: the price list and every
        offer that is not over, each with the device ids and licences it is for at this moment (a
        group changes: the file has to be taken again when its members do). No names, no
        e-mail addresses, no phone numbers."""
        today = self.today()
        offers = []
        for row in sorted(self.rows(), key=lambda r: (r["created"], r["id"])):
            if self.state(row, today) == "ended":
                continue
            item = dict(self.public(row), edition=row["edition"], starts=row["starts"] or None,
                        ends=row["ends"] or None)
            if row["scope"] != "all":
                item.update(self.audiences.expand(self.audience_of(row)))
            offers.append(item)
        return {"format": 1, "made": now_iso(), "today": today, "timezone_minutes": TIMEZONE_MINUTES,
                "prices": self.prices(), "offers": offers}
