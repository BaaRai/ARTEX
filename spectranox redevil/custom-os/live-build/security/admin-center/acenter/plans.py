"""Plans: what each edition is sold as, and what some people get instead.

For every edition the console keeps:

    label         its name ("Security Edition"): the edition's own name in the signed configuration,
                  so there is one name, not two (the Plans page changes it there)
    price_paise   its normal price, or none. This is the one price list of the console: the same
                  one the Offers page shows as "Normal prices" and measures every offer against
                  (offers.py, prices() and set_prices()). There is no second copy.
    months        what one payment covers: 0 for "no end", else 1 to 120 months
    lines         up to 8 short lines shown on the edition's card ("3 computers", ...)
    for_sale      whether it is shown and sold at all
    order         where its card stands (lowest first)

An override gives some groups or one person (audience.py) another price for an edition, or hides
an edition from them, or shows them one that is not for sale to everybody. Of several overrides
that hold for somebody the most specific one wins (their own, then a group's); of equals the
lowest price, and "shown" before "hidden".

for_who() is what one computer or one buyer is shown: every edition that is for sale to them,
with their price. The website asks for it (site_api.py: "plans", "for-device") instead of keeping
prices of its own.
"""
from __future__ import annotations

from . import audience as audience_mod, security
from .audience import Audiences, RuleError, os_refuses, plain
from .offers import PRICE_MAX, Offers, _paise
from .store import Store, now_iso

PLANS_KEY = "edition_plans"
LINES_MAX, LINE_MAX, MONTHS_MAX, NOTE_MAX = 8, 80, 120, 120
FIELDS = ("id", "edition", "audience", "price_paise", "for_sale", "note", "created", "created_by", "updated")


class PlanError(RuleError):
    pass


def _whole(value, what: str, low: int, high: int, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise PlanError(f"{what} must be a whole number from {low} to {high}.", code)
    return value


class Plans:
    def __init__(self, store: Store, audiences: Audiences, offers: Offers, free_edition=None):
        self.store, self.audiences, self.offers = store, audiences, offers
        self.backend = audiences.backend
        self.free_edition = free_edition or (lambda: "")       # the edition people get for free (site.py)

    # ------------------------------------------------------------------ what every edition is sold as
    def _kept(self) -> dict:
        raw = self.store.json_meta(PLANS_KEY, {})
        return raw if isinstance(raw, dict) else {}

    def base(self, editions: dict | None = None) -> list:
        """Every edition as it is sold to everybody, in the order of the cards."""
        editions = editions if editions is not None else self.backend.editions()
        kept, prices, free = self._kept(), self.offers.prices(), self.free_edition()
        out = []
        for k, v in editions.items():
            mine = kept.get(k) if isinstance(kept.get(k), dict) else {}
            rank = v.get("rank") if isinstance(v.get("rank"), int) else 0
            lines = [t for t in (mine.get("lines") or []) if isinstance(t, str)][:LINES_MAX]
            out.append({"id": k, "label": self.backend.edition_name(k, editions), "rank": rank,
                        "free": k == free or rank <= 1, "price_paise": prices.get(k),
                        "months": mine.get("months") if isinstance(mine.get("months"), int) else 0,
                        "lines": lines, "for_sale": mine.get("for_sale") is not False,
                        "order": mine.get("order") if isinstance(mine.get("order"), int) else rank})
        out.sort(key=lambda p: (p["order"], p["rank"], p["id"]))
        return out

    def plan(self, edition: str) -> dict | None:
        return next((p for p in self.base() if p["id"] == edition), None)

    def set(self, edition: str, raw) -> tuple:
        """Change what one edition is sold as: any of price_paise (null: no price), months, lines,
        for_sale, order. Returns (before, after)."""
        if not isinstance(raw, dict):
            raise PlanError("The plan could not be read.")
        with self.store.transaction():
            before = self.plan(edition)
            if before is None:
                raise PlanError("There is no such edition.", "not_found", 404)
            kept = self._kept()
            mine = dict(kept.get(edition) if isinstance(kept.get(edition), dict) else {})
            if "months" in raw:
                mine["months"] = _whole(raw["months"], "The number of months", 0, MONTHS_MAX, "bad_months")
            if "order" in raw:
                mine["order"] = _whole(raw["order"], "The place of the card", 0, 99, "bad_order")
            if "for_sale" in raw:
                if not isinstance(raw["for_sale"], bool):
                    raise PlanError("For sale is yes or no.", "bad_value")
                mine["for_sale"] = raw["for_sale"]
            if "lines" in raw:
                lines = raw["lines"]
                if not isinstance(lines, list) or len(lines) > LINES_MAX:
                    raise PlanError(f"A card has at most {LINES_MAX} lines.", "bad_lines")
                mine["lines"] = [plain(t, "A line of the card", LINE_MAX, code="bad_lines") for t in lines]
                for t in mine["lines"]:
                    why = os_refuses(t)
                    if why:
                        raise PlanError(f"The line \u201c{t}\u201d cannot be shown on the laptop: {why}.", "bad_lines")
            if "price_paise" in raw and raw["price_paise"] != before["price_paise"]:
                if raw["price_paise"] is not None and before["free"]:
                    raise PlanError(f"The {before['label']} is given for free: it has no price.", "bad_price")
                if raw["price_paise"] is None:
                    used = [r for r in self.overrides() if r["edition"] == edition and r["price_paise"] is not None]
                    if used:
                        raise PlanError("Some people have a price of their own for this edition. Remove those first.",
                                        "in_use", 409)
                self.offers.set_prices({edition: raw["price_paise"]})          # the one price list
            kept[edition] = mine
            self.store.set_json_meta(PLANS_KEY, kept)
            after = self.plan(edition)
            if after == before:
                raise PlanError("Nothing to change.", "empty")
        return before, after

    # ------------------------------------------------------------------ overrides
    def overrides(self) -> list:
        return self.store.all("SELECT * FROM plan_overrides ORDER BY rowid DESC")

    def override(self, override_id) -> dict | None:
        if not isinstance(override_id, str):
            return None
        return self.store.one("SELECT * FROM plan_overrides WHERE id=?", (override_id,))

    def _clean(self, raw, old: dict | None) -> dict:
        if not isinstance(raw, dict):
            raise PlanError("It could not be read.")
        out = dict(old) if old else {"price_paise": None, "for_sale": None, "note": ""}
        if old is None:
            plan = self.plan(raw.get("edition")) if isinstance(raw.get("edition"), str) else None
            if plan is None:
                raise PlanError("Choose the edition.", "bad_edition")
            out["edition"] = plan["id"]
        else:
            if "edition" in raw and raw["edition"] != old["edition"]:
                raise PlanError("It stays with its edition. Remove this one and make a new one.", "bad_edition")
            plan = self.plan(old["edition"])
            if plan is None:
                raise PlanError("There is no such edition any more.", "bad_edition")
        if old is None or "audience" in raw:
            out["audience"] = audience_mod.dump(self.audiences.clean(raw.get("audience"), allow_all=False))
        if "price_paise" in raw:
            if raw["price_paise"] is None:
                out["price_paise"] = None
            elif plan["price_paise"] is None:
                raise PlanError(f"The {plan['label']} has no normal price yet. Set it first.", "no_price")
            else:
                out["price_paise"] = _paise(raw["price_paise"], "The price")
        if "for_sale" in raw:
            if raw["for_sale"] is not None and not isinstance(raw["for_sale"], bool):
                raise PlanError("Shown is yes, no, or as for everybody.", "bad_value")
            out["for_sale"] = None if raw["for_sale"] is None else int(raw["for_sale"])
        if "note" in raw:
            out["note"] = plain(raw.get("note"), "The note", NOTE_MAX, required=False, code="bad_note")
        if out["price_paise"] is None and out["for_sale"] is None:
            raise PlanError("Give another price, or say whether the edition is shown, or both.", "empty")
        for row in self.overrides():
            if row["id"] != out.get("id") and row["edition"] == out["edition"] and row["audience"] == out["audience"]:
                raise PlanError("These people already have something of their own for this edition. Change that one.",
                                "overlap", 409)
        return out

    def create_override(self, raw, by: str) -> dict:
        with self.store.transaction():
            row = self._clean(raw, None)
            now = now_iso()
            row.update(id=security.new_id("po"), created=now, created_by=by, updated=now)
            self.store.run("INSERT INTO plan_overrides (%s) VALUES (%s)" % (", ".join(FIELDS), ", ".join("?" * len(FIELDS))),
                           tuple(row[f] for f in FIELDS))
        return self.override(row["id"])

    def change_override(self, override_id: str, raw) -> tuple:
        with self.store.transaction():
            old = self.override(override_id)
            if not old:
                raise PlanError("There is no such entry.", "not_found", 404)
            new = self._clean(raw, old)
            if all(new[f] == old[f] for f in FIELDS):
                raise PlanError("Nothing to change.", "empty")
            new["updated"] = now_iso()
            self.store.run("UPDATE plan_overrides SET %s WHERE id=?" % ", ".join(f + "=?" for f in FIELDS if f != "id"),
                           tuple(new[f] for f in FIELDS if f != "id") + (override_id,))
        return old, self.override(override_id)

    def delete_override(self, override_id: str) -> dict:
        with self.store.transaction():
            old = self.override(override_id)
            if not old:
                raise PlanError("There is no such entry.", "not_found", 404)
            self.store.run("DELETE FROM plan_overrides WHERE id=?", (override_id,))
        return old

    def uses_group(self, group_id: str) -> list:
        editions = self.backend.editions()
        return ["a price or a hidden plan of the " + self.backend.edition_name(r["edition"], editions)
                for r in self.overrides() if self.audiences.uses(audience_mod.load(r["audience"]), group_id)]

    # ------------------------------------------------------------------ what one computer or buyer is shown
    def for_who(self, who: dict, paying: bool = False) -> list:
        """The editions that are for sale to the one who asks, each with their price."""
        found: dict = {}
        for row in self.overrides():
            aud = audience_mod.load(row["audience"])
            if self.audiences.includes(aud, who, paying):
                found.setdefault(row["edition"], []).append((audience_mod.rank(aud), row))
        out = []
        for plan in self.base():
            mine = found.get(plan["id"], [])
            priced = [(rank, r["price_paise"]) for rank, r in mine
                      if isinstance(r["price_paise"], int) and 1 <= r["price_paise"] <= PRICE_MAX]
            if priced and plan["price_paise"] is not None:
                plan["price_paise"] = min(priced)[1]
            shown = [(rank, 0 if r["for_sale"] else 1) for rank, r in mine if r["for_sale"] is not None]
            if shown:
                plan["for_sale"] = min(shown)[1] == 0
            if plan["for_sale"]:
                out.append(plan)
        return out

    def prices_for(self, who: dict, paying: bool = False) -> dict:
        """{edition: paise}: the normal price of each edition for the one who asks."""
        return {p["id"]: p["price_paise"] for p in self.for_who(who, paying) if p["price_paise"] is not None}
