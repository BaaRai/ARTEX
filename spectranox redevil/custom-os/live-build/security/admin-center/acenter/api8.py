"""The console's pages, part eight: offers. A lower price for an edition for some days, for
everyone, for some groups or for one person, and the normal prices they are measured against. offers.py holds the
rules, what the plans screens are sent, and the price somebody pays.

Changing a price here needs what changing a credit price needs: the permission "config.sign" and
a fresh confirmation of the password. Every change is written to the audit log."""
from __future__ import annotations

import json

from . import audience as audience_mod, security
from .api import Directory, label_of, snap_of
from .app import App, HttpError, Reply, Req, route
from .audience import RuleError
from .offers import rupees

OFFER = "([a-z0-9-]{1,32})"


def _guard(fn, *args):
    try:
        return fn(*args)
    except RuleError as exc:
        raise HttpError(exc.status, str(exc), exc.code) from None


def _edition_rows(app: App, d: Directory) -> list:
    prices = app.offers.prices()
    free = app.site.free_edition()
    rows = [{"id": k, "label": app.backend.edition_name(k, d.editions), "rank": v.get("rank"),
             "free": k == free or (isinstance(v.get("rank"), int) and v.get("rank") <= 1),
             "price_paise": prices.get(k)} for k, v in d.editions.items()]
    rows.sort(key=lambda r: (r["rank"] if isinstance(r["rank"], int) else 0, r["id"]))
    return rows


def _whom(app: App, d: Directory, row: dict) -> dict:
    """Who an offer for one person is for, with the names the console knows."""
    if row["scope"] == "all":
        return {"text": "Everyone"}
    if row["scope"] == "group":
        ids = app.offers.groups_of(row)
        return {"text": "Groups", "groups": [
            {"id": g, "name": app.audiences.group_name(g, d.editions),
             "automatic": not audience_mod.GROUP_RE.fullmatch(g)} for g in ids]}
    out = {"text": "One person"}
    if row["user_id"]:
        out["user"] = d.user_ref(row["user_id"]) or {"id": row["user_id"], "name": "A removed account", "email": ""}
    if row["license"]:
        known = row["license"] in d.snap["licenses"] or row["license"] in d.snap["ledger"]
        out["license"] = {"hash": row["license"], "label": label_of(d, row["license"]), "known": known}
    if row["device"]:
        name, key_hash = "", ""
        for (h, machine), meta in d.device_meta.items():
            if machine == row["device"]:
                name, key_hash = meta.get("name") or "", h
        acts = d.snap.get("activations") or {}
        for h, machines in acts.items():
            if isinstance(machines, dict) and row["device"] in machines:
                key_hash = h
        out["device"] = {"machine": row["device"], "name": name, "hash": key_hash}
    return out


def offer_row(app: App, d: Directory, row: dict, today: str, prices: dict) -> dict:
    state = app.offers.state(row, today)
    normal = prices.get(row["edition"])
    shown = state == "active" and isinstance(normal, int) and row["price_paise"] < normal
    return {"id": row["id"], "edition": row["edition"],
            "edition_label": app.backend.edition_name(row["edition"], d.editions),
            "label": row["label"], "price_paise": row["price_paise"], "normal_paise": normal,
            "starts": row["starts"] or None, "ends": row["ends"] or None, "scope": row["scope"],
            "device": row["device"], "license": row["license"], "user_id": row["user_id"],
            "groups": app.offers.groups_of(row), "whom": _whom(app, d, row), "state": state,
            # an offer that would be shown today but is held back: its price is not below the normal one
            "held": state == "active" and not shown,
            "ended_at": row["ended_at"] or None, "ended_by": row["ended_by"], "created": row["created"],
            "created_by": row["created_by"], "updated": row["updated"]}


def _page(app: App, d: Directory) -> dict:
    today = app.offers.today()
    prices = app.offers.prices()
    rows = [offer_row(app, d, row, today, prices) for row in app.offers.rows()]
    order = {"active": 0, "scheduled": 1, "ended": 2}
    rows.sort(key=lambda r: order[r["state"]])          # inside a state: newest first, as read
    return {"offers": rows, "editions": _edition_rows(app, d), "today": today,
            "counts": {s: sum(1 for r in rows if r["state"] == s) for s in order}}


def _choices(app: App, d: Directory) -> dict:
    """The groups, the licences and the people an offer can be given to (the form's lists)."""
    from .api9 import audience_choices
    return audience_choices(app, d)


@route("GET", "/api/offers", perm="licenses.read")
def offers_get(app: App, req: Req):
    d = Directory(app, snap_of(app, req))
    out = _page(app, d)
    if security.role_allows(req.admin["role"], "config.sign"):
        out["choices"] = _choices(app, d)
    return out


@route("GET", "/api/offers/export", perm="licenses.read")
def offers_export(app: App, req: Req):
    """The price list and the offers as one file, for a website that keeps its own price list
    (OFFERS-SERVER-NOTE.md says what the website does with it)."""
    text = json.dumps(app.offers.export(), indent=1, sort_keys=True)
    return Reply(raw=text.encode("utf-8"), content_type="application/json; charset=utf-8",
                 headers=[("Content-Disposition", 'attachment; filename="spectranox-offers.json"')])


@route("PUT", "/api/offers/prices", perm="config.sign", elevated=True, action="offers.prices")
def offers_prices(app: App, req: Req):
    """The normal prices: {"prices": {edition id: paise, or null for "no price"}}."""
    before, after = _guard(app.offers.set_prices, req.body.get("prices"))
    d = Directory(app, snap_of(app, req))
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    words = ", ".join(f"{app.backend.edition_name(k, d.editions)} "
                      f"{rupees(after[k]) if k in after else 'no price'}" for k in changed)
    app.log(req, "offers.prices", "Changed the normal prices: " + words, target_type="global",
            target_id="edition-prices", target_label="Normal prices", detail={"before": before, "after": after})
    return _page(app, d)


def _kept(row: dict) -> dict:
    """An offer as the audit log keeps it."""
    return {k: row[k] for k in ("id", "edition", "label", "price_paise", "starts", "ends", "scope", "device",
                                "license", "user_id", "group_ids", "ended_at")}


def _summary(app: App, d: Directory, row: dict) -> str:
    whom = app.audiences.words(app.offers.audience_of(row), d.editions)
    until = f" until {row['ends']}" if row["ends"] else ""
    return (f"{row['label']}: {app.backend.edition_name(row['edition'], d.editions)} for "
            f"{rupees(row['price_paise'])}{until}, for {whom}")


@route("POST", "/api/offers", perm="config.sign", elevated=True, action="offers.create")
def offers_create(app: App, req: Req):
    row = _guard(app.offers.create, req.body, req.admin["email"])
    d = Directory(app, snap_of(app, req))
    app.log(req, "offers.create", "Made the offer " + _summary(app, d, row), target_type="offer",
            target_id=row["id"], target_label=row["label"],
            detail={"offer": _kept(row), "normal_paise": app.offers.prices().get(row["edition"])})
    return dict(_page(app, d), offer=row["id"])


@route("PATCH", "/api/offers/" + OFFER, perm="config.sign", elevated=True, action="offers.change")
def offers_change(app: App, req: Req, offer_id):
    before, after = _guard(app.offers.change, offer_id, req.body)
    d = Directory(app, snap_of(app, req))
    changed = sorted(k for k in _kept(after) if before[k] != after[k])
    app.log(req, "offers.change", "Changed the offer " + _summary(app, d, after), target_type="offer",
            target_id=after["id"], target_label=after["label"],
            detail={"changed": changed, "before": _kept(before), "after": _kept(after)})
    return dict(_page(app, d), offer=after["id"])


@route("POST", "/api/offers/" + OFFER + "/end", perm="config.sign", elevated=True, action="offers.end")
def offers_end(app: App, req: Req, offer_id):
    row = _guard(app.offers.end, offer_id, req.admin["email"])
    d = Directory(app, snap_of(app, req))
    app.log(req, "offers.end", "Ended the offer " + _summary(app, d, row) + " before its last day",
            target_type="offer", target_id=row["id"], target_label=row["label"], detail={"offer": _kept(row)})
    return dict(_page(app, d), offer=row["id"])
