"""The console's pages, part five: credits. What costs them (the prices, part of the signed
configuration) and where they went (every use that was charged to a licence). credits.py holds
the rules and the charge itself."""
from __future__ import annotations

from . import credits
from .api import Directory, H, _config_set, label_of, s, snap_of
from .app import App, HttpError, Req, route
from .backend import BackendError


def spend_rows(app: App, d: Directory, rows: list) -> list:
    """Charged uses as the pages show them: with the names of the licence, the device, the
    person and the thing that was used."""
    names = {(i["kind"], i["id"]): i["label"] for i in credits.items(app.backend)}
    out = []
    for row in rows:
        h, machine = row["hash"], row["machine"]
        meta = d.device_meta.get((h, machine)) or {}
        owner = d.user_ref((d.meta.get(h) or {}).get("user_id"))
        out.append({"id": row["id"], "ts": row["ts"], "hash": h, "license_label": label_of(d, h),
                    "machine": machine, "device_name": s(meta.get("name"), 120),
                    "kind": row["kind"], "item": row["item"],
                    "item_label": names.get((row["kind"], row["item"])) or row["item"],
                    "amount": row["amount"], "balance": row["balance"],
                    "edition": row["edition"], "edition_label": app.backend.edition_name(row["edition"], d.editions),
                    "user": owner})
    return out


def _editions(app: App, d: Directory) -> list:
    rows = [{"id": k, "label": app.backend.edition_name(k, d.editions), "rank": v.get("rank")}
            for k, v in d.editions.items()]
    rows.sort(key=lambda r: (r["rank"] if isinstance(r["rank"], int) else 0, r["id"]))
    return rows


@route("GET", "/api/credits", perm="licenses.read")
def credits_get(app: App, req: Req):
    snap = snap_of(app, req)
    d = Directory(app, snap)
    config = snap["config"] if isinstance(snap["config"], dict) else {}
    names = {(i["kind"], i["id"]): i["label"] for i in credits.items(app.backend)}
    summary = app.credits.summary(snap)
    for item in summary["last_month"]["items"]:
        item["label"] = names.get((item["kind"], item["item"])) or item["item"]
    return {
        "items": credits.items(app.backend),
        "prices": credits.table(app.backend, snap, d.editions),
        "effective": {k: credits.effective(app.backend, snap, k) for k in d.editions},
        "editions": _editions(app, d),
        "max": app.backend.mod.hub().PRICE_MAX,
        "signed": {"published": bool(config), "rev": config.get("rev"), "issued": s(config.get("issued"), 40)},
        "signing": app.backend.signing(),
        "summary": summary,
        "recent": spend_rows(app, d, app.store.spends(limit=100)),
    }


@route("PUT", "/api/credits/prices", perm="config.sign", elevated=True, action="config.prices")
def credits_prices(app: App, req: Req):
    """Publish the prices: {"everyone": {...}, "editions": {id: {...}}}. A column that is not
    named stays as it is; a column that is named is replaced as a whole."""
    body = req.body
    snap = app.backend.snapshot(fresh=True)
    editions = app.backend.editions(snap)
    before = credits.table(app.backend, snap, editions)
    try:
        everyone = credits.clean(app.backend, body.get("everyone"), everyone=True) if "everyone" in body else None
        per = {}
        given = body.get("editions") if "editions" in body else {}
        if not isinstance(given, dict):
            raise credits.CreditError("the prices of the editions must be an object")
        for name, raw in given.items():
            if name not in editions:
                raise HttpError(404, "There is no such edition.", "not_found")
            per[name] = credits.clean(app.backend, raw, everyone=False)
    except BackendError as exc:
        raise HttpError(400, str(exc), "bad_price") from None
    empty = {"tools": {}, "features": {}}
    same = (everyone is None or dict(empty, **everyone) == before["everyone"]) and \
        all(dict(empty, **prices) == before["editions"].get(name) for name, prices in per.items())
    if same:
        raise HttpError(400, "Nothing to change.", "empty")
    _config_set(app, credits.config_items(everyone, per))
    after = credits.table(app.backend, app.backend.snapshot(fresh=True))
    app.log(req, "config.prices", "Published the credit prices", target_type="global", target_id="prices",
            target_label="Credit prices", detail={"before": before, "after": after})
    return {"ok": True, "prices": after}


@route("GET", "/api/licenses/" + H + "/spends", perm="licenses.read")
def license_spends(app: App, req: Req, h):
    snap = snap_of(app, req)
    if h not in snap["licenses"] and h not in snap["ledger"]:
        raise HttpError(404, "There is no such licence.", "not_found")
    d = Directory(app, snap)
    rec = snap["licenses"].get(h) if isinstance(snap["licenses"].get(h), dict) else {}
    edition = rec.get("edition") if rec.get("edition") in d.editions else "student"
    return {"spends": spend_rows(app, d, app.store.spends(h, limit=200)),
            "prices": credits.effective(app.backend, snap, edition),
            "items": credits.items(app.backend)}
