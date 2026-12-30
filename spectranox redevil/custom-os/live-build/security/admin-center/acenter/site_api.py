"""The website API: the addresses the product's website's server calls (site.py explains who may
call and how a call is checked). All POST, JSON in and out, signed by the website's key.

    /site/v1/ping            {}                         is the door open, and what is switched on
    /site/v1/catalog         {}                         the editions and the Free Edition offer
    /site/v1/account         {WHO, name?, email?, consent?}
                                                        make or find the signed-in person's account
    /site/v1/licences        {WHO, reveal?}             their licences and devices; reveal: with key text
    /site/v1/free            {WHO, name?, email?}       give them their Free Edition licence
    /site/v1/recovery-code   {WHO, hash, machine}       a one-time code for a forgotten system password
    /site/v1/offers          {device?, prices?, WHO?}   the offer to show per edition (plans screens, price page)
    /site/v1/offer-check     {offer, edition, prices?, device?, order?, WHO?}
                                                        the price to charge when a link named an offer
    /site/v1/plans           {device?, licence?, WHO?}  what each edition is sold as, for the one who asks
    /site/v1/for-device      {device, licence?, WHO?}   everything for one computer: the editions with its
                                                        offer, its notices and its banners
    /site/v1/device-place    {action, key_hash, machine, token, version?, typed_ago?, changing?}
                                                        may this computer use its licence (places.py)
    /site/v1/device-remove   {WHO, hash, machine}       take one of their computers off their licence

WHO is how the person is proven, as the administrator chose (Website, Who proves the person):
"id_token", the person's Firebase ID token taken fresh from their browser, or "person", what the
website itself verified (site.py, Site._vouched). "reveal", "free", "recovery-code" and
"device-remove" need a recent sign-in (Website: how many minutes).

A refusal answers {"error": {"code": ..., "message": ...}} with a 4xx or 5xx status. The message is
written for the person and can be shown as it is; the code is for the website's own logic.
"""
from __future__ import annotations

import base64
import re

from . import api7, places
from .api import Directory
from .app import App, HttpError
from .site import PREFIX, SiteError
from .store import now_iso

CALLS = ("ping", "catalog", "account", "licences", "free", "recovery-code", "picture", "remote-token",
         "offers", "offer-check", "plans", "for-device", "device-place", "device-remove")
_FREE_WHY = {
    "off": "A Free Edition licence is not given out on the website at the moment.",
    "has_one": "You already have your Free Edition licence.",
    "used": "This phone number already had its Free Edition licence.",
    "phone_required": "Verify your phone number first.",
    "not_live": "Licences cannot be issued at the moment.",
}


def _account_view(user: dict, app: App | None = None) -> dict:
    view = {"id": user["id"], "name": user["name"], "email": user["email"],
            "email_verified": bool(user["email_verified"]), "phone": user["phone"],
            "phone_verified": bool(user["phone_verified"]), "created": user["created"]}
    if app is not None:
        view["picture"] = app.store.picture_tag("user", user["id"])     # its version, or None
    return view


def _picture(app: App, key: dict, body: dict, ip: str) -> dict:
    """The person's own profile picture: read it, or with "image" change it (null removes it)."""
    site = app.site
    who = site.person(key, body, ip)
    user, _ = site.account(key, body, ip, who, create=False)
    if "image" in body:
        try:
            if body["image"] is None:
                changed = api7.remove(app, "user", user["id"])
                summary = "Removed their profile picture on the website"
            else:
                api7.save(app, "user", user["id"], body["image"], "website: " + (user["email"] or user["id"]))
                changed, summary = True, "Changed their profile picture on the website"
        except HttpError as exc:
            raise SiteError(exc.message, exc.status, exc.code) from None
        if changed:
            app.audit.record(action="site.account.picture", actor=site._actor(key), ip=ip, target_type="user",
                             target_id=user["id"], target_label=user["email"] or user["name"], summary=summary)
    found = api7.read(app, "user", user["id"])
    picture = None
    if found:
        mime, data, tag = found
        picture = {"type": mime, "tag": tag, "data": base64.b64encode(data).decode("ascii")}
    return {"account": _account_view(user, app), "picture": picture}


def _licence_view(app: App, d: Directory, h: str, reveal: bool) -> dict | None:
    snap = d.snap
    if h not in snap["licenses"] and h not in snap["ledger"]:
        return None
    # Noted when seen, so that a smaller number written straight into the database takes nothing away.
    lic, hold = d.license(h), app.places.settle(snap, h)[0]
    out = {"hash": h, "edition": lic["edition"], "edition_label": lic["edition_label"], "state": lic["state"],
           "state_reason": lic["state_reason"], "issued": lic["created"], "expires": lic["expires"],
           "max_devices": lic["max_devices"], "credits": lic["credits"]["balance"], "key_hint": lic["key_hint"],
           "devices": [{"machine": row["machine"], "name": row["name"], "activated": row["activated"],
                        "last_seen": row["last_checkin"], "version": row["version"], "blocked": row["blocked"],
                        "place": row["machine"] in hold}
                       for row in d.devices_of(h) if row["is_activated"]], **app.places.removals(h)}
    if reveal:
        out["key"] = app.backend.key_of(h)               # None when this server does not hold the key text
    return out


def _licences(app: App, user: dict, reveal: bool) -> list:
    d = Directory(app, app.backend.snapshot())
    out = []
    for h in app.site.owned(user["id"]):
        view = _licence_view(app, d, h, reveal)
        if view:
            out.append(view)
    order = {"active": 0, "suspended": 1, "cancelled": 2, "unpublished": 3, "expired": 4, "revoked": 5}
    return sorted(out, key=lambda v: (order.get(v["state"], 9), v["issued"] or ""))


def _free_view(app: App, user: dict, who: dict | None) -> dict:
    state = app.site.free_state(user, who)
    settings = app.site.settings()
    edition = app.site.free_edition(settings)
    label = (app.backend.editions().get(edition) or {}).get("label") or edition.title()
    return {"available": state["available"], "reason": state["reason"],
            "message": "" if state["available"] else _FREE_WHY.get(state["reason"], ""),
            "edition": edition, "edition_label": label, "credits": settings["free"]["credits"]}


def _buyer(app: App, key: dict, body: dict, ip: str) -> str:
    """The account id of the signed-in person an offers call is about, "" when the call names
    nobody (the public price page, the plans screen of a computer) or the person has no account."""
    if not (body.get("id_token") or isinstance(body.get("person"), dict)):
        return ""
    who = app.site.person(key, body, ip)
    try:
        user, _ = app.site.account(key, body, ip, who, create=False)
    except SiteError as exc:
        if exc.code == "no_account":
            return ""
        raise
    return user["id"]


def _device(body: dict) -> str:
    device = body.get("device")
    return device.strip().lower() if isinstance(device, str) else ""


def _licence(body: dict) -> str:
    """The licence (its hash) the computer says it runs on. "license" is accepted too."""
    value = body.get("licence", body.get("license"))
    return value.strip().lower() if isinstance(value, str) else ""


def _asker(app: App, key: dict, body: dict, ip: str) -> dict:
    """The one a call is about, as the console knows them (audience.py, who())."""
    return app.audiences.who(_device(body), _buyer(app, key, body, ip), _licence(body))


def _offers(app: App, key: dict, body: dict, ip: str) -> dict:
    """The offer to show for each edition to the one who asks: {"offers": {edition id: offer}}.
    "device" is the device id the OS sent with its editions request; "prices" the website's own
    normal prices ({edition id: paise}), so that an offer that is not lower is never shown.
    Without "prices" the console's own price list counts, as it is for the one who asks."""
    who = _asker(app, key, body, ip)
    if isinstance(body.get("prices"), dict):
        prices = app.offers._list_prices(body["prices"])
    else:
        prices = app.plans.prices_for(who)
    return {"offers": app.offers.answer(prices=prices, who=who, exact=True), "prices": prices,
            "today": app.offers.today()}


def _edition_cards(app: App, who: dict) -> list:
    """Every edition that is for sale to the one who asks: what it is sold as, their price, and the
    one offer that holds for them today."""
    plans = app.plans.for_who(who)
    prices = {p["id"]: p["price_paise"] for p in plans if p["price_paise"] is not None}
    offers = app.offers.answer(prices=prices, who=who, exact=True)
    editions = app.backend.editions()
    out = []
    for p in plans:
        ed = editions.get(p["id"]) or {}
        card = {"id": p["id"], "label": p["label"], "rank": p["rank"], "free": p["free"],
                "price_paise": p["price_paise"], "months": p["months"], "lines": p["lines"], "order": p["order"],
                "for_sale": True, "max_devices": ed.get("max_devices"), "max_tier": ed.get("max_tier")}
        if p["id"] in offers:
            card["offer"] = offers[p["id"]]
        out.append(card)
    return out


def _plans(app: App, key: dict, body: dict, ip: str) -> dict:
    """What each edition is sold as. With nobody named it is the list for everybody (a public
    price page); with a device or a signed-in person it is theirs."""
    return {"editions": _edition_cards(app, _asker(app, key, body, ip)), "today": app.offers.today()}


def _for_device(app: App, key: dict, body: dict, ip: str) -> dict:
    """Everything for one computer in one answer, each part already chosen for it and for today:
    the editions with its price and its offer, the notices that are for it alone or for its groups
    (a notice for everyone travels as it always did), and the banners."""
    who = _asker(app, key, body, ip)
    cards = _edition_cards(app, who)
    return {"today": app.offers.today(), "editions": cards, "notices": app.notices.answer(who),
            "banners": app.banners.answer(who, {card["id"] for card in cards})}


def _offer_check(app: App, key: dict, body: dict, ip: str) -> dict:
    """What the buyer pays for an edition when the link carried offer=<id>. The website charges
    "price_paise" of this answer and nothing a page or a link said."""
    user_id = _buyer(app, key, body, ip)
    if isinstance(body.get("prices"), dict):
        prices = body["prices"]
    else:
        # the console's own list, with the price this buyer has of their own (plans.py)
        prices = app.plans.prices_for(app.audiences.who(_device(body), user_id), paying=True)
    out = app.offers.check(body.get("offer"), body.get("edition"), user_id=user_id, device=_device(body),
                           prices=prices)
    order = body.get("order")
    order = order.strip()[:60] if isinstance(order, str) else ""
    if out["valid"] and order:
        # "order": the website's reference of the order it is about to write. A price that is
        # only being shown (a quote) leaves no entry; an order at the offer price does.
        name = app.backend.edition_name(out["edition"])
        app.audit.record(action="site.offer.used", actor=app.site._actor(key), ip=ip, target_type="offer",
                         target_id=out["offer"]["id"], target_label=out["offer"]["label"],
                         summary=f"An order on the website got the offer price for the {name}",
                         detail={"offer": out["offer"]["id"], "edition": out["edition"], "user": user_id,
                                 "order": order, "price_paise": out["price_paise"],
                                 "list_paise": out["list_paise"]})
    return out


def _device_place(app: App, key: dict, body: dict, ip: str) -> dict:
    """May this computer use its licence? Its proof is checked before anything is told, and an unknown
    licence and a wrong proof get the same answer."""
    h, machine, action = (body.get(k) if isinstance(body.get(k), str) else "" for k in ("key_hash", "machine", "action"))
    if not (re.fullmatch(r"[0-9a-f]{32}", h) and re.fullmatch(r"[0-9a-f]{24}", machine) and action in ("take", "check")):
        raise SiteError("The request is not complete.", 400, "bad_request")
    if app.backend.mode() not in ("live", "test"):    # without the database nobody is counted
        raise SiteError("This cannot be answered at the moment.", 503, "not_live")
    snap = app.backend.snapshot()
    if not app.accounts._proof_ok(h, snap["licenses"].get(h) or {}, body.get("token")):
        raise SiteError("This device could not prove its licence.", 403, "proof_failed")
    if app.places.by_device.blocked((h, machine)):
        raise SiteError("Too many requests. Please try again in 5 minutes.", 429, "throttled")
    app.places.by_device.hit((h, machine))
    version = body.get("version") if isinstance(body.get("version"), str) else ""
    version = version if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,39}", version) else ""
    ago, changing = body.get("typed_ago"), body.get("changing")
    if (ago is not None and (type(ago) is not int or not 0 <= ago <= 316224000)) or changing not in (None, True, False):
        raise SiteError("The request is not complete.", 400, "bad_request")
    return app.places.ask(h, machine, action == "take", version, app.site._actor(key), ip, ago, changing is True)


def _device_remove(app: App, key: dict, body: dict, ip: str) -> dict:
    """The person takes one of their computers off their licence; its place is free at once."""
    who = app.site.person(key, body, ip, fresh=True)
    user, _ = app.site.account(key, body, ip, who, create=False)
    h, machine = (body.get(k) if isinstance(body.get(k), str) else "" for k in ("hash", "machine"))
    if h not in app.site.owned(user["id"]):
        raise SiteError("That licence is not in this account.", 404, "not_yours")
    if app.backend.mode() not in ("live", "test"):    # without the database nobody is counted
        raise SiteError("Computers cannot be removed at the moment. Try again later.", 503, "not_live")
    try:
        out = app.places.remove(h, machine, by_team=False)
    except LookupError:
        raise SiteError("This computer is not on your licence any more. Reload the page.", 404, "no_device") from None
    except OverflowError as exc:
        raise SiteError(f"You can remove {places.REMOVALS} computers in {places.REMOVALS_DAYS} days. The next one from {exc}.",
                        409, "removals_used") from None
    hint = _licence_view(app, Directory(app, app.backend.snapshot()), h, False) or {}
    app.audit.record(action="site.device.remove", actor=app.site._actor(key), ip=ip, target_type="device",
                     target_id=f"{h}/{machine}", target_label=out["name"], detail={"license": h, "left": out["removals_left"]},
                     summary=f"{user['email'] or user['name']} removed {out['name']} from their licence on the website "
                             f"({out['removals_left']} more in {places.REMOVALS_DAYS} days)")
    return {"name": out["name"], "key_hint": hint.get("key_hint") or "", "removals_left": out["removals_left"],
            "removals_from": out["removals_from"]}


def _catalog(app: App) -> dict:
    snap = app.backend.snapshot()
    editions = app.backend.editions(snap)
    settings = app.site.settings()
    free = app.site.free_edition(settings)
    config = snap["config"] if isinstance(snap.get("config"), dict) else {}
    endpoints = config.get("endpoints") if isinstance(config.get("endpoints"), dict) else {}
    return {
        "editions": [{"id": k, "label": v.get("label") or k.title(), "rank": v.get("rank") or 0,
                      "max_devices": v.get("max_devices"), "max_tier": v.get("max_tier"),
                      "features": sorted(k for k, on in (v.get("features") or {}).items() if on)}
                     for k, v in sorted(editions.items(), key=lambda kv: (kv[1].get("rank") or 0, kv[0]))],
        "free": {"enabled": settings["free"]["enabled"] and bool(free), "edition": free,
                 "credits": settings["free"]["credits"]},
        "links": {name: value for name, value in endpoints.items() if isinstance(value, str) and name.endswith("_url")},
        "requires": {"phone": settings["require_phone"], "email": settings["require_email"],
                     "fresh_sign_in_minutes": settings["key_window_min"]},
        "recovery": settings["recovery"],
    }


def handle(app: App, name: str, body: dict, key: dict, ip: str) -> dict:
    """One call from the website, already authenticated (key) and parsed (body)."""
    site = app.site
    if name not in CALLS:
        raise SiteError("There is no such call.", 404, "not_found")
    if name == "ping":
        return {"ok": True, "time": now_iso(), "key": key["name"], "mode": app.backend.mode(),
                "can_issue": app.backend.can_write(), "calls": [PREFIX + c for c in CALLS]}
    if name == "catalog":
        return _catalog(app)
    if name == "picture":
        return _picture(app, key, body, ip)
    if name == "offers":
        return _offers(app, key, body, ip)
    if name == "offer-check":
        return _offer_check(app, key, body, ip)
    if name == "plans":
        return _plans(app, key, body, ip)
    if name == "for-device":
        return _for_device(app, key, body, ip)
    if name == "device-place":
        return _device_place(app, key, body, ip)
    if name == "device-remove":
        return _device_remove(app, key, body, ip)
    if name == "account":
        who = site.person(key, body, ip)
        user, what = site.account(key, body, ip, who)
        return {"account": _account_view(user, app), "created": what["happened"] == "created",
                "linked": what["happened"] == "linked", "email_note": what["email_note"],
                "licences": _licences(app, user, False), "free": _free_view(app, user, who)}
    if name == "licences":
        reveal = body.get("reveal") is True
        who = site.person(key, body, ip, fresh=reveal)
        user, _ = site.account(key, body, ip, who, create=False)
        rows = _licences(app, user, reveal)
        if reveal and rows:
            app.audit.record(action="site.keys.read", actor=site._actor(key), ip=ip, target_type="user",
                             target_id=user["id"], target_label=user["email"] or user["name"],
                             summary=f"Showed {len(rows)} licence key{'s' if len(rows) != 1 else ''} to their owner on the website",
                             detail={"hashes": [r["hash"] for r in rows]})
        return {"account": _account_view(user, app), "licences": rows, "free": _free_view(app, user, who)}
    if name == "free":
        who = site.person(key, body, ip, fresh=True)
        user, what = site.account(key, body, ip, who)
        key_hash, issued = site.claim_free(key, user, who, ip)
        d = Directory(app, app.backend.snapshot(fresh=True))
        return {"account": _account_view(user, app), "issued": issued, "licence": _licence_view(app, d, key_hash, True)}
    if name == "remote-token":
        # A short-lived sign-in for the person's conversation page, plus the list of their
        # devices so the page can offer the ones that are online. Needs a recent sign-in.
        who = site.person(key, body, ip, fresh=True)
        user, _ = site.account(key, body, ip, who, create=False)
        uid = app.accounts.uid_for(user)
        if not uid:
            raise SiteError("Your account is not ready for remote control yet.", 403, "no_account")
        out = app.remote.mint_app(uid, app.db_url())
        if out.get("ok"):
            d = Directory(app, app.backend.snapshot())
            devices = []
            for h in app.site.owned(user["id"]):
                view = _licence_view(app, d, h, False)
                for row in (view or {}).get("devices", []):
                    devices.append({"machine": row["machine"], "name": row["name"],
                                    "last_seen": row["last_seen"], "blocked": row["blocked"]})
            out["devices"] = devices
        return out
    # recovery-code
    who = site.person(key, body, ip, fresh=True)
    user, _ = site.account(key, body, ip, who, create=False)
    return site.recovery_code(key, user, body.get("hash"), body.get("machine"), ip)
