"""The console's pages, part nine: audiences (the groups something can be for), banners and plans.

Who may: every role that sees licences may look (the permission the Offers and Notices pages
need); making or changing anything needs what an offer needs, the permission "config.sign" and a
fresh confirmation of the password. Every change, and every attempt that was refused, is written
to the audit log.
"""
from __future__ import annotations

from . import audience as audience_mod, layers, security
from .api import Directory, _config_set, label_of, need_signing, need_write, snap_of
from .app import App, HttpError, Req, route
from .audience import RuleError
from .backend import HASH_RE, MACHINE_RE
from .offers import rupees

GROUP = "(ag-[0-9a-f]{12})"
BANNER = "(b-[0-9a-f]{12})"
OVERRIDE = "(po-[0-9a-f]{12})"
EDITION = "([a-z]{3,16})"


def guard(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except RuleError as exc:
        raise HttpError(exc.status, str(exc), exc.code) from None


# --------------------------------------------------------------------------- #
# What the pages share: an audience with the names the console knows, and the lists of the picker
# --------------------------------------------------------------------------- #

def _device_ref(d: Directory, machine: str) -> dict:
    name, key_hash = "", ""
    for (h, m), meta in d.device_meta.items():
        if m == machine:
            name, key_hash = meta.get("name") or "", h
    for h, machines in (d.snap.get("activations") or {}).items():
        if isinstance(machines, dict) and machine in machines:
            key_hash = h
    return {"machine": machine, "name": name, "hash": key_hash}


def _license_ref(d: Directory, h: str) -> dict:
    return {"hash": h, "label": label_of(d, h), "known": h in d.snap["licenses"] or h in d.snap["ledger"]}


def audience_view(app: App, d: Directory, aud: dict) -> dict:
    """An audience as a page shows it: its kind, the word the OS is told (scope) and the names."""
    out = {"kind": aud.get("kind"), "scope": audience_mod.scope(aud), "text": "Everyone"}
    if aud.get("kind") == "groups":
        ids = [g for g in aud.get("groups") or [] if isinstance(g, str)]
        out.update(groups=ids, text="Groups", group_refs=[
            {"id": g, "name": app.audiences.group_name(g, d.editions), "automatic": not audience_mod.GROUP_RE.fullmatch(g),
             "known": not audience_mod.GROUP_RE.fullmatch(g) or app.audiences.group(g) is not None} for g in ids])
    elif aud.get("kind") == "person":
        out.update(text="One person", device=aud.get("device") or "", license=aud.get("license") or "",
                   user_id=aud.get("user_id") or "")
        if aud.get("user_id"):
            out["user"] = d.user_ref(aud["user_id"]) or {"id": aud["user_id"], "name": "A removed account", "email": ""}
        if aud.get("license"):
            out["license_ref"] = _license_ref(d, aud["license"])
        if aud.get("device"):
            out["device_ref"] = _device_ref(d, aud["device"])
    return out


def audience_choices(app: App, d: Directory) -> dict:
    """The lists of the audience picker: the groups, the licences and the people."""
    licences = []
    for h in d.hashes():
        rec = d.snap["licenses"].get(h) or d.snap["ledger"].get(h) or {}
        owner = d.user_ref((d.meta.get(h) or {}).get("user_id"))
        licences.append({"hash": h, "label": label_of(d, h),
                         "edition_label": app.backend.edition_name(rec.get("edition") or "student", d.editions),
                         "user": owner["name"] if owner else ""})
    people = sorted(({"id": u["id"], "name": u["name"], "email": u["email"]} for u in d.users.values()),
                    key=lambda u: (u["name"].lower(), u["id"]))
    groups = [{"id": g["id"], "name": g["name"], "automatic": False} for g in app.audiences.groups()]
    groups += [{"id": g["id"], "name": g["name"], "automatic": True} for g in app.audiences.automatic(d.editions)]
    return {"groups": groups, "licences": licences, "people": people}


def used_by(app: App, group_id: str) -> list:
    """What still uses a group: offers, banners and notices that are not over, and plans."""
    return (app.offers.uses_group(group_id) + app.banners.uses_group(group_id)
            + app.notices.uses_group(group_id) + app.plans.uses_group(group_id))


# --------------------------------------------------------------------------- #
# Audiences: the groups
# --------------------------------------------------------------------------- #

def _group_row(app: App, group: dict, counts: dict) -> dict:
    n = counts.get(group["id"], {})
    return {"id": group["id"], "name": group["name"], "description": group["description"], "automatic": False,
            "people": n.get("user", 0), "licences": n.get("license", 0), "devices": n.get("device", 0),
            "members": sum(n.values()), "used_by": used_by(app, group["id"]),
            "created": group["created"], "created_by": group["created_by"], "updated": group["updated"]}


def _audiences_page(app: App, d: Directory) -> dict:
    counts = app.audiences.member_counts()
    automatic = []
    for g in app.audiences.automatic(d.editions):
        reach = app.audiences.expand({"kind": "groups", "groups": [g["id"]]})
        automatic.append(dict(g, licences=len(reach["licences"]), devices=len(reach["devices"]),
                              used_by=used_by(app, g["id"])))
    return {"groups": [_group_row(app, g, counts) for g in app.audiences.groups()], "automatic": automatic}


@route("GET", "/api/audiences", perm="licenses.read")
def audiences_get(app: App, req: Req):
    d = Directory(app, snap_of(app, req))
    out = _audiences_page(app, d)
    if security.role_allows(req.admin["role"], "config.sign"):
        out["choices"] = audience_choices(app, d)
    return out


def _member_rows(app: App, d: Directory, group_id: str) -> list:
    rows = []
    for m in app.audiences.members(group_id):
        row = {"kind": m["kind"], "ref": m["ref"], "added": m["added"], "added_by": m["added_by"]}
        if m["kind"] == "user":
            row["user"] = d.user_ref(m["ref"]) or {"id": m["ref"], "name": "A removed account", "email": ""}
        elif m["kind"] == "license":
            row["license"] = _license_ref(d, m["ref"])
        else:
            row["device"] = _device_ref(d, m["ref"])
        rows.append(row)
    return rows


def _group_page(app: App, d: Directory, group_id: str) -> dict:
    group = app.audiences.group(group_id)
    if not group:
        raise HttpError(404, "There is no such group.", "not_found")
    return {"group": _group_row(app, group, app.audiences.member_counts()), "members": _member_rows(app, d, group_id)}


@route("GET", "/api/audiences/" + GROUP, perm="licenses.read")
def audience_get(app: App, req: Req, group_id):
    d = Directory(app, snap_of(app, req))
    out = _group_page(app, d, group_id)
    if security.role_allows(req.admin["role"], "config.sign"):
        out["choices"] = audience_choices(app, d)
    return out


@route("POST", "/api/audiences", perm="config.sign", elevated=True, action="audience.create")
def audience_create(app: App, req: Req):
    group = guard(app.audiences.create_group, req.body, req.admin["email"])
    app.log(req, "audience.create", f"Made the group {group['name']}", target_type="audience", target_id=group["id"],
            target_label=group["name"], detail={"group": {k: group[k] for k in ("id", "name", "description")}})
    return dict(_audiences_page(app, Directory(app, snap_of(app, req))), group=group["id"])


@route("PATCH", "/api/audiences/" + GROUP, perm="config.sign", elevated=True, action="audience.change")
def audience_change(app: App, req: Req, group_id):
    before, after = guard(app.audiences.change_group, group_id, req.body)
    words = f"Renamed the group {before['name']} to {after['name']}" if before["name"] != after["name"] \
        else f"Changed the description of the group {after['name']}"
    app.log(req, "audience.change", words, target_type="audience", target_id=group_id, target_label=after["name"],
            detail={"before": {k: before[k] for k in ("name", "description")},
                    "after": {k: after[k] for k in ("name", "description")}})
    return _group_page(app, Directory(app, snap_of(app, req)), group_id)


@route("POST", "/api/audiences/" + GROUP + "/members", perm="config.sign", elevated=True, action="audience.members")
def audience_members(app: App, req: Req, group_id):
    added, removed = guard(app.audiences.set_members, group_id, req.body.get("add"), req.body.get("remove"),
                           req.admin["email"])
    group = app.audiences.group(group_id)
    app.log(req, "audience.members", f"Group {group['name']}: {len(added)} added, {len(removed)} removed",
            target_type="audience", target_id=group_id, target_label=group["name"],
            detail={"added": added[:200], "removed": removed[:200]})
    return _group_page(app, Directory(app, snap_of(app, req)), group_id)


@route("DELETE", "/api/audiences/" + GROUP, perm="config.sign", elevated=True, action="audience.delete")
def audience_delete(app: App, req: Req, group_id):
    members = len(app.audiences.members(group_id))
    old = guard(app.audiences.delete_group, group_id, used_by(app, group_id))
    app.log(req, "audience.delete", f"Removed the group {old['name']} ({members} member{'s' if members != 1 else ''})",
            target_type="audience", target_id=group_id, target_label=old["name"],
            detail={"group": {k: old[k] for k in ("id", "name", "description")}, "members": members})
    return _audiences_page(app, Directory(app, snap_of(app, req)))


# --------------------------------------------------------------------------- #
# Banners
# --------------------------------------------------------------------------- #

def _banner_row(app: App, d: Directory, row: dict, today: str) -> dict:
    aud = audience_mod.load(row["audience"])
    kind, _, edition = row["target"].partition(":")
    opens = {"plans": "The plans screen", "notices": "The notices"}.get(kind) or (
        "Buying the " + app.backend.edition_name(edition, d.editions) if kind == "edition" else "")
    return {"id": row["id"], "title": row["title"], "text": row["text"], "button_label": row["button_label"],
            "target": row["target"], "target_label": opens, "style": row["style"],
            "places": [p for p in row["places"].split(",") if p], "starts": row["starts"] or None,
            "ends": row["ends"] or None, "audience": audience_view(app, d, aud), "state": app.banners.state(row, today),
            "ended_at": row["ended_at"] or None, "ended_by": row["ended_by"], "created": row["created"],
            "created_by": row["created_by"], "updated": row["updated"]}


def _banners_page(app: App, d: Directory) -> dict:
    today = app.banners.today()
    rows = [_banner_row(app, d, r, today) for r in app.banners.rows()]
    order = {"active": 0, "scheduled": 1, "ended": 2}
    rows.sort(key=lambda r: order[r["state"]])
    from . import banners as b
    return {"banners": rows, "today": today, "counts": {s: sum(1 for r in rows if r["state"] == s) for s in order},
            "limits": {"title": b.TITLE_MAX, "text": b.TEXT_MAX, "button": b.BUTTON_MAX},
            "editions": [{"id": k, "label": app.backend.edition_name(k, d.editions)} for k in d.editions]}


@route("GET", "/api/banners", perm="licenses.read")
def banners_get(app: App, req: Req):
    d = Directory(app, snap_of(app, req))
    out = _banners_page(app, d)
    if security.role_allows(req.admin["role"], "config.sign"):
        out["choices"] = audience_choices(app, d)
    return out


def _banner_kept(row: dict) -> dict:
    kept = {k: row[k] for k in ("id", "title", "text", "button_label", "target", "style", "places", "starts", "ends",
                                "ended_at")}
    kept["audience"] = audience_mod.load(row["audience"])
    return kept


def _banner_words(app: App, d: Directory, row: dict) -> str:
    until = f" until {row['ends']}" if row["ends"] else ""
    return f"{row['title']}{until}, for {app.audiences.words(audience_mod.load(row['audience']), d.editions)}"


@route("POST", "/api/banners", perm="config.sign", elevated=True, action="banners.create")
def banners_create(app: App, req: Req):
    row = guard(app.banners.create, req.body, req.admin["email"])
    d = Directory(app, snap_of(app, req))
    app.log(req, "banners.create", "Made the banner " + _banner_words(app, d, row), target_type="banner",
            target_id=row["id"], target_label=row["title"], detail={"banner": _banner_kept(row)})
    return dict(_banners_page(app, d), banner=row["id"])


@route("PATCH", "/api/banners/" + BANNER, perm="config.sign", elevated=True, action="banners.change")
def banners_change(app: App, req: Req, banner_id):
    before, after = guard(app.banners.change, banner_id, req.body)
    d = Directory(app, snap_of(app, req))
    old, new = _banner_kept(before), _banner_kept(after)
    app.log(req, "banners.change", "Changed the banner " + _banner_words(app, d, after), target_type="banner",
            target_id=banner_id, target_label=after["title"],
            detail={"changed": sorted(k for k in new if old[k] != new[k]), "before": old, "after": new})
    return dict(_banners_page(app, d), banner=banner_id)


@route("POST", "/api/banners/" + BANNER + "/end", perm="config.sign", elevated=True, action="banners.end")
def banners_end(app: App, req: Req, banner_id):
    row = guard(app.banners.end, banner_id, req.admin["email"])
    d = Directory(app, snap_of(app, req))
    app.log(req, "banners.end", "Ended the banner " + _banner_words(app, d, row) + " before its last day",
            target_type="banner", target_id=banner_id, target_label=row["title"], detail={"banner": _banner_kept(row)})
    return dict(_banners_page(app, d), banner=banner_id)


# --------------------------------------------------------------------------- #
# Plans
# --------------------------------------------------------------------------- #

def _override_row(app: App, d: Directory, row: dict, normal: dict) -> dict:
    return {"id": row["id"], "edition": row["edition"],
            "edition_label": app.backend.edition_name(row["edition"], d.editions),
            "audience": audience_view(app, d, audience_mod.load(row["audience"])),
            "price_paise": row["price_paise"], "normal_paise": normal.get(row["edition"]),
            "for_sale": None if row["for_sale"] is None else bool(row["for_sale"]), "note": row["note"],
            "created": row["created"], "created_by": row["created_by"], "updated": row["updated"]}


def _plans_page(app: App, d: Directory) -> dict:
    from . import plans as p
    plans = app.plans.base(d.editions)
    normal = {x["id"]: x["price_paise"] for x in plans}
    signing = app.backend.signing()
    return {"plans": plans, "overrides": [_override_row(app, d, r, normal) for r in app.plans.overrides()],
            "limits": {"lines": p.LINES_MAX, "line": p.LINE_MAX, "months": p.MONTHS_MAX, "note": p.NOTE_MAX},
            # the name of an edition is part of the signed configuration
            "can_rename": bool(signing["available"] and d.snap["config"] and app.backend.can_write())}


@route("GET", "/api/plans", perm="licenses.read")
def plans_get(app: App, req: Req):
    d = Directory(app, snap_of(app, req))
    out = _plans_page(app, d)
    if security.role_allows(req.admin["role"], "config.sign"):
        out["choices"] = audience_choices(app, d)
    return out


def _plan_kept(plan: dict) -> dict:
    return {k: plan[k] for k in ("label", "price_paise", "months", "lines", "for_sale", "order")}


@route("PUT", "/api/plans/" + EDITION, perm="config.sign", elevated=True, action="plans.change")
def plans_change(app: App, req: Req, edition):
    """What one edition is sold as: any of label, price_paise, months, lines, for_sale, order."""
    before = app.plans.plan(edition)
    if before is None:
        raise HttpError(404, "There is no such edition.", "not_found")
    body = req.body if isinstance(req.body, dict) else {}
    label = None
    if "label" in body:
        try:
            label = layers.clean_edition_name(body["label"], app.backend.editions(), edition)
        except layers.LayerError:
            raise HttpError(400, "An edition's name has 2 to 40 characters, and no other edition has the same "
                                 "name.", "bad_label") from None
        if label == before["label"]:
            label = None
        if label:
            # the name is part of the signed configuration: refuse now, before anything else is kept
            need_write(app)
            need_signing(app)
            if not app.backend.snapshot(fresh=True)["config"]:
                raise HttpError(409, "No signed configuration is published yet. Publish the first one under "
                                     "Settings, then change the name.", "no_config")
    rest = {k: body[k] for k in ("price_paise", "months", "lines", "for_sale", "order") if k in body}
    if rest:
        try:
            app.plans.set(edition, rest)
        except RuleError as exc:
            if not (exc.code == "empty" and label):
                raise HttpError(exc.status, str(exc), exc.code) from None
    elif not label:
        raise HttpError(400, "Nothing to change.", "empty")
    if label:
        _config_set(app, {f"editions.{edition}.label": label})       # signed, as the edition's page does it
    d = Directory(app, app.backend.snapshot(fresh=True))
    after = app.plans.plan(edition)
    old, new = _plan_kept(before), _plan_kept(after)
    changed = sorted(k for k in new if old[k] != new[k])
    price = rupees(after["price_paise"]) if after["price_paise"] is not None else "no price"
    app.log(req, "plans.change", f"Changed what the {after['label']} is sold as ({', '.join(changed)}); "
                                 f"its price is {price}", target_type="plan", target_id=edition,
            target_label=after["label"], detail={"changed": changed, "before": old, "after": new})
    return _plans_page(app, d)


def _override_kept(row: dict) -> dict:
    return {"id": row["id"], "edition": row["edition"], "audience": audience_mod.load(row["audience"]),
            "price_paise": row["price_paise"], "for_sale": None if row["for_sale"] is None else bool(row["for_sale"]),
            "note": row["note"]}


def _override_words(app: App, d: Directory, row: dict) -> str:
    bits = []
    if row["price_paise"] is not None:
        bits.append("costs " + rupees(row["price_paise"]))
    if row["for_sale"] is not None:
        bits.append("is shown" if row["for_sale"] else "is hidden")
    return (f"the {app.backend.edition_name(row['edition'], d.editions)} {' and '.join(bits)} for "
            f"{app.audiences.words(audience_mod.load(row['audience']), d.editions)}")


@route("POST", "/api/plans/overrides", perm="config.sign", elevated=True, action="plans.override.create")
def plans_override_create(app: App, req: Req):
    row = guard(app.plans.create_override, req.body, req.admin["email"])
    d = Directory(app, snap_of(app, req))
    app.log(req, "plans.override.create", "Plans: " + _override_words(app, d, row), target_type="plan",
            target_id=row["id"], target_label=app.backend.edition_name(row["edition"], d.editions),
            detail={"override": _override_kept(row), "normal_paise": app.offers.prices().get(row["edition"])})
    return dict(_plans_page(app, d), override=row["id"])


@route("PATCH", "/api/plans/overrides/" + OVERRIDE, perm="config.sign", elevated=True, action="plans.override.change")
def plans_override_change(app: App, req: Req, override_id):
    before, after = guard(app.plans.change_override, override_id, req.body)
    d = Directory(app, snap_of(app, req))
    app.log(req, "plans.override.change", "Plans, changed: " + _override_words(app, d, after), target_type="plan",
            target_id=override_id, target_label=app.backend.edition_name(after["edition"], d.editions),
            detail={"before": _override_kept(before), "after": _override_kept(after)})
    return dict(_plans_page(app, d), override=override_id)


@route("DELETE", "/api/plans/overrides/" + OVERRIDE, perm="config.sign", elevated=True, action="plans.override.delete")
def plans_override_delete(app: App, req: Req, override_id):
    old = guard(app.plans.delete_override, override_id)
    d = Directory(app, snap_of(app, req))
    app.log(req, "plans.override.delete", "Plans, removed: " + _override_words(app, d, old), target_type="plan",
            target_id=override_id, target_label=app.backend.edition_name(old["edition"], d.editions),
            detail={"override": _override_kept(old)})
    return _plans_page(app, d)
