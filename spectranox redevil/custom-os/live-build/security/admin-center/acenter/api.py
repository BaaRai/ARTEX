"""The console's pages, part one: users, organisations, groups, licences, devices, guardrails.

Every handler that changes something writes one audit entry that says what changed, in a
sentence a person can read, and (through app._run) one when it failed.
"""
from __future__ import annotations

import csv
import io
import json
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from . import layers, security
from .app import App, HttpError, Reply, Req, route
from .backend import HASH_RE, MACHINE_RE, BackendError
from .store import now_iso
from . import api7

H = "([0-9a-f]{32})"
M = "([0-9a-f]{24})"
ID = "([a-z]{1,4}-[0-9a-f]{12})"
ORG_KINDS = ("company", "college", "school", "government", "individual", "other")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #

def snap_of(app: App, req: Req) -> dict:
    return app.backend.snapshot(fresh=req.q("fresh") == "1")


def need_write(app: App) -> None:
    if not app.backend.can_write():
        raise HttpError(409, "This console has no credentials for the licence database, so nothing can be "
                             "changed. Add the service-account key and restart it (Settings explains how).",
                        "read_only")


def need_redteam(app: App, req: Req) -> None:
    """Gate a red-team grant: it loosens, so only a super administrator may set it, and only with a
    fresh password confirmation. Applies ONLY when the submitted layer carries a red-team grant, so
    ordinary guardrail edits (a policy administrator's job) are untouched."""
    layer = req.body.get("layer")
    if not (isinstance(layer, dict) and layer.get("redteam")):
        return
    if not security.role_allows(req.admin["role"], "guardrails.redteam"):
        raise HttpError(403, "Only a super administrator can set red team / unrestricted mode.", "forbidden")
    if req.session["elevated_until"] < time.time():
        raise HttpError(403, "Confirm your password to set red team / unrestricted mode.", "elevation_required")


def _actor(req: Req) -> str:
    """Who is making the change, for the red-team grant's set_by stamp."""
    return str(req.admin.get("email") or req.admin.get("id") or "")


def need_signing(app: App) -> None:
    info = app.backend.signing()
    if not info["available"]:
        raise HttpError(409, "Signed configuration cannot be published from this server: " + info["reason"] + ".",
                        "no_signing_key")


def s(value, limit=120) -> str:
    """Text that came from a device or the database, bounded. It is only ever shown as text."""
    return value[:limit] if isinstance(value, str) else ""


def clean_date(value, what="the date") -> str | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        raise HttpError(400, f"{what} must look like 2027-06-30", "bad_date")
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        raise HttpError(400, f"{what} is not a real date", "bad_date") from None
    return value


def whole(value, what, low, high) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise HttpError(400, f"{what} must be a whole number from {low} to {high}", "bad_number")
    return value


class Directory:
    """The console's own records, read once per request."""

    def __init__(self, app: App, snap: dict):
        self.app, self.snap = app, snap
        st = app.store
        self.users = {u["id"]: u for u in st.users()}
        self.orgs = {o["id"]: o for o in st.orgs()}
        self.groups = {g["id"]: g for g in st.groups()}
        self.meta = st.license_meta()
        self.device_meta = st.device_meta()
        self.pictures = st.picture_tags("user")
        self.links = st.device_links()
        self.editions = app.backend.editions(snap)

    def user_ref(self, user_id):
        u = self.users.get(user_id or "")
        return {"id": u["id"], "name": u["name"], "email": u["email"]} if u else None

    def org_ref(self, org_id):
        o = self.orgs.get(org_id or "")
        return {"id": o["id"], "name": o["name"]} if o else None

    def group_ref(self, group_id):
        g = self.groups.get(group_id or "")
        return {"id": g["id"], "name": g["name"]} if g else None

    def hashes(self) -> list:
        return sorted(set(self.snap["licenses"]) | set(h for h in self.snap["ledger"] if HASH_RE.fullmatch(h)))

    def license(self, h: str) -> dict:
        snap, backend = self.snap, self.app.backend
        rec, led = snap["licenses"].get(h), snap["ledger"].get(h)
        led = led if isinstance(led, dict) else None
        state, reason = backend.license_state(rec, led)
        src = rec or led or {}
        edition = src.get("edition") if src.get("edition") in self.editions else "student"
        ed = self.editions.get(edition, {})
        md = src.get("max_devices")
        max_devices = md if isinstance(md, int) and not isinstance(md, bool) and md >= 1 else (ed.get("max_devices") or 1)
        acts = backend.activation_rows(snap, h)
        devices = rec.get("devices") if rec and isinstance(rec.get("devices"), dict) else {}
        blocked = sum(1 for a in acts if isinstance(devices.get(a["machine"]), dict)
                      and devices[a["machine"]].get("blocked") is True)
        credits = src.get("credits") if isinstance(src.get("credits"), dict) else {}
        meta = self.meta.get(h) or {}
        key = (led or {}).get("key") or ""
        plan = src.get("plan") if isinstance(src.get("plan"), dict) else None
        tiers = [t["id"] for t in backend.tiers()]
        own_tier = src.get("max_tier") if src.get("max_tier") in tiers else None
        num = lambda v: int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0   # noqa: E731
        return {
            "hash": h, "label": s((led or {}).get("label"), 200),
            "key_hint": ("\u2026-" + key[-5:]) if isinstance(key, str) and len(key) >= 5 else "",
            "in_ledger": led is not None, "in_database": rec is not None,
            "edition": edition, "edition_label": ed.get("label") or edition.title(),
            "state": state, "state_reason": s(reason, 300),
            "created": s(src.get("created"), 40), "expires": s(src.get("expires"), 40) or None,
            "plan": {"status": s(plan.get("status"), 40), "period_end": s(plan.get("period_end"), 40)} if plan else None,
            "max_tier": own_tier, "max_tier_effective": own_tier or ed.get("max_tier"),
            "max_devices": max_devices,
            "devices": {"activated": len(acts), "active": len(acts) - blocked, "blocked": blocked},
            "over_limit": len(acts) - blocked > max_devices,
            # What counts against the limit: also a blocked computer, until it is removed (places.py).
            "places": len(self.app.places.holders(snap, h)) if acts else 0,
            "credits": {"balance": num(credits.get("balance")), "granted": num(credits.get("granted")),
                        "used": num(credits.get("used")), "updated": s(credits.get("updated"), 40)},
            "user": self.user_ref(meta.get("user_id")), "org": self.org_ref(meta.get("org_id")),
            "group": self.group_ref(meta.get("group_id")),
            "has_layer": bool(rec) and layers.has_layer(self.app.backend, rec),
            # Read like a device reads it: the live record, and only the two words that count.
            "os_admin": bool(backend.mod.license_role(src)),
            "notes": meta.get("notes") or "",
        }

    def devices_of(self, h: str) -> list:
        snap, backend = self.snap, self.app.backend
        rec = snap["licenses"].get(h)
        if not isinstance(rec, dict):
            return []
        acts = {a["machine"]: a for a in backend.activation_rows(snap, h)}
        entries = rec.get("devices") if isinstance(rec.get("devices"), dict) else {}
        presence = snap["presence"].get(h) if isinstance(snap["presence"].get(h), dict) else {}
        machines = list(acts) + sorted(m for m in entries if m not in acts and MACHINE_RE.fullmatch(str(m)))
        meta = self.meta.get(h) or {}
        rows = []
        now = time.time()
        hub = backend.mod.hub()
        for machine in machines:
            if not MACHINE_RE.fullmatch(str(machine)):
                continue
            a = acts.get(machine) or {}
            d = entries.get(machine) if isinstance(entries.get(machine), dict) else {}
            p = presence.get(machine) if isinstance(presence.get(machine), dict) else {}
            link = self.links.get((h, machine))
            dm = self.device_meta.get((h, machine)) or {}
            checkin = s(p.get("ts"), 40)
            t = hub.parse_time(checkin) if checkin else None
            age = (now - t) if t is not None else None
            if age is None:
                health = "never"
            elif age <= 26 * 3600:
                health = "recent"
            elif age <= 8 * 86400:
                health = "quiet"
            else:
                health = "silent"
            rows.append({
                "hash": h, "machine": machine, "name": dm.get("name") or "", "notes": dm.get("notes") or "",
                "activated": s(a.get("activated"), 40), "activated_ms": a.get("seen"),
                "is_activated": machine in acts,
                "version": s(p.get("version"), 40) or s(a.get("version"), 40), "product": s(a.get("product"), 64),
                "last_checkin": checkin or None, "checkin": health,
                "ai_mode": s(p.get("mode"), 32), "ai_tier": s(p.get("tier"), 16),
                "live_boot": p.get("live") if isinstance(p.get("live"), bool) else None,
                "scope_wrappers": s(p.get("scope"), 16),
                "blocked": d.get("blocked") is True, "has_layer": layers.has_layer(backend, d),
                "user": self.user_ref(link["user_id"]) if link else None,
                "registered": link is not None,
                "license_user": self.user_ref(meta.get("user_id")),
            })
        return rows


def find_license(app: App, snap: dict, h: str) -> dict:
    rec = snap["licenses"].get(h)
    if not isinstance(rec, dict):
        if h in snap["ledger"]:
            raise HttpError(409, "This licence is in the ledger but not in the database yet. Publish it first "
                                 "(Settings, Publish the ledger).", "unpublished")
        raise HttpError(404, "There is no such licence.", "not_found")
    return rec


def label_of(d: Directory, h: str) -> str:
    led = d.snap["ledger"].get(h) if isinstance(d.snap["ledger"].get(h), dict) else {}
    return (led.get("label") or "") or h[:8]


# --------------------------------------------------------------------------- #
# Organisations
# --------------------------------------------------------------------------- #

@route("GET", "/api/orgs", perm="directory.read")
def orgs_list(app: App, req: Req):
    d = Directory(app, snap_of(app, req))
    counts = {o: {"users": 0, "licenses": 0, "groups": 0} for o in d.orgs}
    for u in d.users.values():
        if u["org_id"] in counts:
            counts[u["org_id"]]["users"] += 1
    for meta in d.meta.values():
        if meta.get("org_id") in counts:
            counts[meta["org_id"]]["licenses"] += 1
    for g in d.groups.values():
        if g["org_id"] in counts:
            counts[g["org_id"]]["groups"] += 1
    return {"orgs": [dict(o, **counts[o["id"]]) for o in d.orgs.values()], "kinds": list(ORG_KINDS)}


def _org_fields(req: Req, current=None) -> dict:
    row = dict(current or {"id": security.new_id("org"), "created": now_iso(), "kind": "company",
                           "contact_name": "", "contact_email": "", "notes": ""})
    if "name" in req.body or not current:
        row["name"] = req.text("name", 160)
        if not row["name"]:
            raise HttpError(400, "Give the organisation a name.", "bad_name")
    if "kind" in req.body:
        if req.body["kind"] not in ORG_KINDS:
            raise HttpError(400, "Choose one of the listed kinds.", "bad_kind")
        row["kind"] = req.body["kind"]
    if "contact_name" in req.body:
        row["contact_name"] = req.text("contact_name", 160)
    if "contact_email" in req.body:
        text = req.text("contact_email", 254)
        if text and not security.clean_email(text):
            raise HttpError(400, "The contact e-mail address is not valid.", "bad_email")
        row["contact_email"] = security.clean_email(text) or ""
    if "notes" in req.body:
        row["notes"] = req.text("notes", 2000)
    return row


@route("POST", "/api/orgs", perm="directory.write", action="org.create")
def org_create(app: App, req: Req):
    row = _org_fields(req)
    app.store.save_org(row)
    app.log(req, "org.create", f"Added the organisation {row['name']}", target_type="org", target_id=row["id"],
            target_label=row["name"], detail={k: row[k] for k in ("name", "kind", "contact_email")})
    return {"org": row}


@route("GET", "/api/orgs/" + ID, perm="directory.read")
def org_get(app: App, req: Req, org_id):
    d = Directory(app, snap_of(app, req))
    org = d.orgs.get(org_id)
    if not org:
        raise HttpError(404, "There is no such organisation.", "not_found")
    hashes = [h for h, meta in d.meta.items() if meta.get("org_id") == org_id and h in set(d.hashes())]
    return {"org": org,
            "users": [_user_row(d, u) for u in d.users.values() if u["org_id"] == org_id],
            "groups": [{"id": g["id"], "name": g["name"], "description": g["description"]}
                       for g in d.groups.values() if g["org_id"] == org_id],
            "licenses": [d.license(h) for h in hashes]}


@route("PATCH", "/api/orgs/" + ID, perm="directory.write", action="org.update")
def org_update(app: App, req: Req, org_id):
    current = app.store.org(org_id)
    if not current:
        raise HttpError(404, "There is no such organisation.", "not_found")
    row = _org_fields(req, current)
    app.store.save_org(row)
    changed = {k: row[k] for k in row if row[k] != current.get(k)}
    app.log(req, "org.update", f"Changed the organisation {row['name']}", target_type="org", target_id=org_id,
            target_label=row["name"], detail={"changed": changed})
    return {"org": row}


@route("DELETE", "/api/orgs/" + ID, perm="directory.write", action="org.delete")
def org_delete(app: App, req: Req, org_id):
    current = app.store.org(org_id)
    if not current:
        raise HttpError(404, "There is no such organisation.", "not_found")
    app.store.delete_org(org_id)
    app.log(req, "org.delete", f"Removed the organisation {current['name']} (its users, groups and licences "
                                 "stay and are no longer assigned to it)",
            target_type="org", target_id=org_id, target_label=current["name"])
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Users
# --------------------------------------------------------------------------- #

def _user_row(d: Directory, u: dict) -> dict:
    hashes = sorted(h for h, meta in d.meta.items() if meta.get("user_id") == u["id"])
    devices = [key for key, link in d.links.items() if link["user_id"] == u["id"]]
    return {"id": u["id"], "name": u["name"], "email": u["email"], "phone": u["phone"],
            "org": d.org_ref(u["org_id"]), "status": u["status"], "source": u["source"],
            "registered": bool(u["pw_hash"] or u.get("auth_uid")), "website": bool(u.get("auth_uid")),
            "email_verified": bool(u["email_verified"]),
            "phone_verified": bool(u["phone_verified"]), "external_id": u["external_id"], "notes": u["notes"],
            "created": u["created"], "last_seen": u["last_seen"],
            "licenses": len(hashes), "devices": len(devices), "picture": d.pictures.get(u["id"])}


@route("GET", "/api/users", perm="directory.read")
def users_list(app: App, req: Req):
    d = Directory(app, snap_of(app, req))
    return {"users": [_user_row(d, u) for u in d.users.values()],
            "orgs": [d.org_ref(o) for o in d.orgs]}


def _user_fields(app: App, req: Req, current=None) -> dict:
    from .accounts import clean_phone
    row = dict(current or {"id": security.new_id("u"), "created": now_iso(), "org_id": None, "email": "",
                           "phone": "", "external_id": "", "status": "active", "source": "admin", "pw_hash": "",
                           "email_verified": 0, "phone_verified": 0, "notes": "", "last_seen": None})
    if "name" in req.body or not current:
        row["name"] = req.text("name", 160)
        if not row["name"]:
            raise HttpError(400, "Enter the person's name.", "bad_name")
    if "email" in req.body:
        text = req.text("email", 254)
        email = security.clean_email(text) if text else ""
        if text and not email:
            raise HttpError(400, "The e-mail address is not valid.", "bad_email")
        if email != (row.get("email") or ""):
            other = app.store.user_by_email(email) if email else None
            if other and other["id"] != row["id"]:
                raise HttpError(409, f"{email} already belongs to {other['name']}.", "duplicate")
            row["email"] = email
            row["email_verified"] = 0
    if "phone" in req.body:
        text = req.text("phone", 40)
        phone = clean_phone(text) if text else ""
        if text and not phone:
            raise HttpError(400, "Enter the phone number with its country code, for example +919876543210.",
                            "bad_phone")
        if phone != (row.get("phone") or ""):
            row["phone"] = phone
            row["phone_verified"] = 0
    if "org_id" in req.body:
        org_id = req.body["org_id"] or None
        if org_id and not app.store.org(org_id):
            raise HttpError(400, "That organisation does not exist.", "bad_org")
        row["org_id"] = org_id
    if "external_id" in req.body:
        row["external_id"] = req.text("external_id", 120)
    if "notes" in req.body:
        row["notes"] = req.text("notes", 2000)
    if "status" in req.body:
        if req.body["status"] not in ("active", "disabled"):
            raise HttpError(400, "The status must be active or disabled.", "bad_status")
        row["status"] = req.body["status"]
    return row


@route("POST", "/api/users", perm="directory.write", action="user.create")
def user_create(app: App, req: Req):
    row = _user_fields(app, req)
    app.store.save_user(row)
    app.log(req, "user.create", f"Added the user {row['name']}", target_type="user", target_id=row["id"],
            target_label=row["email"] or row["name"], detail={"email": row["email"], "org": row["org_id"]})
    d = Directory(app, app.backend.snapshot())
    return {"user": _user_row(d, app.store.user(row["id"]))}


@route("POST", "/api/users/import", perm="directory.write", action="user.import")
def users_import(app: App, req: Req):
    """Add many users from pasted CSV text: name,email,phone,external_id (a header row is skipped)."""
    from .accounts import clean_phone
    text = req.body.get("csv")
    if not isinstance(text, str) or not text.strip():
        raise HttpError(400, "Paste the list first.", "empty")
    if len(text) > 400000:
        raise HttpError(400, "The list is too long: import at most about 3,000 people at a time.", "too_long")
    org_id = req.body.get("org_id") or None
    if org_id and not app.store.org(org_id):
        raise HttpError(400, "That organisation does not exist.", "bad_org")
    added, skipped = [], []
    rows = list(csv.reader(io.StringIO(text)))
    for number, cells in enumerate(rows, 1):
        cells = [c.strip() for c in cells]
        if not any(cells):
            continue
        if number == 1 and cells[0].lower() in ("name", "full name") :
            continue
        name = cells[0][:160]
        email_text = cells[1] if len(cells) > 1 else ""
        email = security.clean_email(email_text) if email_text else ""
        phone_text = cells[2] if len(cells) > 2 else ""
        phone = clean_phone(phone_text) if phone_text else ""
        if not name:
            skipped.append({"line": number, "why": "no name"})
            continue
        if email_text and not email:
            skipped.append({"line": number, "why": f"'{email_text[:60]}' is not an e-mail address"})
            continue
        if phone_text and not phone:
            skipped.append({"line": number, "why": f"'{phone_text[:30]}' is not a phone number with a country code"})
            continue
        if email and app.store.user_by_email(email):
            skipped.append({"line": number, "why": f"{email} is already a user"})
            continue
        row = {"id": security.new_id("u"), "created": now_iso(), "org_id": org_id, "name": name, "email": email or "",
               "phone": phone or "", "external_id": (cells[3] if len(cells) > 3 else "")[:120], "source": "admin"}
        app.store.save_user(row)
        added.append(row["id"])
    app.log(req, "user.import", f"Imported {len(added)} user(s) from a list ({len(skipped)} skipped)",
            target_type="org" if org_id else "", target_id=org_id or "",
            detail={"added": len(added), "skipped": skipped[:50]})
    return {"added": len(added), "skipped": skipped}


@route("GET", "/api/users/" + ID, perm="directory.read")
def user_get(app: App, req: Req, user_id):
    d = Directory(app, snap_of(app, req))
    u = d.users.get(user_id)
    if not u:
        raise HttpError(404, "There is no such user.", "not_found")
    known = set(d.hashes())
    hashes = sorted(h for h, meta in d.meta.items() if meta.get("user_id") == user_id and h in known)
    devices = []
    for (h, machine), link in d.links.items():
        if link["user_id"] != user_id:
            continue
        row = next((r for r in d.devices_of(h) if r["machine"] == machine), None)
        if row is None:
            row = {"hash": h, "machine": machine, "name": "", "is_activated": False, "blocked": False,
                   "last_checkin": None, "checkin": "never", "version": ""}
        row = dict(row, linked=link["linked"], license_label=label_of(d, h))
        devices.append(row)
    return {"user": _user_row(d, u), "licenses": [d.license(h) for h in hashes], "devices": devices,
            "activity": app.audit.query(target_type="user", target_id=user_id, limit=30)
            if security.role_allows(req.admin["role"], "audit.read") else None}


@route("PATCH", "/api/users/" + ID, perm="directory.write", action="user.update")
def user_update(app: App, req: Req, user_id):
    current = app.store.user(user_id)
    if not current:
        raise HttpError(404, "There is no such user.", "not_found")
    row = _user_fields(app, req, current)
    app.store.save_user(row)
    changed = {k: row[k] for k in ("name", "email", "phone", "org_id", "status", "external_id", "notes")
               if row[k] != current.get(k)}
    summary = f"Changed the user {row['name']}"
    if changed.get("status") == "disabled":
        summary = f"Disabled the account of {row['name']}"
    elif changed.get("status") == "active":
        summary = f"Enabled the account of {row['name']}"
    app.log(req, "user.update", summary, target_type="user", target_id=user_id,
            target_label=row["email"] or row["name"], detail={"changed": changed})
    return {"user": _user_row(Directory(app, app.backend.snapshot()), app.store.user(user_id))}


@route("DELETE", "/api/users/" + ID, perm="directory.write", action="user.delete")
def user_delete(app: App, req: Req, user_id):
    current = app.store.user(user_id)
    if not current:
        raise HttpError(404, "There is no such user.", "not_found")
    api7.forget(app, "user", user_id)
    app.store.delete_user(user_id)
    app.log(req, "user.delete", f"Removed the user {current['name']} (their licences stay, unassigned; their "
                                  "devices are no longer linked to an account)",
            target_type="user", target_id=user_id, target_label=current["email"] or current["name"])
    return {"ok": True}


@route("POST", "/api/devices/" + H + "/" + M + "/recovery-code", perm="accounts.recover",
       action="account.recovery.issue")
def device_recovery_code(app: App, req: Req, h, machine):
    return app.accounts.issue_admin_code(req.admin, h, machine, req.ip)


@route("POST", "/api/devices/" + H + "/" + M + "/unlink", perm="directory.write", action="device.unlink")
def device_unlink(app: App, req: Req, h, machine):
    link = app.store.device_link(h, machine)
    if not link:
        raise HttpError(404, "This device is not linked to an account.", "not_found")
    user = app.store.user(link["user_id"]) or {}
    app.store.unlink_device(h, machine)
    app.log(req, "device.unlink", f"Unlinked device {machine[:8]} from the account of {user.get('name', '?')}; "
                                    "the device asks for registration again at its next start",
            target_type="device", target_id=f"{h}/{machine}", target_label=machine[:8],
            detail={"user": user.get("id"), "license": h})
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Groups
# --------------------------------------------------------------------------- #

def _group_row(d: Directory, g: dict) -> dict:
    members = [h for h, meta in d.meta.items() if meta.get("group_id") == g["id"]]
    layer = g.get("layer") or {}
    return {"id": g["id"], "name": g["name"], "description": g["description"], "org": d.org_ref(g["org_id"]),
            "members": len(members), "created": g["created"], "updated": g["updated"],
            "parts": sorted(k for k, v in layer.items() if v)}


@route("GET", "/api/groups", perm="directory.read")
def groups_list(app: App, req: Req):
    d = Directory(app, snap_of(app, req))
    return {"groups": [_group_row(d, g) for g in d.groups.values()]}


def _group_fields(app: App, req: Req, current=None) -> dict:
    row = dict(current or {"id": security.new_id("g"), "created": now_iso(), "org_id": None, "description": "",
                           "layer": {}})
    if "name" in req.body or not current:
        row["name"] = req.text("name", 120)
        if not row["name"]:
            raise HttpError(400, "Give the group a name.", "bad_name")
    if "description" in req.body:
        row["description"] = req.text("description", 500)
    if "org_id" in req.body:
        org_id = req.body["org_id"] or None
        if org_id and not app.store.org(org_id):
            raise HttpError(400, "That organisation does not exist.", "bad_org")
        row["org_id"] = org_id
    return row


@route("POST", "/api/groups", perm="directory.write", action="group.create")
def group_create(app: App, req: Req):
    row = _group_fields(app, req)
    app.store.save_group(row)
    app.log(req, "group.create", f"Added the group {row['name']}", target_type="group", target_id=row["id"],
            target_label=row["name"])
    return {"group": _group_row(Directory(app, app.backend.snapshot()), app.store.group(row["id"]))}


@route("GET", "/api/groups/" + ID, perm="directory.read")
def group_get(app: App, req: Req, group_id):
    d = Directory(app, snap_of(app, req))
    g = d.groups.get(group_id)
    if not g:
        raise HttpError(404, "There is no such group.", "not_found")
    known = set(d.hashes())
    members = sorted(h for h, meta in d.meta.items() if meta.get("group_id") == group_id and h in known)
    return {"group": _group_row(d, g), "layer": g.get("layer") or {},
            "members": [d.license(h) for h in members], "catalog": layers.catalog(app.backend)}


@route("PATCH", "/api/groups/" + ID, perm="directory.write", action="group.update")
def group_update(app: App, req: Req, group_id):
    current = app.store.group(group_id)
    if not current:
        raise HttpError(404, "There is no such group.", "not_found")
    row = _group_fields(app, req, current)
    app.store.save_group(row)
    if row["name"] != current["name"] and app.backend.can_write():
        layers.sync_groups(app.backend, app.store, only_hashes=app.store.group_members(group_id))
    app.log(req, "group.update", f"Changed the group {row['name']}", target_type="group", target_id=group_id,
            target_label=row["name"],
            detail={"changed": {k: row[k] for k in ("name", "description", "org_id") if row[k] != current.get(k)}})
    return {"group": _group_row(Directory(app, app.backend.snapshot()), app.store.group(group_id))}


@route("DELETE", "/api/groups/" + ID, perm="directory.write", action="group.delete")
def group_delete(app: App, req: Req, group_id):
    current = app.store.group(group_id)
    if not current:
        raise HttpError(404, "There is no such group.", "not_found")
    members = app.store.group_members(group_id)
    if members:
        need_write(app)
    app.store.delete_group(group_id)
    if members:
        layers.sync_groups(app.backend, app.store, only_hashes=members)
    app.log(req, "group.delete", f"Removed the group {current['name']}; its {len(members)} licence(s) no longer "
                                   "carry its guardrails",
            target_type="group", target_id=group_id, target_label=current["name"], detail={"members": len(members)})
    return {"ok": True}


@route("PUT", "/api/groups/" + ID + "/layer", perm="guardrails.write", action="group.guardrails")
def group_layer(app: App, req: Req, group_id):
    current = app.store.group(group_id)
    if not current:
        raise HttpError(404, "There is no such group.", "not_found")
    need_write(app)
    need_redteam(app, req)
    layer = layers.clean_layer(app.backend, req.body.get("layer"), actor=_actor(req))
    before = current.get("layer") or {}
    current["layer"] = layer
    app.store.save_group(current)
    result = layers.sync_groups(app.backend, app.store, only_hashes=app.store.group_members(group_id))
    app.log(req, "group.guardrails", f"Changed the guardrails of the group {current['name']} "
                                       f"({len(result['changed'])} licence(s) updated)",
            target_type="group", target_id=group_id, target_label=current["name"],
            detail={"before": before, "after": layer, "licenses_updated": len(result["changed"])})
    return {"layer": layer, "updated": len(result["changed"])}


@route("POST", "/api/groups/" + ID + "/members", perm="directory.write", action="group.members")
def group_members(app: App, req: Req, group_id):
    current = app.store.group(group_id)
    if not current:
        raise HttpError(404, "There is no such group.", "not_found")
    need_write(app)
    snap = app.backend.snapshot(fresh=True)
    add = [h for h in (req.body.get("add") or []) if isinstance(h, str) and HASH_RE.fullmatch(h)]
    remove = [h for h in (req.body.get("remove") or []) if isinstance(h, str) and HASH_RE.fullmatch(h)]
    if len(add) + len(remove) > 2000:
        raise HttpError(400, "Change at most 2,000 licences at a time.", "too_many")
    missing = [h for h in add if h not in snap["licenses"]]
    if missing:
        raise HttpError(409, f"{len(missing)} of the chosen licences are not in the database yet.", "unpublished")
    with app.store.transaction():
        for h in add:
            app.store.set_license_meta(h, group_id=group_id)
        for h in remove:
            if app.store.license_meta_of(h).get("group_id") == group_id:
                app.store.set_license_meta(h, group_id=None)
    layers.sync_groups(app.backend, app.store, only_hashes=add + remove)
    app.log(req, "group.members", f"Group {current['name']}: {len(add)} licence(s) added, {len(remove)} removed",
            target_type="group", target_id=group_id, target_label=current["name"],
            detail={"added": add[:200], "removed": remove[:200]})
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Licences
# --------------------------------------------------------------------------- #

@route("GET", "/api/licenses", perm="licenses.read")
def licenses_list(app: App, req: Req):
    snap = snap_of(app, req)
    d = Directory(app, snap)
    rows = [d.license(h) for h in d.hashes()]
    rows.sort(key=lambda r: r["created"] or "", reverse=True)
    return {"licenses": rows,
            "editions": [{"id": k, "label": v.get("label") or k.title(), "max_tier": v.get("max_tier"),
                          "max_devices": v.get("max_devices")} for k, v in d.editions.items()],
            "tiers": [{"id": t["id"], "label": t.get("label") or t["id"]} for t in app.backend.tiers()],
            "errors": snap["errors"]}


@route("POST", "/api/licenses", perm="licenses.issue", action="license.issue")
def licenses_issue(app: App, req: Req):
    need_write(app)
    body = req.body
    count = whole(body.get("count", 1), "the number of licences", 1, 500)
    editions = app.backend.mod.EDITIONS
    if body.get("edition") not in editions:
        raise HttpError(400, "Choose an edition.", "bad_edition")
    argv = ["license", "new", str(count), "--edition", body["edition"]]
    credits = body.get("credits")
    if credits not in (None, "", 0):
        argv.append("--credits=%d" % whole(credits, "the credits", 0, 100000000))
    expires = clean_date(body.get("expires"), "the expiry date")
    if expires:
        argv.append("--expires=" + expires)
    if body.get("max_devices") not in (None, ""):
        argv.append("--max-devices=%d" % whole(body["max_devices"], "the device limit", 1, 10000))
    label = req.text("label", 200)
    if label:
        argv.append("--label=" + label)
    user_id, org_id, group_id = (body.get(k) or None for k in ("user_id", "org_id", "group_id"))
    if user_id and not app.store.user(user_id):
        raise HttpError(400, "That user does not exist.", "bad_user")
    if org_id and not app.store.org(org_id):
        raise HttpError(400, "That organisation does not exist.", "bad_org")
    if group_id and not app.store.group(group_id):
        raise HttpError(400, "That group does not exist.", "bad_group")
    if user_id and count > 1:
        raise HttpError(400, "Several licences at once can be given to an organisation or a group, "
                             "but not to one person.", "bad_user")
    with app.backend.lock:
        before = set(app.backend.ctx.ledger())
        app.backend.console(*argv)
        ledger = app.backend.ctx.ledger()
        made = sorted((h for h in ledger if h not in before), key=lambda h: ledger[h].get("key") or "")
    if not made:
        raise HttpError(500, "The console did not report any new licence.", "nothing_made")
    for h in made:
        if user_id or org_id or group_id:
            app.store.set_license_meta(h, user_id=user_id, org_id=org_id, group_id=group_id)
    if group_id:
        layers.sync_groups(app.backend, app.store, only_hashes=made)
    app.log(req, "license.issue", f"Issued {len(made)} {app.backend.edition_name(body['edition'])} licence(s)"
            + (f" ({label})" if label else ""),
            target_type="license", target_id=made[0] if len(made) == 1 else "", target_label=label,
            detail={"hashes": made, "edition": body["edition"], "credits": credits or 0, "expires": expires,
                    "user": user_id, "org": org_id, "group": group_id})
    return {"licenses": [{"hash": h, "key": ledger[h].get("key")} for h in made],
            "export": app.backend.mode() == "export"}


@route("GET", "/api/licenses/" + H, perm="licenses.read")
def license_get(app: App, req: Req, h):
    snap = snap_of(app, req)
    d = Directory(app, snap)
    if h not in snap["licenses"] and h not in snap["ledger"]:
        raise HttpError(404, "There is no such licence.", "not_found")
    rec = snap["licenses"].get(h) if isinstance(snap["licenses"].get(h), dict) else {}
    notices = rec.get("notices") if isinstance(rec.get("notices"), dict) else {}
    out = {"license": d.license(h), "devices": d.devices_of(h),
           "notices": [_notice_row(nid, n, h, editions=d.editions) for nid, n in notices.items() if isinstance(n, dict)],
           "effective": None, "catalog": None}
    if rec and security.role_allows(req.admin["role"], "guardrails.read"):
        out["effective"] = layers.effective(app.backend, snap, h, None)
        out["catalog"] = layers.catalog(app.backend)
    if security.role_allows(req.admin["role"], "audit.read"):
        out["activity"] = app.audit.query(target_type="license", target_id=h, limit=40)
    return out


def _notice_row(nid, n, license_hash=None, editions=None) -> dict:
    """editions: the edition table, for the names of the editions a notice is addressed to."""
    aud = n.get("audience") if isinstance(n.get("audience"), dict) else {}
    named = [e for e in (aud.get("editions") or []) if isinstance(e, str)] if isinstance(aud.get("editions"), list) else []
    return {"id": s(nid, 64), "title": s(n.get("title"), 200), "body": s(n.get("body"), 2400),
            "edition_labels": [str(((editions or {}).get(e) or {}).get("label") or e.title() + " Edition") for e in named],
            "severity": n.get("severity") if n.get("severity") in ("info", "warning", "critical") else "info",
            "created": s(n.get("created"), 40), "expires": s(n.get("expires"), 40) or None,
            "popup": n.get("popup") is not False, "url": s(n.get("url"), 500), "url_label": s(n.get("url_label"), 80),
            "editions": named, "license": license_hash}


@route("PATCH", "/api/licenses/" + H, perm="licenses.write", action="license.update")
def license_update(app: App, req: Req, h):
    snap = app.backend.snapshot(fresh=True)
    d = Directory(app, snap)
    body = req.body
    record_fields = [k for k in ("edition", "max_tier", "max_devices", "expires") if k in body]
    before = d.license(h) if (h in snap["licenses"] or h in snap["ledger"]) else None
    if before is None:
        raise HttpError(404, "There is no such licence.", "not_found")
    changed = {}
    if record_fields:
        need_write(app)
        find_license(app, snap, h)
        items = []
        if "edition" in body:
            if body["edition"] not in app.backend.mod.EDITIONS:
                raise HttpError(400, "Choose an edition.", "bad_edition")
            items.append("edition=" + body["edition"])
        if "max_tier" in body:
            tier = body["max_tier"] or ""
            if tier and tier not in [t["id"] for t in app.backend.tiers()]:
                raise HttpError(400, "Choose one of the listed model sizes.", "bad_tier")
            items.append("max_tier=" + (tier or "none"))
        if "max_devices" in body:
            items.append("max_devices=%d" % whole(body["max_devices"], "the device limit", 1, 10000))
        if "expires" in body:
            items.append("expires=" + (clean_date(body["expires"], "the expiry date") or "none"))
        if "max_devices" in body or "edition" in body:
            app.places.settle(snap, h)                    # who holds a place now keeps it
        app.backend.console("license", "set", h, *items)
        changed.update({k: body[k] for k in record_fields})
    meta_change = {}
    for name, getter in (("user_id", app.store.user), ("org_id", app.store.org), ("group_id", app.store.group)):
        if name in body:
            value = body[name] or None
            if value and not getter(value):
                raise HttpError(400, "That " + name[:-3] + " does not exist.", "bad_reference")
            meta_change[name] = value
    if "notes" in body:
        meta_change["notes"] = req.text("notes", 2000)
    if meta_change:
        old_meta = app.store.license_meta_of(h)
        app.store.set_license_meta(h, **meta_change)
        if "group_id" in meta_change and meta_change["group_id"] != old_meta.get("group_id"):
            need_write(app)
            find_license(app, snap, h)
            layers.sync_groups(app.backend, app.store, only_hashes=[h])
        changed.update(meta_change)
    if "label" in body:
        label = req.text("label", 200)
        with app.backend.lock:
            ledger = app.backend.ctx.ledger()
            if h not in ledger:
                raise HttpError(409, "This licence is not in the ledger, so it has no label to change.", "no_ledger")
            ledger[h]["label"] = label
            app.backend.ctx.save_ledger(ledger)
            app.backend.forget()
        changed["label"] = label
    if not changed:
        raise HttpError(400, "Nothing to change.", "empty")
    app.log(req, "license.update", "Changed licence " + (before["label"] or h[:8]) + ": " + ", ".join(sorted(changed)),
            target_type="license", target_id=h, target_label=before["label"], detail={"changed": changed})
    return {"license": Directory(app, app.backend.snapshot(fresh=True)).license(h)}


STATE_ACTIONS = {"suspend": ("licenses.write", "Suspended"), "resume": ("licenses.write", "Resumed"),
                 "revoke": ("licenses.revoke", "Revoked"), "unrevoke": ("licenses.revoke", "Un-revoked"),
                 "cancel": ("licenses.write", "Marked as cancelled")}


def _change_state(app: App, req: Req, h: str, action: str, reason: str, period_end, snap, d) -> None:
    perm, word = STATE_ACTIONS[action]
    if not security.role_allows(req.admin["role"], perm):
        raise HttpError(403, "Your role does not allow this.", "forbidden")
    find_license(app, snap, h)
    if action == "cancel":
        end = clean_date(period_end, "the last paid day")
        if not end:
            raise HttpError(400, "Enter the last paid day.", "bad_date")
        app.backend.console("license", "cancel", h, "--period-end=" + end)
    else:
        argv = ["license", action, h]
        if reason:
            argv.append("--reason=" + reason)
        app.backend.console(*argv)
    label = label_of(d, h)
    app.log(req, "license." + action, f"{word} licence {label}" + (f": {reason}" if reason else ""),
            target_type="license", target_id=h, target_label=label,
            detail={"reason": reason, "period_end": period_end if action == "cancel" else None})


@route("POST", "/api/licenses/" + H + "/state", perm="licenses.read", action="license.state")
def license_state(app: App, req: Req, h):
    need_write(app)
    action = req.body.get("action")
    if action not in STATE_ACTIONS:
        raise HttpError(400, "Unknown action.", "bad_action")
    snap = app.backend.snapshot(fresh=True)
    d = Directory(app, snap)
    _change_state(app, req, h, action, req.text("reason", 300), req.body.get("period_end"), snap, d)
    return {"license": Directory(app, app.backend.snapshot(fresh=True)).license(h)}


@route("POST", "/api/licenses/" + H + "/credits", perm="licenses.credits", action="license.credits")
def license_credits(app: App, req: Req, h):
    need_write(app)
    op = req.body.get("op")
    if op not in ("add", "remove", "set"):
        raise HttpError(400, "Choose add, remove or set.", "bad_op")
    amount = whole(req.body.get("amount"), "the number of credits", 0, 1000000000)
    snap = app.backend.snapshot(fresh=True)
    d = Directory(app, snap)
    find_license(app, snap, h)
    before = d.license(h)["credits"]["balance"]
    app.backend.console("license", "credits", h, op, str(amount))
    after = Directory(app, app.backend.snapshot(fresh=True)).license(h)
    label = label_of(d, h)
    words = {"add": f"Added {amount} credits to", "remove": f"Removed {amount} credits from",
             "set": f"Set the credits to {amount} for"}[op]
    app.log(req, "license.credits", f"{words} licence {label} (balance {before} -> {after['credits']['balance']})",
            target_type="license", target_id=h, target_label=label,
            detail={"op": op, "amount": amount, "before": before, "after": after["credits"]["balance"],
                    "note": req.text("note", 300)})
    return {"license": after}


@route("POST", "/api/licenses/" + H + "/reveal", perm="licenses.reveal", elevated=True, action="license.reveal")
def license_reveal(app: App, req: Req, h):
    key = app.backend.key_of(h)
    if not key:
        raise HttpError(404, "The key of this licence is not in the ledger of this server.", "no_key")
    d = Directory(app, app.backend.snapshot())
    app.log(req, "license.reveal", f"Looked at the key of licence {label_of(d, h)}", target_type="license",
            target_id=h, target_label=label_of(d, h))
    return {"key": key}


OS_ADMIN_HAND = "admin_center"          # role_by of a licence record: the role was set by hand here


@route("PUT", "/api/licenses/" + H + "/os-admin", perm="licenses.os_admin", elevated=True,
       action="license.os_admin")
def license_os_admin(app: App, req: Req, h):
    """"OS administrator": whoever uses the OS with this licence may change it (AI Studio, training
    the AI, menus and widgets). A computer learns it at its next licence check."""
    need_write(app)
    on = req.body.get("on")
    if not isinstance(on, bool):
        raise HttpError(400, "OS administrator is on or off.", "bad_value")
    snap = app.backend.snapshot(fresh=True)
    d = Directory(app, snap)
    rec = find_license(app, snap, h)
    before = app.backend.mod.license_role(rec)
    if bool(before) == on and (on or rec.get("role") is None) and rec.get("role_by") == OS_ADMIN_HAND:
        raise HttpError(400, "Nothing to change.", "empty")
    if rec.get("issued") is not True:
        raise HttpError(409, "This licence is not published yet. Publish it first (Settings, Publish the ledger).",
                        "unpublished")
    # Both fields in one write: without role_by the website takes the role for its own old one and
    # puts back what follows from the owner's account. A super administrator stays one.
    app.backend.patch(app.backend.mod.lic_path(h), {"role": (before or "admin") if on else None,
                                                    "role_by": OS_ADMIN_HAND})
    app.backend.console("license", "os-admin", h, "on" if on else "off")
    label = label_of(d, h)
    app.log(req, "license.os_admin", f"Made licence {label} an OS administrator" if on
            else f"Took OS administrator away from licence {label}",
            target_type="license", target_id=h, target_label=label,
            detail={"before": before, "after": "admin" if on else ""})
    return {"license": Directory(app, app.backend.snapshot(fresh=True)).license(h)}


@route("PUT", "/api/licenses/" + H + "/layer", perm="guardrails.write", action="license.guardrails")
def license_layer(app: App, req: Req, h):
    need_write(app)
    need_redteam(app, req)
    layer = layers.clean_layer(app.backend, req.body.get("layer"), actor=_actor(req))
    snap = app.backend.snapshot(fresh=True)
    rec = find_license(app, snap, h)
    before = layers.read_layer(app.backend, rec)
    layers.write_license(app.backend, h, layer)
    d = Directory(app, snap)
    app.log(req, "license.guardrails", f"Changed the guardrails of licence {label_of(d, h)}",
            target_type="license", target_id=h, target_label=label_of(d, h),
            detail={"before": before, "after": layer})
    return {"effective": layers.effective(app.backend, app.backend.snapshot(fresh=True), h, None)}


@route("POST", "/api/licenses/bulk", perm="licenses.read", action="license.bulk")
def licenses_bulk(app: App, req: Req):
    need_write(app)
    hashes = [h for h in (req.body.get("hashes") or []) if isinstance(h, str) and HASH_RE.fullmatch(h)]
    hashes = list(dict.fromkeys(hashes))
    if not hashes:
        raise HttpError(400, "Choose at least one licence.", "empty")
    if len(hashes) > 1000:
        raise HttpError(400, "Choose at most 1,000 licences at a time.", "too_many")
    action = req.body.get("action")
    snap = app.backend.snapshot(fresh=True)
    d = Directory(app, snap)
    done, failed = [], []
    role = req.admin["role"]
    if action in STATE_ACTIONS:
        reason = req.text("reason", 300)
        for h in hashes:
            try:
                _change_state(app, req, h, action, reason, req.body.get("period_end"), snap, d)
                done.append(h)
            except (HttpError, BackendError) as exc:
                failed.append({"hash": h, "why": getattr(exc, "message", str(exc))})
    elif action == "credits":
        if not security.role_allows(role, "licenses.credits"):
            raise HttpError(403, "Your role does not allow this.", "forbidden")
        amount = whole(req.body.get("amount"), "the number of credits", 1, 1000000000)
        for h in hashes:
            try:
                find_license(app, snap, h)
                app.backend.console("license", "credits", h, "add", str(amount))
                app.log(req, "license.credits", f"Added {amount} credits to licence {label_of(d, h)}",
                        target_type="license", target_id=h, target_label=label_of(d, h),
                        detail={"op": "add", "amount": amount, "bulk": True})
                done.append(h)
            except (HttpError, BackendError) as exc:
                failed.append({"hash": h, "why": getattr(exc, "message", str(exc))})
    elif action in ("group", "org"):
        if not security.role_allows(role, "licenses.write"):
            raise HttpError(403, "Your role does not allow this.", "forbidden")
        value = req.body.get("value") or None
        getter = app.store.group if action == "group" else app.store.org
        if value and not getter(value):
            raise HttpError(400, f"That {'group' if action == 'group' else 'organisation'} does not exist.",
                            "bad_reference")
        if action == "group":
            missing = [h for h in hashes if h not in snap["licenses"]]
            if missing:
                raise HttpError(409, f"{len(missing)} of the chosen licences are not in the database yet.",
                                "unpublished")
        for h in hashes:
            app.store.set_license_meta(h, **{action + "_id": value})
            done.append(h)
        if action == "group":
            layers.sync_groups(app.backend, app.store, only_hashes=hashes)
        app.log(req, "license.update", f"Assigned {len(done)} licence(s) to a "
                                         f"{'group' if action == 'group' else 'organisation'}",
                detail={"hashes": done[:200], action: value})
    else:
        raise HttpError(400, "Unknown action.", "bad_action")
    return {"done": len(done), "failed": failed}


@route("POST", "/api/licenses/enforce-devices", perm="devices.write", action="license.enforce_devices")
def licenses_enforce(app: App, req: Req):
    need_write(app)
    h = req.body.get("hash")
    argv = ["license", "enforce-devices"]
    if h:
        if not HASH_RE.fullmatch(str(h)):
            raise HttpError(400, "That is not a licence.", "bad_hash")
        argv.append(h)
    text = app.backend.console(*argv)
    blocked = sum(int(m) for m in re.findall(r"blocked (\d+) device", text))
    app.log(req, "license.enforce_devices", f"Blocked the devices over the limit: {blocked} device(s)",
            target_type="license" if h else "", target_id=h or "", detail={"blocked": blocked})
    return {"blocked": blocked}


# --------------------------------------------------------------------------- #
# Devices
# --------------------------------------------------------------------------- #

@route("GET", "/api/devices", perm="devices.read")
def devices_list(app: App, req: Req):
    snap = snap_of(app, req)
    d = Directory(app, snap)
    rows = []
    for h in snap["licenses"]:
        lic = None
        for row in d.devices_of(h):
            if lic is None:
                lic = d.license(h)
            row["license"] = {"hash": h, "label": lic["label"], "edition": lic["edition"],
                              "edition_label": lic["edition_label"], "state": lic["state"]}
            row["org"] = lic["org"]
            row["group"] = lic["group"]
            rows.append(row)
    rows.sort(key=lambda r: r["last_checkin"] or r["activated"] or "", reverse=True)
    return {"devices": rows, "errors": snap["errors"], "device_data": app.backend.mode() != "export"}


def _device(app: App, snap: dict, d: Directory, h: str, machine: str) -> dict:
    find_license(app, snap, h)
    row = next((r for r in d.devices_of(h) if r["machine"] == machine), None)
    if row is None:
        raise HttpError(404, "This licence has no such device.", "not_found")
    return row


@route("GET", "/api/devices/" + H + "/" + M, perm="devices.read")
def device_get(app: App, req: Req, h, machine):
    snap = snap_of(app, req)
    d = Directory(app, snap)
    row = _device(app, snap, d, h, machine)
    out = {"device": row, "license": d.license(h), "effective": None, "catalog": None, "events": None}
    if security.role_allows(req.admin["role"], "guardrails.read"):
        out["effective"] = layers.effective(app.backend, snap, h, machine)
        out["catalog"] = layers.catalog(app.backend)
    if security.role_allows(req.admin["role"], "audit.read"):
        out["activity"] = app.audit.query(target_type="device", target_id=f"{h}/{machine}", limit=30)
    rec = snap["licenses"].get(h) or {}
    actions = rec.get("actions") if isinstance(rec.get("actions"), dict) else {}
    out["actions"] = [{"id": s(aid, 64), "type": s(a.get("type"), 32), "created": s(a.get("created"), 40),
                       "expires": s(a.get("expires"), 40), "machine": s(a.get("machine"), 24)}
                      for aid, a in actions.items() if isinstance(a, dict)
                      and a.get("machine") in (None, "", machine)]
    return out


@route("PATCH", "/api/devices/" + H + "/" + M, perm="devices.write", action="device.update")
def device_update(app: App, req: Req, h, machine):
    snap = app.backend.snapshot()
    d = Directory(app, snap)
    _device(app, snap, d, h, machine)
    fields = {}
    if "name" in req.body:
        fields["name"] = req.text("name", 80)
    if "notes" in req.body:
        fields["notes"] = req.text("notes", 2000)
    if not fields:
        raise HttpError(400, "Nothing to change.", "empty")
    app.store.set_device_meta(h, machine, **fields)
    app.log(req, "device.update", f"Changed the name or notes of device {fields.get('name') or machine[:8]}",
            target_type="device", target_id=f"{h}/{machine}", target_label=fields.get("name") or machine[:8],
            detail={"changed": fields})
    return {"ok": True}


@route("POST", "/api/devices/" + H + "/" + M + "/state", perm="devices.write", action="device.state")
def device_state(app: App, req: Req, h, machine):
    need_write(app)
    action = req.body.get("action")
    snap = app.backend.snapshot(fresh=True)
    d = Directory(app, snap)
    row = _device(app, snap, d, h, machine)
    name = row["name"] or machine[:8]
    if action in ("block", "unblock"):
        app.backend.console("license", "devices", h, action, machine)
        app.log(req, "device." + action, ("Blocked" if action == "block" else "Unblocked") + f" device {name}"
                + (": " + req.text("reason", 300) if req.text("reason", 300) else ""),
                target_type="device", target_id=f"{h}/{machine}", target_label=name,
                detail={"license": h, "reason": req.text("reason", 300)})
    elif action == "remove":
        # Frees the seat (places.py). A machine that is not blocked can take one again with the key.
        try:
            gone = app.places.remove(h, machine, by_team=True)
        except LookupError:
            raise HttpError(404, "This licence has no such device.", "not_found") from None
        app.log(req, "device.remove", f"Removed device {name} from licence {label_of(d, h)} (its seat is free"
                + ("; it stays blocked)" if gone["blocked"] else ")"),
                target_type="device", target_id=f"{h}/{machine}", target_label=name, detail={"license": h})
    else:
        raise HttpError(400, "Unknown action.", "bad_action")
    return {"ok": True}


ACTION_TYPES = {"sync": "Sync now", "update_check": "Check for updates", "diagnostics": "Send diagnostics"}


@route("POST", "/api/devices/" + H + "/" + M + "/action", perm="devices.write", action="device.action")
def device_action(app: App, req: Req, h, machine):
    need_write(app)
    kind = req.body.get("type")
    if kind not in ACTION_TYPES:
        raise HttpError(400, "Unknown action.", "bad_action")
    snap = app.backend.snapshot(fresh=True)
    d = Directory(app, snap)
    row = _device(app, snap, d, h, machine)
    now = datetime.now(timezone.utc)
    aid = "a-" + now.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
    action = {"type": kind, "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "machine": machine,
              "expires": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    # Old actions of this licence are cleared out as new ones are added.
    rec = snap["licenses"].get(h) or {}
    update = {aid: action}
    hub = app.backend.mod.hub()
    for old_id, old in (rec.get("actions") or {}).items() if isinstance(rec.get("actions"), dict) else []:
        t = hub.parse_time(old.get("expires")) if isinstance(old, dict) else None
        if t is None or t < time.time():
            update[old_id] = None
    app.backend.patch(app.backend.mod.lic_path(h, "actions"), update)
    name = row["name"] or machine[:8]
    app.log(req, "device.action", f"Sent '{ACTION_TYPES[kind]}' to device {name}", target_type="device",
            target_id=f"{h}/{machine}", target_label=name, detail={"type": kind, "id": aid})
    return {"id": aid, "note": "The device runs it the next time it is connected (within seconds when it is "
                               "online now). It needs OS version with per-device actions; an older OS runs it "
                               "on every device of the licence."}


@route("PUT", "/api/devices/" + H + "/" + M + "/layer", perm="guardrails.write", action="device.guardrails")
def device_layer(app: App, req: Req, h, machine):
    need_write(app)
    need_redteam(app, req)
    layer = layers.clean_layer(app.backend, req.body.get("layer"), actor=_actor(req))
    snap = app.backend.snapshot(fresh=True)
    d = Directory(app, snap)
    row = _device(app, snap, d, h, machine)
    rec = snap["licenses"].get(h) or {}
    entry = (rec.get("devices") or {}).get(machine) if isinstance(rec.get("devices"), dict) else {}
    before = layers.read_layer(app.backend, entry)
    layers.write_device(app.backend, h, machine, layer)
    name = row["name"] or machine[:8]
    app.log(req, "device.guardrails", f"Changed the guardrails of device {name}", target_type="device",
            target_id=f"{h}/{machine}", target_label=name, detail={"before": before, "after": layer, "license": h})
    return {"effective": layers.effective(app.backend, app.backend.snapshot(fresh=True), h, machine)}


# --------------------------------------------------------------------------- #
# Guardrails for every device, and the overview of who carries their own
# --------------------------------------------------------------------------- #

@route("GET", "/api/guardrails", perm="guardrails.read")
def guardrails_get(app: App, req: Req):
    snap = snap_of(app, req)
    d = Directory(app, snap)
    config = snap["config"]
    kill = config.get("kill") if isinstance(config.get("kill"), dict) else {}
    hub = app.backend.mod.hub()
    overrides = {"licenses": [], "devices": []}
    for h, rec in snap["licenses"].items():
        own = layers.read_layer(app.backend, rec)
        if own:
            overrides["licenses"].append({"hash": h, "label": label_of(d, h), "parts": sorted(own)})
        for machine, entry in (rec.get("devices") or {}).items() if isinstance(rec.get("devices"), dict) else []:
            part = layers.read_layer(app.backend, entry)
            if part and MACHINE_RE.fullmatch(str(machine)):
                dm = d.device_meta.get((h, machine)) or {}
                overrides["devices"].append({"hash": h, "machine": machine, "name": dm.get("name") or "",
                                             "license_label": label_of(d, h), "parts": sorted(part)})
    return {
        "layer": layers.read_layer(app.backend, {"policy": snap["policy"], "guardrails": snap["guardrails"]}),
        "catalog": layers.catalog(app.backend),
        "signed": {
            "published": bool(config), "rev": config.get("rev"), "issued": s(config.get("issued"), 40),
            "kill": {k: kill.get(k) is True for k in ("cloud", "byo", "downloads")},
            "min_version": s(config.get("min_version"), 40),
            "features": {k: v for k, v in hub.flatten_features(config.get("features")).items()
                         if k in layers.FEATURES and isinstance(v, bool)},
        },
        "editions": _edition_rows(app, snap, d),
        "tiers": [{"id": t["id"], "label": t.get("label") or t["id"]} for t in app.backend.tiers()],
        "groups": [_group_row(d, g) for g in d.groups.values()],
        "overrides": overrides,
        "signing": app.backend.signing(),
        "counts": {"licenses": len(snap["licenses"]),
                   "devices": sum(len(v) for v in snap["activations"].values() if isinstance(v, dict))},
    }


def _edition_rows(app: App, snap: dict, d) -> list:
    """Each edition as the Guardrails page shows it: what it includes, its own layer (scan
    targets, AI rules, configuration) and how many licences and devices follow it."""
    licences = {k: 0 for k in d.editions}
    devices = dict(licences)
    for h, rec in snap["licenses"].items():
        if not isinstance(rec, dict) or not (rec.get("issued") or rec.get("edition")):
            continue
        edition = rec.get("edition") if rec.get("edition") in d.editions else "student"
        licences[edition] += 1
        acts = snap["activations"].get(h)
        devices[edition] += len(acts) if isinstance(acts, dict) else 0
    rows = []
    for k, v in d.editions.items():
        layer = layers.read_layer(app.backend, layers.edition_node(d.editions, k))
        rows.append({"id": k, "label": app.backend.edition_name(k, d.editions), "rank": v.get("rank"),
                     "max_tier": v.get("max_tier"), "max_devices": v.get("max_devices"),
                     "features": {f: v.get("features", {}).get(f) for f in layers.FEATURES},
                     "layer": layer, "parts": sorted(layer),
                     "licenses": licences[k], "devices": devices[k]})
    rows.sort(key=lambda r: (r["rank"] if isinstance(r["rank"], int) else 0, r["id"]))
    return rows


@route("PUT", "/api/guardrails/layer", perm="guardrails.global", action="guardrails.global")
def guardrails_global(app: App, req: Req):
    need_write(app)
    layer = layers.clean_layer(app.backend, req.body.get("layer"), parts=("policy", "guardrails"))
    snap = app.backend.snapshot(fresh=True)
    before = layers.read_layer(app.backend, {"policy": snap["policy"], "guardrails": snap["guardrails"]})
    layers.write_global(app.backend, layer)
    app.log(req, "guardrails.global", "Changed the guardrails of every device", target_type="global",
            target_id="guardrails", target_label="All devices", detail={"before": before, "after": layer})
    return {"layer": layer}


def _config_set(app: App, items: dict) -> None:
    """Publish a new signed config with these dotted settings changed (None removes one)."""
    need_write(app)
    need_signing(app)
    if not app.backend.snapshot(fresh=True)["config"]:
        raise HttpError(409, "No signed configuration is published yet. Publish the first one under Settings.",
                        "no_config")
    app.backend.console("config", "set", *[f"{name}={json.dumps(value)}" for name, value in items.items()])


@route("PUT", "/api/guardrails/switches", perm="config.sign", elevated=True, action="config.switches")
def guardrails_switches(app: App, req: Req):
    body, items = req.body, {}
    kill = body.get("kill")
    if isinstance(kill, dict):
        for name in ("cloud", "byo", "downloads"):
            if name in kill:
                if not isinstance(kill[name], bool):
                    raise HttpError(400, "A switch is on or off.", "bad_value")
                items[f"kill.{name}"] = kill[name]
    if "min_version" in body:
        version = (body["min_version"] or "").strip() if isinstance(body["min_version"], (str, type(None))) else None
        if version is None or (version and not re.fullmatch(r"\d{1,4}(\.\d{1,4}){1,3}", version)):
            raise HttpError(400, "The minimum version must look like 1.0.2", "bad_version")
        items["min_version"] = version or None
    feats = body.get("features")
    if isinstance(feats, dict):
        for name, value in feats.items():
            if name not in layers.FEATURES or not (value is None or isinstance(value, bool)):
                raise HttpError(400, "Unknown capability or value.", "bad_value")
            items["features." + name] = value
    if not items:
        raise HttpError(400, "Nothing to change.", "empty")
    _config_set(app, items)
    app.log(req, "config.switches", "Published signed global switches: " + ", ".join(sorted(items)),
            target_type="global", target_id="config", target_label="Signed configuration", detail={"set": items})
    return {"ok": True}


@route("PUT", "/api/guardrails/editions/([a-z]{3,16})", perm="config.sign", elevated=True, action="config.edition")
def guardrails_edition(app: App, req: Req, edition):
    if edition not in app.backend.mod.EDITIONS:
        raise HttpError(404, "There is no such edition.", "not_found")
    body, items = req.body, {}
    editions = app.backend.editions(app.backend.snapshot(fresh=True))
    before = layers.read_layer(app.backend, layers.edition_node(editions, edition))
    if "label" in body:
        items[f"editions.{edition}.label"] = layers.clean_edition_name(body["label"], editions, edition)
    if "max_tier" in body:
        if body["max_tier"] not in [t["id"] for t in app.backend.tiers()]:
            raise HttpError(400, "Choose one of the listed model sizes.", "bad_tier")
        items[f"editions.{edition}.max_tier"] = body["max_tier"]
    if "max_devices" in body:
        items[f"editions.{edition}.max_devices"] = whole(body["max_devices"], "the device limit", 1, 10000)
        app.places.settle_all(app.backend.snapshot())     # licences without a number of their own follow this one
    feats = body.get("features")
    if isinstance(feats, dict):
        for name, value in feats.items():
            if name not in layers.FEATURES or not isinstance(value, bool):
                raise HttpError(400, "Unknown capability or value.", "bad_value")
            items[f"editions.{edition}.features.{name}"] = value
    layer = None
    if "layer" in body:
        # The edition's own level: scan targets, AI rules and configuration for every licence of
        # this edition. What it includes (capabilities) is "features" above, not part of this.
        layer = layers.clean_layer(app.backend, body["layer"], parts=layers.EDITION_PARTS)
        if layer != before:
            items.update(layers.edition_items(edition, layer))
    if not items:
        raise HttpError(400, "Nothing to change.", "empty")
    _config_set(app, items)
    name = app.backend.edition_name(edition)                  # after publishing: it may be the new name
    detail = {"set": {k: v for k, v in items.items() if k.rsplit(".", 1)[-1] not in layers.EDITION_PARTS}}
    if layer is not None and layer != before:
        detail.update(before=before, after=layer)
    app.log(req, "config.edition", f"Published signed changes to the {name}", target_type="global",
            target_id="edition/" + edition, target_label=name, detail=detail)
    return {"ok": True}


@route("POST", "/api/guardrails/check", perm="guardrails.read")
def guardrails_check(app: App, req: Req):
    h, machine = req.body.get("hash"), req.body.get("machine") or None
    target = req.text("target", 300)
    if not target:
        raise HttpError(400, "Enter a domain, an address or a URL.", "empty")
    snap = app.backend.snapshot()
    if h:
        if not HASH_RE.fullmatch(str(h)) or h not in snap["licenses"]:
            raise HttpError(404, "There is no such licence.", "not_found")
        if machine and not MACHINE_RE.fullmatch(str(machine)):
            raise HttpError(404, "There is no such device.", "not_found")
        return layers.check_target(app.backend, snap, h, machine, target)
    # No licence chosen: the answer for a device that carries nothing but the layer for every
    # device and, when an edition is named, that edition's.
    pol = app.backend.mod.policy_module()
    stack = [("global", snap["policy"] if isinstance(snap["policy"], dict) else {})]
    edition = req.body.get("edition") or None
    if edition:
        editions = app.backend.editions(snap)
        if edition not in editions:
            raise HttpError(404, "There is no such edition.", "not_found")
        stack.append(("edition", layers.edition_node(editions, edition)["policy"]))
    eff = pol.merge_policies([p for _, p in stack])
    decision = pol.check_target(target, eff)
    where = []
    if decision.rule:
        for name, part in stack:
            rules = layers._canon(app.backend.mod, list(app.backend.mod.as_list(part.get("allow")))
                                  + list(app.backend.mod.as_list(part.get("block"))))
            if decision.rule in rules:
                where.append(name)
    return {"target": decision.target or target, "allowed": decision.allowed, "reason": decision.reason,
            "rule": decision.rule, "from": where or (["global"] if decision.rule and not edition else []),
            "mode": eff["mode"], "enforcement": eff["enforcement"]}
