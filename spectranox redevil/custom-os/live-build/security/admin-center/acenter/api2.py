"""The console's pages, part two: the overview, notices, models and updates, device reports, the
audit log, administrators and roles, and the settings of the console itself."""
from __future__ import annotations

import json
import re
import secrets
import time
from datetime import datetime, timezone

from . import VERSION, audience as audience_mod, layers, security
from .api import (Directory, H, ID, _notice_row, clean_date, find_license, label_of, need_signing, need_write, s,
                  snap_of, whole)
from .app import App, HttpError, Reply, Req, route
from .backend import HASH_RE, MACHINE_RE, BackendError
from .store import now_iso
from . import api7

NOTICE_ID = "([A-Za-z0-9_-]{1,64})"
ARTIFACT = "([A-Za-z0-9_-]{1,200})"
ATTENTION_KINDS = ("integrity_mismatch", "scope_violation", "license_unknown_activation_attempt",
                   "license_revoked_activation_attempt", "license_expired_activation_attempt", "client_error",
                   "control_doc_rejected", "update_failed")
KIND_LABELS = {
    "unseal": "System started", "license_activated": "Licence activated",
    "license_unknown_activation_attempt": "Activation tried with an unknown key",
    "license_revoked_activation_attempt": "Activation tried with a revoked key",
    "license_expired_activation_attempt": "Activation tried with an expired key",
    "activation_blocked": "Activation could not reach the server", "license_revoked": "Device found its licence revoked",
    "integrity_mismatch": "System files changed (integrity check failed)",
    "update_applied": "Update installed", "update_failed": "Update failed",
    "scope_violation": "Scan outside the permitted targets refused", "client_error": "Error report",
    "feedback": "Feedback from a user", "presence": "Check-in", "diagnostics": "Diagnostics snapshot",
    "control_doc_rejected": "Signed document rejected by a device", "settings_changed": "AI settings changed",
}


# --------------------------------------------------------------------------- #
# Overview
# --------------------------------------------------------------------------- #

def _event_counts(app: App) -> dict:
    """How many of the kinds that need attention arrived in the last 7 days (kept one minute)."""
    cached = app._events_cache.get("counts")
    if cached and time.time() - cached[0] < 60:
        return cached[1]
    hub = app.backend.mod.hub()
    since = time.time() - 7 * 86400
    counts, problem = {}, ""
    try:
        kinds = app.backend.event_kinds()
        for kind in ATTENTION_KINDS:
            if kind not in kinds:
                continue
            rows = app.backend.events(kind, 200)
            n = sum(1 for r in rows if (hub.parse_time(r["ts"]) or 0) >= since)
            if n:
                counts[kind] = n
    except BackendError as exc:
        problem = str(exc)
    result = {"counts": counts, "problem": problem}
    app._events_cache["counts"] = (time.time(), result)
    return result


@route("GET", "/api/overview")
def overview(app: App, req: Req):
    snap = snap_of(app, req)
    d = Directory(app, snap)
    role = req.admin["role"]
    out = {"service": app.service_summary(), "errors": snap["errors"], "generated": now_iso()}
    lic_rows = [d.license(h) for h in d.hashes()]
    if security.role_allows(role, "licenses.read"):
        by_state, by_edition = {}, {}
        seats_total = seats_used = 0
        expiring, over = [], []
        hub = app.backend.mod.hub()
        soon = time.time() + 30 * 86400
        for r in lic_rows:
            by_state[r["state"]] = by_state.get(r["state"], 0) + 1
            by_edition.setdefault(r["edition"], {"label": r["edition_label"], "total": 0, "active": 0})
            by_edition[r["edition"]]["total"] += 1
            if r["state"] in ("active", "cancelled"):
                by_edition[r["edition"]]["active"] += 1
                seats_total += r["max_devices"]
                seats_used += r["places"]
                t = hub.parse_time(r["expires"]) if r["expires"] else None
                if t is not None and t <= soon:
                    expiring.append({"hash": r["hash"], "label": r["label"], "expires": r["expires"]})
            if r["over_limit"]:
                over.append({"hash": r["hash"], "label": r["label"], "active": r["devices"]["active"],
                             "limit": r["max_devices"]})
        out["licenses"] = {"total": len(lic_rows), "by_state": by_state, "by_edition": by_edition,
                           "seats": {"total": seats_total, "used": seats_used},
                           "expiring": sorted(expiring, key=lambda x: x["expires"])[:10], "over_limit": over[:10],
                           "credits": sum(r["credits"]["balance"] for r in lic_rows if r["state"] == "active")}
    if security.role_allows(role, "devices.read"):
        health = {"recent": 0, "quiet": 0, "silent": 0, "never": 0}
        total = blocked = unregistered = custom = 0
        versions = {}
        for h in snap["licenses"]:
            for row in d.devices_of(h):
                if not row["is_activated"]:
                    continue
                total += 1
                health[row["checkin"]] += 1
                blocked += row["blocked"]
                unregistered += not row["registered"]
                custom += row["has_layer"]
                if row["version"]:
                    versions[row["version"]] = versions.get(row["version"], 0) + 1
        out["devices"] = {"total": total, "health": health, "blocked": blocked, "unregistered": unregistered,
                          "custom_guardrails": custom, "versions": versions,
                          "device_data": app.backend.mode() != "export"}
    if security.role_allows(role, "directory.read"):
        users = list(d.users.values())
        out["users"] = {"total": len(users), "registered": sum(1 for u in users if u["pw_hash"]),
                        "disabled": sum(1 for u in users if u["status"] != "active"),
                        "orgs": len(d.orgs), "groups": len(d.groups)}
    if security.role_allows(role, "reports.read"):
        ev = _event_counts(app)
        out["reports"] = {"last_7_days": [{"kind": k, "label": KIND_LABELS.get(k, k), "count": n}
                                          for k, n in ev["counts"].items()], "problem": ev["problem"]}
    if security.role_allows(role, "guardrails.read"):
        g = layers.read_layer(app.backend, {"policy": snap["policy"], "guardrails": snap["guardrails"]})
        kill = snap["config"].get("kill") if isinstance(snap["config"].get("kill"), dict) else {}
        out["guardrails"] = {"scan_mode": (g.get("policy") or {}).get("mode") or "open",
                             "blocked_targets": len((g.get("policy") or {}).get("block") or []),
                             "tool_rules": len((g.get("guardrails") or {}).get("tools") or {}),
                             "locks": len((g.get("guardrails") or {}).get("locks") or {}),
                             "kill": [k for k in ("cloud", "byo", "downloads") if kill.get(k) is True],
                             "config_published": bool(snap["config"])}
    if security.role_allows(role, "audit.read"):
        out["activity"] = app.audit.query(limit=8)
    return out


# --------------------------------------------------------------------------- #
# Notices
# --------------------------------------------------------------------------- #

@route("GET", "/api/notices", perm="licenses.read")
def notices_list(app: App, req: Req):
    snap = snap_of(app, req)
    d = Directory(app, snap)
    rows = [_notice_row(nid, n, editions=d.editions) for nid, n in snap["notices"].items() if isinstance(n, dict)]
    for h, rec in snap["licenses"].items():
        for nid, n in (rec.get("notices") or {}).items() if isinstance(rec.get("notices"), dict) else []:
            if isinstance(n, dict):
                row = _notice_row(nid, n, h, editions=d.editions)
                row["license_label"] = label_of(d, h)
                rows.append(row)
    rows.sort(key=lambda r: r["created"], reverse=True)
    trusted = snap["config"].get("trusted_link_hosts")
    # Notices for some groups or one person: kept by this console, sent through the website.
    from .api9 import audience_choices, audience_view
    today = app.notices.today()
    targeted = [{"id": n["id"], "title": n["title"], "body": n["body"], "severity": n["severity"],
                 "created": n["created"], "expires": app.notices.expires(n), "ends": n["ends"] or None,
                 "popup": bool(n["popup"]), "url": n["url"], "url_label": n["url_label"], "targeted": True,
                 "audience": audience_view(app, d, audience_mod.load(n["audience"])),
                 "state": app.notices.state(n, today), "ended_at": n["ended_at"] or None, "ended_by": n["ended_by"],
                 "created_by": n["created_by"]} for n in app.notices.rows()]
    return {"notices": rows, "targeted": targeted,
            "choices": audience_choices(app, d) if security.role_allows(req.admin["role"], "notices.write") else None,
            "editions": [{"id": k, "label": app.backend.edition_name(k, d.editions)} for k in d.editions],
            "trusted_link_hosts": [x for x in trusted if isinstance(x, str)] if isinstance(trusted, list) else [],
            "limits": {"title": app.backend.mod.TITLE_LIMIT, "body": app.backend.mod.BODY_LIMIT}}


@route("POST", "/api/notices", perm="notices.write", action="notice.post")
def notice_post(app: App, req: Req):
    aud = req.body.get("audience")
    if isinstance(aud, dict) and aud.get("kind") != "all":
        # For some groups or one person: not through the licence database, which is the same for
        # everybody, but kept here and passed on by the website to each computer it is for.
        from .api9 import guard
        if req.body.get("license") or req.body.get("editions"):
            raise HttpError(400, "Choose one: groups or a person, or editions, or one licence.", "bad_scope")
        row = guard(app.notices.post, req.body, req.admin["email"])
        kept = audience_mod.load(row["audience"])
        app.log(req, "notice.post", f"Posted the notice '{row['title']}' to {app.audiences.words(kept)}",
                target_type="notice", target_id=row["id"], target_label=row["title"],
                detail={"severity": row["severity"], "audience": kept, "ends": row["ends"] or None, "url": row["url"],
                        "through": "website"})
        return {"id": row["id"], "targeted": True}
    need_write(app)
    m = app.backend.mod
    title, body = req.text("title", m.TITLE_LIMIT), req.text("body", m.BODY_LIMIT)
    if not title or not body:
        raise HttpError(400, "A notice needs a title and a text.", "empty")
    severity = req.body.get("severity") or "info"
    if severity not in m.SEVERITIES:
        raise HttpError(400, "Choose a severity.", "bad_severity")
    argv = ["notice", "post", "--title=" + title, "--body=" + body, "--severity=" + severity]
    h = req.body.get("license") or None
    editions = req.body.get("editions") or []
    if h:
        if not HASH_RE.fullmatch(str(h)):
            raise HttpError(400, "That is not a licence.", "bad_hash")
        find_license(app, app.backend.snapshot(fresh=True), h)
        argv.append("--license=" + h)
    elif editions:
        if not isinstance(editions, list) or any(e not in m.EDITIONS for e in editions):
            raise HttpError(400, "Choose from the listed editions.", "bad_edition")
        argv += ["--edition", *editions]
    days = req.body.get("days")
    if days not in (None, ""):
        argv.append("--days=%d" % whole(days, "the number of days", 1, 3650))
    url = req.text("url", 500)
    if url:
        if not url.startswith("https://"):
            raise HttpError(400, "The link must start with https://", "bad_url")
        argv.append("--url=" + url)
        label = req.text("url_label", 60)
        if label:
            argv.append("--url-label=" + label)
    if req.body.get("popup") is False:
        argv.append("--no-popup")
    text = app.backend.console(*argv)
    found = re.search(r"notice (\S+) posted", text)
    audience = "one licence" if h else (", ".join(app.backend.edition_name(e) for e in editions) if editions
                                        else "every device")
    app.log(req, "notice.post", f"Posted the notice '{title}' to {audience}", target_type="notice",
            target_id=found.group(1) if found else "", target_label=title,
            detail={"severity": severity, "license": h, "editions": editions, "days": days, "url": url})
    return {"id": found.group(1) if found else None}


@route("DELETE", "/api/notices/" + NOTICE_ID, perm="notices.write", action="notice.remove")
def notice_remove(app: App, req: Req, nid):
    if req.q("targeted") == "1":
        from .api9 import guard
        row = guard(app.notices.take_back, nid, req.admin["email"])
        app.log(req, "notice.remove", f"Took back the notice '{row['title']}'", target_type="notice", target_id=nid,
                target_label=row["title"], detail={"audience": audience_mod.load(row["audience"]), "through": "website"})
        return {"ok": True}
    need_write(app)
    h = req.q("license")
    argv = ["notice", "remove", nid]
    if h:
        if not HASH_RE.fullmatch(h):
            raise HttpError(400, "That is not a licence.", "bad_hash")
        argv.append("--license=" + h)
    app.backend.console(*argv)
    app.log(req, "notice.remove", f"Took back the notice {nid}", target_type="notice", target_id=nid,
            detail={"license": h or None})
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Models, OS updates and download links (published with the console; shown and re-linked here)
# --------------------------------------------------------------------------- #

@route("GET", "/api/catalog", perm="licenses.read")
def catalog_get(app: App, req: Req):
    snap = snap_of(app, req)
    editions = app.backend.editions(snap)
    hub = app.backend.mod.hub()
    links = snap["links"]
    models = []
    cat = snap["catalog"]
    for mid, entry in (cat.get("models") or {}).items() if isinstance(cat.get("models"), dict) else []:
        if not isinstance(entry, dict):
            continue
        files = [f for f in (entry.get("files") or []) if isinstance(f, dict)]
        first = files[0] if files else {}
        artifact = hub.artifact_id("model", mid, str(entry.get("version") or ""), str(first.get("name") or ""))
        models.append({"id": s(mid, 64), "title": s(entry.get("title"), 160), "tier": s(entry.get("tier"), 16),
                       "version": s(entry.get("version"), 64), "released": s(entry.get("released"), 40),
                       "gated": entry.get("gated") is True, "edition_min": s(entry.get("edition_min"), 16),
                       "reach": app.backend.edition_reach(s(entry.get("edition_min"), 16) or "student", editions),
                       "size": first.get("size") if isinstance(first.get("size"), int) else None,
                       "file": s(first.get("name"), 200), "artifact": artifact,
                       "urls": [u for u in (first.get("urls") or []) if isinstance(u, str)],
                       "mirrors": [u for u in app.backend.mod.as_list(links.get(artifact)) if isinstance(u, str)]})
    releases = []
    for channel, body in snap["releases"].items():
        if not body:
            continue
        artifact = hub.artifact_id("os", str(body.get("version") or ""))
        rollout = body.get("rollout") if isinstance(body.get("rollout"), dict) else {}
        releases.append({"channel": s(channel, 32), "version": s(body.get("version"), 40), "rev": body.get("rev"),
                         "published": s(body.get("published"), 40), "notes": s(body.get("notes"), 2400),
                         "mandatory": body.get("mandatory") is True, "rollout": rollout.get("percent"),
                         "size": body.get("size") if isinstance(body.get("size"), int) else None,
                         "artifact": artifact,
                         "urls": [u for u in (body.get("urls") or []) if isinstance(u, str)],
                         "mirrors": [u for u in app.backend.mod.as_list(links.get(artifact)) if isinstance(u, str)]})
    return {"models": models, "releases": releases,
            "catalog": {"rev": cat.get("rev"), "issued": s(cat.get("issued"), 40)},
            "links": {s(k, 200): [u for u in app.backend.mod.as_list(v) if isinstance(u, str)]
                      for k, v in links.items()},
            "tiers": [{"id": t["id"], "label": t.get("label") or t["id"]} for t in app.backend.tiers()]}


@route("PUT", "/api/links/" + ARTIFACT, perm="config.sign", action="links.set")
def links_set(app: App, req: Req, artifact):
    need_write(app)
    urls = req.body.get("urls")
    if not isinstance(urls, list) or not urls or len(urls) > 20 or not all(isinstance(u, str) for u in urls):
        raise HttpError(400, "Give one to twenty addresses.", "bad_urls")
    urls = [u.strip() for u in urls if u.strip()]
    if any(not u.startswith("https://") or re.search(r"\s", u) for u in urls) or not urls:
        raise HttpError(400, "Every address must start with https://", "bad_urls")
    app.backend.console("links", "set", artifact, *urls)
    app.log(req, "links.set", f"Set the download addresses of {artifact}", target_type="artifact",
            target_id=artifact, detail={"urls": urls})
    return {"ok": True}


@route("DELETE", "/api/links/" + ARTIFACT, perm="config.sign", action="links.remove")
def links_remove(app: App, req: Req, artifact):
    need_write(app)
    app.backend.console("links", "remove", artifact)
    app.log(req, "links.remove", f"Removed the extra download addresses of {artifact}", target_type="artifact",
            target_id=artifact)
    return {"ok": True}


# --------------------------------------------------------------------------- #
# What devices report
# --------------------------------------------------------------------------- #

@route("GET", "/api/reports", perm="reports.read")
def reports(app: App, req: Req):
    kind = req.q("kind")
    if kind and not re.fullmatch(r"[0-9A-Za-z_]{1,64}", kind):
        raise HttpError(400, "That is not a kind of report.", "bad_kind")
    limit = req.q_int("limit", 100, 1, 500)
    machine = req.q("machine")
    if machine and not MACHINE_RE.fullmatch(machine):
        raise HttpError(400, "That is not a device ID.", "bad_machine")
    snap = app.backend.snapshot()
    d = Directory(app, snap)
    owner = {}
    for h, acts in snap["activations"].items():
        for mach in acts if isinstance(acts, dict) else []:
            owner[mach] = h
    kinds = app.backend.event_kinds()
    rows = app.backend.events(kind or None, limit if not machine else 500)
    out = []
    for r in rows:
        if machine and r["machine"] != machine:
            continue
        h = owner.get(r["machine"])
        detail = r["detail"]
        try:
            text = json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str)
        except (TypeError, ValueError, RecursionError):
            text = str(detail)
        r["detail"] = detail if len(text) <= 6000 else {"truncated": text[:6000]}
        r["label"] = KIND_LABELS.get(r["kind"], r["kind"].replace("_", " ").capitalize())
        r["license"] = {"hash": h, "label": label_of(d, h)} if h else None
        dm = d.device_meta.get((h, r["machine"])) if h else None
        r["device_name"] = (dm or {}).get("name") or ""
        out.append(r)
        if len(out) >= limit:
            break
    return {"events": out, "kinds": [{"id": k, "label": KIND_LABELS.get(k, k.replace("_", " ").capitalize())}
                                     for k in kinds],
            "device_data": app.backend.mode() != "export"}


# --------------------------------------------------------------------------- #
# The audit log
# --------------------------------------------------------------------------- #

def _audit_filters(req: Req) -> dict:
    since, until = req.q("since"), req.q("until")
    for name, value in (("since", since), ("until", until)):
        if value and not re.fullmatch(r"\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}Z)?", value):
            raise HttpError(400, f"{name} must be a date like 2026-12-01", "bad_date")
    if until and len(until) == 10:
        until += "T23:59:59Z"
    return {"actor": req.q("actor")[:40], "action": req.q("action")[:60], "target_type": req.q("target_type")[:20],
            "target_id": req.q("target_id")[:80], "outcome": req.q("outcome")[:10], "text": req.q("q")[:100],
            "since": since, "until": until}


@route("GET", "/api/audit", perm="audit.read")
def audit_list(app: App, req: Req):
    rows = app.audit.query(**_audit_filters(req), before_seq=req.q_int("before", 0, 0, 10 ** 12),
                           limit=req.q_int("limit", 100, 1, 500))
    return {"entries": rows, "head": app.audit.head(), "actions": app.audit.actions(),
            "admins": [{"id": a["id"], "name": a["name"], "email": a["email"]} for a in app.store.admins()]}


@route("GET", "/api/audit/verify", perm="audit.read")
def audit_verify(app: App, req: Req):
    return app.audit.verify()


@route("GET", "/api/audit/export", perm="audit.read", action="audit.export")
def audit_export(app: App, req: Req):
    rows = app.audit.query(**_audit_filters(req), limit=1000)
    for row in rows:
        row["detail"] = json.dumps(row["detail"], ensure_ascii=False, sort_keys=True) \
            if not isinstance(row["detail"], str) else row["detail"]
    text = app.audit.export_csv(rows)
    app.log(req, "audit.export", f"Exported {len(rows)} audit entries", target_type="audit")
    name = "spectranox-audit-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + ".csv"
    return Reply(raw=("\ufeff" + text).encode("utf-8"), content_type="text/csv; charset=utf-8",
                 headers=[("Content-Disposition", f'attachment; filename="{name}"')])


# --------------------------------------------------------------------------- #
# Administrators and roles
# --------------------------------------------------------------------------- #

@route("GET", "/api/admins", perm="admins.manage")
def admins_list(app: App, req: Req):
    return {"admins": [app.public_admin(a) for a in app.store.admins()], "roles": _roles(),
            "mfa_policy": app.mfa_policy, "me": req.admin["id"]}


def _roles() -> list:
    return [{"id": rid, "label": r["label"], "about": r["about"], "permissions": list(r["permissions"])}
            for rid, r in security.ROLES.items()]


@route("GET", "/api/roles")
def roles_list(app: App, req: Req):
    return {"roles": _roles(), "permissions": [{"id": k, "label": v} for k, v in security.PERMISSIONS.items()],
            "elevated": list(security.ELEVATED)}


def _temp_password() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(4))


@route("POST", "/api/admins", perm="admins.manage", elevated=True, action="admin.create")
def admin_create(app: App, req: Req):
    email = security.clean_email(req.body.get("email"))
    name = req.text("name", 120)
    role = req.body.get("role")
    if not email:
        raise HttpError(400, "Enter a valid e-mail address.", "bad_email")
    if not name:
        raise HttpError(400, "Enter the administrator's name.", "bad_name")
    if role not in security.ROLES:
        raise HttpError(400, "Choose a role.", "bad_role")
    if app.store.admin_by_email(email):
        raise HttpError(409, f"{email} is already an administrator.", "duplicate")
    password = _temp_password()
    row = {"id": security.new_id("adm"), "email": email, "name": name, "role": role,
           "pw_hash": security.hash_password(password), "must_change": True, "created_by": req.admin["id"]}
    app.store.add_admin(row)
    app.log(req, "admin.create", f"Added the administrator {name} as {security.ROLES[role]['label']}",
            target_type="admin", target_id=row["id"], target_label=email, detail={"role": role})
    return {"admin": app.public_admin(app.store.admin(row["id"])), "temporary_password": password}


def _other_admin(app: App, req: Req, admin_id: str, allow_self=False) -> dict:
    target = app.store.admin(admin_id)
    if not target:
        raise HttpError(404, "There is no such administrator.", "not_found")
    if not allow_self and target["id"] == req.admin["id"]:
        raise HttpError(409, "You cannot do this to your own account. Ask another super administrator.", "self")
    return target


def _keeps_a_super_admin(app: App, target: dict) -> None:
    if target["role"] == "super_admin" and target["status"] == "active" and app.store.active_super_admins() <= 1:
        raise HttpError(409, "This is the last super administrator. Make someone else a super administrator "
                             "first.", "last_super_admin")


@route("PATCH", "/api/admins/" + ID, perm="admins.manage", elevated=True, action="admin.update")
def admin_update(app: App, req: Req, admin_id):
    target = _other_admin(app, req, admin_id)
    fields, words = {}, []
    if "name" in req.body:
        fields["name"] = req.text("name", 120) or target["name"]
    if "role" in req.body and req.body["role"] != target["role"]:
        if req.body["role"] not in security.ROLES:
            raise HttpError(400, "Choose a role.", "bad_role")
        _keeps_a_super_admin(app, target)
        fields["role"] = req.body["role"]
        words.append("role " + security.ROLES[fields["role"]]["label"])
    if "status" in req.body and req.body["status"] != target["status"]:
        if req.body["status"] not in ("active", "disabled"):
            raise HttpError(400, "The status must be active or disabled.", "bad_status")
        if req.body["status"] == "disabled":
            _keeps_a_super_admin(app, target)
        fields["status"] = req.body["status"]
        words.append("disabled" if fields["status"] == "disabled" else "enabled")
    if req.body.get("unlock") is True:
        fields.update(failed=0, locked_until=0)
        words.append("unlocked")
    if not fields:
        raise HttpError(400, "Nothing to change.", "empty")
    app.store.update_admin(admin_id, **fields)
    if "role" in fields or fields.get("status") == "disabled":
        app.store.delete_sessions_of(admin_id)              # a changed role starts with a fresh sign-in
    app.log(req, "admin.update", f"Changed the administrator {target['name']}" + (": " + ", ".join(words) if words else ""),
            target_type="admin", target_id=admin_id, target_label=target["email"],
            detail={"changed": {k: v for k, v in fields.items() if k in ("name", "role", "status")}})
    return {"admin": app.public_admin(app.store.admin(admin_id))}


@route("POST", "/api/admins/" + ID + "/reset-password", perm="admins.manage", elevated=True,
       action="admin.reset_password")
def admin_reset_password(app: App, req: Req, admin_id):
    target = _other_admin(app, req, admin_id)
    password = _temp_password()
    app.store.update_admin(admin_id, pw_hash=security.hash_password(password), must_change=1, failed=0,
                           locked_until=0, pw_changed=now_iso())
    app.store.delete_sessions_of(admin_id)
    app.log(req, "admin.reset_password", f"Reset the password of {target['name']}", target_type="admin",
            target_id=admin_id, target_label=target["email"])
    return {"temporary_password": password}


@route("POST", "/api/admins/" + ID + "/reset-mfa", perm="admins.manage", elevated=True, action="admin.reset_mfa")
def admin_reset_mfa(app: App, req: Req, admin_id):
    target = _other_admin(app, req, admin_id)
    app.store.update_admin(admin_id, totp_secret=None, totp_pending=None, totp_last=0, recovery="[]")
    app.store.delete_sessions_of(admin_id)
    app.log(req, "admin.reset_mfa", f"Removed the one-time-code set-up of {target['name']}; they set it up "
                                      "again at their next sign-in",
            target_type="admin", target_id=admin_id, target_label=target["email"])
    return {"ok": True}


@route("DELETE", "/api/admins/" + ID, perm="admins.manage", elevated=True, action="admin.delete")
def admin_delete(app: App, req: Req, admin_id):
    target = _other_admin(app, req, admin_id)
    _keeps_a_super_admin(app, target)
    api7.forget(app, "admin", admin_id)
    app.store.delete_admin(admin_id)
    app.log(req, "admin.delete", f"Removed the administrator {target['name']}", target_type="admin",
            target_id=admin_id, target_label=target["email"], detail={"role": target["role"]})
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Settings of the console and of the service
# --------------------------------------------------------------------------- #

@route("GET", "/api/settings", perm="settings.manage")
def settings_get(app: App, req: Req):
    snap = snap_of(app, req)
    config = snap["config"]
    eps = config.get("endpoints") if isinstance(config.get("endpoints"), dict) else {}
    m = app.backend.mod
    in_ledger_only = [h for h in snap["ledger"] if HASH_RE.fullmatch(h) and h not in snap["licenses"]]
    return {
        "service": app.backend.describe(), "errors": snap["errors"],
        "config": {"published": bool(config), "rev": config.get("rev"), "issued": s(config.get("issued"), 40),
                   "realtime": s(config.get("realtime"), 16),
                   "endpoints": {name: s(eps.get(name), 500) for name in m.ENDPOINT_NAMES},
                   "account": [u for u in m.as_list(eps.get("account")) if isinstance(u, str)],
                   "cloud": [u for u in m.as_list(eps.get("cloud")) if isinstance(u, str)],
                   "trusted_link_hosts": [x for x in (config.get("trusted_link_hosts") or []) if isinstance(x, str)]},
        "catalog": {"published": bool(snap["catalog"]), "rev": snap["catalog"].get("rev")},
        "import_files": app.backend.import_files(),
        "files": app.files.status(),
        "unpublished": len(in_ledger_only),
        "delivery": app.delivery.public_settings(),
        "audit": app.audit.head(),
        "console": {"version": VERSION, "started": app.started, "mfa_policy": app.mfa_policy,
                    "data_dir": str(app.data_dir), "public_url": app.public_url},
    }


@route("POST", "/api/settings/doctor", perm="settings.manage", action="settings.doctor")
def settings_doctor(app: App, req: Req):
    code, text = app.backend.console_result("doctor")
    checks = []
    for line in text.splitlines():
        found = re.match(r"^(PASS|FAIL|SKIP)\s+([^:]+):\s*(.*)$", line)
        if found:
            checks.append({"result": found.group(1), "name": found.group(2), "text": found.group(3)})
    app.log(req, "settings.doctor", "Ran the database rules check: " +
            ("all passed" if code == 0 else f"{sum(1 for c in checks if c['result'] == 'FAIL')} failed"),
            target_type="global", target_id="rules", outcome="ok" if code == 0 else "failed",
            detail={"checks": checks})
    return {"ok": code == 0, "checks": checks}


@route("POST", "/api/settings/init", perm="config.sign", elevated=True, action="config.init")
def settings_init(app: App, req: Req):
    need_write(app)
    need_signing(app)
    app.backend.console("init")
    app.log(req, "config.init", "Published the first signed configuration and an empty model catalog",
            target_type="global", target_id="config", target_label="Signed configuration")
    return {"ok": True}


@route("PUT", "/api/settings/endpoints", perm="config.sign", elevated=True, action="config.endpoints")
def settings_endpoints(app: App, req: Req):
    need_write(app)
    need_signing(app)
    m = app.backend.mod
    if not app.backend.snapshot(fresh=True)["config"]:
        raise HttpError(409, "No signed configuration is published yet. Publish the first one.", "no_config")
    named = req.body.get("endpoints") if isinstance(req.body.get("endpoints"), dict) else {}
    items = []
    for name, url in named.items():
        if name not in m.ENDPOINT_NAMES or not isinstance(url, str) or not url.startswith("https://") \
                or re.search(r"\s", url):
            raise HttpError(400, f"{name} must be one of the listed addresses and start with https://", "bad_url")
        items.append(f"{name}={url}")
    done = []
    if items:
        app.backend.console("endpoints", "set", *items)
        done += [i.split("=", 1)[0] for i in items]
    if "account" in req.body:
        urls = req.body["account"]
        if not isinstance(urls, list) or len(urls) > 5 or any(
                not isinstance(u, str) or not u.startswith("https://") or re.search(r"\s", u) for u in urls):
            raise HttpError(400, "The account service addresses must start with https://", "bad_url")
        app.backend.console("config", "set", "endpoints.account=" + json.dumps([u.rstrip("/") for u in urls]))
        done.append("account")
    if not done:
        raise HttpError(400, "Nothing to change.", "empty")
    app.log(req, "config.endpoints", "Published signed addresses: " + ", ".join(done), target_type="global",
            target_id="config", target_label="Signed configuration",
            detail={"endpoints": named, "account": req.body.get("account")})
    return {"ok": True}


@route("POST", "/api/settings/publish-ledger", perm="settings.manage", action="settings.publish_ledger")
def settings_publish_ledger(app: App, req: Req):
    need_write(app)
    text = app.backend.console("license", "publish")
    app.log(req, "settings.publish_ledger", "Wrote the licences of the ledger to the database (live credits and "
                                             "devices kept)", target_type="global", target_id="licenses",
            detail={"result": text.strip().splitlines()[-1:] if text.strip() else []})
    return {"ok": True}


@route("POST", "/api/settings/reconcile", perm="settings.manage", action="settings.reconcile")
def settings_reconcile(app: App, req: Req):
    need_write(app)
    result = layers.sync_groups(app.backend, app.store)
    app.log(req, "settings.reconcile", f"Checked every licence against its group: {len(result['changed'])} "
                                         "corrected", target_type="global", target_id="groups",
            detail={"changed": result["changed"][:200]})
    return {"changed": len(result["changed"])}


@route("PUT", "/api/settings/delivery", perm="settings.manage", elevated=True, action="settings.delivery")
def settings_delivery(app: App, req: Req):
    current = app.delivery.settings()
    new = {"email": dict(current.get("email") or {}), "sms": dict(current.get("sms") or {})}
    email = req.body.get("email")
    if isinstance(email, dict):
        e = new["email"]
        e["enabled"] = email.get("enabled") is True
        for name, limit in (("host", 253), ("username", 254), ("from", 254)):
            if name in email:
                if not isinstance(email[name], str) or len(email[name]) > limit or re.search(r"[\r\n]", email[name]):
                    raise HttpError(400, f"The e-mail {name} is not valid.", "bad_value")
                e[name] = email[name].strip()
        if "port" in email and email["port"] not in (None, ""):
            e["port"] = whole(email["port"], "the port", 1, 65535)
        if "security" in email:
            if email["security"] not in ("starttls", "ssl"):
                raise HttpError(400, "Choose STARTTLS or SSL.", "bad_value")
            e["security"] = email["security"]
        if isinstance(email.get("password"), str) and email["password"]:
            e["password"] = email["password"]
        if e["enabled"] and not e.get("host"):
            raise HttpError(400, "Enter the mail server.", "bad_value")
    sms = req.body.get("sms")
    if isinstance(sms, dict):
        t = new["sms"]
        t["enabled"] = sms.get("enabled") is True
        if "url" in sms:
            if not isinstance(sms["url"], str) or (sms["url"] and not sms["url"].startswith("https://")):
                raise HttpError(400, "The SMS gateway address must start with https://", "bad_url")
            t["url"] = sms["url"].strip()
        if "method" in sms:
            if sms["method"] not in ("GET", "POST"):
                raise HttpError(400, "Choose GET or POST.", "bad_value")
            t["method"] = sms["method"]
        for name, limit in (("body", 4000), ("content_type", 100)):
            if name in sms:
                if not isinstance(sms[name], str) or len(sms[name]) > limit:
                    raise HttpError(400, f"The SMS {name} is not valid.", "bad_value")
                t[name] = sms[name]
        if isinstance(sms.get("headers"), dict):
            headers = {}
            for k, v in sms["headers"].items():
                if not re.fullmatch(r"[A-Za-z0-9\-]{1,64}", str(k)) or not isinstance(v, str) or re.search(r"[\r\n]", v):
                    raise HttpError(400, "An SMS header is not valid.", "bad_value")
                headers[str(k)] = v
            t["headers"] = headers
        if t["enabled"] and not t.get("url"):
            raise HttpError(400, "Enter the SMS gateway address.", "bad_url")
    app.delivery.save(new)
    app.log(req, "settings.delivery", "Changed how one-time codes are sent to users (e-mail: "
            + ("on" if new["email"].get("enabled") else "off") + ", SMS: "
            + ("on" if new["sms"].get("enabled") else "off") + ")", target_type="global", target_id="delivery",
            detail={"email_host": new["email"].get("host"), "sms_url": new["sms"].get("url")})
    return {"delivery": app.delivery.public_settings()}


@route("POST", "/api/settings/delivery/test", perm="settings.manage", action="settings.delivery_test")
def settings_delivery_test(app: App, req: Req):
    from .accounts import clean_phone
    channel = req.body.get("channel")
    code = "123456"
    text = "This is a test message from the Spectranox Admin Center. Nothing needs to be done."
    if channel == "email":
        to = security.clean_email(req.body.get("to"))
        if not to:
            raise HttpError(400, "Enter the address to send the test to.", "bad_email")
        app.delivery.send_email(to, "Spectranox Admin Center test", text)
    elif channel == "sms":
        to = clean_phone(req.body.get("to"))
        if not to:
            raise HttpError(400, "Enter the phone number with its country code.", "bad_phone")
        app.delivery.send_sms(to, code, text)
    else:
        raise HttpError(400, "Choose e-mail or SMS.", "bad_channel")
    app.log(req, "settings.delivery_test", f"Sent a test {channel} message", target_type="global",
            target_id="delivery", detail={"channel": channel})
    return {"ok": True}
