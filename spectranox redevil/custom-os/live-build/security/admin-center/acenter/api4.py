"""The console's pages, part four: the website connection (Settings).

People register on the product's website and get their licence key there. This is where an
administrator opens that door: which Firebase project's sign-ins are accepted, what a person
must have verified, whether a Free Edition licence is given at registration, and the keys the
website's server signs its requests with (site.py is the door itself).
"""
from __future__ import annotations

import time

from . import idtoken
from .app import App, Req, route

KEY = "(sk-[0-9a-f]{12})"


def _reply(app: App) -> dict:
    out = app.site.public_settings()
    store = app.store
    last_day = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400))
    made = store.one("SELECT COUNT(*) AS n FROM users WHERE auth_uid<>''") or {}
    free = store.one("SELECT COUNT(*) AS n FROM free_claims") or {}
    out["figures"] = {"accounts": int(made.get("n") or 0), "free_total": int(free.get("n") or 0),
                      "free_last_day": store.free_claims_since(last_day)}
    return out


@route("GET", "/api/settings/site", perm="settings.manage")
def site_get(app: App, req: Req):
    return _reply(app)


@route("PUT", "/api/settings/site", perm="settings.manage", elevated=True, action="settings.site")
def site_put(app: App, req: Req):
    before = app.site.settings()
    after = app.site.save_settings(req.body)
    changed = sorted(k for k in after if after[k] != before[k])
    app.log(req, "settings.site", "Changed the website connection: " + (", ".join(changed) or "nothing"),
            target_type="global", target_id="site", target_label="Website connection",
            detail={"changed": changed, "enabled": after["enabled"], "project_id": after["project_id"],
                    "free": after["free"], "device_signup": after["device_signup"]})
    return _reply(app)


@route("POST", "/api/settings/site/keys", perm="settings.manage", elevated=True, action="settings.site_key")
def site_key_add(app: App, req: Req):
    made = app.site.create_key(req.text("name", 80), req.body.get("allow_ips"), req.admin)
    app.log(req, "settings.site_key", f"Created the website key {made['name']}", target_type="global",
            target_id=made["id"], target_label=made["name"], detail={"key": made["id"]})
    # The secret is in this one answer and nowhere else that a page can reach.
    return dict(_reply(app), created={"id": made["id"], "name": made["name"], "secret": made["secret"]})


@route("PATCH", "/api/settings/site/keys/" + KEY, perm="settings.manage", elevated=True, action="settings.site_key")
def site_key_change(app: App, req: Req, key_id):
    changes = {k: req.body[k] for k in ("name", "enabled", "allow_ips") if k in req.body}
    row = app.site.change_key(key_id, changes)
    app.log(req, "settings.site_key", f"Changed the website key {row['name']}" +
            ("" if "enabled" not in changes else (": switched on" if row["enabled"] else ": switched off")),
            target_type="global", target_id=row["id"], target_label=row["name"],
            detail={"key": row["id"], "changed": sorted(changes), "enabled": row["enabled"]})
    return _reply(app)


@route("DELETE", "/api/settings/site/keys/" + KEY, perm="settings.manage", elevated=True, action="settings.site_key")
def site_key_delete(app: App, req: Req, key_id):
    row = app.site.delete_key(key_id)
    app.log(req, "settings.site_key", f"Removed the website key {row['name']}", target_type="global",
            target_id=row["id"], target_label=row["name"], detail={"key": row["id"]})
    return _reply(app)


@route("POST", "/api/settings/site/check", perm="settings.manage", action="settings.site_check")
def site_check(app: App, req: Req):
    """Fetch Google's public keys now, so that a wrong address or a closed firewall shows here
    and not when the first person tries to register."""
    settings = app.site.settings()
    source = app.site._key_source(settings)
    try:
        source.check_url()
        with source._lock:
            source.refresh()
    except idtoken.TokenError as exc:
        return {"ok": False, "problem": str(exc), "state": source.state()}
    state = source.state()
    return {"ok": not state["problem"] and state["keys"] > 0, "problem": state["problem"], "state": state}
