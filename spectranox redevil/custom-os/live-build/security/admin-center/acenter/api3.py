"""The console's pages, part three: how the console looks and is arranged (for the organisation
and for each administrator), and security operations (alerts, events, rules, SIEM connectors)."""
from __future__ import annotations

import re

from . import prefs as prefs_mod, soc as soc_mod
from .api import Directory, s
from .app import App, HttpError, Req, route
from .backend import HASH_RE, MACHINE_RE, BackendError

ALERT = "(al-[0-9a-f]{12})"
CONNECTOR = "(c-[0-9a-f]{8})"
RULE = "([a-z_]{2,40})"


# --------------------------------------------------------------------------- #
# Appearance: the organisation's, and each administrator's own arrangement
# --------------------------------------------------------------------------- #

def appearance_of(app: App) -> dict:
    return prefs_mod.appearance(app.store)


@route("GET", "/api/appearance", public=True)
def appearance_get(app: App, req: Req):
    """What the sign-in page needs before anybody is signed in: names and colours, nothing else."""
    return {"appearance": appearance_of(app)}


@route("PUT", "/api/settings/appearance", perm="settings.manage", action="settings.appearance")
def appearance_put(app: App, req: Req):
    before = appearance_of(app)
    after = prefs_mod.clean_appearance(req.body, before)
    app.store.set_json_meta("appearance", after)
    changed = sorted(k for k in after if after[k] != before[k])
    app.log(req, "settings.appearance", "Changed how the console looks for everyone: " + (", ".join(changed) or "nothing"),
            target_type="settings", target_id="appearance", detail={"changed": changed})
    return {"appearance": after}


@route("GET", "/api/account/prefs", account=True)
def prefs_get(app: App, req: Req):
    return {"prefs": prefs_mod.clean_prefs(app.store.prefs_of(req.admin["id"])), "appearance": appearance_of(app),
            "choices": prefs_mod.choices()}


@route("PUT", "/api/account/prefs", account=True, action="account.prefs")
def prefs_put(app: App, req: Req):
    """Replaces the administrator's arrangement, or one part of it ({"merge": {...}})."""
    current = prefs_mod.clean_prefs(app.store.prefs_of(req.admin["id"]))
    if isinstance(req.body.get("merge"), dict):
        merged = dict(current)
        for key, value in req.body["merge"].items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key] = {**merged[key], **value}
            else:
                merged[key] = value
        raw = merged
    elif isinstance(req.body.get("prefs"), dict):
        raw = req.body["prefs"]
    else:
        raise HttpError(400, "Nothing to save.", "bad_request")
    try:
        clean = prefs_mod.clean_prefs(raw)
    except prefs_mod.PrefsError as exc:
        raise HttpError(413, str(exc), "too_large") from None
    app.store.set_prefs(req.admin["id"], clean)
    return {"prefs": clean}


@route("DELETE", "/api/account/prefs", account=True, action="account.prefs")
def prefs_reset(app: App, req: Req):
    app.store.delete_prefs(req.admin["id"])
    return {"prefs": prefs_mod.clean_prefs({})}


# --------------------------------------------------------------------------- #
# Security operations
# --------------------------------------------------------------------------- #

def _names(app: App) -> tuple:
    """(directory, {licence hash or machine: the name people know it by})."""
    snap = app.backend.snapshot()
    d = Directory(app, snap)
    names = {}
    for (h, machine), meta in d.device_meta.items():
        if meta.get("name"):
            names[machine] = meta["name"]
    for h in d.hashes():
        led = snap["ledger"].get(h)
        label = s(led.get("label"), 200) if isinstance(led, dict) else ""
        if label:
            names[h] = label
    return d, names


def posture(app: App) -> dict:
    """What the detection rules need to know about the estate as it is now."""
    d, names = _names(app)
    out = {"names": names}
    if app.backend.mode() != "export":                     # without device data nobody knows who is active
        over = []
        for h in d.snap["licenses"]:
            lic = d.license(h)
            if lic["over_limit"] and lic["state"] in ("active", "suspended"):
                over.append({"hash": h, "active": lic["devices"]["active"], "max": lic["max_devices"]})
        out["over_limit"] = over
    return out


def _wire(app: App) -> None:
    if app.soc.posture is None:
        app.soc.posture = lambda: posture(app)


def _alert_row(alert: dict, names: dict, d: Directory | None = None, full: bool = False) -> dict:
    out = {k: alert[k] for k in ("id", "rule", "severity", "status", "title", "summary", "category", "hash",
                                 "machine", "subject", "count", "first_seen", "last_seen", "assignee",
                                 "closed_reason", "closed_at")}
    out["device_name"] = names.get(alert["machine"], "") if alert["machine"] else ""
    out["license_label"] = names.get(alert["hash"], "") if alert["hash"] else ""
    rule = soc_mod.RULE_BY_ID.get(alert["rule"]) or {}
    out["category_label"] = soc_mod.CATEGORIES.get(alert["category"], alert["category"])
    if full:
        out["events"], out["notes"] = alert["events"], alert["notes"]
        out["about"], out["advice"] = rule.get("about", ""), rule.get("advice", "")
        if d is not None and alert["hash"] and alert["machine"]:
            link = d.links.get((alert["hash"], alert["machine"]))
            out["user"] = d.user_ref(link["user_id"]) if link else None
    return out


def _scan_quietly(app: App) -> str:
    _wire(app)
    try:
        return app.soc.scan().get("problem", "")
    except BackendError as exc:
        return str(exc)


@route("GET", "/api/soc/overview", perm="soc.read")
def soc_overview(app: App, req: Req):
    problem = _scan_quietly(app)
    _d, names = _names(app)
    out = app.soc.overview()
    out["newest"] = [_alert_row(a, names) for a in out["newest"]]
    for row in out["devices"]:
        row["device_name"] = names.get(row["machine"], "")
    out["problem"] = problem
    out["categories"] = soc_mod.CATEGORIES
    return out


@route("GET", "/api/soc/summary", perm="soc.read")
def soc_summary(app: App, req: Req):
    """The few figures the frame of every page shows: how many alerts wait, and the worst one."""
    _scan_quietly(app)
    counts = app.store.soc_counts()
    active = {sev: counts.get("open", {}).get(sev, 0) + counts.get("acknowledged", {}).get(sev, 0)
              for sev in soc_mod.SEVERITIES}
    worst = None
    for severity in ("critical", "high"):
        rows = app.soc.alerts(status="active", severity=severity, limit=1)
        if rows:
            _d, names = _names(app)
            worst = _alert_row(rows[0], names)
            break
    return {"open": sum(counts.get("open", {}).values()), "active": active, "worst": worst}


@route("GET", "/api/soc/alerts", perm="soc.read")
def soc_alerts(app: App, req: Req):
    _scan_quietly(app)
    status, severity = req.q("status", "active"), req.q("severity")
    machine, key_hash = req.q("machine"), req.q("license")
    if status not in ("", "active") + soc_mod.STATUSES or (severity and severity not in soc_mod.SEVERITIES):
        raise HttpError(400, "That is not a status or severity.", "bad_filter")
    if (machine and not MACHINE_RE.fullmatch(machine)) or (key_hash and not HASH_RE.fullmatch(key_hash)):
        raise HttpError(400, "That is not a device or licence.", "bad_filter")
    _d, names = _names(app)
    rows = app.soc.alerts(status=status, severity=severity, machine=machine, key_hash=key_hash,
                          limit=req.q_int("limit", 300, 1, 1000))
    counts = app.store.soc_counts()
    return {"alerts": [_alert_row(a, names) for a in rows],
            "counts": {st: sum(counts.get(st, {}).values()) for st in soc_mod.STATUSES},
            "severities": list(soc_mod.SEVERITIES), "categories": soc_mod.CATEGORIES}


@route("GET", "/api/soc/alerts/" + ALERT, perm="soc.read")
def soc_alert_get(app: App, req: Req, alert_id):
    d, names = _names(app)
    return {"alert": _alert_row(app.soc.alert(alert_id), names, d, full=True)}


@route("PATCH", "/api/soc/alerts/" + ALERT, perm="soc.triage", action="soc.alert")
def soc_alert_patch(app: App, req: Req, alert_id):
    action = req.text("action", 20)
    assignee = None
    if action == "assign" and req.text("to", 60):
        assignee = app.store.admin(req.text("to", 60))
        if not assignee or assignee["status"] != "active":
            raise HttpError(404, "There is no such administrator.", "not_found")
    alert = app.soc.triage(alert_id, action, req.admin, reason=req.text("reason", 300), note=req.text("note", 1000),
                           assignee=assignee)
    words = {"acknowledge": "Acknowledged", "assign": "Assigned", "close": "Closed", "reopen": "Reopened",
             "note": "Added a note to"}[action]
    app.log(req, "soc.alert", f"{words} the alert \u201c{alert['title']}\u201d", target_type="alert",
            target_id=alert["id"], target_label=alert["title"],
            detail={"action": action, "severity": alert["severity"], "reason": alert["closed_reason"]})
    d, names = _names(app)
    return {"alert": _alert_row(alert, names, d, full=True)}


@route("POST", "/api/soc/alerts/bulk", perm="soc.triage", action="soc.alert")
def soc_alert_bulk(app: App, req: Req):
    ids = req.body.get("ids")
    action = req.text("action", 20)
    if not isinstance(ids, list) or not ids or len(ids) > 200 or action not in ("acknowledge", "close", "reopen"):
        raise HttpError(400, "Choose the alerts and what to do with them.", "bad_request")
    done = 0
    for alert_id in ids:
        if not isinstance(alert_id, str) or not re.fullmatch(ALERT.strip("()"), alert_id):
            continue
        try:
            app.soc.triage(alert_id, action, req.admin, reason=req.text("reason", 300))
            done += 1
        except soc_mod.SocError as exc:
            if exc.code == "reason_required":
                raise
    words = {"acknowledge": "Acknowledged", "close": "Closed", "reopen": "Reopened"}[action]
    app.log(req, "soc.alert", f"{words} {done} alert{'s' if done != 1 else ''}", target_type="alert",
            detail={"action": action, "count": done})
    return {"done": done}


@route("GET", "/api/soc/events", perm="soc.read")
def soc_events(app: App, req: Req):
    severity, category, source = req.q("severity"), req.q("category"), req.q("source")
    machine, key_hash = req.q("machine"), req.q("license")
    if (severity and severity not in soc_mod.SEVERITIES) or (category and category not in soc_mod.CATEGORIES) \
            or source not in ("", "device", "console"):
        raise HttpError(400, "That is not a severity, category or source.", "bad_filter")
    if (machine and not MACHINE_RE.fullmatch(machine)) or (key_hash and not HASH_RE.fullmatch(key_hash)):
        raise HttpError(400, "That is not a device or licence.", "bad_filter")
    _d, names = _names(app)
    out = app.soc.events(severity=severity, category=category, source=source, text=req.q("q")[:100], machine=machine,
                         key_hash=key_hash, limit=req.q_int("limit", 200, 1, 500))
    rows = []
    for e in out["events"]:
        row = {k: e.get(k, "") for k in ("ref", "ts", "source", "kind", "severity", "category", "title", "description",
                                         "hash", "machine", "actor", "ip")}
        row["device_name"] = names.get(e["machine"], "") if e["machine"] else ""
        row["license_label"] = names.get(e["hash"], "") if e["hash"] else ""
        row["category_label"] = soc_mod.CATEGORIES.get(e["category"], e["category"])
        rows.append(row)
    return {"events": rows, "problem": out["problem"], "device_data": out["device_data"],
            "severities": list(soc_mod.SEVERITIES), "categories": soc_mod.CATEGORIES}


@route("POST", "/api/soc/scan", perm="soc.read", action="soc.scan")
def soc_scan(app: App, req: Req):
    _wire(app)
    result = app.soc.scan(force=True)
    app.soc.flush()
    return result


@route("GET", "/api/soc/rules", perm="soc.read")
def soc_rules(app: App, req: Req):
    return {"rules": app.soc.rules(), "severities": list(soc_mod.SEVERITIES), "categories": soc_mod.CATEGORIES}


@route("PUT", "/api/soc/rules/" + RULE, perm="soc.manage", action="soc.rule")
def soc_rule_put(app: App, req: Req, rule_id):
    changes = {k: req.body[k] for k in ("enabled", "severity", "threshold", "window", "reset") if k in req.body}
    rule = app.soc.set_rule(rule_id, changes)
    app.log(req, "soc.rule", f"Changed the detection rule \u201c{rule['title']}\u201d", target_type="rule",
            target_id=rule_id, target_label=rule["title"],
            detail={"enabled": rule["enabled"], "severity": rule["severity"], "threshold": rule["threshold"],
                    "window": rule["window"]})
    return {"rule": rule}


def _connector_reply(app: App) -> dict:
    sample = app.soc.sample_record()
    samples = {"json": soc_mod.render({"type": "webhook", "format": "json"}, sample),
               "ocsf": soc_mod.render({"type": "webhook", "format": "ocsf"}, sample),
               "cef": soc_mod.render({"type": "syslog", "format": "cef"}, sample),
               "splunk_hec": soc_mod.render({"type": "splunk_hec"}, sample),
               "shield": soc_mod.render({"type": "shield"}, sample)}
    return {"connectors": app.soc.connector_summary(), "samples": samples,
            "types": [{"id": k, "label": v} for k, v in soc_mod.CONNECTOR_TYPES.items()],
            "severities": list(soc_mod.SEVERITIES), "max": soc_mod.MAX_CONNECTORS}


@route("GET", "/api/soc/connectors", perm="soc.manage")
def soc_connectors(app: App, req: Req):
    return _connector_reply(app)


@route("POST", "/api/soc/connectors", perm="soc.manage", elevated=True, action="soc.connector")
def soc_connector_add(app: App, req: Req):
    c = app.soc.save_connector(req.body)
    app.log(req, "soc.connector", f"Added the SIEM connector {c['name']} ({soc_mod.CONNECTOR_TYPES[c['type']]})",
            target_type="connector", target_id=c["id"], target_label=c["name"],
            detail={"type": c["type"], "to": c.get("url") or f"{c.get('host')}:{c.get('port')}", "what": c["what"],
                    "min_severity": c["min_severity"]})
    return _connector_reply(app)


@route("PUT", "/api/soc/connectors/" + CONNECTOR, perm="soc.manage", elevated=True, action="soc.connector")
def soc_connector_put(app: App, req: Req, connector_id):
    c = app.soc.save_connector(req.body, connector_id)
    app.log(req, "soc.connector", f"Changed the SIEM connector {c['name']}", target_type="connector",
            target_id=c["id"], target_label=c["name"],
            detail={"type": c["type"], "to": c.get("url") or f"{c.get('host')}:{c.get('port')}", "what": c["what"],
                    "min_severity": c["min_severity"], "enabled": c["enabled"]})
    return _connector_reply(app)


@route("DELETE", "/api/soc/connectors/" + CONNECTOR, perm="soc.manage", elevated=True, action="soc.connector")
def soc_connector_delete(app: App, req: Req, connector_id):
    c = app.soc.delete_connector(connector_id)
    app.log(req, "soc.connector", f"Removed the SIEM connector {c['name']}", target_type="connector",
            target_id=c["id"], target_label=c["name"], detail={"type": c["type"]})
    return _connector_reply(app)


@route("POST", "/api/soc/connectors/" + CONNECTOR + "/test", perm="soc.manage", action="soc.connector_test")
def soc_connector_test(app: App, req: Req, connector_id):
    c = app.soc.connector(connector_id)
    try:
        result = app.soc.test_connector(connector_id)
    except soc_mod.SocError as exc:
        app.log(req, "soc.connector_test", f"Test message to {c['name']} failed: {exc}", outcome="failed",
                target_type="connector", target_id=c["id"], target_label=c["name"])
        return {"ok": False, "error": str(exc)}
    app.log(req, "soc.connector_test", f"Sent a test message to {c['name']}", target_type="connector",
            target_id=c["id"], target_label=c["name"])
    return result
