"""The console's pages, part six: the figures behind the graphs. One request names the figures a
page draws, the period and the administrator's time zone; each figure is counted per local day
(stats.py) and sent only to a role that may see what it counts."""
from __future__ import annotations

from . import security, stats
from .api import snap_of
from .app import App, HttpError, Req, route
from .backend import HASH_RE
from .store import now_iso


def _period(req: Req) -> tuple:
    days = req.q("days", "30")
    if not days.isdigit() or int(days) not in stats.RANGES:
        raise HttpError(400, "days must be " + ", ".join(map(str, stats.RANGES[:-1])) + f" or {stats.RANGES[-1]}",
                        "bad_request")
    tz = req.q("tz", "0").strip()
    try:
        offset = int(tz)
    except ValueError:
        offset = None
    if offset is None or not stats.TZ_LOW <= offset <= stats.TZ_HIGH:
        raise HttpError(400, f"tz must be the minutes east of UTC, from {stats.TZ_LOW} to {stats.TZ_HIGH}",
                        "bad_request")
    return int(days), offset


@route("GET", "/api/stats")
def stats_get(app: App, req: Req):
    asked = [f for f in req.q("figures").split(",") if f.strip()]
    wanted = []
    for f in (x.strip() for x in asked):
        if f not in stats.FIGURES:
            raise HttpError(400, f"Unknown figure: {f[:40]}. Known: " + ", ".join(stats.FIGURES), "bad_request")
        if f not in wanted:
            wanted.append(f)
    if not wanted:
        raise HttpError(400, "Name the figures to count, for example figures=alerts,credits", "bad_request")
    days, tz = _period(req)
    key_hash = req.q("license").strip()
    if key_hash:
        if not HASH_RE.fullmatch(key_hash):
            raise HttpError(400, "license must be a licence hash", "bad_request")
        for f in wanted:
            if not stats.FIGURES[f][3]:
                raise HttpError(400, f"{stats.FIGURES[f][0]} cannot be counted for one licence", "bad_request")
    role = req.admin["role"]
    allowed = [f for f in wanted if security.role_allows(role, stats.FIGURES[f][2])]
    window = stats.Window(days, tz)
    source = stats.Source(app, window, key_hash, snapshot=lambda: snap_of(app, req))
    return {
        "days": window.labels, "range": days, "tz": tz, "license": key_hash or None,
        "figures": {f: source.figure(f) for f in allowed},
        "denied": [f for f in wanted if f not in allowed],
        "generated": now_iso(),
    }
