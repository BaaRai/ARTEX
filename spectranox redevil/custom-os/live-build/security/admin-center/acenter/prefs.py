"""How the console looks and is arranged.

Two levels, like the guardrails: what the organisation sets for everyone (its name on the console,
the default colours, a line on the sign-in page), and what each administrator arranges for
themself on top of it (colours, light or dark, text size, the order of the menu, which cards the
home page shows, which columns a table shows). An administrator's arrangement is kept on the
server, so it is the same on their desk, their laptop and their phone.

Everything here is checked against a fixed list of choices: nothing an administrator saves is ever
put into a page as markup or as a style rule.
"""
from __future__ import annotations

import json
import re

# name: (label, what it looks like)
THEMES = {
    "onyx": ("Onyx", "Near-black menu, blue actions"),
    "indigo": ("Indigo", "Deep indigo menu, blue actions"),
    "midnight": ("Midnight", "Near-black navy menu, electric blue actions"),
    "slate": ("Slate", "Graphite menu, blue actions"),
    "emerald": ("Emerald", "Dark green menu, green actions"),
    "crimson": ("Crimson", "Dark red menu, red actions"),
    "violet": ("Violet", "Purple menu, violet actions"),
}
MODES = ("light", "dark", "system")
DENSITIES = ("comfortable", "compact")
TEXT_SIZES = ("small", "normal", "large")
WIDTHS = ("centered", "full")
SIDEBARS = ("open", "rail")
MOTIONS = ("full", "reduced")
PAGE_SIZES = (10, 25, 50, 100)

MAX_PREFS_BYTES = 16 * 1024
_ID = re.compile(r"^[a-z][a-z0-9_.-]{0,39}$")
_COLOUR = re.compile(r"^#[0-9a-fA-F]{6}$")

APPEARANCE_DEFAULT = {"product": "Admin Center", "organisation": "", "theme": "onyx", "mode": "light",
                      "accent": "", "signin_note": "", "support": ""}


class PrefsError(ValueError):
    pass


def _choice(value, choices, default=""):
    return value if isinstance(value, str) and value in choices else default


def _colour(value) -> str:
    return value.lower() if isinstance(value, str) and _COLOUR.fullmatch(value) else ""


def _ids(value, limit: int) -> list:
    out = []
    for item in value if isinstance(value, list) else []:
        if isinstance(item, str) and _ID.fullmatch(item) and item not in out:
            out.append(item)
        if len(out) >= limit:
            break
    return out


def _line(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", value).strip()[:limit]


def clean_prefs(raw) -> dict:
    """An administrator's own arrangement, reduced to what is known and allowed. An empty value
    means "as the organisation set it"."""
    raw = raw if isinstance(raw, dict) else {}
    nav = raw.get("nav") if isinstance(raw.get("nav"), dict) else {}
    home = raw.get("home") if isinstance(raw.get("home"), dict) else {}
    tables = {}
    for name, cfg in (raw.get("tables") if isinstance(raw.get("tables"), dict) else {}).items():
        if not (isinstance(name, str) and _ID.fullmatch(name) and isinstance(cfg, dict)) or len(tables) >= 40:
            continue
        entry = {}
        hidden = _ids(cfg.get("hidden"), 30)
        if hidden:
            entry["hidden"] = hidden
        if cfg.get("size") in PAGE_SIZES:
            entry["size"] = cfg["size"]
        if entry:
            tables[name] = entry
    out = {
        "theme": _choice(raw.get("theme"), THEMES),
        "mode": _choice(raw.get("mode"), MODES),
        "accent": _colour(raw.get("accent")),
        "density": _choice(raw.get("density"), DENSITIES, "comfortable"),
        "text": _choice(raw.get("text"), TEXT_SIZES, "normal"),
        "width": _choice(raw.get("width"), WIDTHS, "centered"),
        "sidebar": _choice(raw.get("sidebar"), SIDEBARS, "open"),
        "motion": _choice(raw.get("motion"), MOTIONS, "full"),
        "nav": {"order": _ids(nav.get("order"), 60), "hidden": _ids(nav.get("hidden"), 60),
                "bar": _ids(nav.get("bar"), 4)},
        "home": {"order": _ids(home.get("order"), 40), "hidden": _ids(home.get("hidden"), 40)},
        "tables": tables,
    }
    if len(json.dumps(out)) > MAX_PREFS_BYTES:
        raise PrefsError("That is more than the console keeps for one administrator.")
    return out


def clean_appearance(raw, current=None) -> dict:
    """What the organisation sets for every administrator. Unknown values fall back to what was
    there before (or the built-in look)."""
    base = dict(APPEARANCE_DEFAULT)
    if isinstance(current, dict):
        base.update({k: current[k] for k in APPEARANCE_DEFAULT if isinstance(current.get(k), str)})
    raw = raw if isinstance(raw, dict) else {}
    out = dict(base)
    if "product" in raw:
        out["product"] = _line(raw["product"], 40) or APPEARANCE_DEFAULT["product"]
    if "organisation" in raw:
        out["organisation"] = _line(raw["organisation"], 60)
    if "theme" in raw:
        out["theme"] = _choice(raw["theme"], THEMES, base["theme"])
    if "mode" in raw:
        out["mode"] = _choice(raw["mode"], MODES, base["mode"])
    if "accent" in raw:
        out["accent"] = _colour(raw["accent"]) if raw["accent"] else ""
    if "signin_note" in raw:
        out["signin_note"] = _line(raw["signin_note"], 200)
    if "support" in raw:
        out["support"] = _line(raw["support"], 120)
    return out


def appearance(store) -> dict:
    """What the organisation has set for everyone, complete with the built-in values."""
    return clean_appearance({}, store.json_meta("appearance", {}))


def choices() -> dict:
    """The lists the pages offer, so the page and the server can never disagree about them."""
    return {"themes": [{"id": k, "label": v[0], "about": v[1]} for k, v in THEMES.items()],
            "modes": list(MODES), "densities": list(DENSITIES), "text": list(TEXT_SIZES),
            "widths": list(WIDTHS), "page_sizes": list(PAGE_SIZES)}
