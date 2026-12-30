"""Guardrail layers: checking what an administrator entered, writing it where the device reads
it, and working out the result for one device with the layer each setting comes from.

A layer has up to four parts:

    policy       which domains and addresses may be scanned (the scan policy)
    guardrails   what the AI assistant may do: tools switched off or made to ask, limits, locks
    features     capabilities switched on or off (Spectranox Cloud, own API key, downloads, ...)
    config       update channel and diagnostics level

and there are five places a layer can sit, from the widest to the most specific:

    global    spectranox/public/{policy,guardrails}        every device
    edition   the signed config, editions.<id>.{policy,guardrails,config}
                                                           every licence of one edition
    group     spectranox/licenses/<hash>/group             every licence in a group
    licence   spectranox/licenses/<hash>                   every device of one licence
    device    spectranox/licenses/<hash>/devices/<id>      one machine

Restrictions (policy, guardrails): every layer applies, the strictest wins. Capabilities and
configuration: the most specific layer that names a setting wins. The merging itself is done by
the device's own modules (llm/spectranox_policy.py, llm/spectranox_control.py), loaded by path,
so this console and the operating system can never disagree about the result.
"""
from __future__ import annotations

import copy
import json
import re
import time
from pathlib import Path

from .backend import HASH_RE, MACHINE_RE, Backend, BackendError

LAYER_ORDER = ("global", "edition", "group", "license", "device")
EDITION_PARTS = ("policy", "guardrails", "config")          # an edition's capabilities are its "features"
EDITION_NAME_RE = re.compile(r"^[^\x00-\x1f\x7f<>]{2,40}$")
LAYER_LABELS = {"global": "All devices", "group": "Group", "license": "Licence", "device": "This device",
                "edition": "Edition", "config": "Global configuration", "state": "Licence state",
                "default": "Default"}

FEATURES = {
    "ai.offline": {"label": "AI on the device", "about": "Models that run on the machine itself.", "limits": False},
    "ai.local_server": {"label": "AI server on the local network",
                        "about": "An Ollama or OpenAI-compatible server on the user's own network.", "limits": False},
    "ai.byo": {"label": "Own API key (OpenAI, Claude, custom server)",
               "about": "The user's own key for an outside AI provider.", "limits": False},
    "ai.cloud": {"label": "Spectranox Cloud", "about": "Your hosted models, paid with credits.", "limits": False},
    "ai.cap_custom_local": {"label": "Size limit also covers the user's own local models",
                            "about": "A restriction: when on, the edition's model size limit also holds for "
                                     "models the user brings.", "limits": True},
    "models.download": {"label": "Model downloads", "about": "Downloading models from the catalog.", "limits": False},
    "ctf": {"label": "CTF engine", "about": "The built-in capture-the-flag solver.", "limits": False},
    "updates": {"label": "OS updates", "about": "Receiving remote updates.", "limits": False},
}
DIAGNOSTICS = ("off", "errors", "full")
CHANNEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
MAX_RULES = 500

TOOL_INFO = {
    "run_nmap": ("Port and service scan (nmap)", "Scanning"),
    "full_recon_scan": ("Full reconnaissance scan", "Scanning"),
    "run_whois": ("WHOIS lookup", "Reconnaissance"),
    "run_subdomains": ("Subdomain discovery", "Reconnaissance"),
    "run_builtwith": ("Technology fingerprint", "Reconnaissance"),
    "run_tls_check": ("TLS certificate check", "Reconnaissance"),
    "run_traceroute": ("Traceroute", "Reconnaissance"),
    "run_spectranox_tool": ("Run a security tool by name", "Security tools"),
    "discover_spectranox_tools": ("List the security tools", "Security tools"),
    "run_system_command": ("Run a shell command", "System"),
    "manage_packages": ("Install or remove software", "System"),
    "configure_system": ("Change system settings", "System"),
    "inspect_system": ("Read system information", "System"),
    "schedule_automation": ("Schedule a recurring task", "System"),
    "manage_files": ("Create, move or delete files", "Files"),
    "read_path": ("Read a file or folder", "Files"),
    "find_files": ("Search for files", "Files"),
    "browser_open_and_study": ("Open web pages and read them", "Browser"),
    "browser_inspect_tabs": ("Read the open browser tabs", "Browser"),
    "web_browser": ("Drive the web browser", "Browser"),
    "web_search_and_download": ("Search the web and download", "Browser"),
    "open_app": ("Open an application", "Desktop"),
    "list_apps": ("List applications", "Desktop"),
    "study_app": ("Read an application's help", "Desktop"),
    "desktop_control": ("Control windows, mouse and keyboard", "Desktop"),
    "customize_desktop": ("Change the look of the desktop", "Desktop"),
    "set_wallpaper": ("Change the wallpaper", "Desktop"),
    "control_media": ("Control media playback", "Desktop"),
    "query_rag": ("Search the built-in knowledge base", "Knowledge"),
}
LOCK_INFO = {
    "guardrails_on": ("Guardrails cannot be switched off",
                      "The master switch of the AI's own guardrails stays on."),
    "offensive_filter": ("Offensive-request filter cannot be switched off",
                         "Requests for malware, exploits or bypasses stay refused."),
    "injection_shield": ("Prompt-injection shield cannot be switched off",
                         "After the AI read a web page or file, its next action needs the user's confirmation."),
    "audit_log": ("Audit log cannot be switched off", "Every AI action stays recorded on the machine."),
}
LIMIT_INFO = {
    "max_tool_calls_per_session": ("AI tool calls per session", "After this many, a new session must be started."),
    "max_tool_steps_per_turn": ("AI tool steps per request", "How many tools the AI may chain for one request."),
}


class LayerError(BackendError):
    pass


# --------------------------------------------------------------------------- #
# What exists
# --------------------------------------------------------------------------- #

def tool_catalog(backend: Backend) -> list:
    """The AI tools a guardrail can name: the ones in the OS's own default guardrail file."""
    path = Path(backend.mod.LLM_DIR) / "guardrails.default.json"
    try:
        names = list((json.loads(path.read_text(encoding="utf-8")).get("tools") or {}))
    except (OSError, ValueError):
        names = list(TOOL_INFO)
    out = []
    for name in names:
        label, family = TOOL_INFO.get(name, (name.replace("_", " ").capitalize(), "Other"))
        out.append({"id": name, "label": label, "family": family})
    return out


def catalog(backend: Backend) -> dict:
    """Everything the layer editor offers."""
    pol = backend.mod.policy_module()
    return {
        "tools": tool_catalog(backend),
        "tool_modes": [{"id": "", "label": "No restriction"}, {"id": "ask", "label": "Ask first"},
                       {"id": "deny", "label": "Block"}],
        "limits": [{"id": k, "label": LIMIT_INFO[k][0], "about": LIMIT_INFO[k][1], "min": v[0], "max": v[1]}
                   for k, v in pol.GUARDRAIL_LIMITS.items()],
        "locks": [{"id": k, "label": LOCK_INFO[k][0], "about": LOCK_INFO[k][1]} for k in pol.GUARDRAIL_LOCKS],
        "features": [dict(id=k, **v) for k, v in FEATURES.items()],
        "policy_modes": [{"id": "open", "label": "Open", "about": "Anything may be scanned."},
                         {"id": "blocklist", "label": "Block list", "about": "Anything except the blocked targets."},
                         {"id": "allowlist", "label": "Allow list", "about": "Only the permitted targets."}],
        "enforcements": [{"id": "ai", "label": "AI assistant", "about": "The AI checks before it runs a tool."},
                         {"id": "tools", "label": "AI and scanning tools",
                          "about": "Also nmap, sqlmap, nikto and about thirty more when typed by hand."},
                         {"id": "network", "label": "AI, tools and firewall",
                          "about": "Also the machine's firewall rejects other connections."}],
        "diagnostics": [{"id": "off", "label": "Off"}, {"id": "errors", "label": "Error reports"},
                        {"id": "full", "label": "Full"}],
        "note_max": pol.GUARDRAIL_NOTE_MAX,
        "layer_labels": LAYER_LABELS,
        "redteam": {
            "label": "Red team / unrestricted (bypass)",
            "about": "A vetted operator runs the AI's tools unattended on any target: the per-step "
                     "confirmation prompts and the target-scope limits are lifted for this identity, "
                     "like a bypass permission mode. The audit log stays on and every action is "
                     "still recorded. Set it per device or per account only — there is deliberately "
                     "no all-devices switch.",
            "levels": ("device", "users"),
            "ref_max": pol.REDTEAM_REF_MAX,
            "ref_label": "Engagement / authorization reference",
            "scopes": ["group", "license", "device"],
        },
    }


# --------------------------------------------------------------------------- #
# Checking a layer an administrator entered
# --------------------------------------------------------------------------- #

def _only(raw, allowed, what):
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise LayerError(f"{what} must be an object")
    extra = sorted(set(raw) - set(allowed))
    if extra:
        raise LayerError(f"{what} has a setting this console does not know: {extra[0]}")
    return raw


def clean_policy(backend: Backend, raw) -> dict:
    """The scan policy as it is stored; {} when it asks for nothing."""
    m = backend.mod
    raw = _only(raw, ("mode", "allow", "block", "allow_private", "enforcement", "report_violations", "note", "rev"),
                "the scan policy")
    out: dict = {}
    mode = raw.get("mode")
    if mode not in (None, ""):
        if mode not in m.POLICY_MODES:
            raise LayerError("the scan mode must be open, blocklist or allowlist")
        out["mode"] = mode
    for name in ("allow", "block"):
        items = raw.get(name)
        if items in (None, "", []):
            continue
        if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
            raise LayerError(f"the {name} list must be a list of targets")
        if len(items) > MAX_RULES:
            raise LayerError(f"the {name} list has more than {MAX_RULES} entries")
        rules = []
        for item in items:
            text = item.strip()
            if not text:
                continue
            try:
                rule = m.canonical_rule(text)
            except m.AdminError:
                raise LayerError(f"'{text}' is not a valid target. Use a domain (example.com), *.example.com, "
                                 "=host.example.com, an address, a range or a network such as 10.0.0.0/8.") from None
            if rule not in rules:
                rules.append(rule)
        if rules:
            out[name] = rules
    for name in ("allow_private", "report_violations"):
        if raw.get(name) is not None:
            if not isinstance(raw[name], bool):
                raise LayerError(f"{name} must be on or off")
            out[name] = raw[name]
    enforcement = raw.get("enforcement")
    if enforcement not in (None, ""):
        if enforcement not in m.ENFORCEMENTS:
            raise LayerError("enforcement must be ai, tools or network")
        out["enforcement"] = enforcement
    note = raw.get("note")
    if note not in (None, ""):
        if not isinstance(note, str) or len(note.strip()) > m.NOTE_LIMIT:
            raise LayerError(f"the note may have at most {m.NOTE_LIMIT} characters")
        if note.strip():
            out["note"] = note.strip()
    # A policy that only repeats the defaults asks for nothing.
    if out.get("allow_private") is True:
        out.pop("allow_private")
    if out.get("report_violations") is False:
        out.pop("report_violations")
    if out.get("mode") == "open" and not (set(out) - {"mode"}):
        out = {}
    return out


def clean_guardrails(backend: Backend, raw) -> dict:
    pol = backend.mod.policy_module()
    raw = _only(raw, ("tools", "limits", "locks", "note"), "the AI guardrails")
    known = {t["id"] for t in tool_catalog(backend)}
    tools = _only(raw.get("tools"), known, "the tool rules") if raw.get("tools") else {}
    out_tools = {}
    for name, mode in tools.items():
        if mode in (None, "", "allow"):
            continue
        if mode not in pol.GUARDRAIL_TOOL_MODES:
            raise LayerError(f"the rule for {name} must be 'ask' or 'deny'")
        out_tools[name] = mode
    limits = _only(raw.get("limits"), pol.GUARDRAIL_LIMITS, "the limits") if raw.get("limits") else {}
    out_limits = {}
    for name, value in limits.items():
        if value in (None, ""):
            continue
        low, high = pol.GUARDRAIL_LIMITS[name]
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise LayerError(f"{LIMIT_INFO[name][0]} must be a whole number from {low} to {high}")
        out_limits[name] = value
    locks = _only(raw.get("locks"), pol.GUARDRAIL_LOCKS, "the locks") if raw.get("locks") else {}
    out_locks = {}
    for name, value in locks.items():
        if value in (None, False):
            continue
        if value is not True:
            raise LayerError(f"the lock {name} must be on or off")
        out_locks[name] = True
    out = {}
    if out_tools:
        out["tools"] = out_tools
    if out_limits:
        out["limits"] = out_limits
    if out_locks:
        out["locks"] = out_locks
    note = raw.get("note")
    if note not in (None, ""):
        if not isinstance(note, str) or len(note.strip()) > pol.GUARDRAIL_NOTE_MAX:
            raise LayerError(f"the note may have at most {pol.GUARDRAIL_NOTE_MAX} characters")
        if note.strip() and out:
            out["note"] = note.strip()
    # What is stored must be exactly what the device will understand.
    if out and pol.normalize_guardrails(out) != dict(pol.empty_guardrails(), **out):
        raise LayerError("the AI guardrails could not be stored in the form the device reads")
    return out


def clean_features(raw) -> dict:
    raw = _only(raw, FEATURES, "the capability switches")
    out = {}
    for name, value in raw.items():
        if value is None:
            continue
        if not isinstance(value, bool):
            raise LayerError(f"{FEATURES[name]['label']} must be on or off")
        out[name] = value
    return out


def clean_config(raw) -> dict:
    raw = _only(raw, ("update_channel", "diagnostics"), "the configuration")
    out = {}
    channel = raw.get("update_channel")
    if channel not in (None, ""):
        if not isinstance(channel, str) or not CHANNEL_RE.fullmatch(channel):
            raise LayerError("the update channel may contain small letters, digits and '-' (for example stable or beta)")
        out["update_channel"] = channel
    diagnostics = raw.get("diagnostics")
    if diagnostics not in (None, ""):
        if diagnostics not in DIAGNOSTICS:
            raise LayerError("the diagnostics level must be off, errors or full")
        out["diagnostics"] = diagnostics
    return out


def clean_redteam(backend: Backend, raw, *, actor="", now="") -> dict:
    """A red-team / unrestricted grant as entered, checked and stamped; {} when it grants nothing.

    Stored exactly as the device reads it (spectranox_policy.normalize_redteam), with the admin who
    set it (*actor*), when (*now*, UTC ISO), and an optional engagement reference. A grant lifts the
    AI's confirmation prompts for the flagged identity; it never silences the audit log and never
    lifts a hard block."""
    pol = backend.mod.policy_module()
    raw = _only(raw, ("unrestricted", "users", "ref", "set_by", "set_at"), "the red-team grant")
    out: dict = {}
    if raw.get("unrestricted") is True:
        out["unrestricted"] = True
    elif raw.get("unrestricted") not in (None, False):
        raise LayerError("the red-team device grant must be on or off")
    users = raw.get("users")
    if isinstance(users, dict):
        clean = {}
        for uid, value in users.items():
            if not (isinstance(uid, str) and re.fullmatch(r"[0-9]{1,10}", uid)):
                raise LayerError("a red-team account must be named by its numeric user id (uid)")
            if value is True:
                clean[uid] = True
            elif value not in (False, None):
                raise LayerError("a red-team account must be on or off")
        if clean:
            out["users"] = clean
    elif users not in (None, {}):
        raise LayerError("the red-team accounts must be a map of user id to on/off")
    if not out:
        return {}                       # nothing granted: the grant is cleared
    ref = raw.get("ref")
    if ref not in (None, ""):
        if not isinstance(ref, str) or len(ref.strip()) > pol.REDTEAM_REF_MAX:
            raise LayerError(f"the engagement reference may have at most {pol.REDTEAM_REF_MAX} characters")
        out["ref"] = ref.strip()
    out["set_by"] = str(actor)[:pol.REDTEAM_SETBY_MAX] if actor else ""
    out["set_at"] = now or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    # What is stored must be exactly what the device will understand.
    if pol.normalize_redteam(out) != dict(pol.empty_redteam(), **out):
        raise LayerError("the red-team grant could not be stored in the form the device reads")
    return out


def clean_layer(backend: Backend, raw, parts=("policy", "guardrails", "features", "config", "redteam"),
                *, actor="", now="") -> dict:
    """A layer as entered, checked. Parts that ask for nothing are left out.

    "redteam" is in the default parts, so it is accepted on the identity-scoped layers (group,
    licence, device). The global and edition routes pass their own *parts* without it, so a
    red-team grant can never be set there — there is no all-devices switch."""
    raw = _only(raw, ("policy", "guardrails", "features", "config", "redteam"), "the layer")
    extra = sorted(set(k for k, v in raw.items() if v) - set(parts))
    if extra:
        raise LayerError(f"{extra[0]} cannot be set at this level")
    out = {}
    if "policy" in parts:
        value = clean_policy(backend, raw.get("policy"))
        if value:
            out["policy"] = value
    if "guardrails" in parts:
        value = clean_guardrails(backend, raw.get("guardrails"))
        if value:
            out["guardrails"] = value
    if "features" in parts:
        value = clean_features(raw.get("features"))
        if value:
            out["features"] = value
    if "config" in parts:
        value = clean_config(raw.get("config"))
        if value:
            out["config"] = value
    if "redteam" in parts:
        value = clean_redteam(backend, raw.get("redteam"), actor=actor, now=now)
        if value:
            out["redteam"] = value
    return out


# --------------------------------------------------------------------------- #
# Between the form the pages use and the form the database holds
# --------------------------------------------------------------------------- #

def nest_features(flat: dict) -> dict:
    """{"ai.cloud": False} -> {"ai": {"cloud": False}}: a database key cannot hold a dot."""
    out: dict = {}
    for name, value in flat.items():
        node = out
        parts = name.split(".")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value
    return out


def read_layer(backend: Backend, node) -> dict:
    """A layer as the pages show it, read from a database node (a licence record, a device
    entry, a group entry). Unknown or malformed content is left out, not guessed at."""
    hub = backend.mod.hub()
    pol = backend.mod.policy_module()
    node = node if isinstance(node, dict) else {}
    out = {}
    policy = node.get("policy")
    if isinstance(policy, dict):
        clean = {}
        if policy.get("mode") in backend.mod.POLICY_MODES:
            clean["mode"] = policy["mode"]
        for name in ("allow", "block"):
            rules = [r for r in backend.mod.as_list(policy.get(name)) if isinstance(r, str)]
            if rules:
                clean[name] = rules
        for name in ("allow_private", "report_violations"):
            if isinstance(policy.get(name), bool):
                clean[name] = policy[name]
        if policy.get("enforcement") in backend.mod.ENFORCEMENTS:
            clean["enforcement"] = policy["enforcement"]
        if isinstance(policy.get("note"), str) and policy["note"].strip():
            clean["note"] = policy["note"].strip()
        if clean:
            out["policy"] = clean
    guard = pol.normalize_guardrails(node.get("guardrails"))
    guard = {k: v for k, v in guard.items() if v}
    if guard:
        out["guardrails"] = guard
    feats = {k: v for k, v in hub.flatten_features(node.get("features")).items()
             if k in FEATURES and isinstance(v, bool)}
    if feats:
        out["features"] = feats
    config = node.get("config") if isinstance(node.get("config"), dict) else {}
    conf = {}
    if isinstance(config.get("update_channel"), str) and CHANNEL_RE.fullmatch(config["update_channel"]):
        conf["update_channel"] = config["update_channel"]
    if config.get("diagnostics") in DIAGNOSTICS:
        conf["diagnostics"] = config["diagnostics"]
    if conf:
        out["config"] = conf
    rt = pol.normalize_redteam(node.get("redteam"))
    if rt.get("unrestricted") or rt.get("users"):
        out["redteam"] = rt
    return out


def has_layer(backend: Backend, node) -> bool:
    return bool(read_layer(backend, node))


def _stored(layer: dict, previous) -> dict:
    """The database form of a layer: features nested, the policy with its revision counter."""
    previous = previous if isinstance(previous, dict) else {}
    out = {"policy": None, "guardrails": None, "features": None, "config": None, "redteam": None}
    if layer.get("policy"):
        prev = previous.get("policy") if isinstance(previous.get("policy"), dict) else {}
        rev = prev.get("rev") if isinstance(prev.get("rev"), int) and not isinstance(prev.get("rev"), bool) else 0
        out["policy"] = dict(layer["policy"], rev=rev + 1)
    if layer.get("guardrails"):
        out["guardrails"] = copy.deepcopy(layer["guardrails"])
    if layer.get("features"):
        out["features"] = nest_features(layer["features"])
    if layer.get("config"):
        out["config"] = dict(layer["config"])
    if layer.get("redteam"):
        out["redteam"] = copy.deepcopy(layer["redteam"])
    return out


def edition_node(editions: dict, edition: str) -> dict:
    """An edition's layer as a node read_layer() understands (its restrictions and configuration)."""
    ed = editions.get(edition) if isinstance(editions.get(edition), dict) else {}
    return {part: ed.get(part) if isinstance(ed.get(part), dict) else {} for part in EDITION_PARTS}


def edition_items(edition: str, layer: dict) -> dict:
    """The dotted settings of the signed config that hold an edition's layer. A part that asks
    for nothing is removed from the config (None), so an edition never keeps a stale rule."""
    return {f"editions.{edition}.{part}": copy.deepcopy(layer[part]) if layer.get(part) else None
            for part in EDITION_PARTS}


def clean_edition_name(raw, editions: dict, edition: str) -> str:
    """The name people see for an edition: 2 to 40 characters, and no other edition has it."""
    name = " ".join(str(raw or "").split())
    if not EDITION_NAME_RE.fullmatch(name):
        raise LayerError("an edition's name has 2 to 40 characters")
    for other, ed in editions.items():
        if other != edition and str(ed.get("label") or "").strip().lower() == name.lower():
            raise LayerError("another edition already has this name")
    return name


def require_license(snap: dict, key_hash: str) -> dict:
    """The licence record, or a refusal. Nothing may ever be written under a licence that does
    not exist: a partial record would make a key that was never issued look issued."""
    if not HASH_RE.fullmatch(str(key_hash or "")):
        raise LayerError("that is not a licence", 404)
    rec = snap["licenses"].get(key_hash)
    if not isinstance(rec, dict) or not (rec.get("issued") or rec.get("edition")):
        raise LayerError("this licence is not in the database", 404)
    return rec


def require_machine(machine: str) -> str:
    if not MACHINE_RE.fullmatch(str(machine or "")):
        raise LayerError("that is not a device ID", 404)
    return machine


# --------------------------------------------------------------------------- #
# Writing layers
# --------------------------------------------------------------------------- #

def write_global(backend: Backend, layer: dict) -> None:
    """The policy and guardrails of every device. The rev map tells polling devices to look."""
    m = backend.mod
    snap = backend.snapshot(fresh=True)
    stored = _stored(layer, {"policy": snap["policy"]})
    backend.patch(m.PUBLIC, {"policy": stored["policy"], "guardrails": stored["guardrails"],
                             "rev/policy": m.INC(1), "rev/guardrails": m.INC(1)})


def write_license(backend: Backend, key_hash: str, layer: dict) -> None:
    m = backend.mod
    with backend.lock:
        rec = require_license(backend.snapshot(fresh=True), key_hash)
        stored = _stored(layer, rec)
        backend.patch(m.lic_path(key_hash), stored)
        # The console's ledger mirrors a licence's feature switches: keep it in step.
        ledger = backend.ctx.ledger()
        if key_hash in ledger:
            if layer.get("features"):
                ledger[key_hash]["features"] = dict(layer["features"])
            else:
                ledger[key_hash].pop("features", None)
            backend.ctx.save_ledger(ledger)


def write_device(backend: Backend, key_hash: str, machine: str, layer: dict) -> None:
    m = backend.mod
    require_machine(machine)
    with backend.lock:
        rec = require_license(backend.snapshot(fresh=True), key_hash)
        devices = rec.get("devices") if isinstance(rec.get("devices"), dict) else {}
        stored = _stored(layer, devices.get(machine))
        backend.patch(m.lic_path(key_hash, "devices", machine), stored)


def group_node(backend: Backend, group: dict) -> dict:
    """What a member licence carries for its group: who the group is, and its layer."""
    stored = _stored(group.get("layer") or {}, None)
    node = {"id": group["id"], "name": group["name"]}
    node.update({k: v for k, v in stored.items() if v is not None})
    if isinstance(node.get("policy"), dict):
        node["policy"]["rev"] = int(time.time())          # any change of the group is a new revision
    return node


def sync_groups(backend: Backend, store, only_hashes=None) -> dict:
    """Make every licence carry exactly its group's layer (or none). Returns what was changed.

    Run after a group's layer or its members change, and at start-up: it is the one place where
    what the console knows (membership, in its own database) meets what devices read."""
    m = backend.mod
    with backend.lock:
        snap = backend.snapshot(fresh=True)
        groups = {g["id"]: g for g in store.groups()}
        meta = store.license_meta()
        update, changed = {}, []
        hashes = only_hashes if only_hashes is not None else list(snap["licenses"])
        for h in hashes:
            rec = snap["licenses"].get(h)
            if not isinstance(rec, dict) or not (rec.get("issued") or rec.get("edition")):
                continue
            group = groups.get((meta.get(h) or {}).get("group_id") or "")
            want = group_node(backend, group) if group else None
            have = rec.get("group") if isinstance(rec.get("group"), dict) else None
            if _same_group(have, want):
                continue
            update[f"{h}/group"] = want
            changed.append(h)
        if update:
            backend.patch(m.LICENSES, update)
        return {"changed": changed}


def _same_group(have, want) -> bool:
    def comparable(node):
        if not isinstance(node, dict):
            return None
        out = json.loads(json.dumps(node))
        if isinstance(out.get("policy"), dict):
            out["policy"].pop("rev", None)
        return out
    return comparable(have) == comparable(want)


# --------------------------------------------------------------------------- #
# The result for one device, and where each part comes from
# --------------------------------------------------------------------------- #

def _sources(layers: dict, predicate) -> list:
    return [name for name in LAYER_ORDER if predicate(layers.get(name) or {})]


def effective(backend: Backend, snap: dict, key_hash: str, machine: str | None = None,
              group_layer: dict | None = None) -> dict:
    """What applies to one device (or to a licence as a whole when *machine* is None).

    Returns the five layers as stored, the merged result, and for each setting the layer(s) it
    comes from. *group_layer* overrides the group layer found in the record (used to preview a
    group change before it is written)."""
    m = backend.mod
    hub, pol = m.hub(), m.policy_module()
    rec = snap["licenses"].get(key_hash) if isinstance(snap["licenses"].get(key_hash), dict) else {}
    raw = hub.record_layers(rec, machine or "")
    editions = backend.editions(snap)
    edition = rec.get("edition") if rec.get("edition") in editions else "student"
    nodes = {"global": {"policy": snap["policy"], "guardrails": snap["guardrails"]},
             "edition": edition_node(editions, edition),
             "group": raw["group"] if group_layer is None else group_layer,
             "license": rec, "device": raw["device"] if machine else {}}
    layers = {name: read_layer(backend, nodes[name]) for name in LAYER_ORDER}

    # ---- restrictions: the device's own merge
    pols = [nodes[name].get("policy") if isinstance(nodes[name].get("policy"), dict) else {} for name in LAYER_ORDER]
    grds = [nodes[name].get("guardrails") if isinstance(nodes[name].get("guardrails"), dict) else {}
            for name in LAYER_ORDER]

    # ---- capabilities: edition defaults, signed global switches, then group, licence, device
    base = m.control_defaults().get("editions") or {}
    config = snap["config"]
    features, feature_from = {}, {}
    for name, value in hub.flatten_features((base.get(edition) or {}).get("features")).items():
        features[name], feature_from[name] = value, "edition"
    for name, value in hub.flatten_features(config.get("features")).items():
        features[name], feature_from[name] = value, "config"
    signed_ed = config.get("editions", {}).get(edition) if isinstance(config.get("editions"), dict) else None
    if isinstance(signed_ed, dict):
        for name, value in hub.flatten_features(signed_ed.get("features")).items():
            features[name], feature_from[name] = value, "edition"
    for layer_name in ("group", "license", "device"):
        for name, value in hub.flatten_features(nodes[layer_name].get("features")
                                                if isinstance(nodes[layer_name], dict) else None).items():
            features[name], feature_from[name] = value, layer_name
    state, reason = backend.license_state(rec if rec else None)
    blocked = bool(machine) and raw["device"].get("blocked") is True
    if rec and (state in ("revoked", "expired", "suspended") or blocked):
        for name in list(features) + [k for k in FEATURES if k not in features]:
            gives = (name.startswith("ai.") or name == "models.download") and name not in hub.RESTRICTION_FEATURES
            if gives:
                features[name], feature_from[name] = False, "state"

    policy = pol.merge_policies(pols, edition_mode=features.get("scope.mode"))
    guard = pol.merge_guardrails(grds)

    # ---- configuration
    conf, conf_from = {}, {}
    guard_cfg = m.read_json_file(m.GUARD_JSON, {}) or {}
    conf["update_channel"], conf_from["update_channel"] = str(guard_cfg.get("update_channel") or "stable"), "default"
    level = config.get("diagnostics") if config.get("diagnostics") in DIAGNOSTICS else \
        (m.control_defaults().get("diagnostics") or "errors")
    conf["diagnostics"], conf_from["diagnostics"] = level, "config" if config.get("diagnostics") in DIAGNOSTICS else "default"
    for layer_name in ("edition", "group", "license", "device"):
        part = layers[layer_name].get("config") or {}
        for key, value in part.items():
            conf[key], conf_from[key] = value, layer_name

    # ---- where the restrictions come from
    canon = {name: {"allow": _canon(m, (layers[name].get("policy") or {}).get("allow")),
                    "block": _canon(m, (layers[name].get("policy") or {}).get("block"))} for name in LAYER_ORDER}
    lp = {name: layers[name].get("policy") or {} for name in LAYER_ORDER}
    lg = {name: layers[name].get("guardrails") or {} for name in LAYER_ORDER}
    policy_from = {
        "mode": _sources(lp, lambda p: p.get("mode") == policy["mode"])
        or (["block list"] if policy["mode"] == "blocklist" and policy["block"] else []),
        "enforcement": _sources(lp, lambda p: p.get("enforcement") == policy["enforcement"]),
        "allow_private": _sources(lp, lambda p: p.get("allow_private") is False),
        "report_violations": _sources(lp, lambda p: p.get("report_violations") is True),
        "note": [n for n in reversed(LAYER_ORDER) if lp[n].get("note")][:1],
        "allow": {rule: [n for n in LAYER_ORDER if rule in canon[n]["allow"]] for rule in policy["allow"]},
        "block": {rule: [n for n in LAYER_ORDER if rule in canon[n]["block"]] for rule in policy["block"]},
    }
    guard_from = {
        "tools": {tool: [n for n in LAYER_ORDER if (lg[n].get("tools") or {}).get(tool) == mode]
                  for tool, mode in guard["tools"].items()},
        "limits": {name: [n for n in LAYER_ORDER if (lg[n].get("limits") or {}).get(name) == value]
                   for name, value in guard["limits"].items()},
        "locks": {name: [n for n in LAYER_ORDER if (lg[n].get("locks") or {}).get(name) is True]
                  for name in guard["locks"]},
        "note": [n for n in reversed(LAYER_ORDER) if lg[n].get("note")][:1],
    }
    # ---- red team: a per-identity GRANT from the group/licence/device layers only (never global
    # or edition). It lifts confirmations for the flagged identity; it is not a restriction.
    rt_names = ("group", "license", "device")
    rt_raw = {name: (nodes[name].get("redteam") if isinstance(nodes.get(name), dict)
                     and isinstance(nodes[name].get("redteam"), dict) else {}) for name in rt_names}
    rt_norm = {name: pol.normalize_redteam(rt_raw[name]) for name in rt_names}
    redteam = pol.merge_redteam([rt_norm["group"], rt_norm["license"], rt_norm["device"]])
    redteam_from = {
        "unrestricted": [n for n in rt_names if rt_norm[n].get("unrestricted")],
        "users": {uid: [n for n in rt_names if rt_norm[n].get("users", {}).get(uid) is True]
                  for uid in redteam.get("users", {})},
    }

    ed = editions.get(edition) or {}
    tier_ids = [t["id"] for t in backend.tiers()]
    max_tier = rec.get("max_tier") if rec.get("max_tier") in tier_ids else ed.get("max_tier")
    return {
        "layers": layers,
        "policy": policy, "policy_from": policy_from,
        "guardrails": guard, "guardrails_from": guard_from,
        "redteam": redteam, "redteam_from": redteam_from,
        "features": {k: features[k] for k in FEATURES if k in features}, "features_from": feature_from,
        "config": conf, "config_from": conf_from,
        "license": {"state": state, "reason": reason, "edition": edition,
                    "edition_label": ed.get("label") or edition.title(), "max_tier": max_tier,
                    "max_tier_from": "license" if rec.get("max_tier") in tier_ids else "edition",
                    "device_blocked": blocked},
        "group": {"id": raw["group"].get("id"), "name": raw["group"].get("name")} if raw["group"] else None,
    }


def _canon(m, rules) -> list:
    out = []
    for rule in rules or []:
        try:
            out.append(m.canonical_rule(rule))
        except m.AdminError:
            out.append(rule)
    return out


def check_target(backend: Backend, snap: dict, key_hash: str, machine: str | None, target: str) -> dict:
    """Would this device be allowed to scan *target*? Answered by the device's own decision code.
    Names are not looked up here, so a rule that needs an address is judged on the name alone."""
    pol = backend.mod.policy_module()
    eff = effective(backend, snap, key_hash, machine)
    decision = pol.check_target(str(target or "").strip(), eff["policy"])
    rule = decision.rule
    where = []
    if rule:
        where = eff["policy_from"]["block"].get(rule) or eff["policy_from"]["allow"].get(rule) or []
    return {"target": decision.target or str(target or "").strip(), "allowed": decision.allowed,
            "reason": decision.reason, "rule": rule, "from": where, "mode": eff["policy"]["mode"],
            "enforcement": eff["policy"]["enforcement"]}
