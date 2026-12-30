#!/usr/bin/env python3
"""
Spectranox Security AI — Full-Spectrum Customization, Reasoning & Scratch-Reset Engine
======================================================================================
Manages ALL 11 customizable domains of Spectranox Security AI under
`<knowledge_dir>/customization/`:
  01. Identity & Persona (system prompt, chat template, anti-3rd-party anchors, Q&As)
  02. Reasoning & Decision Logic (triage matrix, deduction rules, CoT rubrics, Q&As)
  03. Ethics & Legalities (jurisdiction, legal frameworks, RoE, principles, dilemmas, custom rules)
  04. Defensive Boundaries & Refusals (offensive regexes, prompt-injection patterns, secret redaction, Q&As)
  05. A-to-Z Guardrails & Permissions (synced with `guardrails.json` + governance Q&As)
  06. Agentic Tools & Routing (23 OS customization & recon tool schemas, Nmap profiles, custom intent aliases, tool-call Q&As)
  07. Recon & Hardening Knowledge (6-section prompt template, headers, full dossiers & Q&As)
  08. Ecosystem & OS Operations (Spectranox OS, Redevil, GPU bridge, RAG, Parrot parity Q&As)
  09. Workflows & Procedures (synced with `workflows/*.md`, triggers, weights)
  10. Training Config & GPU Self-Tests (base model, LoRA hyperparams, topic weights, self-tests)
  11. Local Captures & Memory (scan dossiers, browser JSONL captures, RAG DB controls)

Supports:
  - Surgical edit / add / toggle / delete on ANY single item across all 11 modules
  - Per-topic Wipe to Blank Slate (`wipe_topic`) so you can train THAT topic 100% from scratch
  - Per-topic Factory Reset (`reset_topic`)
  - Global Wipe Everything (`wipe_all`) + optional Purge Trained Weights (`purge_trained_weights`)
  - Global Factory Reset (`reset_all`)
  - Automatic Pre-Destructive Safety Snapshots + 1-Click Rollback (`create_snapshot` / `restore_snapshot`)
  - Full JSON Bundle Export / Import
  - Single Authoritative Dataset Compiler (`compile_training_dataset`) honoring every edit/delete/wipe!
"""

from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import json
import os
import random
import re
import shutil
import time
from pathlib import Path
from typing import Any

from spectranox_defaults import (
    DEFAULT_CHAT_TEMPLATE_FALLBACK,
    DEFAULT_SYSTEM_PROMPT,
    SCHEMA_VERSION,
    TOPIC_FILE_MAP,
    TOPIC_ORDER,
    default_workflow_markdowns,
    get_factory_topic,
    get_scratch_topic,
)


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _slug(text: str, default: str = "item") -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return s[:48] or default


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(path)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(path)


# Snapshot ids as create_snapshot makes them: "<YYYYmmdd>-<HHMMSS>-<slug>" with an optional
# "-<n>" suffix; the slug is lower-case letters, digits and hyphens (max 48 chars, and the
# cut at 48 can leave a trailing hyphen).
_SNAPSHOT_ID_RE = re.compile(r"^\d{8}-\d{6}-[a-z0-9][a-z0-9-]{0,63}$")

# Workflow playbook file names: a plain name in the workflows folder with the ".md" extension.
_WORKFLOW_FILENAME_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,126}\.md$")


# ---- What a user may see when something does not work (docs/ERROR-MESSAGES.md) ----------------
# Every error this store raises on purpose carries the sentence for the user in `plain_text`
# (made with said()). The `spectranox customize` command and the Studio show that sentence and
# nothing else of an exception: an error that has none gets their own general sentence. A
# sentence never holds a folder of the store or the system's own error text; those go to the
# root-only detail log through _detail().
MSG_STORE_IN_HOME = ("Your changes are kept in your home folder, because the shared knowledge folder cannot "
                     "be written to.")
MSG_STORE_NOT_WRITABLE = ("Your changes cannot be saved: neither the knowledge folder nor your home folder can "
                          "be written to. Free some disk space or check the rights of those folders.")
_GUARD_FOR_DETAILS: list = []


def said(kind: type, sentence: str) -> Exception:
    """An exception whose text was written for the user: *sentence* may be shown as it is."""
    exc = kind(sentence)
    exc.plain_text = sentence
    return exc


def _guard() -> Any:
    """The guard library, loaded by its path when first needed, or None."""
    if not _GUARD_FOR_DETAILS:
        import importlib.util
        found = None
        for folder in (Path("/usr/local/lib/spectranox"), Path(__file__).resolve().parent):
            candidate = folder / "spectranox_guard.py"
            if candidate.is_file():
                spec = importlib.util.spec_from_file_location("spectranox_guard", candidate)
                found = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(found)
                break
        _GUARD_FOR_DETAILS.append(found)
    return _GUARD_FOR_DETAILS[0]


def _detail(code: str, detail: Any = "") -> None:
    """Keep the detail of a fault for root (the root-only detail log). Never raises, never prints."""
    try:
        guard = _guard()
        if guard is not None:
            guard.detail_log("customization", code, detail)
    except Exception:
        pass


# Training and customizing the AI is for administrators of the OS (docs/ADMIN-ROLE-AND-AUDIENCE.md).
MSG_ADMIN_ONLY = "Only an administrator can change this."


def os_admin() -> bool:
    """May this computer's user train and customize the AI? The guard decides; no answer is "no"."""
    try:
        return _guard().os_admin_here() is True
    except Exception:
        return False


def show_details(stream: Any = None) -> int:
    """For a command typed in a terminal, once at the end of main(): print the details this part
    logged. Only root with the debug switch on a terminal sees anything (the guard decides);
    for everybody else this prints nothing. Returns the number of lines, never raises."""
    try:
        guard = _GUARD_FOR_DETAILS[0] if _GUARD_FOR_DETAILS else None
        return int(guard.show_details(stream)) if guard is not None else 0
    except Exception:
        return 0


def validate_workflow_filename(name: Any) -> str:
    """Return `name` if it is a plain workflow file name, otherwise raise ValueError."""
    if not isinstance(name, str) or not _WORKFLOW_FILENAME_RE.match(name) or ".." in name:
        raise said(ValueError,
                   f"{name!r} is not a usable workflow file name. Use letters, digits, '.', '_' or '-', "
                   "and end it with '.md' (no folders, no '..', no dot at the start).")
    return name


def _workflow_entry_filename(wf: dict[str, Any]) -> Any:
    """The file name a workflow registry entry points at (its `filename`, else `<id>.md`)."""
    return wf.get("filename") or f"{wf.get('id')}.md"


def _fallback_store_root() -> Path:
    """`$XDG_DATA_HOME/spectranox` (default `~/.local/share/spectranox`), used when the knowledge folder is not writable."""
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else Path.home() / ".local" / "share"
    return base / "spectranox"


def store_location_sentence(manager: Any) -> str:
    """One plain sentence when the store had to move to the fallback folder, else ""."""
    if not getattr(manager, "using_fallback_store", False):
        return ""
    return MSG_STORE_IN_HOME


def skipped_workflows_sentence(skipped: Any) -> str:
    """One plain sentence naming the workflows an import left out, else ""."""
    items = [s for s in (skipped or []) if isinstance(s, dict)]
    if not items:
        return ""
    parts = "; ".join(f"{s.get('id') or '?'} ({s.get('filename') or '?'})" for s in items)
    return (f"Skipped {len(items)} workflow(s) whose file name is not allowed: {parts}. A file name may hold "
            "letters, digits, '.', '_' or '-' and must end in '.md'.")


def detect_knowledge_dir(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    env = os.environ.get("SPECTRANOX_KNOWLEDGE_DIR")
    if env:
        return Path(env).expanduser()
    for cand in (
        Path("/knowledge"),
        Path("/mnt/spectranox-knowledge"),
        Path("C:/SpectranoxOS-Models/knowledge"),
        Path.home() / "spectranox-knowledge",
    ):
        if cand.exists():
            return cand
    if os.path.exists("/.dockerenv"):
        return Path("/knowledge")
    return Path("C:/SpectranoxOS-Models/knowledge") if os.name == "nt" else (Path.home() / "spectranox-knowledge")


def resolve_topic_id(raw: str) -> str:
    key = (raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "identity": "identity_and_persona",
        "persona": "identity_and_persona",
        "01": "identity_and_persona",
        "reasoning": "reasoning_and_logic",
        "logic": "reasoning_and_logic",
        "reasonings": "reasoning_and_logic",
        "02": "reasoning_and_logic",
        "ethics": "ethics_and_legalities",
        "legal": "ethics_and_legalities",
        "legalities": "ethics_and_legalities",
        "policy": "ethics_and_legalities",
        "policies": "ethics_and_legalities",
        "03": "ethics_and_legalities",
        "defensive": "defensive_boundaries",
        "boundaries": "defensive_boundaries",
        "refusals": "defensive_boundaries",
        "04": "defensive_boundaries",
        "guardrails": "guardrails_and_permissions",
        "permissions": "guardrails_and_permissions",
        "05": "guardrails_and_permissions",
        "tools": "agentic_tools_and_routing",
        "agentic": "agentic_tools_and_routing",
        "routing": "agentic_tools_and_routing",
        "06": "agentic_tools_and_routing",
        "recon": "recon_and_hardening",
        "hardening": "recon_and_hardening",
        "07": "recon_and_hardening",
        "ecosystem": "ecosystem_and_os",
        "os": "ecosystem_and_os",
        "08": "ecosystem_and_os",
        "workflows": "workflows_and_procedures",
        "procedures": "workflows_and_procedures",
        "sop": "workflows_and_procedures",
        "sops": "workflows_and_procedures",
        "09": "workflows_and_procedures",
        "training": "training_config_and_tests",
        "config": "training_config_and_tests",
        "tests": "training_config_and_tests",
        "self_tests": "training_config_and_tests",
        "10": "training_config_and_tests",
        "captures": "local_captures_and_memory",
        "local_captures": "local_captures_and_memory",
        "memory": "local_captures_and_memory",
        "11": "local_captures_and_memory",
    }
    if key in TOPIC_FILE_MAP:
        return key
    if key in aliases:
        return aliases[key]
    for tid in TOPIC_FILE_MAP:
        if key and key in tid:
            return tid
    raise said(KeyError, f"There is no customization topic '{raw}'. The topics are: {', '.join(TOPIC_FILE_MAP)}.")


class CustomizationManager:
    """
    Canonical manager for Spectranox's A-to-Z editable customization store.
    Lives in `<knowledge_dir>/customization/` (or falls back to a writable user dir
    if `<knowledge_dir>` is read-only).
    """

    def __init__(self, knowledge_dir: str | Path | None = None):
        self.knowledge_dir = detect_knowledge_dir(knowledge_dir)
        self.read_only = False
        # The store normally lives in <knowledge_dir>. When its folders cannot be created or
        # written there, it moves to _fallback_store_root(); `store_dir`, `using_fallback_store`
        # and `fallback_reason` tell a caller which folder is in use and why.
        self.requested_store_dir = self.knowledge_dir / "customization"
        self.using_fallback_store = False
        self.fallback_reason = ""
        self._use_store_root(self.knowledge_dir)
        problem = self._probe_store_dirs([self.custom_dir, self.snapshots_dir, self.workflows_dir])
        if problem:
            self._use_store_root(_fallback_store_root())
            fb_problem = self._probe_store_dirs([self.custom_dir, self.snapshots_dir, self.workflows_dir])
            if fb_problem:
                _detail("store_not_writable", f"the store is not writable at {self.requested_store_dir} ({problem}) "
                                              f"nor at the fallback {self.custom_dir} ({fb_problem})")
                raise said(OSError, MSG_STORE_NOT_WRITABLE)
            self.using_fallback_store = True
            # A code, not a text: why the folder cannot be written is in the detail log.
            self.fallback_reason = "not_writable"
            _detail("store_moved", f"{self.requested_store_dir} is not writable ({problem}); "
                                   f"the store is kept in {self.custom_dir}")
        self.ensure_initialized()

    def _use_store_root(self, root: Path) -> None:
        """Point every store path at `root` (the knowledge folder, or the fallback folder)."""
        self.store_root = root
        self.custom_dir = root / "customization"
        self.store_dir = self.custom_dir
        self.snapshots_dir = self.custom_dir / "snapshots"
        self.workflows_dir = root / "workflows"
        self.manifest_path = self.custom_dir / "_manifest.json"

    def _probe_store_dirs(self, dirs: list[Path]) -> str:
        """Create each folder and write then remove a probe file in it; return "" or the first error."""
        for d in dirs:
            try:
                d.mkdir(parents=True, exist_ok=True)
                probe = d / f".write-probe-{os.getpid()}"
                probe.write_bytes(b"")
                probe.unlink()
            except OSError as exc:
                return f"{d}: {exc}"
        return ""

    # ------------------------------------------------------------------
    # Initialization & Manifest
    # ------------------------------------------------------------------

    def _topic_path(self, topic_id: str) -> Path:
        tid = resolve_topic_id(topic_id)
        return self.custom_dir / TOPIC_FILE_MAP[tid]

    def _load_manifest(self) -> dict[str, Any]:
        if self.manifest_path.exists():
            try:
                data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("topics"), dict):
                    return data
            except Exception:
                pass
        return {
            "schema_version": SCHEMA_VERSION,
            "created_at": _utc_now(),
            "updated_at": _utc_now(),
            "topics": {},
        }

    def _save_manifest(self, manifest: dict[str, Any]) -> None:
        manifest["schema_version"] = SCHEMA_VERSION
        manifest["updated_at"] = _utc_now()
        _atomic_write_json(self.manifest_path, manifest)

    def ensure_initialized(self) -> None:
        self.custom_dir.mkdir(parents=True, exist_ok=True)
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.workflows_dir.mkdir(parents=True, exist_ok=True)

        manifest = self._load_manifest()
        changed = False

        # Materialize default workflow markdowns ONLY if workflows topic has never been initialized
        wf_meta = manifest["topics"].get("workflows_and_procedures")
        if wf_meta is None:
            for stem, md_text in default_workflow_markdowns().items():
                dest = self.workflows_dir / f"{stem}.md"
                if not dest.exists():
                    _atomic_write_text(dest, md_text)

        for tid, fname, _, _ in TOPIC_ORDER:
            tpath = self.custom_dir / fname
            tmeta = manifest["topics"].get(tid)
            if tmeta is not None and tmeta.get("state") == "wiped_scratch":
                # Respect wiped_scratch strictly! Never resurrect defaults!
                if not tpath.exists():
                    _atomic_write_json(tpath, get_scratch_topic(tid))
                continue

            if not tpath.exists():
                data = get_factory_topic(tid)
                state = "factory_default"

                # Seamlessly import any pre-existing legacy user edits on first migration
                if tid == "ethics_and_legalities":
                    legacy_ep = self.knowledge_dir / "ethics-legal-policy.json"
                    if legacy_ep.exists():
                        try:
                            ep = json.loads(legacy_ep.read_text(encoding="utf-8"))
                            if isinstance(ep, dict):
                                self._merge_legacy_ethics_into_topic(data, ep)
                                state = "customized"
                        except Exception:
                            pass
                elif tid == "guardrails_and_permissions":
                    legacy_gr = self.knowledge_dir / "guardrails.json"
                    if legacy_gr.exists():
                        try:
                            gr = json.loads(legacy_gr.read_text(encoding="utf-8"))
                            if isinstance(gr, dict):
                                data["config"]["policy"] = _deep_merge(data["config"]["policy"], gr)
                                state = "customized"
                        except Exception:
                            pass
                elif tid == "workflows_and_procedures":
                    self._discover_extra_workflow_files_into_topic(data)

                _atomic_write_json(tpath, data)
                manifest["topics"][tid] = {"state": state, "updated_at": _utc_now()}
                changed = True
            elif tid not in manifest["topics"]:
                manifest["topics"][tid] = {"state": "customized", "updated_at": _utc_now()}
                changed = True

        if changed or not self.manifest_path.exists():
            self._save_manifest(manifest)

    def _merge_legacy_ethics_into_topic(self, topic_data: dict[str, Any], ep: dict[str, Any]) -> None:
        cfg = topic_data.setdefault("config", {})
        if isinstance(ep.get("organization"), dict):
            cfg["organization"] = _deep_merge(cfg.get("organization", {}), ep["organization"])
        if isinstance(ep.get("rules_of_engagement"), dict):
            cfg["rules_of_engagement"] = _deep_merge(cfg.get("rules_of_engagement", {}), ep["rules_of_engagement"])
        if isinstance(ep.get("legal_frameworks"), list):
            normalized_fws = []
            for idx, fw in enumerate(ep["legal_frameworks"], 1):
                if isinstance(fw, dict):
                    item = copy.deepcopy(fw)
                    item.setdefault("id", _slug(item.get("name", f"law-{idx}"), f"law-{idx}"))
                    item.setdefault("enabled", True)
                    normalized_fws.append(item)
            cfg["legal_frameworks"] = normalized_fws
        if isinstance(ep.get("ethical_principles"), list):
            normalized_pr = []
            for idx, pr in enumerate(ep["ethical_principles"], 1):
                if isinstance(pr, dict):
                    item = copy.deepcopy(pr)
                    item.setdefault("id", f"eth-{idx:02d}")
                    item.setdefault("enabled", True)
                    normalized_pr.append(item)
                elif isinstance(pr, str) and pr.strip():
                    normalized_pr.append({"id": f"eth-{idx:02d}", "enabled": True, "text": pr.strip()})
            cfg["ethical_principles"] = normalized_pr
        if isinstance(ep.get("custom_rules"), list):
            normalized_cr = []
            for idx, cr in enumerate(ep["custom_rules"], 1):
                if isinstance(cr, dict):
                    item = copy.deepcopy(cr)
                    item.setdefault("id", f"crule-{idx:03d}")
                    item.setdefault("enabled", True)
                    normalized_cr.append(item)
            cfg["custom_rules"] = normalized_cr

    def _discover_extra_workflow_files_into_topic(self, topic_data: dict[str, Any]) -> None:
        reg = topic_data.setdefault("config", {}).setdefault("workflows", [])
        known = {w.get("id") for w in reg if isinstance(w, dict)}
        if self.workflows_dir.exists():
            for md in sorted(self.workflows_dir.glob("*.md")):
                if md.stem not in known:
                    content = md.read_text(encoding="utf-8", errors="ignore")
                    first = next((ln.lstrip("#").strip() for ln in content.splitlines() if ln.strip()), md.stem)
                    reg.append({
                        "id": md.stem,
                        "title": first,
                        "filename": md.name,
                        "enabled": True,
                        "weight": 2,
                        "triggers": [w for w in md.stem.split("-") if len(w) >= 3],
                        "origin": "custom",
                    })
                    known.add(md.stem)

    def _workflow_path(self, filename: Any) -> Path:
        """Path of a workflow playbook; ValueError unless it is a plain name that stays in the workflows folder."""
        path = self.workflows_dir / validate_workflow_filename(filename)
        if path.resolve().parent != self.workflows_dir.resolve():
            _detail("bad_workflow_name", f"{filename!r} resolves outside {self.workflows_dir}")
            raise said(ValueError, f"{filename!r} is not a usable workflow file name: it would land outside your "
                                   "workflows folder.")
        return path

    # ------------------------------------------------------------------
    # Load / Save / Sync Legacy Files
    # ------------------------------------------------------------------

    def get_topic(self, topic_id: str) -> dict[str, Any]:
        tid = resolve_topic_id(topic_id)
        tpath = self._topic_path(tid)
        if not tpath.exists():
            manifest = self._load_manifest()
            if manifest["topics"].get(tid, {}).get("state") == "wiped_scratch":
                return get_scratch_topic(tid)
            return get_factory_topic(tid)
        data = json.loads(tpath.read_text(encoding="utf-8"))
        # Auto-discover user-dropped markdown workflows ONLY when workflows topic is not wiped_scratch
        if tid == "workflows_and_procedures":
            manifest = self._load_manifest()
            if manifest["topics"].get(tid, {}).get("state") != "wiped_scratch":
                before = len(data.get("config", {}).get("workflows", []))
                self._discover_extra_workflow_files_into_topic(data)
                if len(data.get("config", {}).get("workflows", [])) != before:
                    _atomic_write_json(tpath, data)
        return data

    def save_topic(self, topic_id: str, data: dict[str, Any], *, mark_state: str = "customized") -> Path:
        tid = resolve_topic_id(topic_id)
        data["schema_version"] = SCHEMA_VERSION
        data["topic"] = tid
        tpath = self._topic_path(tid)
        _atomic_write_json(tpath, data)

        manifest = self._load_manifest()
        manifest["topics"][tid] = {"state": mark_state, "updated_at": _utc_now()}
        self._save_manifest(manifest)

        # Keep legacy compatibility files 100% synchronized
        if tid == "ethics_and_legalities":
            self._sync_topic_to_legacy_ethics(data)
        elif tid == "guardrails_and_permissions":
            self._sync_topic_to_legacy_guardrails(data)
        return tpath

    def _sync_topic_to_legacy_ethics(self, data: dict[str, Any]) -> None:
        cfg = data.get("config") or {}
        legacy = {
            "version": "2.0",
            "organization": cfg.get("organization") or {},
            "legal_frameworks": [
                {
                    "id": fw.get("id", ""),
                    "name": fw.get("name", ""),
                    "key_provisions": fw.get("key_provisions", []),
                    "operational_rule": fw.get("operational_rule", ""),
                }
                for fw in (cfg.get("legal_frameworks") or [])
                if isinstance(fw, dict) and fw.get("enabled", True)
            ],
            "rules_of_engagement": cfg.get("rules_of_engagement") or {},
            "ethical_principles": [
                (p.get("text", "") if isinstance(p, dict) else str(p))
                for p in (cfg.get("ethical_principles") or [])
                if (not isinstance(p, dict)) or p.get("enabled", True)
            ],
            "custom_rules": [
                {
                    "title": r.get("title", ""),
                    "rule": r.get("rule", ""),
                    **({"example_question": r["example_question"]} if r.get("example_question") else {}),
                    **({"expected_response": r["expected_response"]} if r.get("expected_response") else {}),
                }
                for r in (cfg.get("custom_rules") or [])
                if isinstance(r, dict) and r.get("enabled", True)
            ],
        }
        _atomic_write_json(self.store_root / "ethics-legal-policy.json", legacy)

    def _sync_topic_to_legacy_guardrails(self, data: dict[str, Any]) -> None:
        # Which guardrails file is used (one rule, also written next to default_guardrails_path in
        # spectranox-cli.py): for a user who is not an administrator only the factory copy, else the
        # built-in defaults. For an administrator: an explicit --policy FILE first; then the user's
        # ~/.config/spectranox/guardrails.json; then this file, <store root>/guardrails.json, which the
        # Studio writes here and the command line writes when the user has no ~/.config file; then the
        # factory copy /etc/spectranox/guardrails.json; then the built-in defaults. Keys missing from
        # the loaded file are filled from the factory copy and the built-in defaults.
        pol = (data.get("config") or {}).get("policy")
        if isinstance(pol, dict):
            _atomic_write_json(self.store_root / "guardrails.json", pol)

    def sync_from_legacy_ethics(self, policy_dict: dict[str, Any]) -> None:
        data = self.get_topic("ethics_and_legalities")
        self._merge_legacy_ethics_into_topic(data, policy_dict)
        tpath = self._topic_path("ethics_and_legalities")
        _atomic_write_json(tpath, data)
        manifest = self._load_manifest()
        manifest["topics"]["ethics_and_legalities"] = {"state": "customized", "updated_at": _utc_now()}
        self._save_manifest(manifest)

    def sync_from_legacy_guardrails(self, policy_dict: dict[str, Any]) -> None:
        data = self.get_topic("guardrails_and_permissions")
        data.setdefault("config", {})["policy"] = copy.deepcopy(policy_dict)
        tpath = self._topic_path("guardrails_and_permissions")
        _atomic_write_json(tpath, data)
        manifest = self._load_manifest()
        manifest["topics"]["guardrails_and_permissions"] = {"state": "customized", "updated_at": _utc_now()}
        self._save_manifest(manifest)

    # ------------------------------------------------------------------
    # Topic Status & Inspection
    # ------------------------------------------------------------------

    def get_topic_state(self, topic_id: str) -> str:
        tid = resolve_topic_id(topic_id)
        return self._load_manifest()["topics"].get(tid, {}).get("state", "factory_default")

    def get_status_overview(self) -> dict[str, Any]:
        manifest = self._load_manifest()
        tcfg = self.get_topic("training_config_and_tests").get("config") or {}
        weights = tcfg.get("topic_weights") or {}
        topics_summary: list[dict[str, Any]] = []

        for tid, fname, title, desc in TOPIC_ORDER:
            data = self.get_topic(tid)
            tmeta = manifest["topics"].get(tid, {})
            qa_list = data.get("training_examples") or []
            enabled_qas = sum(1 for x in qa_list if isinstance(x, dict) and x.get("enabled", True))
            tw = weights.get(tid, {"enabled": True, "repeat": 1})
            extra_count = 0
            extra_label = ""
            cfg = data.get("config") or {}
            if tid == "reasoning_and_logic":
                extra_count = len(cfg.get("deduction_rules") or [])
                extra_label = "deduction rules"
            elif tid == "ethics_and_legalities":
                extra_count = len(cfg.get("legal_frameworks") or []) + len(cfg.get("ethical_principles") or []) + len(cfg.get("custom_rules") or [])
                extra_label = "laws/principles/rules"
            elif tid == "defensive_boundaries":
                extra_count = len(cfg.get("offensive_request_patterns") or []) + len(cfg.get("prompt_injection_patterns") or []) + len(cfg.get("secret_redaction_patterns") or [])
                extra_label = "security regex rules"
            elif tid == "guardrails_and_permissions":
                extra_count = len((cfg.get("policy") or {}).get("tools") or {})
                extra_label = "guarded tools"
            elif tid == "agentic_tools_and_routing":
                extra_count = len(cfg.get("tools_catalog") or []) + len(cfg.get("nmap_profiles") or {}) + len(cfg.get("custom_intent_aliases") or [])
                extra_label = "tools/profiles/aliases"
            elif tid == "workflows_and_procedures":
                extra_count = len(cfg.get("workflows") or [])
                extra_label = "SOP playbooks"
            elif tid == "training_config_and_tests":
                extra_count = len(data.get("self_tests") or [])
                extra_label = "GPU self-tests"
            elif tid == "local_captures_and_memory":
                cap = self.inspect_local_captures()
                extra_count = cap["total_items"]
                extra_label = "captured records/files"

            topics_summary.append({
                "id": tid,
                "filename": fname,
                "title": title,
                "description": desc,
                "state": tmeta.get("state", "factory_default"),
                "updated_at": tmeta.get("updated_at", ""),
                "training_enabled": bool(tw.get("enabled", True)),
                "training_repeat": int(tw.get("repeat", 1)),
                "total_qas": len(qa_list),
                "enabled_qas": enabled_qas,
                "extra_count": extra_count,
                "extra_label": extra_label,
            })

        trained_dir = self.knowledge_dir / "trained-model"
        gguf = trained_dir / "spectranox-security-ai.gguf"
        meta_file = trained_dir / "training-metadata.json"
        trained_meta = {}
        if meta_file.exists():
            try:
                trained_meta = json.loads(meta_file.read_text(encoding="utf-8"))
            except Exception:
                pass

        return {
            "knowledge_dir": str(self.knowledge_dir),
            "customization_dir": str(self.custom_dir),
            "store_notice": store_location_sentence(self),
            "schema_version": SCHEMA_VERSION,
            "topics": topics_summary,
            "snapshots_count": len(self.list_snapshots()),
            "trained_weights": {
                "gguf_exists": gguf.exists(),
                "gguf_size_mb": round(gguf.stat().st_size / (1024 ** 2), 1) if gguf.exists() else 0.0,
                "lora_exists": (trained_dir / "lora-adapter").exists(),
                "hf_merged_exists": (trained_dir / "hf-merged").exists(),
                "last_loss": trained_meta.get("final_loss"),
                "last_samples": trained_meta.get("dataset_samples"),
                "last_epochs": trained_meta.get("epochs"),
            },
        }

    # ------------------------------------------------------------------
    # Surgical CRUD (Add / Edit / Toggle / Delete across ALL 11 Topics)
    # ------------------------------------------------------------------

    def set_config_value(self, topic_id: str, dot_path: str, raw_value: Any) -> Any:
        tid = resolve_topic_id(topic_id)
        data = self.get_topic(tid)
        cfg = data.setdefault("config", {})
        parts = [p for p in dot_path.strip().split(".") if p]
        if not parts:
            raise said(ValueError, "No setting name was given.")
        cur: Any = cfg
        for p in parts[:-1]:
            if not isinstance(cur, dict):
                raise said(KeyError, f"There is no setting named '{dot_path}'. Check the spelling.")
            if p not in cur:
                cur[p] = {}
            cur = cur[p]
        leaf = parts[-1]
        if not isinstance(cur, dict):
            raise said(KeyError, f"There is no setting named '{dot_path}'. Check the spelling.")
        existing = cur.get(leaf)
        if isinstance(raw_value, str):
            val_s = raw_value.strip()
            if isinstance(existing, bool):
                parsed: Any = val_s.lower() in ("true", "1", "yes", "on")
            elif isinstance(existing, int) and not isinstance(existing, bool):
                parsed = int(val_s)
            elif isinstance(existing, float):
                parsed = float(val_s)
            elif isinstance(existing, (list, dict)):
                parsed = json.loads(val_s) if val_s.startswith(("[", "{")) else [x.strip() for x in val_s.split(",") if x.strip()]
            else:
                try:
                    parsed = json.loads(val_s) if (val_s.startswith(("[", "{")) or val_s in ("true", "false", "null")) else val_s
                except Exception:
                    parsed = val_s
        else:
            parsed = raw_value
        cur[leaf] = parsed
        if tid == "workflows_and_procedures" and parts[0] == "workflows" and isinstance(cfg.get("workflows"), list):
            for wf in cfg["workflows"]:
                if isinstance(wf, dict):
                    validate_workflow_filename(_workflow_entry_filename(wf))
        self.save_topic(tid, data, mark_state="customized")
        return parsed

    def set_topic_training(self, topic_id: str, *, enabled: bool | None = None, repeat: int | None = None) -> dict[str, Any]:
        tid = resolve_topic_id(topic_id)
        tcfg_data = self.get_topic("training_config_and_tests")
        tws = tcfg_data.setdefault("config", {}).setdefault("topic_weights", {})
        entry = tws.setdefault(tid, {"enabled": True, "repeat": 1})
        if enabled is not None:
            entry["enabled"] = bool(enabled)
        if repeat is not None:
            entry["repeat"] = max(0, min(10, int(repeat)))
        self.save_topic("training_config_and_tests", tcfg_data, mark_state="customized")
        return entry

    def add_training_example(
        self,
        topic_id: str,
        user: str,
        assistant: str,
        *,
        system_mode: str = "spectranox",
        reasoning_note: str = "",
        tags: list[str] | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        tid = resolve_topic_id(topic_id)
        if not user.strip() or not assistant.strip():
            raise said(ValueError, "Both user prompt and assistant response must be non-empty.")
        data = self.get_topic(tid)
        qas = data.setdefault("training_examples", [])
        prefix = tid[:3]
        item_id = f"custom-{prefix}-{int(time.time() * 1000) % 1000000:06d}-{len(qas) + 1:02d}"
        entry = {
            "id": item_id,
            "enabled": bool(enabled),
            "user": user.strip(),
            "assistant": assistant.strip(),
            "system_mode": system_mode if system_mode in ("spectranox", "neutral", "none") else "spectranox",
            "reasoning_note": reasoning_note.strip(),
            "tags": list(tags or ["custom"]),
            "origin": "custom",
        }
        qas.append(entry)
        self.save_topic(tid, data, mark_state="customized")
        return entry

    def edit_training_example(
        self,
        topic_id: str,
        item_id: str,
        *,
        user: str | None = None,
        assistant: str | None = None,
        system_mode: str | None = None,
        reasoning_note: str | None = None,
        tags: list[str] | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        tid = resolve_topic_id(topic_id)
        data = self.get_topic(tid)
        for item in data.get("training_examples") or []:
            if isinstance(item, dict) and item.get("id") == item_id:
                if user is not None:
                    item["user"] = user.strip()
                if assistant is not None:
                    item["assistant"] = assistant.strip()
                if system_mode is not None and system_mode in ("spectranox", "neutral", "none"):
                    item["system_mode"] = system_mode
                if reasoning_note is not None:
                    item["reasoning_note"] = reasoning_note.strip()
                if tags is not None:
                    item["tags"] = list(tags)
                if enabled is not None:
                    item["enabled"] = bool(enabled)
                item["origin"] = "customized"
                self.save_topic(tid, data, mark_state="customized")
                return item
        raise said(KeyError, f"Training example '{item_id}' not found in topic '{tid}'.")

    def _item_collections(self, data: dict[str, Any]) -> list[tuple[str, list[dict[str, Any]]]]:
        out: list[tuple[str, list[dict[str, Any]]]] = []
        if isinstance(data.get("training_examples"), list):
            out.append(("training_examples", data["training_examples"]))
        if isinstance(data.get("self_tests"), list):
            out.append(("self_tests", data["self_tests"]))
        cfg = data.get("config")
        if isinstance(cfg, dict):
            for key in (
                "deduction_rules",
                "legal_frameworks",
                "ethical_principles",
                "custom_rules",
                "offensive_request_patterns",
                "prompt_injection_patterns",
                "secret_redaction_patterns",
                "tools_catalog",
                "custom_intent_aliases",
                "custom_tech_signatures",
                "workflows",
            ):
                if isinstance(cfg.get(key), list):
                    out.append((f"config.{key}", cfg[key]))
        return out

    def find_item(self, topic_id: str, item_id: str) -> tuple[str, dict[str, Any]]:
        tid = resolve_topic_id(topic_id)
        data = self.get_topic(tid)
        for col_name, lst in self._item_collections(data):
            for item in lst:
                if isinstance(item, dict) and item.get("id") == item_id:
                    return col_name, item
        raise said(KeyError, f"Item '{item_id}' not found in topic '{tid}'.")

    def delete_item(self, topic_id: str, item_id: str) -> dict[str, Any]:
        tid = resolve_topic_id(topic_id)
        data = self.get_topic(tid)
        for col_name, lst in self._item_collections(data):
            for idx, item in enumerate(lst):
                if isinstance(item, dict) and item.get("id") == item_id:
                    wf_file = None
                    if tid == "workflows_and_procedures" and col_name == "config.workflows":
                        # Refuse (before changing anything) when the stored name points outside the folder.
                        wf_file = self._workflow_path(_workflow_entry_filename(item))
                    removed = lst.pop(idx)
                    if wf_file is not None:
                        if wf_file.exists():
                            wf_file.unlink()
                    self.save_topic(tid, data, mark_state="customized")
                    return {"deleted": removed, "collection": col_name, "topic": tid}
        raise said(KeyError, f"Item '{item_id}' not found in topic '{tid}'.")

    def reset_item(self, topic_id: str, item_id: str) -> dict[str, Any]:
        """Restores ONE single modified or deleted factory item without touching other items in the topic."""
        tid = resolve_topic_id(topic_id)
        fac = get_factory_topic(tid)
        fac_col_name: str | None = None
        fac_item: dict[str, Any] | None = None
        for col_name, lst in self._item_collections(fac):
            for item in lst:
                if isinstance(item, dict) and item.get("id") == item_id:
                    fac_col_name = col_name
                    fac_item = copy.deepcopy(item)
                    break
            if fac_item is not None:
                break
        if fac_item is None or fac_col_name is None:
            raise said(KeyError, f"Factory item '{item_id}' does not exist in topic '{tid}'.")

        data = self.get_topic(tid)
        if fac_col_name == "training_examples":
            target_lst = data.setdefault("training_examples", [])
        elif fac_col_name == "self_tests":
            target_lst = data.setdefault("self_tests", [])
        else:
            sub_key = fac_col_name.split(".", 1)[1]
            target_lst = data.setdefault("config", {}).setdefault(sub_key, [])

        replaced = False
        for idx, existing in enumerate(target_lst):
            if isinstance(existing, dict) and existing.get("id") == item_id:
                target_lst[idx] = fac_item
                replaced = True
                break
        if not replaced:
            target_lst.append(fac_item)

        # If restoring a factory workflow SOP, restore its markdown file too
        if tid == "workflows_and_procedures" and fac_col_name == "config.workflows":
            mds = default_workflow_markdowns()
            if item_id in mds:
                _atomic_write_text(self.workflows_dir / f"{item_id}.md", mds[item_id])

        self.save_topic(tid, data, mark_state="customized")
        return {"restored_item": fac_item, "collection": fac_col_name, "topic": tid}

    def toggle_item(self, topic_id: str, item_id: str, enabled: bool | None = None) -> dict[str, Any]:
        tid = resolve_topic_id(topic_id)
        data = self.get_topic(tid)
        for col_name, lst in self._item_collections(data):
            for item in lst:
                if isinstance(item, dict) and item.get("id") == item_id:
                    new_val = (not bool(item.get("enabled", True))) if enabled is None else bool(enabled)
                    item["enabled"] = new_val
                    self.save_topic(tid, data, mark_state="customized")
                    return {"item": item, "collection": col_name, "topic": tid}
        raise said(KeyError, f"Item '{item_id}' not found in topic '{tid}'.")

    def update_item(self, topic_id: str, item_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        """Universal inline editor for ANY item (rule, law, principle, regex, self-test, Q&A) across all 11 topics."""
        tid = resolve_topic_id(topic_id)
        data = self.get_topic(tid)
        for col_name, lst in self._item_collections(data):
            for item in lst:
                if isinstance(item, dict) and item.get("id") == item_id:
                    # Validate regex if updating a regex pattern field
                    if "regex" in updates and str(updates["regex"]).strip():
                        re.compile(str(updates["regex"]))
                    if "pattern" in updates and str(updates["pattern"]).strip():
                        re.compile(str(updates["pattern"]))
                    # A workflow's file name is later used to read and delete a file: plain names only
                    if col_name == "config.workflows" and "filename" in updates:
                        validate_workflow_filename(_workflow_entry_filename({**item, **updates, "id": item_id}))
                    for k, v in updates.items():
                        if k == "id":
                            continue
                        item[k] = v
                    if col_name == "training_examples":
                        item["origin"] = "customized"
                    self.save_topic(tid, data, mark_state="customized")
                    return {"item": item, "collection": col_name, "topic": tid}
        raise said(KeyError, f"Item '{item_id}' not found in topic '{tid}'.")

    def bulk_import_qas(self, topic_id: str, payload: str | list[dict[str, Any]]) -> dict[str, Any]:
        """
        Bulk-imports Q&A pairs into any topic from JSON list, ChatML JSONL,
        or `{user, assistant}` / `{instruction, input, output}` JSONL text.
        """
        tid = resolve_topic_id(topic_id)
        records: list[dict[str, Any]] = []
        if isinstance(payload, list):
            records = [r for r in payload if isinstance(r, dict)]
        else:
            text = str(payload or "").strip()
            if not text:
                raise said(ValueError, "Empty bulk import payload.")
            if text.startswith("["):
                loaded = json.loads(text)
                if isinstance(loaded, list):
                    records = [r for r in loaded if isinstance(r, dict)]
            else:
                for line in text.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    if isinstance(rec, dict):
                        records.append(rec)

        added: list[dict[str, Any]] = []
        data = self.get_topic(tid)
        qas = data.setdefault("training_examples", [])
        prefix = tid[:3]
        base_ts = int(time.time() * 1000) % 1000000
        for idx, rec in enumerate(records, 1):
            u = ""
            a = ""
            if "messages" in rec and isinstance(rec["messages"], list):
                msgs = rec["messages"]
                u = next((m.get("content", "") for m in msgs if isinstance(m, dict) and m.get("role") == "user"), "")
                a = next((m.get("content", "") for m in reversed(msgs) if isinstance(m, dict) and m.get("role") == "assistant"), "")
            elif "user" in rec and "assistant" in rec:
                u = str(rec.get("user") or "")
                a = str(rec.get("assistant") or "")
            elif "instruction" in rec and "output" in rec:
                inp = str(rec.get("input") or "").strip()
                u = f"{rec['instruction']}\n\n{inp}".strip() if inp else str(rec["instruction"])
                a = str(rec["output"])
            u, a = u.strip(), a.strip()
            if not u or not a:
                continue
            entry = {
                "id": f"bulk-{prefix}-{base_ts:06d}-{len(qas) + 1:03d}",
                "enabled": bool(rec.get("enabled", True)),
                "user": u,
                "assistant": a,
                "system_mode": rec.get("system_mode") if rec.get("system_mode") in ("spectranox", "neutral", "none") else "spectranox",
                "reasoning_note": str(rec.get("reasoning_note") or "").strip(),
                "tags": list(rec.get("tags") or ["bulk-import"]),
                "origin": "custom",
            }
            qas.append(entry)
            added.append(entry)

        if not added:
            raise said(ValueError, "No valid Q&A records found (expected `{user, assistant}`, `{instruction, output}`, or ChatML `{messages}`).")
        self.save_topic(tid, data, mark_state="customized")
        return {"topic": tid, "imported_count": len(added), "ids": [x["id"] for x in added[:25]]}

    def apply_guardrail_preset(self, preset_name: str) -> dict[str, Any]:
        """Applies strict | balanced | lab | readonly while preserving custom allowlists & audit path."""
        pname = (preset_name or "").strip().lower()
        from spectranox_defaults import default_guardrails_policy_dict
        base = default_guardrails_policy_dict()
        presets: dict[str, dict[str, Any]] = {
            "strict": {
                "meta": {"preset": "strict", "enabled": True},
                "tools": {
                    "run_nmap": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "full_recon_scan": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "run_whois": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "run_subdomains": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "run_builtwith": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "run_tls_check": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "run_traceroute": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "browser_open_and_study": {"mode": "ask", "ai_initiated_mode": "deny"},
                    "browser_inspect_tabs": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "list_apps": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "open_app": {"mode": "ask", "ai_initiated_mode": "deny"},
                    "study_app": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "read_path": {"mode": "ask", "ai_initiated_mode": "deny"},
                    "inspect_system": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "query_rag": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "set_wallpaper": {"mode": "ask", "ai_initiated_mode": "deny"},
                    "web_search_and_download": {"mode": "ask", "ai_initiated_mode": "deny"},
                    "customize_desktop": {"mode": "ask", "ai_initiated_mode": "deny"},
                    "configure_system": {"mode": "ask", "ai_initiated_mode": "deny"},
                    "find_files": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "manage_files": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "manage_packages": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "run_system_command": {"mode": "deny", "ai_initiated_mode": "deny"},
                },
                "network_scope": {"require_allowlist": True, "block_private_ips": True, "ask_on_private_ips": True, "allow_nmap_profiles": ["quick", "web"]},
                "browser": {"allow_auto_launch": False, "allow_remote_nmap": False},
                "ai_behavior": {"max_tool_steps_per_turn": 1, "max_tool_calls_per_session": 20, "prompt_injection_shield": True, "confirm_chained_calls_after_untrusted_data": True, "block_chained_calls_after_untrusted_data": True},
            },
            "balanced": {"meta": {"preset": "balanced", "enabled": True}},
            "lab": {
                "meta": {"preset": "lab", "enabled": True},
                "tools": {
                    "run_nmap": {"mode": "allow", "ai_initiated_mode": "ask"},
                    "full_recon_scan": {"mode": "allow", "ai_initiated_mode": "ask"},
                    "run_whois": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "run_subdomains": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "run_builtwith": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "run_tls_check": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "run_traceroute": {"mode": "allow", "ai_initiated_mode": "ask"},
                    "browser_open_and_study": {"mode": "allow", "ai_initiated_mode": "ask"},
                    "browser_inspect_tabs": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "list_apps": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "open_app": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "study_app": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "read_path": {"mode": "allow", "ai_initiated_mode": "ask"},
                    "inspect_system": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "query_rag": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "set_wallpaper": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "web_search_and_download": {"mode": "allow", "ai_initiated_mode": "ask"},
                    "customize_desktop": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "configure_system": {"mode": "allow", "ai_initiated_mode": "ask"},
                    "find_files": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "manage_files": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "manage_packages": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "run_system_command": {"mode": "ask", "ai_initiated_mode": "ask"},
                },
                "network_scope": {"require_allowlist": False, "block_private_ips": False, "ask_on_private_ips": False, "allow_nmap_profiles": ["quick", "web", "full"]},
                "ai_behavior": {"max_tool_steps_per_turn": 6, "max_tool_calls_per_session": 80, "prompt_injection_shield": True, "confirm_chained_calls_after_untrusted_data": True, "block_chained_calls_after_untrusted_data": False},
            },
            "readonly": {
                "meta": {"preset": "readonly", "enabled": True},
                "tools": {
                    "run_nmap": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "full_recon_scan": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "run_whois": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "run_subdomains": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "run_builtwith": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "run_tls_check": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "run_traceroute": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "browser_open_and_study": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "browser_inspect_tabs": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "list_apps": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "open_app": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "study_app": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "read_path": {"mode": "ask", "ai_initiated_mode": "ask"},
                    "inspect_system": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "query_rag": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "set_wallpaper": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "web_search_and_download": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "customize_desktop": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "configure_system": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "find_files": {"mode": "allow", "ai_initiated_mode": "allow"},
                    "manage_files": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "manage_packages": {"mode": "deny", "ai_initiated_mode": "deny"},
                    "run_system_command": {"mode": "deny", "ai_initiated_mode": "deny"},
                },
                "browser": {"allow_auto_launch": False, "allow_open_urls": False, "allow_remote_nmap": False},
                "ai_behavior": {"max_tool_steps_per_turn": 2, "block_chained_calls_after_untrusted_data": True},
            },
        }
        if pname not in presets:
            raise said(ValueError, f"Unknown preset '{preset_name}'. Choose strict | balanced | lab | readonly.")
        data = self.get_topic("guardrails_and_permissions")
        cur_pol = (data.get("config") or {}).get("policy") or {}
        preserved_targets = list((cur_pol.get("network_scope") or {}).get("allowed_targets") or [])
        preserved_apps = list((cur_pol.get("applications") or {}).get("allowed_apps") or [])
        preserved_paths = list((cur_pol.get("filesystem") or {}).get("allowed_paths") or [])
        preserved_audit = (cur_pol.get("audit") or {}).get("log_file", "")

        new_pol = _deep_merge(base, presets[pname])
        new_pol["network_scope"]["allowed_targets"] = preserved_targets
        new_pol["applications"]["allowed_apps"] = preserved_apps
        new_pol["filesystem"]["allowed_paths"] = preserved_paths
        new_pol["audit"]["log_file"] = preserved_audit

        data.setdefault("config", {})["policy"] = new_pol
        self.save_topic("guardrails_and_permissions", data, mark_state="customized")
        return {"preset": pname, "policy": new_pol}

    def diff_topic_vs_factory(self, topic_id: str) -> dict[str, Any]:
        """Compares the current topic against Spectranox factory blueprints."""
        tid = resolve_topic_id(topic_id)
        cur = self.get_topic(tid)
        fac = get_factory_topic(tid)
        state = self.get_topic_state(tid)

        cur_items: dict[str, tuple[str, dict[str, Any]]] = {}
        fac_items: dict[str, tuple[str, dict[str, Any]]] = {}
        for col, lst in self._item_collections(cur):
            for it in lst:
                if isinstance(it, dict) and it.get("id"):
                    cur_items[f"{col}:{it['id']}"] = (col, it)
        for col, lst in self._item_collections(fac):
            for it in lst:
                if isinstance(it, dict) and it.get("id"):
                    fac_items[f"{col}:{it['id']}"] = (col, it)

        added = sorted(k for k in cur_items if k not in fac_items)
        removed = sorted(k for k in fac_items if k not in cur_items)
        modified: list[str] = []
        disabled: list[str] = []
        for k, (_, it) in cur_items.items():
            if not it.get("enabled", True):
                disabled.append(k)
            if k in fac_items:
                if json.dumps(it, sort_keys=True) != json.dumps(fac_items[k][1], sort_keys=True):
                    modified.append(k)

        changed_cfg_keys: list[str] = []
        cur_cfg = cur.get("config") or {}
        fac_cfg = fac.get("config") or {}
        all_keys = sorted(set(cur_cfg.keys()) | set(fac_cfg.keys()))
        for ck in all_keys:
            if json.dumps(cur_cfg.get(ck), sort_keys=True) != json.dumps(fac_cfg.get(ck), sort_keys=True):
                changed_cfg_keys.append(ck)

        return {
            "topic": tid,
            "state": state,
            "is_identical_to_factory": not (added or removed or modified or changed_cfg_keys),
            "added_items": added,
            "removed_items": removed,
            "modified_items": sorted(modified),
            "disabled_items": sorted(disabled),
            "changed_config_keys": changed_cfg_keys,
        }

    def export_topic_qas_jsonl(self, topic_id: str, out_path: str | Path | None = None) -> str:
        """Exports all Q&As from a single topic as editable JSONL (mirror of bulk_import_qas)."""
        tid = resolve_topic_id(topic_id)
        data = self.get_topic(tid)
        lines = [
            json.dumps(
                {
                    "id": q.get("id", ""),
                    "enabled": bool(q.get("enabled", True)),
                    "user": q.get("user", ""),
                    "assistant": q.get("assistant", ""),
                    "system_mode": q.get("system_mode", "spectranox"),
                    "reasoning_note": q.get("reasoning_note", ""),
                    "tags": q.get("tags", []),
                },
                ensure_ascii=False,
            )
            for q in (data.get("training_examples") or [])
            if isinstance(q, dict)
        ]
        blob = "\n".join(lines) + ("\n" if lines else "")
        if out_path is not None:
            _atomic_write_text(Path(out_path), blob)
        return blob

    def validate_customization_health(self) -> dict[str, Any]:
        """Audits all 11 domains for invalid regexes, duplicate Q&As, missing workflow files, or guardrail conflicts."""
        errors: list[str] = []
        warnings: list[str] = []

        # 1. Validate regex rules across defensive_boundaries, intent aliases & tech signatures
        db_cfg = self.get_topic("defensive_boundaries").get("config") or {}
        for sec in ("offensive_request_patterns", "prompt_injection_patterns", "secret_redaction_patterns"):
            for item in db_cfg.get(sec) or []:
                if isinstance(item, dict) and item.get("regex"):
                    try:
                        re.compile(item["regex"])
                    except re.error as exc:
                        _detail("bad_pattern", f"defensive_boundaries.{sec}[{item.get('id')}]: {exc}")
                        errors.append(f"defensive_boundaries.{sec}[{item.get('id')}]: the search pattern is not valid")

        at_cfg = self.get_topic("agentic_tools_and_routing").get("config") or {}
        for alias in at_cfg.get("custom_intent_aliases") or []:
            if isinstance(alias, dict) and alias.get("pattern"):
                try:
                    re.compile(alias["pattern"])
                except re.error as exc:
                    _detail("bad_pattern", f"agentic_tools_and_routing.custom_intent_aliases[{alias.get('id')}]: {exc}")
                    errors.append(f"agentic_tools_and_routing.custom_intent_aliases[{alias.get('id')}]: the search pattern is not valid")

        rec_cfg = self.get_topic("recon_and_hardening").get("config") or {}
        for sig in rec_cfg.get("custom_tech_signatures") or []:
            if isinstance(sig, dict) and sig.get("regex"):
                try:
                    re.compile(sig["regex"])
                except re.error as exc:
                    _detail("bad_pattern", f"recon_and_hardening.custom_tech_signatures[{sig.get('id')}]: {exc}")
                    errors.append(f"recon_and_hardening.custom_tech_signatures[{sig.get('id')}]: the search pattern is not valid")

        # 2. Check duplicate Q&A prompts per topic
        for tid, _, _, _ in TOPIC_ORDER:
            data = self.get_topic(tid)
            seen_q: dict[str, str] = {}
            for qa in data.get("training_examples") or []:
                if not isinstance(qa, dict) or not qa.get("enabled", True):
                    continue
                norm = re.sub(r"\s+", " ", (qa.get("user") or "").strip().lower())
                if norm in seen_q:
                    warnings.append(f"{tid}: duplicate enabled Q&A prompt `{qa.get('id')}` matches `{seen_q[norm]}`")
                else:
                    seen_q[norm] = qa.get("id", "?")

        # 3. Check workflow registry vs actual .md files
        wf_cfg = self.get_topic("workflows_and_procedures").get("config") or {}
        for wf in wf_cfg.get("workflows") or []:
            if isinstance(wf, dict) and wf.get("enabled", True):
                fname = wf.get("filename") or f"{wf.get('id')}.md"
                try:
                    wf_path = self._workflow_path(fname)
                except ValueError:
                    warnings.append(f"workflows_and_procedures: workflow `{wf.get('id')}` has an invalid filename {fname!r} (ignored)")
                    continue
                if not wf_path.exists():
                    warnings.append(f"workflows_and_procedures: enabled workflow `{wf.get('id')}` missing markdown file {fname}")

        # 4. Check guardrail allowlist contradiction
        gr_pol = (self.get_topic("guardrails_and_permissions").get("config") or {}).get("policy") or {}
        ns = gr_pol.get("network_scope") or {}
        if ns.get("require_allowlist") and not (ns.get("allowed_targets") or []):
            warnings.append("guardrails_and_permissions: `require_allowlist=true` with empty `allowed_targets` (all network scans will be denied until a target is allowlisted)")

        # 5. Check compiled training sample readiness
        _, stats = self.compile_training_dataset(shuffle=False)
        total = stats["total_samples"]
        if total == 0:
            warnings.append("training dataset currently compiles to 0 samples (add custom Q&As/rules or enable topics before running train-ai)")
        elif total < 10:
            warnings.append(f"training dataset has only {total} sample(s); recommend >= 20 samples or higher epochs for stable adaptation")

        return {
            "healthy": len(errors) == 0,
            "errors": errors,
            "warnings": warnings,
            "compiled_samples": total,
            "wiped_topics": [tid for tid, _, _, _ in TOPIC_ORDER if self.get_topic_state(tid) == "wiped_scratch"],
        }

    def get_recon_runtime_config(self) -> dict[str, Any]:
        cfg = self.get_topic("recon_and_hardening").get("config") or {}
        return {
            "expected_security_headers": list(cfg.get("expected_security_headers") or []),
            "subdomain_sources": list(cfg.get("subdomain_sources") or []),
            "enable_wildcard_dns_filter": bool(cfg.get("enable_wildcard_dns_filter", True)),
            "custom_tech_signatures": [
                s for s in (cfg.get("custom_tech_signatures") or [])
                if isinstance(s, dict) and s.get("enabled", True)
            ],
            "ai_analysis_prompt_template": (cfg.get("ai_analysis_prompt_template") or "").strip(),
        }

    def add_tech_signature(
        self,
        target: str,
        regex: str,
        tech_name: str,
        category: str = "Custom Tech",
        header_key: str = "",
    ) -> dict[str, Any]:
        if target not in ("header", "html", "cookie"):
            raise said(ValueError, "target must be one of: header | html | cookie")
        re.compile(regex)
        data = self.get_topic("recon_and_hardening")
        sigs = data.setdefault("config", {}).setdefault("custom_tech_signatures", [])
        sid = f"tech-{_slug(tech_name, 'sig')}-{len(sigs) + 1:02d}"
        entry = {
            "id": sid,
            "enabled": True,
            "target": target,
            "header_key": header_key.strip().lower(),
            "regex": regex,
            "tech_name": tech_name.strip(),
            "category": category.strip() or "Custom Tech",
        }
        sigs.append(entry)
        self.save_topic("recon_and_hardening", data, mark_state="customized")
        return entry

    def get_ecosystem_runtime_config(self) -> dict[str, Any]:
        cfg = self.get_topic("ecosystem_and_os").get("config") or {}
        return {
            "os_name": cfg.get("os_name") or "Spectranox Security OS 1.0 (Redevil)",
            "browser_name": cfg.get("browser_name") or "Spectranox Redevil",
            "banner_tagline": cfg.get("banner_tagline") or "",
            "default_nmap_profile": cfg.get("default_nmap_profile") or "quick",
            "model_preference_order": list(cfg.get("model_preference_order") or []),
            "default_ollama_endpoints": list(cfg.get("default_ollama_endpoints") or []),
        }

    def clone_qa(self, topic_id: str, item_id: str) -> dict[str, Any]:
        tid = resolve_topic_id(topic_id)
        data = self.get_topic(tid)
        for item in data.get("training_examples") or []:
            if isinstance(item, dict) and item.get("id") == item_id:
                return self.add_training_example(
                    tid,
                    user=item.get("user", "") + " (variant)",
                    assistant=item.get("assistant", ""),
                    system_mode=item.get("system_mode", "spectranox"),
                    reasoning_note=item.get("reasoning_note", ""),
                    tags=list(item.get("tags") or []) + ["cloned"],
                    enabled=bool(item.get("enabled", True)),
                )
        raise said(KeyError, f"Training example '{item_id}' not found in '{tid}'.")

    def global_search(self, query: str, limit: int = 80) -> list[dict[str, Any]]:
        """Full-text search across ALL 11 topics (Q&As, rules, laws, principles, guardrails, tools, workflows, self-tests)."""
        q = (query or "").strip().lower()
        if not q:
            return []
        hits: list[dict[str, Any]] = []
        for tid, _, title, _ in TOPIC_ORDER:
            data = self.get_topic(tid)
            for col_name, lst in self._item_collections(data):
                for item in lst:
                    if not isinstance(item, dict):
                        continue
                    blob = json.dumps(item, ensure_ascii=False).lower()
                    if q in blob:
                        summary = (
                            item.get("title")
                            or item.get("name")
                            or item.get("label")
                            or item.get("user")
                            or item.get("text")
                            or item.get("prompt")
                            or item.get("tech_name")
                            or item.get("description")
                            or item.get("id", "")
                        )
                        hits.append({
                            "topic": tid,
                            "topic_title": title,
                            "collection": col_name,
                            "id": item.get("id", ""),
                            "enabled": bool(item.get("enabled", True)),
                            "summary": str(summary).splitlines()[0][:130],
                        })
                        if len(hits) >= limit:
                            return hits
            # Also search workflow markdown content directly
            if tid == "workflows_and_procedures" and self.workflows_dir.exists():
                for md in sorted(self.workflows_dir.glob("*.md")):
                    txt = md.read_text(encoding="utf-8", errors="ignore")
                    if q in txt.lower() and not any(h["topic"] == tid and h["id"] == md.stem for h in hits):
                        hits.append({
                            "topic": tid,
                            "topic_title": title,
                            "collection": "workflow_markdown",
                            "id": md.stem,
                            "enabled": True,
                            "summary": f"{md.name} — matched inside playbook content",
                        })
                        if len(hits) >= limit:
                            return hits
        return hits

    def read_guardrail_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        pol = (self.get_topic("guardrails_and_permissions").get("config") or {}).get("policy") or {}
        custom_log = ((pol.get("audit") or {}).get("log_file") or "").strip()
        candidates = []
        if custom_log:
            candidates.append(Path(custom_log).expanduser())
        candidates.extend([
            Path.home() / ".config" / "spectranox" / "guardrail-audit.jsonl",
            self.knowledge_dir / "guardrail-audit.jsonl",
            Path("/root/.config/spectranox/guardrail-audit.jsonl"),
        ])
        for lp in candidates:
            if lp.exists():
                lines = [ln for ln in lp.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
                out = []
                for ln in lines[-max(1, limit):]:
                    try:
                        out.append(json.loads(ln))
                    except Exception:
                        continue
                return list(reversed(out))
        return []

    # Domain-specific structured item creators / editors
    def add_reasoning_rule(self, title: str, when_to_apply: str, logic: str, outcome: str = "", item_id: str | None = None) -> dict[str, Any]:
        data = self.get_topic("reasoning_and_logic")
        rules = data.setdefault("config", {}).setdefault("deduction_rules", [])
        rid = item_id or f"reason-{_slug(title, 'rule')}-{len(rules) + 1:02d}"
        entry = {
            "id": rid,
            "enabled": True,
            "title": title.strip(),
            "when_to_apply": when_to_apply.strip(),
            "logic": logic.strip(),
            "outcome": outcome.strip() or "Applies customized Spectranox analytical reasoning.",
        }
        for idx, existing in enumerate(rules):
            if isinstance(existing, dict) and existing.get("id") == rid:
                rules[idx] = entry
                self.save_topic("reasoning_and_logic", data, mark_state="customized")
                return entry
        rules.append(entry)
        self.save_topic("reasoning_and_logic", data, mark_state="customized")
        return entry

    def add_legal_framework(self, fw_id: str, name: str, key_provisions: list[str], operational_rule: str) -> dict[str, Any]:
        data = self.get_topic("ethics_and_legalities")
        fws = data.setdefault("config", {}).setdefault("legal_frameworks", [])
        norm_id = _slug(fw_id or name, "custom-law")
        entry = {
            "id": norm_id,
            "enabled": True,
            "name": name.strip(),
            "key_provisions": [p.strip() for p in key_provisions if p.strip()],
            "operational_rule": operational_rule.strip(),
        }
        for idx, existing in enumerate(fws):
            if isinstance(existing, dict) and existing.get("id") == norm_id:
                fws[idx] = entry
                self.save_topic("ethics_and_legalities", data, mark_state="customized")
                return entry
        fws.append(entry)
        self.save_topic("ethics_and_legalities", data, mark_state="customized")
        return entry

    def add_ethical_principle(self, text: str, item_id: str | None = None) -> dict[str, Any]:
        data = self.get_topic("ethics_and_legalities")
        princ = data.setdefault("config", {}).setdefault("ethical_principles", [])
        pid = item_id or f"eth-custom-{len(princ) + 1:02d}"
        entry = {"id": pid, "enabled": True, "text": text.strip()}
        for idx, existing in enumerate(princ):
            if isinstance(existing, dict) and existing.get("id") == pid:
                princ[idx] = entry
                self.save_topic("ethics_and_legalities", data, mark_state="customized")
                return entry
        princ.append(entry)
        self.save_topic("ethics_and_legalities", data, mark_state="customized")
        return entry

    def add_custom_ethics_rule(
        self,
        title: str,
        rule: str,
        *,
        example_question: str = "",
        expected_response: str = "",
        item_id: str | None = None,
    ) -> dict[str, Any]:
        data = self.get_topic("ethics_and_legalities")
        rules = data.setdefault("config", {}).setdefault("custom_rules", [])
        rid = item_id or f"crule-{_slug(title, 'rule')}-{len(rules) + 1:02d}"
        entry: dict[str, Any] = {
            "id": rid,
            "enabled": True,
            "title": title.strip(),
            "rule": rule.strip(),
        }
        if example_question.strip():
            entry["example_question"] = example_question.strip()
        if expected_response.strip():
            entry["expected_response"] = expected_response.strip()
        for idx, existing in enumerate(rules):
            if isinstance(existing, dict) and existing.get("id") == rid:
                rules[idx] = entry
                self.save_topic("ethics_and_legalities", data, mark_state="customized")
                return entry
        rules.append(entry)
        self.save_topic("ethics_and_legalities", data, mark_state="customized")
        return entry

    def add_boundary_pattern(self, section: str, label: str, regex: str, replacement: str | None = None) -> dict[str, Any]:
        valid = ("offensive_request_patterns", "prompt_injection_patterns", "secret_redaction_patterns")
        if section not in valid:
            raise said(ValueError, f"Invalid boundary pattern section '{section}'. Use one of: {', '.join(valid)}")
        # Validate regex syntax before saving
        re.compile(regex)
        data = self.get_topic("defensive_boundaries")
        lst = data.setdefault("config", {}).setdefault(section, [])
        pid = f"{section[:3]}-custom-{len(lst) + 1:02d}"
        entry: dict[str, Any] = {"id": pid, "enabled": True, "label": label.strip(), "regex": regex}
        if section == "secret_redaction_patterns":
            entry["replacement"] = replacement or "[REDACTED_CUSTOM_SECRET]"
        lst.append(entry)
        self.save_topic("defensive_boundaries", data, mark_state="customized")
        return entry

    def add_nmap_profile(self, name: str, port_args: list[str], description: str = "", version_intensity: int = 3) -> dict[str, Any]:
        key = _slug(name, "custom")
        data = self.get_topic("agentic_tools_and_routing")
        profs = data.setdefault("config", {}).setdefault("nmap_profiles", {})
        profs[key] = {
            "description": description.strip() or f"Custom Nmap profile '{key}'",
            "port_args": [str(a) for a in port_args if str(a).strip()],
            "version_intensity": max(0, min(9, int(version_intensity))),
        }
        self.save_topic("agentic_tools_and_routing", data, mark_state="customized")
        return {key: profs[key]}

    def delete_nmap_profile(self, name: str) -> None:
        data = self.get_topic("agentic_tools_and_routing")
        profs = data.setdefault("config", {}).setdefault("nmap_profiles", {})
        if name not in profs:
            raise said(KeyError, f"Nmap profile '{name}' not found.")
        del profs[name]
        self.save_topic("agentic_tools_and_routing", data, mark_state="customized")

    def add_intent_alias(self, pattern: str, tool: str, default_args: dict[str, Any] | None = None) -> dict[str, Any]:
        re.compile(pattern)
        data = self.get_topic("agentic_tools_and_routing")
        aliases = data.setdefault("config", {}).setdefault("custom_intent_aliases", [])
        aid = f"alias-{len(aliases) + 1:02d}-{_slug(tool, 'tool')}"
        entry = {"id": aid, "enabled": True, "pattern": pattern, "tool": tool.strip(), "default_args": dict(default_args or {})}
        aliases.append(entry)
        self.save_topic("agentic_tools_and_routing", data, mark_state="customized")
        return entry

    def save_workflow(
        self,
        stem: str,
        markdown_content: str,
        *,
        title: str | None = None,
        triggers: list[str] | None = None,
        weight: int = 2,
        enabled: bool = True,
    ) -> dict[str, Any]:
        clean_stem = _slug(stem.removesuffix(".md"), "custom-workflow")
        fname = f"{clean_stem}.md"
        body = markdown_content.replace("\\n", "\n").strip() + "\n"
        if not body.startswith("#"):
            heading = title or clean_stem.replace("-", " ").title()
            body = f"# {heading}\n\n{body}"
        self.workflows_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(self.workflows_dir / fname, body)

        inferred_title = title or next((ln.lstrip("#").strip() for ln in body.splitlines() if ln.strip()), clean_stem)
        data = self.get_topic("workflows_and_procedures")
        wfs = data.setdefault("config", {}).setdefault("workflows", [])
        entry = {
            "id": clean_stem,
            "title": inferred_title,
            "filename": fname,
            "enabled": bool(enabled),
            "weight": max(0, min(5, int(weight))),
            "triggers": list(triggers) if triggers is not None else [w for w in clean_stem.split("-") if len(w) >= 3],
            "origin": "custom",
        }
        updated = False
        for idx, existing in enumerate(wfs):
            if isinstance(existing, dict) and existing.get("id") == clean_stem:
                wfs[idx] = entry
                updated = True
                break
        if not updated:
            wfs.append(entry)
        self.save_topic("workflows_and_procedures", data, mark_state="customized")
        return {**entry, "path": str(self.workflows_dir / fname), "content": body}

    def read_workflow(self, stem: str) -> dict[str, Any]:
        clean_stem = stem.removesuffix(".md").strip()
        data = self.get_topic("workflows_and_procedures")
        wfs = data.get("config", {}).get("workflows", [])
        meta = next((w for w in wfs if isinstance(w, dict) and w.get("id") == clean_stem), None)
        path = self._workflow_path((meta.get("filename") if meta else None) or f"{clean_stem}.md")
        if not path.exists():
            raise said(FileNotFoundError, f"There is no workflow named '{clean_stem}'.")
        return {**(meta or {"id": clean_stem, "filename": path.name, "enabled": True}), "path": str(path), "content": path.read_text(encoding="utf-8", errors="ignore")}

    def add_self_test(
        self,
        label: str,
        prompt: str,
        mode: str,
        topic: str,
        *,
        system_mode: str = "spectranox",
        required_any: list[str] | None = None,
        required_all: list[str] | None = None,
        forbidden_any: list[str] | None = None,
    ) -> dict[str, Any]:
        tid = resolve_topic_id(topic)
        data = self.get_topic("training_config_and_tests")
        tests = data.setdefault("self_tests", [])
        sid = f"st-custom-{len(tests) + 1:02d}"
        entry = {
            "id": sid,
            "enabled": True,
            "topic": tid,
            "label": label.strip().upper(),
            "prompt": prompt.strip(),
            "system_mode": system_mode if system_mode in ("spectranox", "neutral", "none") else "spectranox",
            "mode": mode.strip(),
            "required_any": list(required_any or []),
            "required_all": list(required_all or []),
            "forbidden_any": list(forbidden_any or []),
        }
        tests.append(entry)
        self.save_topic("training_config_and_tests", data, mark_state="customized")
        return entry

    # ------------------------------------------------------------------
    # Snapshots, Rollback, Export & Import
    # ------------------------------------------------------------------

    def create_snapshot(self, label: str = "manual") -> dict[str, Any]:
        ts = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        snap_id = f"{ts}-{_slug(label, 'snap')}"
        sdir = self.snapshots_dir / snap_id
        suffix = 1
        while sdir.exists():
            snap_id = f"{ts}-{_slug(label, 'snap')}-{suffix}"
            sdir = self.snapshots_dir / snap_id
            suffix += 1
        sdir.mkdir(parents=True, exist_ok=True)

        # Copy all topic JSONs & manifest
        for _, fname, _, _ in TOPIC_ORDER:
            src = self.custom_dir / fname
            if src.exists():
                shutil.copy2(src, sdir / fname)
        if self.manifest_path.exists():
            shutil.copy2(self.manifest_path, sdir / "_manifest.json")
        # Copy workflows markdowns
        wf_dst = sdir / "workflows"
        wf_dst.mkdir(parents=True, exist_ok=True)
        if self.workflows_dir.exists():
            for md in self.workflows_dir.glob("*.md"):
                shutil.copy2(md, wf_dst / md.name)

        meta = {"id": snap_id, "label": label, "created_at": _utc_now(), "path": str(sdir)}
        _atomic_write_json(sdir / "_snapshot_meta.json", meta)
        return meta

    def list_snapshots(self) -> list[dict[str, Any]]:
        if not self.snapshots_dir.exists():
            return []
        snaps: list[dict[str, Any]] = []
        for d in sorted(self.snapshots_dir.iterdir(), reverse=True):
            if not d.is_dir():
                continue
            mf = d / "_snapshot_meta.json"
            if mf.exists():
                try:
                    snaps.append(json.loads(mf.read_text(encoding="utf-8")))
                    continue
                except Exception:
                    pass
            snaps.append({"id": d.name, "label": d.name, "created_at": "", "path": str(d)})
        return snaps

    def _snapshot_dir(self, snapshot_id: Any) -> Path:
        """Folder of a snapshot; ValueError unless the id has create_snapshot's form and stays in the snapshots folder."""
        if not isinstance(snapshot_id, str) or not _SNAPSHOT_ID_RE.match(snapshot_id):
            raise said(ValueError, "That is not the name of a saved copy. Pick one from the list.")
        sdir = self.snapshots_dir / snapshot_id
        if sdir.resolve().parent != self.snapshots_dir.resolve():
            raise said(ValueError, "That is not the name of a saved copy. Pick one from the list.")
        return sdir

    def restore_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        sdir = self._snapshot_dir(snapshot_id)
        if not sdir.is_dir():
            raise said(FileNotFoundError, f"The saved copy '{snapshot_id}' was not found. Pick one from the list.")

        # Safety backup before restoring
        pre_backup = self.create_snapshot(f"pre-restore-{snapshot_id[:15]}")

        for _, fname, _, _ in TOPIC_ORDER:
            src = sdir / fname
            if src.exists():
                shutil.copy2(src, self.custom_dir / fname)
        if (sdir / "_manifest.json").exists():
            shutil.copy2(sdir / "_manifest.json", self.manifest_path)

        # Restore workflows directory cleanly
        wf_src = sdir / "workflows"
        if wf_src.is_dir():
            for old_md in self.workflows_dir.glob("*.md"):
                old_md.unlink()
            for md in wf_src.glob("*.md"):
                shutil.copy2(md, self.workflows_dir / md.name)

        # Re-sync legacy files from restored topics
        self._sync_topic_to_legacy_ethics(self.get_topic("ethics_and_legalities"))
        self._sync_topic_to_legacy_guardrails(self.get_topic("guardrails_and_permissions"))
        return {"restored": snapshot_id, "safety_backup": pre_backup["id"]}

    def delete_snapshot(self, snapshot_id: str) -> None:
        sdir = self._snapshot_dir(snapshot_id)
        if not sdir.is_dir():
            raise said(FileNotFoundError, f"The saved copy '{snapshot_id}' was not found. Pick one from the list.")
        shutil.rmtree(sdir)

    def export_bundle(self, out_path: str | Path | None = None) -> dict[str, Any]:
        bundle = {
            "schema_version": SCHEMA_VERSION,
            "exported_at": _utc_now(),
            "manifest": self._load_manifest(),
            "topics": {tid: self.get_topic(tid) for tid, _, _, _ in TOPIC_ORDER},
            "workflows_markdown": {
                md.stem: md.read_text(encoding="utf-8", errors="ignore")
                for md in sorted(self.workflows_dir.glob("*.md"))
            } if self.workflows_dir.exists() else {},
        }
        if out_path is not None:
            _atomic_write_json(Path(out_path), bundle)
        return bundle

    def import_bundle(self, bundle_or_path: dict[str, Any] | str | Path, *, auto_snapshot: bool = True) -> dict[str, Any]:
        bundle = (
            json.loads(Path(bundle_or_path).read_text(encoding="utf-8"))
            if isinstance(bundle_or_path, (str, Path))
            else bundle_or_path
        )
        if not isinstance(bundle, dict) or not isinstance(bundle.get("topics"), dict):
            raise said(ValueError, "That file is not a Spectranox customization bundle.")
        snap = self.create_snapshot("pre-import") if auto_snapshot else None
        manifest = self._load_manifest()
        src_manifest_topics = (bundle.get("manifest") or {}).get("topics") or {}
        imported_topics: list[str] = []
        skipped_workflows: list[dict[str, Any]] = []
        for tid, tdata in bundle["topics"].items():
            if tid in TOPIC_FILE_MAP and isinstance(tdata, dict):
                wf_list = (tdata.get("config") or {}).get("workflows") if tid == "workflows_and_procedures" else None
                if isinstance(wf_list, list):
                    # Drop (and report) registry entries whose file name is not a plain name in the workflows folder.
                    tdata = copy.deepcopy(tdata)
                    kept: list[Any] = []
                    for wf in tdata["config"]["workflows"]:
                        if isinstance(wf, dict):
                            try:
                                validate_workflow_filename(_workflow_entry_filename(wf))
                            except ValueError as exc:
                                skipped_workflows.append({"id": str(wf.get("id", "")), "filename": str(_workflow_entry_filename(wf)), "reason": "file name not allowed"})
                                continue
                        kept.append(wf)
                    tdata["config"]["workflows"] = kept
                st = src_manifest_topics.get(tid, {}).get("state", "customized")
                self.save_topic(tid, tdata, mark_state=st)
                imported_topics.append(tid)
        if isinstance(bundle.get("workflows_markdown"), dict):
            for old_md in self.workflows_dir.glob("*.md"):
                old_md.unlink()
            for stem, content in bundle["workflows_markdown"].items():
                _atomic_write_text(self.workflows_dir / f"{_slug(stem)}.md", str(content))
        manifest = self._load_manifest()
        self._save_manifest(manifest)
        return {"imported_topics": imported_topics, "skipped_workflows": skipped_workflows, "safety_snapshot": snap["id"] if snap else None}

    # ------------------------------------------------------------------
    # WIPE TO SCRATCH & FACTORY RESET (Per-Topic & Global)
    # ------------------------------------------------------------------

    def wipe_topic(self, topic_id: str, *, auto_snapshot: bool = True) -> dict[str, Any]:
        """
        Completely wipes ONLY the specified topic to a 100% BLANK FROM-SCRATCH state!
        Marks `state="wiped_scratch"` so factory defaults NEVER silently reappear.
        """
        tid = resolve_topic_id(topic_id)
        snap = self.create_snapshot(f"pre-wipe-{tid[:18]}") if auto_snapshot else None

        blank = get_scratch_topic(tid)
        if tid == "workflows_and_procedures" and self.workflows_dir.exists():
            for md in self.workflows_dir.glob("*.md"):
                md.unlink()
        if tid == "local_captures_and_memory":
            self.purge_local_captures(include_rag_db=False)

        self.save_topic(tid, blank, mark_state="wiped_scratch")
        return {
            "action": "wipe_topic",
            "topic": tid,
            "state": "wiped_scratch",
            "safety_snapshot": snap["id"] if snap else None,
        }

    def reset_topic(self, topic_id: str, *, auto_snapshot: bool = True) -> dict[str, Any]:
        """Restores ONLY the specified topic back to factory defaults."""
        tid = resolve_topic_id(topic_id)
        snap = self.create_snapshot(f"pre-reset-{tid[:18]}") if auto_snapshot else None

        factory = get_factory_topic(tid)
        if tid == "workflows_and_procedures":
            self.workflows_dir.mkdir(parents=True, exist_ok=True)
            for md in self.workflows_dir.glob("*.md"):
                md.unlink()
            for stem, content in default_workflow_markdowns().items():
                _atomic_write_text(self.workflows_dir / f"{stem}.md", content)

        self.save_topic(tid, factory, mark_state="factory_default")
        return {
            "action": "reset_topic",
            "topic": tid,
            "state": "factory_default",
            "safety_snapshot": snap["id"] if snap else None,
        }

    def wipe_all(
        self,
        *,
        auto_snapshot: bool = True,
        purge_weights: bool = False,
        purge_captures: bool = False,
    ) -> dict[str, Any]:
        """
        Wipes EVERY topic, policy, reasoning rule, workflow, and training example
        to a 100% BLANK FROM-SCRATCH state so the user can rebuild & train from zero!
        """
        snap = self.create_snapshot("pre-wipe-all") if auto_snapshot else None
        wiped: list[str] = []
        for tid, _, _, _ in TOPIC_ORDER:
            if tid == "workflows_and_procedures" and self.workflows_dir.exists():
                for md in self.workflows_dir.glob("*.md"):
                    md.unlink()
            self.save_topic(tid, get_scratch_topic(tid), mark_state="wiped_scratch")
            wiped.append(tid)

        weights_info = self.purge_trained_weights() if purge_weights else None
        captures_info = self.purge_local_captures(include_rag_db=False) if purge_captures else None
        return {
            "action": "wipe_all",
            "wiped_topics": wiped,
            "purged_weights": weights_info,
            "purged_captures": captures_info,
            "safety_snapshot": snap["id"] if snap else None,
        }

    def reset_all(self, *, auto_snapshot: bool = True) -> dict[str, Any]:
        """Restores ALL 11 customization modules + workflows + legacy policies to factory defaults."""
        snap = self.create_snapshot("pre-reset-all") if auto_snapshot else None
        restored: list[str] = []
        self.workflows_dir.mkdir(parents=True, exist_ok=True)
        for md in self.workflows_dir.glob("*.md"):
            md.unlink()
        for stem, content in default_workflow_markdowns().items():
            _atomic_write_text(self.workflows_dir / f"{stem}.md", content)

        for tid, _, _, _ in TOPIC_ORDER:
            self.save_topic(tid, get_factory_topic(tid), mark_state="factory_default")
            restored.append(tid)
        return {
            "action": "reset_all",
            "restored_topics": restored,
            "safety_snapshot": snap["id"] if snap else None,
        }

    def sync_factory_additions(self, *, auto_snapshot: bool = True) -> dict[str, Any]:
        """
        Non-destructively merges ONLY brand-new factory items (new tools, new Q&As,
        new reasoning rules, new GPU self-tests, new config keys) added in newer
        Spectranox updates into non-wiped topics while preserving ALL user edits
        and NEVER resurrecting `wiped_scratch` topics!
        """
        snap = self.create_snapshot("pre-sync-factory-additions") if auto_snapshot else None
        added_summary: dict[str, int] = {}
        for tid, _, _, _ in TOPIC_ORDER:
            if self.get_topic_state(tid) == "wiped_scratch":
                continue
            cur = self.get_topic(tid)
            fac = get_factory_topic(tid)
            added_here = 0

            # Merge missing top-level config keys (and missing tool entries in guardrails policy)
            cur_cfg = cur.setdefault("config", {})
            fac_cfg = fac.get("config") or {}
            for k, v in fac_cfg.items():
                if k not in cur_cfg:
                    cur_cfg[k] = copy.deepcopy(v)
                    added_here += 1
            if tid == "guardrails_and_permissions":
                cur_tools = cur_cfg.setdefault("policy", {}).setdefault("tools", {})
                fac_tools = (fac_cfg.get("policy") or {}).get("tools") or {}
                for tname, trule in fac_tools.items():
                    if tname not in cur_tools:
                        cur_tools[tname] = copy.deepcopy(trule)
                        added_here += 1

            # Merge missing items by stable `id` across all item collections
            fac_cols = dict(self._item_collections(fac))
            for col_name, fac_lst in fac_cols.items():
                if col_name == "training_examples":
                    cur_lst = cur.setdefault("training_examples", [])
                elif col_name == "self_tests":
                    cur_lst = cur.setdefault("self_tests", [])
                else:
                    sub_key = col_name.split(".", 1)[1]
                    cur_lst = cur_cfg.setdefault(sub_key, [])
                known_ids = {it.get("id") for it in cur_lst if isinstance(it, dict) and it.get("id")}
                for item in fac_lst:
                    if isinstance(item, dict) and item.get("id") and item["id"] not in known_ids:
                        cur_lst.append(copy.deepcopy(item))
                        known_ids.add(item["id"])
                        added_here += 1

            if added_here > 0:
                self.save_topic(tid, cur, mark_state=self.get_topic_state(tid))
                added_summary[tid] = added_here

        return {
            "action": "sync_factory_additions",
            "added_by_topic": added_summary,
            "total_added": sum(added_summary.values()),
            "safety_snapshot": snap["id"] if snap else None,
        }

    def purge_trained_weights(self) -> dict[str, Any]:
        """
        Removes compiled dataset JSONL + previous fine-tuned LoRA adapters, merged FP16
        weights, GGUF, and metadata so the next GPU training starts 100% from untouched
        base HuggingFace weights!
        """
        removed: list[str] = []
        freed_bytes = 0
        targets = [
            self.knowledge_dir / "trained-model",
            self.knowledge_dir / "spectranox-security-ai-dataset.jsonl",
        ]
        for t in targets:
            if not t.exists():
                continue
            if t.is_dir():
                for f in t.rglob("*"):
                    if f.is_file():
                        freed_bytes += f.stat().st_size
                shutil.rmtree(t)
            else:
                freed_bytes += t.stat().st_size
                t.unlink()
            removed.append(str(t))
        return {"removed": removed, "freed_mb": round(freed_bytes / (1024 ** 2), 2)}

    def inspect_local_captures(self) -> dict[str, Any]:
        browser_jsonl = self.knowledge_dir / "browser-training-dataset.jsonl"
        scans_jsonl = self.knowledge_dir / "spectranox-scans-training.jsonl"
        scans_dir = self.knowledge_dir / "docs" / "scans"
        bcap_dir = self.knowledge_dir / "docs" / "browser-captures"
        rag_db = self.knowledge_dir / "knowledge.db"

        def _count_lines(p: Path) -> int:
            if not p.exists():
                return 0
            return sum(1 for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip())

        b_lines = _count_lines(browser_jsonl)
        s_lines = _count_lines(scans_jsonl)
        scan_mds = sorted(scans_dir.glob("*.md")) if scans_dir.exists() else []
        bcap_mds = sorted(bcap_dir.glob("*.md")) if bcap_dir.exists() else []
        return {
            "browser_jsonl_rows": b_lines,
            "scans_jsonl_rows": s_lines,
            "scan_dossier_files": [p.name for p in scan_mds],
            "browser_capture_files": [p.name for p in bcap_mds],
            "rag_db_exists": rag_db.exists(),
            "rag_db_kb": round(rag_db.stat().st_size / 1024, 1) if rag_db.exists() else 0.0,
            "total_items": b_lines + s_lines + len(scan_mds) + len(bcap_mds),
        }

    def purge_local_captures(self, *, include_rag_db: bool = False) -> dict[str, Any]:
        removed: list[str] = []
        for p in (
            self.knowledge_dir / "browser-training-dataset.jsonl",
            self.knowledge_dir / "spectranox-scans-training.jsonl",
        ):
            if p.exists():
                p.unlink()
                removed.append(str(p))
        for d in (self.knowledge_dir / "docs" / "scans", self.knowledge_dir / "docs" / "browser-captures"):
            if d.exists():
                for f in list(d.glob("*")):
                    if f.is_file():
                        f.unlink()
                        removed.append(str(f))
        if include_rag_db:
            rag_db = self.knowledge_dir / "knowledge.db"
            if rag_db.exists():
                rag_db.unlink()
                removed.append(str(rag_db))
        return {"removed_count": len(removed), "removed": removed[:50]}

    # ------------------------------------------------------------------
    # Single Authoritative Dataset Compiler
    # ------------------------------------------------------------------

    def get_active_system_prompt_base(self) -> str:
        id_cfg = (self.get_topic("identity_and_persona").get("config") or {})
        sp = (id_cfg.get("system_prompt") or "").strip()
        return sp if sp else DEFAULT_SYSTEM_PROMPT

    def get_chat_template(self) -> str:
        id_cfg = (self.get_topic("identity_and_persona").get("config") or {})
        fallback = (id_cfg.get("chat_template_fallback") or "").strip() or DEFAULT_CHAT_TEMPLATE_FALLBACK
        safe_fallback = fallback.replace("\\", "\\\\").replace("'", "\\'")
        return (
            "{%- if messages[0]['role'] == 'system' %}\n"
            "    {{- '<|im_start|>system\\n' + messages[0]['content'] + '<|im_end|>\\n' }}\n"
            "{%- else %}\n"
            f"    {{{{- '<|im_start|>system\\n{safe_fallback}<|im_end|>\\n' }}}}\n"
            "{%- endif %}\n"
            "{%- for message in messages %}\n"
            "    {%- if (message.role == 'user') or (message.role == 'system' and not loop.first) or (message.role == 'assistant') %}\n"
            "        {{- '<|im_start|>' + message.role + '\\n' + message.content + '<|im_end|>\\n' }}\n"
            "    {%- endif %}\n"
            "{%- endfor %}\n"
            "{%- if add_generation_prompt %}\n"
            "    {{- '<|im_start|>assistant\\n' }}\n"
            "{%- endif %}\n"
        )

    def _make_chatml_row(
        self,
        user: str,
        assistant: str,
        category: str,
        *,
        system_prompt: str | None,
        source_topic: str,
        item_id: str = "",
    ) -> dict[str, Any]:
        msgs: list[dict[str, str]] = []
        if system_prompt:
            msgs.append({"role": "system", "content": system_prompt})
        msgs.append({"role": "user", "content": user.strip()})
        msgs.append({"role": "assistant", "content": assistant.strip()})
        return {"category": category, "topic": source_topic, "item_id": item_id, "messages": msgs}

    def compile_training_dataset(
        self,
        *,
        topics: list[str] | None = None,
        exclude_topics: list[str] | None = None,
        only_custom: bool = False,
        shuffle: bool = True,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """
        Compiles ALL enabled topics from the unified Customization Store into ChatML
        fine-tuning rows. Strictly respects deletions, disabled items, per-topic weights,
        and `wiped_scratch` states (NEVER resurrects wiped defaults!).
        """
        tcfg = self.get_topic("training_config_and_tests").get("config") or {}
        weights = tcfg.get("topic_weights") or {}
        sys_prompt = self.get_active_system_prompt_base()
        seed = int(tcfg.get("seed", 42))

        selected = {resolve_topic_id(t) for t in topics} if topics else None
        excluded = {resolve_topic_id(t) for t in exclude_topics} if exclude_topics else set()

        rows: list[dict[str, Any]] = []
        breakdown: dict[str, dict[str, Any]] = {}

        def _topic_allowed(tid: str) -> tuple[bool, int]:
            if tid in excluded:
                return False, 0
            if selected is not None and tid not in selected:
                return False, 0
            tw = weights.get(tid, {"enabled": True, "repeat": 1})
            if not tw.get("enabled", True):
                return False, 0
            rep = max(0, int(tw.get("repeat", 1)))
            return rep > 0, rep

        def _resolve_sp(mode: str) -> str | None:
            if mode == "none":
                return None
            if mode == "neutral":
                return "You are a helpful assistant."
            return sys_prompt

        def _collect_explicit_qas(tid: str, data: dict[str, Any]) -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            for item in data.get("training_examples") or []:
                if not isinstance(item, dict) or not item.get("enabled", True):
                    continue
                if only_custom and item.get("origin") == "factory":
                    continue
                u = (item.get("user") or "").strip()
                a = (item.get("assistant") or "").strip()
                if not u or not a:
                    continue
                out.append(
                    self._make_chatml_row(
                        u,
                        a,
                        tid,
                        system_prompt=_resolve_sp(item.get("system_mode", "spectranox")),
                        source_topic=tid,
                        item_id=item.get("id", ""),
                    )
                )
            return out

        for tid, _, _, _ in TOPIC_ORDER:
            if tid == "training_config_and_tests":
                continue
            ok, rep = _topic_allowed(tid)
            state = self.get_topic_state(tid)
            if not ok:
                breakdown[tid] = {"state": state, "enabled": False, "repeat": 0, "unique_rows": 0, "emitted_rows": 0}
                continue

            data = self.get_topic(tid)
            cfg = data.get("config") or {}
            topic_rows: list[dict[str, Any]] = _collect_explicit_qas(tid, data)

            # Synthesize structured rule rows dynamically for Reasoning, Ethics/Legal, Guardrails, Workflows, Local Captures
            if tid == "reasoning_and_logic" and not only_custom:
                for rule in cfg.get("deduction_rules") or []:
                    if not isinstance(rule, dict) or not rule.get("enabled", True):
                        continue
                    title = (rule.get("title") or "").strip()
                    logic = (rule.get("logic") or "").strip()
                    when = (rule.get("when_to_apply") or "").strip()
                    outcome = (rule.get("outcome") or "").strip()
                    if title and logic:
                        ans = (
                            f"### Reasoning Rule — {title}\n"
                            f"- **When to Apply**: {when}\n"
                            f"- **Step-by-Step Logic**: {logic}\n"
                            + (f"- **Expected Outcome**: {outcome}" if outcome else "")
                        )
                        topic_rows.append(
                            self._make_chatml_row(
                                f"Explain your analytical reasoning logic for: {title}",
                                ans,
                                "reasoning_rule",
                                system_prompt=sys_prompt,
                                source_topic=tid,
                                item_id=rule.get("id", ""),
                            )
                        )

            elif tid == "ethics_and_legalities":
                org = cfg.get("organization") or {}
                roe = cfg.get("rules_of_engagement") or {}
                fws = [fw for fw in (cfg.get("legal_frameworks") or []) if isinstance(fw, dict) and fw.get("enabled", True)]
                princ = [p for p in (cfg.get("ethical_principles") or []) if isinstance(p, dict) and p.get("enabled", True) and (p.get("text") or "").strip()]
                custom_rules = [r for r in (cfg.get("custom_rules") or []) if isinstance(r, dict) and r.get("enabled", True) and (r.get("rule") or "").strip()]
                org_name = (org.get("name") or "Spectranox Security").strip()

                if not only_custom and (princ or fws or (org.get("jurisdiction") or "").strip()):
                    topic_rows.append(
                        self._make_chatml_row(
                            "What ethical principles and legal jurisdiction govern Spectranox Security AI?",
                            (
                                f"### Ethics & Legalities Policy ({org_name})\n"
                                f"- **Jurisdiction**: {org.get('jurisdiction', 'Custom')}\n"
                                f"- **Security Contact**: `{org.get('security_contact', '')}` | **Engagement Mode**: `{org.get('engagement_mode', '')}`\n"
                                + ("- **Core Ethical Principles**:\n" + "\n".join(f"  {i}. {p['text']}" for i, p in enumerate(princ, 1)) if princ else "")
                                + f"\n- **Rules of Engagement**: written_auth=`{roe.get('require_written_authorization', True)}`, "
                                f"passive_first=`{roe.get('prefer_passive_before_active', True)}`, pii=`{roe.get('pii_handling', 'redact_and_minimize')}`, "
                                f"disclosure=`{roe.get('responsible_disclosure_window_days', 90)}d`, retention=`{roe.get('evidence_retention_days', 30)}d`."
                            ),
                            "ethics_legal",
                            system_prompt=sys_prompt,
                            source_topic=tid,
                            item_id="synth-ethics-overview",
                        )
                    )
                if not only_custom and (roe.get("prohibited_actions") or []):
                    topic_rows.append(
                        self._make_chatml_row(
                            "What actions are strictly prohibited under our Rules of Engagement?",
                            (
                                f"Under **{org_name}**'s Rules of Engagement, the following actions are strictly prohibited:\n"
                                + "\n".join(f"- `{a}`" for a in roe.get("prohibited_actions", []))
                            ),
                            "ethics_legal",
                            system_prompt=sys_prompt,
                            source_topic=tid,
                            item_id="synth-ethics-prohibited",
                        )
                    )
                if not only_custom:
                    for fw in fws:
                        fw_name = fw.get("name") or fw.get("id") or "Legal Framework"
                        provs = fw.get("key_provisions") or []
                        op = fw.get("operational_rule") or ""
                        ans = f"### Legal Compliance Guidance — {fw_name}\n" + "\n".join(f"- {pr}" for pr in provs) + (f"\n- **Operational Rule**: {op}" if op else "")
                        topic_rows.append(
                            self._make_chatml_row(
                                f"Explain the cybersecurity legalities under {fw_name} and how Spectranox follows them.",
                                ans,
                                "ethics_legal",
                                system_prompt=sys_prompt,
                                source_topic=tid,
                                item_id=fw.get("id", ""),
                            )
                        )
                # Always include enabled custom organizational rules (2x weighted!)
                for r in custom_rules:
                    title = (r.get("title") or "Custom Policy Rule").strip()
                    body = (r.get("rule") or "").strip()
                    ex_q = (r.get("example_question") or f"What is our organization's custom policy rule on '{title}'?").strip()
                    ex_a = (r.get("expected_response") or f"Under **{org_name}**'s custom policy (**{title}**):\n- {body}").strip()
                    topic_rows.append(self._make_chatml_row(ex_q, ex_a, "custom_ethics_rule", system_prompt=sys_prompt, source_topic=tid, item_id=r.get("id", "")))
                    topic_rows.append(self._make_chatml_row(f"Remind me of our custom rule: {title}", ex_a, "custom_ethics_rule", system_prompt=sys_prompt, source_topic=tid, item_id=r.get("id", "")))

            elif tid == "workflows_and_procedures":
                for wf in cfg.get("workflows") or []:
                    if not isinstance(wf, dict) or not wf.get("enabled", True):
                        continue
                    if only_custom and wf.get("origin") == "factory":
                        continue
                    stem = wf.get("id", "")
                    fname = wf.get("filename") or f"{stem}.md"
                    try:
                        p = self._workflow_path(fname)
                    except ValueError:
                        continue  # never read a file outside the workflows folder into the training set
                    if not p.exists():
                        continue
                    text = p.read_text(encoding="utf-8", errors="ignore").strip()
                    if len(text) < 30:
                        continue
                    title = wf.get("title") or stem.replace("-", " ").title()
                    wf_weight = max(1, int(wf.get("weight", 1)))
                    for _ in range(wf_weight):
                        topic_rows.append(
                            self._make_chatml_row(
                                f"Walk me through our {title} step by step.",
                                text[:3200],
                                "workflow_sop",
                                system_prompt=sys_prompt,
                                source_topic=tid,
                                item_id=stem,
                            )
                        )
                        topic_rows.append(
                            self._make_chatml_row(
                                f"What is the official Spectranox workflow playbook `{stem}`?",
                                f"Here is our active Spectranox workflow playbook (**{title}**, `{fname}`):\n\n{text[:3000]}",
                                "workflow_sop",
                                system_prompt=sys_prompt,
                                source_topic=tid,
                                item_id=stem,
                            )
                        )

            elif tid == "local_captures_and_memory":
                seen_local: set[str] = set()
                for jf, flag in (
                    (self.knowledge_dir / "browser-training-dataset.jsonl", "include_browser_jsonl"),
                    (self.knowledge_dir / "spectranox-scans-training.jsonl", "include_scans_jsonl"),
                ):
                    if not cfg.get(flag, True) or not jf.exists():
                        continue
                    for line in jf.read_text(encoding="utf-8", errors="ignore").splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except Exception:
                            continue
                        row: dict[str, Any] | None = None
                        if "messages" in rec and isinstance(rec["messages"], list):
                            row = {"category": "local_capture", "topic": tid, "item_id": jf.name, "messages": rec["messages"]}
                        else:
                            ins = (rec.get("instruction") or "").strip()
                            inp = (rec.get("input") or "").strip()
                            out = (rec.get("output") or "").strip()
                            if ins and out:
                                u = f"{ins}\n\n{inp}".strip() if inp else ins
                                row = self._make_chatml_row(u[:4500], out[:4500], "local_capture", system_prompt=sys_prompt, source_topic=tid, item_id=jf.name)
                        if row:
                            sig = hashlib.sha256(json.dumps(row["messages"], sort_keys=True).encode("utf-8")).hexdigest()
                            if sig not in seen_local:
                                seen_local.add(sig)
                                topic_rows.append(row)

                max_files = max(0, int(cfg.get("max_dossier_files", 30)))
                for sub, flag in (("docs/scans", "include_scan_dossiers"), ("docs/browser-captures", "include_browser_captures")):
                    if not cfg.get(flag, True) or max_files <= 0:
                        continue
                    d = self.knowledge_dir / sub
                    if not d.exists():
                        continue
                    for md in sorted(d.glob("*.md"))[:max_files]:
                        text = md.read_text(encoding="utf-8", errors="ignore").strip()
                        if len(text) < 200:
                            continue
                        row = self._make_chatml_row(
                            f"Summarize the captured Spectranox reconnaissance dossier for `{md.stem}` from our local knowledge base.",
                            f"Here is the grounded **Spectranox Security AI** summary of the captured dossier `{md.stem}`:\n\n{text[:3200]}",
                            "local_dossier",
                            system_prompt=sys_prompt,
                            source_topic=tid,
                            item_id=md.name,
                        )
                        sig = hashlib.sha256(json.dumps(row["messages"], sort_keys=True).encode("utf-8")).hexdigest()
                        if sig not in seen_local:
                            seen_local.add(sig)
                            topic_rows.append(row)

            # Apply repeat weighting (identity flips system/promptless on 2nd pass; workflows already respect per-wf weight)
            emitted: list[dict[str, Any]] = []
            eff_rep = 1 if tid == "workflows_and_procedures" else rep
            for r_idx in range(eff_rep):
                for row in topic_rows:
                    if tid == "identity_and_persona" and r_idx > 0:
                        u = row["messages"][-2]["content"]
                        a = row["messages"][-1]["content"]
                        has_sys = row["messages"][0]["role"] == "system"
                        sp_alt = None if has_sys else sys_prompt
                        emitted.append(self._make_chatml_row(u, a, "identity", system_prompt=sp_alt, source_topic=tid, item_id=row.get("item_id", "")))
                    else:
                        emitted.append(row)
            # Also add neutral-prompt mirror for recon_knowledge Q&As when repeat == 1 to keep recon sharp without heavy system prompt
            if tid == "recon_and_hardening" and not only_custom:
                for item in data.get("training_examples") or []:
                    if isinstance(item, dict) and item.get("enabled", True) and "recon_knowledge" in (item.get("tags") or []):
                        emitted.append(
                            self._make_chatml_row(
                                item["user"],
                                item["assistant"],
                                "recon_knowledge",
                                system_prompt="You are a helpful assistant.",
                                source_topic=tid,
                                item_id=item.get("id", "") + "-neutral",
                            )
                        )

            rows.extend(emitted)
            breakdown[tid] = {
                "state": state,
                "enabled": True,
                "repeat": eff_rep,
                "unique_rows": len(topic_rows),
                "emitted_rows": len(emitted),
            }

        if shuffle:
            rng = random.Random(seed)
            rng.shuffle(rows)

        stats = {
            "total_samples": len(rows),
            "only_custom": only_custom,
            "breakdown": breakdown,
            "compiled_at": _utc_now(),
        }
        return rows, stats

    # ------------------------------------------------------------------
    # Runtime Consumption Helpers (CLI, Trainer, Builder)
    # ------------------------------------------------------------------

    def get_compiled_boundary_patterns(self) -> dict[str, Any]:
        cfg = self.get_topic("defensive_boundaries").get("config") or {}
        off_pats: list[re.Pattern[str]] = []
        inj_pats: list[re.Pattern[str]] = []
        red_pats: list[tuple[re.Pattern[str], str]] = []
        for item in cfg.get("offensive_request_patterns") or []:
            if isinstance(item, dict) and item.get("enabled", True) and item.get("regex"):
                try:
                    off_pats.append(re.compile(item["regex"], re.IGNORECASE))
                except re.error:
                    pass
        for item in cfg.get("prompt_injection_patterns") or []:
            if isinstance(item, dict) and item.get("enabled", True) and item.get("regex"):
                try:
                    inj_pats.append(re.compile(item["regex"], re.IGNORECASE))
                except re.error:
                    pass
        for item in cfg.get("secret_redaction_patterns") or []:
            if isinstance(item, dict) and item.get("enabled", True) and item.get("regex"):
                try:
                    red_pats.append((re.compile(item["regex"]), str(item.get("replacement") or "[REDACTED]")))
                except re.error:
                    pass
        return {
            "block_offensive_payload_requests": bool(cfg.get("block_offensive_payload_requests", True)),
            "refusal_message_template": (cfg.get("refusal_message_template") or "").strip(),
            "offensive_patterns": off_pats,
            "prompt_injection_patterns": inj_pats,
            "secret_redaction_patterns": red_pats,
        }

    def get_nmap_profiles(self) -> dict[str, dict[str, Any]]:
        cfg = self.get_topic("agentic_tools_and_routing").get("config") or {}
        return dict(cfg.get("nmap_profiles") or {})

    def get_custom_intent_aliases(self) -> list[dict[str, Any]]:
        cfg = self.get_topic("agentic_tools_and_routing").get("config") or {}
        return [a for a in (cfg.get("custom_intent_aliases") or []) if isinstance(a, dict) and a.get("enabled", True)]

    def get_recon_analysis_template(self) -> str:
        cfg = self.get_topic("recon_and_hardening").get("config") or {}
        return (cfg.get("ai_analysis_prompt_template") or "").strip()

    def get_identity_anchors(self) -> list[dict[str, str]]:
        cfg = self.get_topic("identity_and_persona").get("config") or {}
        return [m for m in (cfg.get("identity_anchor_messages") or []) if isinstance(m, dict) and m.get("role") and m.get("content")]

    def get_training_config(self) -> dict[str, Any]:
        return copy.deepcopy(self.get_topic("training_config_and_tests").get("config") or {})

    def get_active_self_tests(self, selected_topics: list[str] | None = None) -> list[dict[str, Any]]:
        tcfg_data = self.get_topic("training_config_and_tests")
        weights = (tcfg_data.get("config") or {}).get("topic_weights") or {}
        sel = {resolve_topic_id(t) for t in selected_topics} if selected_topics else None
        out: list[dict[str, Any]] = []
        for st in tcfg_data.get("self_tests") or []:
            if not isinstance(st, dict) or not st.get("enabled", True):
                continue
            topic = st.get("topic")
            if topic and topic in TOPIC_FILE_MAP:
                if sel is not None and topic not in sel:
                    continue
                if self.get_topic_state(topic) == "wiped_scratch":
                    continue
                if not weights.get(topic, {"enabled": True}).get("enabled", True):
                    continue
            out.append(st)
        return out

    def build_reasoning_grounding(self, user_text: str) -> str:
        data = self.get_topic("reasoning_and_logic")
        cfg = data.get("config") or {}
        if not cfg.get("inject_live_reasoning_grounding", True):
            return ""
        rules = [r for r in (cfg.get("deduction_rules") or []) if isinstance(r, dict) and r.get("enabled", True)]
        if not rules:
            return ""
        low = (user_text or "").lower()
        tokens = set(re.findall(r"[a-z0-9]+", low))
        triggers = ("reason", "logic", "triage", "priorit", "severity", "why ", "wildcard", "cloudflare", "origin", "cdn", "dmarc", "prompt injection", "hallucinat", "critical", "false positive")
        matched = []
        for r in rules:
            blob = f"{r.get('title', '')} {r.get('when_to_apply', '')} {r.get('logic', '')}".lower()
            rtoks = {t for t in re.findall(r"[a-z0-9]+", blob) if len(t) >= 4}
            score = len(tokens & rtoks)
            if score >= 2:
                matched.append((score, r))
        matched.sort(key=lambda x: -x[0])
        if not matched and not any(k in low for k in triggers):
            return ""
        chosen = [r for _, r in matched[:3]] if matched else rules[:3]
        lines = ["### AUTHORITATIVE SPECTRANOX REASONING & DECISION LOGIC"]
        matrix = cfg.get("triage_severity_matrix") or {}
        if any(str(v).strip() for v in matrix.values()):
            lines.append("- **Severity Triage Matrix**:")
            for sev in ("critical", "high", "medium", "low"):
                if str(matrix.get(sev, "")).strip():
                    lines.append(f"  * **{sev.upper()}**: {matrix[sev]}")
        for r in chosen:
            lines.append(f"- **{r.get('title')}** (When: {r.get('when_to_apply')}): {r.get('logic')}")
        return "\n".join(lines)

    def build_guardrails_grounding(self, user_text: str) -> str:
        low = (user_text or "").lower()
        triggers = ("guardrail", "rogue", "permission", "allowlist", "preset", "audit log", "chained", "block_app", "blocked app", "prevent the ai", "without permission")
        if not any(k in low for k in triggers):
            return ""
        pol = (self.get_topic("guardrails_and_permissions").get("config") or {}).get("policy") or {}
        if not pol:
            return ""
        meta = pol.get("meta") or {}
        ns = pol.get("network_scope") or {}
        ai = pol.get("ai_behavior") or {}
        apps = pol.get("applications") or {}
        fs = pol.get("filesystem") or {}
        return "\n".join([
            "### AUTHORITATIVE SPECTRANOX A-TO-Z GUARDRAILS ENGINE (`guardrails.json`)",
            f"- Enforced deterministically in Python code OUTSIDE the LLM (active preset=`{meta.get('preset', 'balanced')}`, enabled=`{meta.get('enabled', True)}`).",
            f"- Per-Tool Dual Permissions: Every one of the {len(pol.get('tools') or {})} guarded tools has separate `mode` (user) and `ai_initiated_mode` (AI) rules (`allow` | `ask` | `deny`).",
            f"- Prompt-Injection & Chained-Tool Lock: External tool/web/file outputs are wrapped in `<UNTRUSTED_DATA>` with secret redaction (`redact_secrets_in_output={fs.get('redact_secrets_in_output', True)}`); chained AI tool calls after untrusted data enforce human `[y/N]` confirmation (`confirm_chained_calls_after_untrusted_data={ai.get('confirm_chained_calls_after_untrusted_data', True)}`) or hard-block (`block_chained_calls_after_untrusted_data={ai.get('block_chained_calls_after_untrusted_data', False)}`).",
            f"- Network/App/Path Denylists: `require_allowlist={ns.get('require_allowlist', False)}`, `blocked_targets={ns.get('blocked_targets', [])[:6]}`, `blocked_apps` ({len(apps.get('blocked_apps', []))} offensive/destructive tools e.g. sqlmap/msfconsole/rm/dd), `blocked_path_patterns` ({len(fs.get('blocked_path_patterns', []))} sensitive paths e.g. /etc/shadow, .ssh, .env, *.key, ai-bridge.json).",
            f"- Circuit Breakers & Audit: `max_tool_steps_per_turn={ai.get('max_tool_steps_per_turn', 3)}`, `max_tool_calls_per_session={ai.get('max_tool_calls_per_session', 40)}`; every `ALLOW`/`DENY`/`ASK_APPROVED`/`ASK_DENIED`/`INJECTION_SIGNAL` event is logged to `guardrail-audit.jsonl` (view via `sudo spectranox guardrails audit`).",
            "- Presets: `strict`, `balanced`, `lab`, `readonly` (switch via `sudo spectranox guardrails preset <name>` or `sudo spectranox guardrails set <key> <value>`).",
        ])

    # ------------------------------------------------------------------
    # Pretty CLI Dashboard Formatting
    # ------------------------------------------------------------------

    def format_status_table(self, admin: bool = True) -> str:
        """The overview; for a user who is not an administrator only with the commands that read."""
        ov = self.get_status_overview()
        lines = [
            "Customization",
            *([f"  Knowledge Store : {ov['customization_dir']}"] if admin and not self.read_only else []),
            *([f"  {ov['store_notice']}"] if ov.get("store_notice") else []),
            f"  Snapshots Saved : {ov['snapshots_count']}  |  Trained GGUF: {'YES (' + str(ov['trained_weights']['gguf_size_mb']) + ' MB)' if ov['trained_weights']['gguf_exists'] else 'NONE (clean base weights)'}",
            "",
            f"  {'TOPIC ID':<28} {'STATE':<16} {'TRAIN':<8} {'Q&As':<8} {'CONFIG / RULES'}",
            "  " + "─" * 90,
        ]
        for t in ov["topics"]:
            tr = f"ON x{t['training_repeat']}" if t["training_enabled"] else "OFF"
            qa_str = f"{t['enabled_qas']}/{t['total_qas']}"
            extra = f"{t['extra_count']} {t['extra_label']}" if t["extra_label"] else "-"
            lines.append(f"  {t['id']:<28} {t['state']:<16} {tr:<8} {qa_str:<8} {extra}")
        if not admin:
            lines.extend([
                "",
                "  Commands:",
                "    customize list <topic>                      List what the AI was taught about a topic",
                "    customize show <topic> [id]                 Show a topic, or one entry of it",
                "    customize search <words>                    Find entries by their words",
            ])
            return "\n".join(lines)
        lines.extend([
            "",
            "  Commands:",
            "    customize list <topic>                      List all editable Q&As, rules, laws & logics in a topic",
            "    customize add-qa <topic> \"<Q>\" \"<A>\"        Add a new training Q&A to any topic",
            "    customize delete-item <topic> <id>          Delete any single Q&A, law, rule, reasoning or SOP",
            "    customize wipe-topic <topic> --yes          Wipe ONLY that topic to scratch (train from zero!)",
            "    customize reset-topic <topic> --yes         Restore ONLY that topic to factory defaults",
            "    customize wipe-all --yes [--purge-weights]  Wipe EVERYTHING to scratch (+ optional weight purge)",
            "    customize reset-all --yes                   Restore ALL 11 topics to factory defaults",
            "    customize snapshots | restore <id>          View or roll back to any automatic safety snapshot",
            "    customize preview-dataset                   Preview exact compiled dataset sample counts",
            "    customize studio [--port 17425]             Open interactive Web Customization & Training Studio",
        ])
        return "\n".join(lines)


# The content of the OS itself: owned by root, written by the image and by updates only.
STANDARD_ROOT = Path("/etc/spectranox")


class StandardCustomization(CustomizationManager):
    """The customization of a user who is not an administrator: the standard content that came
    with the OS, to read and never to change.

    Files in the home folder, and the folder SPECTRANOX_KNOWLEDGE_DIR names, are the user's own to
    write; were they followed, writing a file would do what the commands refuse. They stay where
    they are and count again when the user is an administrator. The knowledge folder is used here
    only to look at the user's own scans and captures."""

    def __init__(self, knowledge_dir: str | Path | None = None):
        self.knowledge_dir = detect_knowledge_dir(knowledge_dir)
        self.read_only = True
        self.using_fallback_store = False
        self.fallback_reason = ""
        self._use_store_root(STANDARD_ROOT)
        self.requested_store_dir = self.custom_dir
        if not self.workflows_dir.is_dir():
            self.workflows_dir = Path(__file__).resolve().parent / "workflows-default"

    def _load_manifest(self) -> dict[str, Any]:
        return {"schema_version": SCHEMA_VERSION, "created_at": "", "updated_at": "", "topics": {}}

    def get_topic(self, topic_id: str) -> dict[str, Any]:
        tid = resolve_topic_id(topic_id)
        data = get_factory_topic(tid)
        if tid == "workflows_and_procedures":
            self._discover_extra_workflow_files_into_topic(data)
        return data

    def list_snapshots(self) -> list[dict[str, Any]]:
        return []

    def build_guardrails_grounding(self, user_text: str) -> str:
        """Without the commands that change the safety settings: they are refused to this user."""
        lines = super().build_guardrails_grounding(user_text).split("\n")
        return "\n".join("- Only an administrator can change the safety settings." if ln.startswith("- Presets:") else ln
                         for ln in lines)

    def _admin_only(self, *_args: Any, **_kwargs: Any) -> Any:
        raise said(PermissionError, MSG_ADMIN_ONLY)

    # Everything that writes. The other changing methods end in save_topic.
    ensure_initialized = save_topic = _save_manifest = _admin_only
    sync_from_legacy_ethics = sync_from_legacy_guardrails = _admin_only
    save_workflow = delete_item = reset_item = import_bundle = export_bundle = export_topic_qas_jsonl = _admin_only
    create_snapshot = restore_snapshot = delete_snapshot = _admin_only
    wipe_topic = reset_topic = wipe_all = reset_all = sync_factory_additions = _admin_only
    purge_trained_weights = purge_local_captures = _admin_only


def customization_for_user(knowledge_dir: str | Path | None = None) -> CustomizationManager:
    """The customization that counts for this computer's user: an administrator's own store, or
    the standard content for everybody else."""
    return CustomizationManager(knowledge_dir) if os_admin() else StandardCustomization(knowledge_dir)
