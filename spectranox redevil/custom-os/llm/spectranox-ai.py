#!/usr/bin/env python3
"""
spectranox-ai-settings: the headless twin of the AI Settings screen
===================================================================

Installed as /usr/local/bin/spectranox-ai-settings. Prints plain text; with --json it prints
exactly one JSON document. Exit status: 0 done, 1 refused or failed, 2 wrong usage.

Changes go through the Spectranox control service (its socket). When the service cannot be
reached, root acts on the files directly; any other user is told the service is not running.
API keys and the license key are read from standard input or a no-echo prompt, never from the
command line (where every user on the machine could see them in the process list).
"""

from __future__ import annotations

import argparse
import getpass
import importlib.util
import json
import os
import re
import sys


def _load_sibling(name: str):
    """Load a Spectranox runtime module by file path, once per process."""
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox", os.path.join(here, "..", "..", "llm"), "/workspace/llm"):
        path = os.path.join(base, name + ".py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(mod)
                sys.modules[name] = mod
            except BaseException:
                sys.modules.pop(name, None)
                raise
            return mod
    raise ImportError(f"Spectranox module not found: {name}")


PROG = "spectranox-ai-settings"
NOT_RUNNING = ("The Spectranox settings service is not running, so nothing was changed. "
               "Restart the computer, or run this command with sudo in front.")
# What a person is told when something fails (docs/ERROR-MESSAGES.md): fixed plain sentences.
# The exception, the path or the address behind a failure goes to the root-only detail log.
MSG_NOT_DONE = "That did not work, and nothing was changed. Try again."
MSG_COMMAND_FAILED = "The command could not finish. Try again."
MSG_NOT_LOADED = ("The Spectranox AI settings could not be loaded. Update or reinstall Spectranox "
                  "Security OS.")
MSG_PART_MISSING = "A part of Spectranox is missing on this computer. Update or reinstall Spectranox Security OS."
MSG_TEST_NOT_RUN = "The test could not be run. Try again."
MSG_JOB_FAILED = "the download did not finish. Start it again."
# The state of the license in everyday words (the same as "spectranox-control status").
LICENSE_WORDS = {"active": "active", "unlicensed": "not activated", "revoked": "withdrawn", "expired": "run out",
                 "suspended": "paused by Spectranox", "stale": "not checked for too long"}
# A computer without a place in its license: the license itself is fine (docs/COMPUTER-LIMIT.md).
PLACE_WORDS = {"device_limit": "used on as many computers as your plan allows, so not active here",
               "device_removed": "this computer was removed from it"}



def _guard():
    """The guard module (it holds the root-only detail log), or None when it cannot be loaded."""
    try:
        return _load_sibling("spectranox_guard")
    except Exception:
        return None


def _detail(code, detail="") -> None:
    """Keep the detail of a fault for root. Never raises, never prints."""
    try:
        guard = _guard()
        if guard is not None:
            guard.detail_log("ai-settings", code, detail)
    except Exception:
        pass


def _exc_text(exc) -> str:
    """Kind and text of an exception, for the detail log only."""
    return f"{type(exc).__name__}: {exc}"
MODEL_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,62}")
JOB_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
SECRET_LABELS = {"openai": "OpenAI", "anthropic": "Claude (Anthropic)", "custom": "Custom server"}



_STAGE_WORDS = {"queued": "waiting", "downloading": "downloading", "verifying": "checking the file",
                "installing": "installing", "done": "done", "failed": "failed", "cancelled": "cancelled"}


def job_progress(job: dict) -> str:
    """One download job as words: "downloading 41% (44 MB/s)", "installing 80%", "done", "failed: why"."""
    stage = str(job.get("stage") or "")
    text = _STAGE_WORDS.get(stage, stage or "unknown")
    done, total = job.get("done_bytes"), job.get("total_bytes")
    if stage in ("downloading", "installing") and isinstance(done, int) and isinstance(total, int) and total > 0:
        text += f" {min(100, int(done * 100 / total))}%"
        speed = job.get("speed_bps")
        if stage == "downloading" and isinstance(speed, (int, float)) and speed > 0:
            text += f" ({speed / 1048576:.0f} MB/s)" if speed >= 1048576 else f" ({speed / 1024:.0f} KB/s)"
    if stage in ("failed", "cancelled"):
        # A record with a code holds one fixed plain sentence. A record without one was written
        # by an older version, whose text named servers and folders: it is not shown.
        if job.get("code") and job.get("error"):
            text += f": {job['error']}"
        elif stage == "failed":
            text += ": " + MSG_JOB_FAILED
    return text

class Failed(Exception):
    """A refused or failed command: *message* is one plain sentence that is shown as it is,
    the exit status is 1."""

    def __init__(self, message: str = ""):
        super().__init__(message)
        self.message = str(message or "")


class Out:
    def __init__(self, as_json: bool):
        self.as_json = as_json

    def done(self, doc, lines) -> None:
        if self.as_json:
            print(json.dumps(doc, indent=2, ensure_ascii=False, default=str))
        else:
            for line in lines if isinstance(lines, list) else [lines]:
                print(line)

    def fail(self, message: str, code: int = 1, **extra) -> int:
        if self.as_json:
            doc = {"ok": False, "error": message}
            doc.update(extra)
            print(json.dumps(doc, indent=2, ensure_ascii=False, default=str))
        else:
            print(message, file=sys.stderr)
            if extra.get("fix"):
                print("Fix: " + str(extra["fix"]), file=sys.stderr)
            if extra.get("command"):
                print("Or run: " + str(extra["command"]), file=sys.stderr)
        return code


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


class App:
    def __init__(self, out: Out):
        self.out = out
        self.hub = _load_sibling("spectranox_control")
        self.S = _load_sibling("spectranox_ai_settings")

    # -- the control service ------------------------------------------------ #

    def ask(self, op: str, args=None, timeout: float = 15.0):
        """(result, True) from the service, or (None, False) when it cannot be reached."""
        try:
            return self.hub.call(op, args or {}, timeout=timeout), True
        except self.hub.ControlUnavailable:
            return None, False
        except self.hub.ControlError as exc:
            raise Failed(exc.message) from None

    def write(self, op: str, args, direct=None, timeout: float = 15.0):
        """A change: through the service; directly only as root when the service is down."""
        result, reached = self.ask(op, args, timeout=timeout)
        if reached:
            return result
        if direct is None or not _is_root():
            raise Failed(NOT_RUNNING)
        try:
            return direct()
        except (ValueError, KeyError) as exc:
            # A refusal of the settings library carries its own plain sentence (.plain); of
            # anything else only a fixed sentence is shown.
            plain = getattr(exc, "plain", "")
            plain = plain if isinstance(plain, str) else ""
            if not plain:
                _detail("not_done", f"{op}, done directly: " + _exc_text(exc))
            raise Failed(plain or MSG_NOT_DONE) from None

    def read_secret(self, prompt: str) -> str:
        if sys.stdin is not None and sys.stdin.isatty():
            return getpass.getpass(prompt)
        line = sys.stdin.readline() if sys.stdin is not None else ""
        return line.strip()

    def describe_line(self) -> list:
        try:
            d = self.S.describe()
        except Exception:
            return []
        if d.get("ok"):
            return [f"The assistant now uses: {d.get('label')}"]
        return [f"The assistant cannot use this choice yet: {d.get('error')}"] + self._fix_lines(d)

    @staticmethod
    def _fix_lines(d: dict) -> list:
        """What to do about a problem: the step on the Settings page, then the command for it."""
        lines = [f"Fix: {d.get('fix')}"] if d.get("fix") else []
        if d.get("command"):
            lines.append(f"Or run: {d.get('command')}")
        return lines

    # -- commands ----------------------------------------------------------- #

    def status(self, _args) -> int:
        try:
            got, reached = self.ask("settings.get")
        except Failed:
            got, reached = None, False
        if reached and isinstance(got, dict):
            settings, secrets, desc = got.get("settings"), got.get("secrets"), got.get("describe")
        else:
            settings = self.S.load_settings()
            secrets = self.S.secret_status() if self.S._read_secrets()[1] else None
            desc = self.S.describe(settings)
        ent = self.hub.entitlements()
        lic = {"status": ent.get("status"), "edition": ent.get("edition"),
               "edition_label": ent.get("edition_label"), "max_tier": ent.get("max_tier"),
               "credits": ent.get("credits")}
        lines = []
        if desc.get("ok"):
            lines.append(f"AI: {desc.get('label')}")
        else:
            lines.append(f"AI: not available. {desc.get('error')}")
            lines.extend(self._fix_lines(desc))
        if desc.get("default_route"):
            lines.append("Mode: default (not configured; the assistant picks a model on this device by itself)")
        else:
            lines.append(f"Mode: {desc.get('mode')} ({desc.get('provider_label')})")
        ar = None
        if hasattr(self.S, "auto_route"):
            try:
                ar = self.S.auto_route(settings, with_secrets=False, net=True)
            except Exception:
                ar = None
        if isinstance(ar, dict):
            where_word = "Local (on this computer)" if ar.get("where") == "local" else (
                "Cloud (online)" if ar.get("where") == "cloud" else "Not available")
            lines.append(f"Route: {where_word} — {ar.get('label') or ''}".rstrip(" —"))
            if ar.get("reason"):
                lines.append(f"Why: {ar['reason']}")
        mt = ent.get("max_tier")
        # The same everyday words as "spectranox-control status", never the inner status word.
        lines.append("License: " + (PLACE_WORDS.get(str(ent.get("license_code"))) or LICENSE_WORDS.get(str(ent.get("status") or "unlicensed"), "not active"))
                     + (f", {ent.get('edition_label')}" if ent.get("edition_label") else "")
                     + (f", models up to {str(mt).upper()}" if mt else ""))
        if isinstance(secrets, dict):
            for p in ("openai", "anthropic", "custom"):
                e = secrets.get(p) or {}
                if e.get("set"):
                    lines.append(f"{SECRET_LABELS[p]} key: saved" + (f" ({e.get('hint')})" if e.get("hint") else ""))
                else:
                    lines.append(f"{SECRET_LABELS[p]} key: not saved")
            linked = (secrets.get("spectranox") or {}).get("linked")
            lines.append("Spectranox Cloud: " + ("connected" if linked else "not connected"))
        else:
            lines.append("Saved keys: only root or the settings service can see them")
        doc = {"ok": True, "describe": desc, "settings": settings, "secrets": secrets, "license": lic}
        if isinstance(ar, dict):
            doc["auto_route"] = {k: v for k, v in ar.items() if k != "backend"}
        self.out.done(doc, lines)
        return 0

    def hardware(self, _args) -> int:
        try:
            hw_mod = _load_sibling("spectranox_hardware")
        except Exception as exc:
            _detail("part_missing", "the hardware check could not be loaded: " + _exc_text(exc))
            raise Failed(MSG_PART_MISSING) from None
        hw = self.S._detect_hw(self.S.load_settings())
        rec = self.S.recommendation(hw=hw)
        try:
            summary = hw_mod.summary(hw)
        except Exception:
            summary = ""
        lines = [summary] if summary else []
        lines.append(self._rec_line(rec))
        self.out.done({"ok": True, "hardware": hw, "recommend": rec}, lines)
        return 0

    def _rec_line(self, rec: dict) -> str:
        if rec.get("tier"):
            return f"Recommended model on this device: {str(rec['tier']).upper()}. {rec.get('why', '')}."
        return f"No model on this device is recommended. {rec.get('why', '')}."

    def tiers(self, _args) -> int:
        rows = self.S.tiers_view()
        lines = []
        for r in rows:
            marks = []
            if r.get("recommended"):
                marks.append("recommended")
            if r.get("cloud"):
                marks.append("also in the cloud")
            size = f"{r['size_mb'] / 1024:.1f} GB" if isinstance(r.get("size_mb"), int) else ""
            fit = str(r.get("fit") or "")
            if fit in ("gpu", "cpu") and r.get("speed") not in (None, "", "unknown"):
                fit += " " + str(r["speed"])
            line = f"{r['label']:>5}  {r['state']:<10}  {fit:<10}  {size:>8}"
            if marks:
                line += "  (" + ", ".join(marks) + ")"
            if r.get("lock_reason"):
                line += "  " + r["lock_reason"]
            lines.append(line.rstrip())
        self.out.done(rows if self.out.as_json else None, lines)
        return 0

    def recommend(self, _args) -> int:
        rec = self.S.recommendation()
        self.out.done({"ok": True, "tier": rec.get("tier"), "where": rec.get("where"), "why": rec.get("why")},
                      [self._rec_line(rec)])
        return 0

    def get(self, args) -> int:
        settings = self.S.load_settings()
        if not args.key:
            self.out.done(settings, json.dumps(settings, indent=2, ensure_ascii=False))
            return 0
        try:
            value = self.S.get_value(settings, args.key)
        except KeyError:
            return self.out.fail(f"{args.key} is not a setting. Run '{PROG} get' to see them all.", 2)
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        self.out.done({"key": args.key, "value": value}, text)
        return 0

    def _set(self, key: str, raw) -> int:
        if key not in self.S.settable_keys():
            return self.out.fail(f"{key} is not a setting. Run '{PROG} get' to see them all.", 2)
        ok, clean, why = self.S.check_value(key, raw)
        if not ok:
            raise Failed(f"Not saved: {why}.")
        self.write("settings.set", {"settings": self.S.partial_for(key, clean)},
                   lambda: self.S.set_value(key, clean))
        shown = clean if isinstance(clean, str) else json.dumps(clean)
        self.out.done({"ok": True, "key": key, "value": clean, "describe": self.S.describe()},
                      [f"Saved: {key} = {shown}"] + self.describe_line())
        return 0

    def set(self, args) -> int:
        return self._set(args.key, args.value)

    def mode(self, args) -> int:
        return self._set("mode", args.mode)

    def provider(self, args) -> int:
        code = self._set("online.provider", args.name)
        if code == 0 and not self.out.as_json and self.S.load_settings().get("mode") != "online":
            print(f"The assistant is in offline mode; run '{PROG} mode online' to use this provider.")
        return code

    def key(self, args) -> int:
        provider = args.provider
        label = SECRET_LABELS[provider]
        if args.remove:
            key = ""
        else:
            key = self.read_secret(f"{label} API key (not shown): ")
            if not key:
                raise Failed(f"No key entered; nothing changed. To delete the saved key run: "
                             f"{PROG} key {provider} --remove")
            try:
                key = self.S._clean_key(key)
            except ValueError as exc:
                plain = getattr(exc, "plain", "")
                raise Failed("Not saved. " + (plain if isinstance(plain, str) and plain
                                              else "That API key was not accepted.")) from None

        def direct():
            self.S.set_secret(provider, key)
            return self.S.secret_status()
        status = self.write("secrets.set", {"provider": provider, "api_key": key}, direct)
        entry = (status or {}).get(provider) if isinstance(status, dict) else None
        if args.remove:
            msg = f"The {label} API key was deleted."
        else:
            hint = (entry or {}).get("hint") or ""
            msg = f"Saved the {label} API key" + (f" ({hint})." if hint else ".")
        self.out.done({"ok": True, "secrets": status}, msg)
        return 0

    def test(self, _args) -> int:
        result, reached = self.ask("ai.test", {}, timeout=90.0)
        backend_label = ""
        if not reached:
            backend = self.S.resolve_backend()
            if not backend.get("ok"):
                result = backend
            else:
                backend_label = backend.get("label", "")
                try:
                    providers = _load_sibling("spectranox_ai_providers")
                    result = providers.test(backend)
                except Exception as exc:
                    _detail("internal", "the connection test could not run: " + _exc_text(exc))
                    result = {"ok": False, "detail": MSG_TEST_NOT_RUN, "code": "internal"}
        result = result if isinstance(result, dict) else {"ok": False, "detail": "The test gave no answer."}
        if not backend_label:
            try:
                backend_label = self.S.describe().get("label") or ""
            except Exception:
                backend_label = ""
        if result.get("ok"):
            lines = [f"Connected to {backend_label or 'the AI'} in {result.get('latency_ms')} ms."]
            if result.get("detail"):
                lines.append(str(result["detail"]))
            self.out.done(result, lines)
            return 0
        if self.out.as_json:
            self.out.done(result, [])
            return 1
        print("Test failed: " + str(result.get("error") or result.get("detail") or "The test gave no answer."),
              file=sys.stderr)
        for line in self._fix_lines(result):
            print(line, file=sys.stderr)
        return 1

    # -- models ------------------------------------------------------------- #

    def _installed(self) -> dict:
        try:
            got, reached = self.ask("models.installed")
        except Failed:
            got, reached = None, False
        if reached and isinstance(got, dict):
            return self.S._clean_installed(got)
        live = self.S._installed_live()
        return live or self.S._installed_from_file()

    def _models_module(self):
        try:
            return _load_sibling("spectranox_models")
        except Exception as exc:
            _detail("part_missing", "the model manager could not be loaded: " + _exc_text(exc))
            raise Failed(MSG_PART_MISSING) from None

    def models(self, args) -> int:
        action = args.action
        if action in ("download", "remove", "use") and not (args.arg and MODEL_ID_RE.fullmatch(args.arg)):
            return self.out.fail(f"Give a model id, for example: {PROG} models {action} spectranox-security-ai-4b", 2)
        if action == "cancel" and not (args.arg and JOB_ID_RE.fullmatch(args.arg)):
            return self.out.fail(f"Give a job id, as '{PROG} models jobs' shows it.", 2)
        if action in ("list", "jobs") and args.arg:
            return self.out.fail(f"'models {action}' takes no argument.", 2)
        return getattr(self, "models_" + action)(args.arg)

    def models_list(self, _arg) -> int:
        cat = (self.hub.catalog() or {}).get("models") or {}
        inst = self._installed()
        rows = []
        for mid in sorted(set(cat) | set(inst)):
            m = cat.get(mid) if isinstance(cat.get(mid), dict) else {}
            i = inst.get(mid) if isinstance(inst.get(mid), dict) else {}
            rows.append({"id": mid, "tier": m.get("tier") or i.get("tier"), "title": m.get("title") or "",
                         "version": m.get("version"), "installed": bool(i),
                         "installed_version": i.get("version") if i else None,
                         "ollama_name": i.get("ollama_name") or m.get("ollama_name")})
        lines = [f"{r['id']}  {str(r['tier'] or '').upper():>4}  "
                 + (f"installed {r['installed_version']}" if r["installed"] else "not installed")
                 + (f", catalog {r['version']}" if r["version"] else "") for r in rows]
        self.out.done({"ok": True, "models": rows}, lines or ["No models are listed yet."])
        return 0

    def models_download(self, mid) -> int:
        def direct():
            models = self._models_module()
            # The model manager's reasons are fixed plain sentences (its REASONS): they are
            # shown as they are. Its details are in the root-only detail log.
            plan = models.plan(mid)
            if not plan.get("ok"):
                raise Failed(" ".join(str(p) for p in plan.get("problems") or [])
                             or "This model cannot be downloaded right now. Try again later.")
            got = models.download(mid)
            if not got.get("ok"):
                raise Failed(str(got.get("reason") or "") or "The download failed. Try again.")
            done = models.install(mid, got["path"])
            if isinstance(done, dict) and done.get("ok") is False:
                raise Failed(str(done.get("reason") or "")
                             or "The model was downloaded but could not be installed. Try again.")
            return {"installed": mid}
        result = self.write("models.download", {"id": mid}, direct, timeout=30.0)
        if isinstance(result, dict) and result.get("job"):
            msg = f"The download of {mid} started as job {result['job']}. Follow it with: {PROG} models jobs"
        else:
            msg = f"{mid} is installed."
        self.out.done({"ok": True, "result": result}, msg)
        return 0

    def models_remove(self, mid) -> int:
        def direct():
            models = self._models_module()
            if not hasattr(models, "remove"):
                raise Failed(NOT_RUNNING)
            return models.remove(mid)
        result = self.write("models.remove", {"id": mid}, direct)
        # "Removed" only when the answer says so: the model manager answers {"ok": false} with
        # a code and a plain reason when it kept the model (it is in use, it is the default).
        if not (isinstance(result, dict) and result.get("ok") is True):
            reason = str(result.get("reason") or "") if isinstance(result, dict) else ""
            code = str(result.get("code") or "") if isinstance(result, dict) else ""
            return self.out.fail(f"{mid} was not removed. " + (reason or "Try again."), 1,
                                 reason_code=code or "not_removed")
        self.out.done({"ok": True, "result": result}, f"{mid} was removed.")
        return 0

    def models_use(self, mid) -> int:
        def direct():
            entry = self._installed().get(mid)
            if not entry:
                raise Failed(f"{mid} is not installed. Download it first: {PROG} models download {mid}")
            s = self.S.load_settings()
            s["mode"] = "offline"
            s["offline"]["source"] = "builtin"
            s["offline"]["model"] = entry["ollama_name"]
            ok, tier, _why = self.S.check_value("offline.tier", entry.get("tier") or "auto")
            s["offline"]["tier"] = tier if ok else "auto"
            return self.S.save_settings(s)
        self.write("models.use", {"id": mid}, direct)
        self.out.done({"ok": True, "describe": self.S.describe()}, [f"Using {mid}."] + self.describe_line())
        return 0

    def models_cancel(self, job) -> int:
        result, reached = self.ask("models.cancel", {"job": job})
        if not reached:
            raise Failed("The settings service is not running, so no download is running either.")
        self.out.done({"ok": True, "result": result}, f"Job {job} was cancelled.")
        return 0

    def models_jobs(self, _arg) -> int:
        result, reached = self.ask("models.jobs")
        if not reached:
            result = []
            folder = os.path.join(str(self.hub.MODELS_STATE_DIR), "jobs")
            try:
                names = sorted(os.listdir(folder))
            except OSError:
                names = []
            for name in names:
                if name.endswith(".json"):
                    job = self.hub.read_json(os.path.join(folder, name), None)
                    if isinstance(job, dict):
                        result.append(job)
        result = result if isinstance(result, list) else []
        lines = []
        for j in result:
            if not isinstance(j, dict):
                continue
            lines.append(f"{j.get('id', '?')}  {j.get('model_id', j.get('model', ''))}  {job_progress(j)}")
        self.out.done({"ok": True, "jobs": result}, lines or ["No download jobs."])
        return 0

    # -- Spectranox Cloud ----------------------------------------------------- #

    def link(self, _args) -> int:
        key = self.read_secret("License key (not shown): ")
        if not key:
            raise Failed("No license key entered; nothing changed.")
        result = self.write("cloud.link", {"license_key": key}, lambda: self.S.link_cloud(key))
        key = ""
        result = result if isinstance(result, dict) else {"ok": False, "reason": ""}
        if result.get("ok"):
            self.out.done({"ok": True, "reason": result.get("reason")}, str(result.get("reason")))
            return 0
        return self.out.fail(str(result.get("reason") or "")
                             or "This device could not be connected to Spectranox Cloud. Try again.")

    def unlink(self, _args) -> int:
        def direct():
            self.S.unlink_cloud()
            return self.S.secret_status()
        status = self.write("cloud.unlink", {}, direct)
        self.out.done({"ok": True, "secrets": status}, "This device is no longer connected to Spectranox Cloud.")
        return 0

    def reset(self, _args) -> int:
        def direct():
            self.S.reset_settings()
            return {}
        self.write("settings.reset", {}, direct)
        self.out.done({"ok": True, "describe": self.S.describe()},
                      "The AI settings are back to the defaults (saved keys were kept).")
        return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=PROG, description="Show and change the Spectranox AI settings. "
                                "Add --json for one JSON document.")
    p.add_argument("--json", action="store_true", help="print one JSON document")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True
    sub.add_parser("status", help="what the assistant uses now")
    sub.add_parser("hardware", help="this computer's processor, memory and graphics card")
    sub.add_parser("tiers", help="every model size and whether this device can use it")
    sub.add_parser("recommend", help="the model size recommended for this device")
    g = sub.add_parser("get", help="show the settings, or one of them")
    g.add_argument("key", nargs="?", help="for example online.provider")
    s = sub.add_parser("set", help="change one setting")
    s.add_argument("key")
    s.add_argument("value")
    m = sub.add_parser("mode", help="offline (models on this device or network) or online")
    m.add_argument("mode", choices=("offline", "online"))
    pr = sub.add_parser("provider", help="the online provider")
    pr.add_argument("name", choices=("spectranox", "openai", "anthropic", "custom"))
    k = sub.add_parser("key", help="save an API key (read from standard input or a hidden prompt)")
    k.add_argument("provider", choices=("openai", "anthropic", "custom"))
    k.add_argument("--remove", action="store_true", help="delete the saved key")
    sub.add_parser("test", help="send a short test request to the chosen AI")
    md = sub.add_parser("models", help="list, download, remove or use models on this device")
    md.add_argument("action", choices=("list", "download", "remove", "use", "cancel", "jobs"))
    md.add_argument("arg", nargs="?", help="model id, or job id for cancel")
    sub.add_parser("link", help="connect this device to Spectranox Cloud (asks for the license key)")
    sub.add_parser("unlink", help="disconnect this device from Spectranox Cloud")
    sub.add_parser("reset", help="go back to the default AI settings (keys are kept)")
    return p


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in argv
    argv = [a for a in argv if a != "--json"]
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    out = Out(as_json)
    try:
        try:
            app = App(out)
        except Exception as exc:
            _detail("not_loaded", "the AI settings could not be loaded: " + _exc_text(exc))
            return out.fail(MSG_NOT_LOADED)
        command = args.command
        try:
            return getattr(app, command)(args)
        except Failed as failure:
            return out.fail(failure.message or MSG_NOT_DONE)

        except KeyboardInterrupt:
            return out.fail("Stopped.")
        except Exception as exc:
            _detail("internal", f"{PROG} {command} stopped: " + _exc_text(exc))
            return out.fail(MSG_COMMAND_FAILED)
    finally:
        # Root sees the details on the terminal with SPECTRANOX_DEBUG=1; nobody else, ever.
        guard = _guard()
        if guard is not None:
            guard.show_details()


if __name__ == "__main__":
    sys.exit(main())
