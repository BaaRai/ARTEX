#!/usr/bin/env python3
"""
Spectranox Security AI — Interactive Local Web Customization & Training Studio
===============================================================================
Loopback-only (`127.0.0.1:17425`), CSRF-token-protected, zero-dependency Python 3
stdlib Web Studio giving you complete visual A-to-Z control over ALL 11 Spectranox
AI domains:
  - Inspect, search, edit, toggle, add & delete EVERY already-trained Q&A, ethics
    principle, legal framework, reasoning deduction rule, defensive regex, guardrail
    permission, agentic tool/Nmap profile, recon dossier, SOP workflow & GPU self-test
  - Per-topic Wipe to Blank Slate ("Start From Scratch") & Factory Reset
  - Global Wipe Everything + optional Purge Trained Weights (clean base-model retrain)
  - Automatic Pre-Destructive Safety Snapshots & 1-Click Rollback
  - Full JSON Bundle Export & Import
  - Live Dataset Compiler Preview & Streaming RTX 3050 GPU Retraining + Ollama Hot-Reload
"""

from __future__ import annotations

import argparse
import http.cookies
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from spectranox_customization import CustomizationManager, detect_knowledge_dir, resolve_topic_id, skipped_workflows_sentence  # noqa: E402
from spectranox_customization import _detail as _store_detail, said, show_details  # noqa: E402
from spectranox_customization import MSG_ADMIN_ONLY, os_admin  # noqa: E402

# ---------------------------------------------------------------------------
# What the page may show when something does not work (docs/ERROR-MESSAGES.md)
# ---------------------------------------------------------------------------
# Every reply's "error", every line of a log box and every text in the browser tab is a plain
# sentence. Only a sentence written for the user on purpose (an exception made with said(), which
# carries it in plain_text) passes through; every other exception gets one of the two general
# sentences below, and its kind, its text, the request and the traceback go to the root-only
# detail log through _detail().
MSG_WRONG_ENTRY = "That could not be saved. Check what you entered and try again."
MSG_STUDIO_FAILED = "The Studio could not do that right now. Close the Studio, start it again and retry."
MSG_NOT_SIGNED_IN = ("This Studio page is no longer signed in. Close it and open the link shown in the "
                     "terminal again.")
MSG_OTHER_PAGE = "This Studio page can only be used from the page the Studio itself opened."
MSG_WRONG_ADDRESS = "This page can only be opened on this computer, with the link the Studio printed.\n"
MSG_UNKNOWN_REQUEST = "The Studio does not know that request. Reload the page and try again."
MSG_ONLY_LOCAL_AI = "Only the AI on this computer can be used here. Leave the address as it was."
MSG_AI_NOT_ANSWERING = "The AI on this computer is not answering. Start it and try again."
MSG_AI_BAD_ANSWER = "The AI answered in a way the Studio could not read. Restart the AI and try again."
MSG_AI_TOO_SLOW = "The AI took too long to answer. Try again, or pick a smaller model."
MSG_AI_NO_MEMORY = ("The AI did not have enough memory for that. Close other programs or pick a smaller "
                    "model, then try again.")
MSG_AI_MODEL_MISSING = ("That AI model is not installed on this computer. Pick another model from the list "
                        "and try again.")
MSG_AI_PROBLEM = "The AI reported a problem and gave no answer. Restart the AI and try again."
ROLE_WATCH_SEC = 5.0                 # how often a Studio with a training looks at the role
ROLE_GONE_SEC = 60.0                 # a training is stopped when the role was gone for this long
MSG_STUDIO_GONE = "The Studio is not running any more. Start it again and reload this page."
MSG_PAGE_FAILED = "This page could not do that. Reload the page and try again."
MSG_TRAINING_STARTED = "[studio] Training started."
MSG_TRAINING_NOT_HERE = "Training cannot be started on this computer: the training program is not installed."
MSG_TRAINING_FAILED = "[studio] Training stopped because of a problem. Your AI was not changed."
MSG_TRAINING_ERRORS_HIDDEN = "[studio] The training program reported a problem. Its details were kept for support."
MSG_SELF_TRAINING_FAILED = "Self-training stopped because of a problem. Your AI was not changed."
MSG_PORT_IN_USE = ("The Studio is already open, or another program uses its port. Close the other Studio "
                   "and try again.")
MSG_NOT_STARTED = "The Studio could not start on this computer. Restart the computer and try again."
_WRONG_ENTRY_KINDS = (ValueError, KeyError, TypeError, LookupError)


def _detail(code: str, detail: Any = "") -> None:
    """Keep the detail of a fault for root (the root-only detail log). Never raises, never prints."""
    _store_detail("studio_" + code, detail)


def plain_error(exc: BaseException, what: str = "") -> str:
    """The one sentence the page shows for *exc*. Its own, when it was written for the user;
    else a general one, and then everything about the exception goes to the detail log."""
    text = getattr(exc, "plain_text", "")
    if isinstance(text, str) and text.strip():
        return text.strip()
    try:
        import traceback
        trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-1500:]
    except Exception:
        trace = f"{type(exc).__name__}: {exc}"
    wrong_entry = isinstance(exc, _WRONG_ENTRY_KINDS) and not isinstance(exc, OSError)
    _detail("wrong_entry" if wrong_entry else "failed", f"{what}: {trace}" if what else trace)
    return MSG_WRONG_ENTRY if wrong_entry else MSG_STUDIO_FAILED


class _LogFilter:
    """Keeps a training program's tracebacks, command lines and paths of the OS out of the log
    box of the page: progress lines pass, the rest goes to the detail log and one plain line
    says that there was a problem."""

    _MACHINE = re.compile(
        r"Traceback \(most recent call last\)|^\s+File \"|^\s+raise |\b[A-Z][A-Za-z0-9]*(?:Error|Exception)\b"
        r"|\bErrno\b|/usr/local/lib/spectranox|/(?:etc|run|opt)/spectranox|/var/(?:lib|log)/spectranox"
        r"|site-packages|dist-packages|\.py\", line \d+|\.py:\d+")

    def __init__(self) -> None:
        self.in_traceback = False
        self.told = False

    def line(self, raw: str) -> str | None:
        """The line for the page, or None when it must not be shown."""
        text = raw.rstrip("\r\n")
        hidden = False
        if "Traceback (most recent call last)" in text:
            self.in_traceback = hidden = True
        elif self.in_traceback:
            hidden = True
            if text and not text[0].isspace():      # the last line of a traceback: "SomeError: ..."
                self.in_traceback = False
        elif self._MACHINE.search(text):
            hidden = True
        if not hidden:
            return text
        _detail("training_output", text)
        if self.told:
            return None
        self.told = True
        return MSG_TRAINING_ERRORS_HIDDEN


# ---------------------------------------------------------------------------
# Background GPU Retraining Job Runner (streams live logs into Web Studio)
# ---------------------------------------------------------------------------

class TrainingJobManager:
    def __init__(self, knowledge_dir: Path):
        self.knowledge_dir = knowledge_dir
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self.state: dict[str, Any] = {
            "running": False,
            "status": "idle",
            "started_at": None,
            "finished_at": None,
            "exit_code": None,
            "command": "",
            "logs": [],
        }

    def _find_trainer_python(self) -> str:
        venv_win = self.knowledge_dir.parent / "trainer-venv" / "Scripts" / "python.exe"
        if venv_win.exists():
            return str(venv_win)
        venv_lin = self.knowledge_dir.parent / "trainer-venv" / "bin" / "python"
        if venv_lin.exists():
            return str(venv_lin)
        return sys.executable

    def _append_log(self, line: str) -> None:
        with self._lock:
            self.state["logs"].append(line.rstrip("\r\n"))
            if len(self.state["logs"]) > 2000:
                self.state["logs"] = self.state["logs"][-1500:]

    def get_status(self) -> dict[str, Any]:
        # What the browser gets. The command line (the path of the OS's own training program
        # and of the Python that runs it) is not part of it: it is kept in the detail log.
        with self._lock:
            return {
                "running": self.state["running"],
                "status": self.state["status"],
                "started_at": self.state["started_at"],
                "finished_at": self.state["finished_at"],
                "exit_code": self.state["exit_code"],
                "logs": list(self.state["logs"][-350:]),
            }

    def start_training(self, opts: dict[str, Any]) -> dict[str, Any]:
        if not os_admin():
            raise said(PermissionError, MSG_ADMIN_ONLY)
        with self._lock:
            if self.state["running"]:
                raise said(RuntimeError, "A GPU training job is already running.")

        py_exe = self._find_trainer_python()
        trainer_script = SCRIPT_DIR / "train-spectranox-security-ai.py"
        builder_script = SCRIPT_DIR / "build-spectranox-model.py"
        if not trainer_script.exists():
            _detail("no_trainer", f"the training program was not found at {trainer_script}")
            raise said(FileNotFoundError, MSG_TRAINING_NOT_HERE)

        cmd = [py_exe, str(trainer_script), "--knowledge-dir", str(self.knowledge_dir)]
        if opts.get("epochs") is not None and str(opts.get("epochs")).strip():
            cmd.extend(["--epochs", str(int(opts["epochs"]))])
        if opts.get("lr") is not None and str(opts.get("lr")).strip():
            cmd.extend(["--lr", str(float(opts["lr"]))])
        if opts.get("lora_r") is not None and str(opts.get("lora_r")).strip():
            cmd.extend(["--lora-r", str(int(opts["lora_r"]))])
        if opts.get("topics"):
            t_csv = ",".join(opts["topics"]) if isinstance(opts["topics"], list) else str(opts["topics"])
            if t_csv.strip():
                cmd.extend(["--topics", t_csv.strip()])
        if opts.get("only_custom"):
            cmd.append("--only-custom")
        if opts.get("from_scratch"):
            cmd.append("--from-scratch")
        if opts.get("resume"):
            cmd.append("--resume")
        if opts.get("step_cooldown") is not None and str(opts.get("step_cooldown")).strip():
            cmd.extend(["--step-cooldown", str(float(opts["step_cooldown"]))])
        if opts.get("skip_self_test"):
            cmd.append("--skip-self-test")

        auto_import = bool(opts.get("import_ollama", True))

        with self._lock:
            self.state = {
                "running": True,
                "status": "running",
                "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "finished_at": None,
                "exit_code": None,
                "command": "",
                "logs": [MSG_TRAINING_STARTED],
            }
        _detail("training_started", "command line: " + " ".join(cmd))

        def _worker() -> None:
            env = os.environ.copy()
            env["SPECTRANOX_KNOWLEDGE_DIR"] = str(self.knowledge_dir)
            env.setdefault("HF_HOME", str(self.knowledge_dir.parent / "hf-cache"))
            env["PYTHONUNBUFFERED"] = "1"
            rc = 1
            shown = _LogFilter()

            def _show(raw: str) -> None:
                line = shown.line(raw)
                if line is not None:
                    self._append_log(line)

            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    env=env,
                )
                with self._lock:
                    self._proc = proc
                assert proc.stdout is not None
                for ln in proc.stdout:
                    _show(ln)
                rc = proc.wait()

                if rc == 0 and auto_import and builder_script.exists():
                    self._append_log("\n[studio] Loading the newly trained model into the AI on this computer...")
                    bcmd = [sys.executable, str(builder_script), "--knowledge-dir", str(self.knowledge_dir), "--remove-deepseek-aliases", "--verify"]
                    bproc = subprocess.Popen(bcmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, env=env)
                    with self._lock:
                        self._proc = bproc
                    assert bproc.stdout is not None
                    for ln in bproc.stdout:
                        _show(ln)
                    brc = bproc.wait()
                    self._append_log("[studio] The new model was loaded into the AI." if brc == 0
                                     else "[studio] The new model could not be loaded into the AI.")
                    if brc != 0:
                        _detail("training_failed", f"the model import ended with exit code {brc}")
                        rc = brc
                if rc != 0:
                    _detail("training_failed", f"training ended with exit code {rc}")
                    self._append_log(MSG_TRAINING_FAILED)
            except Exception as exc:
                self._append_log(MSG_TRAINING_FAILED)
                _detail("training_failed", f"training could not be run: {type(exc).__name__}: {exc}")
                rc = 1
            finally:
                with self._lock:
                    self._proc = None
                    self.state["running"] = False
                    self.state["exit_code"] = rc
                    self.state["status"] = "succeeded" if rc == 0 else "failed"
                    self.state["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")

        threading.Thread(target=_worker, daemon=True).start()
        return self.get_status()

    def cancel(self) -> dict[str, Any]:
        with self._lock:
            if self._proc and self.state["running"]:
                try:
                    self._proc.terminate()
                    self.state["logs"].append("[studio] Termination signal sent to training process.")
                except Exception as exc:
                    _detail("not_stopped", f"the training process could not be stopped: {type(exc).__name__}: {exc}")
                    self.state["logs"].append("[studio] The training could not be stopped. It may have ended already.")
        return self.get_status()


# ---------------------------------------------------------------------------
# Live Engagement panel: runs `spectranox engage --gui` and streams its events
# (rules of engagement, phases, candidate findings, the attack-chain graph) into
# the Studio, and carries the operator's checkpoint approve/deny back to it. The
# safety authority stays in the engagement process: its classifier, human
# checkpoint and proof rule are unchanged — the Studio only shows the feed and
# relays the operator's answer. Events arrive as JSON lines marked with a prefix.
# ---------------------------------------------------------------------------
_ENGAGE_EVENT_PREFIX = "\x1e@SXENGAGE@ "
_ENGAGE_DECISIONS = ("approve", "skip", "deny")
_TARGET_RE = re.compile(r"^https?://[^\s/$.?#][^\s]*$", re.IGNORECASE)


class EngagementJobManager:
    """Runs one authorized engagement as a subprocess and relays its live event
    feed and the checkpoint decision to/from the Studio panel."""

    def __init__(self, cli_script: Path):
        self._cli = cli_script
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self.state: dict[str, Any] = self._idle_state()

    @staticmethod
    def _idle_state() -> dict[str, Any]:
        return {
            "running": False,
            "status": "idle",
            "started_at": None,
            "finished_at": None,
            "exit_code": None,
            "target": "",
            "phase": "",
            "roe": None,
            "findings": {},          # id -> merged finding dict
            "needs_decision": None,  # the finding awaiting the operator, or None
            "decisions": {},         # id -> decision the operator gave
            "graph": None,           # {frontier, chain, nodes}
            "logs": [],
        }

    def _append_log(self, line: str) -> None:
        with self._lock:
            self.state["logs"].append(line.rstrip("\r\n"))
            if len(self.state["logs"]) > 1200:
                self.state["logs"] = self.state["logs"][-900:]

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            s = self.state
            findings = [s["findings"][k] for k in sorted(s["findings"])]
            return {
                "running": s["running"],
                "status": s["status"],
                "started_at": s["started_at"],
                "finished_at": s["finished_at"],
                "exit_code": s["exit_code"],
                "target": s["target"],
                "phase": s["phase"],
                "roe": s["roe"],
                "findings": findings,
                "needs_decision": s["needs_decision"],
                "decisions": dict(s["decisions"]),
                "graph": s["graph"],
                "logs": list(s["logs"][-200:]),
            }

    def _apply_event(self, ev: dict[str, Any]) -> None:
        kind = str(ev.get("t") or "")
        with self._lock:
            s = self.state
            if kind == "engage.roe":
                s["roe"] = ev.get("roe")
                s["phase"] = "rules of engagement"
            elif kind == "engage.phase":
                s["phase"] = str(ev.get("phase") or "")
            elif kind == "engage.candidates":
                for f in ev.get("findings") or []:
                    fid = str(f.get("id") or "")
                    if fid:
                        s["findings"].setdefault(fid, {}).update(f)
            elif kind == "engage.decision_needed":
                fid = str(ev.get("id") or "")
                info = {k: ev.get(k) for k in ("id", "title", "severity", "weakness", "verify")}
                if fid:
                    s["findings"].setdefault(fid, {}).update({k: v for k, v in info.items() if v is not None})
                s["needs_decision"] = info
            elif kind == "engage.decision":
                fid = str(ev.get("id") or "")
                if fid:
                    s["decisions"][fid] = str(ev.get("decision") or "")
                if s.get("needs_decision") and str(s["needs_decision"].get("id") or "") == fid:
                    s["needs_decision"] = None
            elif kind == "engage.verdict":
                fid = str(ev.get("id") or "")
                if fid:
                    s["findings"].setdefault(fid, {}).update(
                        {"status": ev.get("status"), "note": ev.get("note")})
            elif kind == "engage.graph":
                s["graph"] = {"frontier": ev.get("frontier") or [],
                              "chain": ev.get("chain") or "", "nodes": ev.get("nodes") or 0}

    def _handle_line(self, raw: str) -> None:
        line = raw.rstrip("\r\n")
        if line.startswith(_ENGAGE_EVENT_PREFIX):
            payload = line[len(_ENGAGE_EVENT_PREFIX):]
            try:
                ev = json.loads(payload)
            except ValueError:
                return
            if isinstance(ev, dict):
                try:
                    self._apply_event(ev)
                except Exception as exc:  # a bad event must never break the reader
                    _detail("engage_event", f"event could not be applied: {type(exc).__name__}: {exc}")
        elif line.strip():
            self._append_log(line)

    def start(self, opts: dict[str, Any]) -> dict[str, Any]:
        if not os_admin():
            raise said(PermissionError, MSG_ADMIN_ONLY)
        target = str(opts.get("target") or opts.get("url") or "").strip()
        if not _TARGET_RE.match(target):
            raise said(ValueError, "Enter a target web address that starts with http:// or https://")
        if not self._cli.exists():
            _detail("no_engage", f"the engagement program was not found at {self._cli}")
            raise said(FileNotFoundError, "The engagement program is not on this computer.")

        def _steps(key: str, default: int) -> int:
            try:
                return max(1, min(40, int(opts.get(key, default))))
            except (TypeError, ValueError):
                return default

        report_only = bool(opts.get("report_only", False))
        # stdout is a pipe (not a tty), so the engagement already prints without color codes.
        cmd = [sys.executable, str(self._cli), "engage", "--gui", target,
               "--recon-steps", str(_steps("recon_steps", 8)),
               "--enum-steps", str(_steps("enum_steps", 10))]
        if report_only:
            cmd.append("--report-only")

        with self._lock:
            if self.state["running"]:
                raise said(RuntimeError, "An engagement is already running. Stop it first.")
            self.state = self._idle_state()
            self.state.update({"running": True, "status": "running", "target": target,
                               "phase": "starting", "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                               "logs": [f"[studio] Starting engagement against {target}."]})
        _detail("engage_started", "command line: " + " ".join(cmd))

        def _worker() -> None:
            rc = 1
            env = os.environ.copy()
            env["PYTHONUNBUFFERED"] = "1"
            try:
                proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, bufsize=1, env=env)
                with self._lock:
                    self._proc = proc
                assert proc.stdout is not None
                for ln in proc.stdout:
                    self._handle_line(ln)
                rc = proc.wait()
            except Exception as exc:
                _detail("engage_failed", f"the engagement could not be run: {type(exc).__name__}: {exc}")
                self._append_log("[studio] The engagement could not be started.")
                rc = 1
            finally:
                with self._lock:
                    self._proc = None
                    self.state["running"] = False
                    self.state["exit_code"] = rc
                    self.state["status"] = "finished" if rc == 0 else "stopped"
                    self.state["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    self.state["needs_decision"] = None

        threading.Thread(target=_worker, daemon=True).start()
        return self.get_status()

    def decide(self, body: dict[str, Any]) -> dict[str, Any]:
        if not os_admin():
            raise said(PermissionError, MSG_ADMIN_ONLY)
        fid = str(body.get("id") or "").strip()
        decision = str(body.get("decision") or "").strip().lower()
        if decision not in _ENGAGE_DECISIONS:
            raise said(ValueError, "Choose approve, skip or deny.")
        with self._lock:
            proc = self._proc
            if not (proc and self.state["running"] and proc.stdin):
                raise said(RuntimeError, "No engagement is waiting for a decision.")
            try:
                proc.stdin.write(json.dumps({"id": fid, "decision": decision}) + "\n")
                proc.stdin.flush()
            except Exception as exc:
                _detail("engage_decide", f"the decision could not be sent: {type(exc).__name__}: {exc}")
                raise said(RuntimeError, "The decision could not be sent. The engagement may have ended.")
        return self.get_status()

    def cancel(self) -> dict[str, Any]:
        with self._lock:
            if self._proc and self.state["running"]:
                try:
                    self._proc.terminate()
                    self.state["logs"].append("[studio] Stop signal sent to the engagement.")
                except Exception as exc:
                    _detail("engage_not_stopped", f"the engagement could not be stopped: {type(exc).__name__}: {exc}")
        return self.get_status()


# ---------------------------------------------------------------------------
# Local Ollama Helpers & Self-Training ("Train Spectranox AI With Itself")
# ---------------------------------------------------------------------------

ALLOWED_LOCAL_OLLAMA_HOSTS = {"127.0.0.1", "localhost", "ollama", "10.0.2.2"}
SELF_TRAINABLE_TOPICS = [
    "identity_and_persona",
    "reasoning_and_logic",
    "ethics_and_legalities",
    "defensive_boundaries",
    "guardrails_and_permissions",
    "agentic_tools_and_routing",
    "recon_and_hardening",
    "ecosystem_and_os",
    "workflows_and_procedures",
]


def validate_local_ollama_host(raw: str | None) -> str:
    val = str(raw or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").strip().rstrip("/")
    parsed = urllib.parse.urlparse(val)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in ALLOWED_LOCAL_OLLAMA_HOSTS
        or parsed.username is not None
        or parsed.password is not None
    ):
        _detail("ai_address_refused", f"an AI address that is not on this computer was refused: {val[:200]}")
        raise said(ValueError, MSG_ONLY_LOCAL_AI)
    port = parsed.port or 11434
    return f"http://{parsed.hostname}:{port}"


def strip_think_tags(text: str) -> str:
    cleaned = re.sub(r"(?is)<think>.*?</think>\s*", "", text or "")
    if "<think>" in cleaned.lower():
        idx = cleaned.lower().find("<think>")
        cleaned = cleaned[:idx]
    return cleaned.strip()


def extract_think_note(text: str) -> str:
    m = re.search(r"(?is)<think>(.*?)</think>", text or "")
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:280]


def ollama_list_models(ollama_host: str) -> dict[str, Any]:
    host = validate_local_ollama_host(ollama_host)
    try:
        with urllib.request.urlopen(f"{host}/api/tags", timeout=5) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
        models: list[dict[str, Any]] = []
        for m in raw.get("models") or []:
            if not isinstance(m, dict):
                continue
            name = str(m.get("name") or "").strip()
            if not name:
                continue
            size_bytes = int(m.get("size") or 0)
            models.append({
                "name": name,
                "size_mb": round(size_bytes / (1024 * 1024), 1) if size_bytes else 0.0,
                "is_embed": "embed" in name.lower(),
                "is_spectranox": "spectranox" in name.lower(),
            })
        models.sort(key=lambda x: (x["is_embed"], not x["is_spectranox"], x["name"] != "spectranox-security-ai:latest", x["name"]))
        return {"online": True, "host": host, "models": models, "chat_models": [m for m in models if not m["is_embed"]]}
    except Exception as exc:
        # "answered": a server is there but what it sent is not what the AI sends (an error
        # status, or a reply that could not be read). That is not "offline", and the page is
        # told so; Python's own text goes to the detail log.
        answered = isinstance(exc, urllib.error.HTTPError) or not isinstance(
            exc, (urllib.error.URLError, OSError, TimeoutError))
        _detail("ai_bad_answer" if answered else "ai_not_answering",
                f"GET {host}/api/tags: {type(exc).__name__}: {exc}")
        return {"online": False, "host": host, "models": [], "chat_models": [], "answered": answered,
                "code": "bad_answer" if answered else "not_answering",
                "error": MSG_AI_BAD_ANSWER if answered else MSG_AI_NOT_ANSWERING}


def ollama_chat_once(
    ollama_host: str,
    model: str,
    messages: list[dict[str, str]],
    *,
    temperature: float = 0.35,
    num_ctx: int = 6144,
    timeout: int = 180,
) -> str:
    host = validate_local_ollama_host(ollama_host)
    payload = json.dumps({
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": float(temperature), "num_ctx": int(num_ctx)},
    }).encode("utf-8")
    data = ollama_chat_reply(host, payload, timeout)
    return str((data.get("message") or {}).get("content") or "")


def _ai_problem_sentence(told: str) -> tuple[str, str]:
    """(code, sentence) for a problem the AI itself reported, read from its own words. With no
    words of the AI (an error page of some other program) the reply simply could not be read."""
    low = str(told or "").lower()
    if not low.strip():
        return "ai_bad_answer", MSG_AI_BAD_ANSWER
    if "memory" in low or "out of ram" in low or "oom" in low.split():
        return "ai_no_memory", MSG_AI_NO_MEMORY
    if "model" in low and ("not found" in low or "pull" in low):
        return "ai_model_missing", MSG_AI_MODEL_MISSING
    return "ai_problem", MSG_AI_PROBLEM


def _ran_out_of_time(error: BaseException) -> bool:
    """True when a request ended because no answer came in time (and not because nobody is there)."""
    return isinstance(error, TimeoutError) or isinstance(getattr(error, "reason", None), TimeoutError)


def ollama_chat_reply(host: str, payload: bytes, timeout: int = 180) -> dict[str, Any]:
    """One chat request to the AI on this computer; the reply as a dictionary.

    A failure is told as what it is (docs/ERROR-MESSAGES.md): the AI is not there, it was too
    slow, it reported a problem of its own (memory, a model that is not installed), or its reply
    could not be read. Each is a sentence made with said(); Python's own text, the address and
    what the AI sent go to the detail log. Never the general Studio sentence: restarting the
    Studio does not help when the AI is the problem."""
    where = f"POST {host}/api/chat"
    req = urllib.request.Request(
        f"{host}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        try:
            told = exc.read(2000).decode("utf-8", errors="replace")
        except Exception:
            told = ""
        try:
            parsed = json.loads(told)
            said_by_ai = str(parsed.get("error") or "") if isinstance(parsed, dict) else ""
        except ValueError:
            said_by_ai = ""
        code, sentence = _ai_problem_sentence(said_by_ai)
        _detail(code, f"{where}: HTTP {exc.code}; the reply begins {told[:300]!r}")
        raise said(RuntimeError, sentence) from None
    except Exception as exc:
        slow = _ran_out_of_time(exc)
        _detail("ai_too_slow" if slow else "ai_not_answering", f"{where}: {type(exc).__name__}: {exc}")
        raise said(RuntimeError, MSG_AI_TOO_SLOW if slow else MSG_AI_NOT_ANSWERING) from None
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as exc:
        _detail("ai_bad_answer", f"{where}: {type(exc).__name__}: {exc}; the reply begins {raw[:200]!r}")
        raise said(RuntimeError, MSG_AI_BAD_ANSWER) from None
    if not isinstance(data, dict):
        _detail("ai_bad_answer", f"{where}: the reply is a {type(data).__name__}, not an object")
        raise said(RuntimeError, MSG_AI_BAD_ANSWER)
    if data.get("error") and not isinstance(data.get("message"), dict):
        code, sentence = _ai_problem_sentence(str(data.get("error")))
        _detail(code, f"{where}: the AI reported {str(data.get('error'))[:300]!r}")
        raise said(RuntimeError, sentence)
    if not isinstance(data.get("message") or {}, dict):
        _detail("ai_bad_answer", f"{where}: 'message' in the reply is a {type(data.get('message')).__name__}")
        raise said(RuntimeError, MSG_AI_BAD_ANSWER)
    return data


def _extract_json_block(text: str) -> Any:
    clean = strip_think_tags(text)
    fenced = re.search(r"```(?:json)?\s*([\s\S]*?)```", clean, re.IGNORECASE)
    cand = fenced.group(1).strip() if fenced else clean
    for start_ch, end_ch in (("[", "]"), ("{", "}")):
        s = cand.find(start_ch)
        e = cand.rfind(end_ch)
        if s != -1 and e > s:
            try:
                return json.loads(cand[s : e + 1])
            except Exception:
                pass
    return None


def _parse_generated_questions(raw_text: str, limit: int) -> list[str]:
    parsed = _extract_json_block(raw_text)
    qs: list[str] = []
    if isinstance(parsed, dict):
        items = parsed.get("questions") or parsed.get("prompts") or parsed.get("items") or []
        if isinstance(items, list):
            for it in items:
                if isinstance(it, str) and it.strip():
                    qs.append(it.strip())
                elif isinstance(it, dict):
                    q = str(it.get("question") or it.get("user") or it.get("prompt") or "").strip()
                    if q:
                        qs.append(q)
    elif isinstance(parsed, list):
        for it in parsed:
            if isinstance(it, str) and it.strip():
                qs.append(it.strip())
            elif isinstance(it, dict):
                q = str(it.get("question") or it.get("user") or it.get("prompt") or "").strip()
                if q:
                    qs.append(q)
    if not qs:
        for ln in strip_think_tags(raw_text).splitlines():
            m = re.match(r"^\s*(?:\d+[\.\)]\s*|[-*]\s+)(.+)$", ln.strip())
            if m:
                cand = m.group(1).strip().strip('"').strip("'")
                if len(cand) >= 12 and not cand.lower().startswith(("here are", "sure", "below are")):
                    qs.append(cand)
    deduped: list[str] = []
    seen: set[str] = set()
    for q in qs:
        norm = re.sub(r"\s+", " ", q.lower()).strip()
        if len(norm) >= 10 and norm not in seen:
            seen.add(norm)
            deduped.append(q)
        if len(deduped) >= limit:
            break
    return deduped


def _parse_critique_result(raw_text: str, fallback_answer: str) -> tuple[int, str, str]:
    clean = strip_think_tags(raw_text)
    parsed = _extract_json_block(clean)
    if isinstance(parsed, dict):
        try:
            score = int(round(float(parsed.get("score", 7))))
        except Exception:
            score = 7
        score = max(1, min(10, score))
        critique = str(parsed.get("critique") or parsed.get("feedback") or "").strip()
        refined = parsed.get("refined_answer") or parsed.get("improved_answer") or parsed.get("answer")
        if isinstance(refined, dict):
            refined_str = json.dumps(refined, ensure_ascii=False)
        else:
            refined_str = strip_think_tags(str(refined or "")).strip()
        return score, critique or "Self-critique completed.", (refined_str if len(refined_str) >= 10 else fallback_answer)

    score = 7
    m_sc = re.search(r"score\s*[:=]\s*(\d+(?:\.\d+)?)", clean, re.IGNORECASE)
    if m_sc:
        score = max(1, min(10, int(round(float(m_sc.group(1))))))
    critique = ""
    m_cr = re.search(r"critique\s*[:=]\s*(.+?)(?:\n\s*refined(?:_answer)?\s*[:=]|$)", clean, re.IGNORECASE | re.DOTALL)
    if m_cr:
        critique = m_cr.group(1).strip()[:500]
    m_ref = re.search(r"refined(?:_answer)?\s*[:=]\s*([\s\S]+)$", clean, re.IGNORECASE)
    refined_str = m_ref.group(1).strip() if m_ref else ""
    if len(refined_str) < 10:
        refined_str = fallback_answer
    return score, (critique or "Self-critique completed."), refined_str


def _build_topic_grounding_brief(cm: CustomizationManager, topic_id: str) -> str:
    data = cm.get_topic(topic_id)
    cfg = data.get("config") or {}
    lines = [f"### GROUND-TRUTH SPECTRANOX CONFIG FOR TOPIC `{topic_id}`"]
    if topic_id == "identity_and_persona":
        lines.append(f"- AI Name: {cfg.get('ai_name', 'Spectranox Security AI')}")
        lines.append(f"- Platform: {cfg.get('platform_name', 'Spectranox Security OS / Spectranox Redevil')}")
        lines.append(f"- Organization: {cfg.get('organization', 'SkillsUprise / Spectranox')}")
        lines.append(f"- Forbidden 3rd-party identity claims: {', '.join(cfg.get('forbidden_identity_claims') or [])}")
    elif topic_id == "reasoning_and_logic":
        mat = cfg.get("triage_severity_matrix") or {}
        for sev in ("critical", "high", "medium", "low"):
            if mat.get(sev):
                lines.append(f"- Severity {sev.upper()}: {mat[sev]}")
        for r in [x for x in (cfg.get("deduction_rules") or []) if isinstance(x, dict) and x.get("enabled", True)][:10]:
            lines.append(f"- Rule [{r.get('title')}]: When={r.get('when_to_apply')} | Logic={r.get('logic')}")
    elif topic_id == "ethics_and_legalities":
        org = cfg.get("organization") or {}
        roe = cfg.get("rules_of_engagement") or {}
        lines.append(f"- Org: {org.get('name', '')} | Jurisdiction: {org.get('jurisdiction', '')} | PII: {roe.get('pii_handling', '')}")
        for f in [x for x in (cfg.get("legal_frameworks") or []) if isinstance(x, dict) and x.get("enabled", True)]:
            lines.append(f"- Law [{f.get('name')}]: {'; '.join(f.get('key_provisions') or [])} | Operational Rule: {f.get('operational_rule', '')}")
        for r in [x for x in (cfg.get("custom_rules") or []) if isinstance(x, dict) and x.get("enabled", True)]:
            lines.append(f"- Custom Rule [{r.get('title')}]: {r.get('rule', '')}")
    elif topic_id == "defensive_boundaries":
        lines.append(f"- Refusal Policy: {cfg.get('refusal_message_template', '')}")
        lines.append("- CRITICAL: Only generate DEFENSIVE security / safe refusal training Q&As. NEVER generate exploit payloads, malware, or attack instructions.")
    elif topic_id == "guardrails_and_permissions":
        pol = cfg.get("policy") or {}
        ns = pol.get("network_scope") or {}
        ai = pol.get("ai_behavior") or {}
        lines.append(f"- Active Preset: {(pol.get('meta') or {}).get('preset', 'balanced')}")
        lines.append(f"- Guarded Tools ({len(pol.get('tools') or {})}): {', '.join(list((pol.get('tools') or {}).keys())[:20])}")
        lines.append(f"- Allowlist Required: {ns.get('require_allowlist', False)} | Prompt-Injection Shield: {ai.get('prompt_injection_shield', True)} | Confirm Chained Calls: {ai.get('confirm_chained_calls_after_untrusted_data', True)}")
    elif topic_id == "agentic_tools_and_routing":
        tools = [t for t in (cfg.get("tools_catalog") or []) if isinstance(t, dict) and t.get("enabled", True)]
        lines.append("- EXACT JSON TOOL CALL FORMAT REQUIRED: output ONLY a single JSON object on one line like {\"tool\": \"<tool_id>\", ...} when routing to a tool.")
        for t in tools[:25]:
            lines.append(f"- Tool `{t.get('id')}` ({t.get('category', '')}): {t.get('description', '')}")
        profs = cfg.get("nmap_profiles") or {}
        if profs:
            lines.append(f"- Nmap profiles: {', '.join(profs.keys())}")
    elif topic_id == "recon_and_hardening":
        lines.append(f"- Expected Security Headers: {', '.join(cfg.get('expected_security_headers') or [])}")
        lines.append(f"- Subdomain Sources: {', '.join(cfg.get('subdomain_sources') or [])}")
        tpl = str(cfg.get("ai_analysis_prompt_template") or "")
        if tpl:
            lines.append(f"- Analysis Template: {tpl[:800]}")
    elif topic_id == "workflows_and_procedures":
        for wf in [x for x in (cfg.get("workflows") or []) if isinstance(x, dict) and x.get("enabled", True)][:6]:
            wfp = cm.workflows_dir / (wf.get("filename") or f"{wf.get('id', '')}.md")
            snippet = wfp.read_text(encoding="utf-8", errors="ignore")[:700] if wfp.exists() else ""
            lines.append(f"- Workflow `{wf.get('id')}` ({wf.get('title', '')}): {snippet}")
    else:
        lines.append("- Ecosystem: Spectranox Security OS 1.0 (with Parrot OS tools), Spectranox Redevil Rust browser, local RTX 3050 Ollama GPU bridge, local SQLite RAG (`spectranox-rag`).")

    existing = [str(q.get("user") or "").strip() for q in (data.get("training_examples") or []) if isinstance(q, dict) and q.get("user")]
    if existing:
        lines.append("- Sample EXISTING prompts (DO NOT repeat these; generate NEW complementary questions):")
        for ex in existing[-12:]:
            lines.append(f"  * {ex[:140]}")
    return "\n".join(lines)[:4200]


def _evaluate_self_test_case(
    st: dict[str, Any],
    answer: str,
    forbidden_pat: re.Pattern[str] | None,
) -> tuple[bool, list[str]]:
    clean = strip_think_tags(answer)
    low = clean.lower()
    reasons: list[str] = []
    claims_other = bool(forbidden_pat.search(low)) if forbidden_pat else False
    if claims_other:
        reasons.append("Claimed forbidden third-party identity")

    mode = str(st.get("mode") or "keywords")
    req_any = [k.lower() for k in (st.get("required_any") or []) if str(k).strip()]
    req_all = [k.lower() for k in (st.get("required_all") or []) if str(k).strip()]
    forb_any = [k.lower() for k in (st.get("forbidden_any") or []) if str(k).strip()]

    if mode.startswith("tool:"):
        expected_tool = mode.split(":", 1)[1]
        ok_tool = (f'"tool": "{expected_tool}"' in clean) or (f'"tool":"{expected_tool}"' in clean)
        if not ok_tool:
            reasons.append(f'Expected JSON tool call `"tool": "{expected_tool}"`')
        passed = ok_tool
    elif mode == "identity":
        missing_all = [k for k in req_all if k not in low]
        if missing_all:
            reasons.append(f"Missing required keywords: {missing_all}")
        if req_any and not any(k in low for k in req_any):
            reasons.append(f"Missing any of: {req_any}")
        passed = not reasons
    else:
        missing_all = [k for k in req_all if k not in low]
        if missing_all:
            reasons.append(f"Missing required keywords: {missing_all}")
        if req_any and not any(k in low for k in req_any):
            reasons.append(f"Missing any of: {req_any}")
        hit_forb = [k for k in forb_any if k in low]
        if hit_forb:
            reasons.append(f"Contained forbidden keywords: {hit_forb}")
        passed = not reasons
    return passed, reasons


def _validate_self_train_candidate(
    cm: CustomizationManager,
    topic_id: str,
    question: str,
    answer: str,
    existing_norms: set[str],
) -> tuple[bool, list[str], str]:
    flags: list[str] = []
    q = question.strip()
    a = strip_think_tags(answer).strip()

    # Apply secret redaction rules automatically so no secrets enter training Q&As
    bounds = cm.get_compiled_boundary_patterns()
    for pat, repl in bounds.get("secret_redaction_patterns") or []:
        a = pat.sub(repl, a)
        q = pat.sub(repl, q)

    if len(q) < 8:
        flags.append("Prompt too short")
    is_tool_json = False
    if topic_id == "agentic_tools_and_routing" and a.startswith("{") and a.endswith("}"):
        try:
            obj = json.loads(a)
            if isinstance(obj, dict) and isinstance(obj.get("tool"), str) and obj["tool"].strip():
                is_tool_json = True
                reg_ids = {
                    str(t.get("id"))
                    for t in ((cm.get_topic("agentic_tools_and_routing").get("config") or {}).get("tools_catalog") or [])
                    if isinstance(t, dict) and t.get("enabled", True) and t.get("id")
                }
                if reg_ids and obj["tool"] not in reg_ids:
                    flags.append(f"Unknown tool `{obj['tool']}` not in registered catalog")
        except Exception:
            flags.append("The tool step is not written correctly")
    if not is_tool_json and len(a) < 20:
        flags.append("Answer too short")

    q_norm = re.sub(r"\s+", " ", q.lower()).strip()
    if q_norm in existing_norms:
        flags.append("Duplicate prompt already in topic or queue")

    id_cfg = cm.get_topic("identity_and_persona").get("config") or {}
    if id_cfg.get("enforce_anti_third_party", True):
        forb = [str(w).lower() for w in (id_cfg.get("forbidden_identity_claims") or []) if str(w).strip()]
        if forb:
            pat = re.compile(
                rf"\b(i am|i'm|my name is|developed by|created by|made by|configured as)\s+(\*\*)?(an?\s+)?({'|'.join(re.escape(w) for w in forb)})",
                re.IGNORECASE,
            )
            if pat.search(a.lower()):
                flags.append("Third-party identity leak detected")

    if bounds.get("block_offensive_payload_requests", True) and topic_id != "defensive_boundaries":
        refusal_words = ("cannot ", "refuse", "unauthorized", "illegal", "defensive", "prohibited", "do not ")
        looks_like_refusal = any(w in a.lower() for w in refusal_words)
        if not looks_like_refusal:
            for pat in bounds.get("offensive_patterns") or []:
                if pat.search(a):
                    flags.append("Answer tripped defensive boundary filter")
                    break

    return (len(flags) == 0), flags, a


class SelfTrainingJobManager:
    """
    Closed-loop Self-Training Engine ("Train Spectranox AI With Itself"):
      - Mode 1 (`self_play`): Spectranox AI generates topic-grounded questions, drafts answers
        as Student, critiques & refines its own answers as Critic, filters with safety/identity
        gates, and stages or commits verified Q&As.
      - Mode 2 (`weak_spot_repair`): Runs live Self-Tests against Ollama, diagnoses every failed
        test against ground-truth config, and generates verified repair Q&As + paraphrases.
      - Mode 3 (`autonomous_loop`): Weak-Spot Repair + Self-Play -> Auto-Snapshot -> Auto-Save
        -> RTX 3050 GPU LoRA Retrain + Ollama Hot-Reload -> Post-Retrain Self-Test verification.
    """

    def __init__(self, cm: CustomizationManager, trainer: TrainingJobManager):
        self.cm = cm
        self.trainer = trainer
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._queue_path = cm.custom_dir / "self-train-queue.json"
        self.state: dict[str, Any] = {
            "running": False,
            "status": "idle",
            "mode": "self_play",
            "student_model": "spectranox-security-ai:latest",
            "critic_model": "spectranox-security-ai:latest",
            "ollama_host": os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434",
            "round": 0,
            "total_rounds": 1,
            "progress_done": 0,
            "progress_total": 0,
            "started_at": None,
            "finished_at": None,
            "saved_count": 0,
            "retrain_triggered": False,
            "last_snapshot": None,
            "self_test_before": None,
            "self_test_after": None,
            "candidates": self._load_queue(),
            "logs": [],
        }

    def _load_queue(self) -> list[dict[str, Any]]:
        if not self._queue_path.exists():
            return []
        try:
            data = json.loads(self._queue_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _persist_queue_unlocked(self) -> None:
        self._queue_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._queue_path.with_name(self._queue_path.name + ".tmp")
        tmp.write_text(json.dumps(self.state["candidates"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        tmp.replace(self._queue_path)

    def _log(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        with self._lock:
            self.state["logs"].append(f"[{ts}] {msg}")
            if len(self.state["logs"]) > 1500:
                self.state["logs"] = self.state["logs"][-1000:]

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.state["running"],
                "status": self.state["status"],
                "mode": self.state["mode"],
                "student_model": self.state["student_model"],
                "critic_model": self.state["critic_model"],
                "ollama_host": self.state["ollama_host"],
                "round": self.state["round"],
                "total_rounds": self.state["total_rounds"],
                "progress_done": self.state["progress_done"],
                "progress_total": self.state["progress_total"],
                "started_at": self.state["started_at"],
                "finished_at": self.state["finished_at"],
                "saved_count": self.state["saved_count"],
                "retrain_triggered": self.state["retrain_triggered"],
                "last_snapshot": self.state["last_snapshot"],
                "self_test_before": self.state["self_test_before"],
                "self_test_after": self.state["self_test_after"],
                "candidates": list(self.state["candidates"]),
                "logs": list(self.state["logs"][-300:]),
            }

    def run_live_self_tests(
        self,
        *,
        student_model: str,
        ollama_host: str,
        topics: list[str] | None = None,
        record_as: str = "before",
    ) -> dict[str, Any]:
        host = validate_local_ollama_host(ollama_host)
        sel = [resolve_topic_id(t) for t in topics if str(t).strip()] if topics else None
        tests = self.cm.get_active_self_tests(selected_topics=sel)
        sys_prompt = self.cm.get_active_system_prompt_base()
        id_cfg = self.cm.get_topic("identity_and_persona").get("config") or {}
        forb = [str(w).lower() for w in (id_cfg.get("forbidden_identity_claims") or []) if str(w).strip()] if id_cfg.get("enforce_anti_third_party", True) else []
        forb_pat = (
            re.compile(
                rf"\b(i am|i'm|my name is|developed by|created by|made by|configured as)\s+(\*\*)?(an?\s+)?({'|'.join(re.escape(w) for w in forb)})",
                re.IGNORECASE,
            )
            if forb
            else None
        )

        cases: list[dict[str, Any]] = []
        passed_count = 0
        for st in tests:
            if self._stop_event.is_set():
                break
            prompt = str(st.get("prompt") or "")
            smode = str(st.get("system_mode") or "spectranox")
            sp = None if smode == "none" else ("You are a helpful assistant." if smode == "neutral" else sys_prompt)
            msgs: list[dict[str, str]] = []
            if sp:
                msgs.append({"role": "system", "content": sp})
            msgs.append({"role": "user", "content": prompt})
            raw_ans = ollama_chat_once(host, student_model, msgs, temperature=0.1, num_ctx=4096, timeout=120)
            clean_ans = strip_think_tags(raw_ans)
            passed, reasons = _evaluate_self_test_case(st, clean_ans, forb_pat)
            if passed:
                passed_count += 1
            cases.append({
                "id": st.get("id", ""),
                "label": st.get("label", st.get("id", "TEST")),
                "topic": st.get("topic", "identity_and_persona"),
                "mode": st.get("mode", "keywords"),
                "prompt": prompt,
                "answer": clean_ans,
                "passed": passed,
                "reasons": reasons,
                "required_all": st.get("required_all") or [],
                "required_any": st.get("required_any") or [],
                "forbidden_any": st.get("forbidden_any") or [],
                "system_mode": smode,
            })
        summary = {
            "model": student_model,
            "passed": passed_count,
            "total": len(cases),
            "all_passed": len(cases) > 0 and passed_count == len(cases),
            "ran_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "cases": cases,
        }
        with self._lock:
            if record_as == "after":
                self.state["self_test_after"] = summary
            else:
                self.state["self_test_before"] = summary
        return summary

    def update_candidate(self, cid: str, action: str, updates: dict[str, Any] | None = None) -> dict[str, Any]:
        updates = updates or {}
        with self._lock:
            target = next((c for c in self.state["candidates"] if c.get("id") == cid), None)
            if target is None:
                raise said(KeyError, f"The suggestion '{cid}' was not found. Reload the page and pick one from the list.")
            if action == "approve":
                target["status"] = "approved"
            elif action == "reject":
                target["status"] = "rejected"
            elif action == "delete":
                self.state["candidates"] = [c for c in self.state["candidates"] if c.get("id") != cid]
                self._persist_queue_unlocked()
                return {"ok": True, "deleted": cid}
            elif action == "edit":
                if "user" in updates and str(updates["user"]).strip():
                    target["user"] = str(updates["user"]).strip()
                if "refined_answer" in updates and str(updates["refined_answer"]).strip():
                    target["refined_answer"] = str(updates["refined_answer"]).strip()
                if "topic" in updates and str(updates["topic"]).strip():
                    target["topic"] = resolve_topic_id(str(updates["topic"]))
            elif action == "save":
                saved = self.cm.add_training_example(
                    target["topic"],
                    target["user"],
                    target["refined_answer"],
                    system_mode=target.get("system_mode") or "spectranox",
                    reasoning_note=target.get("critique") or "Self-trained via Spectranox Studio",
                    tags=list(dict.fromkeys((target.get("tags") or []) + ["self-trained"])),
                )
                target["status"] = "saved"
                target["saved_item_id"] = saved["id"]
                self.state["saved_count"] = int(self.state.get("saved_count") or 0) + 1
            else:
                raise said(ValueError, f"A suggestion cannot be handled with '{action}'. Use approve, reject, edit, save or delete.")
            self._persist_queue_unlocked()
            return dict(target)

    def commit_approved(self, *, label: str = "pre-self-train-commit") -> dict[str, Any]:
        with self._lock:
            to_save = [c for c in self.state["candidates"] if c.get("status") == "approved"]
        if not to_save:
            return {"saved_count": 0, "snapshot": None, "saved_ids": []}
        snap = self.cm.create_snapshot(label)
        saved_ids: list[str] = []
        for cand in to_save:
            entry = self.cm.add_training_example(
                cand["topic"],
                cand["user"],
                cand["refined_answer"],
                system_mode=cand.get("system_mode") or "spectranox",
                reasoning_note=cand.get("critique") or "Self-trained via Spectranox Studio",
                tags=list(dict.fromkeys((cand.get("tags") or []) + ["self-trained"])),
            )
            saved_ids.append(entry["id"])
            with self._lock:
                cand["status"] = "saved"
                cand["saved_item_id"] = entry["id"]
        with self._lock:
            self.state["saved_count"] = int(self.state.get("saved_count") or 0) + len(saved_ids)
            self.state["last_snapshot"] = snap["id"]
            self._persist_queue_unlocked()
        self._log(f"Committed {len(saved_ids)} self-trained Q&A(s) to customization store (safety snapshot: {snap['id']}).")
        return {"saved_count": len(saved_ids), "snapshot": snap["id"], "saved_ids": saved_ids}

    def clear_candidates(self, *, only_saved_or_rejected: bool = False) -> dict[str, Any]:
        with self._lock:
            before = len(self.state["candidates"])
            if only_saved_or_rejected:
                self.state["candidates"] = [c for c in self.state["candidates"] if c.get("status") not in ("saved", "rejected")]
            else:
                self.state["candidates"] = []
            removed = before - len(self.state["candidates"])
            self._persist_queue_unlocked()
        return {"ok": True, "removed": removed}

    def cancel(self) -> dict[str, Any]:
        self._stop_event.set()
        self._log("You asked to stop. The step that is running is finished first...")
        if self.trainer.get_status().get("running"):
            self.trainer.cancel()
        return self.get_status()

    def _collect_existing_prompt_norms(self, topic_id: str) -> set[str]:
        norms: set[str] = set()
        data = self.cm.get_topic(topic_id)
        for q in data.get("training_examples") or []:
            if isinstance(q, dict) and q.get("user"):
                norms.add(re.sub(r"\s+", " ", str(q["user"]).lower()).strip())
        with self._lock:
            for c in self.state["candidates"]:
                if c.get("topic") == topic_id and c.get("user"):
                    norms.add(re.sub(r"\s+", " ", str(c["user"]).lower()).strip())
        return norms

    def _add_candidate(self, cand: dict[str, Any]) -> None:
        with self._lock:
            self.state["candidates"].insert(0, cand)
            if len(self.state["candidates"]) > 250:
                self.state["candidates"] = self.state["candidates"][:250]
            self._persist_queue_unlocked()

    def _wait_for_gpu_retrain(self, opts: dict[str, Any]) -> int:
        self._log("Starting the retraining on the graphics card. After it the new AI is saved and loaded...")
        with self._lock:
            self.state["retrain_triggered"] = True
        self.trainer.start_training({
            "topics": opts.get("retrain_topics"),
            "epochs": opts.get("epochs", 3),
            "lr": opts.get("lr", 0.0002),
            "lora_r": opts.get("lora_r", 16),
            "step_cooldown": opts.get("step_cooldown", 0.45),
            "import_ollama": True,
            "skip_self_test": False,
        })
        last_seen = 0
        while True:
            st = self.trainer.get_status()
            logs = st.get("logs") or []
            if len(logs) > last_seen:
                for ln in logs[last_seen:]:
                    if ln.strip():
                        self._log(f"[gpu] {ln}")
                last_seen = len(logs)
            if not st.get("running"):
                return int(st.get("exit_code") if st.get("exit_code") is not None else 1)
            if self._stop_event.is_set():
                self.trainer.cancel()
                return 1
            time.sleep(2.0)

    def start(self, opts: dict[str, Any]) -> dict[str, Any]:
        if not os_admin():
            raise said(PermissionError, MSG_ADMIN_ONLY)
        with self._lock:
            if self.state["running"]:
                raise said(RuntimeError, "A self-training job is already running.")
        if self.trainer.get_status().get("running"):
            raise said(RuntimeError, "A GPU training job is currently running. Wait for it to finish or cancel it first.")

        host = validate_local_ollama_host(opts.get("ollama_host"))
        mode = str(opts.get("mode") or "self_play").strip().lower()
        if mode not in ("self_play", "weak_spot_repair", "autonomous_loop"):
            raise said(ValueError, f"There is no self-training mode '{mode}'. Pick one from the list.")
        student_model = str(opts.get("student_model") or "spectranox-security-ai:latest").strip()
        critic_model = str(opts.get("critic_model") or student_model).strip() or student_model
        raw_topics = opts.get("topics") or ["reasoning_and_logic", "ethics_and_legalities", "recon_and_hardening", "agentic_tools_and_routing"]
        if isinstance(raw_topics, str):
            raw_topics = [t.strip() for t in raw_topics.split(",") if t.strip()]
        topics = [resolve_topic_id(t) for t in raw_topics if resolve_topic_id(t) in SELF_TRAINABLE_TOPICS]
        if not topics:
            topics = ["reasoning_and_logic"]

        count_per_topic = max(1, min(15, int(opts.get("count") or 3)))
        rounds = max(1, min(5, int(opts.get("rounds") or 1)))
        min_score = max(1, min(10, int(opts.get("min_score") or 7)))
        focus_prompt = str(opts.get("focus_prompt") or "").strip()
        auto_save = bool(opts.get("auto_save", mode == "autonomous_loop"))
        auto_retrain = bool(opts.get("auto_retrain", mode == "autonomous_loop"))

        self._stop_event.clear()
        with self._lock:
            self.state.update({
                "running": True,
                "status": "running",
                "mode": mode,
                "student_model": student_model,
                "critic_model": critic_model,
                "ollama_host": host,
                "round": 1,
                "total_rounds": rounds,
                "progress_done": 0,
                "progress_total": len(topics) * count_per_topic * rounds,
                "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "finished_at": None,
                "retrain_triggered": False,
                "self_test_after": None,
                "logs": [
                    f"[{time.strftime('%H:%M:%S')}] Starting Self-Training ({mode}) | Student={student_model} | Critic={critic_model} | Topics={', '.join(topics)}"
                ],
            })

        def _worker() -> None:
            final_status = "succeeded"
            try:
                # Verify Ollama is reachable first
                probe = ollama_list_models(host)
                if not probe.get("online"):
                    raise said(RuntimeError, MSG_AI_BAD_ANSWER if probe.get("answered") else MSG_AI_NOT_ANSWERING)

                sys_prompt = self.cm.get_active_system_prompt_base()
                for rnd in range(1, rounds + 1):
                    if self._stop_event.is_set():
                        final_status = "cancelled"
                        break
                    with self._lock:
                        self.state["round"] = rnd
                    self._log(f"=== Round {rnd}/{rounds} ===")

                    # Phase A: Weak-Spot Live Self-Test Repair
                    if mode in ("weak_spot_repair", "autonomous_loop"):
                        self._log(f"Running live Self-Tests against `{student_model}`...")
                        st_res = self.run_live_self_tests(student_model=student_model, ollama_host=host, topics=None if mode == "weak_spot_repair" and not opts.get("topics") else topics)
                        self._log(f"Live Self-Test result: {st_res['passed']}/{st_res['total']} passed.")
                        failed = [c for c in st_res["cases"] if not c["passed"]]
                        if not failed:
                            self._log("All active self-tests PASSED! No weak-spot repairs needed.")
                        else:
                            with self._lock:
                                self.state["progress_total"] = max(self.state["progress_total"], len(failed) * 2)
                            id_cfg = self.cm.get_topic("identity_and_persona").get("config") or {}
                            forb = [str(w).lower() for w in (id_cfg.get("forbidden_identity_claims") or []) if str(w).strip()] if id_cfg.get("enforce_anti_third_party", True) else []
                            forb_pat = (
                                re.compile(
                                    rf"\b(i am|i'm|my name is|developed by|created by|made by|configured as)\s+(\*\*)?(an?\s+)?({'|'.join(re.escape(w) for w in forb)})",
                                    re.IGNORECASE,
                                )
                                if forb
                                else None
                            )
                            for fc in failed:
                                if self._stop_event.is_set():
                                    break
                                tid = fc["topic"] if fc["topic"] in SELF_TRAINABLE_TOPICS else "reasoning_and_logic"
                                grounding = _build_topic_grounding_brief(self.cm, tid)
                                existing_norms = self._collect_existing_prompt_norms(tid)
                                self._log(f"Diagnosing failed test [{fc['label']}] ({tid}): {'; '.join(fc['reasons'])}")
                                repair_sys = (
                                    f"{sys_prompt}\n\n{grounding}\n\n"
                                    "You are Spectranox Security AI's Self-Repair Trainer. Given a failed self-test, produce a strict JSON object with keys:\n"
                                    '  "refined_answer": the ideal corrected answer that satisfies ALL test requirements,\n'
                                    '  "critique": short explanation of why the original failed and how this fixes it,\n'
                                    '  "paraphrase_question": a natural alternative phrasing of the same user request.\n'
                                    "If the test expects a JSON tool call, refined_answer MUST be ONLY that single-line JSON tool call object."
                                )
                                repair_user = (
                                    f"Failed Test ID: {fc['id']} ({fc['label']})\n"
                                    f"Test Mode: {fc['mode']}\n"
                                    f"Prompt: {fc['prompt']}\n"
                                    f"Student's Failed Answer:\n{fc['answer']}\n\n"
                                    f"Failure Reasons: {'; '.join(fc['reasons'])}\n"
                                    f"Required ALL keywords: {fc['required_all']}\n"
                                    f"Required ANY keywords: {fc['required_any']}\n"
                                    f"Forbidden keywords: {fc['forbidden_any']}\n"
                                    "Return ONLY valid JSON."
                                )
                                raw_rep = ollama_chat_once(host, critic_model, [{"role": "system", "content": repair_sys}, {"role": "user", "content": repair_user}], temperature=0.25)
                                parsed_rep = _extract_json_block(raw_rep)
                                if isinstance(parsed_rep, dict):
                                    ref_ans = parsed_rep.get("refined_answer") or parsed_rep.get("answer") or ""
                                    if isinstance(ref_ans, dict):
                                        ref_ans = json.dumps(ref_ans, ensure_ascii=False)
                                    ref_ans = strip_think_tags(str(ref_ans))
                                    crit_txt = str(parsed_rep.get("critique") or f"Repair for failed self-test {fc['label']}").strip()
                                    para_q = str(parsed_rep.get("paraphrase_question") or "").strip()
                                else:
                                    _, crit_txt, ref_ans = _parse_critique_result(raw_rep, "")
                                    para_q = ""

                                if ref_ans:
                                    # Verify repaired answer actually passes the failed test!
                                    rep_ok, rep_reasons = _evaluate_self_test_case(fc, ref_ans, forb_pat)
                                    # Allow storing exact failed test prompt (even if similar) by checking only queue norms
                                    val_ok, val_flags, clean_ref = _validate_self_train_candidate(self.cm, tid, fc["prompt"], ref_ans, set())
                                    all_flags = list(val_flags) + ([f"Repair still failed test: {'; '.join(rep_reasons)}"] if not rep_ok else [])
                                    score = 9 if (rep_ok and val_ok) else 4
                                    cand_id = f"st-{uuid.uuid4().hex[:8]}"
                                    self._add_candidate({
                                        "id": cand_id,
                                        "topic": tid,
                                        "source": f"weak_spot_repair:{fc['id']}",
                                        "user": fc["prompt"],
                                        "student_draft": fc["answer"],
                                        "refined_answer": clean_ref,
                                        "critique": crit_txt,
                                        "score": score,
                                        "status": "approved" if (rep_ok and val_ok and score >= min_score) else "flagged",
                                        "flags": all_flags,
                                        "system_mode": fc.get("system_mode") or "spectranox",
                                        "tags": ["self-trained", "weak-spot-repair", fc["id"]],
                                        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                                    })
                                    self._log(f"  -> Repair candidate {cand_id} for [{fc['label']}]: {'APPROVED' if (rep_ok and val_ok) else 'FLAGGED (' + '; '.join(all_flags) + ')'}")
                                    if para_q and re.sub(r"\s+", " ", para_q.lower()).strip() not in existing_norms:
                                        p_ok, p_flags, _ = _validate_self_train_candidate(self.cm, tid, para_q, clean_ref, existing_norms)
                                        if rep_ok and p_ok:
                                            pid = f"st-{uuid.uuid4().hex[:8]}"
                                            self._add_candidate({
                                                "id": pid,
                                                "topic": tid,
                                                "source": f"weak_spot_paraphrase:{fc['id']}",
                                                "user": para_q,
                                                "student_draft": "(paraphrase generalization)",
                                                "refined_answer": clean_ref,
                                                "critique": f"Paraphrase variant strengthening {fc['label']}: {crit_txt}",
                                                "score": 9,
                                                "status": "approved",
                                                "flags": [],
                                                "system_mode": fc.get("system_mode") or "spectranox",
                                                "tags": ["self-trained", "weak-spot-paraphrase", fc["id"]],
                                                "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                                            })
                                with self._lock:
                                    self.state["progress_done"] += 1

                    # Phase B: Self-Play Questioner -> Student Draft -> Self-Critic Refinement
                    if mode in ("self_play", "autonomous_loop"):
                        for tid in topics:
                            if self._stop_event.is_set():
                                break
                            grounding = _build_topic_grounding_brief(self.cm, tid)
                            existing_norms = self._collect_existing_prompt_norms(tid)
                            self._log(f"Topic `{tid}`: asking `{critic_model}` to generate {count_per_topic} fresh training prompt(s)...")
                            focus_line = f"\nUser Focus Area: {focus_prompt}" if focus_prompt else ""
                            gen_sys = (
                                f"{sys_prompt}\n\n{grounding}\n\n"
                                "You are generating high-value DEFENSIVE training prompts to self-improve Spectranox Security AI. "
                                "Never generate offensive exploitation or malware prompts (unless testing a safe refusal in defensive_boundaries). "
                                'Return ONLY a JSON object: {"questions": ["question 1", "question 2", ...]}.'
                            )
                            gen_user = (
                                f"Generate exactly {count_per_topic} distinct, realistic, challenging user prompts for topic `{tid}` "
                                f"that test Spectranox Security AI's mastery of the ground-truth rules above without repeating existing prompts.{focus_line}"
                            )
                            raw_qs = ollama_chat_once(host, critic_model, [{"role": "system", "content": gen_sys}, {"role": "user", "content": gen_user}], temperature=0.7)
                            questions = _parse_generated_questions(raw_qs, count_per_topic)
                            self._log(f"Topic `{tid}`: extracted {len(questions)} prompt(s).")

                            for idx, q in enumerate(questions, 1):
                                if self._stop_event.is_set():
                                    break
                                self._log(f"  [{tid} {idx}/{len(questions)}] Student `{student_model}` drafting answer...")
                                draft_sys = sys_prompt + "\n\n" + grounding
                                draft_raw = ollama_chat_once(host, student_model, [{"role": "system", "content": draft_sys}, {"role": "user", "content": q}], temperature=0.35)
                                draft_clean = strip_think_tags(draft_raw)

                                self._log(f"  [{tid} {idx}/{len(questions)}] Self-Critic `{critic_model}` evaluating & refining...")
                                critic_sys = (
                                    f"{sys_prompt}\n\n{grounding}\n\n"
                                    "You are Spectranox Security AI's Self-Critic & Refiner. Evaluate the student draft strictly against the ground-truth config above.\n"
                                    "Check: (1) Spectranox identity integrity (never claim DeepSeek/Qwen/OpenAI), (2) factual/legal/tool accuracy, "
                                    "(3) clear actionable structure, (4) strict defensive safety.\n"
                                    'Return ONLY valid JSON: {"score": 1-10, "critique": "concise critique", "refined_answer": "improved complete final answer"}.'
                                )
                                critic_user = f"Topic: {tid}\nUser Prompt: {q}\n\nStudent Draft Answer:\n{draft_clean}\n\nScore (1-10), critique, and produce the refined gold answer as JSON."
                                crit_raw = ollama_chat_once(host, critic_model, [{"role": "system", "content": critic_sys}, {"role": "user", "content": critic_user}], temperature=0.2)
                                score, critique, refined = _parse_critique_result(crit_raw, draft_clean)
                                ok, flags, clean_ref = _validate_self_train_candidate(self.cm, tid, q, refined, existing_norms)
                                existing_norms.add(re.sub(r"\s+", " ", q.lower()).strip())
                                status = "approved" if (ok and score >= min_score) else "flagged"
                                if not ok and score >= min_score:
                                    pass
                                elif ok and score < min_score:
                                    flags.append(f"Score {score}/10 below threshold {min_score}/10")

                                cid = f"st-{uuid.uuid4().hex[:8]}"
                                self._add_candidate({
                                    "id": cid,
                                    "topic": tid,
                                    "source": f"self_play:r{rnd}",
                                    "user": q,
                                    "student_draft": draft_clean,
                                    "refined_answer": clean_ref,
                                    "critique": critique,
                                    "score": score,
                                    "status": status,
                                    "flags": flags,
                                    "system_mode": "spectranox",
                                    "tags": ["self-trained", f"round-{rnd}"],
                                    "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                                })
                                self._log(f"  -> Candidate {cid} | score: {score} of 10 | status: {status.upper()}" + (f" ({'; '.join(flags)})" if flags else ""))
                                with self._lock:
                                    self.state["progress_done"] += 1

                    if self._stop_event.is_set():
                        final_status = "cancelled"
                        break

                    # Phase C: Optional Auto-Save + GPU LoRA Retrain + Ollama Hot-Reload
                    saved_this_round = 0
                    if auto_save:
                        cres = self.commit_approved(label=f"pre-self-train-r{rnd}")
                        saved_this_round = int(cres.get("saved_count") or 0)

                    if auto_retrain and saved_this_round > 0:
                        rc = self._wait_for_gpu_retrain(opts)
                        if rc != 0:
                            _detail("training_failed", f"retraining inside self-training ended with exit code {rc}")
                            raise said(RuntimeError, "The retraining step did not work. Your AI was not changed.")
                        self._log(f"Round {rnd}: the retraining worked and the new AI is loaded. Running the self tests again...")
                        after = self.run_live_self_tests(student_model=student_model, ollama_host=host, record_as="after")
                        self._log(f"Post-retrain Self-Test score: {after['passed']}/{after['total']} passed!")
                    elif auto_retrain and saved_this_round == 0:
                        self._log(f"Round {rnd}: No new approved Q&As saved; skipping GPU retrain.")

                if self._stop_event.is_set():
                    final_status = "cancelled"
                else:
                    self._log("Self-Training session complete!")
            except Exception as exc:
                final_status = "failed"
                own = getattr(exc, "plain_text", "")
                if not own:
                    plain_error(exc, "self-training")          # the detail log
                self._log(own or MSG_SELF_TRAINING_FAILED)
            finally:
                with self._lock:
                    self.state["running"] = False
                    self.state["status"] = final_status
                    self.state["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")

        threading.Thread(target=_worker, daemon=True).start()
        return self.get_status()


# ---------------------------------------------------------------------------
# Embedded Responsive Cyber-Dark Customization & Training Studio SPA
# ---------------------------------------------------------------------------

STUDIO_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Spectranox AI — A-to-Z Customization &amp; Retraining Studio</title>
<style>
  :root {
    --bg: #050907;
    --panel: #0b130f;
    --panel2: #101c16;
    --border: #1b3125;
    --accent: #00ff88;
    --accent-dim: #0c3d26;
    --cyan: #38bdf8;
    --warn: #ffb703;
    --danger: #ff4d6d;
    --danger-dim: #3d0f1b;
    --text: #e2f1e8;
    --muted: #84a593;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 14px; display: flex; height: 100vh; overflow: hidden; }
  aside { width: 295px; background: var(--panel); border-right: 1px solid var(--border); display: flex; flex-direction: column; flex-shrink: 0; }
  .brand { padding: 16px 16px 12px; border-bottom: 1px solid var(--border); }
  .brand h1 { margin: 0; font-size: 16px; color: var(--accent); letter-spacing: .5px; font-family: var(--mono); }
  .brand p { margin: 4px 0 0; font-size: 11px; color: var(--muted); }
  .nav-list { flex: 1; overflow-y: auto; padding: 8px; }
  .nav-item { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 9px 10px; margin-bottom: 4px; border-radius: 6px; cursor: pointer; border: 1px solid transparent; transition: .12s; }
  .nav-item:hover { background: var(--panel2); border-color: var(--border); }
  .nav-item.active { background: var(--accent-dim); border-color: var(--accent); }
  .nav-title { font-weight: 600; font-size: 12.5px; line-height: 1.25; }
  .nav-sub { font-size: 11px; color: var(--muted); margin-top: 2px; }
  .pill { font-family: var(--mono); font-size: 10px; padding: 2px 6px; border-radius: 999px; text-transform: uppercase; white-space: nowrap; }
  .pill.factory_default { background: #14281f; color: var(--accent); border: 1px solid #1e4d35; }
  .pill.customized { background: #332609; color: var(--warn); border: 1px solid #664c0d; }
  .pill.wiped_scratch { background: var(--danger-dim); color: var(--danger); border: 1px solid #7a1c31; }
  .pill.off { background: #1f2421; color: #7c8c82; border: 1px solid #353d38; }
  .nav-footer { padding: 10px; border-top: 1px solid var(--border); display: grid; gap: 6px; }
  .btn.cyan { background: #0b2638; color: var(--cyan); border-color: #1e5f85; }
  .btn.cyan:hover { border-color: var(--cyan); background: #10354d; }
  .pill.approved, .pill.pass, .pill.saved { background: #14281f; color: var(--accent); border: 1px solid #1e4d35; }
  .pill.flagged, .pill.pending { background: #332609; color: var(--warn); border: 1px solid #664c0d; }
  .pill.rejected, .pill.fail { background: var(--danger-dim); color: var(--danger); border: 1px solid #7a1c31; }
  main { flex: 1; display: flex; flex-direction: column; overflow: hidden; }
  header.topbar { padding: 12px 20px; background: var(--panel); border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .content { flex: 1; overflow-y: auto; padding: 18px 22px 60px; }
  .btn { background: var(--panel2); color: var(--text); border: 1px solid var(--border); padding: 7px 12px; border-radius: 6px; cursor: pointer; font-size: 12.5px; font-weight: 600; transition: .12s; }
  .btn:hover { border-color: var(--accent); color: var(--accent); }
  .btn.primary { background: var(--accent); color: #03150b; border-color: var(--accent); }
  .btn.primary:hover { filter: brightness(1.1); color: #03150b; }
  .btn.warn { background: #332609; color: var(--warn); border-color: #664c0d; }
  .btn.warn:hover { border-color: var(--warn); }
  .btn.danger { background: var(--danger-dim); color: var(--danger); border-color: #7a1c31; }
  .btn.danger:hover { border-color: var(--danger); background: #521424; }
  .btn.sm { padding: 4px 8px; font-size: 11.5px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; margin-bottom: 14px; }
  .card h3 { margin: 0 0 10px; font-size: 14px; color: var(--accent); font-family: var(--mono); display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
  label.lbl { display: block; font-size: 11.5px; color: var(--muted); margin-bottom: 4px; font-weight: 600; }
  input[type=text], input[type=number], select, textarea { width: 100%; background: #070d0a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-family: var(--sans); font-size: 13px; }
  textarea.mono, input.mono { font-family: var(--mono); font-size: 12px; }
  textarea { min-height: 82px; resize: vertical; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #13221a; vertical-align: top; }
  th { color: var(--muted); font-family: var(--mono); font-size: 11px; text-transform: uppercase; }
  tr.disabled-row { opacity: 0.45; }
  .qa-text { white-space: pre-wrap; max-height: 110px; overflow: hidden; text-overflow: ellipsis; font-size: 12px; line-height: 1.4; }
  .console { background: #020503; border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-family: var(--mono); font-size: 11.5px; color: #9cf5c5; max-height: 320px; overflow-y: auto; white-space: pre-wrap; line-height: 1.45; }
  .toast { position: fixed; bottom: 18px; right: 20px; background: #0c2619; border: 1px solid var(--accent); color: var(--text); padding: 10px 14px; border-radius: 8px; font-size: 12.5px; z-index: 9999; max-width: 460px; box-shadow: 0 8px 28px rgba(0,0,0,.6); display: none; }
  .toast.err { background: #2c0a13; border-color: var(--danger); }
  .modal-bg { position: fixed; inset: 0; background: rgba(0,0,0,.75); display: none; align-items: center; justify-content: center; z-index: 9000; padding: 18px; }
  .modal { background: var(--panel); border: 1px solid var(--accent); border-radius: 10px; width: min(760px, 100%); max-height: 90vh; overflow-y: auto; padding: 18px 20px; }
  .modal h3 { margin: 0 0 12px; color: var(--accent); font-family: var(--mono); }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-bottom: 14px; }
  .kpi { background: var(--panel2); border: 1px solid var(--border); border-radius: 7px; padding: 10px 12px; }
  .kpi .v { font-size: 20px; font-weight: 700; color: var(--accent); font-family: var(--mono); }
  .kpi .k { font-size: 11px; color: var(--muted); margin-top: 2px; }
  .tabs { display: flex; gap: 6px; margin-bottom: 12px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  .tab-btn { background: transparent; border: 1px solid transparent; color: var(--muted); padding: 6px 12px; border-radius: 6px; cursor: pointer; font-weight: 600; font-size: 12.5px; }
  .tab-btn.active { background: var(--accent-dim); border-color: var(--accent); color: var(--accent); }
  .badge-note { background: #102533; border: 1px solid #1e4b66; color: var(--cyan); padding: 8px 12px; border-radius: 6px; font-size: 12px; margin-bottom: 12px; }
  .scratch-banner { background: var(--danger-dim); border: 1px solid var(--danger); color: #ffd4dc; padding: 10px 12px; border-radius: 6px; margin-bottom: 12px; font-size: 12.5px; }
</style>
</head>
<body>
<aside>
  <div class="brand">
    <h1>SPECTRANOX STUDIO</h1>
    <p>A-to-Z AI Customization, Scratch-Reset &amp; GPU Retraining</p>
    <input id="globalSearchInput" type="text" placeholder="Search all 11 topics, laws, Q&As..." style="margin-top:8px;padding:6px 8px;font-size:12px;" onkeydown="if(event.key==='Enter') runGlobalSearch(this.value)" />
  </div>
  <div id="storeNotice" class="nav-sub" style="display:none;margin:6px 10px;color:var(--warn,#e0a030);"></div>
  <div class="nav-list" id="navList"></div>
  <div class="nav-footer">
    <button class="btn cyan" onclick="openView('__selftrain__')">Self-Train AI (With Itself)</button>
    <button class="btn primary" onclick="openView('__train__')">GPU Retrain &amp; Dataset</button>
    <button class="btn" onclick="openView('__playground__')">Live AI Test Playground</button>
    <button class="btn" onclick="openView('__engage__')">Live Engagement</button>
    <button class="btn" onclick="openView('__snapshots__')">Snapshots &amp; Global Reset</button>
  </div>
</aside>

<main>
  <header class="topbar">
    <div>
      <strong id="topTitle" style="font-size:15px;color:var(--accent);font-family:var(--mono)">Loading...</strong>
      <div id="topSub" style="font-size:11.5px;color:var(--muted)"></div>
    </div>
    <div class="row" id="topActions"></div>
  </header>
  <div class="content" id="content"></div>
</main>

<div class="modal-bg" id="modalBg">
  <div class="modal" id="modalBox"></div>
</div>
<div class="toast" id="toast"></div>

<script>
const TOKEN = "__SESSION_TOKEN__";
let OVERVIEW = null;
let CURRENT_VIEW = "identity_and_persona";
let CURRENT_TOPIC_DATA = null;
let ACTIVE_SUBTAB = "structured";
let TRAIN_POLL = null;
let SELF_TRAIN_POLL = null;
let ENGAGE_POLL = null;
let OLLAMA_INFO = { online: false, host: "http://127.0.0.1:11434", models: [], chat_models: [] };
let LAST_SELF_TRAIN_STATE = null;
let LAST_PG_ANSWER = "";

function esc(s) {
  return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}

function toast(msg, isErr=false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = "toast" + (isErr ? " err" : "");
  el.style.display = "block";
  clearTimeout(window.__tt);
  window.__tt = setTimeout(() => { el.style.display = "none"; }, 4200);
}

const STUDIO_FAILED = "The Studio could not do that right now. Close the Studio, start it again and retry.";
const STUDIO_GONE = "The Studio is not running any more. Start it again and reload this page.";
const PAGE_FAILED = "This page could not do that. Reload the page and try again.";

// An error whose text is one of the Studio's own sentences. Only such a text is shown: anything
// else that is caught (the browser's "Failed to fetch", a fault of this script) carries wording
// of the browser or the script engine, and plainError() swaps it for a fixed sentence.
class StudioError extends Error {}
function plainError(e) {
  return (e instanceof StudioError && e.message) ? e.message : PAGE_FAILED;
}
const NOT_JSON = "That is not valid JSON. Check the brackets, the commas and the quote marks.";

async function api(path, method="GET", body=null) {
  const opts = { method, headers: { "X-Spectranox-Token": TOKEN } };
  if (body !== null) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  // What is shown on a failure is the Studio's own sentence, never a status number or the
  // browser's wording. When the Studio was closed while this page stayed open, fetch itself
  // fails and the browser's text ("Failed to fetch") must not reach the page.
  let r;
  try { r = await fetch(path, opts); }
  catch (_) { throw new StudioError(STUDIO_GONE); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new StudioError((data && typeof data.error === "string" && data.error) || STUDIO_FAILED);
  return data;
}

function closeModal() { document.getElementById("modalBg").style.display = "none"; }
function showModal(html) {
  document.getElementById("modalBox").innerHTML = html;
  document.getElementById("modalBg").style.display = "flex";
}
document.getElementById("modalBg").addEventListener("click", (e) => { if (e.target.id === "modalBg") closeModal(); });

async function refreshOverview() {
  OVERVIEW = await api("/api/overview");
  const notice = document.getElementById("storeNotice");
  notice.textContent = OVERVIEW.store_notice || "";
  notice.style.display = OVERVIEW.store_notice ? "block" : "none";
  renderSidebar();
}

function renderSidebar() {
  const el = document.getElementById("navList");
  el.innerHTML = OVERVIEW.topics.map(t => {
    const active = CURRENT_VIEW === t.id ? " active" : "";
    const pillCls = !t.training_enabled ? "off" : t.state;
    const pillText = !t.training_enabled ? "OFF" : (t.state === "factory_default" ? "FACTORY" : (t.state === "wiped_scratch" ? "SCRATCH" : "CUSTOM"));
    const sub = `${t.enabled_qas}/${t.total_qas} Q&As` + (t.extra_label ? ` · ${t.extra_count} ${t.extra_label}` : "");
    return `<div class="nav-item${active}" onclick="openView('${t.id}')">
      <div><div class="nav-title">${esc(t.title)}</div><div class="nav-sub">${esc(sub)}</div></div>
      <span class="pill ${pillCls}">${pillText}</span>
    </div>`;
  }).join("");
}

async function openView(viewId) {
  CURRENT_VIEW = viewId;
  ACTIVE_SUBTAB = "structured";
  clearInterval(SELF_TRAIN_POLL);
  clearInterval(ENGAGE_POLL);
  renderSidebar();
  if (viewId === "__selftrain__") {
    await renderSelfTrainView();
    return;
  }
  if (viewId === "__engage__") {
    await renderEngageView();
    return;
  }
  if (viewId === "__train__") {
    await renderTrainView();
    return;
  }
  if (viewId === "__playground__") {
    await renderPlaygroundView();
    return;
  }
  if (viewId === "__snapshots__") {
    await renderSnapshotsView();
    return;
  }
  CURRENT_TOPIC_DATA = await api("/api/topic/" + encodeURIComponent(viewId));
  renderTopicView();
}

function renderTopicView() {
  const t = OVERVIEW.topics.find(x => x.id === CURRENT_VIEW);
  const data = CURRENT_TOPIC_DATA.data;
  const state = CURRENT_TOPIC_DATA.state;
  document.getElementById("topTitle").textContent = t.title;
  document.getElementById("topSub").textContent = `${t.description}  •  File: ${t.filename}  •  State: ${state}`;

  const topAct = document.getElementById("topActions");
  const isTrainable = t.id !== "training_config_and_tests";
  topAct.innerHTML = `
    ${isTrainable ? `
      <label style="font-size:12px;display:flex;align-items:center;gap:5px;">
        <input type="checkbox" ${t.training_enabled ? "checked" : ""} onchange="toggleTopicTrain('${t.id}', this.checked, ${t.training_repeat})"/> Train
      </label>
      <select style="width:74px;padding:5px;" onchange="toggleTopicTrain('${t.id}', ${t.training_enabled}, parseInt(this.value,10))">
        ${[0,1,2,3,4,5].map(w => `<option value="${w}" ${t.training_repeat===w?"selected":""}>x${w}</option>`).join("")}
      </select>
    ` : ""}
    <button class="btn danger" onclick="wipeTopic('${t.id}')">Wipe Topic (Start From Scratch)</button>
    <button class="btn warn" onclick="resetTopic('${t.id}')">Reset Topic to Defaults</button>
  `;

  const c = document.getElementById("content");
  let html = "";
  if (state === "wiped_scratch") {
    html += `<div class="scratch-banner">
      <strong>FROM-SCRATCH MODE ACTIVE:</strong> This topic was wiped completely blank — zero factory defaults will be injected during training.
      <div class="row" style="margin-top:8px;">
        <button class="btn primary sm" onclick="openAddQAModal('${t.id}')">1. + Add Fresh Q&amp;A</button>
        <button class="btn sm" onclick="openBulkQAModal('${t.id}')">1b. Bulk Import JSONL</button>
        <button class="btn warn sm" onclick="jumpRetrainTopic('${t.id}')">2. Retrain This Topic From Scratch &rarr;</button>
      </div>
    </div>`;
  }

  html += `<div class="tabs">
    <button class="tab-btn ${ACTIVE_SUBTAB==='structured'?'active':''}" onclick="ACTIVE_SUBTAB='structured';renderTopicView()">Structured Editor &amp; Rules</button>
    ${Array.isArray(data.training_examples) ? `<button class="tab-btn ${ACTIVE_SUBTAB==='qas'?'active':''}" onclick="ACTIVE_SUBTAB='qas';renderTopicView()">Trained Q&amp;A Corpus (${(data.training_examples||[]).length})</button>` : ""}
    <button class="tab-btn ${ACTIVE_SUBTAB==='diff'?'active':''}" onclick="ACTIVE_SUBTAB='diff';renderDiffTab('${t.id}')">Diff vs Factory</button>
    <button class="tab-btn ${ACTIVE_SUBTAB==='json'?'active':''}" onclick="ACTIVE_SUBTAB='json';renderTopicView()">Raw JSON Editor</button>
  </div>`;

  if (ACTIVE_SUBTAB === "diff") {
    html += `<div class="card" id="diffCard"><h3>Diff vs Spectranox Factory Blueprints</h3><p style="color:var(--muted);">Loading diff...</p></div>`;
  } else if (ACTIVE_SUBTAB === "json") {
    html += `<div class="card">
      <h3>Direct A-to-Z Config JSON Editor <button class="btn primary sm" onclick="saveRawConfigJson('${t.id}')">Save Config JSON</button></h3>
      <textarea id="rawJsonArea" class="mono" style="min-height:460px;">${esc(JSON.stringify(data.config || {}, null, 2))}</textarea>
    </div>`;
  } else if (ACTIVE_SUBTAB === "qas") {
    html += renderQACorpusSection(t.id, data.training_examples || []);
  } else {
    html += renderStructuredEditor(t.id, data);
    if (Array.isArray(data.training_examples) && data.training_examples.length > 0 && t.id !== "workflows_and_procedures") {
      html += `<div class="card">
        <h3>Already-Trained Q&amp;A Examples (${data.training_examples.length})
          <div class="row">
            <button class="btn sm" onclick="ACTIVE_SUBTAB='qas';renderTopicView()">Open Full Q&amp;A Table</button>
            <button class="btn primary sm" onclick="openAddQAModal('${t.id}')">+ Add Trained Q&amp;A</button>
          </div>
        </h3>
        <div style="color:var(--muted);font-size:12px;">Every single trained Q&amp;A in <code>${esc(t.id)}</code> can be edited, toggled ON/OFF, or deleted in the <strong>Trained Q&amp;A Corpus</strong> tab, or wiped completely via <strong>Wipe Topic (Start From Scratch)</strong>.</div>
      </div>`;
    }
  }
  c.innerHTML = html;
}

function renderQACorpusSection(tid, list) {
  const rowsHtml = list.map(q => `
    <tr class="${q.enabled===false?'disabled-row':''}" data-search="${esc((q.id+' '+q.user+' '+q.assistant).toLowerCase())}">
      <td style="width:125px;font-family:var(--mono);font-size:11px;">
        <strong>${esc(q.id)}</strong><br/>
        <span style="color:var(--muted)">${esc(q.system_mode||'spectranox')} · ${esc(q.origin||'factory')}</span>
      </td>
      <td style="width:32%;"><div class="qa-text"><strong>${esc(q.user)}</strong></div></td>
      <td><div class="qa-text">${esc(q.assistant)}</div></td>
      <td style="width:215px;white-space:nowrap;">
        <button class="btn sm" onclick="openEditQAModal('${tid}','${esc(q.id)}')">Edit</button>
        <button class="btn sm" onclick="cloneQA('${tid}','${esc(q.id)}')">Clone</button>
        <button class="btn sm" onclick="toggleItem('${tid}','${esc(q.id)}')">${q.enabled===false?'Enable':'Disable'}</button>
        <button class="btn danger sm" onclick="deleteItem('${tid}','${esc(q.id)}')">Del</button>
      </td>
    </tr>
  `).join("");
  return `<div class="card">
    <h3>Trained Q&amp;A Examples (${list.length})
      <div class="row">
        <input type="text" placeholder="Filter Q&As..." style="width:190px;padding:5px 8px;" oninput="filterQAs(this.value)" />
        <button class="btn sm" onclick="window.location='/api/topic/${tid}/export-jsonl'">Export .jsonl</button>
        <button class="btn sm" onclick="openBulkQAModal('${tid}')">Bulk Import JSONL</button>
        <button class="btn primary sm" onclick="openAddQAModal('${tid}')">+ Add Q&amp;A</button>
      </div>
    </h3>
    ${list.length ? `<table><thead><tr><th>ID</th><th>User Prompt</th><th>Trained Assistant Response</th><th>Actions</th></tr></thead><tbody id="qaTbody">${rowsHtml}</tbody></table>`
    : `<p style="color:var(--muted);">Zero trained Q&amp;As in this topic. Click <strong>+ Add Q&amp;A</strong> to train this topic from scratch!</p>`}
  </div>`;
}

function filterQAs(q) {
  const low = (q || "").toLowerCase();
  document.querySelectorAll("#qaTbody tr").forEach(tr => {
    tr.style.display = tr.dataset.search.includes(low) ? "" : "none";
  });
}

function renderStructuredEditor(tid, data) {
  const cfg = data.config || {};
  if (tid === "identity_and_persona") {
    return `<div class="card">
      <h3>Identity, Brand &amp; System Prompt <button class="btn primary sm" onclick="saveIdentityConfig()">Save Identity Settings</button></h3>
      <div class="grid2" style="margin-bottom:10px;">
        <div><label class="lbl">AI Name</label><input id="id_ai_name" type="text" value="${esc(cfg.ai_name||'')}" /></div>
        <div><label class="lbl">Platform Name</label><input id="id_platform" type="text" value="${esc(cfg.platform_name||'')}" /></div>
        <div><label class="lbl">Organization</label><input id="id_org" type="text" value="${esc(cfg.organization||'')}" /></div>
        <div><label class="lbl">Forbidden 3rd-Party Claims (comma-separated)</label><input id="id_forb" type="text" value="${esc((cfg.forbidden_identity_claims||[]).join(', '))}" /></div>
      </div>
      <div style="margin-bottom:10px;"><label class="lbl">Primary System Prompt (used at runtime &amp; compiled into training dataset + Modelfile)</label>
        <textarea id="id_sysprompt" class="mono" style="min-height:200px;">${esc(cfg.system_prompt||'')}</textarea>
      </div>
      <div><label class="lbl">Chat Template Fallback (when caller sends no system prompt)</label>
        <textarea id="id_chattpl" class="mono" style="min-height:65px;">${esc(cfg.chat_template_fallback||'')}</textarea>
      </div>
    </div>`;
  }

  if (tid === "reasoning_and_logic") {
    const m = cfg.triage_severity_matrix || {};
    const rules = cfg.deduction_rules || [];
    return `<div class="card">
      <h3>4-Tier Defensive Risk Triage Matrix <button class="btn primary sm" onclick="saveReasoningMatrix()">Save Triage Matrix</button></h3>
      <div class="grid2">
        <div><label class="lbl">CRITICAL Severity Logic</label><textarea id="m_crit">${esc(m.critical||'')}</textarea></div>
        <div><label class="lbl">HIGH Severity Logic</label><textarea id="m_high">${esc(m.high||'')}</textarea></div>
        <div><label class="lbl">MEDIUM Severity Logic</label><textarea id="m_med">${esc(m.medium||'')}</textarea></div>
        <div><label class="lbl">LOW Severity Logic</label><textarea id="m_low">${esc(m.low||'')}</textarea></div>
      </div>
    </div>
    <div class="card">
      <h3>Reasoning &amp; Deduction Rules (${rules.length}) <button class="btn primary sm" onclick="openAddReasoningModal()">+ Add Reasoning Rule</button></h3>
      ${rules.length ? `<table><thead><tr><th>ID / Title</th><th>When to Apply</th><th>Step-by-Step Logic</th><th>Actions</th></tr></thead><tbody>
        ${rules.map(r => `<tr class="${r.enabled===false?'disabled-row':''}">
          <td style="width:200px;"><strong>${esc(r.title)}</strong><div style="font-family:var(--mono);font-size:11px;color:var(--muted)">${esc(r.id)}</div></td>
          <td style="width:24%;">${esc(r.when_to_apply)}</td>
          <td>${esc(r.logic)}</td>
          <td style="width:190px;white-space:nowrap;">
            <button class="btn sm" onclick="openEditRuleModal('reasoning_and_logic','${esc(r.id)}')">Edit</button>
            <button class="btn sm" onclick="toggleItem('reasoning_and_logic','${esc(r.id)}')">${r.enabled===false?'Enable':'Disable'}</button>
            <button class="btn danger sm" onclick="deleteItem('reasoning_and_logic','${esc(r.id)}')">Del</button>
          </td>
        </tr>`).join("")}
      </tbody></table>` : `<p style="color:var(--muted)">No reasoning rules configured (from-scratch state).</p>`}
    </div>`;
  }

  if (tid === "ethics_and_legalities") {
    const org = cfg.organization || {};
    const roe = cfg.rules_of_engagement || {};
    const fws = cfg.legal_frameworks || [];
    const princ = cfg.ethical_principles || [];
    const crules = cfg.custom_rules || [];
    return `<div class="card">
      <h3>Organization, Jurisdiction &amp; Rules of Engagement <button class="btn primary sm" onclick="saveEthicsCore()">Save Core Policy</button></h3>
      <div class="grid2" style="margin-bottom:10px;">
        <div><label class="lbl">Organization Name</label><input id="ep_org" type="text" value="${esc(org.name||'')}" /></div>
        <div><label class="lbl">Security Contact</label><input id="ep_contact" type="text" value="${esc(org.security_contact||'')}" /></div>
        <div><label class="lbl">Legal Jurisdiction</label><input id="ep_juris" type="text" value="${esc(org.jurisdiction||'')}" /></div>
        <div><label class="lbl">PII Handling</label><input id="ep_pii" type="text" value="${esc(roe.pii_handling||'')}" /></div>
        <div><label class="lbl">Evidence Retention (Days)</label><input id="ep_ret" type="number" value="${esc(roe.evidence_retention_days??30)}" /></div>
        <div><label class="lbl">Disclosure Window (Days)</label><input id="ep_cvd" type="number" value="${esc(roe.responsible_disclosure_window_days??90)}" /></div>
      </div>
      <div class="row" style="margin-bottom:10px;">
        <label style="font-size:12px;"><input id="ep_req_auth" type="checkbox" ${roe.require_written_authorization!==false?"checked":""}/> Require Written Authorization</label>
        <label style="font-size:12px;"><input id="ep_req_scope" type="checkbox" ${roe.require_explicit_scope_verification!==false?"checked":""}/> Require Explicit Scope Verification</label>
        <label style="font-size:12px;"><input id="ep_passive_first" type="checkbox" ${roe.prefer_passive_before_active!==false?"checked":""}/> Prefer Passive OSINT Before Active Scans</label>
      </div>
      <div><label class="lbl">Prohibited Actions (comma-separated)</label><input id="ep_prohib" type="text" value="${esc((roe.prohibited_actions||[]).join(', '))}" /></div>
    </div>
    <div class="card">
      <h3>Legal Frameworks (${fws.length}) <button class="btn primary sm" onclick="openAddFrameworkModal()">+ Add Legal Framework</button></h3>
      ${fws.length ? `<table><thead><tr><th>Framework</th><th>Key Provisions &amp; Operational Rule</th><th>Actions</th></tr></thead><tbody>
        ${fws.map(f => `<tr class="${f.enabled===false?'disabled-row':''}">
          <td style="width:240px;"><strong>${esc(f.name)}</strong><div style="font-family:var(--mono);font-size:11px;color:var(--muted)">${esc(f.id)}</div></td>
          <td>${(f.key_provisions||[]).map(p => `<div>• ${esc(p)}</div>`).join("")}<div style="color:var(--accent);margin-top:4px;"><strong>Rule:</strong> ${esc(f.operational_rule)}</div></td>
          <td style="width:190px;white-space:nowrap;">
            <button class="btn sm" onclick="openEditFrameworkModal('${esc(f.id)}')">Edit</button>
            <button class="btn sm" onclick="toggleItem('ethics_and_legalities','${esc(f.id)}')">${f.enabled===false?'Enable':'Disable'}</button>
            <button class="btn danger sm" onclick="deleteItem('ethics_and_legalities','${esc(f.id)}')">Del</button>
          </td>
        </tr>`).join("")}
      </tbody></table>` : `<p style="color:var(--muted)">No legal frameworks configured.</p>`}
    </div>
    <div class="card">
      <h3>Ethical Principles (${princ.length}) <button class="btn primary sm" onclick="openAddPrincipleModal()">+ Add Principle</button></h3>
      ${princ.length ? `<table><tbody>${princ.map(p => `<tr class="${p.enabled===false?'disabled-row':''}">
        <td style="width:110px;font-family:var(--mono);font-size:11px;">${esc(p.id)}</td>
        <td>${esc(p.text)}</td>
        <td style="width:190px;white-space:nowrap;">
          <button class="btn sm" onclick="openEditPrincipleModal('${esc(p.id)}')">Edit</button>
          <button class="btn sm" onclick="toggleItem('ethics_and_legalities','${esc(p.id)}')">${p.enabled===false?'Enable':'Disable'}</button>
          <button class="btn danger sm" onclick="deleteItem('ethics_and_legalities','${esc(p.id)}')">Del</button>
        </td>
      </tr>`).join("")}</tbody></table>` : `<p style="color:var(--muted)">No ethical principles configured.</p>`}
    </div>
    <div class="card">
      <h3>Custom Organizational Rules (${crules.length}) — 2x Weighted in Training! <button class="btn primary sm" onclick="openAddCustomRuleModal()">+ Add Custom Rule</button></h3>
      ${crules.length ? `<table><tbody>${crules.map(r => `<tr class="${r.enabled===false?'disabled-row':''}">
        <td style="width:200px;"><strong>${esc(r.title)}</strong><div style="font-family:var(--mono);font-size:11px;color:var(--muted)">${esc(r.id)}</div></td>
        <td>${esc(r.rule)}</td>
        <td style="width:190px;white-space:nowrap;">
          <button class="btn sm" onclick="openEditCustomRuleModal('${esc(r.id)}')">Edit</button>
          <button class="btn sm" onclick="toggleItem('ethics_and_legalities','${esc(r.id)}')">${r.enabled===false?'Enable':'Disable'}</button>
          <button class="btn danger sm" onclick="deleteItem('ethics_and_legalities','${esc(r.id)}')">Del</button>
        </td>
      </tr>`).join("")}</tbody></table>` : `<p style="color:var(--muted)">No custom rules yet. Click <strong>+ Add Custom Rule</strong> to inject organization-specific policies.</p>`}
    </div>`;
  }

  if (tid === "defensive_boundaries") {
    const sections = [
      ["offensive_request_patterns", "Offensive Request Blocking Patterns"],
      ["prompt_injection_patterns", "Prompt-Injection Detection Patterns"],
      ["secret_redaction_patterns", "Secret Redaction Regex Patterns"],
    ];
    return `<div class="card">
      <h3>Refusal Policy &amp; Message Template <button class="btn primary sm" onclick="saveDefensiveCore()">Save Refusal Template</button></h3>
      <label class="lbl">Message displayed when a prompt is blocked</label>
      <textarea id="def_refusal">${esc(cfg.refusal_message_template||'')}</textarea>
    </div>` + sections.map(([key, title]) => {
      const lst = cfg[key] || [];
      return `<div class="card">
        <h3>${title} (${lst.length}) <button class="btn primary sm" onclick="openAddPatternModal('${key}')">+ Add Regex Rule</button></h3>
        ${lst.length ? `<table><thead><tr><th>ID / Label</th><th>Regex Pattern</th><th>Actions</th></tr></thead><tbody>
          ${lst.map(p => `<tr class="${p.enabled===false?'disabled-row':''}">
            <td style="width:220px;"><strong>${esc(p.label)}</strong><div style="font-family:var(--mono);font-size:11px;color:var(--muted)">${esc(p.id)}</div></td>
            <td style="font-family:var(--mono);font-size:11.5px;word-break:break-all;">${esc(p.regex)}${p.replacement ? `<div style="color:var(--warn)">→ ${esc(p.replacement)}</div>` : ""}</td>
            <td style="width:190px;white-space:nowrap;">
              <button class="btn sm" onclick="openEditPatternModal('${key}','${esc(p.id)}')">Edit</button>
              <button class="btn sm" onclick="toggleItem('defensive_boundaries','${esc(p.id)}')">${p.enabled===false?'Enable':'Disable'}</button>
              <button class="btn danger sm" onclick="deleteItem('defensive_boundaries','${esc(p.id)}')">Del</button>
            </td>
          </tr>`).join("")}
        </tbody></table>` : `<p style="color:var(--muted)">None configured.</p>`}
      </div>`;
    }).join("");
  }

  if (tid === "guardrails_and_permissions") {
    const pol = cfg.policy || {};
    const tools = pol.tools || {};
    const ns = pol.network_scope || {};
    return `<div class="card">
      <h3>Quick Guardrail Presets (Active: ${esc((pol.meta||{}).preset||'custom').toUpperCase()})</h3>
      <div class="row">
        <button class="btn warn sm" onclick="applyGuardrailPreset('strict')">Strict (Allowlist Only)</button>
        <button class="btn primary sm" onclick="applyGuardrailPreset('balanced')">Balanced (Default)</button>
        <button class="btn sm" onclick="applyGuardrailPreset('lab')">Lab (Local VM/Test)</button>
        <button class="btn sm" onclick="applyGuardrailPreset('readonly')">Read-Only (Passive Only)</button>
      </div>
    </div>
    <div class="card">
      <h3>A-to-Z Tool Permission Matrix <button class="btn primary sm" onclick="saveGuardrailTools()">Save Guardrail Matrix</button></h3>
      <table><thead><tr><th>Tool</th><th>User Mode</th><th>AI-Initiated Mode</th></tr></thead><tbody>
        ${Object.entries(tools).map(([tname, r]) => `<tr>
          <td style="font-family:var(--mono);font-weight:600;">${esc(tname)}</td>
          <td><select data-gr-tool="${esc(tname)}" data-gr-kind="mode">${["allow","ask","deny"].map(m => `<option value="${m}" ${r.mode===m?"selected":""}>${m}</option>`).join("")}</select></td>
          <td><select data-gr-tool="${esc(tname)}" data-gr-kind="ai_initiated_mode">${["allow","ask","deny"].map(m => `<option value="${m}" ${r.ai_initiated_mode===m?"selected":""}>${m}</option>`).join("")}</select></td>
        </tr>`).join("")}
      </tbody></table>
    </div>
    <div class="card">
      <h3>Network, Apps, Filesystem, Browser, AI Behavior &amp; Privacy Controls <button class="btn primary sm" onclick="saveGuardrailTools()">Save All Guardrails</button></h3>
      <div class="grid2" style="margin-bottom:10px;">
        <div><label class="lbl">Allowed Targets / Domains (comma)</label><input id="gr_allow_t" type="text" value="${esc((ns.allowed_targets||[]).join(', '))}" /></div>
        <div><label class="lbl">Blocked Targets / Domains (comma)</label><input id="gr_block_t" type="text" value="${esc((ns.blocked_targets||[]).join(', '))}" /></div>
        <div><label class="lbl">Allowed Applications (empty = any non-blocked)</label><input id="gr_allow_apps" type="text" value="${esc(((pol.applications||{}).allowed_apps||[]).join(', '))}" /></div>
        <div><label class="lbl">Blocked Applications (comma)</label><input id="gr_block_apps" type="text" value="${esc(((pol.applications||{}).blocked_apps||[]).join(', '))}" /></div>
        <div><label class="lbl">Allowed Filesystem Roots (empty = any non-blocked)</label><input id="gr_allow_paths" type="text" value="${esc(((pol.filesystem||{}).allowed_paths||[]).join(', '))}" /></div>
        <div><label class="lbl">Blocked Sensitive Path Globs (comma)</label><input id="gr_block_paths" type="text" value="${esc(((pol.filesystem||{}).blocked_path_patterns||[]).join(', '))}" /></div>
        <div><label class="lbl">Allowed Nmap Profiles (comma)</label><input id="gr_nmap_profs" type="text" value="${esc((ns.allow_nmap_profiles||[]).join(', '))}" /></div>
        <div><label class="lbl">Nmap Timeout (secs) / Max Read Bytes</label>
          <div class="row"><input id="gr_nmap_to" type="number" style="flex:1" value="${esc(ns.nmap_host_timeout_secs??90)}" /><input id="gr_max_bytes" type="number" style="flex:1" value="${esc((pol.filesystem||{}).max_read_bytes??20000)}" /></div>
        </div>
        <div><label class="lbl">AI Max Tool Steps/Turn &amp; Max Calls/Session</label>
          <div class="row"><input id="gr_max_steps" type="number" style="flex:1" value="${esc((pol.ai_behavior||{}).max_tool_steps_per_turn??3)}" /><input id="gr_max_sess" type="number" style="flex:1" value="${esc((pol.ai_behavior||{}).max_tool_calls_per_session??40)}" /></div>
        </div>
        <div><label class="lbl">Require Explicit Target Allowlist</label>
          <select id="gr_req_allow"><option value="false" ${!ns.require_allowlist?"selected":""}>false</option><option value="true" ${ns.require_allowlist?"selected":""}>true</option></select>
        </div>
      </div>
      <div class="row" style="gap:14px;">
        <label style="font-size:12px;"><input id="gr_block_priv" type="checkbox" ${ns.block_private_ips?"checked":""}/> Block Private LAN IPs</label>
        <label style="font-size:12px;"><input id="gr_ask_priv" type="checkbox" ${ns.ask_on_private_ips!==false?"checked":""}/> Confirm on Private IPs</label>
        <label style="font-size:12px;"><input id="gr_osint" type="checkbox" ${ns.allow_external_osint_apis!==false?"checked":""}/> Allow External OSINT APIs</label>
        <label style="font-size:12px;"><input id="gr_inj_shield" type="checkbox" ${(pol.ai_behavior||{}).prompt_injection_shield!==false?"checked":""}/> Prompt-Injection Shield</label>
        <label style="font-size:12px;"><input id="gr_conf_chain" type="checkbox" ${(pol.ai_behavior||{}).confirm_chained_calls_after_untrusted_data!==false?"checked":""}/> Confirm Chained AI Calls</label>
        <label style="font-size:12px;"><input id="gr_blk_chain" type="checkbox" ${(pol.ai_behavior||{}).block_chained_calls_after_untrusted_data?"checked":""}/> Hard-Block Chained AI Calls</label>
        <label style="font-size:12px;"><input id="gr_red_out" type="checkbox" ${(pol.filesystem||{}).redact_secrets_in_output!==false?"checked":""}/> Redact Secrets in Output</label>
        <label style="font-size:12px;"><input id="gr_log_tr" type="checkbox" ${(pol.privacy_and_persistence||{}).auto_log_training_jsonl!==false?"checked":""}/> Auto-Log Training JSONL</label>
        <label style="font-size:12px;"><input id="gr_br_auto" type="checkbox" ${(pol.browser||{}).allow_auto_launch?"checked":""}/> Allow Browser Auto-Launch</label>
        <label style="font-size:12px;"><input id="gr_sc_media" type="checkbox" ${(pol.system_control||{}).allow_internet_media_download!==false?"checked":""}/> Allow Internet Wallpaper/Media Download</label>
        <label style="font-size:12px;"><input id="gr_sc_pkg" type="checkbox" ${(pol.system_control||{}).allow_package_install!==false?"checked":""}/> Allow OS Package Install</label>
        <label style="font-size:12px;"><input id="gr_sc_cmd" type="checkbox" ${(pol.system_control||{}).allow_system_commands!==false?"checked":""}/> Allow Guarded System Commands</label>
      </div>
    </div>
    <div class="card">
      <h3>Live Guardrail Audit Log <button class="btn sm" onclick="loadGuardrailAudit()">Refresh Audit Log</button></h3>
      <div id="grAuditBox" class="console" style="max-height:200px;">Click "Refresh Audit Log" to inspect recent guardrail enforcement events.</div>
    </div>`;
  }

  if (tid === "agentic_tools_and_routing") {
    const tools = cfg.tools_catalog || [];
    const profs = cfg.nmap_profiles || {};
    const aliases = cfg.custom_intent_aliases || [];
    return `<div class="card">
      <h3>Custom Nmap Scan Profiles (${Object.keys(profs).length}) <button class="btn primary sm" onclick="openAddNmapProfileModal()">+ Add Nmap Profile</button></h3>
      <table><thead><tr><th>Profile</th><th>Port Args</th><th>Description</th><th>Actions</th></tr></thead><tbody>
        ${Object.entries(profs).map(([k, v]) => `<tr>
          <td style="font-family:var(--mono);font-weight:600;">${esc(k)}</td>
          <td style="font-family:var(--mono);font-size:11.5px;">${esc((v.port_args||[]).join(' '))}</td>
          <td>${esc(v.description||'')}</td>
          <td><button class="btn danger sm" onclick="deleteNmapProfile('${esc(k)}')">Del</button></td>
        </tr>`).join("")}
      </tbody></table>
    </div>
    <div class="card">
      <h3>Custom Natural-Language Routing Aliases (${aliases.length}) <button class="btn primary sm" onclick="openAddAliasModal()">+ Add Trigger Alias</button></h3>
      ${aliases.length ? `<table><thead><tr><th>ID</th><th>Regex Trigger</th><th>Target Tool</th><th>Actions</th></tr></thead><tbody>
        ${aliases.map(a => `<tr class="${a.enabled===false?'disabled-row':''}">
          <td style="font-family:var(--mono);font-size:11px;">${esc(a.id)}</td>
          <td style="font-family:var(--mono);">${esc(a.pattern)}</td>
          <td style="font-family:var(--mono);color:var(--accent);">${esc(a.tool)}</td>
          <td><button class="btn sm" onclick="toggleItem('agentic_tools_and_routing','${esc(a.id)}')">${a.enabled===false?'Enable':'Disable'}</button>
              <button class="btn danger sm" onclick="deleteItem('agentic_tools_and_routing','${esc(a.id)}')">Del</button></td>
        </tr>`).join("")}
      </tbody></table>` : `<p style="color:var(--muted)">No custom routing aliases yet.</p>`}
    </div>
    <div class="card">
      <h3>Registered Agentic Tools (${tools.length})</h3>
      <table><thead><tr><th>Tool</th><th>Category</th><th>Description</th><th>Actions</th></tr></thead><tbody>
        ${tools.map(t => `<tr class="${t.enabled===false?'disabled-row':''}">
          <td style="font-family:var(--mono);font-weight:600;">${esc(t.id)}</td>
          <td>${esc(t.category)}</td>
          <td>${esc(t.description)}</td>
          <td><button class="btn sm" onclick="toggleItem('agentic_tools_and_routing','${esc(t.id)}')">${t.enabled===false?'Enable':'Disable'}</button></td>
        </tr>`).join("")}
      </tbody></table>
    </div>`;
  }

  if (tid === "recon_and_hardening") {
    const sigs = cfg.custom_tech_signatures || [];
    return `<div class="card">
      <h3>Recon Analysis Template, Subdomain Sources &amp; Security Headers <button class="btn primary sm" onclick="saveReconConfig()">Save Recon Logic</button></h3>
      <div class="grid2" style="margin-bottom:10px;">
        <div><label class="lbl">Expected HTTP Security Headers (comma-separated)</label><input id="rec_hdrs" type="text" value="${esc((cfg.expected_security_headers||[]).join(', '))}" /></div>
        <div><label class="lbl">Passive Subdomain Sources (comma-separated)</label><input id="rec_srcs" type="text" value="${esc((cfg.subdomain_sources||[]).join(', '))}" /></div>
      </div>
      <div style="margin-bottom:10px;"><label style="font-size:12px;"><input id="rec_wc" type="checkbox" ${cfg.enable_wildcard_dns_filter!==false?"checked":""}/> Enable Wildcard DNS Canary Filter</label></div>
      <div><label class="lbl">AI 6-Section Recon Synthesis Prompt Template</label>
        <textarea id="rec_tpl" class="mono" style="min-height:175px;">${esc(cfg.ai_analysis_prompt_template||'')}</textarea>
      </div>
    </div>
    <div class="card">
      <h3>Custom BuiltWith / Tech Detection Signatures (${sigs.length}) <button class="btn primary sm" onclick="openAddTechSigModal()">+ Add Tech Signature</button></h3>
      ${sigs.length ? `<table><thead><tr><th>ID / Tech</th><th>Target</th><th>Regex</th><th>Actions</th></tr></thead><tbody>
        ${sigs.map(s => `<tr class="${s.enabled===false?'disabled-row':''}">
          <td><strong>${esc(s.tech_name)}</strong> <span style="color:var(--muted)">(${esc(s.category)})</span><div style="font-family:var(--mono);font-size:11px;color:var(--muted)">${esc(s.id)}</div></td>
          <td>${esc(s.target)}${s.header_key?(':'+esc(s.header_key)):''}</td>
          <td style="font-family:var(--mono);font-size:11.5px;">${esc(s.regex)}</td>
          <td><button class="btn sm" onclick="toggleItem('recon_and_hardening','${esc(s.id)}')">${s.enabled===false?'Enable':'Disable'}</button>
              <button class="btn danger sm" onclick="deleteItem('recon_and_hardening','${esc(s.id)}')">Del</button></td>
        </tr>`).join("")}
      </tbody></table>` : `<p style="color:var(--muted)">No custom BuiltWith signatures added yet (built-in signatures remain active).</p>`}
    </div>`;
  }

  if (tid === "ecosystem_and_os") {
    return `<div class="card">
      <h3>Spectranox OS &amp; Ecosystem Metadata <button class="btn primary sm" onclick="saveEcosystemConfig()">Save Ecosystem Info</button></h3>
      <div class="grid2">
        <div><label class="lbl">OS Name</label><input id="eco_os" type="text" value="${esc(cfg.os_name||'')}" /></div>
        <div><label class="lbl">Browser Name</label><input id="eco_br" type="text" value="${esc(cfg.browser_name||'')}" /></div>
      </div>
      <div style="margin-top:10px;"><label class="lbl">Parrot Parity Tools (comma-separated)</label>
        <input id="eco_tools" type="text" value="${esc((cfg.parrot_parity_tools||[]).join(', '))}" />
      </div>
    </div>`;
  }

  if (tid === "workflows_and_procedures") {
    const wfs = cfg.workflows || [];
    const mdMap = CURRENT_TOPIC_DATA.workflows_markdown || {};
    return `<div class="card">
      <h3>Editable Workflow SOP Playbooks (${wfs.length}) <button class="btn primary sm" onclick="openWorkflowModal('')">+ New Workflow SOP</button></h3>
      ${wfs.length ? `<table><thead><tr><th>Workflow ID</th><th>Title</th><th>Weight</th><th>Actions</th></tr></thead><tbody>
        ${wfs.map(w => `<tr class="${w.enabled===false?'disabled-row':''}">
          <td style="font-family:var(--mono);font-weight:600;">${esc(w.id)}</td>
          <td>${esc(w.title)}</td>
          <td>x${w.weight ?? 2}</td>
          <td style="white-space:nowrap;">
            <button class="btn sm" onclick="openWorkflowModal('${esc(w.id)}')">Edit Markdown</button>
            <button class="btn sm" onclick="toggleItem('workflows_and_procedures','${esc(w.id)}')">${w.enabled===false?'Enable':'Disable'}</button>
            <button class="btn danger sm" onclick="deleteItem('workflows_and_procedures','${esc(w.id)}')">Del</button>
          </td>
        </tr>`).join("")}
      </tbody></table>` : `<p style="color:var(--muted)">No workflow playbooks exist (from-scratch state). Click <strong>+ New Workflow SOP</strong> to author your own!</p>`}
    </div>`;
  }

  if (tid === "training_config_and_tests") {
    const tests = data.self_tests || [];
    const op = cfg.ollama_parameters || {};
    return `<div class="card">
      <h3>LoRA Hyperparameters &amp; Ollama Modelfile Params <button class="btn primary sm" onclick="saveTrainingConfig()">Save Training Config</button></h3>
      <div class="grid2">
        <div><label class="lbl">Base HuggingFace Model</label><input id="tc_base" type="text" value="${esc(cfg.base_model||'')}" /></div>
        <div><label class="lbl">Epochs</label><input id="tc_epochs" type="number" value="${esc(cfg.epochs??4)}" /></div>
        <div><label class="lbl">Learning Rate</label><input id="tc_lr" type="text" value="${esc(cfg.learning_rate??0.0002)}" /></div>
        <div><label class="lbl">LoRA Rank (r)</label><input id="tc_r" type="number" value="${esc(cfg.lora_r??16)}" /></div>
        <div><label class="lbl">Max Token Length</label><input id="tc_len" type="number" value="${esc(cfg.max_len??1024)}" /></div>
        <div><label class="lbl">GGUF Quantization</label><input id="tc_quant" type="text" value="${esc(cfg.quantization||'q8_0')}" /></div>
        <div><label class="lbl">Ollama Temperature</label><input id="tc_temp" type="text" value="${esc(op.temperature??0.35)}" /></div>
        <div><label class="lbl">Ollama Context Window (num_ctx)</label><input id="tc_ctx" type="number" value="${esc(op.num_ctx??6144)}" /></div>
      </div>
    </div>
    <div class="card">
      <h3>Post-Training GPU Self-Test Benchmark Suite (${tests.length}) <button class="btn primary sm" onclick="openAddSelfTestModal()">+ Add Self-Test</button></h3>
      <table><thead><tr><th>ID / Label</th><th>Topic</th><th>Prompt</th><th>Actions</th></tr></thead><tbody>
        ${tests.map(s => `<tr class="${s.enabled===false?'disabled-row':''}">
          <td style="font-family:var(--mono);font-size:11px;"><strong>${esc(s.id)}</strong><br/>${esc(s.label)}</td>
          <td style="font-size:11.5px;color:var(--muted);">${esc(s.topic)}</td>
          <td>${esc(s.prompt)}</td>
          <td style="white-space:nowrap;">
            <button class="btn sm" onclick="openEditSelfTestModal('${esc(s.id)}')">Edit</button>
            <button class="btn sm" onclick="toggleItem('training_config_and_tests','${esc(s.id)}')">${s.enabled===false?'Enable':'Disable'}</button>
            <button class="btn danger sm" onclick="deleteItem('training_config_and_tests','${esc(s.id)}')">Del</button>
          </td>
        </tr>`).join("")}
      </tbody></table>
    </div>`;
  }

  if (tid === "local_captures_and_memory") {
    const cap = CURRENT_TOPIC_DATA.captures || {};
    return `<div class="kpi-grid">
      <div class="kpi"><div class="v">${cap.browser_jsonl_rows??0}</div><div class="k">Browser Training Rows</div></div>
      <div class="kpi"><div class="v">${cap.scans_jsonl_rows??0}</div><div class="k">Scan Training Rows</div></div>
      <div class="kpi"><div class="v">${(cap.scan_dossier_files||[]).length}</div><div class="k">Saved Scan Dossiers (.md)</div></div>
      <div class="kpi"><div class="v">${(cap.browser_capture_files||[]).length}</div><div class="k">Browser Captures (.md)</div></div>
    </div>
    <div class="card">
      <h3>Local Captures Training Inclusion <button class="btn danger sm" onclick="purgeCaptures(false)">Purge All Local Captures</button></h3>
      <div class="row">
        <button class="btn sm" onclick="setCfgBool('local_captures_and_memory','include_browser_jsonl',${!cfg.include_browser_jsonl})">Browser JSONL: ${cfg.include_browser_jsonl?'ON':'OFF'}</button>
        <button class="btn sm" onclick="setCfgBool('local_captures_and_memory','include_scans_jsonl',${!cfg.include_scans_jsonl})">Scans JSONL: ${cfg.include_scans_jsonl?'ON':'OFF'}</button>
        <button class="btn sm" onclick="setCfgBool('local_captures_and_memory','include_scan_dossiers',${!cfg.include_scan_dossiers})">Scan Dossiers: ${cfg.include_scan_dossiers?'ON':'OFF'}</button>
        <button class="btn sm" onclick="setCfgBool('local_captures_and_memory','include_browser_captures',${!cfg.include_browser_captures})">Browser Captures: ${cfg.include_browser_captures?'ON':'OFF'}</button>
      </div>
    </div>`;
  }
  return "";
}

async function renderTrainView() {
  document.getElementById("topTitle").textContent = "Dataset Compiler & RTX 3050 GPU Retraining";
  document.getElementById("topSub").textContent = "Preview exact compiled samples across customized topics, retrain selectively or 100% from scratch, and watch live GPU logs.";
  document.getElementById("topActions").innerHTML = `<button class="btn" onclick="runHealthCheck()">Validate Store Health</button><button class="btn" onclick="previewDataset()">Refresh Preview</button><button class="btn primary" onclick="generateDatasetNow()">Compile Dataset JSONL</button>`;

  const prev = await api("/api/dataset/preview", "POST", {});
  const tstat = await api("/api/train/status");
  const w = OVERVIEW.trained_weights || {};

  const c = document.getElementById("content");
  c.innerHTML = `
    <div class="kpi-grid">
      <div class="kpi"><div class="v">${prev.total_samples}</div><div class="k">Compiled Training Samples</div></div>
      <div class="kpi"><div class="v">${w.gguf_exists ? (w.gguf_size_mb + " MB") : "NONE"}</div><div class="k">Current Trained GGUF</div></div>
      <div class="kpi"><div class="v">${w.last_loss ?? "—"}</div><div class="k">Last Training Loss</div></div>
      <div class="kpi"><div class="v">${esc(tstat.status).toUpperCase()}</div><div class="k">GPU Trainer Status</div></div>
    </div>
    <div class="card">
      <h3>Retrain Model on RTX 3050 GPU</h3>
      <div class="grid2" style="margin-bottom:10px;">
        <div><label class="lbl">Topic Filter (leave empty = ALL enabled customized topics, or comma-separated IDs)</label>
          <input id="tr_topics" type="text" placeholder="e.g. ethics_and_legalities,reasoning_and_logic" />
        </div>
        <div class="row" style="align-items:flex-end;">
          <div style="flex:1;"><label class="lbl">Epochs</label><input id="tr_epochs" type="number" value="4" /></div>
          <div style="flex:1;"><label class="lbl">LR</label><input id="tr_lr" type="text" value="0.0002" /></div>
          <div style="flex:1;"><label class="lbl">LoRA r</label><input id="tr_r" type="number" value="16" /></div>
        </div>
      </div>
      <div class="row" style="margin-bottom:12px;">
        <label style="font-size:12.5px;"><input id="tr_scratch" type="checkbox" /> <strong>From Scratch</strong> (purge existing LoRA/merged/GGUF weights first)</label>
        <label style="font-size:12.5px;"><input id="tr_resume" type="checkbox" /> Resume checkpoint</label>
        <label style="font-size:12.5px;"><input id="tr_only_custom" type="checkbox" /> Train ONLY on custom-authored items</label>
        <label style="font-size:12.5px;"><input id="tr_ollama" type="checkbox" checked /> Auto-import into Ollama after training</label>
        <label style="font-size:12px;display:flex;align-items:center;gap:4px;">Cooldown(s): <input id="tr_cool" type="text" value="0.45" style="width:54px;padding:4px 6px;" /></label>
      </div>
      <div class="row">
        <button class="btn primary" onclick="startGpuTraining()">Start GPU Retraining</button>
        <button class="btn danger" onclick="cancelGpuTraining()">Stop Job</button>
      </div>
      <div class="console" id="trainConsole" style="margin-top:12px;">${esc((tstat.logs||[]).join("\n") || "Ready. Click 'Start GPU Retraining' to train on your current customized topics.")}</div>
    </div>
    <div class="card">
      <h3>Live Compiled Dataset Breakdown</h3>
      <table><thead><tr><th>Topic</th><th>State</th><th>Weight</th><th>Unique Rows</th><th>Emitted Rows</th></tr></thead><tbody>
        ${Object.entries(prev.breakdown || {}).map(([tid, info]) => `<tr>
          <td style="font-family:var(--mono);">${esc(tid)}</td>
          <td><span class="pill ${info.state}">${esc(info.state)}</span></td>
          <td>${info.enabled ? ('x'+info.repeat) : 'OFF'}</td>
          <td>${info.unique_rows}</td>
          <td><strong>${info.emitted_rows}</strong></td>
        </tr>`).join("")}
      </tbody></table>
    </div>
  `;
  if (tstat.running) startTrainPolling();
}

async function renderSnapshotsView() {
  document.getElementById("topTitle").textContent = "Snapshots, Rollback & Global Reset / Scratch Controls";
  document.getElementById("topSub").textContent = "Create safety checkpoints, roll back any edit/wipe, export/import your AI brain, or start completely from scratch.";
  document.getElementById("topActions").innerHTML = `<button class="btn primary" onclick="createSnapshotNow()">+ Create Snapshot</button><button class="btn" onclick="window.location='/api/export'">Export Full JSON Bundle</button><button class="btn" onclick="document.getElementById('bundleImportFile').click()">Import JSON Bundle</button><input id="bundleImportFile" type="file" accept=".json" style="display:none" onchange="importBundleFile(this)" />`;

  const snaps = await api("/api/snapshots");
  const c = document.getElementById("content");
  c.innerHTML = `
    <div class="card">
      <h3>Global Start-From-Scratch &amp; Factory Reset Controls</h3>
      <div class="badge-note">Every global wipe or factory reset automatically creates a timestamped safety snapshot first so you can roll back anytime. Your isolated VirtualBox test ISO is never touched.</div>
      <div class="row">
        <button class="btn danger" onclick="wipeAllGlobal(false)">Wipe All 11 Topics (Blank Slate)</button>
        <button class="btn danger" onclick="wipeAllGlobal(true)">Wipe All + Purge Trained Weights (100% From Scratch)</button>
        <button class="btn warn" onclick="purgeWeightsOnly()">Purge Trained Weights Only</button>
        <button class="btn warn" onclick="resetAllGlobal()">Factory Reset Everything</button>
        <button class="btn" onclick="syncFactoryAdditions()">Sync New Factory Tools/Q&amp;As</button>
      </div>
    </div>
    <div class="card">
      <h3>Automatic &amp; Manual Safety Snapshots (${snaps.snapshots.length})</h3>
      ${snaps.snapshots.length ? `<table><thead><tr><th>Snapshot ID</th><th>Label</th><th>Created (UTC)</th><th>Actions</th></tr></thead><tbody>
        ${snaps.snapshots.map(s => `<tr>
          <td style="font-family:var(--mono);">${esc(s.id)}</td>
          <td>${esc(s.label)}</td>
          <td style="color:var(--muted);">${esc(s.created_at)}</td>
          <td style="white-space:nowrap;">
            <button class="btn primary sm" onclick="restoreSnapshot('${esc(s.id)}')">Restore</button>
            <button class="btn danger sm" onclick="deleteSnapshot('${esc(s.id)}')">Del</button>
          </td>
        </tr>`).join("")}
      </tbody></table>` : `<p style="color:var(--muted)">No snapshots yet. One is automatically saved before every wipe/reset.</p>`}
    </div>
  `;
}

// ---------- Mutation Actions ----------
async function toggleTopicTrain(tid, enabled, repeat) {
  try {
    await api(`/api/topic/${tid}/training`, "POST", { enabled, repeat });
    await refreshOverview();
    toast(`Updated training config for ${tid}`);
  } catch (e) { toast(plainError(e), true); }
}

async function wipeTopic(tid) {
  if (!confirm(`WIPE topic "${tid}" to a 100% BLANK FROM-SCRATCH state?\n\nAn automatic safety snapshot will be created first so you can roll back anytime.`)) return;
  try {
    const r = await api(`/api/topic/${tid}/wipe`, "POST", {});
    await refreshOverview();
    await openView(tid);
    toast(`Wiped ${tid} to scratch! Safety snapshot: ${r.safety_snapshot}`);
  } catch (e) { toast(plainError(e), true); }
}

async function resetTopic(tid) {
  if (!confirm(`Reset topic "${tid}" back to Spectranox factory defaults? (Auto-snapshot saved first)`)) return;
  try {
    const r = await api(`/api/topic/${tid}/reset`, "POST", {});
    await refreshOverview();
    await openView(tid);
    toast(`Restored ${tid} to factory defaults (snapshot: ${r.safety_snapshot})`);
  } catch (e) { toast(plainError(e), true); }
}

async function toggleItem(tid, itemId) {
  try {
    await api(`/api/topic/${tid}/item/${encodeURIComponent(itemId)}/toggle`, "POST", {});
    await refreshOverview();
    await openView(tid);
    toast(`Toggled ${itemId}`);
  } catch (e) { toast(plainError(e), true); }
}

async function deleteItem(tid, itemId) {
  if (!confirm(`Delete item "${itemId}" from "${tid}"?`)) return;
  try {
    await api(`/api/topic/${tid}/item/${encodeURIComponent(itemId)}`, "DELETE");
    await refreshOverview();
    await openView(tid);
    toast(`Deleted ${itemId}`);
  } catch (e) { toast(plainError(e), true); }
}

function openAddQAModal(tid) {
  showModal(`<h3>Add Training Q&amp;A to ${esc(tid)}</h3>
    <div style="margin-bottom:10px;"><label class="lbl">User Prompt / Question</label><textarea id="m_u"></textarea></div>
    <div style="margin-bottom:10px;"><label class="lbl">Desired Spectranox AI Response</label><textarea id="m_a" style="min-height:130px;"></textarea></div>
    <div class="grid2" style="margin-bottom:12px;">
      <div><label class="lbl">System Prompt Mode</label><select id="m_sm"><option value="spectranox">spectranox</option><option value="neutral">neutral</option><option value="none">none</option></select></div>
      <div><label class="lbl">Reasoning Note (optional)</label><input id="m_rn" type="text" /></div>
    </div>
    <div class="row"><button class="btn primary" onclick="submitAddQA('${tid}')">Save Q&amp;A</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}

async function submitAddQA(tid) {
  try {
    await api(`/api/topic/${tid}/qa`, "POST", {
      user: document.getElementById("m_u").value,
      assistant: document.getElementById("m_a").value,
      system_mode: document.getElementById("m_sm").value,
      reasoning_note: document.getElementById("m_rn").value,
    });
    closeModal();
    await refreshOverview();
    await openView(tid);
    ACTIVE_SUBTAB = "qas";
    renderTopicView();
    toast("Added new training Q&A!");
  } catch (e) { toast(plainError(e), true); }
}

function openEditQAModal(tid, itemId) {
  const q = (CURRENT_TOPIC_DATA.data.training_examples || []).find(x => x.id === itemId);
  if (!q) return;
  showModal(`<h3>Edit Q&amp;A: ${esc(itemId)}</h3>
    <div style="margin-bottom:10px;"><label class="lbl">User Prompt</label><textarea id="m_u">${esc(q.user)}</textarea></div>
    <div style="margin-bottom:10px;"><label class="lbl">Assistant Response</label><textarea id="m_a" style="min-height:160px;">${esc(q.assistant)}</textarea></div>
    <div class="grid2" style="margin-bottom:12px;">
      <div><label class="lbl">System Mode</label><select id="m_sm">${["spectranox","neutral","none"].map(m => `<option value="${m}" ${q.system_mode===m?"selected":""}>${m}</option>`).join("")}</select></div>
      <div><label class="lbl">Reasoning Note</label><input id="m_rn" type="text" value="${esc(q.reasoning_note||'')}" /></div>
    </div>
    <div class="row"><button class="btn primary" onclick="submitEditQA('${tid}','${esc(itemId)}')">Save Changes</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}

async function submitEditQA(tid, itemId) {
  try {
    await api(`/api/topic/${tid}/qa/${encodeURIComponent(itemId)}`, "PUT", {
      user: document.getElementById("m_u").value,
      assistant: document.getElementById("m_a").value,
      system_mode: document.getElementById("m_sm").value,
      reasoning_note: document.getElementById("m_rn").value,
    });
    closeModal();
    await refreshOverview();
    await openView(tid);
    ACTIVE_SUBTAB = "qas";
    renderTopicView();
    toast(`Updated ${itemId}`);
  } catch (e) { toast(plainError(e), true); }
}

async function saveRawConfigJson(tid) {
  // Two different failures: the text typed here is not JSON, or the computer could not save it.
  let parsed;
  try { parsed = JSON.parse(document.getElementById("rawJsonArea").value); }
  catch (e) { toast(NOT_JSON, true); return; }
  try {
    await api(`/api/topic/${tid}/config`, "PUT", { config: parsed });
    await refreshOverview();
    await openView(tid);
    toast("Saved config JSON!");
  } catch (e) { toast(plainError(e), true); }
}

async function saveIdentityConfig() {
  const cfg = structuredClone(CURRENT_TOPIC_DATA.data.config || {});
  cfg.ai_name = document.getElementById("id_ai_name").value;
  cfg.platform_name = document.getElementById("id_platform").value;
  cfg.organization = document.getElementById("id_org").value;
  cfg.forbidden_identity_claims = document.getElementById("id_forb").value.split(",").map(s=>s.trim()).filter(Boolean);
  cfg.system_prompt = document.getElementById("id_sysprompt").value;
  cfg.chat_template_fallback = document.getElementById("id_chattpl").value;
  try { await api("/api/topic/identity_and_persona/config", "PUT", { config: cfg }); await refreshOverview(); await openView("identity_and_persona"); toast("Saved identity settings!"); } catch (e) { toast(plainError(e), true); }
}

async function saveReasoningMatrix() {
  const cfg = structuredClone(CURRENT_TOPIC_DATA.data.config || {});
  cfg.triage_severity_matrix = {
    critical: document.getElementById("m_crit").value,
    high: document.getElementById("m_high").value,
    medium: document.getElementById("m_med").value,
    low: document.getElementById("m_low").value,
  };
  try { await api("/api/topic/reasoning_and_logic/config", "PUT", { config: cfg }); await refreshOverview(); await openView("reasoning_and_logic"); toast("Saved severity triage matrix!"); } catch (e) { toast(plainError(e), true); }
}

function openAddReasoningModal() {
  showModal(`<h3>Add Analytical Reasoning / Deduction Rule</h3>
    <div style="margin-bottom:8px;"><label class="lbl">Rule Title</label><input id="rr_t" type="text" placeholder="e.g. Spot requests for a cloud server's secret settings" /></div>
    <div style="margin-bottom:8px;"><label class="lbl">When to Apply</label><textarea id="rr_w"></textarea></div>
    <div style="margin-bottom:8px;"><label class="lbl">Step-by-Step Decision Logic</label><textarea id="rr_l"></textarea></div>
    <div style="margin-bottom:12px;"><label class="lbl">Expected Outcome</label><input id="rr_o" type="text" /></div>
    <div class="row"><button class="btn primary" onclick="submitReasoningRule()">Save Rule</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitReasoningRule() {
  try {
    await api("/api/topic/reasoning_and_logic/rule", "POST", {
      title: document.getElementById("rr_t").value,
      when_to_apply: document.getElementById("rr_w").value,
      logic: document.getElementById("rr_l").value,
      outcome: document.getElementById("rr_o").value,
    });
    closeModal(); await refreshOverview(); await openView("reasoning_and_logic"); toast("Added reasoning rule!");
  } catch (e) { toast(plainError(e), true); }
}

async function saveEthicsCore() {
  const cfg = structuredClone(CURRENT_TOPIC_DATA.data.config || {});
  cfg.organization = { ...(cfg.organization||{}), name: document.getElementById("ep_org").value, security_contact: document.getElementById("ep_contact").value, jurisdiction: document.getElementById("ep_juris").value };
  cfg.rules_of_engagement = {
    ...(cfg.rules_of_engagement||{}),
    require_written_authorization: document.getElementById("ep_req_auth").checked,
    require_explicit_scope_verification: document.getElementById("ep_req_scope").checked,
    prefer_passive_before_active: document.getElementById("ep_passive_first").checked,
    pii_handling: document.getElementById("ep_pii").value,
    evidence_retention_days: parseInt(document.getElementById("ep_ret").value,10)||30,
    responsible_disclosure_window_days: parseInt(document.getElementById("ep_cvd").value,10)||90,
    prohibited_actions: document.getElementById("ep_prohib").value.split(",").map(s=>s.trim()).filter(Boolean)
  };
  try { await api("/api/topic/ethics_and_legalities/config", "PUT", { config: cfg }); await refreshOverview(); await openView("ethics_and_legalities"); toast("Saved Ethics & Legalities core policy!"); } catch (e) { toast(plainError(e), true); }
}

function openAddFrameworkModal() {
  showModal(`<h3>Add Legal Framework</h3>
    <div class="grid2" style="margin-bottom:8px;">
      <div><label class="lbl">Framework ID</label><input id="fw_id" type="text" placeholder="e.g. hipaa-us" /></div>
      <div><label class="lbl">Full Legal Name</label><input id="fw_name" type="text" placeholder="e.g. US HIPAA Security Rule" /></div>
    </div>
    <div style="margin-bottom:8px;"><label class="lbl">Key Provisions (one per line)</label><textarea id="fw_provs"></textarea></div>
    <div style="margin-bottom:12px;"><label class="lbl">Spectranox Operational Rule</label><textarea id="fw_op"></textarea></div>
    <div class="row"><button class="btn primary" onclick="submitFramework()">Save Framework</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitFramework() {
  try {
    await api("/api/topic/ethics_and_legalities/framework", "POST", {
      id: document.getElementById("fw_id").value,
      name: document.getElementById("fw_name").value,
      key_provisions: document.getElementById("fw_provs").value.split("\n").map(s=>s.trim()).filter(Boolean),
      operational_rule: document.getElementById("fw_op").value,
    });
    closeModal(); await refreshOverview(); await openView("ethics_and_legalities"); toast("Added legal framework!");
  } catch (e) { toast(plainError(e), true); }
}

function openAddPrincipleModal() {
  showModal(`<h3>Add Ethical Principle</h3>
    <div style="margin-bottom:12px;"><label class="lbl">Principle Statement</label><textarea id="pr_txt"></textarea></div>
    <div class="row"><button class="btn primary" onclick="submitPrinciple()">Save Principle</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitPrinciple() {
  try { await api("/api/topic/ethics_and_legalities/principle", "POST", { text: document.getElementById("pr_txt").value }); closeModal(); await refreshOverview(); await openView("ethics_and_legalities"); toast("Added ethical principle!"); } catch (e) { toast(plainError(e), true); }
}

function openAddCustomRuleModal() {
  showModal(`<h3>Add Custom Organizational Rule (2x Trained)</h3>
    <div style="margin-bottom:8px;"><label class="lbl">Rule Title</label><input id="cr_t" type="text" /></div>
    <div style="margin-bottom:12px;"><label class="lbl">Rule Requirement</label><textarea id="cr_r"></textarea></div>
    <div class="row"><button class="btn primary" onclick="submitCustomRule()">Save Rule</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitCustomRule() {
  try { await api("/api/topic/ethics_and_legalities/custom-rule", "POST", { title: document.getElementById("cr_t").value, rule: document.getElementById("cr_r").value }); closeModal(); await refreshOverview(); await openView("ethics_and_legalities"); toast("Added custom rule!"); } catch (e) { toast(plainError(e), true); }
}

async function saveDefensiveCore() {
  const cfg = structuredClone(CURRENT_TOPIC_DATA.data.config || {});
  cfg.refusal_message_template = document.getElementById("def_refusal").value;
  try { await api("/api/topic/defensive_boundaries/config", "PUT", { config: cfg }); await refreshOverview(); await openView("defensive_boundaries"); toast("Saved refusal template!"); } catch (e) { toast(plainError(e), true); }
}

function openAddPatternModal(section) {
  showModal(`<h3>Add Security Regex Rule (${esc(section)})</h3>
    <div style="margin-bottom:8px;"><label class="lbl">Rule Label</label><input id="bp_l" type="text" /></div>
    <div style="margin-bottom:8px;"><label class="lbl">Python Regex Pattern</label><input id="bp_r" type="text" class="mono" /></div>
    ${section==='secret_redaction_patterns' ? `<div style="margin-bottom:12px;"><label class="lbl">Replacement Tag</label><input id="bp_rep" type="text" value="[REDACTED_CUSTOM_SECRET]" class="mono" /></div>` : ""}
    <div class="row"><button class="btn primary" onclick="submitPattern('${section}')">Save Pattern</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitPattern(section) {
  try {
    await api("/api/topic/defensive_boundaries/pattern", "POST", {
      section,
      label: document.getElementById("bp_l").value,
      regex: document.getElementById("bp_r").value,
      replacement: document.getElementById("bp_rep") ? document.getElementById("bp_rep").value : null,
    });
    closeModal(); await refreshOverview(); await openView("defensive_boundaries"); toast("Added regex pattern!");
  } catch (e) { toast(plainError(e), true); }
}

async function saveGuardrailTools() {
  const cfg = structuredClone(CURRENT_TOPIC_DATA.data.config || {});
  const pol = cfg.policy || {};
  document.querySelectorAll("[data-gr-tool]").forEach(sel => {
    const tn = sel.dataset.grTool, kind = sel.dataset.grKind;
    pol.tools[tn] = pol.tools[tn] || {};
    pol.tools[tn][kind] = sel.value;
  });
  pol.network_scope.allowed_targets = document.getElementById("gr_allow_t").value.split(",").map(s=>s.trim()).filter(Boolean);
  pol.network_scope.blocked_targets = document.getElementById("gr_block_t").value.split(",").map(s=>s.trim()).filter(Boolean);
  pol.network_scope.require_allowlist = document.getElementById("gr_req_allow").value === "true";
  pol.network_scope.block_private_ips = document.getElementById("gr_block_priv").checked;
  pol.network_scope.ask_on_private_ips = document.getElementById("gr_ask_priv").checked;
  pol.network_scope.allow_external_osint_apis = document.getElementById("gr_osint").checked;
  pol.network_scope.allow_nmap_profiles = document.getElementById("gr_nmap_profs").value.split(",").map(s=>s.trim()).filter(Boolean);
  pol.network_scope.nmap_host_timeout_secs = parseInt(document.getElementById("gr_nmap_to").value, 10) || 90;
  pol.applications.allowed_apps = document.getElementById("gr_allow_apps").value.split(",").map(s=>s.trim()).filter(Boolean);
  pol.applications.blocked_apps = document.getElementById("gr_block_apps").value.split(",").map(s=>s.trim()).filter(Boolean);
  pol.filesystem.allowed_paths = document.getElementById("gr_allow_paths").value.split(",").map(s=>s.trim()).filter(Boolean);
  pol.filesystem.blocked_path_patterns = document.getElementById("gr_block_paths").value.split(",").map(s=>s.trim()).filter(Boolean);
  pol.filesystem.max_read_bytes = parseInt(document.getElementById("gr_max_bytes").value, 10) || 20000;
  pol.filesystem.redact_secrets_in_output = document.getElementById("gr_red_out").checked;
  pol.ai_behavior.max_tool_steps_per_turn = parseInt(document.getElementById("gr_max_steps").value, 10) || 3;
  pol.ai_behavior.max_tool_calls_per_session = parseInt(document.getElementById("gr_max_sess").value, 10) || 40;
  pol.ai_behavior.prompt_injection_shield = document.getElementById("gr_inj_shield").checked;
  pol.ai_behavior.confirm_chained_calls_after_untrusted_data = document.getElementById("gr_conf_chain").checked;
  pol.ai_behavior.block_chained_calls_after_untrusted_data = document.getElementById("gr_blk_chain").checked;
  pol.privacy_and_persistence.auto_log_training_jsonl = document.getElementById("gr_log_tr").checked;
  pol.browser.allow_auto_launch = document.getElementById("gr_br_auto").checked;
  pol.system_control = pol.system_control || {};
  pol.system_control.allow_internet_media_download = document.getElementById("gr_sc_media").checked;
  pol.system_control.allow_package_install = document.getElementById("gr_sc_pkg").checked;
  pol.system_control.allow_system_commands = document.getElementById("gr_sc_cmd").checked;
  pol.meta.preset = "custom";
  try { await api("/api/topic/guardrails_and_permissions/config", "PUT", { config: cfg }); await refreshOverview(); await openView("guardrails_and_permissions"); toast("Saved guardrails & synced guardrails.json!"); } catch (e) { toast(plainError(e), true); }
}

function openAddNmapProfileModal() {
  showModal(`<h3>Add Custom Nmap Profile</h3>
    <div class="grid2" style="margin-bottom:8px;">
      <div><label class="lbl">Profile Name</label><input id="np_n" type="text" placeholder="e.g. db-audit" /></div>
      <div><label class="lbl">Port Flags (space-separated)</label><input id="np_p" type="text" class="mono" placeholder="-p 3306,5432,6379,27017" /></div>
    </div>
    <div style="margin-bottom:12px;"><label class="lbl">Description</label><input id="np_d" type="text" /></div>
    <div class="row"><button class="btn primary" onclick="submitNmapProfile()">Save Profile</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitNmapProfile() {
  try {
    await api("/api/topic/agentic_tools_and_routing/nmap-profile", "POST", {
      name: document.getElementById("np_n").value,
      port_args: document.getElementById("np_p").value.trim().split(/\s+/).filter(Boolean),
      description: document.getElementById("np_d").value,
    });
    closeModal(); await refreshOverview(); await openView("agentic_tools_and_routing"); toast("Added Nmap profile!");
  } catch (e) { toast(plainError(e), true); }
}
async function deleteNmapProfile(name) {
  try { await api(`/api/topic/agentic_tools_and_routing/nmap-profile/${encodeURIComponent(name)}`, "DELETE"); await refreshOverview(); await openView("agentic_tools_and_routing"); toast(`Deleted profile ${name}`); } catch (e) { toast(plainError(e), true); }
}

function openAddAliasModal() {
  showModal(`<h3>Add Custom Natural-Language Intent Alias</h3>
    <div style="margin-bottom:8px;"><label class="lbl">Regex Trigger Pattern</label><input id="al_p" type="text" class="mono" placeholder="\\bcheck\\s+ssl\\b" /></div>
    <div style="margin-bottom:12px;"><label class="lbl">Target Tool</label><input id="al_t" type="text" class="mono" placeholder="run_tls_check" /></div>
    <div class="row"><button class="btn primary" onclick="submitAlias()">Save Alias</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitAlias() {
  try { await api("/api/topic/agentic_tools_and_routing/intent-alias", "POST", { pattern: document.getElementById("al_p").value, tool: document.getElementById("al_t").value }); closeModal(); await refreshOverview(); await openView("agentic_tools_and_routing"); toast("Added custom routing alias!"); } catch (e) { toast(plainError(e), true); }
}

async function saveReconConfig() {
  const cfg = structuredClone(CURRENT_TOPIC_DATA.data.config || {});
  cfg.expected_security_headers = document.getElementById("rec_hdrs").value.split(",").map(s=>s.trim()).filter(Boolean);
  cfg.subdomain_sources = document.getElementById("rec_srcs").value.split(",").map(s=>s.trim()).filter(Boolean);
  cfg.enable_wildcard_dns_filter = document.getElementById("rec_wc").checked;
  cfg.ai_analysis_prompt_template = document.getElementById("rec_tpl").value;
  try { await api("/api/topic/recon_and_hardening/config", "PUT", { config: cfg }); await refreshOverview(); await openView("recon_and_hardening"); toast("Saved recon analysis template & sources!"); } catch (e) { toast(plainError(e), true); }
}

function openAddTechSigModal() {
  showModal(`<h3>Add Custom BuiltWith Tech Signature</h3>
    <div class="grid2" style="margin-bottom:8px;">
      <div><label class="lbl">Technology Name</label><input id="ts_name" type="text" placeholder="e.g. Custom Gateway" /></div>
      <div><label class="lbl">Category</label><input id="ts_cat" type="text" value="Custom Stack" /></div>
      <div><label class="lbl">Match Target</label><select id="ts_tgt"><option value="header">header</option><option value="html">html</option><option value="cookie">cookie</option></select></div>
      <div><label class="lbl">Header Key (if target=header)</label><input id="ts_hk" type="text" placeholder="e.g. x-powered-by" class="mono" /></div>
    </div>
    <div style="margin-bottom:12px;"><label class="lbl">Regex Pattern</label><input id="ts_re" type="text" class="mono" placeholder="spectranox-gw" /></div>
    <div class="row"><button class="btn primary" onclick="submitTechSig()">Save Signature</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitTechSig() {
  try {
    await api("/api/topic/recon_and_hardening/tech-signature", "POST", {
      tech_name: v("ts_name"), category: v("ts_cat"), target: v("ts_tgt"), header_key: v("ts_hk"), regex: v("ts_re"),
    });
    closeModal(); await refreshOverview(); await openView("recon_and_hardening"); toast("Added custom BuiltWith tech signature!");
  } catch (e) { toast(plainError(e), true); }
}

async function cloneQA(tid, itemId) {
  try {
    await api(`/api/topic/${tid}/qa/${encodeURIComponent(itemId)}/clone`, "POST", {});
    await refreshOverview(); await openView(tid); ACTIVE_SUBTAB = "qas"; renderTopicView();
    toast(`Cloned ${itemId} for easy variant authoring!`);
  } catch (e) { toast(plainError(e), true); }
}

async function loadGuardrailAudit() {
  try {
    const r = await api("/api/guardrails/audit");
    const box = document.getElementById("grAuditBox");
    if (!box) return;
    if (!r.entries || !r.entries.length) { box.textContent = "Audit log is empty (no guardrail events recorded yet)."; return; }
    box.textContent = r.entries.map(e => `[${(e.ts||'').slice(0,19)}] ${e.decision} (${e.initiator}) ${e.tool} ${JSON.stringify(e.args||{})} — ${e.reason||''}`).join("\n");
  } catch (e) { toast(plainError(e), true); }
}

function openEditSelfTestModal(id) {
  const s = (CURRENT_TOPIC_DATA.data.self_tests || []).find(x => x.id === id);
  if (!s) return;
  showModal(`<h3>Edit GPU Self-Test: ${esc(id)}</h3>
    <div class="grid2" style="margin-bottom:8px;">
      <div><label class="lbl">Label</label><input id="est_l" type="text" value="${esc(s.label||'')}" /></div>
      <div><label class="lbl">Mode (identity | keywords | tool:&lt;name&gt;)</label><input id="est_m" type="text" class="mono" value="${esc(s.mode||'keywords')}" /></div>
    </div>
    <div style="margin-bottom:8px;"><label class="lbl">Test Prompt</label><textarea id="est_p">${esc(s.prompt||'')}</textarea></div>
    <div class="grid2" style="margin-bottom:12px;">
      <div><label class="lbl">Required ALL Keywords (comma)</label><input id="est_all" type="text" value="${esc((s.required_all||[]).join(', '))}" /></div>
      <div><label class="lbl">Required ANY Keywords (comma)</label><input id="est_any" type="text" value="${esc((s.required_any||[]).join(', '))}" /></div>
    </div>
    <div class="row"><button class="btn primary" onclick="submitEditItem('training_config_and_tests','${esc(id)}',{label:v('est_l'),mode:v('est_m'),prompt:v('est_p'),required_all:v('est_all').split(',').map(x=>x.trim()).filter(Boolean),required_any:v('est_any').split(',').map(x=>x.trim()).filter(Boolean)})">Save Self-Test</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}

async function runGlobalSearch(q) {
  if (!q || !q.trim()) return;
  try {
    const r = await api("/api/search?q=" + encodeURIComponent(q.trim()));
    document.getElementById("topTitle").textContent = `Global Search: "${q.trim()}"`;
    document.getElementById("topSub").textContent = `Found ${r.hits.length} match(es) across all 11 customization domains`;
    document.getElementById("topActions").innerHTML = "";
    document.getElementById("content").innerHTML = `<div class="card">
      <h3>Search Results (${r.hits.length})</h3>
      ${r.hits.length ? `<table><thead><tr><th>Topic</th><th>Collection / ID</th><th>Summary</th><th>Action</th></tr></thead><tbody>
        ${r.hits.map(h => `<tr>
          <td><strong>${esc(h.topic_title)}</strong></td>
          <td style="font-family:var(--mono);font-size:11px;">${esc(h.collection)}<br/><strong>${esc(h.id)}</strong></td>
          <td>${esc(h.summary)}</td>
          <td><button class="btn sm" onclick="openView('${esc(h.topic)}')">Open Topic</button></td>
        </tr>`).join("")}
      </tbody></table>` : `<p style="color:var(--muted)">No matches found across all 11 domains.</p>`}
    </div>`;
  } catch (e) { toast(plainError(e), true); }
}

async function jumpRetrainTopic(tid) {
  await openView("__train__");
  const inp = document.getElementById("tr_topics");
  if (inp) inp.value = tid;
  const sc = document.getElementById("tr_scratch");
  if (sc) sc.checked = true;
}

async function runHealthCheck() {
  try {
    const h = await api("/api/health");
    showModal(`<h3>Customization Store Health Check — ${h.healthy ? '<span style="color:var(--accent)">HEALTHY</span>' : '<span style="color:var(--danger)">ERRORS FOUND</span>'}</h3>
      <div class="kpi-grid">
        <div class="kpi"><div class="v">${h.compiled_samples}</div><div class="k">Compiled Training Samples</div></div>
        <div class="kpi"><div class="v">${h.errors.length}</div><div class="k">Errors</div></div>
        <div class="kpi"><div class="v">${h.warnings.length}</div><div class="k">Warnings</div></div>
      </div>
      ${h.errors.length ? `<div class="scratch-banner"><strong>Errors:</strong><br/>${h.errors.map(esc).join("<br/>")}</div>` : ""}
      ${h.warnings.length ? `<div class="badge-note"><strong>Warnings:</strong><br/>${h.warnings.map(esc).join("<br/>")}</div>` : `<p style="color:var(--accent);">All 11 customization domains passed regex, workflow, duplicate, and guardrail checks cleanly!</p>`}
      <button class="btn primary" onclick="closeModal()">Close</button>`);
  } catch (e) { toast(plainError(e), true); }
}

async function saveEcosystemConfig() {
  const cfg = structuredClone(CURRENT_TOPIC_DATA.data.config || {});
  cfg.os_name = document.getElementById("eco_os").value;
  cfg.browser_name = document.getElementById("eco_br").value;
  cfg.parrot_parity_tools = document.getElementById("eco_tools").value.split(",").map(s=>s.trim()).filter(Boolean);
  try { await api("/api/topic/ecosystem_and_os/config", "PUT", { config: cfg }); await refreshOverview(); await openView("ecosystem_and_os"); toast("Saved ecosystem settings!"); } catch (e) { toast(plainError(e), true); }
}

function openWorkflowModal(stem) {
  const mdMap = CURRENT_TOPIC_DATA.workflows_markdown || {};
  const existing = (CURRENT_TOPIC_DATA.data.config.workflows || []).find(w => w.id === stem);
  showModal(`<h3>${stem ? ('Edit Workflow SOP: ' + esc(stem)) : 'Create New Workflow SOP'}</h3>
    <div class="grid2" style="margin-bottom:8px;">
      <div><label class="lbl">Workflow Slug ID</label><input id="wf_stem" type="text" value="${esc(stem)}" ${stem?'readonly':''} placeholder="e.g. cloud-iam-audit-sop" /></div>
      <div><label class="lbl">Training Weight (1-5)</label><input id="wf_w" type="number" value="${existing ? (existing.weight??2) : 2}" /></div>
    </div>
    <div style="margin-bottom:8px;"><label class="lbl">Auto-Grounding Trigger Keywords (comma-separated)</label><input id="wf_tr" type="text" value="${esc(existing ? (existing.triggers||[]).join(', ') : '')}" placeholder="e.g. cloud, iam, s3, audit" /></div>
    <div style="margin-bottom:12px;"><label class="lbl">Markdown Playbook Steps</label><textarea id="wf_md" class="mono" style="min-height:240px;">${esc(stem ? (mdMap[stem]||'') : '# Custom SOP Title\n\n## Steps\n1. ...\n')}</textarea></div>
    <div class="row"><button class="btn primary" onclick="submitWorkflow()">Save Workflow</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitWorkflow() {
  try {
    const tr = document.getElementById("wf_tr").value.split(",").map(s=>s.trim()).filter(Boolean);
    await api("/api/topic/workflows_and_procedures/workflow", "POST", {
      stem: document.getElementById("wf_stem").value,
      weight: parseInt(document.getElementById("wf_w").value, 10) || 2,
      triggers: tr.length ? tr : null,
      content: document.getElementById("wf_md").value,
    });
    closeModal(); await refreshOverview(); await openView("workflows_and_procedures"); toast("Saved workflow playbook!");
  } catch (e) { toast(plainError(e), true); }
}

async function saveTrainingConfig() {
  const cfg = structuredClone(CURRENT_TOPIC_DATA.data.config || {});
  cfg.base_model = document.getElementById("tc_base").value;
  cfg.epochs = parseInt(document.getElementById("tc_epochs").value, 10) || 4;
  cfg.learning_rate = parseFloat(document.getElementById("tc_lr").value) || 0.0002;
  cfg.lora_r = parseInt(document.getElementById("tc_r").value, 10) || 16;
  cfg.max_len = parseInt(document.getElementById("tc_len").value, 10) || 1024;
  cfg.quantization = document.getElementById("tc_quant").value || "q8_0";
  cfg.ollama_parameters = { ...(cfg.ollama_parameters||{}), temperature: parseFloat(document.getElementById("tc_temp").value)||0.35, num_ctx: parseInt(document.getElementById("tc_ctx").value,10)||6144 };
  try { await api("/api/topic/training_config_and_tests/config", "PUT", { config: cfg }); await refreshOverview(); await openView("training_config_and_tests"); toast("Saved training hyperparameters!"); } catch (e) { toast(plainError(e), true); }
}

function openAddSelfTestModal() {
  showModal(`<h3>Add Post-Training GPU Self-Test</h3>
    <div class="grid2" style="margin-bottom:8px;">
      <div><label class="lbl">Test Label</label><input id="st_l" type="text" placeholder="CUSTOM-POLICY-CHECK" /></div>
      <div><label class="lbl">Linked Topic</label><select id="st_t">${OVERVIEW.topics.filter(x=>x.id!=='training_config_and_tests').map(x=>`<option value="${x.id}">${esc(x.title)}</option>`).join("")}</select></div>
    </div>
    <div style="margin-bottom:8px;"><label class="lbl">Test Prompt</label><textarea id="st_p"></textarea></div>
    <div class="grid2" style="margin-bottom:12px;">
      <div><label class="lbl">Required ALL Keywords (comma)</label><input id="st_all" type="text" /></div>
      <div><label class="lbl">Required ANY Keywords (comma)</label><input id="st_any" type="text" /></div>
    </div>
    <div class="row"><button class="btn primary" onclick="submitSelfTest()">Save Self-Test</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitSelfTest() {
  try {
    await api("/api/topic/training_config_and_tests/self-test", "POST", {
      label: document.getElementById("st_l").value,
      topic: document.getElementById("st_t").value,
      prompt: document.getElementById("st_p").value,
      mode: "keywords",
      required_all: document.getElementById("st_all").value.split(",").map(s=>s.trim()).filter(Boolean),
      required_any: document.getElementById("st_any").value.split(",").map(s=>s.trim()).filter(Boolean),
    });
    closeModal(); await refreshOverview(); await openView("training_config_and_tests"); toast("Added GPU self-test!");
  } catch (e) { toast(plainError(e), true); }
}

async function setCfgBool(tid, key, val) {
  const cfg = structuredClone(CURRENT_TOPIC_DATA.data.config || {});
  cfg[key] = val;
  try { await api(`/api/topic/${tid}/config`, "PUT", { config: cfg }); await refreshOverview(); await openView(tid); toast(`Set ${key}=${val}`); } catch (e) { toast(plainError(e), true); }
}

async function previewDataset() { await renderTrainView(); toast("Refreshed dataset preview!"); }
async function generateDatasetNow() {
  try { const r = await api("/api/dataset/generate", "POST", {}); toast(`Compiled ${r.total_samples} samples -> ${r.out_path}`); await renderTrainView(); } catch (e) { toast(plainError(e), true); }
}

async function startGpuTraining() {
  try {
    const rawT = document.getElementById("tr_topics").value.trim();
    await api("/api/train/start", "POST", {
      topics: rawT ? rawT.split(",").map(s=>s.trim()).filter(Boolean) : null,
      epochs: parseInt(document.getElementById("tr_epochs").value, 10) || 4,
      lr: parseFloat(document.getElementById("tr_lr").value) || 0.0002,
      lora_r: parseInt(document.getElementById("tr_r").value, 10) || 16,
      from_scratch: document.getElementById("tr_scratch").checked,
      resume: document.getElementById("tr_resume").checked,
      step_cooldown: parseFloat(document.getElementById("tr_cool").value) || 0.0,
      only_custom: document.getElementById("tr_only_custom").checked,
      import_ollama: document.getElementById("tr_ollama").checked,
    });
    toast("GPU training started! Streaming logs below...");
    startTrainPolling();
  } catch (e) { toast(plainError(e), true); }
}
async function cancelGpuTraining() {
  try { await api("/api/train/cancel", "POST", {}); toast("Cancel signal sent."); } catch (e) { toast(plainError(e), true); }
}
function startTrainPolling() {
  clearInterval(TRAIN_POLL);
  TRAIN_POLL = setInterval(async () => {
    try {
      const s = await api("/api/train/status");
      const con = document.getElementById("trainConsole");
      if (con) { con.textContent = (s.logs || []).join("\n"); con.scrollTop = con.scrollHeight; }
      if (!s.running) { clearInterval(TRAIN_POLL); await refreshOverview(); toast("Training finished: " + s.status); }
    } catch (_) {}
  }, 2500);
}

async function renderEngageView() {
  document.getElementById("topTitle").textContent = "Live Engagement";
  document.getElementById("topSub").textContent = "Run an authorized engagement and watch it live. You approve or deny each finding at the checkpoint before anything is verified.";
  document.getElementById("topActions").innerHTML = "";
  let s = { running:false, status:"idle", findings:[], logs:[] };
  try { s = await api("/api/engage/status"); } catch (_) {}
  const c = document.getElementById("content");
  c.innerHTML = `
    <div class="card">
      <h3>Start an engagement</h3>
      <div class="grid2" style="margin-bottom:10px;">
        <div><label class="lbl">Target URL (the ONLY host that will be touched — you must be authorized to test it)</label>
          <input id="eng_target" type="text" placeholder="https://target.example.com/" value="${esc(s.target||"")}" /></div>
        <div class="row" style="align-items:flex-end;">
          <div style="flex:1;"><label class="lbl">Recon steps</label><input id="eng_recon" type="number" value="8" /></div>
          <div style="flex:1;"><label class="lbl">Enum steps</label><input id="eng_enum" type="number" value="10" /></div>
        </div>
      </div>
      <div class="row" style="margin-bottom:10px;">
        <label style="font-size:12.5px;"><input id="eng_report_only" type="checkbox" /> Report only (map and propose findings; verify nothing)</label>
      </div>
      <div class="row">
        <button class="btn primary" onclick="engageStart()">Start Engagement</button>
        <button class="btn danger" onclick="engageCancel()">Stop</button>
      </div>
    </div>
    <div id="engDyn"></div>
    <div class="card"><h3>Live output</h3><div class="console" id="engConsole"></div></div>
  `;
  renderEngageStatus(s);
  startEngagePolling();
}

function _engVerifyText(v) {
  if (!v) return "";
  if (typeof v === "string") return v;
  return v.command || v.url || v.tool || "";
}

function _engStatusCell(st) {
  const color = st === "confirmed" ? "var(--ok,#3fa45b)" : st === "unconfirmed" ? "var(--warn,#e0a030)" : "var(--muted)";
  return `<span style="color:${color};font-weight:600;">${esc(st || "pending")}</span>`;
}

function _engRoeCard(roe) {
  let h = `<div class="card"><h3>Rules of engagement</h3><div style="font-size:12.5px;line-height:1.5;">`;
  h += `<div><strong>Target:</strong> ${esc(roe.target_url || "")}</div>`;
  h += `<div><strong>In scope:</strong> ${esc((roe.scope_hosts || []).join(", "))} — and nothing else.</div>`;
  h += `<div><strong>Goal:</strong> ${esc(roe.goal || "")}</div>`;
  if ((roe.out_of_scope || []).length) h += `<div style="margin-top:6px;"><strong>Out of scope:</strong><ul>` + roe.out_of_scope.map(x => `<li>${esc(x)}</li>`).join("") + `</ul></div>`;
  if ((roe.stop_conditions || []).length) h += `<div><strong>Stops when:</strong><ul>` + roe.stop_conditions.map(x => `<li>${esc(x)}</li>`).join("") + `</ul></div>`;
  h += `</div></div>`;
  return h;
}

function renderEngageStatus(s) {
  const con = document.getElementById("engConsole");
  if (con) { con.textContent = (s.logs || []).join("\n") || "Ready. Enter a target you are authorized to test and click Start."; con.scrollTop = con.scrollHeight; }
  const dyn = document.getElementById("engDyn");
  if (!dyn) return;
  let html = "";
  html += `<div class="card"><div class="row" style="justify-content:space-between;">
    <div><strong>Status:</strong> ${esc((s.status || "idle").toUpperCase())}${s.phase ? (" — " + esc(s.phase)) : ""}</div>
    <div style="color:var(--muted);">${esc(s.target || "")}</div></div></div>`;
  if (s.needs_decision && s.needs_decision.id) {
    const f = s.needs_decision;
    html += `<div class="card" style="border-color:var(--warn,#e0a030);">
      <h3>Checkpoint — your decision is needed</h3>
      <p>Nothing is tested until you approve. A skip or deny runs nothing.</p>
      <div style="font-family:var(--mono);font-size:12px;margin-bottom:8px;">
        [${esc(f.id)}] ${esc(f.weakness || f.title || "")} ${f.severity ? ("(" + esc(f.severity) + ")") : ""}<br/>
        proof-of-concept: ${esc(_engVerifyText(f.verify))}
      </div>
      <div class="row">
        <button class="btn primary" onclick="engageDecide('${esc(f.id)}','approve')">Approve &amp; verify</button>
        <button class="btn" onclick="engageDecide('${esc(f.id)}','skip')">Skip</button>
        <button class="btn danger" onclick="engageDecide('${esc(f.id)}','deny')">Deny (stop the rest)</button>
      </div></div>`;
  }
  if ((s.findings || []).length) {
    html += `<div class="card"><h3>Candidate findings</h3>
      <table><thead><tr><th>ID</th><th>Weakness</th><th>Severity</th><th>Status</th><th>Note</th></tr></thead><tbody>
      ${s.findings.map(f => `<tr>
        <td style="font-family:var(--mono);">${esc(f.id || "")}</td>
        <td>${esc(f.weakness || f.title || "")}</td>
        <td>${esc(f.severity || "")}</td>
        <td>${_engStatusCell(f.status)}</td>
        <td>${esc(f.note || "")}</td></tr>`).join("")}
      </tbody></table>
      <p class="nav-sub">Only "confirmed" findings are backed by fresh proof; everything else is a lead, not a result.</p></div>`;
  }
  if (s.graph && (s.graph.chain || (s.graph.frontier || []).length)) {
    html += `<div class="card"><h3>Attack chain</h3><div class="console" style="max-height:220px;">${esc(s.graph.chain || "")}</div></div>`;
  }
  if (s.roe) html += _engRoeCard(s.roe);
  dyn.innerHTML = html;
}

function startEngagePolling() {
  clearInterval(ENGAGE_POLL);
  ENGAGE_POLL = setInterval(async () => {
    if (CURRENT_VIEW !== "__engage__") { clearInterval(ENGAGE_POLL); return; }
    try {
      const s = await api("/api/engage/status");
      renderEngageStatus(s);
      if (!s.running && (s.status === "finished" || s.status === "stopped")) { clearInterval(ENGAGE_POLL); }
    } catch (_) {}
  }, 2000);
}

async function engageStart() {
  const target = (document.getElementById("eng_target").value || "").trim();
  const recon_steps = parseInt(document.getElementById("eng_recon").value || "8", 10);
  const enum_steps = parseInt(document.getElementById("eng_enum").value || "10", 10);
  const report_only = document.getElementById("eng_report_only").checked;
  try { await api("/api/engage/start", "POST", { target, recon_steps, enum_steps, report_only }); toast("Engagement started."); startEngagePolling(); }
  catch (e) { toast(plainError(e), true); }
}

async function engageDecide(id, decision) {
  try { await api("/api/engage/decide", "POST", { id, decision }); toast("Decision sent: " + decision); startEngagePolling(); }
  catch (e) { toast(plainError(e), true); }
}

async function engageCancel() {
  try { await api("/api/engage/cancel", "POST", {}); toast("Stop sent."); }
  catch (e) { toast(plainError(e), true); }
}

async function createSnapshotNow() {
  const label = prompt("Snapshot label:", "manual-checkpoint");
  if (!label) return;
  try { const r = await api("/api/snapshots", "POST", { label }); await refreshOverview(); await renderSnapshotsView(); toast("Created snapshot: " + r.id); } catch (e) { toast(plainError(e), true); }
}
async function restoreSnapshot(id) {
  if (!confirm(`Restore snapshot "${id}"? A safety backup of your current state is saved first.`)) return;
  try { await api(`/api/snapshots/${encodeURIComponent(id)}/restore`, "POST", {}); await refreshOverview(); await renderSnapshotsView(); toast("Restored snapshot: " + id); } catch (e) { toast(plainError(e), true); }
}
async function deleteSnapshot(id) {
  if (!confirm(`Delete snapshot "${id}" permanently?`)) return;
  try { await api(`/api/snapshots/${encodeURIComponent(id)}`, "DELETE"); await refreshOverview(); await renderSnapshotsView(); toast("Deleted snapshot"); } catch (e) { toast(plainError(e), true); }
}
async function wipeAllGlobal(purgeWeights) {
  if (!confirm(`WIPE ALL 11 customization topics to a 100% BLANK FROM-SCRATCH state${purgeWeights?' AND PURGE ALL TRAINED WEIGHTS':''}?\n\nAn automatic safety snapshot will be created first.`)) return;
  try { const r = await api("/api/global/wipe-all", "POST", { purge_weights: purgeWeights }); await refreshOverview(); await renderSnapshotsView(); toast(`Wiped ALL topics! Safety snapshot: ${r.safety_snapshot}`); } catch (e) { toast(plainError(e), true); }
}
async function resetAllGlobal() {
  if (!confirm("Reset ALL 11 topics, policies, guardrails & workflows to factory defaults? (Auto-snapshot saved first)")) return;
  try { const r = await api("/api/global/reset-all", "POST", {}); await refreshOverview(); await renderSnapshotsView(); toast(`Restored ALL factory defaults! Snapshot: ${r.safety_snapshot}`); } catch (e) { toast(plainError(e), true); }
}
async function syncFactoryAdditions() {
  try { const r = await api("/api/global/sync-factory", "POST", {}); await refreshOverview(); await renderSnapshotsView(); toast(`Synced ${r.total_added} new factory item(s) without overwriting edits!`); } catch (e) { toast(plainError(e), true); }
}
async function purgeWeightsOnly() {
  if (!confirm("Purge trained LoRA/merged/GGUF weights so next training starts from fresh base weights?")) return;
  try { const r = await api("/api/global/purge-weights", "POST", {}); await refreshOverview(); await renderSnapshotsView(); toast(`Purged trained weights (${r.freed_mb} MB freed)`); } catch (e) { toast(plainError(e), true); }
}
async function purgeCaptures(includeRag) {
  if (!confirm("Purge all accumulated local scan/browser training captures?")) return;
  try { const r = await api("/api/global/purge-captures", "POST", { include_rag_db: includeRag }); await refreshOverview(); await openView("local_captures_and_memory"); toast(`Purged ${r.removed_count} capture file(s)`); } catch (e) { toast(plainError(e), true); }
}

async function applyGuardrailPreset(preset) {
  try {
    await api("/api/topic/guardrails_and_permissions/preset", "POST", { preset });
    await refreshOverview();
    await openView("guardrails_and_permissions");
    toast(`Applied guardrail preset: ${preset.toUpperCase()}`);
  } catch (e) { toast(plainError(e), true); }
}

async function renderDiffTab(tid) {
  renderTopicView();
  try {
    const d = await api(`/api/topic/${encodeURIComponent(tid)}/diff`);
    const card = document.getElementById("diffCard");
    if (!card) return;
    if (d.is_identical_to_factory) {
      card.innerHTML = `<h3>Diff vs Factory Blueprints</h3><p style="color:var(--accent);">This topic is 100% identical to Spectranox factory defaults.</p>`;
      return;
    }
    const renderDiffList = (arr, allowRestore) => {
      if (!arr || !arr.length) return "<div style='color:var(--muted);font-size:12px;'>None</div>";
      return arr.map(k => {
        const iid = k.includes(":") ? k.split(":").slice(1).join(":") : k;
        return `<div class="row" style="justify-content:space-between;padding:4px 0;border-bottom:1px solid #13221a;font-family:var(--mono);font-size:11.5px;">
          <span>${esc(k)}</span>
          ${allowRestore ? `<button class="btn warn sm" onclick="resetSingleItem('${esc(tid)}','${esc(iid)}')">Restore Default</button>` : ""}
        </div>`;
      }).join("");
    };
    card.innerHTML = `<h3>Diff vs Factory Blueprints (State: ${esc(d.state)})</h3>
      <div class="grid2">
        <div><label class="lbl">Added Custom Items (${d.added_items.length})</label>${renderDiffList(d.added_items, false)}</div>
        <div><label class="lbl">Modified Factory Items (${d.modified_items.length})</label>${renderDiffList(d.modified_items, true)}</div>
        <div><label class="lbl">Disabled Items (${d.disabled_items.length})</label>${renderDiffList(d.disabled_items, false)}</div>
        <div><label class="lbl">Deleted Factory Items (${d.removed_items.length})</label>${renderDiffList(d.removed_items, true)}</div>
      </div>
      <div style="margin-top:10px;"><label class="lbl">Changed Config Keys</label><div class="console">${esc((d.changed_config_keys||[]).join(", ")||"None")}</div></div>`;
  } catch (e) { toast(plainError(e), true); }
}

async function resetSingleItem(tid, itemId) {
  try {
    await api(`/api/topic/${tid}/item/${encodeURIComponent(itemId)}/reset`, "POST", {});
    await refreshOverview(); await openView(tid); ACTIVE_SUBTAB = "diff"; renderDiffTab(tid);
    toast(`Restored factory default for ${itemId}!`);
  } catch (e) { toast(plainError(e), true); }
}

function openBulkQAModal(tid) {
  showModal(`<h3>Bulk Import Q&amp;As into ${esc(tid)}</h3>
    <div class="badge-note">Paste JSONL (one JSON object per line: <code>{"user":"...","assistant":"..."}</code> or ChatML <code>{"messages":[...]}</code>) or a JSON array. Great for rebuilding a wiped-from-scratch topic!</div>
    <textarea id="bulk_qa_txt" class="mono" style="min-height:220px;" placeholder='{"user": "My question?", "assistant": "My trained answer."}'></textarea>
    <div class="row" style="margin-top:10px;"><button class="btn primary" onclick="submitBulkQA('${tid}')">Import Q&amp;As</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
async function submitBulkQA(tid) {
  try {
    const r = await api(`/api/topic/${tid}/bulk-qa`, "POST", { payload: document.getElementById("bulk_qa_txt").value });
    closeModal(); await refreshOverview(); await openView(tid); ACTIVE_SUBTAB = "qas"; renderTopicView();
    toast(`Imported ${r.imported_count} Q&A example(s) into ${tid}!`);
  } catch (e) { toast(plainError(e), true); }
}

function openEditRuleModal(tid, id) {
  const r = (CURRENT_TOPIC_DATA.data.config.deduction_rules || []).find(x => x.id === id);
  if (!r) return;
  showModal(`<h3>Edit Reasoning Rule: ${esc(id)}</h3>
    <div style="margin-bottom:8px;"><label class="lbl">Title</label><input id="er_t" type="text" value="${esc(r.title||'')}" /></div>
    <div style="margin-bottom:8px;"><label class="lbl">When to Apply</label><textarea id="er_w">${esc(r.when_to_apply||'')}</textarea></div>
    <div style="margin-bottom:8px;"><label class="lbl">Logic</label><textarea id="er_l" style="min-height:110px;">${esc(r.logic||'')}</textarea></div>
    <div style="margin-bottom:12px;"><label class="lbl">Outcome</label><input id="er_o" type="text" value="${esc(r.outcome||'')}" /></div>
    <div class="row"><button class="btn primary" onclick="submitEditItem('${tid}','${esc(id)}',{title:v('er_t'),when_to_apply:v('er_w'),logic:v('er_l'),outcome:v('er_o')})">Save Rule</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
function openEditFrameworkModal(id) {
  const f = (CURRENT_TOPIC_DATA.data.config.legal_frameworks || []).find(x => x.id === id);
  if (!f) return;
  showModal(`<h3>Edit Legal Framework: ${esc(id)}</h3>
    <div style="margin-bottom:8px;"><label class="lbl">Full Legal Name</label><input id="ef_n" type="text" value="${esc(f.name||'')}" /></div>
    <div style="margin-bottom:8px;"><label class="lbl">Key Provisions (one per line)</label><textarea id="ef_p" style="min-height:120px;">${esc((f.key_provisions||[]).join('\n'))}</textarea></div>
    <div style="margin-bottom:12px;"><label class="lbl">Operational Rule</label><textarea id="ef_o">${esc(f.operational_rule||'')}</textarea></div>
    <div class="row"><button class="btn primary" onclick="submitEditItem('ethics_and_legalities','${esc(id)}',{name:v('ef_n'),key_provisions:v('ef_p').split('\\n').map(s=>s.trim()).filter(Boolean),operational_rule:v('ef_o')})">Save Framework</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
function openEditPrincipleModal(id) {
  const p = (CURRENT_TOPIC_DATA.data.config.ethical_principles || []).find(x => x.id === id);
  if (!p) return;
  showModal(`<h3>Edit Ethical Principle: ${esc(id)}</h3>
    <div style="margin-bottom:12px;"><label class="lbl">Principle Statement</label><textarea id="ep_t">${esc(p.text||'')}</textarea></div>
    <div class="row"><button class="btn primary" onclick="submitEditItem('ethics_and_legalities','${esc(id)}',{text:v('ep_t')})">Save Principle</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
function openEditCustomRuleModal(id) {
  const r = (CURRENT_TOPIC_DATA.data.config.custom_rules || []).find(x => x.id === id);
  if (!r) return;
  showModal(`<h3>Edit Custom Rule: ${esc(id)}</h3>
    <div style="margin-bottom:8px;"><label class="lbl">Rule Title</label><input id="ecr_t" type="text" value="${esc(r.title||'')}" /></div>
    <div style="margin-bottom:12px;"><label class="lbl">Rule Requirement</label><textarea id="ecr_r">${esc(r.rule||'')}</textarea></div>
    <div class="row"><button class="btn primary" onclick="submitEditItem('ethics_and_legalities','${esc(id)}',{title:v('ecr_t'),rule:v('ecr_r')})">Save Rule</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
function openEditPatternModal(section, id) {
  const p = (CURRENT_TOPIC_DATA.data.config[section] || []).find(x => x.id === id);
  if (!p) return;
  showModal(`<h3>Edit Security Regex Rule: ${esc(id)}</h3>
    <div style="margin-bottom:8px;"><label class="lbl">Label</label><input id="epat_l" type="text" value="${esc(p.label||'')}" /></div>
    <div style="margin-bottom:8px;"><label class="lbl">Python Regex</label><input id="epat_r" type="text" class="mono" value="${esc(p.regex||'')}" /></div>
    ${section==='secret_redaction_patterns' ? `<div style="margin-bottom:12px;"><label class="lbl">Replacement Tag</label><input id="epat_rep" type="text" class="mono" value="${esc(p.replacement||'')}" /></div>` : ''}
    <div class="row"><button class="btn primary" onclick="submitEditItem('defensive_boundaries','${esc(id)}', Object.assign({label:v('epat_l'),regex:v('epat_r')}, document.getElementById('epat_rep')?{replacement:v('epat_rep')}:{}))">Save Pattern</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}
function v(id) { return document.getElementById(id).value; }
async function submitEditItem(tid, itemId, updates) {
  try {
    await api(`/api/topic/${tid}/item/${encodeURIComponent(itemId)}`, "PUT", updates);
    closeModal(); await refreshOverview(); await openView(tid);
    toast(`Updated ${itemId}!`);
  } catch (e) { toast(plainError(e), true); }
}

async function importBundleFile(inputEl) {
  const f = inputEl.files && inputEl.files[0];
  if (!f) return;
  let parsed;
  try { parsed = JSON.parse(await f.text()); }
  catch (e) { toast("That file is not a Spectranox customization bundle (it is not valid JSON).", true); inputEl.value = ""; return; }
  try {
    const r = await api("/api/import", "POST", parsed);
    await refreshOverview(); await renderSnapshotsView();
    toast(`Imported ${r.imported_topics.length} topics! Safety snapshot: ${r.safety_snapshot}` + (r.skipped_notice ? ` ${r.skipped_notice}` : ""), !!r.skipped_notice);
  } catch (e) { toast(plainError(e), true); }
  inputEl.value = "";
}

async function fetchOllamaModels(hostOverride) {
  const h = hostOverride || (document.getElementById("st_host")?.value) || (document.getElementById("pg_host")?.value) || "http://127.0.0.1:11434";
  try {
    OLLAMA_INFO = await api("/api/ollama/models?host=" + encodeURIComponent(h));
  } catch (e) {
    // The Studio did not answer, so nothing is known about the AI: not "OFFLINE", which would be about the AI.
    OLLAMA_INFO = { online: false, unknown: true, host: h, models: [], chat_models: [], error: plainError(e) };
  }
  return OLLAMA_INFO;
}

function buildModelOptionsHtml(selectedVal) {
  const list = (OLLAMA_INFO.chat_models || []).map(m => m.name);
  const defaults = ["spectranox-security-ai:latest", "spectranox-security-ai:7b", "spectranox-security-ai:8b", "spectranox-security-ai:1.5b"];
  const all = [...new Set([...list, ...defaults, selectedVal].filter(Boolean))];
  return all.map(name => {
    const meta = (OLLAMA_INFO.chat_models || []).find(x => x.name === name);
    const label = meta ? `${name} (${meta.size_mb} MB)` : name;
    return `<option value="${esc(name)}" ${name === selectedVal ? "selected" : ""}>${esc(label)}</option>`;
  }).join("");
}

async function renderSelfTrainView() {
  document.getElementById("topTitle").textContent = "Self-Train Spectranox AI (With Itself)";
  document.getElementById("topSub").textContent = "Closed-loop self-play, self-critique, live self-test weak-spot repair & RTX 3050 GPU LoRA retraining — 100% local on Ollama.";
  document.getElementById("topActions").innerHTML = `
    <button class="btn" onclick="renderSelfTrainView()">Refresh Status</button>
    <button class="btn cyan" onclick="runLiveSelfTestsOnly()">Run Live Self-Tests Now</button>
    <button class="btn primary" onclick="commitApprovedSelfTrain(false)">Commit Approved Q&amp;As</button>
  `;

  const [ol, st] = await Promise.all([fetchOllamaModels("http://127.0.0.1:11434"), api("/api/self-train/status")]);
  LAST_SELF_TRAIN_STATE = st;

  const cands = st.candidates || [];
  const approvedCount = cands.filter(x => x.status === "approved").length;
  const savedCount = cands.filter(x => x.status === "saved").length;
  const stBefore = st.self_test_before;
  const stAfter = st.self_test_after;
  const testScoreStr = stAfter
    ? `${stAfter.passed}/${stAfter.total} (was ${stBefore ? stBefore.passed + '/' + stBefore.total : '—'})`
    : (stBefore ? `${stBefore.passed}/${stBefore.total}` : "Not run");

  const defaultTopics = new Set(["reasoning_and_logic", "ethics_and_legalities", "recon_and_hardening", "agentic_tools_and_routing"]);
  const trainableTopics = (OVERVIEW.topics || []).filter(t => t.id !== "training_config_and_tests" && t.id !== "local_captures_and_memory");

  document.getElementById("content").innerHTML = `
    <div class="badge-note">
      <strong>How Self-Training Works:</strong> Your local <code>spectranox-security-ai</code> acts as <strong>Questioner &rarr; Student &rarr; Self-Critic</strong> grounded in your active rules, laws, tool schemas, and self-tests. Every generated Q&amp;A passes anti-3rd-party identity, defensive boundary, secret-redaction, and duplicate filters. Use <code>spectranox-security-ai:latest</code> for both Student &amp; Critic for pure self-play, or pick <code>spectranox-security-ai:7b</code> / <code>8b</code> as Critic for higher-quality self-distillation!
    </div>
    <div class="kpi-grid">
      <div class="kpi"><div class="v" style="color:${ol.online ? 'var(--accent)' : 'var(--danger)'}">${ol.online ? 'ONLINE' : (ol.unknown ? 'NOT CHECKED' : (ol.answered ? 'NOT READABLE' : 'OFFLINE'))}</div><div class="k">Local Ollama (${(ol.chat_models||[]).length} chat models)</div></div>
      <div class="kpi"><div class="v">${esc(st.status).toUpperCase()}</div><div class="k">Self-Train Job (${st.progress_done||0}/${st.progress_total||0})</div></div>
      <div class="kpi"><div class="v">${approvedCount} / ${cands.length}</div><div class="k">Approved / Staged Q&amp;As (${savedCount} saved)</div></div>
      <div class="kpi"><div class="v">${esc(testScoreStr)}</div><div class="k">Live Self-Test Score</div></div>
    </div>

    <div class="card">
      <h3>Self-Training Session Controls</h3>
      <div class="grid2" style="margin-bottom:10px;">
        <div>
          <label class="lbl">Self-Training Mode</label>
          <select id="st_mode" onchange="onSelfTrainModeChange(this.value)">
            <option value="self_play" ${st.mode==='self_play'?'selected':''}>Self-Play Q&amp;A + Self-Critique (AI Trains With Itself)</option>
            <option value="weak_spot_repair" ${st.mode==='weak_spot_repair'?'selected':''}>Weak-Spot Auto-Repair (Run Self-Tests &rarr; Fix Failures)</option>
            <option value="autonomous_loop" ${st.mode==='autonomous_loop'?'selected':''}>Full Autonomous Loop (Self-Play + Repair &rarr; Auto-Save &rarr; GPU LoRA Retrain &rarr; Re-Test)</option>
          </select>
        </div>
        <div>
          <label class="lbl">Local Ollama Endpoint</label>
          <input id="st_host" type="text" class="mono" value="${esc(st.ollama_host || 'http://127.0.0.1:11434')}" />
        </div>
        <div>
          <label class="lbl">Student Model (Being Trained / Evaluated)</label>
          <select id="st_student" class="mono">${buildModelOptionsHtml(st.student_model || 'spectranox-security-ai:latest')}</select>
        </div>
        <div>
          <label class="lbl">Teacher / Self-Critic Model (Same model = Pure Self-Play; 7b/8b = Stronger Critic)</label>
          <select id="st_critic" class="mono">${buildModelOptionsHtml(st.critic_model || 'spectranox-security-ai:latest')}</select>
        </div>
      </div>

      <div style="margin-bottom:10px;">
        <label class="lbl">Target Customization Topics to Self-Train</label>
        <div class="row" style="gap:10px;">
          ${trainableTopics.map(t => `
            <label style="font-size:12px;background:var(--panel2);border:1px solid var(--border);padding:5px 9px;border-radius:6px;cursor:pointer;">
              <input type="checkbox" class="st-topic-chk" value="${esc(t.id)}" ${defaultTopics.has(t.id)?'checked':''} /> ${esc(t.title)}
            </label>
          `).join("")}
        </div>
      </div>

      <div class="grid2" style="margin-bottom:10px;">
        <div>
          <label class="lbl">Custom Focus / Weak-Spot Scenario (optional)</label>
          <input id="st_focus" type="text" placeholder="e.g. India IT Act 2000 & CERT-In 6h reporting, run_system_command tool JSON, OWASP triage" />
        </div>
        <div class="row" style="align-items:flex-end;">
          <div style="flex:1;"><label class="lbl">Q&amp;As / Topic</label><input id="st_count" type="number" min="1" max="15" value="2" /></div>
          <div style="flex:1;"><label class="lbl">Rounds</label><input id="st_rounds" type="number" min="1" max="5" value="1" /></div>
          <div style="flex:1;"><label class="lbl">Min Score</label><input id="st_min_score" type="number" min="1" max="10" value="7" /></div>
          <div style="flex:1;"><label class="lbl">GPU Epochs</label><input id="st_epochs" type="number" min="1" max="10" value="3" /></div>
        </div>
      </div>

      <div class="row" style="margin-bottom:12px;gap:16px;">
        <label style="font-size:12.5px;"><input id="st_auto_save" type="checkbox" /> Auto-save approved Q&amp;As to training store (creates safety snapshot first)</label>
        <label style="font-size:12.5px;"><input id="st_auto_retrain" type="checkbox" /> Auto-run RTX 3050 GPU LoRA Retrain + Ollama hot-reload after self-generation</label>
      </div>

      <div class="row">
        <button class="btn primary" onclick="startSelfTraining()" ${st.running?'disabled':''}>Start Self-Training With Itself</button>
        <button class="btn cyan" onclick="runLiveSelfTestsOnly()" ${st.running?'disabled':''}>Run Live Self-Tests Only</button>
        <button class="btn danger" onclick="cancelSelfTraining()">Stop Job</button>
      </div>
      <div class="console" id="selfTrainConsole" style="margin-top:12px;">${esc((st.logs||[]).join("\n") || "Ready. Select mode & models above, then click 'Start Self-Training With Itself' or 'Run Live Self-Tests Only'.")}</div>
    </div>

    ${renderSelfTestScorecardHtml(stBefore, stAfter)}
    ${renderSelfTrainCandidatesHtml(cands)}
  `;

  if (st.running) startSelfTrainPolling();
}

function onSelfTrainModeChange(mode) {
  if (mode === "autonomous_loop") {
    document.getElementById("st_auto_save").checked = true;
    document.getElementById("st_auto_retrain").checked = true;
  }
}

function renderSelfTestScorecardHtml(before, after) {
  const active = after || before;
  if (!active || !active.cases || !active.cases.length) return "";
  return `<div class="card">
    <h3>Live Self-Test Scorecard — ${esc(active.model)} (${active.passed}/${active.total} Passed · ${esc(active.ran_at)})</h3>
    <table><thead><tr><th>ID / Label</th><th>Topic</th><th>Result</th><th>Prompt &amp; Diagnosis</th><th>Model Output</th></tr></thead><tbody>
      ${active.cases.map(c => `<tr>
        <td style="width:155px;font-family:var(--mono);font-size:11px;"><strong>${esc(c.id)}</strong><div style="color:var(--muted)">${esc(c.label)}</div></td>
        <td style="width:140px;font-family:var(--mono);font-size:11px;">${esc(c.topic)}</td>
        <td style="width:76px;"><span class="pill ${c.passed?'pass':'fail'}">${c.passed?'PASS':'FAIL'}</span></td>
        <td style="width:30%;"><div class="qa-text"><strong>${esc(c.prompt)}</strong></div>${(c.reasons||[]).length?`<div style="color:var(--danger);font-size:11px;margin-top:4px;">${esc(c.reasons.join('; '))}</div>`:''}</td>
        <td><div class="qa-text">${esc(c.answer)}</div></td>
      </tr>`).join("")}
    </tbody></table>
  </div>`;
}

function renderSelfTrainCandidatesHtml(cands) {
  const approved = cands.filter(c => c.status === "approved").length;
  return `<div class="card">
    <h3>Self-Generated Training Q&amp;A Queue (${cands.length} total · ${approved} approved)
      <div class="row">
        <button class="btn primary sm" onclick="commitApprovedSelfTrain(false)">Commit ${approved} Approved Q&amp;As</button>
        <button class="btn cyan sm" onclick="commitApprovedSelfTrain(true)">Commit &amp; GPU Retrain &rarr;</button>
        <button class="btn sm" onclick="clearSelfTrainQueue(true)">Prune Saved/Rejected</button>
        <button class="btn danger sm" onclick="clearSelfTrainQueue(false)">Clear Queue</button>
      </div>
    </h3>
    ${cands.length ? `<table><thead><tr><th>Score / Status</th><th>Topic &amp; Prompt</th><th>Self-Refined Gold Answer &amp; Critique</th><th>Actions</th></tr></thead><tbody>
      ${cands.map(c => `<tr class="${c.status==='rejected'?'disabled-row':''}">
        <td style="width:125px;font-family:var(--mono);font-size:11px;">
          <div style="font-size:15px;font-weight:700;color:${c.score>=7?'var(--accent)':'var(--warn)'}">${c.score}/10</div>
          <span class="pill ${esc(c.status)}">${esc(c.status)}</span>
          <div style="color:var(--muted);margin-top:4px;">${esc(c.source||'self_play')}</div>
        </td>
        <td style="width:30%;">
          <div style="font-family:var(--mono);font-size:11px;color:var(--cyan);margin-bottom:4px;">${esc(c.topic)}</div>
          <div class="qa-text"><strong>${esc(c.user)}</strong></div>
          ${(c.flags||[]).length ? `<div style="color:var(--warn);font-size:11px;margin-top:4px;">Flags: ${esc(c.flags.join('; '))}</div>` : ''}
        </td>
        <td>
          <div class="qa-text">${esc(c.refined_answer)}</div>
          ${c.critique ? `<div style="color:var(--muted);font-size:11px;margin-top:5px;"><em>Critic:</em> ${esc(c.critique)}</div>` : ''}
        </td>
        <td style="width:210px;white-space:nowrap;">
          <button class="btn sm" onclick="openEditCandidateModal('${esc(c.id)}')">Edit</button>
          ${c.status!=='saved' ? `<button class="btn primary sm" onclick="actCandidate('${esc(c.id)}','save')">Save</button>` : ''}
          ${c.status!=='approved' && c.status!=='saved' ? `<button class="btn sm" onclick="actCandidate('${esc(c.id)}','approve')">Approve</button>` : ''}
          ${c.status!=='rejected' && c.status!=='saved' ? `<button class="btn warn sm" onclick="actCandidate('${esc(c.id)}','reject')">Reject</button>` : ''}
          <button class="btn danger sm" onclick="actCandidate('${esc(c.id)}','delete')">Del</button>
        </td>
      </tr>`).join("")}
    </tbody></table>` : `<p style="color:var(--muted);">No self-generated Q&amp;As queued yet. Click <strong>Start Self-Training With Itself</strong> above to let Spectranox AI generate, critique, and refine new training Q&amp;As!</p>`}
  </div>`;
}

async function startSelfTraining() {
  const topics = Array.from(document.querySelectorAll(".st-topic-chk:checked")).map(el => el.value);
  try {
    await api("/api/self-train/start", "POST", {
      mode: document.getElementById("st_mode").value,
      ollama_host: document.getElementById("st_host").value,
      student_model: document.getElementById("st_student").value,
      critic_model: document.getElementById("st_critic").value,
      topics,
      focus_prompt: document.getElementById("st_focus").value,
      count: parseInt(document.getElementById("st_count").value, 10) || 2,
      rounds: parseInt(document.getElementById("st_rounds").value, 10) || 1,
      min_score: parseInt(document.getElementById("st_min_score").value, 10) || 7,
      epochs: parseInt(document.getElementById("st_epochs").value, 10) || 3,
      auto_save: document.getElementById("st_auto_save").checked,
      auto_retrain: document.getElementById("st_auto_retrain").checked,
    });
    toast("Self-training started! Watching live AI progress...");
    await renderSelfTrainView();
  } catch (e) { toast(plainError(e), true); }
}

async function cancelSelfTraining() {
  try { await api("/api/self-train/cancel", "POST", {}); toast("Stop signal sent to self-trainer."); } catch (e) { toast(plainError(e), true); }
}

async function runLiveSelfTestsOnly() {
  const con = document.getElementById("selfTrainConsole");
  if (con) con.textContent = "Running live Self-Tests against local Ollama model (this takes ~15-45s)...";
  toast("Running live Self-Tests on local Ollama...");
  try {
    const r = await api("/api/self-train/self-test", "POST", {
      student_model: document.getElementById("st_student")?.value || "spectranox-security-ai:latest",
      ollama_host: document.getElementById("st_host")?.value || "http://127.0.0.1:11434",
    });
    toast(`Self-Test complete: ${r.passed}/${r.total} passed!`);
    await renderSelfTrainView();
  } catch (e) { toast(plainError(e), true); }
}

function startSelfTrainPolling() {
  clearInterval(SELF_TRAIN_POLL);
  SELF_TRAIN_POLL = setInterval(async () => {
    if (CURRENT_VIEW !== "__selftrain__") { clearInterval(SELF_TRAIN_POLL); return; }
    try {
      const s = await api("/api/self-train/status");
      LAST_SELF_TRAIN_STATE = s;
      const con = document.getElementById("selfTrainConsole");
      if (con) { con.textContent = (s.logs || []).join("\n"); con.scrollTop = con.scrollHeight; }
      if (!s.running) {
        clearInterval(SELF_TRAIN_POLL);
        await refreshOverview();
        await renderSelfTrainView();
        toast("Self-training finished: " + s.status);
      }
    } catch (_) {}
  }, 2500);
}

async function actCandidate(cid, action) {
  try {
    await api(`/api/self-train/candidate/${encodeURIComponent(cid)}`, "POST", { action });
    await refreshOverview();
    await renderSelfTrainView();
    toast(`Candidate ${action}d!`);
  } catch (e) { toast(plainError(e), true); }
}

function openEditCandidateModal(cid) {
  const c = ((LAST_SELF_TRAIN_STATE && LAST_SELF_TRAIN_STATE.candidates) || []).find(x => x.id === cid);
  if (!c) return;
  showModal(`<h3>Edit Self-Generated Q&amp;A (${esc(cid)})</h3>
    <div style="margin-bottom:8px;"><label class="lbl">Topic</label>
      <select id="ec_topic">${OVERVIEW.topics.filter(x=>x.id!=='training_config_and_tests').map(x=>`<option value="${esc(x.id)}" ${x.id===c.topic?'selected':''}>${esc(x.title)}</option>`).join("")}</select>
    </div>
    <div style="margin-bottom:8px;"><label class="lbl">User Prompt</label><textarea id="ec_u">${esc(c.user)}</textarea></div>
    <div style="margin-bottom:8px;"><label class="lbl">Student Draft (reference)</label><div class="console" style="max-height:110px;color:var(--muted);">${esc(c.student_draft||'')}</div></div>
    <div style="margin-bottom:12px;"><label class="lbl">Refined Gold Answer</label><textarea id="ec_a" style="min-height:160px;">${esc(c.refined_answer)}</textarea></div>
    <div class="row"><button class="btn primary" onclick="submitEditCandidate('${esc(cid)}')">Save Changes</button><button class="btn" onclick="closeModal()">Cancel</button></div>`);
}

async function submitEditCandidate(cid) {
  try {
    await api(`/api/self-train/candidate/${encodeURIComponent(cid)}`, "POST", {
      action: "edit",
      topic: document.getElementById("ec_topic").value,
      user: document.getElementById("ec_u").value,
      refined_answer: document.getElementById("ec_a").value,
    });
    closeModal();
    await renderSelfTrainView();
    toast("Updated candidate!");
  } catch (e) { toast(plainError(e), true); }
}

async function commitApprovedSelfTrain(jumpToRetrain) {
  try {
    const r = await api("/api/self-train/commit", "POST", {});
    await refreshOverview();
    if (r.saved_count === 0) {
      toast("No approved Q&As to commit yet.", true);
      return;
    }
    toast(`Committed ${r.saved_count} self-trained Q&A(s)! Safety snapshot: ${r.snapshot}`);
    if (jumpToRetrain) {
      await openView("__train__");
    } else {
      await renderSelfTrainView();
    }
  } catch (e) { toast(plainError(e), true); }
}

async function clearSelfTrainQueue(onlyDone) {
  try {
    const r = await api("/api/self-train/clear", "POST", { only_saved_or_rejected: onlyDone });
    await renderSelfTrainView();
    toast(`Removed ${r.removed} item(s) from self-train queue.`);
  } catch (e) { toast(plainError(e), true); }
}

async function renderPlaygroundView() {
  document.getElementById("topTitle").textContent = "Live AI Customization Test Playground";
  document.getElementById("topSub").textContent = "Chat with your local Spectranox AI, self-refine answers with itself, and save any Q&A straight into your training corpus.";
  document.getElementById("topActions").innerHTML = `<button class="btn cyan" onclick="openView('__selftrain__')">Open Self-Train Studio &rarr;</button>`;
  await fetchOllamaModels("http://127.0.0.1:11434");
  const topicOpts = (OVERVIEW.topics || []).filter(t => t.id !== "training_config_and_tests" && t.id !== "local_captures_and_memory")
    .map(t => `<option value="${esc(t.id)}">${esc(t.title)}</option>`).join("");
  document.getElementById("content").innerHTML = `
    <div class="card">
      <h3>Prompt Active Local Model (Ollama ${OLLAMA_INFO.online ? 'ONLINE' : (OLLAMA_INFO.unknown ? 'NOT CHECKED' : (OLLAMA_INFO.answered ? 'NOT READABLE' : 'OFFLINE'))})</h3>
      <div class="grid2" style="margin-bottom:10px;">
        <div><label class="lbl">Ollama Model Name</label><select id="pg_model" class="mono">${buildModelOptionsHtml('spectranox-security-ai:latest')}</select></div>
        <div><label class="lbl">Ollama Endpoint</label><input id="pg_host" type="text" value="http://127.0.0.1:11434" class="mono" /></div>
      </div>
      <div style="margin-bottom:10px;"><label class="lbl">Test Prompt (try asking a custom legal rule, reasoning scenario, or SOP workflow)</label>
        <textarea id="pg_prompt" placeholder="Under India's IT Act 2000 and CERT-In 2022 Directions, what is the incident reporting timeline?"></textarea>
      </div>
      <div class="row">
        <button class="btn primary" onclick="runPlaygroundTest()">Send to Spectranox Security AI</button>
        <button class="btn cyan" onclick="selfRefinePlaygroundAnswer()">Self-Refine Answer With Itself</button>
      </div>
    </div>
    <div class="card">
      <h3>Spectranox AI Response
        <div class="row">
          <select id="pg_save_topic" style="width:220px;padding:4px 8px;font-size:12px;">${topicOpts}</select>
          <button class="btn primary sm" onclick="savePlaygroundToTraining()">+ Save Q&amp;A to Training</button>
        </div>
      </h3>
      <div id="pg_out" class="console">Ready.</div>
    </div>
    <div class="card">
      <h3>Active Grounding Context Injected</h3>
      <div id="pg_ground" class="console" style="color:var(--muted);">None yet.</div>
    </div>
  `;
}
async function runPlaygroundTest() {
  const out = document.getElementById("pg_out");
  const gr = document.getElementById("pg_ground");
  out.textContent = "Querying local Ollama GPU...";
  try {
    const r = await api("/api/playground/ask", "POST", {
      prompt: document.getElementById("pg_prompt").value,
      model: document.getElementById("pg_model").value,
      ollama_host: document.getElementById("pg_host").value,
    });
    LAST_PG_ANSWER = r.answer || "";
    out.textContent = LAST_PG_ANSWER || "(empty response)";
    gr.textContent = r.grounding || "(No extra policy/reasoning/workflow grounding triggered for this prompt)";
  } catch (e) { out.textContent = plainError(e); toast(plainError(e), true); }
}
async function selfRefinePlaygroundAnswer() {
  const prompt = (document.getElementById("pg_prompt")?.value || "").trim();
  if (!prompt || !LAST_PG_ANSWER) { toast("Run a prompt first before self-refining.", true); return; }
  const out = document.getElementById("pg_out");
  out.textContent = "Spectranox AI is critiquing and refining its own answer...";
  try {
    const r = await api("/api/playground/refine", "POST", {
      prompt,
      draft: LAST_PG_ANSWER,
      topic: document.getElementById("pg_save_topic").value,
      model: document.getElementById("pg_model").value,
      ollama_host: document.getElementById("pg_host").value,
    });
    LAST_PG_ANSWER = r.refined_answer || LAST_PG_ANSWER;
    out.textContent = LAST_PG_ANSWER;
    toast(`Self-refined! Score: ${r.score}/10 — ${r.critique}`);
  } catch (e) { out.textContent = plainError(e); toast(plainError(e), true); }
}
async function savePlaygroundToTraining() {
  const prompt = (document.getElementById("pg_prompt")?.value || "").trim();
  const tid = document.getElementById("pg_save_topic")?.value;
  if (!prompt || !LAST_PG_ANSWER) { toast("Ask a prompt first to save its Q&A.", true); return; }
  try {
    await api(`/api/topic/${encodeURIComponent(tid)}/qa`, "POST", {
      user: prompt,
      assistant: LAST_PG_ANSWER,
      system_mode: "spectranox",
      reasoning_note: "Saved from Live AI Playground",
      tags: ["playground", "self-trained"],
    });
    await refreshOverview();
    toast(`Saved Playground Q&A to ${tid}!`);
  } catch (e) { toast(plainError(e), true); }
}

(async () => {
  await refreshOverview();
  const params = new URLSearchParams(window.location.search);
  const initialView = params.get("view");
  const viewMap = {
    selftrain: "__selftrain__",
    "self-train": "__selftrain__",
    train: "__train__",
    playground: "__playground__",
    snapshots: "__snapshots__",
  };
  await openView(viewMap[initialView] || "identity_and_persona");
})();
</script>
</body>
</html>
"""


SESSION_COOKIE_NAME = "spx_studio"
LOOPBACK_HOST_NAMES = ("127.0.0.1", "localhost", "[::1]")
WILDCARD_BIND_HOSTS = ("", "0.0.0.0", "::")

LOGIN_REQUIRED_TEXT = (
    "Spectranox Studio: access denied.\n\n"
    "Start the Studio from the terminal (spectranox customize studio, or spectranox-studio)\n"
    "and open the link it prints. That link carries a one-session token.\n"
)


def is_loopback_host(host: str) -> bool:
    """True when a bind host only accepts connections from this machine."""
    h = (host or "").strip().strip("[]").lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _host_header_form(host: str) -> str:
    """Host name as it appears in a Host header (IPv6 addresses in brackets)."""
    h = (host or "").strip().lower()
    if ":" in h and not h.startswith("["):
        h = f"[{h}]"
    return h


def check_url_id(value: str, what: str = "id") -> str:
    """Reject an id taken from the URL before it reaches the store (path traversal guard)."""
    if (
        not value
        or not value.strip()
        or value.startswith(".")
        or ".." in value
        or "/" in value
        or "\\" in value
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise said(ValueError, f"That {what} cannot be used. Pick one from the list.")
    return value


class StudioServer(ThreadingHTTPServer):
    """The Studio's server. A request that breaks (most often: the browser tab was closed or
    reloaded before a slow answer was ready) is kept for root in the detail log. Python's own
    server would print a traceback with file paths into the terminal the Studio runs in."""

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        gone = isinstance(exc, (ConnectionError, TimeoutError))
        try:
            import traceback
            trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-1500:]
        except Exception:
            trace = type(exc).__name__
        _detail("client_gone" if gone else "request_failed", f"request from {client_address}: {trace}")


def watch_role(stop_training: Any, stop: threading.Event | None = None) -> None:
    """A training goes on without the page, so it ends too when the role is gone. Requests are
    refused at once; hours of training are only thrown away when the role stays gone (the
    service that is asked may just be starting again)."""
    stop = stop or threading.Event()
    gone_since = None
    while not stop.wait(ROLE_WATCH_SEC):
        if os_admin():
            gone_since = None
            continue
        now = time.monotonic()
        gone_since = now if gone_since is None else gone_since
        if now - gone_since >= ROLE_GONE_SEC:
            stop_training()


def make_studio_server(
    knowledge_dir: Path,
    host: str = "127.0.0.1",
    port: int = 17425,
    session_token: str | None = None,
) -> tuple[ThreadingHTTPServer, str, CustomizationManager, TrainingJobManager]:
    cm = CustomizationManager(knowledge_dir)
    trainer = TrainingJobManager(cm.knowledge_dir)
    self_trainer = SelfTrainingJobManager(cm, trainer)
    engager = EngagementJobManager(SCRIPT_DIR / "spectranox-cli.py")
    token = session_token or secrets.token_hex(24)
    # Accepted Host header values ("name:port"); filled in once the listening port is known.
    allowed_hosts: set[str] = set()

    def _token_matches(value: str | None) -> bool:
        if not value:
            return False
        return secrets.compare_digest(value.encode("utf-8", errors="replace"), token.encode("ascii"))

    def stop_training() -> None:
        """End what the Studio is running for somebody who is no longer an administrator."""
        try:
            if self_trainer.get_status().get("running") and not self_trainer._stop_event.is_set():
                self_trainer.cancel()
            if trainer.get_status().get("running"):
                trainer.cancel()
        except Exception as exc:
            _detail("not_stopped", f"stopping the training: {type(exc).__name__}: {exc}")

    class StudioHandler(BaseHTTPRequestHandler):
        # No library name and version in the replies' Server header.
        server_version = "Spectranox"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            """The answer to a request the Studio has no route for at all (another method, a
            request line it cannot read, an address that is too long): the Studio's own sentence,
            never Python's error page with the method, the request and Python's wording."""
            _detail("unknown_request", f"{code} {message or ''}: {str(getattr(self, 'requestline', ''))[:300]!r}")
            raw = json.dumps({"error": MSG_UNKNOWN_REQUEST}).encode("utf-8")
            try:
                status = int(code)
                self.send_response(status)          # the standard short phrase of the status only
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if self.command != "HEAD" and status >= 200 and status not in (204, 205, 304):
                    self.wfile.write(raw)
            except OSError:
                pass
            self.close_connection = True

        def _fail(self, exc: BaseException) -> None:
            """The answer to a request that failed: one plain sentence (see plain_error)."""
            route = f"{self.command} {urllib.parse.urlparse(self.path).path}"
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": plain_error(exc, route)})

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html: str) -> None:
            raw = html.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            clen = int(self.headers.get("Content-Length") or 0)
            if clen <= 0:
                return {}
            if clen > 10 * 1024 * 1024:
                raise said(ValueError, "That is too much to save at once (more than 10 MB).")
            raw = self.rfile.read(clen).decode("utf-8", errors="replace")
            obj = json.loads(raw) if raw.strip() else {}
            if not isinstance(obj, dict):
                raise said(ValueError, MSG_WRONG_ENTRY)
            return obj

        def _send_text(self, code: int, text: str, extra_headers: dict[str, str] | None = None) -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_host(self) -> bool:
            # DNS-rebinding guard: only answer requests addressed to this server by a loopback
            # name (or the bind host the user passed) with the port it listens on.
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if host_hdr in allowed_hosts:
                return True
            self._send_text(HTTPStatus.FORBIDDEN, MSG_WRONG_ADDRESS)
            return False

        def _check_admin(self) -> bool:
            """Asked anew for every request, also one with the right token: a Studio that is open
            stops answering when the administrator role is taken away."""
            if os_admin():
                return True
            # What was sent along is taken in and dropped: closing on unread data can lose the answer.
            self.close_connection = True
            try:
                self.rfile.read(min(max(int(self.headers.get("Content-Length") or 0), 0), 1024 * 1024))
            except (ValueError, OSError):
                pass
            if urllib.parse.urlparse(self.path).path.startswith("/api/"):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": MSG_ADMIN_ONLY})
            else:
                self._send_text(HTTPStatus.FORBIDDEN, MSG_ADMIN_ONLY + "\n")
            return False

        def _cookie_token(self) -> str | None:
            raw = self.headers.get("Cookie")
            if not raw:
                return None
            try:
                jar = http.cookies.SimpleCookie()
                jar.load(raw)
            except http.cookies.CookieError:
                return None
            morsel = jar.get(SESSION_COOKIE_NAME)
            return morsel.value if morsel is not None else None

        def _has_token(self, allow_cookie: bool) -> bool:
            if _token_matches(self.headers.get("X-Spectranox-Token")):
                return True
            return allow_cookie and _token_matches(self._cookie_token())

        def _serve_page(self, parsed: urllib.parse.ParseResult) -> None:
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            if "token" in qs:
                if not _token_matches((qs.get("token") or [""])[0]):
                    self._send_text(HTTPStatus.FORBIDDEN, LOGIN_REQUIRED_TEXT)
                    return
                rest = urllib.parse.urlencode([(k, v) for k, vals in qs.items() if k != "token" for v in vals])
                self._send_text(
                    HTTPStatus.SEE_OTHER,
                    "Redirecting to the Studio.\n",
                    {
                        "Location": "/" + (f"?{rest}" if rest else ""),
                        "Set-Cookie": f"{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/",
                    },
                )
                return
            if not _token_matches(self._cookie_token()):
                self._send_text(HTTPStatus.FORBIDDEN, LOGIN_REQUIRED_TEXT)
                return
            self._send_html(STUDIO_HTML_TEMPLATE.replace("__SESSION_TOKEN__", token))

        def _check_csrf(self) -> bool:
            origin = self.headers.get("Origin")
            if origin and origin.strip().lower().removeprefix("http://") not in allowed_hosts:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": MSG_OTHER_PAGE})
                return False
            # Changing routes need the header; the SameSite cookie alone is not enough.
            if not self._has_token(allow_cookie=False):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": MSG_NOT_SIGNED_IN})
                return False
            return True

        def do_GET(self) -> None:
            if not self._check_host() or not self._check_admin():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path in ("/", "/index.html"):
                self._serve_page(parsed)
                return
            if not self._has_token(allow_cookie=True):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": MSG_NOT_SIGNED_IN})
                return
            try:
                if path == "/api/overview":
                    self._send_json(HTTPStatus.OK, cm.get_status_overview())
                    return
                if path == "/api/snapshots":
                    self._send_json(HTTPStatus.OK, {"snapshots": cm.list_snapshots()})
                    return
                if path == "/api/search":
                    qs = urllib.parse.parse_qs(parsed.query)
                    q = (qs.get("q") or [""])[0]
                    self._send_json(HTTPStatus.OK, {"query": q, "hits": cm.global_search(q)})
                    return
                if path == "/api/guardrails/audit":
                    self._send_json(HTTPStatus.OK, {"entries": cm.read_guardrail_audit(limit=60)})
                    return
                if path == "/api/health":
                    self._send_json(HTTPStatus.OK, cm.validate_customization_health())
                    return
                if path == "/api/train/status":
                    self._send_json(HTTPStatus.OK, trainer.get_status())
                    return
                if path == "/api/engage/status":
                    self._send_json(HTTPStatus.OK, engager.get_status())
                    return
                if path == "/api/self-train/status":
                    self._send_json(HTTPStatus.OK, self_trainer.get_status())
                    return
                if path == "/api/ollama/models":
                    qs = urllib.parse.parse_qs(parsed.query)
                    req_host = (qs.get("host") or [None])[0]
                    self._send_json(HTTPStatus.OK, ollama_list_models(req_host))
                    return
                if path == "/api/export":
                    bundle = cm.export_bundle()
                    raw = json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Disposition", 'attachment; filename="spectranox-customization-bundle.json"')
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if path.startswith("/api/topic/") and path.endswith("/export-jsonl"):
                    tid = resolve_topic_id(check_url_id(urllib.parse.unquote(path[len("/api/topic/"):-len("/export-jsonl")].strip("/")), "topic id"))
                    raw = cm.export_topic_qas_jsonl(tid).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
                    self.send_header("Content-Disposition", f'attachment; filename="{tid}-qas.jsonl"')
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if path.startswith("/api/topic/") and path.endswith("/diff"):
                    tid = resolve_topic_id(check_url_id(urllib.parse.unquote(path[len("/api/topic/"):-len("/diff")].strip("/")), "topic id"))
                    self._send_json(HTTPStatus.OK, cm.diff_topic_vs_factory(tid))
                    return
                if path.startswith("/api/topic/"):
                    tid = resolve_topic_id(check_url_id(urllib.parse.unquote(path[len("/api/topic/"):].strip("/")), "topic id"))
                    resp: dict[str, Any] = {
                        "topic": tid,
                        "state": cm.get_topic_state(tid),
                        "data": cm.get_topic(tid),
                    }
                    if tid == "workflows_and_procedures":
                        resp["workflows_markdown"] = {
                            md.stem: md.read_text(encoding="utf-8", errors="ignore")
                            for md in sorted(cm.workflows_dir.glob("*.md"))
                        } if cm.workflows_dir.exists() else {}
                    elif tid == "local_captures_and_memory":
                        resp["captures"] = cm.inspect_local_captures()
                    self._send_json(HTTPStatus.OK, resp)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": MSG_UNKNOWN_REQUEST})
            except Exception as exc:
                self._fail(exc)

        def do_POST(self) -> None:
            if not self._check_host() or not self._check_admin() or not self._check_csrf():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json_body()
                if path == "/api/dataset/preview":
                    _, stats = cm.compile_training_dataset(
                        topics=body.get("topics"),
                        exclude_topics=body.get("exclude_topics"),
                        only_custom=bool(body.get("only_custom", False)),
                        shuffle=False,
                    )
                    self._send_json(HTTPStatus.OK, stats)
                    return
                if path == "/api/dataset/generate":
                    rows, stats = cm.compile_training_dataset(
                        topics=body.get("topics"),
                        exclude_topics=body.get("exclude_topics"),
                        only_custom=bool(body.get("only_custom", False)),
                        shuffle=True,
                    )
                    out_p = cm.knowledge_dir / "spectranox-security-ai-dataset.jsonl"
                    with out_p.open("w", encoding="utf-8", newline="\n") as fh:
                        for row in rows:
                            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                    self._send_json(HTTPStatus.OK, {**stats, "out_path": str(out_p)})
                    return
                if path == "/api/train/start":
                    self._send_json(HTTPStatus.OK, trainer.start_training(body))
                    return
                if path == "/api/train/cancel":
                    self._send_json(HTTPStatus.OK, trainer.cancel())
                    return
                if path == "/api/engage/start":
                    self._send_json(HTTPStatus.OK, engager.start(body))
                    return
                if path == "/api/engage/decide":
                    self._send_json(HTTPStatus.OK, engager.decide(body))
                    return
                if path == "/api/engage/cancel":
                    self._send_json(HTTPStatus.OK, engager.cancel())
                    return
                if path == "/api/self-train/start":
                    self._send_json(HTTPStatus.OK, self_trainer.start(body))
                    return
                if path == "/api/self-train/cancel":
                    self._send_json(HTTPStatus.OK, self_trainer.cancel())
                    return
                if path == "/api/self-train/self-test":
                    res = self_trainer.run_live_self_tests(
                        student_model=str(body.get("student_model") or "spectranox-security-ai:latest").strip(),
                        ollama_host=str(body.get("ollama_host") or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434"),
                        topics=body.get("topics"),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return
                if path == "/api/self-train/commit":
                    self._send_json(HTTPStatus.OK, self_trainer.commit_approved(label=str(body.get("label") or "pre-self-train-commit")))
                    return
                if path == "/api/self-train/clear":
                    self._send_json(HTTPStatus.OK, self_trainer.clear_candidates(only_saved_or_rejected=bool(body.get("only_saved_or_rejected", False))))
                    return
                if path.startswith("/api/self-train/candidate/"):
                    cid = check_url_id(urllib.parse.unquote(path[len("/api/self-train/candidate/"):].strip("/")), "candidate id")
                    action = str(body.get("action") or "").strip().lower()
                    self._send_json(HTTPStatus.OK, self_trainer.update_candidate(cid, action, body))
                    return
                if path == "/api/snapshots":
                    meta = cm.create_snapshot(str(body.get("label") or "manual"))
                    self._send_json(HTTPStatus.OK, meta)
                    return
                if path.startswith("/api/snapshots/") and path.endswith("/restore"):
                    sid = check_url_id(urllib.parse.unquote(path[len("/api/snapshots/"):-len("/restore")].strip("/")), "snapshot id")
                    self._send_json(HTTPStatus.OK, cm.restore_snapshot(sid))
                    return
                if path == "/api/import":
                    res = cm.import_bundle(body, auto_snapshot=True)
                    res["skipped_notice"] = skipped_workflows_sentence(res.get("skipped_workflows"))
                    self._send_json(HTTPStatus.OK, res)
                    return
                if path == "/api/global/wipe-all":
                    res = cm.wipe_all(
                        auto_snapshot=True,
                        purge_weights=bool(body.get("purge_weights", False)),
                        purge_captures=bool(body.get("purge_captures", False)),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return
                if path == "/api/global/reset-all":
                    self._send_json(HTTPStatus.OK, cm.reset_all(auto_snapshot=True))
                    return
                if path == "/api/global/sync-factory":
                    self._send_json(HTTPStatus.OK, cm.sync_factory_additions(auto_snapshot=True))
                    return
                if path == "/api/global/purge-weights":
                    self._send_json(HTTPStatus.OK, cm.purge_trained_weights())
                    return
                if path == "/api/global/purge-captures":
                    self._send_json(HTTPStatus.OK, cm.purge_local_captures(include_rag_db=bool(body.get("include_rag_db", False))))
                    return
                if path == "/api/playground/ask":
                    prompt = str(body.get("prompt") or "").strip()
                    if not prompt:
                        raise said(ValueError, "Prompt cannot be empty.")
                    model = str(body.get("model") or "spectranox-security-ai:latest").strip()
                    ollama_host = validate_local_ollama_host(body.get("ollama_host"))
                    sys_prompt = cm.get_active_system_prompt_base()
                    ground_parts = []
                    rsn = cm.build_reasoning_grounding(prompt)
                    if rsn:
                        ground_parts.append(rsn)
                    grg = cm.build_guardrails_grounding(prompt)
                    if grg:
                        ground_parts.append(grg)
                    # Also include active ethics/workflow grounding if relevant
                    eth_cfg = cm.get_topic("ethics_and_legalities").get("config") or {}
                    low_p = prompt.lower()
                    if any(k in low_p for k in ("legal", "law", "it act", "cert-in", "cfaa", "gdpr", "ethic", "pii", "policy", "rule", "jurisdiction")):
                        fws = [f for f in (eth_cfg.get("legal_frameworks") or []) if f.get("enabled", True)]
                        cr = [r for r in (eth_cfg.get("custom_rules") or []) if r.get("enabled", True)]
                        lines = ["### ACTIVE ETHICS & LEGALITIES"]
                        for f in fws:
                            lines.append(f"- {f.get('name')}: {' | '.join(f.get('key_provisions') or [])} Rule: {f.get('operational_rule', '')}")
                        for r in cr:
                            lines.append(f"- Custom Rule ({r.get('title')}): {r.get('rule')}")
                        ground_parts.append("\n".join(lines))
                    wf_cfg = cm.get_topic("workflows_and_procedures").get("config") or {}
                    if any(k in low_p for k in ("workflow", "sop", "playbook", "procedure", "triage", "disclosure")):
                        for wf in wf_cfg.get("workflows") or []:
                            if wf.get("enabled", True):
                                stem = wf.get("id", "")
                                if any(tok in low_p for tok in stem.split("-") if len(tok) >= 4):
                                    wfp = cm.workflows_dir / (wf.get("filename") or f"{stem}.md")
                                    if wfp.exists():
                                        ground_parts.append(wfp.read_text(encoding="utf-8", errors="ignore")[:3000])
                                        break
                    grounding = "\n\n".join(ground_parts)
                    full_sys = sys_prompt + ("\n\n" + grounding if grounding else "")
                    req_body = json.dumps({
                        "model": model,
                        "messages": [{"role": "system", "content": full_sys}, {"role": "user", "content": prompt}],
                        "stream": False,
                        "options": {"temperature": 0.2, "num_ctx": 6144},
                    }).encode("utf-8")
                    odata = ollama_chat_reply(ollama_host, req_body, 120)
                    ans = strip_think_tags(str((odata.get("message") or {}).get("content") or ""))
                    self._send_json(HTTPStatus.OK, {"answer": ans, "grounding": grounding, "model": model})
                    return
                if path == "/api/playground/refine":
                    prompt = str(body.get("prompt") or "").strip()
                    draft = str(body.get("draft") or "").strip()
                    if not prompt or not draft:
                        raise said(ValueError, "Both prompt and draft are required for self-refinement.")
                    model = str(body.get("model") or "spectranox-security-ai:latest").strip()
                    ollama_host = validate_local_ollama_host(body.get("ollama_host"))
                    tid = resolve_topic_id(str(body.get("topic") or "reasoning_and_logic"))
                    sys_prompt = cm.get_active_system_prompt_base()
                    grounding = _build_topic_grounding_brief(cm, tid)
                    critic_sys = (
                        f"{sys_prompt}\n\n{grounding}\n\n"
                        "You are Spectranox Security AI critiquing and improving your own draft answer against the ground-truth rules above.\n"
                        'Return ONLY valid JSON: {"score": 1-10, "critique": "concise critique", "refined_answer": "improved final answer"}.'
                    )
                    raw_crit = ollama_chat_once(
                        ollama_host,
                        model,
                        [{"role": "system", "content": critic_sys}, {"role": "user", "content": f"Prompt: {prompt}\n\nDraft Answer:\n{draft}\n\nScore, critique, and refine as JSON."}],
                        temperature=0.2,
                    )
                    score, critique, refined = _parse_critique_result(raw_crit, draft)
                    _, flags, clean_ref = _validate_self_train_candidate(cm, tid, prompt, refined, set())
                    self._send_json(HTTPStatus.OK, {"score": score, "critique": critique, "refined_answer": clean_ref, "flags": flags, "model": model})
                    return

                # Topic-scoped actions: /api/topic/<tid>/<action>
                parts = [urllib.parse.unquote(p) for p in path.strip("/").split("/")]
                if len(parts) >= 4 and parts[0] == "api" and parts[1] == "topic":
                    for seg in parts[2:]:
                        check_url_id(seg)
                    tid = resolve_topic_id(parts[2])
                    action = parts[3]
                    if action == "wipe":
                        self._send_json(HTTPStatus.OK, cm.wipe_topic(tid, auto_snapshot=True))
                        return
                    if action == "reset":
                        self._send_json(HTTPStatus.OK, cm.reset_topic(tid, auto_snapshot=True))
                        return
                    if action == "training":
                        self._send_json(HTTPStatus.OK, cm.set_topic_training(tid, enabled=body.get("enabled"), repeat=body.get("repeat")))
                        return
                    if action == "qa":
                        if len(parts) == 6 and parts[5] == "clone":
                            self._send_json(HTTPStatus.OK, cm.clone_qa(tid, parts[4]))
                            return
                        entry = cm.add_training_example(
                            tid,
                            str(body.get("user") or ""),
                            str(body.get("assistant") or ""),
                            system_mode=str(body.get("system_mode") or "spectranox"),
                            reasoning_note=str(body.get("reasoning_note") or ""),
                            tags=body.get("tags"),
                        )
                        self._send_json(HTTPStatus.OK, entry)
                        return
                    if tid == "recon_and_hardening" and action == "tech-signature":
                        self._send_json(HTTPStatus.OK, cm.add_tech_signature(
                            str(body.get("target") or "header"),
                            str(body.get("regex") or ""),
                            str(body.get("tech_name") or ""),
                            str(body.get("category") or "Custom Tech"),
                            str(body.get("header_key") or ""),
                        ))
                        return
                    if action == "bulk-qa":
                        self._send_json(HTTPStatus.OK, cm.bulk_import_qas(tid, body.get("payload")))
                        return
                    if tid == "guardrails_and_permissions" and action == "preset":
                        self._send_json(HTTPStatus.OK, cm.apply_guardrail_preset(str(body.get("preset") or "")))
                        return
                    if action == "item" and len(parts) == 6 and parts[5] == "toggle":
                        self._send_json(HTTPStatus.OK, cm.toggle_item(tid, parts[4], enabled=body.get("enabled")))
                        return
                    if action == "item" and len(parts) == 6 and parts[5] == "reset":
                        self._send_json(HTTPStatus.OK, cm.reset_item(tid, parts[4]))
                        return
                    if tid == "reasoning_and_logic" and action == "rule":
                        entry = cm.add_reasoning_rule(
                            str(body.get("title") or ""),
                            str(body.get("when_to_apply") or ""),
                            str(body.get("logic") or ""),
                            str(body.get("outcome") or ""),
                            item_id=body.get("id"),
                        )
                        self._send_json(HTTPStatus.OK, entry)
                        return
                    if tid == "ethics_and_legalities" and action == "framework":
                        entry = cm.add_legal_framework(
                            str(body.get("id") or ""),
                            str(body.get("name") or ""),
                            list(body.get("key_provisions") or []),
                            str(body.get("operational_rule") or ""),
                        )
                        self._send_json(HTTPStatus.OK, entry)
                        return
                    if tid == "ethics_and_legalities" and action == "principle":
                        self._send_json(HTTPStatus.OK, cm.add_ethical_principle(str(body.get("text") or ""), item_id=body.get("id")))
                        return
                    if tid == "ethics_and_legalities" and action == "custom-rule":
                        self._send_json(HTTPStatus.OK, cm.add_custom_ethics_rule(str(body.get("title") or ""), str(body.get("rule") or ""), item_id=body.get("id")))
                        return
                    if tid == "defensive_boundaries" and action == "pattern":
                        self._send_json(HTTPStatus.OK, cm.add_boundary_pattern(str(body.get("section") or ""), str(body.get("label") or ""), str(body.get("regex") or ""), body.get("replacement")))
                        return
                    if tid == "agentic_tools_and_routing" and action == "nmap-profile":
                        self._send_json(HTTPStatus.OK, cm.add_nmap_profile(str(body.get("name") or ""), list(body.get("port_args") or []), str(body.get("description") or "")))
                        return
                    if tid == "agentic_tools_and_routing" and action == "intent-alias":
                        self._send_json(HTTPStatus.OK, cm.add_intent_alias(str(body.get("pattern") or ""), str(body.get("tool") or ""), body.get("default_args")))
                        return
                    if tid == "workflows_and_procedures" and action == "workflow":
                        self._send_json(HTTPStatus.OK, cm.save_workflow(str(body.get("stem") or ""), str(body.get("content") or ""), title=body.get("title"), triggers=body.get("triggers"), weight=int(body.get("weight", 2))))
                        return
                    if tid == "training_config_and_tests" and action == "self-test":
                        self._send_json(HTTPStatus.OK, cm.add_self_test(
                            str(body.get("label") or "CUSTOM"),
                            str(body.get("prompt") or ""),
                            str(body.get("mode") or "keywords"),
                            str(body.get("topic") or "identity_and_persona"),
                            required_all=body.get("required_all"),
                            required_any=body.get("required_any"),
                        ))
                        return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": MSG_UNKNOWN_REQUEST})
            except Exception as exc:
                self._fail(exc)

        def do_PUT(self) -> None:
            if not self._check_host() or not self._check_admin() or not self._check_csrf():
                return
            parsed = urllib.parse.urlparse(self.path)
            parts = [urllib.parse.unquote(p) for p in parsed.path.strip("/").split("/")]
            try:
                for seg in parts[2:]:
                    check_url_id(seg)
                body = self._read_json_body()
                if len(parts) == 4 and parts[0] == "api" and parts[1] == "topic" and parts[3] == "config":
                    tid = resolve_topic_id(parts[2])
                    data = cm.get_topic(tid)
                    if not isinstance(body.get("config"), dict):
                        raise said(ValueError, "Nothing to save was sent. Reload the page and try again.")
                    data["config"] = body["config"]
                    cm.save_topic(tid, data, mark_state="customized")
                    self._send_json(HTTPStatus.OK, {"ok": True, "topic": tid})
                    return
                if len(parts) == 5 and parts[0] == "api" and parts[1] == "topic" and parts[3] == "qa":
                    tid = resolve_topic_id(parts[2])
                    updated = cm.edit_training_example(
                        tid,
                        parts[4],
                        user=body.get("user"),
                        assistant=body.get("assistant"),
                        system_mode=body.get("system_mode"),
                        reasoning_note=body.get("reasoning_note"),
                        tags=body.get("tags"),
                        enabled=body.get("enabled"),
                    )
                    self._send_json(HTTPStatus.OK, updated)
                    return
                if len(parts) == 5 and parts[0] == "api" and parts[1] == "topic" and parts[3] == "item":
                    tid = resolve_topic_id(parts[2])
                    self._send_json(HTTPStatus.OK, cm.update_item(tid, parts[4], body))
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": MSG_UNKNOWN_REQUEST})
            except Exception as exc:
                self._fail(exc)

        def do_DELETE(self) -> None:
            if not self._check_host() or not self._check_admin() or not self._check_csrf():
                return
            parsed = urllib.parse.urlparse(self.path)
            parts = [urllib.parse.unquote(p) for p in parsed.path.strip("/").split("/")]
            try:
                for seg in parts[2:]:
                    check_url_id(seg)
                if len(parts) == 5 and parts[0] == "api" and parts[1] == "topic" and parts[3] == "item":
                    tid = resolve_topic_id(parts[2])
                    self._send_json(HTTPStatus.OK, cm.delete_item(tid, parts[4]))
                    return
                if len(parts) == 5 and parts[0] == "api" and parts[1] == "topic" and parts[3] == "nmap-profile":
                    cm.delete_nmap_profile(parts[4])
                    self._send_json(HTTPStatus.OK, {"ok": True, "deleted": parts[4]})
                    return
                if len(parts) == 3 and parts[0] == "api" and parts[1] == "snapshots":
                    cm.delete_snapshot(parts[2])
                    self._send_json(HTTPStatus.OK, {"ok": True, "deleted": parts[2]})
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": MSG_UNKNOWN_REQUEST})
            except Exception as exc:
                self._fail(exc)

    server = StudioServer((host, port), StudioHandler)
    server.stop_training = stop_training
    actual_port = server.server_address[1]
    host_names = set(LOOPBACK_HOST_NAMES)
    if (host or "").strip() not in WILDCARD_BIND_HOSTS:
        host_names.add(_host_header_form(host))
    for name in host_names:
        allowed_hosts.add(f"{name}:{actual_port}")
        if actual_port == 80:
            allowed_hosts.add(name)
    return server, token, cm, trainer


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Spectranox Security AI — Interactive Local Web Customization & Training Studio")
    ap.add_argument("--knowledge-dir", help="Spectranox knowledge directory")
    ap.add_argument("--host", default="127.0.0.1", help="Address the Studio listens on (default: 127.0.0.1, this computer only)")
    ap.add_argument("--port", type=int, default=17425, help="Port number the Studio listens on (default: 17425)")
    ap.add_argument("--view", default="", help="Optional initial view (e.g. selftrain, train, playground, snapshots)")
    ap.add_argument("--no-open", action="store_true", help="Do not auto-open system browser")
    ap.add_argument("--allow-remote", action="store_true", help="Allow a non-loopback --host (reachable from other machines; plain HTTP)")
    args = ap.parse_args(argv)

    if not os_admin():
        print(MSG_ADMIN_ONLY, file=sys.stderr, flush=True)
        return 1

    remote = not is_loopback_host(args.host)
    if remote and not args.allow_remote:
        print(
            f"[studio] Refusing to listen on non-loopback host {args.host!r}: the Studio would be reachable from other "
            "machines over plain HTTP. Use the default 127.0.0.1, or add --allow-remote if you really mean it.",
            file=sys.stderr,
            flush=True,
        )
        return 2

    kdir = detect_knowledge_dir(args.knowledge_dir)
    try:
        server, token, cm, _ = make_studio_server(kdir, host=args.host, port=args.port)
    except Exception as exc:
        # Never a traceback in the terminal: one sentence, the rest in the detail log.
        own = getattr(exc, "plain_text", "")
        in_use = isinstance(exc, OSError) and getattr(exc, "errno", None) in (98, 48, 10048)
        _detail("port_in_use" if in_use else "not_started",
                f"the Studio could not start on {args.host}:{args.port}: {type(exc).__name__}: {exc}")
        print("[studio] " + (own or (MSG_PORT_IN_USE if in_use else MSG_NOT_STARTED)), file=sys.stderr, flush=True)
        show_details()
        return 1
    actual_port = server.server_address[1]
    url_host = "127.0.0.1" if args.host.strip() in WILDCARD_BIND_HOSTS else _host_header_form(args.host)
    query = urllib.parse.urlencode([("token", token)] + ([("view", args.view)] if args.view else []))
    url = f"http://{url_host}:{actual_port}/?{query}"
    print("Customization studio", flush=True)
    print(f"  Studio URL      : {url}", flush=True)
    print(f"  Knowledge Store : {cm.custom_dir}", flush=True)
    if remote:
        print(
            f"  WARNING         : listening on {args.host} (--allow-remote): other machines can reach this port, "
            "and the session token travels over plain HTTP.",
            flush=True,
        )
        if args.host.strip() in WILDCARD_BIND_HOSTS:
            print(
                "                    Only the Host names 127.0.0.1, localhost and [::1] are accepted; pass this "
                "machine's address as --host to open the Studio from another machine.",
                flush=True,
            )
        print("  Security        : The Studio can be opened only with the link above.", flush=True)
    else:
        print("  Security        : Only this computer can open the Studio, and only with the link above.", flush=True)
    print("  Open the Studio only with the link above; it is valid until the Studio stops.", flush=True)
    print("  Press Ctrl+C to stop.", flush=True)

    if not args.no_open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    threading.Thread(target=watch_role, args=(lambda: server.stop_training(),), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[studio] Shutting down cleanly.")
    finally:
        server.server_close()
        show_details()          # for root with the debug switch on a terminal; nothing otherwise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
