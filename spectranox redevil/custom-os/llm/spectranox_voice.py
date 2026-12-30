"""Offline voice for Spectranox OS: speak a command, hear the answer.

The AI brain, the guardrails, the scope gate and the spending cap all live in
the engine (`spectranox-cli.py` `run_agentic_turn`).  Voice adds only two
things around it:

  * speech in  -- an offline recognizer (Vosk) turns the microphone into text,
  * speech out -- an offline voice (Piper, else espeak-ng) reads the answer.

Everything that decides *what runs* is reused untouched, so a spoken command is
governed exactly like a typed one: the same tool gating, the same Allow/Deny on
a risky action (asked and answered by voice here), the same paid-cloud budget.

Design for testing and for an air-gapped machine:

  * The audio engines are optional and loaded only when first used, so this
    module imports on any machine and the pure logic (wake word, command
    capture, routing, reply shaping, spoken confirmation) is unit-tested with
    fake engines -- no microphone, no model, no sound card.
  * Nothing here prints a path, a key or an exception to the user.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

# --------------------------------------------------------------------------------------------
# Defaults
# --------------------------------------------------------------------------------------------

#: Spoken phrases that wake the assistant in hands-free (wake-word) mode.
DEFAULT_WAKE_WORDS = ("spectranox", "hey spectranox", "ok spectranox", "hey spectre")

#: Where a baked Vosk speech model is looked for, unless the caller gives one.
DEFAULT_STT_MODEL_DIRS = (
    "/usr/local/share/spectranox/vosk",
    "/usr/share/vosk-model",
    os.path.expanduser("~/.local/share/spectranox/vosk"),
)

#: Where a baked Piper voice is looked for.
DEFAULT_TTS_VOICE_DIRS = (
    "/usr/local/share/spectranox/piper",
    os.path.expanduser("~/.local/share/spectranox/piper"),
)

#: The most of an answer that is read aloud; the rest stays on screen.
MAX_SPOKEN_CHARS = 360

_AFFIRM = {"yes", "yeah", "yep", "sure", "ok", "okay", "go", "go ahead", "do it",
           "confirm", "continue", "allow", "affirmative", "proceed"}
_DENY = {"no", "nope", "cancel", "stop", "deny", "don't", "dont", "negative", "abort"}


# --------------------------------------------------------------------------------------------
# What the AI said, and what voice did with it
# --------------------------------------------------------------------------------------------

@dataclass
class VoiceReply:
    heard: str = ""            # the command as transcribed
    answer: str = ""           # the AI's text answer (full, for the screen)
    spoken: bool = False       # whether it was actually read aloud
    ran: bool = False          # whether the turn reached the engine


# --------------------------------------------------------------------------------------------
# Pure helpers (no audio, fully testable)
# --------------------------------------------------------------------------------------------

def normalize(text: str) -> str:
    """Lower-case, drop punctuation, squeeze spaces -- for matching only."""
    text = (text or "").lower().strip()
    text = re.sub(r"[^\w\s]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def strip_wake(text: str, wake_words: Iterable[str] = DEFAULT_WAKE_WORDS) -> tuple[bool, str]:
    """Did this utterance contain a wake word?  If so, return the command after it.

    Matches a wake phrase anywhere in the utterance and returns everything after
    it, so "hey spectranox open firefox" -> (True, "open firefox") and a bare
    "spectranox" -> (True, "").  Longest wake phrase is tried first.
    """
    norm = normalize(text)
    if not norm:
        return False, ""
    for wake in sorted((normalize(w) for w in wake_words if w), key=len, reverse=True):
        if not wake:
            continue
        if norm == wake:
            return True, ""
        idx = norm.find(wake + " ")
        if idx == 0:
            return True, norm[len(wake):].strip()
        idx = norm.find(" " + wake + " ")
        if idx >= 0:
            return True, norm[idx + len(wake) + 2:].strip()
        if norm.endswith(" " + wake):
            return True, ""
    return False, ""


def is_affirmative(text: str) -> bool:
    norm = normalize(text)
    if not norm:
        return False
    if norm in _AFFIRM:
        return True
    first = norm.split()[0]
    return first in _AFFIRM and first not in _DENY


def is_negative(text: str) -> bool:
    norm = normalize(text)
    return bool(norm) and (norm in _DENY or norm.split()[0] in _DENY)


def shape_for_speech(answer: str, limit: int = MAX_SPOKEN_CHARS) -> str:
    """A short, readable version of the answer: whole sentences up to the limit."""
    text = re.sub(r"\s+", " ", (answer or "").strip())
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = max(cut.rfind(". "), cut.rfind("! "), cut.rfind("? "))
    if end >= 60:
        return cut[:end + 1]
    return cut.rsplit(" ", 1)[0] + " ..."


def extract_ai_text(history: Any) -> str:
    """The AI's spoken-language reply from a returned turn history.

    The engine keeps tool calls as raw JSON assistant turns; those are skipped,
    so the voice reads the plain-English answer, never a JSON blob.
    """
    if not isinstance(history, list):
        return ""
    for msg in reversed(history):
        if isinstance(msg, dict) and msg.get("role") == "assistant":
            content = str(msg.get("content") or "").strip()
            if content and not (content.startswith("{") and content.endswith("}")):
                return content
    return ""


# --------------------------------------------------------------------------------------------
# Speakers (text -> sound).  Loaded only when used.
# --------------------------------------------------------------------------------------------

class PrintSpeaker:
    """The fallback 'voice' when no audio engine is present: shows the text."""

    name = "screen"
    available = True

    def __init__(self, writer: Callable[[str], None] | None = None):
        self._write = writer or (lambda s: print(f"  [voice] {s}"))

    def say(self, text: str) -> bool:
        if text:
            self._write(text)
        return False  # nothing was actually heard


class EspeakSpeaker:
    """espeak-ng (small, always-available offline voice).  Robotic but reliable."""

    name = "espeak-ng"

    def __init__(self, binary: str | None = None, voice: str = "en-us", rate: int = 165):
        self._bin = binary or shutil.which("espeak-ng") or shutil.which("espeak")
        self._voice = voice
        self._rate = rate

    @property
    def available(self) -> bool:
        return bool(self._bin)

    def to_wav(self, text: str, path: str) -> bool:
        """Render speech to a WAV file (used for a self-test without a sound card)."""
        if not self._bin or not text:
            return False
        try:
            subprocess.run([self._bin, "-v", self._voice, "-s", str(self._rate),
                            "-w", path, text], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            return os.path.exists(path) and os.path.getsize(path) > 44  # bigger than a WAV header
        except (OSError, subprocess.SubprocessError):
            return False

    def say(self, text: str) -> bool:
        if not self._bin or not text:
            return False
        try:
            subprocess.run([self._bin, "-v", self._voice, "-s", str(self._rate), text],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=60)
            return True
        except (OSError, subprocess.SubprocessError):
            return False


class PiperSpeaker:
    """Piper neural voice (clear, offline).  Used when a voice model is baked in."""

    name = "piper"

    def __init__(self, binary: str | None = None, voice_model: str | None = None,
                 player: str | None = None):
        self._bin = binary or shutil.which("piper")
        self._model = voice_model or _first_file(DEFAULT_TTS_VOICE_DIRS, (".onnx",))
        self._player = player or shutil.which("aplay") or shutil.which("paplay")

    @property
    def available(self) -> bool:
        return bool(self._bin and self._model and self._player)

    def say(self, text: str) -> bool:
        if not self.available or not text:
            return False
        try:
            piper = subprocess.Popen([self._bin, "--model", self._model, "--output_file", "-"],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL)
            player = subprocess.Popen([self._player, "-q", "-"], stdin=piper.stdout,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            piper.stdin.write(text.encode("utf-8", "ignore"))
            piper.stdin.close()
            player.wait(timeout=60)
            return player.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False


def make_speaker() -> Any:
    """The best offline voice available: Piper, else espeak-ng, else the screen."""
    piper = PiperSpeaker()
    if piper.available:
        return piper
    espeak = EspeakSpeaker()
    if espeak.available:
        return espeak
    return PrintSpeaker()


# --------------------------------------------------------------------------------------------
# Recognizer (sound -> text).  Loaded only when used.
# --------------------------------------------------------------------------------------------

def _first_file(dirs: Iterable[str], suffixes: tuple[str, ...]) -> str | None:
    for d in dirs:
        try:
            for root, _sub, names in os.walk(d):
                for n in names:
                    if n.lower().endswith(suffixes):
                        return os.path.join(root, n)
        except OSError:
            continue
    return None


def _first_dir(dirs: Iterable[str]) -> str | None:
    for d in dirs:
        if os.path.isdir(d) and os.listdir(d):
            return d
    return None


class VoskRecognizer:
    """Offline speech-to-text with Vosk, reading the default microphone.

    Needs the `vosk` and `sounddevice` Python packages and a baked model folder.
    Absent any of those, `available` is False and the command says what to do.
    """

    name = "vosk"

    def __init__(self, model_dir: str | None = None, samplerate: int = 16000,
                 phrase_silence: float = 0.8, phrase_max: float = 12.0):
        self._model_dir = model_dir or _first_dir(DEFAULT_STT_MODEL_DIRS)
        self._rate = samplerate
        self._silence = phrase_silence
        self._max = phrase_max
        self._model = None
        self._err = ""

    @property
    def available(self) -> bool:
        if not self._model_dir:
            self._err = "no_model"
            return False
        try:
            import vosk  # noqa: PLC0415
            import sounddevice  # noqa: PLC0415,F401
        except Exception:  # noqa: BLE001
            self._err = "no_engine"
            return False
        return True

    def _load(self):
        if self._model is None:
            import vosk  # noqa: PLC0415
            vosk.SetLogLevel(-1)
            self._model = vosk.Model(self._model_dir)
        return self._model

    def transcribe_once(self, timeout: float | None = None) -> str:
        """Record one spoken phrase and return its text ('' on silence/timeout)."""
        if not self.available:
            return ""
        try:
            import json  # noqa: PLC0415
            import queue  # noqa: PLC0415
            import time  # noqa: PLC0415
            import vosk  # noqa: PLC0415
            import sounddevice as sd  # noqa: PLC0415
        except Exception:  # noqa: BLE001
            return ""
        rec = vosk.KaldiRecognizer(self._load(), self._rate)
        q: "queue.Queue[bytes]" = queue.Queue()

        def _cb(indata, _frames, _t, _status):
            q.put(bytes(indata))

        deadline = time.time() + (timeout if timeout else self._max)
        last_voice = time.time()
        try:
            with sd.RawInputStream(samplerate=self._rate, blocksize=8000, dtype="int16",
                                   channels=1, callback=_cb):
                while time.time() < deadline:
                    try:
                        data = q.get(timeout=0.3)
                    except queue.Empty:
                        if time.time() - last_voice > self._silence:
                            break
                        continue
                    if rec.AcceptWaveform(data):
                        text = json.loads(rec.Result()).get("text", "").strip()
                        if text:
                            return text
                    else:
                        partial = json.loads(rec.PartialResult()).get("partial", "")
                        if partial:
                            last_voice = time.time()
                return json.loads(rec.FinalResult()).get("text", "").strip()
        except Exception:  # noqa: BLE001 - a missing/busy mic must not crash the OS
            return ""


def make_recognizer(model_dir: str | None = None) -> Any:
    return VoskRecognizer(model_dir=model_dir)


# --------------------------------------------------------------------------------------------
# What the machine can do right now
# --------------------------------------------------------------------------------------------

def capabilities() -> dict:
    """A plain report of which voice pieces are present (for a self-test)."""
    speaker = make_speaker()
    rec = make_recognizer()
    return {
        "speak": speaker.name,
        "speak_ready": getattr(speaker, "available", False) and not isinstance(speaker, PrintSpeaker),
        "listen": rec.name,
        "listen_ready": rec.available,
        "stt_model": rec._model_dir or "",
        "ready": (getattr(speaker, "available", False) and not isinstance(speaker, PrintSpeaker)
                  and rec.available),
    }


# --------------------------------------------------------------------------------------------
# The assistant
# --------------------------------------------------------------------------------------------

@dataclass
class VoiceAssistant:
    """Ties the microphone and the voice to the AI engine's agentic turn.

    recognizer : object with transcribe_once(timeout) -> str
    speaker    : object with say(text) -> bool
    turn_fn    : the engine's run_agentic_turn (injected for testing)
    detect_fn  : () -> (ollama_url, model); the backend the engine should use
    wake_words : phrases that start a hands-free command
    on_state   : optional callback(str) for the UI ("listening", "thinking", ...)
    """

    recognizer: Any
    speaker: Any
    turn_fn: Callable[..., Any]
    detect_fn: Callable[[], tuple[Any, Any]]
    wake_words: tuple[str, ...] = DEFAULT_WAKE_WORDS
    on_state: Callable[[str], None] | None = None
    emit: Callable[[dict], None] | None = None
    history: list = field(default_factory=list)

    # -- small UI hook ----------------------------------------------------------------------
    def _state(self, state: str) -> None:
        if self.on_state:
            try:
                self.on_state(state)
            except Exception:  # noqa: BLE001
                pass

    # -- a risky action asks for a spoken yes/no --------------------------------------------
    def voice_confirm(self, tool: str, params: dict, question: str) -> bool:
        ask = question or f"Do you want me to run {tool}?"
        self.speaker.say(ask + " Say yes to continue, or no to cancel.")
        self._state("confirm")
        heard = self.recognizer.transcribe_once(timeout=8.0)
        if is_affirmative(heard):
            return True
        if is_negative(heard) or not heard:
            self.speaker.say("Cancelled.")
            return False
        # one re-ask on an unclear answer, then default to cancel (never fire on a guess)
        self.speaker.say("Please say yes or no.")
        heard = self.recognizer.transcribe_once(timeout=6.0)
        return is_affirmative(heard)

    # -- run one command through the engine and read the answer -----------------------------
    def handle_command(self, command: str) -> VoiceReply:
        reply = VoiceReply(heard=command)
        command = (command or "").strip()
        if not command:
            return reply
        try:
            ollama_url, model = self.detect_fn()
        except Exception:  # noqa: BLE001
            ollama_url, model = None, None
        self._state("thinking")
        try:
            new_hist = self.turn_fn(
                user_text=command,
                history=list(self.history),
                ollama_url=ollama_url,
                model=model,
                confirm_fn=self.voice_confirm,
                emit=self.emit,
            )
            reply.ran = True
        except Exception:  # noqa: BLE001 - the user hears one plain sentence, never a trace
            self.speaker.say("Sorry, something went wrong with that. Please try again.")
            return reply
        if isinstance(new_hist, list):
            self.history = new_hist
        answer = extract_ai_text(new_hist)
        reply.answer = answer
        if answer:
            self._state("speaking")
            reply.spoken = self.speaker.say(shape_for_speech(answer))
        else:
            self.speaker.say("Done.")
        self._state("idle")
        return reply

    # -- one spoken command (optionally requiring the wake word) ----------------------------
    def listen_once(self, require_wake: bool = False, timeout: float | None = None) -> VoiceReply | None:
        self._state("listening")
        heard = self.recognizer.transcribe_once(timeout=timeout)
        if not heard:
            return None
        if require_wake:
            woke, rest = strip_wake(heard, self.wake_words)
            if not woke:
                return None
            if rest:
                return self.handle_command(rest)
            # woken with no command -> ask for one
            self.speaker.say("Yes?")
            self._state("listening")
            command = self.recognizer.transcribe_once(timeout=8.0)
            return self.handle_command(command) if command else None
        return self.handle_command(heard)

    # -- hands-free loop --------------------------------------------------------------------
    def run_forever(self, stop: threading.Event | None = None, require_wake: bool = True) -> None:
        stop = stop or threading.Event()
        while not stop.is_set():
            try:
                self.listen_once(require_wake=require_wake)
            except KeyboardInterrupt:
                break
            except Exception:  # noqa: BLE001 - keep the loop alive through a transient error
                continue
