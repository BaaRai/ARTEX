#!/usr/bin/env python3
"""`spectranox-voice` -- talk to Spectranox OS and hear it answer, all offline.

Modes:
  spectranox-voice                 Hands-free: wait for the wake word, then a command.
  spectranox-voice --no-wake       Push-to-talk style: every spoken phrase is a command.
  spectranox-voice --once          Handle one spoken command, then exit.
  spectranox-voice --text "..."    Type a command, hear the spoken answer (no microphone).
  spectranox-voice --selftest      Report which voice pieces are installed and ready.

The command is a thin shell: the AI, the guardrails and the spending cap all
come from the engine, so a spoken command is governed exactly like a typed one.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import sys
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
for _lib_dir in (os.environ.get("SPECTRANOX_LIB_DIR", ""), "/usr/local/lib/spectranox", _HERE):
    if _lib_dir and os.path.isdir(_lib_dir) and _lib_dir not in sys.path:
        sys.path.insert(0, _lib_dir)

import spectranox_voice as voice


def _engine():
    """Load the Spectranox AI engine (spectranox-cli.py / the installed `spectranox`)."""
    name = "spectranox_engine"
    if name in sys.modules:
        return sys.modules[name]
    candidates = []
    for base in (_HERE, "/usr/local/lib/spectranox", os.path.join(_HERE, "..", "..", "llm"),
                 "/workspace/llm"):
        candidates.append(os.path.join(base, "spectranox-cli.py"))
    candidates.append("/usr/local/bin/spectranox")
    for path in candidates:
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            sys.modules[name] = mod
            return mod
    raise ImportError("engine not found")


def _detect_fn():
    """() -> (ollama_url, model): the backend the engine is set to use."""
    cli = _engine()

    def detect():
        url, models, _ = cli.detect_ollama(None)
        model = cli.select_chat_model(models, None)
        return url, model

    return detect


def _state_printer(state: str) -> None:
    labels = {"listening": "Listening...", "thinking": "Thinking...",
              "speaking": "Speaking...", "confirm": "Waiting for yes/no...", "idle": ""}
    text = labels.get(state, "")
    if text:
        print(f"  [{text}]")


def cmd_selftest() -> int:
    caps = voice.capabilities()
    print("  Spectranox voice -- self test")
    print(f"    Speaking : {caps['speak']}" + ("  (ready)" if caps["speak_ready"]
                                                else "  (not ready: install espeak-ng or a Piper voice)"))
    print(f"    Listening: {caps['listen']}" + ("  (ready)" if caps["listen_ready"]
                                                else "  (not ready: needs the vosk package and a speech model)"))
    if caps["stt_model"]:
        print(f"    Speech model: found")
    if caps["ready"]:
        print("    Voice is ready. Say the wake word, then your command.")
        return 0
    print("    Voice is not fully ready yet; it will work once the missing piece is installed.")
    return 1


def build_assistant(no_wake_emit: bool = False) -> voice.VoiceAssistant:
    cli = _engine()
    return voice.VoiceAssistant(
        recognizer=voice.make_recognizer(),
        speaker=voice.make_speaker(),
        turn_fn=cli.run_agentic_turn,
        detect_fn=_detect_fn(),
        on_state=_state_printer,
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spectranox-voice", description="Offline voice for Spectranox OS")
    ap.add_argument("--once", action="store_true", help="Handle one spoken command, then exit")
    ap.add_argument("--no-wake", action="store_true", help="Treat every phrase as a command (no wake word)")
    ap.add_argument("--text", default=None, help="Run this command from text and speak the answer (no mic)")
    ap.add_argument("--selftest", action="store_true", help="Report which voice pieces are ready")
    args = ap.parse_args(argv)

    if args.selftest:
        return cmd_selftest()

    # --text: no microphone needed; still speaks the answer if a voice is present.
    if args.text is not None:
        cli = _engine()
        assistant = voice.VoiceAssistant(
            recognizer=voice.make_recognizer(), speaker=voice.make_speaker(),
            turn_fn=cli.run_agentic_turn, detect_fn=_detect_fn(), on_state=_state_printer)
        reply = assistant.handle_command(args.text)
        if reply.answer:
            print(reply.answer)
        return 0 if reply.ran else 1

    caps = voice.capabilities()
    if not caps["listen_ready"]:
        print("  Voice input is not ready on this computer yet.")
        print("  Run 'spectranox-voice --selftest' to see what is missing,")
        print("  or type commands with: spectranox-voice --text \"...\"")
        return 1

    assistant = build_assistant()
    require_wake = not args.no_wake
    if args.once:
        print("  Say your command" + ("" if not require_wake else " (start with the wake word)") + "...")
        assistant.listen_once(require_wake=require_wake)
        return 0

    print("  Spectranox voice is on. " + ("Say the wake word, then a command. " if require_wake
                                          else "Just speak your command. ") + "Press Ctrl+C to stop.")
    stop = threading.Event()
    try:
        assistant.run_forever(stop=stop, require_wake=require_wake)
    except KeyboardInterrupt:
        pass
    print("  Voice off.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
