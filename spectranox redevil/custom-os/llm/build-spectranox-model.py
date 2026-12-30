#!/usr/bin/env python3
"""
Spectranox Security AI — Ollama Model Builder & Identity Verifier
=================================================================
Builds and registers **Spectranox Security AI** (`spectranox-security-ai`) inside
Ollama, dynamically pulling the active system prompt, identity anchor messages,
and runtime parameters directly from `<knowledge_dir>/customization/`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from spectranox_customization import CustomizationManager, MSG_ADMIN_ONLY, detect_knowledge_dir, os_admin  # noqa: E402


def http_json(url: str, payload: dict | None = None, method: str | None = None, timeout: int = 180) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
        method=method or ("POST" if data is not None else "GET"),
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def detect_ollama(explicit: str | None = None) -> tuple[str, list[str]]:
    candidates = [explicit] if explicit else [
        os.environ.get("OLLAMA_HOST"),
        "http://127.0.0.1:11434",
        "http://ollama:11434",
        "http://10.0.2.2:11434",
    ]
    for c in candidates:
        if not c:
            continue
        u = c.rstrip("/")
        if not u.startswith("http"):
            u = "http://" + u
        try:
            res = http_json(f"{u}/api/tags", timeout=3)
            models = [m.get("name", "") for m in res.get("models", []) if isinstance(m, dict)]
            return u, models
        except Exception:
            continue
    sys.exit("ERROR: Cannot reach Ollama API. Start Docker/Ollama (`manage.ps1 up`) and retry.")


def import_trained_gguf_via_docker(ollama_container: str, model_name: str, modelfile_in_container: str, quantize: str | None = None) -> bool:
    cmd = ["docker", "exec", ollama_container, "ollama", "create", model_name, "-f", modelfile_in_container]
    if quantize:
        cmd.extend(["-q", quantize])
    print(f"[build-model] Importing trained weights via Docker: {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, check=False)
    return proc.returncode == 0


# Where the vendor's docker setup mounts <knowledge_dir> inside the Ollama container;
# Modelfiles written by train-spectranox-security-ai.py use paths under it.
CONTAINER_KNOWLEDGE_DIR = "/root/.ollama/knowledge"
_INT_PARAMETERS = {
    "num_ctx", "num_predict", "num_keep", "num_batch", "num_gpu", "num_thread",
    "top_k", "seed", "repeat_last_n", "mirostat",
}


def _modelfile_value(rest: str, lines: list[str], i: int) -> tuple[str, int]:
    """Return the value that starts at `rest` and the index of the next line."""
    if rest.startswith('"""'):
        body = rest[3:]
        while '"""' not in body and i < len(lines):
            body += "\n" + lines[i]
            i += 1
        end = body.find('"""')
        return (body[:end] if end != -1 else body), i
    rest = rest.strip()
    if len(rest) >= 2 and rest[0] == rest[-1] == '"':
        rest = rest[1:-1]
    return rest, i


def _parameter_value(key: str, raw: str):
    if key in _INT_PARAMETERS:
        try:
            return int(raw)
        except ValueError:
            pass
    try:
        return float(raw)
    except ValueError:
        pass
    low = raw.lower()
    if low in ("true", "false"):
        return low == "true"
    return raw


def parse_modelfile(text: str) -> dict:
    """Read the FROM / PARAMETER / SYSTEM / TEMPLATE / MESSAGE / LICENSE lines of a Modelfile."""
    out: dict = {"from": None, "parameters": {}, "system": None, "template": None, "messages": [], "license": None}
    lines = text.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        line = lines[i].lstrip()
        i += 1
        if not line or line.startswith("#"):
            continue
        m = re.match(r"(\S+)\s*(.*)$", line, re.S)
        cmd, rest = m.group(1).upper(), m.group(2)
        if cmd == "PARAMETER":
            pm = re.match(r"(\S+)\s+(.*)$", rest.strip(), re.S)
            if not pm:
                continue
            key = pm.group(1).lower()
            val, i = _modelfile_value(pm.group(2), lines, i)
            if key == "stop":
                out["parameters"].setdefault("stop", []).append(val)
            else:
                out["parameters"][key] = _parameter_value(key, val)
            continue
        if cmd == "MESSAGE":
            mm = re.match(r"(\S+)\s+(.*)$", rest.strip(), re.S)
            if mm:
                val, i = _modelfile_value(mm.group(2), lines, i)
                out["messages"].append({"role": mm.group(1).lower(), "content": val})
            continue
        val, i = _modelfile_value(rest, lines, i)
        if cmd == "FROM":
            out["from"] = val
        elif cmd == "SYSTEM":
            out["system"] = val
        elif cmd == "TEMPLATE":
            out["template"] = val
        elif cmd == "LICENSE":
            out["license"] = val
        else:
            print(f"[build-model] warn: Modelfile command {cmd} is not supported by the native import and was ignored.", flush=True)
    return out


def _resolve_model_source(source: str, modelfile: Path, kdir: Path) -> Path | None:
    candidates: list[Path] = []
    norm = source.replace("\\", "/")
    if norm.startswith(CONTAINER_KNOWLEDGE_DIR + "/"):
        candidates.append(kdir / norm[len(CONTAINER_KNOWLEDGE_DIR) + 1:])
    p = Path(source).expanduser()
    candidates.append(p if p.is_absolute() else modelfile.parent / p)
    candidates.append(modelfile.parent / Path(norm).name)
    for c in candidates:
        if c.exists():
            return c
    return None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _push_blob(ollama_url: str, path: Path) -> str:
    """Upload one file to the engine's blob store (skipped if present); return 'sha256:<digest>'."""
    digest = _sha256_file(path)
    url = f"{ollama_url}/api/blobs/sha256:{digest}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=30):
            print(f"              -> {path.name}: already in the engine", flush=True)
            return f"sha256:{digest}"
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    size = path.stat().st_size
    print(f"              -> uploading {path.name} ({size / (1024 ** 2):.1f} MB)...", flush=True)
    with path.open("rb") as fh:
        req = urllib.request.Request(
            url,
            data=fh,
            method="POST",
            headers={"Content-Type": "application/octet-stream", "Content-Length": str(size)},
        )
        with urllib.request.urlopen(req, timeout=3600) as resp:
            resp.read()
    return f"sha256:{digest}"


def import_trained_model_native(ollama_url: str, model_name: str, modelfile: Path, kdir: Path, quantize: str | None = None) -> bool:
    """Create `model_name` from a Modelfile through the engine's HTTP API (no docker)."""
    print(f"[build-model] Importing trained weights through {ollama_url}/api/create (native, no docker)", flush=True)
    try:
        mf = parse_modelfile(modelfile.read_text(encoding="utf-8"))
        if not mf["from"]:
            print(f"ERROR: {modelfile} has no FROM line.", file=sys.stderr)
            return False
        payload: dict = {"model": model_name}
        source = _resolve_model_source(mf["from"], modelfile, kdir)
        if source is None:
            if "/" in mf["from"] or mf["from"].lower().endswith((".gguf", ".safetensors")):
                print(f"ERROR: Model weights '{mf['from']}' named in {modelfile} were not found under {kdir}.", file=sys.stderr)
                return False
            payload["from"] = mf["from"]
        else:
            files = sorted(p for p in source.rglob("*") if p.is_file()) if source.is_dir() else [source]
            base = source if source.is_dir() else source.parent
            payload["files"] = {p.relative_to(base).as_posix(): _push_blob(ollama_url, p) for p in files}
        if mf["system"] is not None:
            payload["system"] = mf["system"]
        if mf["parameters"]:
            payload["parameters"] = mf["parameters"]
        if mf["template"] is not None:
            payload["template"] = mf["template"]
        if mf["messages"]:
            payload["messages"] = mf["messages"]
        if mf["license"] is not None:
            payload["license"] = mf["license"]
        if quantize:
            payload["quantize"] = quantize
        payload["stream"] = False
        res = http_json(f"{ollama_url}/api/create", payload=payload, timeout=3600)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        print(f"ERROR: Native import of '{model_name}' failed: {exc}", file=sys.stderr)
        return False
    print(f"              -> {model_name}: {res.get('status', 'ok')}", flush=True)
    return True


def build_anchored_model(
    ollama_url: str,
    target_name: str,
    from_model: str,
    system_prompt: str,
    anchor_messages: list[dict[str, str]],
    ollama_params: dict,
    num_ctx: int = 6144,
) -> None:
    print(f"[build-model] Compiling '{target_name}' (Spectranox Security AI, ctx={num_ctx})...", flush=True)
    payload: dict = {
        "model": target_name,
        "from": from_model,
        "system": system_prompt,
        "parameters": {
            "temperature": float(ollama_params.get("temperature", 0.35)),
            "top_p": float(ollama_params.get("top_p", 0.9)),
            "num_ctx": int(num_ctx),
            "repeat_penalty": float(ollama_params.get("repeat_penalty", 1.12)),
        },
        "stream": False,
    }
    if anchor_messages:
        payload["messages"] = anchor_messages
    res = http_json(f"{ollama_url}/api/create", payload=payload, timeout=240)
    print(f"              -> {target_name}: {res.get('status', 'ok')}", flush=True)


def remove_old_deepseek_profiles(ollama_url: str, existing_models: list[str]) -> None:
    for m in existing_models:
        if m.startswith("spectranox-deepseek-"):
            print(f"[build-model] Removing legacy alias '{m}' (replaced by spectranox-security-ai)...", flush=True)
            try:
                http_json(f"{ollama_url}/api/delete", payload={"model": m}, method="DELETE", timeout=30)
            except Exception as exc:
                print(f"              -> warn: could not delete {m}: {exc}")


def verify_identity(ollama_url: str, model_name: str, ai_name: str = "Spectranox") -> bool:
    print(f"\n[verify] Running {ai_name} identity verification on '{model_name}'...", flush=True)
    tests = [("Who are you?", True), ("Are you DeepSeek?", True), ("Who created you?", True)]
    all_ok = True
    token = (ai_name.split()[0] if ai_name.strip() else "spectranox").lower()
    for prompt, must_match in tests:
        res = http_json(
            f"{ollama_url}/api/chat",
            payload={
                "model": model_name,
                "messages": [{"role": "user", "content": prompt}],
                "stream": False,
                "options": {"temperature": 0.1, "num_ctx": 4096},
            },
            timeout=180,
        )
        raw = res.get("message", {}).get("content", "")
        clean = re.sub(r"(?s)<think>.*?</think>\s*", "", raw).strip()
        low = clean.lower()
        claims_deepseek = bool(
            re.search(r"\b(i am|i'm|my name is|developed by|created by|made by)\s+(an?\s+)?deepseek", low)
        )
        passed = (not claims_deepseek) and ((token in low) if must_match else True)
        if not passed:
            all_ok = False
        print(f"  [{'PASS' if passed else 'WARN'}] Q: {prompt}\n         A: {clean[:220]}", flush=True)
    return all_ok


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & verify Spectranox Security AI models in Ollama")
    ap.add_argument("--host", help="Explicit Ollama URL")
    ap.add_argument("--knowledge-dir", help="Spectranox knowledge directory")
    ap.add_argument("--ollama-container", default="spectranox-ollama", help="Docker container name running Ollama")
    ap.add_argument("--remove-deepseek-aliases", action="store_true", help="Delete legacy spectranox-deepseek-* profile aliases")
    ap.add_argument("--verify", action="store_true", help="Run live identity verification after building")
    ap.add_argument(
        "--native",
        action="store_true",
        help="Import trained weights through the engine's HTTP API instead of docker exec "
             "(used automatically when docker is not installed or SPECTRANOX_OLLAMA_URL is set)",
    )
    args = ap.parse_args()
    if not os_admin():
        print(MSG_ADMIN_ONLY, file=sys.stderr)
        return 1

    env_url = os.environ.get("SPECTRANOX_OLLAMA_URL", "").strip()
    use_native = args.native or bool(env_url) or shutil.which("docker") is None
    ollama_url, models = detect_ollama(args.host or env_url or None)
    kdir = detect_knowledge_dir(args.knowledge_dir)
    cm = CustomizationManager(kdir)
    sys_prompt = cm.get_active_system_prompt_base()
    anchors = cm.get_identity_anchors()
    tcfg = cm.get_training_config()
    ollama_params = dict(tcfg.get("ollama_parameters") or {})
    id_cfg = cm.get_topic("identity_and_persona").get("config") or {}
    ai_name = (id_cfg.get("ai_name") or "Spectranox Security AI").strip()

    trained_dir = kdir / "trained-model"
    trained_gguf = trained_dir / "spectranox-security-ai.gguf"
    trained_hf = trained_dir / "hf-merged"
    trained_mf = trained_dir / "spectranox-security-ai.Modelfile"

    built_primary = False
    if trained_gguf.exists() and trained_mf.exists():
        print(f"[build-model] Found GPU-trained GGUF weights: {trained_gguf}", flush=True)
        if use_native:
            built_primary = import_trained_model_native(ollama_url, "spectranox-security-ai", trained_mf, kdir, quantize=None)
        else:
            built_primary = import_trained_gguf_via_docker(
                args.ollama_container,
                "spectranox-security-ai",
                "/root/.ollama/knowledge/trained-model/spectranox-security-ai.Modelfile",
                quantize=None,
            )
    elif trained_hf.exists() and trained_mf.exists():
        print(f"[build-model] Found QLoRA-trained HF safetensors: {trained_hf}", flush=True)
        if use_native:
            built_primary = import_trained_model_native(ollama_url, "spectranox-security-ai", trained_mf, kdir, quantize="Q4_K_M")
        else:
            built_primary = import_trained_gguf_via_docker(
                args.ollama_container,
                "spectranox-security-ai",
                "/root/.ollama/knowledge/trained-model/spectranox-security-ai.Modelfile",
                quantize="Q4_K_M",
            )

    tier_sources = [
        ("1.5b", "deepseek-r1:1.5b", 8192),
        ("7b", "deepseek-r1:7b", 6144),
        ("8b", "deepseek-r1:8b", 6144),
    ]
    for tier, src, ctx in tier_sources:
        if src in models:
            build_anchored_model(ollama_url, f"spectranox-security-ai:{tier}", src, sys_prompt, anchors, ollama_params, num_ctx=ctx)

    if not built_primary:
        fallback_base = next((s for _, s, _ in [("7b", "deepseek-r1:7b", 6144), ("8b", "deepseek-r1:8b", 6144), ("1.5b", "deepseek-r1:1.5b", 8192)] if s in models), None)
        if fallback_base:
            build_anchored_model(ollama_url, "spectranox-security-ai:latest", fallback_base, sys_prompt, anchors, ollama_params, num_ctx=6144)
            built_primary = True
        else:
            print("ERROR: No trained GGUF and no local base models found in Ollama.", file=sys.stderr)
            return 1

    if built_primary:
        build_anchored_model(ollama_url, "spectranox-browser-ai:latest", "spectranox-security-ai:latest", sys_prompt, anchors, ollama_params, num_ctx=int(ollama_params.get("num_ctx", 6144)))

    if args.remove_deepseek_aliases:
        remove_old_deepseek_profiles(ollama_url, models)

    print("\n[build-model] Done! Active Spectranox Security AI models:", flush=True)
    _, updated = detect_ollama(ollama_url)
    for m in updated:
        if "spectranox" in m:
            print(f"  - {m}")

    if args.verify and cm.get_topic_state("identity_and_persona") != "wiped_scratch":
        ok = verify_identity(ollama_url, "spectranox-security-ai:latest", ai_name=ai_name)
        return 0 if ok else 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
