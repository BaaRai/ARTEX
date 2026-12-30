# Spectranox Unified Single-Model Specification

Both Antigravity and Codex converge on **ONE canonical trained model** for Spectranox OS so user training, desktop automation, web/YouTube control, multi-turn chat, and defensive security all live in the exact same weights:

- **Canonical Ollama Model**: `spectranox-security-ai:latest`
- **Foundation Base Weights**: Local cached `Qwen/Qwen2.5-1.5B-Instruct` (`C:\SpectranoxOS-Models\hf-cache`)
- **Canonical Trained GGUF (Q8_0)**: `C:\SpectranoxOS-Models\knowledge\trained-model\spectranox-security-ai.gguf`
- **Canonical LoRA Adapter**: `C:\SpectranoxOS-Models\knowledge\trained-model\lora-adapter\`
- **Shared Compatibility Tags** (built directly from the **same** `spectranox-security-ai.gguf` weights, differing only in Modelfile `SYSTEM` prompt):
  - `spectranox-security-ai:latest` — Primary unified LLM-first Spectranox OS agent (all 27 OS, web, YouTube, desktop GUI, media, file, shell, package, scheduler, and defensive security tools + multi-turn memory + identity/ethics/guardrails).
  - `spectranox-browser-ai:latest` — Browser bridge alias using the same weights.
  - `spectranox-desktop:4k` — `/desktop` planner compatibility alias using the **exact same `spectranox-security-ai.gguf`** weights (multi-task trained with the compact `desktop_planner.py` JSON system prompt so both `spectranox` main chat and `/desktop` share one single model!).

## Unified Training Pipeline
Run `train_unified_spectranox.py` (with Ollama VRAM freed first):
1. Preserves all 11 domains & user self-trained Q&As from `C:\SpectranoxOS-Models\knowledge\customization\`.
2. Adds realistic multi-turn human automation trajectories (follow-up pronouns, clarifications, cancellations, multi-step plans, error recovery, guardrail declines, Hinglish/Tenglish/multilingual phrasing, and strict negations).
3. Folds leak-free realistic typo/phrasing samples from `desktop_4000.jsonl` (strictly excluding `desktop_eval.jsonl`, `desktop_challenge.jsonl`, `desktop_blind.jsonl`, `desktop_global.jsonl`, `desktop_scenarios.jsonl`, `desktop_fresh.jsonl`, and `desktop-heldout.jsonl`) into both the unified Spectranox agent schema and the `/desktop` multi-task schema.
4. Direct-merges LoRA into a single Q8_0 GGUF (`spectranox-security-ai.gguf`) and hot-reloads `spectranox-security-ai:latest`, `spectranox-browser-ai:latest`, and `spectranox-desktop:4k` in `spectranox-ollama`.

## Verified Unified Model State (Round 3 Polish)
- **GGUF Weight Layer SHA256**: `sha256:448230e33d4858823579d6e60cacedb0b188738d7f2839476a2e26b822ae64dd` (`1.53 GB`, Q8_0)
- **Active Shared Ollama Tags**:
  - `spectranox-security-ai:latest` (`fd047bae9870`)
  - `spectranox-browser-ai:latest` (`fd047bae9870`)
  - `spectranox-desktop:4k` (`5386151157b5`)
- **Verified Benchmarks on ONE Unified Model**:
  - Live `Spectranox OS 1.0` Baked ISO Zero-Deploy PTY (4 suites + baked `desktop --preview`): **86 / 86 (100.0%)** (`desktop --preview` PASS + `24/24` core + `26/26` unseen multilingual/cron/security stress + `22/22` file/zip/window/theme/QA + `13/13` completely unseen exploratory workflows)
  - 31-Turn Multi-Turn Human CLI Simulator: **31 / 31 (100.0%)**
  - Codex `/desktop` Suites (`desktop_scenarios.jsonl` + `desktop_global.jsonl`): **49 / 50 (98.0%)** & **94 / 96 (97.9%)**
  - Unit Test Suites (`cli`, `os_actions`, `customization`, `owasp`, `desktop_planner`): **97 / 97 PASS (100%)**
