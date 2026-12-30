# Update to a new base model without losing your training

Plain idea: your training is your **data**, kept in files, separate from the model. The model is the starting brain;
your data is what makes it Spectranox. To use a newer/better model you re-pour the same data into it — you never lose
the data, you only re-bake the fine-tuned copy. Author of the project: Manoj Koravangi.

## What you keep vs what gets re-made

- **Kept, always (your training — back this up):** `C:\SpectranoxOS-Models\knowledge\`
  - `customization\01..10_*.json` — the A-to-Z store (persona, ethics, guardrails, **agentic tools & routing**,
    workflows, and in `10_training_config_and_tests.json` the base model + LoRA settings + the GPU self-tests).
  - `ctf\*.jsonl` — real CTF solve traces + methodology (merged into every train run).
  - saved scan dossiers, RAG index, `*.jsonl` corpora.
- **Re-made each time (disposable):** the fine-tuned Ollama tag `spectranox-security-ai:*` (LoRA adapter + merged
  weights + GGUF). A LoRA adapter is tied to one base, so a new base means **re-running the fine-tune** — cheap,
  because the data above is untouched.

## Two layers carry your data to the model

1. **System prompt + RAG (runtime, model-agnostic):** a lot of behaviour — ethics, tool routing, workflows — is fed
   in when the model runs, so it works on **any** base **immediately**, before any training.
2. **Fine-tuning (baked into weights):** `train-ai` bakes your data in for deeper skill. This is per-base; re-bake on
   a new base.

## Steps: move to a new model

0. **Back up first:** copy `C:\SpectranoxOS-Models\knowledge\` somewhere safe (it is on drive C: — mind space,
   see [[drive-c-space-map]]). Keep the current Ollama tag so you can roll back.

1. **Get the new model.** For *fine-tuning*, the trainer needs Hugging Face-format weights (it loads with
   transformers), so use a HF model id or a local HF folder, e.g. `Qwen/Qwen3-4B-Instruct`,
   `WhiteRabbitNeo/...`. A GGUF-only release can be **run** in Ollama (layer 1 above) but cannot be LoRA-fine-tuned
   until HF weights exist. Check the model's **licence** before shipping (Spectranox is sold) — see
   [[spectranox-candidate-models]].

2. **Point the trainer at it** — any one of:
   - edit `knowledge\customization\10_training_config_and_tests.json` -> `config.base_model`, or
   - pass `--base <model>` on the command, or
   - set `SPECTRANOX_BASE_MODEL=<model>`.
   Keep the chat template matching (the trainer writes a ChatML Modelfile); a base with a different template needs
   that adjusted. Keep `config.quantization` (now `q8_0`) and LoRA settings, or tune them.

3. **Re-bake with your data:**
   ```powershell
   .\manage.ps1 train-ai -- --base <hf-model-id> --from-scratch
   ```
   `--from-scratch` purges the old LoRA/merged/GGUF so nothing from the previous base leaks in. The run reads ALL your
   customization topics + the CTF traces and bakes them into the new model, writes a fresh GGUF + Ollama Modelfile +
   tag. On the 6 GB GPU add `--use-4bit` (QLoRA) for a slightly larger base; bigger bases (24-35B) fine-tune on the
   cloud / RunPod tier ([[spectranox-local-model-ceiling]]).

4. **Evaluate before you trust it.** The run finishes with the **GPU self-tests** from the store (the trainer's own
   check). Also ask it your real questions and compare against the current model — especially the things that were
   weak (made-up scans, "new vs latest" commands). Promote only if it is clearly better.

5. **Promote or roll back.** If good, make the new tag the active one the OS uses; if not, keep running the old tag
   (still present because you kept it). Nothing was lost either way.

## Quick trial without fine-tuning

To sniff-test a new model fast: `ollama pull` it (or import its GGUF), point the AI's offline server at that tag — the
system-prompt + RAG layer makes it behave like Spectranox at once. If it looks promising, then do the full re-bake
(step 3) for the deeper gains.

## What this does NOT fix

A newer/bigger model helps most with **made-up answers** (a capability/grounding problem). "Uncensored" is a separate
axis — it only stops a model over-refusing legitimate security tasks; it does not by itself stop fabrication. Keep the
grounding rules + tool-routing (the read_saved_scan work) regardless of the base.
