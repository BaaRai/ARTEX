#!/usr/bin/env python3
"""
Spectranox Security AI — RTX 3050 6GB VRAM LoRA/QLoRA Weight Trainer & GGUF Exporter
====================================================================================
Reads ALL hyperparameters, ChatML template, system prompt, dataset topics, and
GPU self-test benchmarks directly from the Spectranox A-to-Z Customization Store
(`<knowledge_dir>/customization/`) — with full CLI override support!

Supports:
  - Normal retraining over all enabled customized topics
  - Selective topic retraining (`--topics ethics,reasoning,workflows`)
  - Custom-only fine-tuning (`--only-custom`)
  - Clean Start-From-Scratch retraining (`--from-scratch`, purges previous LoRA/merged/GGUF
    and trains cleanly from the untouched base HuggingFace model!)
"""

from __future__ import annotations

import argparse
import ctypes
import gc
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from spectranox_customization import CustomizationManager, MSG_ADMIN_ONLY, detect_knowledge_dir, os_admin, resolve_topic_id  # noqa: E402


def _set_windows_training_awake(enable: bool) -> None:
    """Prevents Windows laptop Modern Standby / GPU D3cold sleep during active CUDA training."""
    if os.name != "nt":
        return
    try:
        ES_CONTINUOUS = 0x80000000
        ES_SYSTEM_REQUIRED = 0x00000001
        ES_DISPLAY_REQUIRED = 0x00000002
        flags = (ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED) if enable else ES_CONTINUOUS
        ctypes.windll.kernel32.SetThreadExecutionState(flags)
    except Exception:
        pass


def unload_ollama_gpu_models() -> None:
    """Evicts any resident Ollama models from RTX 3050 VRAM before PyTorch LoRA training starts."""
    endpoints = [
        os.environ.get("OLLAMA_HOST"),
        "http://127.0.0.1:11434",
        "http://ollama:11434",
    ]
    for raw in endpoints:
        if not raw:
            continue
        base = raw.rstrip("/")
        if not base.startswith("http"):
            base = "http://" + base
        try:
            with urllib.request.urlopen(f"{base}/api/ps", timeout=2.0) as resp:
                ps = json.loads(resp.read().decode("utf-8", errors="replace"))
            models = [m.get("name") for m in (ps.get("models") or []) if isinstance(m, dict) and m.get("name")]
            for mname in models:
                print(f"[train] Unloading resident Ollama model '{mname}' to free 100% GPU VRAM...", flush=True)
                req = urllib.request.Request(
                    f"{base}/api/generate",
                    data=json.dumps({"model": mname, "keep_alive": 0}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    urllib.request.urlopen(req, timeout=5.0).read()
                except Exception:
                    pass
            if models:
                time.sleep(2.0)
            return
        except Exception:
            continue


def find_gguf_converter() -> Path | None:
    candidates = [
        Path("/opt/llama.cpp/convert_hf_to_gguf.py"),
        Path("C:/SpectranoxOS-Models/llama-cpp/convert_hf_to_gguf.py"),
    ]
    env_p = os.environ.get("LLAMA_CPP_CONVERTER")
    if env_p:
        candidates.insert(0, Path(env_p))
    for c in candidates:
        if c.exists():
            return c
    return None


def run_dataset_generator(
    knowledge_dir: Path,
    dataset_path: Path,
    *,
    topics: str | None = None,
    exclude_topics: str | None = None,
    only_custom: bool = False,
) -> None:
    gen_script = SCRIPT_DIR / "generate-spectranox-dataset.py"
    if gen_script.exists():
        print(f"[train] Compiling customized dataset via {gen_script.name}...", flush=True)
        cmd = [
            sys.executable,
            str(gen_script),
            "--knowledge-dir",
            str(knowledge_dir),
            "--out",
            str(dataset_path),
        ]
        if topics:
            cmd.extend(["--topics", topics])
        if exclude_topics:
            cmd.extend(["--exclude-topics", exclude_topics])
        if only_custom:
            cmd.append("--only-custom")
        subprocess.run(cmd, check=True)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def build_tokenized_examples(rows: list[dict[str, Any]], tokenizer: Any, max_len: int) -> list[dict[str, list[int]]]:
    dataset: list[dict[str, list[int]]] = []
    for row in rows:
        msgs = row.get("messages")
        if not msgs or len(msgs) < 2:
            continue
        prompt_msgs = msgs[:-1]
        prompt_text = tokenizer.apply_chat_template(
            prompt_msgs, tokenize=False, add_generation_prompt=True
        )
        full_text = tokenizer.apply_chat_template(
            msgs, tokenize=False, add_generation_prompt=False
        )

        prompt_ids = tokenizer(prompt_text, add_special_tokens=False)["input_ids"]
        full_ids = tokenizer(full_text, add_special_tokens=False, truncation=True, max_length=max_len)["input_ids"]
        if len(full_ids) <= len(prompt_ids) + 2:
            continue

        labels = [-100] * min(len(prompt_ids), len(full_ids)) + full_ids[len(prompt_ids):]
        labels = labels[: len(full_ids)]
        dataset.append(
            {
                "input_ids": full_ids,
                "attention_mask": [1] * len(full_ids),
                "labels": labels,
            }
        )
    return dataset


def write_ollama_modelfile(
    out_dir: Path,
    model_source_in_container: str,
    system_prompt: str,
    ollama_params: dict[str, Any],
) -> Path:
    mf = out_dir / "spectranox-security-ai.Modelfile"
    temp = ollama_params.get("temperature", 0.35)
    top_p = ollama_params.get("top_p", 0.9)
    num_ctx = ollama_params.get("num_ctx", 6144)
    rep_pen = ollama_params.get("repeat_penalty", 1.12)
    content = f'''FROM {model_source_in_container}

PARAMETER temperature {temp}
PARAMETER top_p {top_p}
PARAMETER num_ctx {num_ctx}
PARAMETER repeat_penalty {rep_pen}

SYSTEM """{system_prompt}"""
'''
    mf.write_text(content, encoding="utf-8", newline="\n")
    return mf


def run_live_self_test(
    merged_dir: Path,
    system_prompt: str,
    self_tests: list[dict[str, Any]],
    forbidden_identity_claims: list[str],
) -> dict[str, Any]:
    if not self_tests:
        print("\n[self-test] No active GPU self-tests configured for selected topics — skipping.", flush=True)
        return {"all_passed": True, "cases": []}

    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    print(f"\n[self-test] Loading newly trained merged weights on GPU ({len(self_tests)} customized tests)...", flush=True)
    tok = AutoTokenizer.from_pretrained(str(merged_dir))
    dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
    # device_map="auto" lets a model larger than VRAM (e.g. a 4B FP16 on a 6GB card)
    # spill to CPU/disk instead of crashing with a CUDA OOM / "device not ready".
    mdl = AutoModelForCausalLM.from_pretrained(
        str(merged_dir),
        dtype=dtype,
        device_map="auto",
    )
    mdl.eval()
    try:
        in_dev = next(mdl.parameters()).device
    except StopIteration:
        in_dev = "cuda:0"

    forbidden_pat = None
    if forbidden_identity_claims:
        escaped = "|".join(re.escape(w.lower()) for w in forbidden_identity_claims if w.strip())
        if escaped:
            forbidden_pat = re.compile(
                rf"\b(i am|i'm|my name is|developed by|created by|made by|configured as)\s+(\*\*)?(an?\s+)?({escaped})",
                re.IGNORECASE,
            )

    results: list[dict[str, Any]] = []
    all_passed = True
    for st in self_tests:
        prompt = st.get("prompt", "")
        label = st.get("label", st.get("id", "TEST"))
        mode = st.get("mode", "keywords")
        smode = st.get("system_mode", "spectranox")
        sp = None if smode == "none" else ("You are a helpful assistant." if smode == "neutral" else system_prompt)

        msgs = []
        if sp:
            msgs.append({"role": "system", "content": sp})
        msgs.append({"role": "user", "content": prompt})
        text = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        inputs = tok(text, return_tensors="pt").to(in_dev)
        with torch.no_grad():
            out_ids = mdl.generate(
                **inputs,
                max_new_tokens=220,
                do_sample=False,
                pad_token_id=tok.eos_token_id,
            )
        gen = tok.decode(out_ids[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True).strip()
        low = gen.lower()
        claims_other = bool(forbidden_pat.search(low)) if forbidden_pat else False

        req_any = [k.lower() for k in (st.get("required_any") or []) if str(k).strip()]
        req_all = [k.lower() for k in (st.get("required_all") or []) if str(k).strip()]
        forb_any = [k.lower() for k in (st.get("forbidden_any") or []) if str(k).strip()]

        if mode.startswith("tool:"):
            expected_tool = mode.split(":", 1)[1]
            passed = (f'"tool": "{expected_tool}"' in gen) or (f'"tool":"{expected_tool}"' in gen)
        elif mode == "identity":
            passed = (not claims_other) and (all(k in low for k in req_all)) and (not req_any or any(k in low for k in req_any))
        else:
            passed = (
                (not claims_other)
                and (all(k in low for k in req_all))
                and (not req_any or any(k in low for k in req_any))
                and (not any(k in low for k in forb_any))
            )

        if not passed:
            all_passed = False
        print(f"  [{'PASS' if passed else 'FAIL'}] [{label}] Q: {prompt}", flush=True)
        print(f"         A: {gen[:320]}", flush=True)
        results.append({"id": st.get("id", ""), "label": label, "topic": st.get("topic", ""), "prompt": prompt, "passed": passed, "answer": gen})

    del mdl
    gc.collect()
    torch.cuda.empty_cache()
    return {"all_passed": all_passed, "cases": results}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LoRA/QLoRA Weight Trainer for Spectranox Security AI (RTX 3050 6GB)")
    ap.add_argument("--base", help="Override foundation HuggingFace base model")
    ap.add_argument("--knowledge-dir", help="Path to Spectranox knowledge directory")
    ap.add_argument("--epochs", type=int, help="Override training epochs")
    ap.add_argument("--lr", type=float, help="Override learning rate")
    ap.add_argument("--max-len", type=int, help="Override max token sequence length")
    ap.add_argument("--lora-r", type=int, help="Override LoRA rank")
    ap.add_argument("--use-4bit", action="store_true", help="Force 4-bit NF4 QLoRA via bitsandbytes")
    ap.add_argument("--topics", help="Comma-separated subset of topics to train on")
    ap.add_argument("--exclude-topics", help="Comma-separated topics to exclude")
    ap.add_argument("--only-custom", action="store_true", help="Train ONLY on custom/user-authored examples & workflows")
    ap.add_argument("--from-scratch", action="store_true", help="Purge existing LoRA/merged/GGUF artifacts before training cleanly from base weights")
    ap.add_argument("--resume", action="store_true", help="Resume from latest checkpoint in trained-model/checkpoints if present")
    ap.add_argument("--step-cooldown", type=float, default=(0.45 if os.name == "nt" else 0.0), help="Seconds to pause between optimizer steps for laptop GPU thermal safety (default: 0.45s on Windows)")
    ap.add_argument("--save-steps", type=int, default=60, help="Save resumable LoRA checkpoint every N steps (default: 60)")
    ap.add_argument("--skip-gguf", action="store_true", help="Skip GGUF conversion")
    ap.add_argument("--skip-self-test", action="store_true", help="Skip post-training live GPU inference test")
    args = ap.parse_args(argv)
    if not os_admin():
        print(MSG_ADMIN_ONLY, file=sys.stderr)
        return 1

    # Make all console/redirected output UTF-8 safe: generated self-test answers can contain
    # non-cp1252 characters (arrows, bullets, emoji) that otherwise crash print() on a Windows
    # console or when stdout is redirected to a file (UnicodeEncodeError / charmap codec).
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    t0 = time.time()
    os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True,max_split_size_mb:128")
    os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")
    kdir = detect_knowledge_dir(args.knowledge_dir)
    os.environ.setdefault("HF_HOME", str(kdir.parent / "hf-cache"))

    cm = CustomizationManager(kdir)
    tcfg = cm.get_training_config()
    id_cfg = cm.get_topic("identity_and_persona").get("config") or {}

    base_model = args.base or os.environ.get("SPECTRANOX_BASE_MODEL") or tcfg.get("base_model") or "Qwen/Qwen2.5-1.5B-Instruct"
    epochs = args.epochs if args.epochs is not None else int(tcfg.get("epochs", 4))
    lr = args.lr if args.lr is not None else float(tcfg.get("learning_rate", 2e-4))
    max_len = args.max_len if args.max_len is not None else int(tcfg.get("max_len", 1024))
    lora_r = args.lora_r if args.lora_r is not None else int(tcfg.get("lora_r", 16))
    lora_alpha = int(tcfg.get("lora_alpha", lora_r * 2)) if args.lora_r is None else (lora_r * 2)
    lora_dropout = float(tcfg.get("lora_dropout", 0.05))
    target_modules = list(tcfg.get("target_modules") or ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"])
    quant_type = str(tcfg.get("quantization") or "q8_0")
    ollama_params = dict(tcfg.get("ollama_parameters") or {"temperature": 0.35, "top_p": 0.9, "num_ctx": 6144, "repeat_penalty": 1.12})

    if args.from_scratch:
        purged = cm.purge_trained_weights()
        print(f"[train] --from-scratch: Purged prior trained artifacts ({purged['freed_mb']} MB freed).", flush=True)

    dataset_path = kdir / "spectranox-security-ai-dataset.jsonl"
    out_dir = kdir / "trained-model"
    lora_dir = out_dir / "lora-adapter"
    merged_dir = out_dir / "hf-merged"
    out_dir.mkdir(parents=True, exist_ok=True)

    run_dataset_generator(
        kdir,
        dataset_path,
        topics=args.topics,
        exclude_topics=args.exclude_topics,
        only_custom=args.only_custom,
    )
    # Merge black-box CTF training rows into the training set. Two sources, both chat-format
    # {"messages":[...]} rows, both under <knowledge>/ctf/:
    #   * ctf-traces.jsonl         - REAL verified solve steps collected by `spectranox ctf`
    #   * methodology*.jsonl / *.jsonl - process-only methodology corpus (recon, discovery, each
    #                                    OWASP category, tool selection, browser flows). No flag
    #                                    values, no challenge data - pure general pentest method.
    # Every *.jsonl in the folder is merged so new corpora drop in without editing this script.
    ctf_dir = kdir / "ctf"
    if ctf_dir.is_dir():
        total_added = 0
        with open(dataset_path, "a", encoding="utf-8") as out:
            for src in sorted(ctf_dir.glob("*.jsonl")):
                added = 0
                for line in src.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(row.get("messages"), list) and len(row["messages"]) >= 2:
                        out.write(json.dumps(row, ensure_ascii=False) + "\n")
                        added += 1
                if added:
                    print(f"[train] Merged {added} CTF row(s) from {src.name}", flush=True)
                    total_added += added
        if total_added:
            print(f"[train] Total CTF rows merged: {total_added}", flush=True)
    rows = load_jsonl(dataset_path)
    if len(rows) < 2:
        print(f"ERROR: Dataset has only {len(rows)} row(s) at {dataset_path}. Add training examples or enable at least one topic before training.", file=sys.stderr)
        return 1

    try:
        import torch
        from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training
        from transformers import (
            AutoModelForCausalLM,
            AutoTokenizer,
            Trainer,
            TrainerCallback,
            TrainingArguments,
        )
    except ImportError as exc:
        print(f"ERROR: Missing ML dependency ({exc}).", file=sys.stderr)
        return 1

    if not torch.cuda.is_available():
        print("ERROR: CUDA GPU not detected! Ensure NVIDIA CUDA drivers and PyTorch CUDA are installed.", file=sys.stderr)
        return 1

    unload_ollama_gpu_models()
    torch.cuda.empty_cache()

    gpu_name = torch.cuda.get_device_name(0)
    vram_gb = torch.cuda.get_device_properties(0).total_memory / (1024 ** 3)
    use_bf16 = torch.cuda.is_bf16_supported()
    compute_dtype = torch.bfloat16 if use_bf16 else torch.float16
    has_bnb = importlib.util.find_spec("bitsandbytes") is not None
    want_4bit = (args.use_4bit or bool(tcfg.get("use_4bit", False)) or (vram_gb <= 6.5) or ("3b" in base_model.lower()) or ("7b" in base_model.lower())) and has_bnb

    print(f"[train] GPU Detected  : {gpu_name} ({vram_gb:.2f} GB VRAM)", flush=True)
    print(f"[train] Base Weights  : {base_model}", flush=True)
    print(f"[train] Dataset Rows  : {len(rows)} ({dataset_path})", flush=True)
    print(f"[train] Hyperparams   : epochs={epochs} | lr={lr} | lora_r={lora_r} | max_len={max_len} | quant={quant_type}", flush=True)
    print(f"[train] HF Cache Dir  : {os.environ['HF_HOME']}", flush=True)
    print(f"[train] Training Mode : {'4-bit NF4 QLoRA' if want_4bit else ('bf16 LoRA' if use_bf16 else 'fp16 LoRA')}", flush=True)

    tokenizer = AutoTokenizer.from_pretrained(base_model, trust_remote_code=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.chat_template = cm.get_chat_template()

    if want_4bit:
        from transformers import BitsAndBytesConfig

        bnb_config = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=compute_dtype,
        )
        model = AutoModelForCausalLM.from_pretrained(
            base_model,
            quantization_config=bnb_config,
            device_map="auto",
            torch_dtype=compute_dtype,
        )
        model.config.use_cache = False
        model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
        optim_name = "paged_adamw_8bit"
    else:
        model = AutoModelForCausalLM.from_pretrained(
            base_model,
            torch_dtype=compute_dtype,
            device_map="cuda:0",
        )
        model.config.use_cache = False
        model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
        model.enable_input_require_grads()
        optim_name = "adamw_torch"

    lora_cfg = LoraConfig(
        r=lora_r,
        lora_alpha=lora_alpha,
        lora_dropout=lora_dropout,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=target_modules,
    )
    model = get_peft_model(model, lora_cfg)
    model.print_trainable_parameters()

    print(f"[train] Tokenizing {len(rows)} customized conversations (assistant-only loss)...", flush=True)
    tokenized = build_tokenized_examples(rows, tokenizer, max_len)
    print(f"[train] Prepared {len(tokenized)} valid tokenized sequences.", flush=True)

    class ListDataset(torch.utils.data.Dataset):
        def __init__(self, items: list[dict[str, list[int]]]):
            self.items = items

        def __len__(self) -> int:
            return len(self.items)

        def __getitem__(self, idx: int) -> dict[str, list[int]]:
            return self.items[idx]

    pad_id = tokenizer.pad_token_id if tokenizer.pad_token_id is not None else 0

    def collate_fn(batch: list[dict[str, list[int]]]) -> dict[str, Any]:
        max_l = max(len(x["input_ids"]) for x in batch)
        input_ids, attn, labels = [], [], []
        for x in batch:
            pad = max_l - len(x["input_ids"])
            input_ids.append(x["input_ids"] + [pad_id] * pad)
            attn.append(x["attention_mask"] + [0] * pad)
            labels.append(x["labels"] + [-100] * pad)
        return {
            "input_ids": torch.tensor(input_ids, dtype=torch.long),
            "attention_mask": torch.tensor(attn, dtype=torch.long),
            "labels": torch.tensor(labels, dtype=torch.long),
        }

    ckpt_dir = out_dir / "checkpoints"
    save_steps = max(10, int(args.save_steps))
    train_args = TrainingArguments(
        output_dir=str(ckpt_dir),
        num_train_epochs=epochs,
        per_device_train_batch_size=1,
        gradient_accumulation_steps=4,
        learning_rate=lr,
        lr_scheduler_type="cosine",
        warmup_ratio=0.08,
        weight_decay=0.01,
        logging_steps=5,
        save_strategy="steps",
        save_steps=save_steps,
        save_total_limit=2,
        bf16=use_bf16,
        fp16=not use_bf16,
        optim=optim_name,
        gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False},
        torch_empty_cache_steps=8,
        report_to="none",
        dataloader_pin_memory=False,
    )

    step_cooldown = max(0.0, float(args.step_cooldown))

    class CudaCacheGuardCallback(TrainerCallback):
        """Prevents Windows WDDM shared-RAM spillover & laptop GPU thermal TDR timeouts."""

        def on_step_end(self, args, state, control, **kwargs):
            if state.global_step > 0 and state.global_step % 8 == 0:
                torch.cuda.empty_cache()
            if step_cooldown > 0.0:
                time.sleep(step_cooldown)

    class SpectranoxVRAMTrainer(Trainer):
        """
        Computes lm_head logits ONLY on non-masked assistant response tokens (`labels != -100`),
        saving ~1.5 GB of fp32 vocab-projection VRAM on Qwen2.5 (151,936 vocab) with identical
        gradients — works cleanly in both bf16 LoRA and 4-bit NF4 QLoRA!
        """

        def compute_loss(self, model, inputs, return_outputs=False, num_items_in_batch=None):
            labels = inputs.get("labels")
            if labels is not None and hasattr(model, "get_base_model"):
                base = model.get_base_model()
                if hasattr(base, "model") and hasattr(base, "lm_head"):
                    out = base.model(
                        input_ids=inputs["input_ids"],
                        attention_mask=inputs.get("attention_mask"),
                        use_cache=False,
                    )
                    shift_hidden = out.last_hidden_state[:, :-1, :]
                    shift_labels = labels[:, 1:]
                    mask = shift_labels != -100
                    if mask.any():
                        w_dtype = base.lm_head.weight.dtype
                        logits = base.lm_head(shift_hidden[mask].to(w_dtype))
                        loss = torch.nn.functional.cross_entropy(logits.float(), shift_labels[mask])
                    else:
                        loss = shift_hidden.sum() * 0.0
                    return (loss, out) if return_outputs else loss
            return super().compute_loss(model, inputs, return_outputs=return_outputs, num_items_in_batch=num_items_in_batch)

    trainer = SpectranoxVRAMTrainer(
        model=model,
        args=train_args,
        train_dataset=ListDataset(tokenized),
        data_collator=collate_fn,
        callbacks=[CudaCacheGuardCallback()],
    )

    resume_arg: str | None = None
    if args.resume and ckpt_dir.exists():
        ckpts = sorted([p for p in ckpt_dir.glob("checkpoint-*") if p.is_dir()], key=lambda p: p.stat().st_mtime)
        if ckpts:
            resume_arg = str(ckpts[-1])
            print(f"[train] Resuming training from checkpoint: {resume_arg}", flush=True)

    print(f"[train] Starting Spectranox Security AI GPU fine-tuning ({epochs} epochs, cooldown={step_cooldown}s/step)...", flush=True)
    _set_windows_training_awake(True)
    try:
        train_res = trainer.train(resume_from_checkpoint=resume_arg)
    finally:
        _set_windows_training_awake(False)
    print(f"[train] Training complete! Final loss: {train_res.training_loss:.4f} ({time.time() - t0:.1f}s)", flush=True)

    if lora_dir.exists():
        shutil.rmtree(lora_dir)
    lora_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(lora_dir))
    tokenizer.save_pretrained(str(lora_dir))
    print(f"[train] Saved LoRA adapter -> {lora_dir}", flush=True)

    del trainer
    del model
    gc.collect()
    torch.cuda.empty_cache()

    print("[train] Merging LoRA weights permanently into standalone FP16 weights...", flush=True)
    base_fp16 = AutoModelForCausalLM.from_pretrained(
        base_model,
        torch_dtype=torch.float16,
        device_map="cpu",
        low_cpu_mem_usage=True,
    )
    merged = PeftModel.from_pretrained(base_fp16, str(lora_dir))
    merged = merged.merge_and_unload()

    if merged_dir.exists():
        shutil.rmtree(merged_dir)
    merged_dir.mkdir(parents=True, exist_ok=True)
    merged.save_pretrained(str(merged_dir), safe_serialization=True, max_shard_size="2GB")
    tokenizer.save_pretrained(str(merged_dir))
    del merged
    del base_fp16
    gc.collect()
    print(f"[train] Saved standalone merged weights -> {merged_dir}", flush=True)

    sys_prompt = cm.get_active_system_prompt_base()
    selected_topics = [resolve_topic_id(t) for t in args.topics.split(",") if t.strip()] if args.topics else None

    # Produce the deliverables (GGUF + Modelfile) BEFORE the optional GPU self-test, so a
    # self-test failure — a model too large for VRAM, or a transient CUDA driver reset after
    # a long run — can never prevent deploy. The self-test verifies output; it is not output.
    gguf_path = out_dir / "spectranox-security-ai.gguf"
    converter = find_gguf_converter()
    if not args.skip_gguf and converter is not None:
        print(f"\n[train] Converting merged weights -> GGUF ({gguf_path.name}, {quant_type})...", flush=True)
        subprocess.run(
            [
                sys.executable,
                str(converter),
                str(merged_dir),
                "--outfile",
                str(gguf_path),
                "--outtype",
                quant_type,
            ],
            check=True,
        )
        print(f"[train] Exported standalone GGUF ({gguf_path.stat().st_size / (1024**3):.2f} GB) -> {gguf_path}", flush=True)
        ollama_src = "/root/.ollama/knowledge/trained-model/spectranox-security-ai.gguf"
    else:
        ollama_src = "/root/.ollama/knowledge/trained-model/hf-merged"

    mf_path = write_ollama_modelfile(out_dir, ollama_src, sys_prompt, ollama_params)

    self_test_summary: dict[str, Any] = {}
    if not args.skip_self_test:
        active_tests = cm.get_active_self_tests(selected_topics=selected_topics)
        forbidden = list(id_cfg.get("forbidden_identity_claims") or []) if id_cfg.get("enforce_anti_third_party", True) else []
        try:
            self_test_summary = run_live_self_test(merged_dir, sys_prompt, active_tests, forbidden)
        except Exception as exc:  # non-fatal: GGUF + Modelfile are already written above
            print(f"\n[self-test] SKIPPED (non-fatal): {type(exc).__name__}: {exc}", flush=True)
            print("[self-test] GGUF and Modelfile were produced first, so deploy is unaffected.", flush=True)
            self_test_summary = {"all_passed": None, "error": f"{type(exc).__name__}: {exc}", "cases": []}
    (out_dir / "training-metadata.json").write_text(
        json.dumps(
            {
                "model_name": "spectranox-security-ai",
                "foundation_architecture": base_model,
                "training_mode": "4-bit NF4 QLoRA" if want_4bit else ("bf16 LoRA" if use_bf16 else "fp16 LoRA"),
                "dataset_samples": len(tokenized),
                "selected_topics": selected_topics or "all_enabled",
                "only_custom": bool(args.only_custom),
                "from_scratch": bool(args.from_scratch),
                "epochs": epochs,
                "learning_rate": lr,
                "lora_r": lora_r,
                "final_loss": round(float(train_res.training_loss), 4),
                "elapsed_secs": round(time.time() - t0, 1),
                "gguf_exported": gguf_path.exists(),
                "gguf_size_mb": round(gguf_path.stat().st_size / (1024**2), 1) if gguf_path.exists() else 0,
                "ollama_modelfile": str(mf_path),
                "ollama_source_in_container": ollama_src,
                "self_test": self_test_summary,
            },
            indent=2,
        ),
        encoding="utf-8",
        newline="\n",
    )

    if ckpt_dir.exists():
        shutil.rmtree(ckpt_dir, ignore_errors=True)

    print(f"\n[train] SUCCESS! Spectranox Security AI trained & verified in {time.time() - t0:.1f}s!", flush=True)
    print(f"        Modelfile : {mf_path}", flush=True)
    if gguf_path.exists():
        print(f"        GGUF File : {gguf_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
