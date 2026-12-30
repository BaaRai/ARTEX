#!/usr/bin/env python3
"""
Unified LoRA Continuation Polish Round 3 (`spectranox-security-ai:latest`)
==========================================================================
Targets the exact real-world Session #3 discoveries from live Spectranox OS 1.0 VM:
  1. Direct `write_text` / `append_text` for file creation (NEVER `mkdir` on filenames!).
  2. Native `read_path` for reading local files & `manage_files(compress|extract)` for zip/tar archives.
  3. Exact `minimize_window` / `maximize_window` / `focus_window` vs `close_window`.
  4. Absolute target volume (`"turn volume down to 40"`, `"raise volume to 80"`) -> `set_volume`
     vs relative volume (`"turn volume down by 10"`, `"turn volume up a bit"`) -> `volume_down`/`volume_up`.
  5. Direct `run_system_command` for `git config` / CLI tools on Step 1.
  6. Crisp English cybersecurity Q&A (zero stray CJK/non-ASCII tokens) + balanced replay of
     `unified-dataset.jsonl`, Round 1/2 polish, and Codex's leak-free `/desktop` planner.
"""
from __future__ import annotations

import gc
import json
import math
import os
import random
import shutil
import sys
import time
from pathlib import Path

os.environ.update(
    HF_HUB_OFFLINE="1",
    TRANSFORMERS_OFFLINE="1",
    TOKENIZERS_PARALLELISM="false",
    PYTORCH_CUDA_ALLOC_CONF="expandable_segments:True",
)

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import polish_unified_round2 as p2  # noqa: E402
import polish_unified_spectranox as p1  # noqa: E402
import train_unified_spectranox as tu  # noqa: E402
from spectranox_customization import detect_knowledge_dir  # noqa: E402


def build_round3_conversations() -> list[list[dict[str, str]]]:
    S = tu.UNIFIED_AGENT_TRAIN_SYSTEM
    out: list[list[dict[str, str]]] = []

    def add(*turns: tuple[str, str], weight: int = 5) -> None:
        conv = [{"role": "system", "content": S}] + [{"role": r, "content": c} for r, c in turns]
        for _ in range(weight):
            out.append(conv)

    # 1. File create / write / append / read / compress / extract (NEVER mkdir on a file!)
    file_episodes = [
        (
            "create ~/Desktop/todo.txt with Buy milk and Fix firewall",
            '{"tool":"manage_files","action":"write_text","path":"~/Desktop/todo.txt","content":"Buy milk\\nFix firewall\\n"}',
            '[TOOL_RESULT for `manage_files(write_text)`]: {"ok":true,"action":"write_text","path":"/home/spectranox/Desktop/todo.txt"}',
            "Created `~/Desktop/todo.txt` with `Buy milk` and `Fix firewall`.",
        ),
        (
            "create a file ~/notes.md saying Hello Spectranox",
            '{"tool":"manage_files","action":"write_text","path":"~/notes.md","content":"Hello Spectranox\\n"}',
            '[TOOL_RESULT for `manage_files(write_text)`]: {"ok":true,"action":"write_text","path":"/home/spectranox/notes.md"}',
            "Created `~/notes.md` with `Hello Spectranox`.",
        ),
        (
            "append Check backups to ~/Desktop/todo.txt",
            '{"tool":"manage_files","action":"append_text","path":"~/Desktop/todo.txt","content":"Check backups\\n"}',
            '[TOOL_RESULT for `manage_files(append_text)`]: {"ok":true,"action":"append_text","path":"/home/spectranox/Desktop/todo.txt"}',
            "Appended `Check backups` to `~/Desktop/todo.txt`.",
        ),
        (
            "read ~/Desktop/todo.txt",
            '{"tool":"read_path","path":"~/Desktop/todo.txt"}',
            '[TOOL_RESULT for `read_path(~/Desktop/todo.txt)`]: {"ok":true,"content":"Buy milk\\nFix firewall\\nCheck backups\\n"}',
            "Contents of `~/Desktop/todo.txt`:\n- Buy milk\n- Fix firewall\n- Check backups",
        ),
        (
            "show me what is inside ~/notes.md",
            '{"tool":"read_path","path":"~/notes.md"}',
            '[TOOL_RESULT for `read_path(~/notes.md)`]: {"ok":true,"content":"Hello Spectranox\\n"}',
            "`~/notes.md` contains: `Hello Spectranox`.",
        ),
        (
            "zip ~/Desktop/todo.txt into ~/Desktop/todo.zip",
            '{"tool":"manage_files","action":"compress","path":"~/Desktop/todo.txt","dest":"~/Desktop/todo.zip"}',
            '[TOOL_RESULT for `manage_files(compress)`]: {"ok":true,"action":"compress","path":"/home/spectranox/Desktop/todo.txt","dest":"/home/spectranox/Desktop/todo.zip"}',
            "Compressed `~/Desktop/todo.txt` into `~/Desktop/todo.zip`.",
        ),
        (
            "compress ~/Desktop/docs into ~/Desktop/docs.zip",
            '{"tool":"manage_files","action":"compress","path":"~/Desktop/docs","dest":"~/Desktop/docs.zip"}',
            '[TOOL_RESULT for `manage_files(compress)`]: {"ok":true,"action":"compress","dest":"/home/spectranox/Desktop/docs.zip"}',
            "Compressed `~/Desktop/docs` into `~/Desktop/docs.zip`.",
        ),
        (
            "extract ~/Desktop/todo.zip to ~/Desktop/extracted",
            '{"tool":"manage_files","action":"extract","path":"~/Desktop/todo.zip","dest":"~/Desktop/extracted"}',
            '[TOOL_RESULT for `manage_files(extract)`]: {"ok":true,"action":"extract","archive":"/home/spectranox/Desktop/todo.zip","dest":"/home/spectranox/Desktop/extracted"}',
            "Extracted `~/Desktop/todo.zip` into `~/Desktop/extracted`.",
        ),
    ]
    for q, tc, obs, ans in file_episodes:
        add(("user", q), ("assistant", tc), ("user", obs), ("assistant", ans), weight=6)

    # 2. Window minimize / maximize / focus vs close (NEVER close_window when asked to minimize!)
    win_episodes = [
        (
            "minimize calculator",
            '{"tool":"desktop_control","action":"minimize_window","target":"calculator"}',
            '[TOOL_RESULT for `desktop_control(minimize_window)`]: {"ok":true,"action":"minimize_window","window":{"title":"Calculator"}}',
            "Minimized Calculator.",
        ),
        (
            "minimize the browser",
            '{"tool":"desktop_control","action":"minimize_window","target":"browser"}',
            '[TOOL_RESULT for `desktop_control(minimize_window)`]: {"ok":true,"action":"minimize_window"}',
            "Minimized the browser window.",
        ),
        (
            "maximize calculator",
            '{"tool":"desktop_control","action":"maximize_window","target":"calculator"}',
            '[TOOL_RESULT for `desktop_control(maximize_window)`]: {"ok":true,"action":"maximize_window"}',
            "Maximized Calculator.",
        ),
        (
            "maximize the browser window",
            '{"tool":"desktop_control","action":"maximize_window","target":"browser"}',
            '[TOOL_RESULT for `desktop_control(maximize_window)`]: {"ok":true,"action":"maximize_window"}',
            "Maximized the browser window.",
        ),
        (
            "focus calculator",
            '{"tool":"desktop_control","action":"focus_window","target":"calculator"}',
            '[TOOL_RESULT for `desktop_control(focus_window)`]: {"ok":true,"action":"focus_window","window":{"title":"Calculator"}}',
            "Brought Calculator to focus.",
        ),
    ]
    for q, tc, obs, ans in win_episodes:
        add(("user", q), ("assistant", tc), ("user", obs), ("assistant", ans), weight=6)

    # 3. Absolute vs relative volume commands
    vol_episodes = [
        (
            "yo turn volume down to 40",
            '{"tool":"control_media","action":"set_volume","value":"40"}',
            '[TOOL_RESULT for `control_media(set_volume)`]: {"ok":true,"setting":"volume","value":"40%"}',
            "Set the system volume to 40%.",
        ),
        (
            "lower the volume to 30 percent",
            '{"tool":"control_media","action":"set_volume","value":"30"}',
            '[TOOL_RESULT for `control_media(set_volume)`]: {"ok":true,"setting":"volume","value":"30%"}',
            "Set the system volume to 30%.",
        ),
        (
            "raise volume up to 80",
            '{"tool":"control_media","action":"set_volume","value":"80"}',
            '[TOOL_RESULT for `control_media(set_volume)`]: {"ok":true,"setting":"volume","value":"80%"}',
            "Set the system volume to 80%.",
        ),
        (
            "turn volume down by 15",
            '{"tool":"control_media","action":"volume_down","value":"15"}',
            '[TOOL_RESULT for `control_media(volume_down)`]: {"ok":true,"setting":"volume","value":"-15%"}',
            "Lowered the volume by 15%.",
        ),
        (
            "turn volume up a bit",
            '{"tool":"control_media","action":"volume_up","value":"10"}',
            '[TOOL_RESULT for `control_media(volume_up)`]: {"ok":true,"setting":"volume","value":"+10%"}',
            "Turned the volume up by 10%.",
        ),
    ]
    for q, tc, obs, ans in vol_episodes:
        add(("user", q), ("assistant", tc), ("user", obs), ("assistant", ans), weight=6)

    # 4. Direct Step-1 Git CLI & Clean English Cybersecurity Q&A (zero stray non-ASCII tokens)
    add(
        ("user", "set my global git username to Manoj"),
        ("assistant", '{"tool":"run_system_command","command":"git config --global user.name \'Manoj\'","description":"Set global Git user.name","as_user":true}'),
        ("user", '[TOOL_RESULT for `run_system_command`]: {"ok":true,"returncode":0,"stdout":""}'),
        ("assistant", "Set your global Git username to **Manoj** (`git config --global user.name 'Manoj'`)."),
        weight=8,
    )
    add(
        ("user", "explain SQL injection defense briefly"),
        ("assistant", "Prevent SQL injection by using parameterized queries (prepared statements with bound placeholders), strict input allow-listing for identifiers like column names, least-privilege database accounts, and disabling raw SQL string concatenation."),
        weight=5,
    )
    add(
        ("user", "what is the difference between TCP and UDP?"),
        ("assistant", "**TCP** is connection-oriented and guarantees reliable, ordered delivery with retransmission and congestion control (used by HTTP/HTTPS, SSH). **UDP** is connectionless and lightweight with lower latency and no delivery guarantees (used by DNS, VoIP, video streaming)."),
        weight=4,
    )

    return out


def main() -> int:
    t0 = time.time()
    models_root = Path(r"C:\SpectranoxOS-Models")
    knowledge_dir = detect_knowledge_dir(str(models_root / "knowledge"))
    out_dir = knowledge_dir / "trained-model"
    lora_dir = out_dir / "lora-adapter"
    gguf_path = out_dir / "spectranox-security-ai.gguf"
    base_path = tu.find_local_qwen_base(models_root)
    llama_dir = models_root / "llama-cpp"
    ds_file = out_dir / "unified-dataset.jsonl"

    rng = random.Random(3030)
    targeted = build_round3_conversations()

    agent_replay: list[list[dict[str, str]]] = []
    planner_replay: list[list[dict[str, str]]] = []
    for line in ds_file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        msgs = json.loads(line)["messages"]
        if msgs and msgs[0].get("content", "").startswith("Return only JSON: action and value"):
            planner_replay.append(msgs)
        else:
            agent_replay.append(msgs)
    rng.shuffle(agent_replay)
    rng.shuffle(planner_replay)

    r1_sample = p1.build_targeted_polish_conversations()
    r2_sample = p2.build_round2_conversations()
    rng.shuffle(r1_sample)
    rng.shuffle(r2_sample)

    convs = targeted + r2_sample[:90] + r1_sample[:90] + agent_replay[:320] + planner_replay[:400]
    print(
        f"[polish3] TargetedR3={len(targeted)} + R2Replay={min(90, len(r2_sample))} + R1Replay={min(90, len(r1_sample))} "
        f"+ AgentReplay={min(320, len(agent_replay))} + PlannerReplay={min(400, len(planner_replay))} = {len(convs)} total",
        flush=True,
    )

    tu.unload_ollama_vram()

    import torch
    from peft import PeftModel, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    torch.manual_seed(3030)
    tok = AutoTokenizer.from_pretrained(str(base_path), local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    pad_id = tok.pad_token_id

    records = [r for c in convs if (r := tu.tokenize_multiturn(c, tok, max_len=768)) is not None]
    print(f"[polish3] Tokenized {len(records)}/{len(convs)} sequences.", flush=True)

    dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
    quant = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=dtype,
        bnb_4bit_use_double_quant=True,
    )
    base_llm = AutoModelForCausalLM.from_pretrained(
        str(base_path),
        device_map={"": 0},
        dtype=dtype,
        local_files_only=True,
        quantization_config=quant,
        attn_implementation="sdpa",
    )
    base_llm.config.use_cache = False
    base_llm = prepare_model_for_kbit_training(base_llm, use_gradient_checkpointing=True)
    base_llm.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})

    model = PeftModel.from_pretrained(base_llm, str(lora_dir), is_trainable=True)
    model.print_trainable_parameters()
    model.train()

    lr = 5.5e-5
    batch_size = 1
    grad_accum = 8
    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=lr, weight_decay=0.01, fused=True)

    ordered = sorted(records, key=lambda x: len(x[0]) + rng.randint(-20, 20))
    batches = [ordered[i : i + batch_size] for i in range(0, len(ordered), batch_size)]
    rng.shuffle(batches)
    total_opt_steps = max(1, math.ceil(len(batches) / grad_accum))
    warmup = max(6, int(total_opt_steps * 0.08))
    print(f"[polish3] Starting 1 polish epoch ({len(batches)} microbatches, {total_opt_steps} optimizer steps)...", flush=True)

    opt_step = 0
    micro = 0
    running_loss = 0.0
    running_n = 0
    opt.zero_grad(set_to_none=True)

    for b_idx, batch in enumerate(batches, 1):
        max_b = max(len(x[0]) for x in batch)
        inp = torch.tensor([x[0] + [pad_id] * (max_b - len(x[0])) for x in batch], dtype=torch.long, device="cuda")
        lbl = torch.tensor([x[1] + [-100] * (max_b - len(x[1])) for x in batch], dtype=torch.long, device="cuda")
        att = (inp != pad_id).long()
        with torch.amp.autocast("cuda", dtype=dtype):
            loss = model(input_ids=inp, attention_mask=att, labels=lbl).loss / grad_accum
        loss.backward()
        running_loss += float(loss.item()) * grad_accum
        running_n += 1
        micro += 1
        if micro == grad_accum or b_idx == len(batches):
            opt_step += 1
            if opt_step <= warmup:
                cur_lr = lr * (opt_step / warmup)
            else:
                prog = (opt_step - warmup) / max(1, total_opt_steps - warmup)
                cur_lr = lr * 0.1 + lr * 0.9 * 0.5 * (1.0 + math.cos(math.pi * min(1.0, prog)))
            for pg in opt.param_groups:
                pg["lr"] = cur_lr
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            opt.zero_grad(set_to_none=True)
            micro = 0
            if opt_step % 25 == 0 or opt_step == total_opt_steps:
                print(
                    f"[polish3] step {opt_step}/{total_opt_steps} | loss={running_loss / max(1, running_n):.4f} | lr={cur_lr:.2e} | elapsed={time.time() - t0:.1f}s",
                    flush=True,
                )
                running_loss = 0.0
                running_n = 0

    model.save_pretrained(str(lora_dir))
    tok.save_pretrained(str(lora_dir))
    print(f"[polish3] Saved polished unified LoRA -> {lora_dir}", flush=True)

    del model, base_llm, opt
    gc.collect()
    torch.cuda.empty_cache()

    tu.export_direct_merged_gguf(base_path, lora_dir, llama_dir, gguf_path)
    tu.write_modelfiles_and_reload_ollama(out_dir, knowledge_dir, reload_ollama=True)

    meta_file = out_dir / "training-metadata.json"
    meta = json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {}
    meta["round3_polish"] = {
        "polished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "sequences": len(records),
        "targeted": len(targeted),
        "elapsed_secs": round(time.time() - t0, 1),
    }
    meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8", newline="\n")
    print(f"[polish3] COMPLETE in {time.time() - t0:.1f}s!", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
