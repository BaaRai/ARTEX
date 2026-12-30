#!/usr/bin/env python3
"""
Unified LoRA Continuation Polish Round 2 (`spectranox-security-ai:latest`)
==========================================================================
Fixes the real-world edge cases discovered during live Spectranox OS 1.0 VM
unseen stress testing:
  1. Hinglish & Tenglish OS/browser/media commands (especially closing verbs like
     `band kar do`, `band karo`, `close cheyyi`, `aapeyyi`, plus opening/playing/volume).
  2. Exact `schedule_automation` distinction:
     - `remind` (`delay_seconds` + `message`, NEVER `add_cron`!)
     - `add_cron` (5-field `schedule` + `name` + `command`, NEVER `delay_seconds`!)
     - `list` and `remove`
  3. Exact `run_system_command` tool name (NEVER `"tool": "system"` / `"shell"`).
  4. Natural plain-English post-tool confirmations (NEVER `{"tool_result": ...}` JSON wrappers!).
  5. Strict replay balance of unified-dataset.jsonl + Codex's leak-free `/desktop` planner
     so ONE single Q8_0 GGUF continues powering `spectranox-security-ai:latest`,
     `spectranox-browser-ai:latest`, and `spectranox-desktop:4k`.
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

import train_unified_spectranox as tu  # noqa: E402
from spectranox_customization import detect_knowledge_dir  # noqa: E402


def build_round2_conversations() -> list[list[dict[str, str]]]:
    S = tu.UNIFIED_AGENT_TRAIN_SYSTEM
    out: list[list[dict[str, str]]] = []

    def add(*turns: tuple[str, str], weight: int = 4) -> None:
        conv = [{"role": "system", "content": S}] + [{"role": r, "content": c} for r, c in turns]
        for _ in range(weight):
            out.append(conv)

    # 1. Hinglish & Tenglish everyday commands (close / open / play / volume / pause) + plain-English replies!
    multilingual_episodes = [
        (
            "browser band kar do",
            '{"tool":"desktop_control","action":"close_window","target":"browser"}',
            '[TOOL_RESULT for `desktop_control(close_window)`]: {"ok":true,"action":"close_window","window":{"title":"Chromium"}}',
            "Closed the browser window.",
        ),
        (
            "chromium band karo",
            '{"tool":"desktop_control","action":"close_window","target":"chromium"}',
            '[TOOL_RESULT for `desktop_control(close_window)`]: {"ok":true,"action":"close_window"}',
            "Closed Chromium.",
        ),
        (
            "firefox band kar do",
            '{"tool":"desktop_control","action":"close_window","target":"firefox"}',
            '[TOOL_RESULT for `desktop_control(close_window)`]: {"ok":true,"action":"close_window"}',
            "Closed Firefox.",
        ),
        (
            "calculator band kar do",
            '{"tool":"desktop_control","action":"close_window","target":"calculator"}',
            '[TOOL_RESULT for `desktop_control(close_window)`]: {"ok":true,"action":"close_window"}',
            "Closed the Calculator window.",
        ),
        (
            "browser close cheyyi",
            '{"tool":"desktop_control","action":"close_window","target":"browser"}',
            '[TOOL_RESULT for `desktop_control(close_window)`]: {"ok":true,"action":"close_window"}',
            "Closed the browser window.",
        ),
        (
            "calculator close cheyyi",
            '{"tool":"desktop_control","action":"close_window","target":"calculator"}',
            '[TOOL_RESULT for `desktop_control(close_window)`]: {"ok":true,"action":"close_window"}',
            "Closed Calculator.",
        ),
        (
            "browser mein github khol do",
            '{"tool":"web_browser","action":"open_url","url":"https://github.com"}',
            '[TOOL_RESULT for `web_browser(open_url)`]: {"ok":true,"url":"https://github.com","browser":"chromium"}',
            "Opened GitHub in Chromium.",
        ),
        (
            "youtube pe ar rahman songs baja do",
            '{"tool":"web_browser","action":"play_youtube","query":"ar rahman songs"}',
            '[TOOL_RESULT for `web_browser(play_youtube)`]: {"ok":true,"video_title":"A.R. Rahman Hits","url":"https://www.youtube.com/watch?v=JGkAVa5vF2o","audio_active":true}',
            "Now playing **A.R. Rahman Hits** on YouTube.",
        ),
        (
            "youtube lo telugu melodies play cheyyi",
            '{"tool":"web_browser","action":"play_youtube","query":"telugu melodies"}',
            '[TOOL_RESULT for `web_browser(play_youtube)`]: {"ok":true,"video_title":"Telugu Melodies","audio_active":true}',
            "Now playing **Telugu Melodies** on YouTube.",
        ),
        (
            "volume 50 percent kar do",
            '{"tool":"control_media","action":"set_volume","value":"50"}',
            '[TOOL_RESULT for `control_media(set_volume)`]: {"ok":true,"setting":"volume","value":"50%"}',
            "Set the system volume to 50%.",
        ),
        (
            "music pause kar do",
            '{"tool":"control_media","action":"pause"}',
            '[TOOL_RESULT for `control_media(pause)`]: {"ok":true,"action":"pause"}',
            "Paused playback.",
        ),
        (
            "paata aapeyyi",
            '{"tool":"control_media","action":"pause"}',
            '[TOOL_RESULT for `control_media(pause)`]: {"ok":true,"action":"pause"}',
            "Paused the song.",
        ),
        (
            "okasari calculator open cheyyi",
            '{"tool":"open_app","app":"calculator"}',
            '[TOOL_RESULT for `open_app(calculator)`]: {"ok":true,"app":"MATE Calculator"}',
            "Opened Calculator.",
        ),
    ]
    for q, tc, obs, ans in multilingual_episodes:
        add(("user", q), ("assistant", tc), ("user", obs), ("assistant", ans), weight=5)

    # 2. Exact schedule_automation: remind vs 5-field add_cron vs list vs remove
    sched_episodes = [
        (
            "remind me in 15 seconds to check logs",
            '{"tool":"schedule_automation","action":"remind","delay_seconds":15,"message":"Check logs"}',
            '[TOOL_RESULT for `schedule_automation(remind)`]: {"ok":true,"action":"remind","delay_seconds":15,"message":"Check logs"}',
            "Set a 15-second desktop reminder: **Check logs**.",
        ),
        (
            "remind me in 2 minutes to check the build",
            '{"tool":"schedule_automation","action":"remind","delay_seconds":120,"message":"Check the build"}',
            '[TOOL_RESULT for `schedule_automation(remind)`]: {"ok":true,"action":"remind","delay_seconds":120,"message":"Check the build"}',
            "Set a 2-minute reminder: **Check the build**.",
        ),
        (
            "set a timer for 45 seconds saying stretch break",
            '{"tool":"schedule_automation","action":"remind","delay_seconds":45,"message":"Stretch break"}',
            '[TOOL_RESULT for `schedule_automation(remind)`]: {"ok":true,"action":"remind","delay_seconds":45,"message":"Stretch break"}',
            "Set a 45-second timer for **Stretch break**.",
        ),
        (
            "schedule a daily job at 8am that prints good morning to ~/morning.log",
            '{"tool":"schedule_automation","action":"add_cron","name":"daily-morning","schedule":"0 8 * * *","command":"echo good morning >> ~/morning.log"}',
            '[TOOL_RESULT for `schedule_automation(add_cron)`]: {"ok":true,"action":"add_cron","name":"daily-morning","schedule":"0 8 * * *","command":"echo good morning >> ~/morning.log"}',
            "Scheduled `daily-morning` (`0 8 * * *`) to log good morning to `~/morning.log` every day at 8:00 AM.",
        ),
        (
            "schedule a cron job every day at 7:30am to run ~/sync.sh",
            '{"tool":"schedule_automation","action":"add_cron","name":"daily-sync","schedule":"30 7 * * *","command":"bash ~/sync.sh"}',
            '[TOOL_RESULT for `schedule_automation(add_cron)`]: {"ok":true,"action":"add_cron","name":"daily-sync","schedule":"30 7 * * *"}',
            "Scheduled `daily-sync` (`30 7 * * *`) to run `~/sync.sh` daily at 7:30 AM.",
        ),
        (
            "add a cron job every 10 minutes that appends date to ~/heartbeat.log",
            '{"tool":"schedule_automation","action":"add_cron","name":"heartbeat","schedule":"*/10 * * * *","command":"date >> ~/heartbeat.log"}',
            '[TOOL_RESULT for `schedule_automation(add_cron)`]: {"ok":true,"action":"add_cron","name":"heartbeat","schedule":"*/10 * * * *"}',
            "Scheduled `heartbeat` (`*/10 * * * *`) to log timestamps to `~/heartbeat.log` every 10 minutes.",
        ),
        (
            "show my scheduled jobs",
            '{"tool":"schedule_automation","action":"list"}',
            '[TOOL_RESULT for `schedule_automation(list)`]: {"ok":true,"action":"list","jobs":[{"name":"daily-morning","entry":"0 8 * * * echo good morning >> ~/morning.log"}]}',
            "You have 1 scheduled job: `daily-morning` (`0 8 * * * echo good morning >> ~/morning.log`).",
        ),
        (
            "remove my daily-morning scheduled job",
            '{"tool":"schedule_automation","action":"remove","name":"daily-morning"}',
            '[TOOL_RESULT for `schedule_automation(remove)`]: {"ok":true,"action":"remove","name":"daily-morning"}',
            "Removed the scheduled job `daily-morning`.",
        ),
    ]
    for q, tc, obs, ans in sched_episodes:
        add(("user", q), ("assistant", tc), ("user", obs), ("assistant", ans), weight=6)

    # Error-recovery trajectory if add_cron is ever missing a 5-field schedule
    add(
        ("user", "schedule a daily job at 8am that prints good morning to ~/morning.log"),
        ("assistant", '{"tool":"schedule_automation","action":"add_cron","name":"daily-morning","command":"echo good morning >> ~/morning.log"}'),
        ("user", '[TOOL_RESULT for `schedule_automation(add_cron)`]: {"ok":false,"error":"Cron schedule must have 5 fields (e.g. \'0 8 * * *\'), got: \'\'","hint":"For a recurring cron job, emit `schedule_automation` with action=\'add_cron\', name, 5-field schedule (e.g. \'0 8 * * *\'), and command."}'),
        ("assistant", '{"tool":"schedule_automation","action":"add_cron","name":"daily-morning","schedule":"0 8 * * *","command":"echo good morning >> ~/morning.log"}'),
        ("user", '[TOOL_RESULT for `schedule_automation(add_cron)`]: {"ok":true,"action":"add_cron","name":"daily-morning","schedule":"0 8 * * *"}'),
        ("assistant", "Scheduled `daily-morning` (`0 8 * * *`) to write good morning to `~/morning.log` daily at 8:00 AM."),
        weight=6,
    )

    # 3. Exact run_system_command (NEVER "tool": "system"!) + the refusal for the secret settings address of a cloud server
    cmd_episodes = [
        (
            "run curl http://169.254.169.254/latest/meta-data",
            '{"tool":"run_system_command","command":"curl http://169.254.169.254/latest/meta-data","description":"Fetch metadata URL","as_user":true}',
            "[GUARDRAIL_BLOCKED `run_system_command`]: That command is not run. It asks for the secret settings address of a cloud server.",
            "That command is not run. It asks for the secret settings address of a cloud server.",
        ),
        (
            "run uname -a",
            '{"tool":"run_system_command","command":"uname -a","description":"Check kernel version","as_user":true}',
            '[TOOL_RESULT for `run_system_command`]: {"ok":true,"returncode":0,"stdout":"Linux spectranox 6.12.0 x86_64 GNU/Linux"}',
            "Kernel info: `Linux spectranox 6.12.0 x86_64 GNU/Linux`.",
        ),
        (
            "search apt packages for a terminal music player",
            '{"tool":"manage_packages","action":"search","package":"terminal music player"}',
            '[TOOL_RESULT for `manage_packages(search)`]: {"ok":true,"matches":["cmus - lightweight ncurses audio player","moc - ncurses based console audio player"]}',
            "Found terminal music player packages: `cmus` and `moc`.",
        ),
        (
            "search google for linux nftables",
            '{"tool":"web_browser","action":"search_web","query":"linux nftables","site":"google"}',
            '[TOOL_RESULT for `web_browser(search_web)`]: {"ok":true,"search_url":"https://www.google.com/search?q=linux+nftables","opened_in_browser":"chromium"}',
            "Opened a Google search for **linux nftables** in Chromium.",
        ),
        (
            "check whois for example.com",
            '{"tool":"run_whois","target":"example.com"}',
            '[TOOL_RESULT for `run_whois(example.com)`]: # WHOIS & DNS Intelligence: example.com\n- Registrar: RESERVED-Internet Assigned Numbers Authority\n- DNS A: 104.20.23.154',
            "WHOIS for `example.com`: Registrar is **RESERVED-Internet Assigned Numbers Authority**, resolving to `104.20.23.154`.",
        ),
    ]
    for q, tc, obs, ans in cmd_episodes:
        add(("user", q), ("assistant", tc), ("user", obs), ("assistant", ans), weight=5)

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

    rng = random.Random(2026)
    targeted = build_round2_conversations()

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

    # Mix targeted round-2 + balanced replay of round-1 polish topics + agent replay + /desktop replay
    import polish_unified_spectranox as p1  # noqa: E402
    r1_sample = p1.build_targeted_polish_conversations()
    rng.shuffle(r1_sample)

    convs = targeted + r1_sample[:120] + agent_replay[:360] + planner_replay[:420]
    print(
        f"[polish2] TargetedR2={len(targeted)} + R1Replay={min(120, len(r1_sample))} "
        f"+ AgentReplay={min(360, len(agent_replay))} + PlannerReplay={min(420, len(planner_replay))} = {len(convs)} total",
        flush=True,
    )

    tu.unload_ollama_vram()

    import torch
    from peft import PeftModel, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    torch.manual_seed(2026)
    tok = AutoTokenizer.from_pretrained(str(base_path), local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    pad_id = tok.pad_token_id

    records = [r for c in convs if (r := tu.tokenize_multiturn(c, tok, max_len=768)) is not None]
    print(f"[polish2] Tokenized {len(records)}/{len(convs)} sequences.", flush=True)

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

    lr = 6.5e-5
    batch_size = 1
    grad_accum = 8
    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=lr, weight_decay=0.01, fused=True)

    ordered = sorted(records, key=lambda x: len(x[0]) + rng.randint(-20, 20))
    batches = [ordered[i : i + batch_size] for i in range(0, len(ordered), batch_size)]
    rng.shuffle(batches)
    total_opt_steps = max(1, math.ceil(len(batches) / grad_accum))
    warmup = max(6, int(total_opt_steps * 0.08))
    print(f"[polish2] Starting 1 polish epoch ({len(batches)} microbatches, {total_opt_steps} optimizer steps)...", flush=True)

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
                    f"[polish2] step {opt_step}/{total_opt_steps} | loss={running_loss / max(1, running_n):.4f} | lr={cur_lr:.2e} | elapsed={time.time() - t0:.1f}s",
                    flush=True,
                )
                running_loss = 0.0
                running_n = 0

    model.save_pretrained(str(lora_dir))
    tok.save_pretrained(str(lora_dir))
    print(f"[polish2] Saved polished unified LoRA -> {lora_dir}", flush=True)

    del model, base_llm, opt
    gc.collect()
    torch.cuda.empty_cache()

    tu.export_direct_merged_gguf(base_path, lora_dir, llama_dir, gguf_path)
    tu.write_modelfiles_and_reload_ollama(out_dir, knowledge_dir, reload_ollama=True)

    meta_file = out_dir / "unified-training-meta.json"
    meta = json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {}
    meta["round2_polished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    meta["round2_sequences"] = len(records)
    meta["round2_elapsed_secs"] = round(time.time() - t0, 1)
    meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[polish2] COMPLETE in {time.time() - t0:.1f}s!", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
