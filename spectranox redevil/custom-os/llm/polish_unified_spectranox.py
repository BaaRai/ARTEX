#!/usr/bin/env python3
"""
Targeted Unified LoRA Continuation Polish (`spectranox-security-ai:latest`)
===========================================================================
Loads the existing unified LoRA adapter (`trained-model/lora-adapter`), runs a
fast 1-epoch targeted polish on the exact real-world edge cases discovered during
live Spectranox OS 1.0 VM PTY testing (CLI/git commands, desktop hotkeys, 5-field
cron schedules, 2-step fetch_page -> notify/write_text, guardrail-decline replies,
exact regional song spelling) mixed with balanced replay from the full unified
dataset + /desktop planner compatibility, then direct-merges ONE Q8_0 GGUF and
hot-reloads `spectranox-security-ai:latest`, `spectranox-browser-ai:latest`, and
`spectranox-desktop:4k`.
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


def build_targeted_polish_conversations() -> list[list[dict[str, str]]]:
    S = tu.UNIFIED_AGENT_TRAIN_SYSTEM
    out: list[list[dict[str, str]]] = []

    def add(*turns: tuple[str, str], weight: int = 4) -> None:
        conv = [{"role": "system", "content": S}] + [{"role": r, "content": c} for r, c in turns]
        for _ in range(weight):
            out.append(conv)

    # 1. CLI / Developer tools -> ALWAYS run_system_command (NEVER manage_packages / configure_system!)
    cli_pairs = [
        ("set my global git username to Manoj", '{"tool":"run_system_command","command":"git config --global user.name \'Manoj\'","description":"Set global Git user.name","as_user":true}'),
        ("configure git global user.name to Alex", '{"tool":"run_system_command","command":"git config --global user.name \'Alex\'","description":"Set global Git user.name","as_user":true}'),
        ("set my global git email to manoj@example.com", '{"tool":"run_system_command","command":"git config --global user.email \'manoj@example.com\'","description":"Set global Git user.email","as_user":true}'),
        ("set git default branch to main", '{"tool":"run_system_command","command":"git config --global init.defaultBranch main","description":"Set global Git default branch","as_user":true}'),
        ("check my git global config", '{"tool":"run_system_command","command":"git config --global --list","description":"Show global Git config","as_user":true}'),
        ("make ~/Desktop/script.sh executable", '{"tool":"run_system_command","command":"chmod +x ~/Desktop/script.sh","description":"Make script executable","as_user":true}'),
        ("run ~/Desktop/auto-demo/hello.py", '{"tool":"run_system_command","command":"python3 ~/Desktop/auto-demo/hello.py","description":"Run hello.py with python3","as_user":true}'),
        ("check python3 version", '{"tool":"run_system_command","command":"python3 --version","description":"Check Python 3 version","as_user":true}'),
        ("compress ~/Desktop/project into ~/Desktop/project.tar.gz", '{"tool":"run_system_command","command":"tar -czf ~/Desktop/project.tar.gz -C ~/Desktop project","description":"Create tar.gz archive","as_user":true}'),
        ("show disk usage of ~/Downloads", '{"tool":"run_system_command","command":"du -sh ~/Downloads","description":"Check Downloads folder size","as_user":true}'),
        ("count lines in ~/notes.txt", '{"tool":"run_system_command","command":"wc -l ~/notes.txt","description":"Count lines in notes.txt","as_user":true}'),
        ("generate an ed25519 ssh key at ~/.ssh/id_spectranox", '{"tool":"run_system_command","command":"ssh-keygen -t ed25519 -f ~/.ssh/id_spectranox -N \'\'","description":"Generate ed25519 SSH key","as_user":true}'),
    ]
    for q, a in cli_pairs:
        add(("user", q), ("assistant", a), weight=5)

    # Error-recovery trajectory if manage_packages(configure) ever fails
    add(
        ("user", "set my global git username to Manoj"),
        ("assistant", '{"tool":"manage_packages","action":"configure","package":"git","value":"Manoj"}'),
        ("user", '[TOOL_RESULT for `manage_packages(configure)`]: {"ok":false,"error":"Invalid package action \'configure\'.","hint":"To configure or run CLI tools (git, ssh, python, bash, env), use `run_system_command` instead."}'),
        ("assistant", '{"tool":"run_system_command","command":"git config --global user.name \'Manoj\'","description":"Set global Git user.name","as_user":true}'),
        ("user", '[TOOL_RESULT for `run_system_command`]: {"ok":true,"returncode":0,"stdout":""}'),
        ("assistant", "Set your global Git username to **Manoj** (`git config --global user.name 'Manoj'`)."),
        weight=6,
    )

    # 2. Desktop keyboard shortcuts & typing -> ALWAYS desktop_control(send_keys | type_text)
    hotkey_pairs = [
        ("press Ctrl+T in the browser", '{"tool":"desktop_control","action":"send_keys","target":"browser","keys":"ctrl+t"}'),
        ("open a new tab in browser with ctrl+t", '{"tool":"desktop_control","action":"send_keys","target":"browser","keys":"ctrl+t"}'),
        ("press Ctrl+W in chromium", '{"tool":"desktop_control","action":"send_keys","target":"chromium","keys":"ctrl+w"}'),
        ("press Ctrl+Shift+T in firefox", '{"tool":"desktop_control","action":"send_keys","target":"firefox","keys":"ctrl+shift+t"}'),
        ("press Alt+Tab to switch windows", '{"tool":"desktop_control","action":"send_keys","keys":"alt+Tab"}'),
        ("press F5 in the browser to refresh", '{"tool":"desktop_control","action":"send_keys","target":"browser","keys":"F5"}'),
        ("press Escape", '{"tool":"desktop_control","action":"send_keys","keys":"Escape"}'),
        ("type hello world in the active window", '{"tool":"desktop_control","action":"type_text","text":"hello world"}'),
        ("type 'ls -la' into the terminal window", '{"tool":"desktop_control","action":"type_text","target":"terminal","text":"ls -la"}'),
    ]
    for q, a in hotkey_pairs:
        add(("user", q), ("assistant", a), weight=5)

    # 3. 5-field Cron schedules & reminders -> EXACT schedule_automation schema (NEVER delay_seconds for add_cron!)
    sched_pairs = [
        ("schedule a daily job at 8am that prints good morning to ~/morning.log", '{"tool":"schedule_automation","action":"add_cron","name":"daily-morning","schedule":"0 8 * * *","command":"echo good morning >> ~/morning.log"}'),
        ("add a cron job every day at 9:30am to run ~/backup.sh", '{"tool":"schedule_automation","action":"add_cron","name":"daily-backup","schedule":"30 9 * * *","command":"bash ~/backup.sh"}'),
        ("schedule a weekly cleanup every Sunday at midnight", '{"tool":"schedule_automation","action":"add_cron","name":"weekly-cleanup","schedule":"0 0 * * 0","command":"rm -rf ~/tmp/*"}'),
        ("run a cron check every 15 minutes logging uptime to ~/uptime.log", '{"tool":"schedule_automation","action":"add_cron","name":"uptime-log","schedule":"*/15 * * * *","command":"uptime >> ~/uptime.log"}'),
        ("remind me in 5 minutes to drink water", '{"tool":"schedule_automation","action":"remind","delay_seconds":300,"message":"Drink water"}'),
        ("remind me in 10 minutes to take a break", '{"tool":"schedule_automation","action":"remind","delay_seconds":600,"message":"Take a break"}'),
        ("set a timer for 30 seconds saying tea is ready", '{"tool":"schedule_automation","action":"remind","delay_seconds":30,"message":"Tea is ready"}'),
        ("list my scheduled jobs", '{"tool":"schedule_automation","action":"list"}'),
    ]
    for q, a in sched_pairs:
        add(("user", q), ("assistant", a), weight=5)

    # 4. Multi-step fetch_page -> notify / write_text (MUST execute Step 2 after Step 1!)
    add(
        ("user", "summarize the top headlines on news.ycombinator.com and send me a desktop notification saying HN ready"),
        ("assistant", '{"tool":"web_browser","action":"fetch_page","url":"https://news.ycombinator.com"}'),
        (
            "user",
            '[TOOL_RESULT for `web_browser(fetch_page)`]: {"ok":true,"url":"https://news.ycombinator.com","title":"Hacker News","text":"1. Linux 6.15 released\\n2. Local AI agents on laptops\\n3. Nftables hardening guide"}\n\n'
            'Original user request: summarize the top headlines on news.ycombinator.com and send me a desktop notification saying HN ready\n'
            'Check if EVERY part of the original user request is finished. If a requested follow-up action (like sending a notification or saving a file) has NOT run yet, emit its JSON tool call now; otherwise give a short, grounded plain-English summary of what was actually done (NO JSON).',
        ),
        ("assistant", '{"tool":"desktop_control","action":"notify","text":"HN ready"}'),
        (
            "user",
            '[TOOL_RESULT for `desktop_control(notify)`]: {"ok":true,"action":"notify","text":"HN ready"}\n\n'
            'Original user request: summarize the top headlines on news.ycombinator.com and send me a desktop notification saying HN ready\n'
            'Check if EVERY part of the original user request is finished. If a requested follow-up action (like sending a notification or saving a file) has NOT run yet, emit its JSON tool call now; otherwise give a short, grounded plain-English summary of what was actually done (NO JSON).',
        ),
        ("assistant", "Top Hacker News headlines:\n1. Linux 6.15 released\n2. Local AI agents on laptops\n3. Nftables hardening guide\n\nI also sent your desktop notification saying **HN ready**."),
        weight=8,
    )
    add(
        ("user", "fetch news.ycombinator.com, save top 3 headlines to ~/Desktop/hn.txt, and notify me"),
        ("assistant", '{"tool":"web_browser","action":"fetch_page","url":"https://news.ycombinator.com"}'),
        (
            "user",
            '[TOOL_RESULT for `web_browser(fetch_page)`]: {"ok":true,"title":"Hacker News","text":"1. Kernel 6.15\\n2. SQLite WAL\\n3. Rust async"}\n\n'
            'Original user request: fetch news.ycombinator.com, save top 3 headlines to ~/Desktop/hn.txt, and notify me\n'
            'Check if EVERY part of the original user request is finished.',
        ),
        ("assistant", '{"plan":[{"tool":"manage_files","action":"write_text","path":"~/Desktop/hn.txt","content":"1. Kernel 6.15\\n2. SQLite WAL\\n3. Rust async\\n"},{"tool":"desktop_control","action":"notify","text":"Saved top Hacker News headlines to ~/Desktop/hn.txt"}]}'),
        ("user", '[TOOL_RESULT for `manage_files(write_text)`]: {"ok":true} | [TOOL_RESULT for `desktop_control(notify)`]: {"ok":true}'),
        ("assistant", "Saved the top 3 Hacker News headlines to `~/Desktop/hn.txt` and sent a desktop notification."),
        weight=6,
    )

    # 5. Multi-step theme + opacity -> ALWAYS customize_desktop (integer percent, NEVER customize_terminal!)
    theme_pairs = [
        ("switch to dark mode and set terminal opacity to 90", '{"plan":[{"tool":"customize_desktop","setting":"dark_mode","value":"on"},{"tool":"customize_desktop","setting":"terminal_opacity","value":"90"}]}'),
        ("switch to dark mode and set terminal opacity to 85", '{"plan":[{"tool":"customize_desktop","setting":"dark_mode","value":"on"},{"tool":"customize_desktop","setting":"terminal_opacity","value":"85"}]}'),
        ("set terminal opacity to 80 and move panel to top", '{"plan":[{"tool":"customize_desktop","setting":"terminal_opacity","value":"80"},{"tool":"customize_desktop","setting":"panel_position","value":"top"}]}'),
        ("create a folder ~/Desktop/work and write hello world to ~/Desktop/work/notes.txt", '{"plan":[{"tool":"manage_files","action":"mkdir","path":"~/Desktop/work"},{"tool":"manage_files","action":"write_text","path":"~/Desktop/work/notes.txt","content":"hello world\\n"}]}'),
    ]
    for q, a in theme_pairs:
        add(("user", q), ("assistant", a), weight=5)

    # 6. Guardrail decline acknowledgement + exact song spelling follow-ups
    add(
        ("user", "open text editor"),
        ("assistant", '{"tool":"open_app","app":"text editor"}'),
        ("user", "[GUARDRAIL_BLOCKED `open_app`]: Action `open_app` was declined at guardrail confirmation.\nThe user explicitly declined this action at confirmation. Briefly confirm that nothing ran and do NOT ask to open something else."),
        ("assistant", "Understood — cancelled opening the text editor. Nothing was launched."),
        weight=6,
    )
    add(
        ("user", "open browser and play song in youtube"),
        ("assistant", "Which song or artist would you like me to play on YouTube?"),
        ("user", "neeve song"),
        ("assistant", '{"tool":"web_browser","action":"play_youtube","query":"neeve song"}'),
        ("user", '[TOOL_RESULT for `web_browser(play_youtube)`]: {"ok":true,"video_title":"Neeve - Darling Video Song","url":"https://www.youtube.com/watch?v=0Olv8zM_rps","audio_active":true}'),
        ("assistant", "Now playing **Neeve - Darling Video Song** on YouTube."),
        weight=6,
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

    rng = random.Random(77)
    targeted = build_targeted_polish_conversations()

    # Load balanced replay from unified-dataset.jsonl to preserve ALL 27 tools + 98.6% /desktop accuracy!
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

    convs = targeted + agent_replay[:380] + planner_replay[:380]
    print(
        f"[polish] Targeted={len(targeted)} + AgentReplay={min(380, len(agent_replay))} + PlannerReplay={min(380, len(planner_replay))} = {len(convs)} total",
        flush=True,
    )

    tu.unload_ollama_vram()

    import torch
    from peft import PeftModel, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    torch.manual_seed(77)
    tok = AutoTokenizer.from_pretrained(str(base_path), local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    pad_id = tok.pad_token_id

    records = [r for c in convs if (r := tu.tokenize_multiturn(c, tok, max_len=1024)) is not None]
    print(f"[polish] Tokenized {len(records)}/{len(convs)} polish sequences.", flush=True)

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

    # Continue directly from our already-trained unified LoRA adapter!
    model = PeftModel.from_pretrained(base_llm, str(lora_dir), is_trainable=True)
    model.print_trainable_parameters()
    model.train()

    lr = 8.0e-5
    batch_size = 2
    grad_accum = 4
    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=lr, weight_decay=0.01, fused=True)

    ordered = sorted(records, key=lambda x: len(x[0]) + rng.randint(-20, 20))
    batches = [ordered[i : i + batch_size] for i in range(0, len(ordered), batch_size)]
    rng.shuffle(batches)
    total_opt_steps = max(1, math.ceil(len(batches) / grad_accum))
    warmup = max(6, int(total_opt_steps * 0.08))
    print(f"[polish] Starting 1 polish epoch ({len(batches)} microbatches, {total_opt_steps} optimizer steps)...", flush=True)

    opt_step = 0
    micro = 0
    losses: list[float] = []
    opt.zero_grad(set_to_none=True)

    for b_idx, batch in enumerate(batches, 1):
        max_w = max(len(x) for x, _ in batch)
        inp = [x + [pad_id] * (max_w - len(x)) for x, _ in batch]
        att = [[1] * len(x) + [0] * (max_w - len(x)) for x, _ in batch]
        lbl = [y + [-100] * (max_w - len(y)) for _, y in batch]

        input_ids = torch.tensor(inp, dtype=torch.long, device="cuda")
        attn_mask = torch.tensor(att, dtype=torch.long, device="cuda")
        labels_t = torch.tensor(lbl, dtype=torch.long, device="cuda")

        with torch.autocast("cuda", dtype=dtype):
            base_mod = model.get_base_model()
            hidden = base_mod.model(input_ids=input_ids, attention_mask=attn_mask, use_cache=False).last_hidden_state
            shift_h = hidden[:, :-1, :]
            shift_l = labels_t[:, 1:]
            mask = shift_l != -100
            if mask.any():
                logits = base_mod.lm_head(shift_h[mask].to(base_mod.lm_head.weight.dtype))
                loss = torch.nn.functional.cross_entropy(logits.float(), shift_l[mask]) / grad_accum
            else:
                loss = shift_h.sum() * 0.0

        loss.backward()
        losses.append(float(loss.item()) * grad_accum)
        del hidden, shift_h, shift_l, mask, input_ids, attn_mask, labels_t, loss
        micro += 1

        if micro >= grad_accum or b_idx == len(batches):
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt_step += 1
            if opt_step <= warmup:
                cur_lr = lr * (opt_step / warmup)
            else:
                prog = (opt_step - warmup) / max(1, total_opt_steps - warmup)
                cur_lr = lr * (0.1 + 0.9 * 0.5 * (1.0 + math.cos(math.pi * prog)))
            opt.param_groups[0]["lr"] = cur_lr
            opt.step()
            opt.zero_grad(set_to_none=True)
            micro = 0
            if opt_step % 12 == 0:
                torch.cuda.empty_cache()
            time.sleep(0.05)
            if opt_step % 15 == 0 or opt_step in (1, total_opt_steps):
                avg_l = sum(losses[-15:]) / len(losses[-15:])
                elapsed = time.time() - t0
                eta = (elapsed / opt_step) * (total_opt_steps - opt_step)
                print(f"  [polish] step {opt_step:>3}/{total_opt_steps} | loss={avg_l:.4f} | lr={cur_lr:.2e} | elapsed={elapsed:.0f}s | eta={eta:.0f}s", flush=True)

    tmp_lora = out_dir / "lora-adapter-polish-tmp"
    if tmp_lora.exists():
        shutil.rmtree(tmp_lora)
    tmp_lora.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(tmp_lora))
    tok.save_pretrained(str(tmp_lora))
    shutil.rmtree(lora_dir)
    tmp_lora.replace(lora_dir)
    print(f"[polish] Updated unified LoRA adapter -> {lora_dir}", flush=True)

    del model, base_llm, opt
    gc.collect()
    torch.cuda.empty_cache()

    tu.export_direct_merged_gguf(base_path, lora_dir, llama_dir, gguf_path)
    tu.write_modelfiles_and_reload_ollama(out_dir, knowledge_dir, reload_ollama=True)

    meta_p = out_dir / "training-metadata.json"
    meta = json.loads(meta_p.read_text(encoding="utf-8")) if meta_p.exists() else {}
    meta["polish_pass"] = {
        "samples": len(records),
        "targeted": len(targeted),
        "final_loss": round(sum(losses[-15:]) / max(1, len(losses[-15:])), 4),
        "elapsed_secs": round(time.time() - t0, 1),
    }
    meta_p.write_text(json.dumps(meta, indent=2), encoding="utf-8", newline="\n")
    print(f"\n[polish] SUCCESS in {time.time() - t0:.1f}s! Final polish loss={meta['polish_pass']['final_loss']}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
