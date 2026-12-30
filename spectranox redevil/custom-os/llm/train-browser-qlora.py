#!/usr/bin/env python3
"""
Optional RTX 3050 6GB VRAM QLoRA Fine-Tuning Script (Unsloth + GGUF Export)
Trains DeepSeek-R1-Distill-Qwen-1.5B permanently on your accumulated Spectranox
browser captures (`browser-training-dataset.jsonl`) and docs (`dataset.jsonl`),
then exports a Q4_K_M GGUF ready for `ollama create spectranox-browser-custom`.

Run inside WSL2 Ubuntu/Debian or Windows Python with CUDA + Unsloth installed:
  pip install "unsloth[colab-new]" datasets trl peft bitsandbytes accelerate
  python3 train-browser-qlora.py
"""
import json
import os
from pathlib import Path

KNOWLEDGE_DIR = Path(os.environ.get("SPECTRANOX_KNOWLEDGE_DIR", "/mnt/c/SpectranoxOS-Models/knowledge"))
DATASET_FILES = [
    KNOWLEDGE_DIR / "browser-training-dataset.jsonl",
    KNOWLEDGE_DIR / "dataset.jsonl",
]
OUT_DIR = KNOWLEDGE_DIR / "trained-gguf"
BASE_MODEL = os.environ.get("QLORA_BASE_MODEL", "unsloth/DeepSeek-R1-Distill-Qwen-1.5B-unsloth-bnb-4bit")


def load_records() -> list[dict]:
    rows = []
    for p in DATASET_FILES:
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rows.append(json.loads(line))
    return rows


def main():
    records = load_records()
    if len(records) < 5:
        print(f"Found only {len(records)} training sample(s) in {KNOWLEDGE_DIR}.")
        print("Capture more websites via 'manage.ps1 browser-ai open/gather/watch' or run 'manage.ps1 rag export-jsonl' first.")
        return

    from datasets import Dataset
    from trl import SFTTrainer
    from transformers import TrainingArguments
    from unsloth import FastLanguageModel

    print(f"[qlora] Loading {BASE_MODEL} in 4-bit (sized for RTX 3050 6GB VRAM)...")
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=BASE_MODEL,
        max_seq_length=1024,
        dtype=None,
        load_in_4bit=True,
    )
    model = FastLanguageModel.get_peft_model(
        model,
        r=16,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        lora_alpha=16,
        lora_dropout=0,
        bias="none",
        use_gradient_checkpointing="unsloth",
    )

    def fmt(batch):
        texts = []
        for ins, inp, out in zip(batch["instruction"], batch["input"], batch["output"]):
            prompt = f"### Instruction:\n{ins}\n"
            if inp:
                prompt += f"### Input:\n{inp}\n"
            prompt += f"### Response:\n{out}{tokenizer.eos_token}"
            texts.append(prompt)
        return {"text": texts}

    ds = Dataset.from_list(records).map(fmt, batched=True)
    trainer = SFTTrainer(
        model=model,
        tokenizer=tokenizer,
        train_dataset=ds,
        dataset_text_field="text",
        max_seq_length=1024,
        args=TrainingArguments(
            per_device_train_batch_size=1,
            gradient_accumulation_steps=4,
            warmup_steps=5,
            num_train_epochs=2,
            learning_rate=2e-4,
            fp16=True,
            logging_steps=5,
            optim="adamw_8bit",
            output_dir=str(OUT_DIR / "checkpoints"),
        ),
    )
    trainer.train()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[qlora] Exporting quantized Q4_K_M GGUF to {OUT_DIR} ...")
    model.save_pretrained_gguf(str(OUT_DIR), tokenizer, quantization_method="q4_k_m")
    print("[qlora] Done! Import into Ollama with: ollama create spectranox-browser-custom -f Modelfile")


if __name__ == "__main__":
    main()
