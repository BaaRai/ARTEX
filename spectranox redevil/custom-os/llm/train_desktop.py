"""Train an isolated Qwen2 desktop planner from the local HF cache. No network or VM required."""
import argparse
import json
import math
import os
from pathlib import Path
import random
import time

os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", TOKENIZERS_PARALLELISM="false")
SYSTEM = ("Return only JSON: action and value. open_app (app name), visit (hostname), "
          "search (web query), play (music title or genre), clarify (missing target), "
          "other (anything else). Lowercase values. Use empty string for clarify or other.")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base", type=Path, required=True)
    p.add_argument("--out", type=Path, default=Path("desktop-adapter"))
    p.add_argument("--epochs", type=int, default=2)
    p.add_argument("--batch", type=int, default=6)
    p.add_argument("--nf4", action="store_true")
    p.add_argument("--data", type=Path, help="Labeled JSONL. Defaults to the original pilot set.")
    args = p.parse_args()
    from desktop_examples import examples
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from peft import get_peft_model, LoraConfig
    torch.manual_seed(41)
    rng = random.Random(41)
    root = Path(__file__).resolve().parent
    from desktop_corpus import key, read
    from desktop_planner import validate
    holdout = {key(x["request"]) for file in ("desktop_eval.jsonl","desktop_challenge.jsonl")
               for x in read(root / file)}
    rows = list(read(args.data)) if args.data else [r for r in examples() if key(r["request"]) not in holdout]
    seen = set(holdout)
    for row in rows:
        request = row["request"]
        if key(request) in seen or not 0 < len(request) <= 360 or not request.isprintable():
            raise ValueError(f"Invalid, duplicate or held-out request: {request!r}")
        seen.add(key(request))
        validate(row["plan"])
    if not rows:
        raise ValueError("Empty dataset")
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "train.jsonl").write_text("".join(json.dumps(x)+"\n" for x in rows), encoding="utf-8")
    print("GPU", torch.cuda.get_device_name(), "training", len(rows), "held out", len(holdout))
    tok = AutoTokenizer.from_pretrained(args.base, local_files_only=True)
    def encode(row):
        prompts = [{"role":"system","content":SYSTEM},{"role":"user","content":row["request"]}]
        x = tok.apply_chat_template(prompts, tokenize=True, add_generation_prompt=True)
        y = tok.encode(json.dumps(row["plan"], separators=(",", ":")), add_special_tokens=False) + [tok.eos_token_id]
        return x, y
    records = [encode(row) for row in rows]
    dtype = torch.bfloat16
    quant = BitsAndBytesConfig(load_in_4bit=True,bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=dtype, bnb_4bit_use_double_quant=True) if args.nf4 else None
    llm = AutoModelForCausalLM.from_pretrained(args.base, device_map={"":0}, dtype=dtype,
              local_files_only=True, quantization_config=quant, attn_implementation="sdpa")
    llm.config.use_cache = False
    config = LoraConfig(r=12, lora_alpha=24, lora_dropout=0.0, bias="none", task_type="CAUSAL_LM",
                        target_modules=["q_proj","k_proj","v_proj","o_proj","down_proj"],
                        layers_to_transform=list(range(16,28)))
    model = get_peft_model(llm, config)
    model.print_trainable_parameters()
    model.train()
    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=0.0004, fused=True)
    steps = math.ceil(len(records)/args.batch) * args.epochs
    start = time.monotonic()
    logs = []
    step = 0
    for epoch in range(args.epochs):
        rng.shuffle(records)
        for i in range(0,len(records),args.batch):
            batch = records[i:i+args.batch]
            width = max(len(x)+len(y)-1 for x,y in batch)
            inputs = [x+y[:-1]+[tok.pad_token_id]*(width-len(x)-len(y)+1) for x,y in batch]
            ids = torch.tensor(inputs,device="cuda")
            indices = [(j,len(x)-1+k) for j,(x,y) in enumerate(batch) for k in range(len(y))]
            jj, kk = torch.tensor(indices,device="cuda").T
            labels = torch.tensor([token for _,y in batch for token in y],device="cuda")
            opt.zero_grad(set_to_none=True)
            with torch.autocast("cuda", dtype=dtype):
                # Causal right padding cannot affect earlier positions. Project only answer tokens.
                hidden = llm.model(input_ids=ids, use_cache=False).last_hidden_state
                logits = llm.lm_head(hidden[jj, kk])
                loss = torch.nn.functional.cross_entropy(logits,labels)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(),1.0, error_if_nonfinite=True)
            step += 1
            opt.param_groups[0]["lr"] = 0.0004 * min(step/10, 0.55+0.45*math.cos(math.pi*step/steps))
            opt.step()
            logs.append(round(loss.item(),5))
            del hidden, logits, loss
            if step%10 == 0 or step in (1,3,steps):
                print(step, "/", steps, "loss",round(sum(logs[-10:])/len(logs[-10:]),4),
                      "seconds",round(time.monotonic()-start,1),"peak MB",torch.cuda.max_memory_allocated()//1048576)
        model.save_pretrained(args.out, save_embedding_layers=False)
        (args.out/"run.json").write_text(json.dumps(dict(base=str(args.base),examples=len(records),
            held_out=len(holdout),epochs=epoch+1,seed=41,batch=args.batch,nf4=args.nf4,
            system=SYSTEM,loss=logs,seconds=round(time.monotonic()-start,1)),indent=2),encoding="utf-8")


if __name__ == "__main__":
    main()
