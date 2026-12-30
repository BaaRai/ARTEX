"""Merge the planner's ordinary LoRA matrices during Qwen GGUF export to avoid a second HF checkpoint."""
from pathlib import Path
import os
import sys
import json
import argparse

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--llama", type=Path, required=True, help="llama.cpp with conversion/ and gguf-py/")
    p.add_argument("--adapter", type=Path, default=Path("desktop-adapter"))
    p.add_argument("--out", type=Path, required=True, help="new, empty directory")
    p.add_argument("--base", type=Path)
    args = p.parse_args()
    sys.path[:0] = [str(args.llama), str(args.llama / "gguf-py")]
    os.environ["HF_HUB_OFFLINE"] = "1"
    import torch
    from safetensors.torch import load_file
    from conversion.qwen import Qwen2Model, gguf

    torch.set_num_threads(4)
    meta = json.loads((args.adapter / "run.json").read_text())
    cfg = json.loads((args.adapter / "adapter_config.json").read_text())
    tensors = load_file(args.adapter / "adapter_model.safetensors")
    args.out.mkdir(parents=True, exist_ok=False)
    out = args.out / "desktop.gguf"
    base = args.base or Path(meta["base"])
    writer = Qwen2Model(base, gguf.LlamaFileType.MOSTLY_Q8_0, out,
                        eager=True, model_name="Spectranox Desktop")
    for key in list(tensors):
        if not key.endswith(".lora_A.weight"):
            continue
        prefix = key.removesuffix(".lora_A.weight")
        name = prefix.removeprefix("base_model.model.") + ".weight"
        a = tensors.pop(key).float()
        b = tensors.pop(prefix + ".lora_B.weight").float()
        scale = cfg["lora_alpha"] / cfg["r"]
        def merged(load=writer.model_tensors[name], a=a, b=b):
            return torch.addmm(load().float(), b, a, alpha=scale)
        writer.model_tensors[name] = merged
    if tensors:
        raise ValueError(f"unmerged adapter keys {list(tensors)}")
    with torch.inference_mode():
        writer.write()
    (args.out / "Modelfile").write_text(
        'FROM ./desktop.gguf\nSYSTEM """' + meta["system"] + '"""\n'
        'PARAMETER temperature 0\nPARAMETER num_ctx 1024\nPARAMETER num_predict 96\n'
        'PARAMETER stop "<|im_end|>"\nPARAMETER stop "<|im_start|>"\n', encoding="utf-8")
    print("Exported", out, out.stat().st_size)

if __name__ == "__main__":
    main()
