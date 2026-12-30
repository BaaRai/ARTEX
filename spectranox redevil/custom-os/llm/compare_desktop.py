"""Reproducible comparison using only prompts absent from both training runs."""
import json
from pathlib import Path
from desktop_corpus import key, read
from desktop_planner import ACTIONS

ROOT = Path(__file__).resolve().parent
PILOT = ROOT / "desktop-adapter"
NEW = ROOT / "desktop-adapter-4k"


def index(paths):
    rows = {}
    for path in paths:
        for row in read(path):
            k = key(row["request"])
            if k in rows:
                raise ValueError("duplicate test case")
            rows[k] = row
    return rows


def main():
    trained = {key(row["request"]) for folder in (PILOT, NEW) for row in read(folder/"train.jsonl")}
    a = index([PILOT/"results.jsonl", PILOT/"challenge.jsonl", PILOT/"blind.jsonl"])
    b = index([NEW/"results.jsonl"])
    tests = index([ROOT/"desktop_eval.jsonl", ROOT/"desktop_challenge.jsonl", ROOT/"desktop_blind.jsonl"])
    blind = set(index([ROOT/"desktop_blind.jsonl"]))
    assert set(tests)==set(a)==set(b)
    assert all(a[k]["plan"] == b[k]["plan"] == tests[k]["plan"] for k in tests)
    common = set(tests) - trained
    lines = ["# Spectranox Desktop evaluation", "",
             "The pilot used 475 labeled requests and the second model used 4,000. Both models used Qwen2.5-1.5B-Instruct, two training passes and Q8_0 export. Batch sizes differed (6 and 10).",
             "", f"Excluded {len(tests)-len(common)} test requests that also appeared in a training set after ignoring spaces, punctuation and case. The blind subset was authored separately after the 4,000 examples were fixed.",
             "", "A correct plan requires both the action and the target to match. Values ignore case and repeated whitespace. This measures interpretation only. No predicted desktop actions ran during scoring.",
             "", "| Test group | Requests | Pilot action | 4k action | Pilot plan | 4k plan |",
             "|---|---:|---:|---:|---:|---:|"]
    def report(label, subset):
        def score(model, field):
            n = sum(model[k][field] for k in subset)
            return f"{n} ({100*n/len(subset):.1f}%)"
        scores = " | ".join(score(m, fld) for fld in ("intent","exact") for m in (a,b))
        lines.append(f"| {label} | {len(subset)} | {scores} |")
    report("All comparable",common)
    report("Blind subset",blind & common)
    for action in ACTIONS:
        report(action, {k for k in common if tests[k]["plan"]["action"]==action})
    lines.extend(["","## Incorrect predictions from the 4k model",""])
    for k in sorted(common):
        if not b[k]["exact"]:
            lines.append(f"- {b[k]['request']} → expected {json.dumps(b[k]['plan'])}, received {json.dumps(b[k]['actual'])}")
    (ROOT/"DESKTOP_RESULTS.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
    print("\n".join(lines[6:16]))


if __name__ == "__main__":
    main()
