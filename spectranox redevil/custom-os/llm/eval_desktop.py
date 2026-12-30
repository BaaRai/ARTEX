"""Score model predictions without running any apps, searches or other predicted actions."""
import argparse
from collections import Counter
import json
from pathlib import Path
from desktop_planner import predict, MODEL, ACTIONS


def norm(s):
    return " ".join(s.casefold().split())


def evaluate(model, paths, host, output):
    tests = [json.loads(s) for p in paths for s in p.read_text(encoding="utf-8-sig").splitlines() if s]
    print(model, len(tests), "requests", flush=True)
    result = []
    with output.open("w", encoding="utf-8") as out:
        for row in tests:
            try:
                actual = predict(host, row["request"], model)
            except ValueError:
                actual = {"action": "invalid", "value": ""}
            expected = row["plan"]
            intent = actual["action"] == expected["action"]
            exact = intent and norm(actual["value"]) == norm(expected["value"])
            record = dict(**row, actual=actual, intent=intent, exact=exact)
            result.append(record)
            print(json.dumps(record, ensure_ascii=False), file=out, flush=True)
    print("intent", sum(r["intent"] for r in result), "exact", sum(r["exact"] for r in result))
    for action in ACTIONS:
        items = [r for r in result if r["plan"]["action"] == action]
        print(action, sum(r["exact"] for r in items), "/", len(items))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=MODEL)
    parser.add_argument("--host", default="http://127.0.0.1:11434")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("files", type=Path, nargs="+")
    args = parser.parse_args()
    evaluate(args.model, args.files, args.host, args.out)
