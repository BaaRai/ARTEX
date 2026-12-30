"""Replay text conversations at the real planner prompt, with all side effects disabled."""
import io
import json
from functools import partial
import urllib.request
from contextlib import redirect_stdout
from unittest.mock import patch, Mock
from pathlib import Path
import argparse
import desktop_planner as app


def simulate(host, turns):
    guard = Mock()
    guard.check_user_prompt.return_value = (True, "")
    buf = io.StringIO()
    with patch("builtins.input",side_effect=turns+["/exit"]),redirect_stdout(buf), \
         patch.object(app,"execute",side_effect=AssertionError("No actions in this test")):
        app.session(host,guard,lambda _: (host,[app.MODEL],""),str,
                    lambda exc: "Could not reach the model: " + str(exc),preview=True)
    lines = buf.getvalue().splitlines()
    if lines[-1].startswith("Cancelled"):
        return {"action":"cancel","value":""}
    for line in reversed(lines):
        if line.startswith("Plan: "):
            return json.loads(line[6:])
        if "Could not" in line:
            return {"action":"invalid","value":""}
    raise RuntimeError(buf.getvalue())


def digest(host):
    with urllib.request.urlopen(host.rstrip("/") + "/api/tags",timeout=10) as response:
        models = json.load(response)["models"]
    return next(m["digest"] for m in models if m["name"] == app.MODEL)


def run_suite(host, cases, output, cpu, model_digest):
    rows = [json.loads(line) for path in cases for line in path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]
    passed=0
    print(app.MODEL, model_digest, flush=True)
    with output.open("w",encoding="utf-8") as out, \
         patch.object(app, "predict", partial(app.predict, cpu=cpu)):
        for index, row in enumerate(rows):
            result=simulate(host,row["turns"])
            if result["action"] == "invalid" or index % 20 == 0:
                if digest(host) != model_digest:
                    raise RuntimeError("Desktop weights changed during the run. Repeat against the new tag.")
            ok = result["action"]==row["action"] and result["value"].casefold()==row["value"].casefold()
            passed+=ok
            print(json.dumps(dict(**row,actual=result,passed=ok)),file=out,flush=True)
            if (index + 1) % 50 == 0:
                print(passed, "matches in", index+1, "checks", flush=True)
            if not ok:
                print(row["turns"],result,flush=True)
    if digest(host) != model_digest:
        raise RuntimeError("Desktop weights changed during the run. Repeat against the new tag.")
    print(passed,"of",len(rows),"matched by action and case-insensitive value")
    return passed == len(rows)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host",default="http://127.0.0.1:11434")
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--cpu",action="store_true",help="Leave the GPU available for shared training")
    p.add_argument("--cases",type=Path,nargs="+",default=[Path(__file__).with_name("desktop_scenarios.jsonl")])
    args = p.parse_args()
    raise SystemExit(int(not run_suite(args.host, args.cases, args.out, args.cpu, digest(args.host))))
