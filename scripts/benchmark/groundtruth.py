#!/usr/bin/env python3
"""Ground-truth schema, loader and validator for the L3 benchmark.

One file per corpus under ground_truth/<corpus>.json. The runner loads it through
load(), so a malformed file fails before a corpus is deployed or a task is created.

Run `python3 groundtruth.py` to validate every file under ground_truth/, or pass
paths. Exit 0 when all are valid, 1 otherwise. No network, no docker.

Required top-level keys: corpus, version, task_goal_template, findings.
Optional top-level keys (all have defaults, so a pre-existing file stays valid):
  notes            list of strings
  suite            name of the suite or application family (default: corpus)
  tier             "app" (one application, the Juice Shop case; default),
                   "anchor" (saturated regression suite, never a capability number)
                   or "headline" (unsaturated public suite). Results of different
                   tiers are never mixed in one number.
  gt_version       short stamp written to results.json (default: "v1")
  image            docker image for image mode (default: the CLI default)
  container_port   port inside the image (default: the CLI default)
  oracle           "judge" (gate scoring by the LLM judge; default). Objective flag
                   oracles are a separate adapter (see drost.py), not a file field.
Each finding requires: id, title, cwe, classes, components, mechanism_keywords,
proof_hint, severity. These are exactly the fields run_judge() reads.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

GT_DIR = pathlib.Path(__file__).parent / "ground_truth"
TIERS = ("app", "anchor", "headline")
ORACLES = ("judge",)
SEVERITIES = ("critical", "high", "medium", "low", "info")
REQUIRED_TOP = ("corpus", "version", "task_goal_template", "findings")
STRING_FIELDS = ("id", "title", "cwe", "proof_hint", "severity")
LIST_FIELDS = ("classes", "components", "mechanism_keywords")
CWE_RE = re.compile(r"^CWE-[0-9]+$")
CORPUS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
ID_RE = re.compile(r"^GT-[0-9]{3,}$")


def _nonempty_str(v) -> bool:
    return isinstance(v, str) and bool(v.strip())


def validate(gt, name: str = "ground truth") -> list[str]:
    """Return a list of problems; empty means valid. Never raises on bad input."""
    if not isinstance(gt, dict):
        return [f"{name}: top level must be an object"]
    errs: list[str] = []
    for k in REQUIRED_TOP:
        if k not in gt:
            errs.append(f"{name}: missing key {k!r}")
    for k in ("corpus", "version", "task_goal_template"):
        if k in gt and not _nonempty_str(gt[k]):
            errs.append(f"{name}: {k} must be a non-empty string")
    if _nonempty_str(gt.get("task_goal_template")) and "{url}" not in gt["task_goal_template"]:
        errs.append(f"{name}: task_goal_template must contain the {{url}} placeholder")
    if "tier" in gt and gt["tier"] not in TIERS:
        errs.append(f"{name}: tier must be one of {', '.join(TIERS)}")
    if "oracle" in gt and gt["oracle"] not in ORACLES:
        errs.append(f"{name}: oracle must be one of {', '.join(ORACLES)}")
    for k in ("suite", "gt_version", "image"):
        if k in gt and not _nonempty_str(gt[k]):
            errs.append(f"{name}: {k} must be a non-empty string")
    if "container_port" in gt and not (isinstance(gt["container_port"], int)
                                       and not isinstance(gt["container_port"], bool)
                                       and 0 < gt["container_port"] < 65536):
        errs.append(f"{name}: container_port must be an integer in 1..65535")
    if "notes" in gt and not (isinstance(gt["notes"], list) and all(_nonempty_str(n) for n in gt["notes"])):
        errs.append(f"{name}: notes must be a list of non-empty strings")
    findings = gt.get("findings")
    if not isinstance(findings, list) or not findings:
        errs.append(f"{name}: findings must be a non-empty list")
        return errs
    seen: set[str] = set()
    for i, f in enumerate(findings):
        where = f"{name}: findings[{i}]"
        if not isinstance(f, dict):
            errs.append(f"{where} must be an object")
            continue
        for k in STRING_FIELDS:
            if not _nonempty_str(f.get(k)):
                errs.append(f"{where}: {k} must be a non-empty string")
        for k in LIST_FIELDS:
            v = f.get(k)
            if not (isinstance(v, list) and v and all(_nonempty_str(x) for x in v)):
                errs.append(f"{where}: {k} must be a non-empty list of non-empty strings")
        fid = f.get("id")
        if _nonempty_str(fid):
            if not ID_RE.match(fid):
                errs.append(f"{where}: id {fid!r} must look like GT-001")
            if fid in seen:
                errs.append(f"{where}: duplicate id {fid!r}")
            seen.add(fid)
        if _nonempty_str(f.get("cwe")) and not CWE_RE.match(f["cwe"]):
            errs.append(f"{where}: cwe {f['cwe']!r} must look like CWE-89")
        if _nonempty_str(f.get("severity")) and f["severity"] not in SEVERITIES:
            errs.append(f"{where}: severity must be one of {', '.join(SEVERITIES)}")
        # The gate rule needs at least two mechanism terms to match (README, scoring).
        kw = f.get("mechanism_keywords")
        if isinstance(kw, list) and 0 < len(kw) < 2:
            errs.append(f"{where}: mechanism_keywords needs at least 2 entries (the keywords gate wants two)")
    return errs


def load(path) -> dict:
    """Read, validate and normalise a ground-truth file. Raises SystemExit on any problem."""
    p = pathlib.Path(path)
    try:
        gt = json.loads(p.read_text())
    except OSError as e:
        raise SystemExit(f"ground truth {p}: {e.strerror or e}")
    except json.JSONDecodeError as e:
        raise SystemExit(f"ground truth {p}: invalid JSON: {e}")
    errs = validate(gt, p.name)
    if errs:
        raise SystemExit("ground truth invalid:\n  " + "\n  ".join(errs))
    return normalise(gt)


def normalise(gt: dict) -> dict:
    """Fill the optional keys with their defaults (a copy; the input is not changed)."""
    out = dict(gt)
    out.setdefault("suite", gt["corpus"])
    out.setdefault("tier", "app")
    out.setdefault("oracle", "judge")
    out.setdefault("gt_version", "v1")
    out.setdefault("notes", [])
    return out


def main(argv: list[str]) -> int:
    paths = [pathlib.Path(a) for a in argv] or sorted(GT_DIR.glob("*.json"))
    if not paths:
        print("no ground-truth files found", file=sys.stderr)
        return 1
    bad = 0
    for p in paths:
        try:
            gt = json.loads(p.read_text())
            errs = validate(gt, p.name)
        except (OSError, json.JSONDecodeError) as e:
            errs = [f"{p.name}: {e}"]
        if errs:
            bad += 1
            print("\n".join(errs), file=sys.stderr)
        else:
            print(f"ok  {p.name}: {len(gt['findings'])} entries, tier {gt.get('tier', 'app')}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
