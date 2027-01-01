#!/usr/bin/env python3
"""Build Spectranox's student teaching corpus from the embedded curriculum (spectranox_teach)
and the live tool catalog (spectranox_kali_tools).

For every tool it emits the student lesson (what it is, its options, and example commands on
the class target), for every practice lab it emits the setup guide, and it writes three things:

  * teach-knowledge.json  — the whole corpus as data (a record of what the teacher covers);
  * docs/*.md             — per-category Markdown the document search (spectranox-rag) can index,
                            so the AI can also answer teaching questions from the knowledge base;
  * teach-dataset.jsonl   — instruction -> answer pairs to fine-tune the Spectranox model on
                            (several natural phrasings per tool, so the model learns to teach).

The lessons themselves are written by hand in spectranox_teach.py (reliable, offline, shown in
the terminal); this builder only renders and packages them. With --capture-help it also records
each installed tool's REAL `--help` text (never invented) so the corpus matches this system's
versions — run that form ON Spectranox OS or a box that has the tools.

Run (stdlib only; safe to run isolated):
  python -I build-teach-knowledge.py --out teach-knowledge
  python -I build-teach-knowledge.py --out teach-knowledge --capture-help    # on the OS
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name: str, filename: str):
    path = os.path.join(HERE, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-") or "other"


def capture_help(tool: str, timeout: int = 8) -> str:
    """The tool's own --help / -h text on THIS system, trimmed. '' if the tool is not installed
    or prints nothing. Never invented — it is the tool speaking."""
    if not shutil.which(tool):
        return ""
    for flag in ("--help", "-h"):
        try:
            p = subprocess.run([tool, flag], capture_output=True, text=True, timeout=timeout)
            out = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
            out = out.strip()
            if out:
                return out[:4000]
        except Exception:
            continue
    return ""


def tool_lesson_text(teach, tool: str) -> str:
    return teach.render(tool, teach.DEFAULT_TARGET)


def build(out_dir: str, capture: bool = False) -> int:
    teach = _load("spectranox_teach", "spectranox_teach.py")
    try:
        kt = _load("spectranox_kali_tools", "spectranox_kali_tools.py")
        catalog = dict(getattr(kt, "KALI_TOOL_CATALOG", {}) or {})
    except Exception:
        catalog = {}

    # Tools: hand-written lessons first, then every other catalog tool (generic card).
    authored = list(teach.TEACH.keys())
    others = [n for n in catalog if n.lower() not in {a.lower() for a in authored}
              and catalog[n].get("mode") != "python"]
    tools = authored + sorted(others)

    entries: list[dict] = []
    by_cat: dict[str, list[dict]] = defaultdict(list)
    for tool in tools:
        entry = teach.entry_for(tool, catalog) or {}
        text = tool_lesson_text(teach, tool)
        rec = {
            "kind": "tool",
            "tool": tool,
            "category": entry.get("category", "tool"),
            "authored": tool in teach.TEACH,
            "lesson": text,
        }
        if capture:
            real = capture_help(tool)
            if real:
                rec["real_help"] = real
        entries.append(rec)
        by_cat[rec["category"]].append(rec)

    lab_entries: list[dict] = []
    for lab in teach.LABS:
        lab_entries.append({"kind": "lab", "lab": lab, "guide": teach.render_lab(lab)})

    play_entries: list[dict] = []
    for pb in getattr(teach, "PLAYBOOKS", {}):
        play_entries.append({"kind": "playbook", "playbook": pb,
                             "title": teach.PLAYBOOKS[pb]["title"],
                             "guide": teach.render_playbook(pb)})

    os.makedirs(out_dir, exist_ok=True)
    docs_dir = os.path.join(out_dir, "docs")
    os.makedirs(docs_dir, exist_ok=True)

    with open(os.path.join(out_dir, "teach-knowledge.json"), "w", encoding="utf-8") as fh:
        json.dump({"generated_from": "spectranox_teach.py (curriculum) + spectranox_kali_tools.py (catalog)",
                   "tool_count": len(entries), "lab_count": len(lab_entries),
                   "playbook_count": len(play_entries),
                   "tools": entries, "labs": lab_entries, "playbooks": play_entries}, fh, indent=1,
                  ensure_ascii=False)

    # Per-category Markdown for the document search.
    index = ["# Spectranox tool lessons — " + str(len(entries)) + " tools, " + str(len(lab_entries)) + " labs",
             "Student lessons: what each tool is, its options, and example commands on skillsuprise.com "
             "(Skills Uprise's own class target). Generated by the teaching curriculum; not hand-edited here.\n"]
    for cat in sorted(by_cat):
        recs = by_cat[cat]
        slug = _slug(cat)
        index.append("- **" + cat + "** — " + str(len(recs)) + " tools (`docs/" + slug + ".md`)")
        lines = ["# " + cat.replace("_", " ").title() + " tools (" + str(len(recs)) + ")\n"]
        for rec in recs:
            lines.append(rec["lesson"])
            if rec.get("real_help"):
                lines.append("\nReal options on this system (from `" + rec["tool"] + " --help`):\n```\n"
                             + rec["real_help"] + "\n```")
            lines.append("\n---\n")
        with open(os.path.join(docs_dir, slug + ".md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    # One document for the practice labs.
    lab_lines = ["# Setting up practice labs (" + str(len(lab_entries)) + ")\n"]
    for rec in lab_entries:
        lab_lines.append(rec["guide"])
        lab_lines.append("\n---\n")
    with open(os.path.join(docs_dir, "practice-labs.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lab_lines))
    index.append("- **practice labs** — " + str(len(lab_entries)) + " labs (`docs/practice-labs.md`)")
    # One document for the methodology playbooks.
    if play_entries:
        play_lines = ["# Methodology playbooks (" + str(len(play_entries)) + ")\n",
                      "End-to-end workflows that chain the tool lessons into an order to follow.\n"]
        for rec in play_entries:
            play_lines.append(rec["guide"])
            play_lines.append("\n---\n")
        with open(os.path.join(docs_dir, "playbooks.md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(play_lines))
        index.append("- **methodology playbooks** — " + str(len(play_entries)) + " playbooks (`docs/playbooks.md`)")
    with open(os.path.join(out_dir, "INDEX.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(index) + "\n")

    # Fine-tune pairs: several natural phrasings per tool / lab -> the lesson, so the model learns
    # to answer teaching questions in Spectranox's own student voice.
    tgt = teach.DEFAULT_TARGET
    n_pairs = 0
    with open(os.path.join(out_dir, "teach-dataset.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for rec in entries:
            tool = rec["tool"]
            prompts = [
                "Explain " + tool + ".",
                "How do I use " + tool + "?",
                "How do I do a " + tool + " scan on " + tgt + "?" if rec["category"] in
                ("network_discovery", "web_security") else "Teach me " + tool + ".",
                "What are the options for " + tool + "?",
                tool + " cheat sheet",
            ]
            for p in dict.fromkeys(prompts):
                fh.write(json.dumps({"instruction": p, "input": "", "output": rec["lesson"],
                                     "source": "teach:" + tool, "kind": "tool"}, ensure_ascii=False) + "\n")
                n_pairs += 1
        for rec in lab_entries:
            lab = rec["lab"]
            for p in ("How do I set up " + lab + "?", "Install " + lab + " for practice.",
                      "How do I install " + lab + " in Docker?"):
                fh.write(json.dumps({"instruction": p, "input": "", "output": rec["guide"],
                                     "source": "teach-lab:" + lab, "kind": "lab"}, ensure_ascii=False) + "\n")
                n_pairs += 1
        for rec in play_entries:
            pb, title = rec["playbook"], rec["title"]
            for p in (title + "?", "What is the workflow to " + title.lower().replace(", step by step", "")
                      + "?", "Give me a step-by-step methodology: " + title.lower() + "."):
                fh.write(json.dumps({"instruction": p, "input": "", "output": rec["guide"],
                                     "source": "teach-playbook:" + pb, "kind": "playbook"},
                                    ensure_ascii=False) + "\n")
                n_pairs += 1

    captured = sum(1 for e in entries if e.get("real_help"))
    print("tools=" + str(len(entries)) + " authored=" + str(len(authored))
          + " labs=" + str(len(lab_entries)) + " playbooks=" + str(len(play_entries))
          + " docs=" + str(len(by_cat) + 1)
          + " finetune_pairs=" + str(n_pairs)
          + (" real_help_captured=" + str(captured) if capture else ""))
    print("written to: " + os.path.abspath(out_dir))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the Spectranox student teaching corpus.")
    ap.add_argument("--out", default="teach-knowledge", help="output folder")
    ap.add_argument("--capture-help", action="store_true",
                    help="also record each installed tool's real --help text (run on the OS)")
    args = ap.parse_args(argv)
    return build(args.out, capture=args.capture_help)


if __name__ == "__main__":
    sys.exit(main())
