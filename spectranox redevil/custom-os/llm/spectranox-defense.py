#!/usr/bin/env python3
"""Deterministic defensive lookup over the Spectranox defensive knowledge base.

Answers "how do I defend against X / T1003 / SQL injection" straight from the authoritative
dataset (MITRE ATT&CK + CAPEC, built by build-defense-knowledge.py) — no model and no RAG
re-index needed, so it is reliable even on the weak on-device model. The AI can call it via
`spectranox-defense "<attack>"`; a person can run the same command.

Only reads a local JSON dataset and prints plain-words guidance; no network, no system change.
"""
from __future__ import annotations

import json
import os
import re
import sys

_DATASET_NAME = "defense-knowledge.json"


def _candidate_paths() -> list[str]:
    here = os.path.dirname(os.path.abspath(__file__))
    paths = [os.environ.get("SPECTRANOX_DEFENSE_DB", "")]
    paths += [
        os.path.join(here, "defense-knowledge", _DATASET_NAME),
        os.path.join(here, _DATASET_NAME),
        "/usr/local/lib/spectranox/" + _DATASET_NAME,
        "/usr/local/lib/spectranox/defense-knowledge/" + _DATASET_NAME,
        "/knowledge/" + _DATASET_NAME,
        "/knowledge/defense-knowledge/" + _DATASET_NAME,
    ]
    return [p for p in paths if p]


def load_dataset(path: str | None = None) -> list[dict]:
    """The dataset entries, or [] if no dataset file is found."""
    for p in ([path] if path else _candidate_paths()):
        if p and os.path.isfile(p):
            try:
                with open(p, encoding="utf-8") as fh:
                    data = json.load(fh)
                return data.get("entries", data) if isinstance(data, dict) else list(data)
            except Exception:
                continue
    return []


_ID_RE = re.compile(r"\b(?:t\d{4}(?:\.\d{3})?|capec-\d+)\b", re.IGNORECASE)
_STOP = {"the", "a", "an", "how", "do", "i", "to", "defend", "against", "stop", "prevent",
         "from", "of", "my", "is", "what", "attack", "attacks", "detect"}


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(t) >= 3 and t not in _STOP}


def lookup_defense(query: str, dataset: list[dict], limit: int = 3) -> list[dict]:
    """Best-matching entries for a plain-English query or an ATT&CK/CAPEC id, ranked."""
    q = (query or "").strip()
    if not q or not dataset:
        return []
    ids = {m.group(0).upper() for m in _ID_RE.finditer(q)}
    qtok = _tokens(q)
    scored: list[tuple[int, dict]] = []
    for e in dataset:
        score = 0
        eid = str(e.get("id", "")).upper()
        if ids and eid in ids:
            score += 100
        name = str(e.get("name", ""))
        ntok = _tokens(name)
        if qtok and qtok <= ntok:            # the query is fully contained in the name
            score += 20
        score += 3 * len(qtok & ntok)
        score += 2 * len(qtok & _tokens(" ".join(e.get("tools", []))))
        score += 1 * len(qtok & _tokens(e.get("summary", "")))
        if score > 0:
            scored.append((score, e))
    scored.sort(key=lambda x: (-x[0], str(x[1].get("id"))))
    return [e for _s, e in scored[:limit]]


def format_defense(matches: list[dict], query: str = "") -> str:
    if not matches:
        return (f"No defensive guidance was found for {query!r}. "
                "Try an attack name (e.g. \"SQL injection\") or an ATT&CK id (e.g. T1003)."
                if query else "No defensive guidance was found.")
    out: list[str] = []
    for e in matches:
        out.append(f"# {e.get('id')} — {e.get('name')}  [{e.get('source')}]")
        if e.get("summary"):
            out.append(e["summary"])
        if e.get("defenses"):
            out.append("\nHow to defend:")
            out += [f"- {d}" for d in e["defenses"]]
        if e.get("detection"):
            out.append(f"\nHow to detect: {e['detection']}")
        if e.get("tools"):
            out.append(f"\nRelated tools on this computer (detect / investigate / authorized test): {', '.join(e['tools'])}")
        out.append("")
    return "\n".join(out).strip()


def answer(query: str, path: str | None = None, limit: int = 3) -> str:
    ds = load_dataset(path)
    if not ds:
        return ("The defensive knowledge base is not installed on this computer. "
                "Add defense-knowledge.json (see the defense-knowledge README).")
    return format_defense(lookup_defense(query, ds, limit), query)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print('Say what to defend against, e.g. spectranox-defense "SQL injection" or "T1003".')
        return 2
    print(answer(" ".join(argv)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
