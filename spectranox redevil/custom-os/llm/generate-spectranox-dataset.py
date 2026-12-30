#!/usr/bin/env python3
"""
Spectranox Security AI — Unified Customizable Fine-Tuning Dataset Compiler
==========================================================================
Compiles `spectranox-security-ai-dataset.jsonl` directly from the Spectranox
A-to-Z Customization Store (`<knowledge_dir>/customization/`).

Honors EVERY edit, addition, deletion, enable/disable toggle, per-topic weight
multiplier, and `wiped_scratch` topic state — ZERO silent resurrection of deleted
or wiped factory defaults!

Supports selective training flags:
  --topics identity,ethics,reasoning    Compile ONLY these topics
  --exclude-topics local_captures       Exclude specific topics
  --only-custom                         Compile ONLY user-added/edited items
  --dry-run                             Print live sample breakdown without writing
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from spectranox_customization import CustomizationManager, MSG_ADMIN_ONLY, detect_knowledge_dir, os_admin, resolve_topic_id  # noqa: E402
from spectranox_defaults import DEFAULT_SYSTEM_PROMPT  # noqa: E402

SPECTRANOX_SYSTEM_PROMPT = DEFAULT_SYSTEM_PROMPT


def _parse_topic_csv(raw: str | None) -> list[str] | None:
    if not raw:
        return None
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    return [resolve_topic_id(p) for p in parts] if parts else None


def build_ethics_and_legal_examples(knowledge_dir: Path) -> list[dict]:
    """Compatibility helper compiling active Ethics & Legalities rows from CustomizationManager."""
    cm = CustomizationManager(knowledge_dir)
    # Also sync if caller wrote directly to ethics-legal-policy.json before calling
    legacy_ep = Path(knowledge_dir) / "ethics-legal-policy.json"
    if legacy_ep.exists() and cm.get_topic_state("ethics_and_legalities") != "wiped_scratch":
        try:
            cm.sync_from_legacy_ethics(json.loads(legacy_ep.read_text(encoding="utf-8")))
        except Exception:
            pass
    rows, _ = cm.compile_training_dataset(topics=["ethics_and_legalities"], shuffle=False)
    return rows


def build_workflow_playbook_examples(knowledge_dir: Path) -> list[dict]:
    """Compatibility helper compiling active Workflow SOP rows from CustomizationManager."""
    cm = CustomizationManager(knowledge_dir)
    rows, _ = cm.compile_training_dataset(topics=["workflows_and_procedures"], shuffle=False)
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compile Spectranox Security AI QLoRA dataset from Customization Store")
    ap.add_argument("--knowledge-dir", help="Path to Spectranox knowledge directory")
    ap.add_argument("--out", help="Output JSONL path (default: <knowledge_dir>/spectranox-security-ai-dataset.jsonl)")
    ap.add_argument("--topics", help="Comma-separated subset of topics to compile (e.g. ethics,reasoning,workflows)")
    ap.add_argument("--exclude-topics", help="Comma-separated topics to exclude from compilation")
    ap.add_argument("--only-custom", action="store_true", help="Include ONLY custom/edited examples & workflows (exclude factory defaults)")
    ap.add_argument("--identity-repeat", type=int, help="Optional override for identity topic repeat multiplier")
    ap.add_argument("--dry-run", action="store_true", help="Preview compiled counts without writing JSONL")
    args = ap.parse_args(argv)
    if not os_admin():
        print(MSG_ADMIN_ONLY, file=sys.stderr)
        return 1

    kdir = detect_knowledge_dir(args.knowledge_dir)
    kdir.mkdir(parents=True, exist_ok=True)
    out_path = Path(args.out) if args.out else (kdir / "spectranox-security-ai-dataset.jsonl")

    cm = CustomizationManager(kdir)
    # Keep legacy edits to ethics-legal-policy.json / guardrails.json synced into customization store
    if cm.get_topic_state("ethics_and_legalities") != "wiped_scratch":
        legacy_ep = kdir / "ethics-legal-policy.json"
        if legacy_ep.exists():
            try:
                cm.sync_from_legacy_ethics(json.loads(legacy_ep.read_text(encoding="utf-8")))
            except Exception:
                pass
    if cm.get_topic_state("guardrails_and_permissions") != "wiped_scratch":
        legacy_gr = kdir / "guardrails.json"
        if legacy_gr.exists():
            try:
                cm.sync_from_legacy_guardrails(json.loads(legacy_gr.read_text(encoding="utf-8")))
            except Exception:
                pass

    if args.identity_repeat is not None:
        cm.set_topic_training("identity_and_persona", repeat=max(0, args.identity_repeat))

    topics = _parse_topic_csv(args.topics)
    exclude = _parse_topic_csv(args.exclude_topics)
    rows, stats = cm.compile_training_dataset(
        topics=topics,
        exclude_topics=exclude,
        only_custom=args.only_custom,
        shuffle=True,
    )

    if not args.dry_run:
        with out_path.open("w", encoding="utf-8", newline="\n") as fh:
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    mode_tag = "DRY-RUN PREVIEW" if args.dry_run else str(out_path)
    print(f"[dataset] Spectranox Security AI training dataset ({mode_tag})")
    for tid, info in stats["breakdown"].items():
        status = f"x{info['repeat']}" if info["enabled"] else "DISABLED"
        print(f"          {tid:<28} [{info['state']:<15}] {status:<8} unique={info['unique_rows']:<4} -> emitted={info['emitted_rows']}")
    print(f"          TOTAL SAMPLES     : {stats['total_samples']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
