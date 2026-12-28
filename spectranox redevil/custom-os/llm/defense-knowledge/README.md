# Spectranox Defensive Knowledge Base

**1,264 attack categories** (706 MITRE ATT&CK techniques/sub-techniques + 558 MITRE CAPEC attack
patterns), each with the taxonomy's **authoritative** defenses/detection and the Spectranox OS
tools relevant to investigating it. Covers well beyond the "top 500 categories of attacks".

Nothing here is hand-written security advice: the defensive text is MITRE's own mitigation and
detection wording (trimmed), and the tool mapping is drawn from `KALI_TOOL_CATALOG`.

## Files
- `defense-knowledge.json` — the full structured dataset (source of truth).
- `docs/*.md` — one Markdown file per ATT&CK tactic / CAPEC abstraction, ready for the RAG index.
- `INDEX.md` — group listing.

## Instant lookup (no RAG re-index needed)
`spectranox-defense.py` answers directly from `defense-knowledge.json` — reliable even on the weak
on-device model, and the AI is told to use it for "how do I defend against X / what is T1003":

```
spectranox-defense "SQL injection"      # or: "T1003", "dns spoofing", "CAPEC-66"
```

To ship it as a command, install `spectranox-defense.py` as `/usr/bin/spectranox-defense` and keep
`defense-knowledge.json` next to it or in the knowledge folder (add both to the build's COMMANDS /
file install list — the same wiring step as the other `spectranox-*` commands).

## How the OS AI uses it (RAG ingest step, for free-text questions)
The OS AI answers defensive questions via `spectranox-rag` (a vector index of the knowledge
folder). To make this knowledge live on an image, copy the docs into the knowledge folder the RAG
indexes and reindex:

```
cp defense-knowledge/docs/*.md  "$KNOWLEDGE_DIR/docs/"
spectranox-rag index        # or: spectranox-rag ask "how do I defend against OS credential dumping?"
```

`$KNOWLEDGE_DIR` is whatever `detect_knowledge_dir()` resolves to on the target (e.g. `/knowledge`
in the container, `C:/SpectranoxOS-Models/knowledge` on the Windows host). After indexing, the AI
retrieves these entries for "how do I defend against X / detect Y / what does T1003 mean" and names
the matching tools.

## Regenerate / refresh
Re-run against the latest authoritative taxonomies (download them first; keep the large inputs off
drive C: per the storage rule):

```
python -I build-defense-knowledge.py \
    --attack <enterprise-attack.json>   # mitre-attack/attack-stix-data (GitHub) \
    --capec  <capec 2000.csv>           # capec.mitre.org/data/csv/2000.csv (zip) \
    --catalog spectranox_kali_tools.py --out defense-knowledge
```
