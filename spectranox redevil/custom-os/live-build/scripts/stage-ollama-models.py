#!/usr/bin/env python3
"""Copy only the wanted models of an Ollama model store into the OS image.

Usage:
    stage-ollama-models.py SRC_STORE DEST_STORE --tiers "1.5b,4b"

SRC_STORE and DEST_STORE are Ollama "models" folders:
    manifests/<registry>/<namespace>/<name>/<tag>   JSON with "config" and "layers",
                                                    each carrying "digest": "sha256:<hex>"
    blobs/sha256-<hex>                              the data those digests name

Wanted models: every tag equal to one of the tiers (case is ignored) in a model
folder whose name starts with "spectranox" or "deepseek", plus the tag "latest"
of "spectranox-security-ai" when the store has it. For each one the manifest and
every blob it references are copied; nothing else in the store is.

Exits non-zero, before copying anything, when no model matches, when a manifest
cannot be read, or when a referenced blob is missing or has the wrong size.
build-iso.sh runs this with BUNDLE_MODEL_TIERS from os-config.env.
"""

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

PREFIXES = ("spectranox", "deepseek")
ALWAYS = (("spectranox-security-ai", "latest"),)


def parse_tiers(text):
    return [t.lower() for t in re.split(r"[\s,]+", text or "") if t]


def find_manifests(src):
    """Yield (path, name, tag) for every manifest file in the store."""
    base = src / "manifests"
    if not base.is_dir():
        return
    for path in sorted(p for p in base.rglob("*") if p.is_file()):
        rel = path.relative_to(base).parts
        if len(rel) != 4:
            continue
        yield path, rel[2], rel[3]


def wanted(name, tag, tiers):
    lname, ltag = name.lower(), tag.lower()
    if (lname, ltag) in ALWAYS:
        return True
    return lname.startswith(PREFIXES) and ltag in tiers


def blob_name(digest):
    m = re.fullmatch(r"sha256:([0-9a-f]{64})", str(digest or ""))
    return "sha256-" + m.group(1) if m else None


def plan(src, tiers):
    """Return (models, blobs, errors): models = [(manifest_path, name, tag)],
    blobs = {blob file name: size}."""
    models, blobs, errors = [], {}, []
    for path, name, tag in find_manifests(src):
        if not wanted(name, tag, tiers):
            continue
        models.append((path, name, tag))
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            entries = [doc["config"]] + list(doc.get("layers") or [])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"{name}:{tag}: unreadable manifest {path}: {exc}")
            continue
        for entry in entries:
            digest = entry.get("digest") if isinstance(entry, dict) else None
            bname = blob_name(digest)
            if bname is None:
                errors.append(f"{name}:{tag}: bad digest {digest!r} in {path}")
                continue
            blob = src / "blobs" / bname
            if not blob.is_file():
                errors.append(f"{name}:{tag}: missing blob {blob}")
                continue
            size = blob.stat().st_size
            want = entry.get("size")
            if isinstance(want, int) and want != size:
                errors.append(f"{name}:{tag}: blob {blob} is {size} bytes, the manifest says {want}")
                continue
            blobs[bname] = size
    return models, blobs, errors


def human(n):
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024


def main(argv=None):
    ap = argparse.ArgumentParser(description="Copy only the wanted Ollama models into an image.")
    ap.add_argument("src", type=Path, help="source Ollama models folder")
    ap.add_argument("dest", type=Path, help="destination Ollama models folder")
    ap.add_argument("--tiers", required=True, help='tags to copy, e.g. "1.5b,4b"')
    args = ap.parse_args(argv)

    tiers = parse_tiers(args.tiers)
    if not tiers:
        print(f"ERROR: no tiers given (--tiers {args.tiers!r})", file=sys.stderr)
        return 2
    models, blobs, errors = plan(args.src, tiers)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print("ERROR: nothing was copied; pull the models again or change BUNDLE_MODEL_TIERS.", file=sys.stderr)
        return 1
    if not models:
        print(f"ERROR: no model in {args.src} matches the tiers {', '.join(tiers)} "
              f"(model folders starting with {' or '.join(PREFIXES)})", file=sys.stderr)
        return 1

    for path, name, tag in models:
        rel = path.relative_to(args.src)
        out = args.dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, out)
        print(f"  [models] {name}:{tag}  ({rel.as_posix()})")
    (args.dest / "blobs").mkdir(parents=True, exist_ok=True)
    for bname, size in sorted(blobs.items()):
        out = args.dest / "blobs" / bname
        if not (out.is_file() and out.stat().st_size == size):
            shutil.copy2(args.src / "blobs" / bname, out)
    total = sum(blobs.values())
    print(f"  [models] copied {len(models)} model(s) and {len(blobs)} blob(s), "
          f"{total} bytes ({human(total)}) into {args.dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
