#!/usr/bin/env python3
"""
Keep the ISO's own checksum lists (sha256sum.txt, md5sum.txt) true.

live-build writes a checksum for every file on the ISO, and the ISO's README
tells people to run `sha256sum -c sha256sum.txt`. Every script that swaps the
squashfs, the initrd or a boot menu must therefore refresh the matching lines,
or a genuine image looks altered.

    iso-checksum-lists.py --root DIR LIST [LIST ...]
                          [--override ./live/filesystem.squashfs=/path/to/new.squashfs]
                          [--check]

DIR is where the ISO's files can be read (a mount of the ISO, or the folders
extracted from it). Only entries under ./boot, ./isolinux and ./live are
re-computed: those are what the patch scripts change. A file given with
--override is read from that path instead (used while a new ISO is being made).
With --check nothing is written and the exit status is 1 if any entry is stale.
"""
import argparse
import hashlib
import sys
from pathlib import Path

PREFIXES = ("./boot/", "./isolinux/", "./live/")


def digests(path: Path) -> dict:
    """SHA-256 and MD5 of a file in one read."""
    sha, md5 = hashlib.sha256(), hashlib.md5()            # noqa: S324 (md5 only for the legacy list)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(4 * 1024 * 1024), b""):
            sha.update(chunk)
            md5.update(chunk)
    return {64: sha.hexdigest(), 32: md5.hexdigest()}


def main() -> int:
    ap = argparse.ArgumentParser(description="Refresh the checksum lists of an ISO")
    ap.add_argument("--root", required=True)
    ap.add_argument("--override", action="append", default=[], metavar="ISO_PATH=FILE")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("lists", nargs="+")
    args = ap.parse_args()

    root = Path(args.root)
    overrides = {}
    for item in args.override:
        iso_path, _, local = item.partition("=")
        overrides[iso_path] = Path(local)

    cache: dict[str, dict] = {}
    stale_total = 0
    for name in args.lists:
        list_path = Path(name)
        if not list_path.is_file():
            continue
        out, stale, seen, digest_len = [], 0, set(), (64 if "256" in list_path.name else 32)
        for line in list_path.read_text(encoding="utf-8").splitlines():
            digest, sep, rel = line.partition("  ")
            if not sep or not rel.startswith(PREFIXES) or len(digest) not in (32, 64):
                out.append(line)
                continue
            digest_len = len(digest)
            seen.add(rel)
            source = overrides.get(rel, root / rel[2:])
            if not source.is_file():
                out.append(line)                      # not readable here: leave the entry alone
                continue
            if rel not in cache:
                cache[rel] = digests(source)
            fresh = cache[rel][len(digest)]
            if fresh != digest:
                stale += 1
            out.append(f"{fresh}  {rel}")
        for rel, source in sorted(overrides.items()):
            if rel.startswith(PREFIXES) and rel not in seen and source.is_file():
                if rel not in cache:
                    cache[rel] = digests(source)
                out.append(f"{cache[rel][digest_len]}  {rel}")
                stale += 1
        stale_total += stale
        if stale and not args.check:
            list_path.write_text("\n".join(out) + "\n", encoding="utf-8")
        print(f"  {list_path.name}: {stale} stale entr{'y' if stale == 1 else 'ies'}"
              + ("" if args.check or not stale else " refreshed"))
    return 1 if (args.check and stale_total) else 0


if __name__ == "__main__":
    sys.exit(main())
