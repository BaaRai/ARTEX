#!/usr/bin/env python3
"""Minimal POSIX/BSD hexdump shim supporting -C and -v/-e format strings used by testssl.sh."""
import re
import sys


def dump_canonical(data: bytes) -> None:
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{left:<23}  {right:<23}"
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        sys.stdout.write(f"{off:08x}  {hex_part}  |{ascii_part}|\n")
    if data:
        sys.stdout.write(f"{len(data):08x}\n")


def dump_fmt(data: bytes, fmt: str) -> None:
    # Matches patterns like: 16/1 "%02X", 12/1 "%02x,", 16/1 "%02x " " \n"
    m = re.match(r'\s*(?:(\d+)\s*/\s*1\s+)?["\']([^"\']+)["\'](?:\s+["\']([^"\']*)["\'])?\s*$', fmt)
    if not m:
        sys.stdout.write(data.hex().upper())
        return
    count = int(m.group(1)) if m.group(1) else 16
    unit = m.group(2)
    tail = (m.group(3) or "").replace("\\n", "\n").replace("\\t", "\t")
    unit_py = unit.replace("\\n", "\n").replace("\\t", "\t")
    for off in range(0, len(data), count):
        chunk = data[off : off + count]
        for b in chunk:
            sys.stdout.write(unit_py % b)
        if tail:
            sys.stdout.write(tail)


def main() -> int:
    args = sys.argv[1:]
    canonical = False
    fmt = None
    files = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-C":
            canonical = True
        elif a in ("-v",):
            pass
        elif a in ("-e", "-ve"):
            i += 1
            if i < len(args):
                fmt = args[i]
        elif a.startswith("-ve"):
            fmt = a[3:]
        elif a.startswith("-e"):
            fmt = a[2:]
        elif a.startswith("-"):
            pass
        else:
            files.append(a)
        i += 1

    if files:
        data = b"".join(open(f, "rb").read() for f in files)
    else:
        data = sys.stdin.buffer.read()

    if canonical or fmt is None:
        dump_canonical(data)
    else:
        dump_fmt(data, fmt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
