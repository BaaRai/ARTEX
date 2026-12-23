#!/usr/bin/env python3
"""Offline, read-only Electron V1 fuse wire and ASAR header checker."""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from typing import Any

SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"

FUSE_V1_NAMES = (
    "RunAsNode",
    "EnableCookieEncryption",
    "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments",
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "LoadBrowserProcessSpecificV8Snapshot",
    "GrantFileProtocolExtraPrivileges",
    "WasmTrapHandlers",
)

STATE_MAP = {
    ord("0"): "DISABLED",
    ord("1"): "ENABLED",
    ord("r"): "REMOVED",
    ord("i"): "INHERIT",
}

CHUNK_SIZE = 4 * 1024 * 1024
CHUNK_OVERLAP = 128
DEFAULT_MAX_BYTES = 1024 * 1024 * 1024  # 1 GiB
MAX_ASAR_HEADER_BYTES = 64 * 1024 * 1024
MAX_ASAR_DEPTH = 64
MAX_ASAR_ENTRIES = 50_000
MAX_PACKAGE_JSON_BYTES = 1024 * 1024
MAX_DISCOVERED_BINARIES = 32
MAX_WALK_DEPTH = 6
MIN_BIN_FALLBACK_BYTES = 20 * 1024 * 1024

RE_ELECTRON_UA = re.compile(
    rb"Chrome/\d{1,3}\.\d+\.\d+\.\d+\s+Electron/(\d{1,3}\.\d{1,3}\.\d{1,3})"
)
RE_ELECTRON_VER = re.compile(rb"Electron/(\d{1,3}\.\d{1,3}\.\d{1,3})")

CVE_2026_70597_FIXED = {
    39: (39, 8, 8),
    40: (40, 9, 0),
    41: (41, 2, 1),
}

SKIP_DIR_NAMES = frozenset(
    {".git", "node_modules", "__pycache__", "locales", "swiftshader"}
)


def parse_semver(version: str) -> tuple[int, int, int] | None:
    parts = version.split(".")
    if len(parts) != 3:
        return None
    try:
        maj, minor, patch = (int(p) for p in parts)
    except ValueError:
        return None
    if maj < 1 or minor < 0 or patch < 0:
        return None
    return (maj, minor, patch)


def detect_electron_version(buf: bytes) -> tuple[str, bool]:
    m = RE_ELECTRON_UA.search(buf)
    if m:
        ver = m.group(1).decode("ascii", errors="ignore")
        if parse_semver(ver) is not None:
            return ver, True
    for m in RE_ELECTRON_VER.finditer(buf):
        ver = m.group(1).decode("ascii", errors="ignore")
        if parse_semver(ver) is not None:
            return ver, False
    return "", False


def decode_wire(after: bytes) -> dict[str, Any] | None:
    if len(after) < 2:
        return None
    wire_version = after[0]
    wire_len = after[1]
    if wire_version != 1 or wire_len <= 0 or wire_len > 64:
        return None
    if len(after) < 2 + wire_len:
        return None
    fuses: list[dict[str, Any]] = []
    by_name: dict[str, str] = {}
    for idx in range(wire_len):
        raw = after[2 + idx]
        state = STATE_MAP.get(raw, "UNKNOWN")
        name = FUSE_V1_NAMES[idx] if idx < len(FUSE_V1_NAMES) else f"Fuse_{idx}"
        fuses.append(
            {
                "index": idx,
                "name": name,
                "raw": chr(raw) if 32 <= raw < 127 else f"0x{raw:02x}",
                "state": state,
            }
        )
        by_name[name] = state
    return {
        "wire_version": wire_version,
        "wire_length": wire_len,
        "fuses": fuses,
        "by_name": by_name,
    }


def _detect_binary_format(head: bytes, path: str) -> str:
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ"):
        return "pe"
    if head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    ):
        return "macho"
    norm = path.replace("\\", "/")
    if norm.endswith(".app/Contents/Frameworks/Electron Framework.framework/Electron Framework"):
        return "macho"
    return "unknown"


def scan_binary(
    path: str,
    *,
    chunk_size: int = CHUNK_SIZE,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    size = os.path.getsize(path)
    if size > max_bytes:
        raise ValueError(f"binary exceeds max_bytes ({size} > {max_bytes}): {path}")

    found = False
    offset = 0
    decoded: dict[str, Any] | None = None
    electron_version = ""
    ver_from_ua = False
    bin_format = "unknown"
    base_offset = 0
    carry = b""

    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            if base_offset == 0 and not carry:
                bin_format = _detect_binary_format(chunk[:8], path)
            window = carry + chunk
            window_start = base_offset - len(carry)

            if not found:
                pos = 0
                while True:
                    idx = window.find(SENTINEL, pos)
                    if idx < 0:
                        break
                    after = window[idx + len(SENTINEL) :]
                    cand = decode_wire(after)
                    if cand is not None:
                        found = True
                        offset = window_start + idx
                        decoded = cand
                        break
                    pos = idx + 1

            if not ver_from_ua:
                ver, is_ua = detect_electron_version(window)
                if ver and (is_ua or not electron_version):
                    electron_version = ver
                    ver_from_ua = is_ua

            if found and ver_from_ua:
                break

            base_offset += len(chunk)
            if len(window) > CHUNK_OVERLAP:
                carry = window[-CHUNK_OVERLAP:]
            else:
                carry = window

    result: dict[str, Any] = {
        "path": path,
        "format": bin_format,
        "size_bytes": size,
        "found": found,
        "electron_version": electron_version,
        "version_from_ua": ver_from_ua,
    }
    if found and decoded is not None:
        result["offset"] = offset
        result.update(decoded)
    return result


def is_cve_2026_70597_affected(version: str, bin_format: str) -> bool | None:
    """Return True/False for macOS Mach-O binaries with a parsed version, else None."""
    if bin_format != "macho" or not version:
        return None
    parsed = parse_semver(version)
    if parsed is None:
        return None
    maj = parsed[0]
    if maj >= 42:
        return False
    if maj < 39:
        return True
    fixed = CVE_2026_70597_FIXED[maj]
    return parsed < fixed


def _walk_asar_files(
    node: dict[str, Any],
    prefix: str,
    depth: int,
    counter: list[int],
    traversal_paths: list[str],
    sample_entries: list[str],
) -> dict[str, Any] | None:
    if depth > MAX_ASAR_DEPTH:
        raise ValueError(f"ASAR directory nesting exceeds {MAX_ASAR_DEPTH}")
    files = node.get("files")
    if not isinstance(files, dict):
        return None
    pkg_meta: dict[str, Any] | None = None
    for name, entry in files.items():
        counter[0] += 1
        if counter[0] > MAX_ASAR_ENTRIES:
            raise ValueError(f"ASAR entry count exceeds {MAX_ASAR_ENTRIES}")
        if not isinstance(name, str) or not isinstance(entry, dict):
            continue
        if name in ("..", ".") or "/" in name or "\\" in name or "\x00" in name:
            if len(traversal_paths) < 20:
                traversal_paths.append(f"{prefix}/{name}" if prefix else name)
            continue
        rel = f"{prefix}/{name}" if prefix else name
        if len(sample_entries) < 25:
            sample_entries.append(rel)
        if "files" in entry:
            sub = _walk_asar_files(
                entry, rel, depth + 1, counter, traversal_paths, sample_entries
            )
            if sub is not None and pkg_meta is None:
                pkg_meta = sub
        elif rel == "package.json" and "size" in entry and "offset" in entry:
            pkg_meta = entry
    return pkg_meta


def inspect_asar(path: str) -> dict[str, Any]:
    file_size = os.path.getsize(path)
    out: dict[str, Any] = {
        "path": path,
        "size_bytes": file_size,
        "valid_header": False,
        "entry_count": 0,
        "traversal_entries": [],
        "main_entry": "",
        "app_name": "",
        "app_version": "",
        "unpacked_sibling_dir": False,
    }
    sibling_app = os.path.join(os.path.dirname(path), "app")
    if os.path.isdir(sibling_app) and not os.path.islink(sibling_app):
        out["unpacked_sibling_dir"] = True

    if file_size < 16:
        out["error"] = "file smaller than ASAR pickle header (16 bytes)"
        return out

    with open(path, "rb") as fh:
        preamble = fh.read(16)
        size_pickle_len, hdr_buf_size, hdr_obj_size, json_len = struct.unpack(
            "<IIII", preamble
        )
        if size_pickle_len != 4:
            out["error"] = f"unexpected size pickle length: {size_pickle_len}"
            return out
        if hdr_buf_size > MAX_ASAR_HEADER_BYTES or json_len > MAX_ASAR_HEADER_BYTES:
            out["error"] = f"ASAR header exceeds cap ({MAX_ASAR_HEADER_BYTES} bytes)"
            return out
        if hdr_obj_size < 4 or json_len > hdr_obj_size - 4 or hdr_obj_size > hdr_buf_size:
            out["error"] = "inconsistent ASAR pickle header sizes"
            return out
        data_offset = 8 + hdr_buf_size
        if data_offset > file_size:
            out["error"] = "ASAR header extends past end of file"
            return out

        raw_json = fh.read(json_len)
        if len(raw_json) != json_len:
            out["error"] = "truncated ASAR header JSON"
            return out

        try:
            header = json.loads(raw_json.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            out["error"] = f"invalid ASAR header JSON: {exc}"
            return out

        if not isinstance(header, dict):
            out["error"] = "ASAR header root is not an object"
            return out

        counter = [0]
        traversal_paths: list[str] = []
        sample_entries: list[str] = []
        try:
            pkg_meta = _walk_asar_files(
                header, "", 0, counter, traversal_paths, sample_entries
            )
        except ValueError as exc:
            out["error"] = str(exc)
            out["entry_count"] = counter[0]
            out["traversal_entries"] = traversal_paths
            return out

        out["valid_header"] = True
        out["entry_count"] = counter[0]
        out["traversal_entries"] = traversal_paths
        out["sample_entries"] = sample_entries

        if pkg_meta is not None and not pkg_meta.get("unpacked"):
            try:
                rel_off = int(str(pkg_meta["offset"]))
                pkg_size = int(pkg_meta["size"])
            except (TypeError, ValueError):
                rel_off = -1
                pkg_size = -1
            if 0 <= rel_off and 0 <= pkg_size <= MAX_PACKAGE_JSON_BYTES:
                abs_off = data_offset + rel_off
                if abs_off + pkg_size <= file_size:
                    fh.seek(abs_off)
                    pkg_bytes = fh.read(pkg_size)
                    try:
                        pkg = json.loads(pkg_bytes.decode("utf-8"))
                        if isinstance(pkg, dict):
                            for src, dst in (
                                ("main", "main_entry"),
                                ("name", "app_name"),
                                ("version", "app_version"),
                            ):
                                val = pkg.get(src)
                                if isinstance(val, str):
                                    out[dst] = val[:256]
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        pass

    return out


def _is_candidate_binary(path: str, size: int) -> bool:
    norm = path.replace("\\", "/")
    base = os.path.basename(norm)
    lower = base.lower()

    if norm.endswith(
        ".app/Contents/Frameworks/Electron Framework.framework/Electron Framework"
    ):
        return True
    if "helper" in lower and ".app/" in norm.lower():
        return False
    if lower.endswith(".exe"):
        return size >= 1024 * 1024 and not lower.startswith("unins")
    if lower.endswith(".bin") and size >= MIN_BIN_FALLBACK_BYTES:
        return True
    if "." in base and not base.startswith("com.") and not lower.endswith(".bin"):
        # Skip .so/.dll/.js/.json/.pak/.dat etc. while allowing reverse-DNS binaries
        # like com.Mattermost.Desktop.
        return False
    if size < 1024 * 1024:
        return False
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    return head.startswith(b"\x7fELF") or head.startswith(b"MZ") or head in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    )


def discover_targets(root: str) -> tuple[list[str], list[str]]:
    if os.path.isfile(root):
        if root.lower().endswith(".asar"):
            return [], [root]
        return [root], []

    root_real = os.path.realpath(root)
    binaries: list[str] = []
    asars: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        rel = os.path.relpath(dirpath, root_real)
        depth = 0 if rel == "." else len(rel.split(os.sep))
        if depth >= MAX_WALK_DEPTH:
            dirnames[:] = []
        else:
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in SKIP_DIR_NAMES
                and not os.path.islink(os.path.join(dirpath, d))
            )

        for fname in sorted(filenames):
            fpath = os.path.join(dirpath, fname)
            if os.path.islink(fpath):
                continue
            real = os.path.realpath(fpath)
            if os.path.commonpath([root_real, real]) != root_real:
                continue
            if fname.lower() == "app.asar":
                asars.append(fpath)
                continue
            if len(binaries) >= MAX_DISCOVERED_BINARIES:
                continue
            try:
                size = os.path.getsize(fpath)
            except OSError:
                continue
            if _is_candidate_binary(fpath, size):
                binaries.append(fpath)

    # Prefer framework binaries on macOS over stub executables when present.
    frameworks = [
        b
        for b in binaries
        if b.replace("\\", "/").endswith(
            ".app/Contents/Frameworks/Electron Framework.framework/Electron Framework"
        )
    ]
    if frameworks:
        binaries = frameworks + [b for b in binaries if b not in frameworks]
    return binaries, asars


def evaluate_checks(
    binary_reports: list[dict[str, Any]], asar_reports: list[dict[str, Any]]
) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    for rep in binary_reports:
        if not rep.get("found"):
            continue
        by_name = rep.get("by_name", {})
        target = rep["path"]

        for fuse_name, sev, reason in (
            (
                "RunAsNode",
                "WARN",
                "ELECTRON_RUN_AS_NODE is enabled; disable unless required for an extension host.",
            ),
            (
                "EnableNodeOptionsEnvironmentVariable",
                "WARN",
                "NODE_OPTIONS injection via environment is enabled.",
            ),
            (
                "EnableNodeCliInspectArguments",
                "WARN",
                "--inspect / --inspect-brk debugging flags are enabled.",
            ),
            (
                "GrantFileProtocolExtraPrivileges",
                "INFO",
                "file:// pages receive extra privileges beyond browser defaults.",
            ),
        ):
            if by_name.get(fuse_name) == "ENABLED":
                checks.append(
                    {
                        "id": f"fuse.{fuse_name}",
                        "status": sev,
                        "target": target,
                        "detail": reason,
                    }
                )

        if by_name.get("EnableCookieEncryption") == "DISABLED":
            checks.append(
                {
                    "id": "fuse.EnableCookieEncryption",
                    "status": "INFO",
                    "target": target,
                    "detail": "OS keychain cookie encryption fuse is disabled.",
                }
            )

        asar_int = by_name.get("EnableEmbeddedAsarIntegrityValidation")
        only_asar = by_name.get("OnlyLoadAppFromAsar")
        if asar_int == "ENABLED" and only_asar != "ENABLED":
            checks.append(
                {
                    "id": "fuse.AsarIntegrityWithoutOnlyLoad",
                    "status": "WARN",
                    "target": target,
                    "detail": "EnableEmbeddedAsarIntegrityValidation is ENABLED while OnlyLoadAppFromAsar is not ENABLED.",
                }
            )
        elif asar_int != "ENABLED":
            checks.append(
                {
                    "id": "fuse.EnableEmbeddedAsarIntegrityValidation",
                    "status": "INFO",
                    "target": target,
                    "detail": "Embedded ASAR integrity validation is not enabled.",
                }
            )

        affected = is_cve_2026_70597_affected(
            rep.get("electron_version", ""), rep.get("format", "")
        )
        if affected is True:
            checks.append(
                {
                    "id": "runtime.CVE-2026-70597",
                    "status": "WARN",
                    "target": target,
                    "detail": (
                        f"macOS Electron {rep['electron_version']} is below patched "
                        "39.8.8 / 40.9.0 / 41.2.1 (CVE-2026-70597)."
                    ),
                }
            )
        elif affected is False:
            checks.append(
                {
                    "id": "runtime.CVE-2026-70597",
                    "status": "PASS",
                    "target": target,
                    "detail": (
                        f"macOS Electron {rep['electron_version']} meets or exceeds "
                        "CVE-2026-70597 patched versions."
                    ),
                }
            )

    for arep in asar_reports:
        target = arep["path"]
        if not arep.get("valid_header"):
            checks.append(
                {
                    "id": "asar.header",
                    "status": "WARN",
                    "target": target,
                    "detail": arep.get("error", "invalid ASAR header"),
                }
            )
            continue
        if arep.get("traversal_entries"):
            checks.append(
                {
                    "id": "asar.traversal_entries",
                    "status": "WARN",
                    "target": target,
                    "detail": (
                        f"Header contains {len(arep['traversal_entries'])} unexpected "
                        "path segment(s); review before extracting."
                    ),
                }
            )
        if arep.get("unpacked_sibling_dir"):
            checks.append(
                {
                    "id": "asar.unpacked_sibling_app_dir",
                    "status": "WARN",
                    "target": target,
                    "detail": "An unpacked sibling app/ directory sits beside app.asar.",
                }
            )
    return checks


def scan_target(target: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
    if not os.path.exists(target):
        raise FileNotFoundError(f"target not found: {target}")
    binaries, asars = discover_targets(target)
    binary_reports: list[dict[str, Any]] = []
    for bpath in binaries:
        try:
            rep = scan_binary(bpath, max_bytes=max_bytes)
        except (OSError, ValueError) as exc:
            rep = {"path": bpath, "found": False, "error": str(exc)}
        binary_reports.append(rep)
        # Stop after the first binary carrying a fuse wire inside a directory scan
        # to avoid double-reporting duplicate stubs in the same app bundle.
        if os.path.isdir(target) and rep.get("found"):
            break

    asar_reports = [inspect_asar(apath) for apath in asars]
    checks = evaluate_checks(binary_reports, asar_reports)
    return {
        "offline_static_analysis": True,
        "target": target,
        "binaries": binary_reports,
        "asars": asar_reports,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspect Electron V1 fuse wires and ASAR headers offline."
    )
    parser.add_argument("target", help="Electron binary, app.asar, or app directory")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help="Maximum binary size to scan in bytes (default: 1 GiB)",
    )
    args = parser.parse_args(argv)
    if args.max_bytes <= 0:
        print("error: --max-bytes must be positive", file=sys.stderr)
        return 2
    try:
        report = scan_target(args.target, max_bytes=args.max_bytes)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    indent = 2 if args.pretty else None
    print(json.dumps(report, indent=indent, sort_keys=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
