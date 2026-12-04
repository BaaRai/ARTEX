#!/usr/bin/env python3
"""Correlate Interactsh JSONL events to operator-recorded probes, without raw payloads."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

MAX_LINE_BYTES = 1 << 20
MAX_EVENTS = 10_000
MAX_MAPPING_BYTES = 1 << 20
ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,254}$")
SAFE_REF_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/#-]{0,127}$")


def _read_mapping(path: Path) -> dict[str, dict[str, str]]:
    if path.stat().st_size > MAX_MAPPING_BYTES:
        raise ValueError(f"mapping exceeds {MAX_MAPPING_BYTES} bytes")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"probes"} or not isinstance(data["probes"], list):
        raise ValueError("mapping must be an object with a probes array")
    if len(data["probes"]) > MAX_EVENTS:
        raise ValueError(f"mapping probe limit exceeded ({MAX_EVENTS})")
    result: dict[str, dict[str, str]] = {}
    for index, item in enumerate(data["probes"]):
        if not isinstance(item, dict) or set(item) - {"correlation_id", "probe", "request_ref", "finding_ref"}:
            raise ValueError(f"probe {index} has invalid fields")
        correlation_id = item.get("correlation_id")
        if not isinstance(correlation_id, str) or not ID_RE.fullmatch(correlation_id):
            raise ValueError(f"probe {index} has an invalid correlation_id")
        if correlation_id.lower() in result:
            raise ValueError(f"duplicate correlation_id at probe {index}")
        clean: dict[str, str] = {}
        for key in ("probe", "request_ref", "finding_ref"):
            value = item.get(key)
            if value is not None:
                if not isinstance(value, str) or not SAFE_REF_RE.fullmatch(value):
                    raise ValueError(f"probe {index} has an invalid {key}")
                clean[key] = value
        result[correlation_id.lower()] = clean
    return result


def _event_summary(event: Any, probes: dict[str, dict[str, str]], index: int) -> dict[str, Any]:
    if not isinstance(event, dict):
        raise ValueError(f"event {index} is not an object")
    protocol = event.get("protocol")
    timestamp = event.get("timestamp")
    q_type = event.get("q-type")
    for name, value, limit in (("protocol", protocol, 32), ("timestamp", timestamp, 64), ("q-type", q_type, 16)):
        if value is not None and (not isinstance(value, str) or len(value) > limit or "\n" in value):
            raise ValueError(f"event {index} has an invalid {name}")

    # Events from some transports may have empty IDs. Never guess from source IP/time.
    identifiers = [event.get("full-id"), event.get("unique-id")]
    matched_id = next((x.lower() for x in identifiers if isinstance(x, str) and x.lower() in probes), None)
    row: dict[str, Any] = {
        "event": index,
        "protocol": protocol or "unknown",
        "timestamp": timestamp or "unknown",
        "correlated": matched_id is not None,
        "assessment": "callback observed; verify the triggering request and impact independently",
    }
    if q_type:
        row["q_type"] = q_type
    if matched_id is not None:
        row["correlation_id"] = matched_id
        row.update(probes[matched_id])
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path, help="Interactsh -json JSONL output")
    parser.add_argument("--mapping", required=True, type=Path, help="operator-maintained probe mapping JSON")
    args = parser.parse_args()

    try:
        probes = _read_mapping(args.mapping)
        with args.events.open("rb") as stream:
            for index, raw in enumerate(stream, start=1):
                if index > MAX_EVENTS:
                    raise ValueError(f"event limit exceeded ({MAX_EVENTS})")
                if len(raw) > MAX_LINE_BYTES:
                    raise ValueError(f"event {index} exceeds {MAX_LINE_BYTES} bytes")
                if not raw.strip():
                    continue
                event = json.loads(raw)
                print(json.dumps(_event_summary(event, probes, index), separators=(",", ":")))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"artex-oast-annotate: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
