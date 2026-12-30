#!/usr/bin/env python3
"""
Spectranox license keys: issue, revoke and publish (vendor side).

Only keys that exist on the license server can activate a copy of the OS, so
issuing a key has two halves: create it here, then publish it.

    new-license.py new [N] [--label TEXT] [--expires YYYY-MM-DD]
    new-license.py revoke KEY_OR_HASH [--reason TEXT]
    new-license.py unrevoke KEY_OR_HASH
    new-license.py list
    new-license.py export [--out FILE]

The ledger (default /build/keys/licenses.json, i.e. C:\\SpectranoxOS-Build\\keys)
is the record of every key ever issued and holds the keys themselves: keep it
private and backed up. `export` writes the node to publish, which contains only
the key hashes. In the Firebase console open Realtime Database, select the
`spectranox/licenses` node, choose "Import JSON" and pick the exported file.
Importing replaces the whole node, which is why the export always contains
every key in the ledger.

A device re-checks its key whenever it is online: a revoked or deleted key
brings the activation screen back at the next start (or at once in
"enforce" mode).
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"      # no 0/O or 1/I to misread
LEDGER = Path(os.environ.get("SPECTRANOX_LICENSE_LEDGER", "/build/keys/licenses.json"))


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_key() -> str:
    """25 letters and digits in five groups, e.g. K7M2Q-9XWPR-4TBHN-6VJCD-3FYLA."""
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(5)) for _ in range(5))


def canonical(key: str) -> str:
    """Must match normalize_license_key() in spectranox_guard.py."""
    chars = re.sub(r"[^A-Za-z0-9]", "", key or "").upper()
    if len(chars) != 25:
        return re.sub(r"\s+", "", (key or "").strip().upper())
    return "-".join(chars[i:i + 5] for i in range(0, 25, 5))


def key_hash(key: str) -> str:
    """Must match license_key_hash() in spectranox_guard.py."""
    return hashlib.sha256(("spectranox-license:" + canonical(key)).encode()).hexdigest()[:32]


def load() -> dict:
    try:
        data = json.loads(LEDGER.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}


def save(ledger: dict) -> None:
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    tmp = LEDGER.with_suffix(".tmp")
    tmp.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, LEDGER)
    try:
        os.chmod(LEDGER, 0o600)
    except OSError:
        pass


def find(ledger: dict, ref: str) -> str:
    ref = ref.strip()
    if ref.lower() in ledger:
        return ref.lower()
    h = key_hash(ref)
    if h in ledger:
        return h
    sys.exit(f"no such key in the ledger: {ref}")


def published(ledger: dict) -> dict:
    """The node for the license server: hashes only, never the keys or labels."""
    out = {}
    for h, rec in ledger.items():
        node = {"issued": True, "created": rec.get("created")}
        if rec.get("expires"):
            node["expires"] = rec["expires"]
        if rec.get("revoked"):
            node["revoked"] = True
            node["revoked_at"] = rec.get("revoked_at")
        out[h] = node
    return out


def cmd_new(args) -> int:
    if args.expires:
        try:
            datetime.strptime(args.expires, "%Y-%m-%d")
        except ValueError:
            sys.exit("--expires must be a date like 2027-06-30")
    ledger = load()
    print(f"{'LICENSE KEY':<31} HASH (node under spectranox/licenses)")
    for _ in range(max(1, args.count)):
        key = new_key()
        while key_hash(key) in ledger:
            key = new_key()
        ledger[key_hash(key)] = {"key": key, "created": now(), "label": args.label or "",
                                 "expires": args.expires or None, "revoked": False}
        print(f"{key:<31} {key_hash(key)}")
    save(ledger)
    print(f"\nSaved to {LEDGER}. These keys work only after you publish them:")
    print("  new-license.py export   then import the file at spectranox/licenses in the Firebase console.")
    return 0


def cmd_revoke(args) -> int:
    ledger = load()
    h = find(ledger, args.key)
    ledger[h].update(revoked=True, revoked_at=now(), reason=args.reason or "")
    save(ledger)
    print(f"revoked {ledger[h]['key']} ({h}). Publish it: new-license.py export, then import.")
    return 0


def cmd_unrevoke(args) -> int:
    ledger = load()
    h = find(ledger, args.key)
    ledger[h].update(revoked=False, revoked_at=None, reason="")
    save(ledger)
    print(f"restored {ledger[h]['key']} ({h}). Publish it: new-license.py export, then import.")
    return 0


def cmd_list(_args) -> int:
    ledger = load()
    if not ledger:
        print("no keys issued yet")
        return 0
    print(f"{'LICENSE KEY':<31} {'STATE':<9} {'EXPIRES':<11} {'CREATED':<21} LABEL")
    for h, rec in sorted(ledger.items(), key=lambda kv: kv[1].get("created") or ""):
        state = "revoked" if rec.get("revoked") else "active"
        print(f"{rec.get('key', '?'):<31} {state:<9} {rec.get('expires') or '-':<11} "
              f"{rec.get('created') or '-':<21} {rec.get('label') or ''}")
    return 0


def cmd_export(args) -> int:
    ledger = load()
    out = Path(args.out) if args.out else LEDGER.with_name("licenses-to-import.json")
    out.write_text(json.dumps(published(ledger), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    active = sum(1 for r in ledger.values() if not r.get("revoked"))
    print(f"wrote {out}: {len(ledger)} keys ({active} active, {len(ledger) - active} revoked)")
    print("Firebase console > Realtime Database > spectranox/licenses > Import JSON > this file.")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Issue, revoke and publish Spectranox license keys")
    sub = p.add_subparsers(dest="cmd")
    n = sub.add_parser("new", help="issue new keys")
    n.add_argument("count", nargs="?", type=int, default=1)
    n.add_argument("--label", help="a note for yourself, kept only in the ledger")
    n.add_argument("--expires", help="last valid day, YYYY-MM-DD")
    n.set_defaults(func=cmd_new)
    r = sub.add_parser("revoke", help="revoke a key")
    r.add_argument("key")
    r.add_argument("--reason")
    r.set_defaults(func=cmd_revoke)
    u = sub.add_parser("unrevoke", help="undo a revocation")
    u.add_argument("key")
    u.set_defaults(func=cmd_unrevoke)
    sub.add_parser("list", help="show every key").set_defaults(func=cmd_list)
    e = sub.add_parser("export", help="write the node to import into the license server")
    e.add_argument("--out")
    e.set_defaults(func=cmd_export)
    args = p.parse_args(argv)
    if not getattr(args, "func", None):
        p.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
