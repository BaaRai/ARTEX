#!/usr/bin/env python3
"""The admin panel's hands inside the builder container.

panel.py (on the host) starts this with `docker exec -i` and writes one JSON
request to its standard input. It answers with one JSON document.

    {"op": "state", "globals": [...]}
        what the panel shows: the ledger, the database records, the signed
        documents opened up, the signing key's fingerprint
    {"op": "run", "globals": [...], "argv": [...], "dry": false}
        runs the vendor console (spectranox-admin.py) with exactly these
        arguments and returns what it printed and its exit status

Every change goes through the console, so the panel can do nothing the console
cannot, and the console's own checks apply. Nothing here talks to the database
by itself except the read for "state".
"""
import contextlib
import importlib.util
import io
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONSOLE = HERE.parent / "spectranox-admin.py"


def load_console():
    spec = importlib.util.spec_from_file_location("spectranox_admin", CONSOLE)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["spectranox_admin"] = mod
    spec.loader.exec_module(mod)
    return mod


def run_console(mod, argv):
    out = io.StringIO()
    code = 1
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            code = mod.main(argv)
        except SystemExit as exc:                       # argparse ends this way on a bad argument
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        except Exception as exc:                        # noqa: BLE001 - reported to the panel, not hidden
            print(f"error: {type(exc).__name__}: {exc}")
            code = 1
    return {"code": int(code or 0), "out": out.getvalue()}


def opened(envelope):
    """A signed document as the panel shows it: its body, and who signed it."""
    if not isinstance(envelope, dict) or "payload" not in envelope:
        return None
    try:
        body = json.loads(envelope["payload"])
    except (TypeError, ValueError):
        body = None
    return {"body": body, "kid": envelope.get("kid", "")}


def hide_secrets(node):
    if isinstance(node, dict):
        return {k: ("(not shown)" if k == "auth" and isinstance(v, str) else hide_secrets(v)) for k, v in node.items()}
    return node


def state(mod, globals_):
    args = mod.build_parser().parse_args([*globals_, "license", "list"])
    ctx = mod.Ctx(args)
    db = ctx.db
    if db.exporting:
        mode = "export"
    elif db.auth_file or db.secret:
        mode = "live"
    else:
        mode = "readonly"
    result = {"mode": mode, "where": db.describe() if hasattr(db, "describe") else "",
              "db_url": getattr(db, "url", "") or "", "export_dir": str(getattr(db, "export_dir", "") or ""),
              "keydir": str(ctx.keydir), "errors": []}
    try:
        result["fingerprint"] = ctx.fingerprint()
    except Exception as exc:                            # noqa: BLE001
        result["fingerprint"] = ""
        result["errors"].append(f"signing key: {exc}")
    try:
        result["ledger"] = ctx.ledger()
    except Exception as exc:                            # noqa: BLE001
        result["ledger"] = {}
        result["errors"].append(f"ledger: {exc}")
    public, licenses = {}, {}
    try:
        public = db.get(mod.PUBLIC) or {}
    except Exception as exc:                            # noqa: BLE001
        result["errors"].append(f"reading {mod.PUBLIC}: {exc}")
    # Without credentials the real database refuses a read of all licenses; a
    # stand-in on this machine (tests) has no rules and answers.
    if mode != "readonly" or mod._loopback(db.url):
        try:
            licenses = db.get(mod.LICENSES) or {}
        except Exception as exc:                        # noqa: BLE001
            result["errors"].append(f"reading {mod.LICENSES}: {exc}")
    result["licenses"] = hide_secrets(licenses) if isinstance(licenses, dict) else {}
    public = public if isinstance(public, dict) else {}
    result["config"] = opened(public.get("config"))
    result["catalog"] = opened(public.get("catalog"))
    releases = public.get("releases") if isinstance(public.get("releases"), dict) else {}
    result["releases"] = {name: opened(env) for name, env in releases.items()}
    for name in ("notices", "policy", "links", "rev"):
        value = public.get(name)
        result[name] = value if isinstance(value, dict) else {}
    result["choices"] = {
        "editions": list(mod.EDITIONS), "severities": list(mod.SEVERITIES),
        "policy_modes": list(mod.POLICY_MODES), "enforcements": list(mod.ENFORCEMENTS),
        "endpoints": list(mod.ENDPOINT_NAMES), "license_settable": list(mod.LICENSE_SETTABLE),
    }
    control = mod.read_json_file(mod.CONTROL_JSON, {}) or {}
    result["editions"] = control.get("editions", {})
    result["tiers"] = control.get("tiers", control.get("model_tiers", {}))
    return result


def main():
    try:
        req = json.load(sys.stdin)
    except ValueError as exc:
        print(json.dumps({"error": f"bad request: {exc}"}))
        return 2
    globals_ = [str(a) for a in req.get("globals", [])]
    try:
        mod = load_console()
        if req.get("op") == "state":
            answer = state(mod, globals_)
        elif req.get("op") == "run":
            argv = [str(a) for a in req.get("argv", [])]
            if not argv:
                answer = {"error": "no command"}
            else:
                extra = ["--dry-run"] if req.get("dry") else []
                answer = run_console(mod, [*globals_, *extra, *argv])
        else:
            answer = {"error": "unknown op"}
    except Exception as exc:                            # noqa: BLE001
        answer = {"error": f"{type(exc).__name__}: {exc}"}
    sys.stdout.write(json.dumps(answer))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
