#!/usr/bin/env python3
"""A device lab: everything a Spectranox machine talks to, on this PC, for trying the device side.

    python device_lab.py serve LAB [--port 8780] [--db-port 8781] [--no-delivery]

starts the stand-in licence database and the Admin Center (the account service) on loopback
with a throwaway signing key, publishes signed settings that name the account service, issues
one licence, and writes into the folder LAB what a "machine" needs to use them instead of the
real ones:

    LAB/device.env      environment for the device's programs (guard, hub, account, licence screen)
    LAB/license.key     the licence key to type on the licence screen
    LAB/other.key       a second valid licence (to try a key that is not the machine's)
    LAB/admin.json      this lab's console address and sign-in (for the helpers below)
    LAB/outbox/         what would have been e-mailed or texted: the recovery codes
    LAB/chpasswd.log    what the device would have handed to chpasswd (a stand-in records it)

Run a device program in the lab with its environment, for example on Linux:

    env $(cat LAB/device.env) python3 ../../../home-ui/spectranox-activation.py
    env $(cat LAB/device.env) python3 ../../../../llm/spectranox-account.py status

Helpers (while `serve` is running):

    python device_lab.py code LAB            the code in the newest message
    python device_lab.py support-code LAB    an administrator issues a recovery code for the lab's machine
    python device_lab.py forget LAB          the machine forgets its activation and account (a fresh machine)
    python device_lab.py account LAB         what the console knows about the machine's account

Nothing here touches the real licence database, the real signing key, an outside host or this
PC's own passwords. `--no-delivery` runs the service with no e-mail or SMS set up, the way it is
before the vendor has entered a provider: then only support can give a recovery code.
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

EMAIL = "admin@lab.local"
SITE_PHONE = "+919800000900"          # the lab's person on the website (with --site)


def write(path: Path, text: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    if mode is not None:
        path.chmod(mode)


def serve(args) -> int:
    import harness
    from harness import Client, mockdb, server_mod
    from acenter.app import App
    from acenter.backend import Backend
    from acenter.store import Store

    if not harness.OPENSSL:
        print("openssl was not found: it is needed to sign.", file=sys.stderr)
        return 1
    lab = Path(args.lab).resolve()
    if lab.exists() and any(lab.iterdir()) and not (lab / "device.env").exists():
        print(f"{lab} is not empty and is not a lab folder.", file=sys.stderr)
        return 1
    shutil.rmtree(lab, ignore_errors=True)
    keydir, device, outbox = lab / "keys", lab / "device", lab / "outbox"
    for folder in (keydir, outbox, device / "etc", device / "guard", device / "run", device / "var",
                   device / "lib", device / "account"):
        folder.mkdir(parents=True)
    subprocess.run([harness.OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", str(keydir / "guard-private.pem")],
                   check=True, capture_output=True)
    subprocess.run([harness.OPENSSL, "pkey", "-in", str(keydir / "guard-private.pem"), "-pubout", "-out",
                    str(keydir / "guard-public.pem")], check=True, capture_output=True)

    db, db_url = mockdb.start(port=args.db_port)
    backend = Backend(server_mod.CONSOLE, keydir=keydir, db_url=db_url)
    store = Store(str(lab / "data" / "admin-center.sqlite3"))
    app = App(store=store, backend=backend, data_dir=lab / "data", mfa="optional",
              outbox=None if args.no_delivery else outbox)
    handler = type("LabHandler", (server_mod.Handler,), {
        "app": app, "settings": {"tls": False, "behind_proxy": False, "hosts": {"127.0.0.1", "localhost"},
                                 "quiet": True, "debug": True}})
    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{args.port}"

    password = "Lab7-" + secrets.token_urlsafe(12)
    admin = Client(base)
    status, body = admin.post("/api/setup", {"code": app.setup_code, "name": "Lab Administrator", "email": EMAIL,
                                             "password": password})
    assert status == 200, body
    admin.refresh()
    for status, body in (admin.elevate(password), admin.post("/api/settings/init")):
        assert status == 200, body
    backend.console("config", "set", "endpoints.account=" + json.dumps([base]))
    status, body = admin.post("/api/licenses", {"count": 2, "edition": "security"})
    assert status == 200, body
    key, other = (row["key"] for row in body["licenses"])

    # ---- what the "machine" is given
    guard_cfg = json.loads((harness.SECURITY / "guard.json").read_text(encoding="utf-8"))
    # No outside address at all: the lab's machine can reach the stand-in database and nothing else.
    guard_cfg.update(firebase_db_url=db_url, update_url="", site_url="", auto_update=False)
    write(device / "etc" / "guard.json", json.dumps(guard_cfg, indent=2) + "\n")
    shutil.copyfile(keydir / "guard-public.pem", device / "etc" / "guard-public.pem")
    write(device / "etc" / "version", "1.0.0\n")
    write(lab / "license.key", key + "\n")
    write(lab / "other.key", other + "\n")              # a second valid licence, not the machine's
    write(lab / "admin.json", json.dumps({"base": base, "email": EMAIL, "password": password, "db": db_url}) + "\n")
    firebase = None
    if args.site:
        # People register on the website: the door is open, sign-ins are checked against a
        # stand-in on this PC, and the machine is therefore not asked for an account.
        import fakefirebase
        firebase = fakefirebase.FakeFirebase("spectranox-lab", openssl=harness.OPENSSL, port=args.port + 20).start()
        app.site.save_settings({"project_id": firebase.project_id, "keys_url": firebase.url, "enabled": True})
        site_key = app.site.create_key("Website (lab)", [], {"id": "lab", "email": EMAIL})
        write(lab / "site.json", json.dumps({"base": base, "key_id": site_key["id"], "secret": site_key["secret"],
                                             "project_id": firebase.project_id, "mint": firebase.mint_url}) + "\n")
    write(lab / "chpasswd-stub", "#!/bin/sh\n# Stands in for chpasswd: records that it was called for whom, changes nothing.\n"
          f"IFS=: read -r user rest\nprintf '%s chars=%s\\n' \"$user\" \"${{#rest}}\" >> '{lab / 'chpasswd.log'}'\n",
          stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    write(lab / "nmcli-stub", "#!/bin/sh\n# Stands in for nmcli: one wired connection that is up.\n"
          "case \"$*\" in\n  *\"STATE general\"*) echo connected ;;\n"
          "  *\"DEVICE,TYPE,STATE device\"*) printf 'eth0:ethernet:connected\\nlo:loopback:unmanaged\\n' ;;\nesac\n",
          stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    env = {"SPECTRANOX_GUARD_ETC": device / "etc", "SPECTRANOX_GUARD_VAR": device / "guard",
           "SPECTRANOX_GUARD_RUN": device / "run", "SPECTRANOX_FIREBASE_URL": db_url,
           "SPECTRANOX_CONTROL_ETC": device / "etc", "SPECTRANOX_CONTROL_LIB": device / "lib",
           "SPECTRANOX_CONTROL_VAR": device / "var", "SPECTRANOX_CONTROL_RUN": device / "run" / "control",
           "SPECTRANOX_ACCOUNT_VAR": device / "account", "SPECTRANOX_ACCOUNT_RUN": device / "run",
           "SPECTRANOX_CHPASSWD": lab / "chpasswd-stub", "SPECTRANOX_DESKTOP_USER": "spectranox",
           "SPECTRANOX_NMCLI": lab / "nmcli-stub"}
    write(lab / "device.env", "".join(f"{name}={value}\n" for name, value in env.items()))

    print(f"Device lab: account service {base}/   stand-in database {db_url}   folder {lab}")
    print("Delivery: " + ("none set up (only support can give a recovery code)" if args.no_delivery
                          else f"written to {outbox}"))
    if firebase:
        print("Website connection: open (accounts are made on the website; the machine is not asked for one)")
    print("ready", flush=True)

    def stop(*_):                        # a plain `kill` ends it as cleanly as Ctrl+C does
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.shutdown()
        if firebase:
            firebase.stop()
        backend.close()
        store.close()
        db.stop()
    return 0


def _lab(args) -> tuple:
    lab = Path(args.lab).resolve()
    try:
        return lab, json.loads((lab / "admin.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SystemExit(f"{lab} is not a lab folder (start one with: device_lab.py serve {args.lab})") from None


def _machine(lab: Path) -> tuple:
    """(key hash, machine id) of the lab's machine, as the device's own files have them."""
    try:
        key_hash = json.loads((lab / "device" / "guard" / "license.json").read_text(encoding="utf-8"))["key_hash"]
        machine = (lab / "device" / "run" / "machine-id").read_text(encoding="utf-8").strip()
    except (OSError, ValueError, KeyError):
        raise SystemExit("The lab's machine has not activated its licence yet.") from None
    return key_hash, machine


def _admin(info: dict):
    from harness import Client
    client = Client(info["base"])
    status, body = client.login(info["email"], info["password"])
    if status != 200:
        raise SystemExit(f"could not sign in to the lab's console: {body}")
    return client


def code(args) -> int:
    lab, _info = _lab(args)
    files = sorted((lab / "outbox").glob("*.json"))
    if not files:
        print("no message was written", file=sys.stderr)
        return 1
    message = json.loads(files[-1].read_text(encoding="utf-8"))
    found = re.search(r"code is (\d{6})", message["text"])
    print(found.group(1) if found else message["text"])
    return 0


def support_code(args) -> int:
    lab, info = _lab(args)
    key_hash, machine = _machine(lab)
    status, body = _admin(info).post(f"/api/devices/{key_hash}/{machine}/recovery-code")
    if status != 200:
        print(json.dumps(body), file=sys.stderr)
        return 1
    print(body["code"])
    return 0


def _website(lab: Path):
    """(the website's client, a fresh sign-in of the lab's person) for a lab started with --site."""
    import urllib.parse
    import urllib.request
    from siteclient import Website
    try:
        site = json.loads((lab / "site.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SystemExit("This lab was not started with --site.") from None
    query = urllib.parse.urlencode({"phone": SITE_PHONE, "email": "owner@example.com", "verified": "1"})
    with urllib.request.urlopen(site["mint"] + "?" + query, timeout=10) as resp:
        token = json.loads(resp.read().decode("utf-8"))["id_token"]
    return Website(site["base"], site["key_id"], site["secret"]), token


def site_own(args) -> int:
    """Somebody registers on the website and an administrator gives them the lab's licence: from
    now on the lab's machine belongs to that account."""
    lab, info = _lab(args)
    key_hash = _key_hash((lab / "license.key").read_text(encoding="utf-8").strip())
    web, token = _website(lab)
    status, body = web.call("account", {"id_token": token, "name": "Lab Owner"})
    if status != 200:
        print(json.dumps(body), file=sys.stderr)
        return 1
    status, changed = _admin(info).patch(f"/api/licenses/{key_hash}", {"user_id": body["account"]["id"]})
    if status != 200:
        print(json.dumps(changed), file=sys.stderr)
        return 1
    print(body["account"]["id"])
    return 0


def site_code(args) -> int:
    """What the account page on the website does for a forgotten system password."""
    lab, _info = _lab(args)
    key_hash, machine = _machine(lab)
    web, token = _website(lab)
    status, body = web.call("recovery-code", {"id_token": token, "hash": key_hash, "machine": machine})
    if status != 200:
        print(json.dumps(body), file=sys.stderr)
        return 1
    print(body["code"])
    return 0


def _key_hash(key: str) -> str:
    """The licence database's name for a key, worked out by the vendor console's own function."""
    from harness import server_mod
    from acenter.backend import _load_console
    return _load_console(Path(server_mod.CONSOLE)).key_hash(key)


def account(args) -> int:
    lab, info = _lab(args)
    key_hash, machine = _machine(lab)
    status, body = _admin(info).get(f"/api/devices/{key_hash}/{machine}")
    device = (body or {}).get("device") or {}
    print(json.dumps({"status": status, "user": device.get("user"), "device": machine, "license": key_hash},
                     indent=2))
    return 0 if status == 200 else 1


def forget(args) -> int:
    lab, _info = _lab(args)
    for sub in ("guard", "var", "account", "run"):
        folder = lab / "device" / sub
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
    # Its ID comes from the hardware, so the licence database still knows it: the next start
    # of the licence screen is the "this device is already activated" case.
    print("the lab's machine has forgotten its activation and account")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="start the lab")
    s.add_argument("lab")
    s.add_argument("--port", type=int, default=8780)
    s.add_argument("--db-port", type=int, default=8781)
    s.add_argument("--no-delivery", action="store_true", help="no e-mail or SMS is set up")
    s.add_argument("--site", action="store_true", help="people register on the website: open the website "
                                                       "connection, with a stand-in for its sign-in")
    for name, text in (("code", "the code in the newest message"),
                       ("support-code", "an administrator issues a recovery code for the lab's machine"),
                       ("account", "what the console knows about the machine's account"),
                       ("site-own", "a person registers on the website and is given the lab's licence"),
                       ("site-code", "that person gets a recovery code on the website's account page")):
        sub.add_parser(name, help=text).add_argument("lab")
    sub.add_parser("forget", help="the machine forgets its activation and account").add_argument("lab")
    args = parser.parse_args()
    return {"serve": serve, "code": code, "support-code": support_code, "account": account,
            "site-own": site_own, "site-code": site_code, "forget": forget}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
