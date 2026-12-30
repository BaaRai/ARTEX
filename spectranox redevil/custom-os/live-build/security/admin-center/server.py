#!/usr/bin/env python3
"""Spectranox Admin Center: the super admin website for Spectranox Security OS.

    python server.py --data D:\\SpectranoxOS-Admin --keydir C:\\SpectranoxOS-Build\\keys

What it is. A website for the people who run the product: licences, the users behind them,
their devices, and the guardrails of every device, of a group, of one licence or of one machine.
Administrators sign in with a password and a one-time code, each has a role, and everything
they change is written to an audit log. Devices also talk to it, for one thing only: a user
registers an account after the licence is verified, and resets a forgotten system password.

Where it writes.
  --auth FILE         a service-account key: live, straight to the licence database
                      (default: <keydir>/service-account.json when that file exists)
  --export DIR        no network at all: changes go to a local mirror and to
                      <node>-to-import.json files for the Firebase console's Import JSON
                      (the default when there is no service-account key)
  --db URL            another database address; http://127.0.0.1:PORT is a stand-in for tests

Who can reach it.
  --listen HOST:PORT  default 127.0.0.1:8770 (this PC only)
  --tls-cert/--tls-key     serve https itself
  --behind-proxy      it sits behind a reverse proxy that terminates https and sets
                      X-Forwarded-For and X-Forwarded-Proto (the proxy must be on this machine
                      or a private address)
  --allow-host NAME   a host name the site is reached under (repeat it). Requests for any
                      other name are refused, which stops a hostile website from reaching the
                      console through the visitor's own browser.
Without https (its own, or a proxy's) it refuses to listen on anything but this PC.

First start. No administrator exists yet. The server prints a one-time set-up code (also kept
in <data>/setup-code.txt); the first page asks for it and creates the first super administrator.

Standard library plus the openssl command (the vendor console needs it to sign).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import mimetypes
import os
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from acenter import (VERSION, api, api2, api3, api4, api5, api6, api7, api8, api9, cdn, device_api, layers,    # noqa: E402,F401
                     site_api)                                               # (api* register routes)
from acenter import site as site_mod    # noqa: E402
from acenter.app import App, HttpError, Reply, Req                  # noqa: E402
from acenter.backend import Backend, BackendError                   # noqa: E402
from acenter.store import Store                                     # noqa: E402

WEB = HERE / "web"
CONSOLE = HERE.parent / "spectranox-admin.py"
MAX_BODY = 1024 * 1024
LOOPBACK = ("127.0.0.1", "::1", "localhost")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
         ".ico": "image/x-icon", ".json": "application/json; charset=utf-8", ".woff2": "font/woff2",
         ".webmanifest": "application/manifest+json; charset=utf-8", ".md": "text/plain; charset=utf-8"}


def _private(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


class Handler(BaseHTTPRequestHandler):
    server_version = "SpectranoxAdminCenter"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    app: App = None                # set in main()
    settings: dict = {}

    def log_message(self, fmt, *args):
        if self.settings.get("quiet"):
            return
        sys.stderr.write("%s %s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), self.client_ip(), fmt % args))

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    # ---- who is asking
    def client_ip(self) -> str:
        peer = self.client_address[0]
        if self.settings.get("behind_proxy") and _private(peer):
            forwarded = (self.headers.get("X-Forwarded-For") or "").split(",")
            last = forwarded[-1].strip() if forwarded and forwarded[-1].strip() else ""
            try:
                return str(ipaddress.ip_address(last))
            except ValueError:
                return peer
        return peer

    def is_secure(self) -> bool:
        if self.settings.get("tls"):
            return True
        if self.settings.get("behind_proxy") and _private(self.client_address[0]):
            return (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower() == "https"
        return False

    def host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        name = host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0].strip("[")
        return name in self.settings["hosts"]

    def origin_ok(self) -> bool:
        """A request that changes something must come from this site's own pages."""
        origin = self.headers.get("Origin")
        if origin is None:
            return True                                  # not a browser page (the CSRF token still applies)
        parts = urllib.parse.urlsplit(origin)
        return parts.netloc.lower() == (self.headers.get("Host") or "").strip().lower()

    # ---- answering
    def send_common(self, status, content_type, length, extra=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if self.is_secure():
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        for name, value in extra:
            self.send_header(name, value)

    def send_json(self, status, body, cookies=(), extra=()):
        data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_common(status, "application/json; charset=utf-8", len(data),
                         [("Cache-Control", "no-store"), *extra])
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_error_json(self, status, message, code="", **extra):
        self.send_json(status, {"error": dict({"message": message, "code": code or str(status)}, **extra)})

    # ---- reading
    def read_raw(self) -> bytes:
        """The bytes of the request body, as they were sent (a signature is checked over these)."""
        length_text = self.headers.get("Content-Length")
        if length_text is None:
            return b""
        try:
            length = int(length_text)
        except ValueError:
            raise HttpError(400, "Bad request")
        if length < 0 or length > MAX_BODY:
            self.discard(length)
            raise HttpError(413, "The request is too large.")
        return self.rfile.read(length) if length else b""

    def read_body(self):
        raw = self.read_raw()
        if not raw:
            return {}
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise HttpError(415, "Send JSON.")
        try:
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise HttpError(400, "The request was not valid JSON.")
        if not isinstance(body, dict):
            raise HttpError(400, "The request must be a JSON object.")
        return body

    def discard(self, length: int) -> None:
        """Read and drop what an over-long request is still sending (up to a limit, and not for
        long), then close: its sender gets the refusal instead of a broken connection."""
        self.close_connection = True
        left = min(max(length, 0), 8 * MAX_BODY)
        try:
            self.connection.settimeout(3)
            while left > 0:
                chunk = self.rfile.read(min(65536, left))
                if not chunk:
                    break
                left -= len(chunk)
        except OSError:
            pass

    def cookies(self) -> dict:
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name and name not in out:
                out[name] = value
        return out

    # ---- the three kinds of request
    def dispatch(self):
        try:
            if not self.host_ok():
                return self.send_error_json(421, "This server does not answer under that name.", "wrong_host")
            parts = urllib.parse.urlsplit(self.path)
            path = parts.path
            query = {k: v[-1] for k, v in urllib.parse.parse_qs(parts.query, keep_blank_values=True).items()}
            method = "GET" if self.command == "HEAD" else self.command
            if path.startswith(site_mod.PREFIX):
                return self.dispatch_site(path)
            if path.startswith("/api/") or path.startswith(device_api.PREFIX):
                if method != "GET" and not self.origin_ok():
                    return self.send_error_json(403, "This request did not come from the console.", "origin")
                body = self.read_body() if method != "GET" else {}
                req = Req(method, path, query, body, self.client_ip(), self.headers.get("User-Agent") or "",
                          self.cookies(), {k.lower(): v for k, v in self.headers.items()}, self.is_secure())
                if path.startswith(device_api.PREFIX):
                    try:
                        return self.send_json(200, device_api.handle(self.app, req))
                    except BackendError as exc:
                        return self.send_error_json(exc.status, str(exc), getattr(exc, "code", ""))
                reply = self.app.handle(req)
                if reply.raw is not None:
                    self.send_common(reply.status, reply.content_type, len(reply.raw),
                                     [("Cache-Control", "no-store"), *reply.headers])
                    self.end_headers()
                    self.wfile.write(reply.raw)
                    return None
                return self.send_json(reply.status, reply.body, reply.cookies, reply.headers)
            if method != "GET":
                return self.send_error_json(405, "Method not allowed")
            return self.send_static(path)
        except HttpError as exc:
            return self.send_error_json(exc.status, exc.message, exc.code, **exc.extra)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return None
        except Exception as exc:                          # noqa: BLE001 - never a traceback to the browser
            sys.stderr.write("internal error: %s: %s\n" % (type(exc).__name__, exc))
            if self.settings.get("debug"):
                import traceback
                traceback.print_exc()
            try:
                return self.send_error_json(500, "Something went wrong on the server. It was written to the "
                                                 "server log.", "internal")
            except Exception:                             # noqa: BLE001
                return None

    def dispatch_site(self, path: str):
        """A call from the website's own server: signed with its key, never from a browser."""
        if self.command != "POST":
            return self.send_error_json(405, "Method not allowed")
        raw = self.read_raw()
        headers = {k.lower(): v for k, v in self.headers.items()}
        ip = self.client_ip()
        try:
            key = self.app.site.authenticate("POST", path, headers, raw, ip, self.is_secure())
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except (ValueError, UnicodeDecodeError):
                raise site_mod.SiteError("The request was not valid JSON.", 400, "bad_request") from None
            if not isinstance(body, dict):
                raise site_mod.SiteError("The request must be a JSON object.", 400, "bad_request")
            return self.send_json(200, site_api.handle(self.app, path[len(site_mod.PREFIX):], body, key, ip))
        except BackendError as exc:
            return self.send_error_json(exc.status, str(exc), getattr(exc, "code", ""))

    def send_static(self, path: str):
        rel = path.lstrip("/") or "index.html"
        target = (WEB / rel).resolve()
        if WEB.resolve() not in target.parents and target != WEB.resolve():
            return self.send_error_json(404, "Not found")
        if not target.is_file():
            if "." in rel.rsplit("/", 1)[-1]:
                return self.send_error_json(404, "Not found")
            target = WEB / "index.html"                    # the console is one page: its own router reads the address
        data = target.read_bytes()
        ctype = TYPES.get(target.suffix.lower()) or mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        self.send_common(200, ctype, len(data), [("Cache-Control", "no-cache")])
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        return None

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = dispatch


def restrict_folder(path: Path) -> None:
    """Keep the data folder to the account that runs the server."""
    try:
        if os.name == "nt":
            user = os.environ.get("USERNAME")
            if user:
                subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F",
                                "/grant:r", "SYSTEM:(OI)(CI)F"], capture_output=True, timeout=30)
        else:
            os.chmod(path, 0o700)
    except (OSError, subprocess.SubprocessError):
        pass


def build(args) -> tuple:
    data = Path(args.data).resolve()
    fresh = not data.exists()
    data.mkdir(parents=True, exist_ok=True)
    if fresh:
        restrict_folder(data)
    keydir = Path(args.keydir)
    auth = args.auth
    export = args.export
    if not auth and not export and not args.db and not args.db_secret_file:
        candidate = keydir / "service-account.json"
        if candidate.is_file():
            auth = str(candidate)
        else:
            export = str(args.import_dir or (keydir.parent / "import"))
    backend = Backend(args.console or CONSOLE, keydir=keydir, db_url=args.db, auth_file=auth,
                      secret_file=args.db_secret_file, export_dir=export, ledger=args.ledger, openssl=args.openssl)
    store = Store(str(data / "admin-center.sqlite3"))
    files = cdn.Bunny.from_file(keydir / "bunny.json")
    app = App(store=store, backend=backend, data_dir=data, mfa=args.mfa, outbox=args.outbox,
              public_url=args.public_url or "", files=files)
    return app, backend, store


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Spectranox Admin Center: the super admin website.",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    p.add_argument("--data", required=True, help="folder for the console's own database (administrators, users, audit log)")
    p.add_argument("--keydir", required=True, help="folder with guard-private.pem and the licence ledger")
    p.add_argument("--listen", default="127.0.0.1:8770", metavar="HOST:PORT")
    p.add_argument("--db", metavar="URL", help="licence database address (default: guard.json)")
    p.add_argument("--auth", metavar="FILE", help="service-account key file")
    p.add_argument("--db-secret-file", metavar="FILE", help="file with a legacy database secret")
    p.add_argument("--export", metavar="DIR", help="no network: write import files into DIR")
    p.add_argument("--import-dir", metavar="DIR", help="where export mode writes when it is chosen by itself")
    p.add_argument("--ledger", metavar="FILE", help="the licence ledger (default <keydir>/licenses.json)")
    p.add_argument("--console", metavar="FILE", help="the vendor console (default: ../spectranox-admin.py)")
    p.add_argument("--openssl", metavar="FILE", help="the openssl program, when it is not on the PATH")
    p.add_argument("--tls-cert", metavar="FILE")
    p.add_argument("--tls-key", metavar="FILE")
    p.add_argument("--behind-proxy", action="store_true")
    p.add_argument("--allow-host", action="append", default=[], metavar="NAME")
    p.add_argument("--public-url", metavar="URL", help="the address users and devices reach this site under")
    p.add_argument("--mfa", choices=("required", "optional"), default="required",
                   help="one-time codes for administrators (default: required)")
    p.add_argument("--outbox", metavar="DIR", help="for trials and tests: write user codes to files here instead "
                                                    "of sending e-mail or SMS")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--debug", action="store_true")
    args = p.parse_args(argv)

    host, _, port_text = args.listen.rpartition(":")
    host = host.strip("[]") or "127.0.0.1"
    try:
        port = int(port_text)
    except ValueError:
        p.error("--listen must be HOST:PORT")
    tls = bool(args.tls_cert and args.tls_key)
    if host not in LOOPBACK and not tls and not args.behind_proxy:
        print("Refusing to listen on %s without https. Give --tls-cert and --tls-key, or put it behind a "
              "reverse proxy that does https and pass --behind-proxy." % host, file=sys.stderr)
        return 2
    try:
        app, backend, store = build(args)
    except BackendError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    hosts = {"127.0.0.1", "localhost", "::1"} | {h.strip().lower() for h in args.allow_host if h.strip()}
    if host not in ("0.0.0.0", "::"):
        hosts.add(host.lower())
    Handler.app = app
    Handler.settings = {"tls": tls, "behind_proxy": args.behind_proxy, "hosts": hosts, "quiet": args.quiet,
                        "debug": args.debug}
    try:
        httpd = ThreadingHTTPServer((host, port), Handler)
    except OSError as exc:
        print(f"Cannot open {args.listen}: {exc}", file=sys.stderr)
        return 1
    httpd.daemon_threads = True
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.tls_cert, args.tls_key)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    info = backend.describe()
    scheme = "https" if tls else "http"
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    print(f"Spectranox Admin Center {VERSION}: {scheme}://{shown}:{httpd.server_address[1]}/")
    print(f"Licence database: {info['where']}")
    print("Signing key: " + (f"sha256:{info['signing']['fingerprint']}" if info["signing"]["available"]
                             else "not available (" + info["signing"]["reason"] + ")"))
    print(f"Console data: {args.data}")
    files = app.files.status()
    print("Files (profile pictures): " + (f"Bunny CDN, storage zone {files['zone']}, folder {files['folder']}"
                                         if files["configured"] else
                                         "not set up" + (f" ({files['problem']})" if files["problem"] else "")
                                         + ": add bunny.json to the key folder"))
    if app.setup_code:
        print("")
        print("No administrator exists yet. Open the address above and enter this set-up code:")
        print(f"    {app.setup_code}")
    sys.stdout.flush()
    if backend.can_write():
        threading.Thread(target=_reconcile, args=(app,), daemon=True).start()
    # Security operations: keep reading what is new and delivering to the SIEM connectors.
    app.soc.posture = lambda: api3.posture(app)
    app.soc.start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.soc.stop()
        httpd.server_close()
        backend.close()
        store.close()
    return 0


def _reconcile(app: App) -> None:
    """At start-up: make every licence carry its group's layer (a write that failed half way
    last time is finished here)."""
    try:
        result = layers.sync_groups(app.backend, app.store)
        if result["changed"]:
            app.audit.record(action="settings.reconcile", outcome="ok",
                             summary=f"At start-up, {len(result['changed'])} licence(s) were brought in line "
                                     "with their group", detail={"changed": result["changed"][:200]})
    except Exception as exc:                              # noqa: BLE001
        sys.stderr.write(f"group check at start-up failed: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
