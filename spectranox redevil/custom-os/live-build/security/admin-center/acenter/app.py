"""The application: who is signed in, what they may do, and the dispatcher that every API call
passes through. The pages of the console are in api.py; the device API is in device_api.py.

What every call to /api goes through, in this order:

    1. the route exists
    2. a session cookie names a live session (not expired, not idle too long)
    3. the session finished sign-in (password, then the one-time code)
    4. a request that changes something carries the session's CSRF token
    5. first sign-in duties are done (password changed, one-time codes set up)
    6. the administrator's role has the permission the route needs
    7. a sensitive route was confirmed with the password a few minutes ago
    8. the handler runs; what it changed, or why it failed, goes into the audit log
"""
from __future__ import annotations

import hmac
import json
import re
import secrets
import time
from pathlib import Path

from . import VERSION, prefs as prefs_mod, security
from .accounts import Accounts, Delivery
from .audience import Audiences
from .audit import Audit
from .banners import Banners
from .backend import Backend, BackendError
from .credits import Credits
from .notices import Notices
from .offers import Offers
from .places import Places
from .plans import Plans
from .remote import RemoteTokens
from .site import Site
from .soc import Soc
from .store import Store, now_iso
from .cdn import Bunny

SESSION_COOKIE = "spx_admin"
IDLE_TIMEOUT = 30 * 60
ABSOLUTE_TIMEOUT = 12 * 3600
MFA_STAGE_TIMEOUT = 5 * 60
ELEVATION_TIME = 10 * 60
SEEN_EVERY = 30


class HttpError(Exception):
    def __init__(self, status: int, message: str, code: str = "", **extra):
        super().__init__(message)
        self.status, self.message, self.code, self.extra = status, message, code, extra


class Req:
    """One request, as the handlers see it."""

    def __init__(self, method, path, query, body, ip, agent, cookies, headers, secure):
        self.method, self.path, self.query, self.body = method, path, query, body
        self.ip, self.agent, self.cookies, self.headers, self.secure = ip, agent, cookies, headers, secure
        self.session = None
        self.admin = None
        self.token = None

    def text(self, name, limit=500, default="") -> str:
        value = self.body.get(name, default) if isinstance(self.body, dict) else default
        if value is None:
            return default
        if not isinstance(value, str):
            raise HttpError(400, f"{name} must be text", "bad_request")
        value = value.strip()
        if len(value) > limit:
            raise HttpError(400, f"{name} is longer than {limit} characters", "bad_request")
        return value

    def q(self, name, default="") -> str:
        value = self.query.get(name, default)
        return value if isinstance(value, str) else default

    def q_int(self, name, default, low, high) -> int:
        try:
            return max(low, min(high, int(self.q(name, str(default)))))
        except ValueError:
            return default


class Reply:
    def __init__(self, body=None, status=200, *, raw=None, content_type="application/json; charset=utf-8",
                 headers=None, cookies=None):
        self.body, self.status, self.raw, self.content_type = body, status, raw, content_type
        self.headers, self.cookies = list(headers or []), list(cookies or [])


class Route:
    def __init__(self, method, pattern, fn, *, perm, public, stage, elevated, action, account):
        self.method, self.fn, self.perm, self.public = method, fn, perm, public
        self.stage, self.elevated, self.action, self.account = stage, elevated, action, account
        self.regex = re.compile("^" + pattern + "$")


ROUTES: list = []


def route(method, pattern, *, perm=None, public=False, stage="full", elevated=False, action=None, account=False):
    """Register a handler. perm: the permission needed (None = any signed-in administrator).
    public: no session needed. stage "mfa": callable before the one-time code was given.
    elevated: needs a fresh password confirmation. account: one of the administrator's own
    account pages, reachable while first sign-in duties are still open. action: the audit name
    used when the handler fails."""
    def register(fn):
        ROUTES.append(Route(method, pattern, fn, perm=perm, public=public, stage=stage, elevated=elevated,
                            action=action, account=account))
        return fn
    return register


class App:
    def __init__(self, *, store: Store, backend: Backend, data_dir, mfa: str = "required", outbox=None,
                 public_url: str = "", files=None):
        self.store, self.backend = store, backend
        # Files (profile pictures) live on the Bunny CDN; without its settings nothing is uploaded.
        self.files = files if files is not None else Bunny(None)
        self.audit = Audit(store)
        self.data_dir = Path(data_dir)
        self.delivery = Delivery(self.data_dir / "delivery.json", outbox=outbox)
        self.accounts = Accounts(store, backend, self.audit, self.delivery)
        self.mfa_policy = mfa if mfa in ("required", "optional") else "required"
        self.public_url = public_url.rstrip("/")
        self.soc = Soc(store, backend, self.audit, self.data_dir, public_url=self.public_url)
        self.site = Site(store, backend, self.audit, self.accounts, self.data_dir)
        self.accounts.ask_on_device = self.site.device_signup_asked
        self.places = Places(store, backend, self.audit, self.accounts)
        self.accounts.holds_place = self.places.holds
        self.credits = Credits(self.store, self.backend, self.audit, self.accounts)
        # Who something is for (everyone, groups, one person): one answer for offers, banners,
        # notices and plans.
        self.audiences = Audiences(self.store, self.backend)
        self.offers = Offers(self.store, self.backend, self.audiences)
        self.banners = Banners(self.store, self.audiences, self.offers)
        self.notices = Notices(self.store, self.audiences, self.offers)
        self.plans = Plans(self.store, self.audiences, self.offers, self.site.free_edition)
        # Short-lived Firebase sign-ins for the conversation link (needs the service-account and
        # web keys in the key folder; without them the device is told "unavailable").
        self.remote = RemoteTokens(self.backend.keydir, self.backend.openssl)
        self.login_by_ip = security.Throttle(20, 600)
        self.mfa_tries = security.Throttle(6, 600)
        self.elevate_tries = security.Throttle(6, 600)
        self.setup_tries = security.Throttle(10, 600)
        self.started = now_iso()
        self._events_cache: dict = {}
        self.setup_code = None
        self.refresh_setup_code()

    # ------------------------------------------------------------------ first start
    def refresh_setup_code(self) -> None:
        """While no administrator exists, a one-time code printed on the server (and kept in the
        data folder) is what proves that the first account is made by whoever runs the server."""
        path = self.data_dir / "setup-code.txt"
        if self.store.admin_count() > 0:
            self.setup_code = None
            try:
                path.unlink()
            except OSError:
                pass
            return
        code = ""
        try:
            code = path.read_text(encoding="ascii").strip()
        except OSError:
            pass
        if not re.fullmatch(r"[A-Z0-9]{4}(-[A-Z0-9]{4}){3}", code):
            alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
            code = "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))
            self.data_dir.mkdir(parents=True, exist_ok=True)
            path.write_text(code + "\n", encoding="ascii")
            try:
                path.chmod(0o600)
            except OSError:
                pass
        self.setup_code = code

    # ------------------------------------------------------------------ audit shorthand
    def log(self, req: Req, action: str, summary: str, *, target_type="", target_id="", target_label="",
            detail=None, outcome="ok", actor=None) -> None:
        who = actor if actor is not None else req.admin
        self.audit.record(action=action, summary=summary, actor=who, ip=req.ip, target_type=target_type,
                          target_id=target_id, target_label=target_label, detail=detail, outcome=outcome)

    # ------------------------------------------------------------------ sessions
    def cookie(self, token: str, req: Req, max_age: int | None = None) -> str:
        parts = [f"{SESSION_COOKIE}={token}", "Path=/", "HttpOnly", "SameSite=Strict"]
        if req.secure:
            parts.append("Secure")
        if max_age is not None:
            parts.append(f"Max-Age={max_age}")
        return "; ".join(parts)

    def start_session(self, req: Req, admin: dict, stage: str) -> str:
        token = security.new_token()
        now = time.time()
        life = MFA_STAGE_TIMEOUT if stage == "mfa" else ABSOLUTE_TIMEOUT
        self.store.purge_sessions(now)
        self.store.add_session({"id": security.token_id(token), "admin_id": admin["id"], "created": now,
                                "expires": now + life, "ip": req.ip, "agent": req.agent,
                                "csrf": security.new_token(), "stage": stage})
        return token

    def load_session(self, req: Req) -> None:
        token = req.cookies.get(SESSION_COOKIE) or ""
        if not re.fullmatch(r"[A-Za-z0-9_\-]{20,100}", token):
            return
        sid = security.token_id(token)
        session = self.store.session(sid)
        now = time.time()
        if not session:
            return
        idle = MFA_STAGE_TIMEOUT if session["stage"] == "mfa" else IDLE_TIMEOUT
        if session["expires"] < now or now - session["seen"] > idle:
            self.store.delete_session(sid)
            return
        admin = self.store.admin(session["admin_id"])
        if not admin or admin["status"] != "active":
            self.store.delete_session(sid)
            return
        if now - session["seen"] > SEEN_EVERY:
            self.store.update_session(sid, seen=now)
            session["seen"] = now
        req.session, req.admin, req.token = session, admin, token

    def mfa_needed(self, admin: dict) -> bool:
        return self.mfa_policy == "required" and not admin.get("totp_secret")

    def public_admin(self, admin: dict) -> dict:
        role = security.ROLES.get(admin["role"], {})
        return {"id": admin["id"], "email": admin["email"], "name": admin["name"], "role": admin["role"],
                "role_label": role.get("label", admin["role"]), "status": admin["status"],
                "mfa": bool(admin.get("totp_secret")), "must_change": bool(admin.get("must_change")),
                "created": admin.get("created"), "last_login": admin.get("last_login"),
                "locked": (admin.get("locked_until") or 0) > time.time(),
                "picture": self.store.picture_tag("admin", admin["id"])}

    def db_url(self) -> str:
        return self.backend.describe().get("database", "") or ""

    def service_summary(self) -> dict:
        info = self.backend.describe()
        return {"mode": info["mode"], "database": info["database"], "export_dir": info["export_dir"],
                "signing": info["signing"], "delivery": self.delivery.channels()}

    # ------------------------------------------------------------------ the dispatcher
    def handle(self, req: Req) -> Reply:
        found, path_known = None, False
        for r in ROUTES:
            m = r.regex.fullmatch(req.path)
            if not m:
                continue
            path_known = True
            if r.method == req.method:
                found, groups = r, m.groups()
                break
        if found is None:
            raise HttpError(405 if path_known else 404, "Not found" if not path_known else "Method not allowed")
        r = found
        self.load_session(req)
        if r.public:
            return self._run(r, req, groups)
        if not req.admin:
            raise HttpError(401, "Sign in to continue.", "signed_out")
        if req.session["stage"] != "full" and r.stage != "mfa":
            raise HttpError(401, "Enter your one-time code to finish signing in.", "mfa_required")
        # The one-time-code step of a sign-in has no token yet (nothing was handed to the page):
        # like the password step it is covered by the same-site cookie and the Origin check.
        half_signed_in = r.stage == "mfa" and req.session["stage"] == "mfa"
        if req.method != "GET" and not half_signed_in:
            sent = req.headers.get("x-csrf-token") or ""
            if not hmac.compare_digest(sent, req.session["csrf"]):
                raise HttpError(403, "This page is out of date. Reload it and try again.", "csrf")
        if r.stage != "mfa" and not r.account:
            if req.admin.get("must_change"):
                raise HttpError(403, "Change your password before you continue.", "password_change_required")
            if self.mfa_needed(req.admin):
                raise HttpError(403, "Set up one-time codes before you continue.", "mfa_setup_required")
        if r.perm and not security.role_allows(req.admin["role"], r.perm):
            self.log(req, r.action or "access", f"Refused: the role may not do this ({r.perm})",
                     outcome="denied", detail={"path": req.path, "method": req.method})
            raise HttpError(403, "Your role does not allow this.", "forbidden")
        if r.elevated and req.session["elevated_until"] < time.time():
            raise HttpError(403, "Confirm your password to continue.", "elevation_required")
        return self._run(r, req, groups)

    def _run(self, r: Route, req: Req, groups) -> Reply:
        try:
            result = r.fn(self, req, *groups)
        except HttpError as exc:
            if r.action and exc.status not in (401, 403, 404, 429):
                self._log_failure(req, r, exc.message, groups)
            raise
        except BackendError as exc:
            if r.action:
                self._log_failure(req, r, str(exc), groups)
            raise HttpError(exc.status, str(exc), getattr(exc, "code", "")) from None
        return result if isinstance(result, Reply) else Reply(result if result is not None else {"ok": True})

    def _log_failure(self, req: Req, r: Route, message: str, groups) -> None:
        try:
            self.log(req, r.action, "Failed: " + message, outcome="failed",
                     target_id="/".join(str(g) for g in groups if g), detail={"path": req.path})
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Signing in, signing out, the administrator's own account
# --------------------------------------------------------------------------- #

GENERIC_LOGIN = "Wrong e-mail address or password."


@route("GET", "/api/session", public=True)
def session_info(app: App, req: Req):
    out = {"version": VERSION, "setup_required": app.store.admin_count() == 0, "authenticated": False,
           "mfa_policy": app.mfa_policy, "appearance": prefs_mod.appearance(app.store)}
    if not req.admin:
        return out
    if req.session["stage"] != "full":
        out["stage"] = "mfa"
        return out
    admin = req.admin
    out.update({
        "authenticated": True, "stage": "full", "csrf": req.session["csrf"],
        "admin": app.public_admin(admin),
        "permissions": list(security.role_permissions(admin["role"])),
        "duties": {"password": bool(admin.get("must_change")), "mfa": app.mfa_needed(admin)},
        "elevated": req.session["elevated_until"] > time.time(),
        "elevated_for": max(0, int(req.session["elevated_until"] - time.time())),
        "idle_timeout": IDLE_TIMEOUT,
        "service": app.service_summary(),
        "prefs": prefs_mod.clean_prefs(app.store.prefs_of(admin["id"])),
        "choices": prefs_mod.choices(),
    })
    return out


@route("POST", "/api/setup", public=True)
def setup(app: App, req: Req):
    if app.store.admin_count() > 0:
        raise HttpError(409, "This console is already set up. Sign in.", "already_set_up")
    wait = app.setup_tries.blocked(req.ip)
    if wait > 0:
        raise HttpError(429, "Too many attempts. Wait a few minutes.", "throttled")
    code = re.sub(r"[^A-Z0-9]", "", req.text("code", 40).upper())
    want = re.sub(r"[^A-Z0-9]", "", app.setup_code or "")
    if not want or not hmac.compare_digest(code, want):
        app.setup_tries.hit(req.ip)
        app.audit.record(action="setup", outcome="denied", ip=req.ip, summary="First-time set-up refused: wrong code")
        raise HttpError(403, "The set-up code is not right. It is printed where the server was started, and "
                             "kept in the file setup-code.txt in the console's data folder.", "wrong_code")
    email = security.clean_email(req.body.get("email"))
    name = req.text("name", 120)
    password = req.body.get("password")
    if not email:
        raise HttpError(400, "Enter a valid e-mail address.", "bad_email")
    if not name:
        raise HttpError(400, "Enter your name.", "bad_name")
    problem = security.password_problem(password, email, name)
    if problem:
        raise HttpError(400, problem, "weak_password")
    admin = {"id": security.new_id("adm"), "email": email, "name": name, "role": "super_admin",
             "pw_hash": security.hash_password(password), "created_by": "setup"}
    with app.store.transaction():
        if app.store.admin_count() > 0:
            raise HttpError(409, "This console is already set up. Sign in.", "already_set_up")
        app.store.add_admin(admin)
    app.refresh_setup_code()
    admin = app.store.admin(admin["id"])
    app.audit.record(action="setup", actor=admin, ip=req.ip, target_type="admin", target_id=admin["id"],
                     target_label=email, summary="First super administrator created")
    token = app.start_session(req, admin, "full")
    app.store.update_admin(admin["id"], last_login=now_iso())
    return Reply({"ok": True}, cookies=[app.cookie(token, req)])


@route("POST", "/api/login", public=True)
def login(app: App, req: Req):
    if app.login_by_ip.blocked(req.ip) > 0:
        raise HttpError(429, "Too many sign-in attempts from this address. Wait a few minutes.", "throttled")
    email = security.clean_email(req.body.get("email")) or ""
    password = req.body.get("password")
    if not isinstance(password, str) or len(password) > security.PASSWORD_MAX:
        password = ""
    admin = app.store.admin_by_email(email) if email else None
    if not admin or admin["status"] != "active":
        security.burn_password_time(password)
        app.login_by_ip.hit(req.ip)
        app.audit.record(action="signin", outcome="denied", ip=req.ip, target_type="admin",
                         target_label=email[:120], summary="Sign-in refused: unknown or disabled account")
        raise HttpError(401, GENERIC_LOGIN, "wrong_login")
    now = time.time()
    if admin["locked_until"] > now:
        app.login_by_ip.hit(req.ip)
        minutes = int((admin["locked_until"] - now) // 60) + 1
        raise HttpError(429, f"This account is locked after too many wrong passwords. Try again in {minutes} "
                             f"minute{'s' if minutes != 1 else ''}.", "locked")
    if not security.verify_password(password, admin["pw_hash"]):
        failed = admin["failed"] + 1
        app.store.update_admin(admin["id"], failed=failed, locked_until=now + security.lock_seconds(failed))
        app.login_by_ip.hit(req.ip)
        app.audit.record(action="signin", outcome="denied", actor=admin, ip=req.ip, target_type="admin",
                         target_id=admin["id"], target_label=admin["email"],
                         summary=f"Sign-in refused: wrong password ({failed} in a row)")
        raise HttpError(401, GENERIC_LOGIN, "wrong_login")
    app.store.update_admin(admin["id"], failed=0, locked_until=0)
    if admin.get("totp_secret"):
        token = app.start_session(req, admin, "mfa")
        return Reply({"ok": True, "mfa_required": True}, cookies=[app.cookie(token, req)])
    token = app.start_session(req, admin, "full")
    app.store.update_admin(admin["id"], last_login=now_iso())
    app.audit.record(action="signin", actor=admin, ip=req.ip, target_type="admin", target_id=admin["id"],
                     target_label=admin["email"], summary="Signed in")
    return Reply({"ok": True, "mfa_required": False}, cookies=[app.cookie(token, req)])


def _check_second_factor(app: App, admin: dict, code: str) -> bool:
    """True when *code* is the administrator's current one-time code or an unused recovery code."""
    code = str(code or "").strip()
    if security.looks_like_recovery_code(code) and not re.fullmatch(r"\d{6}", code):
        try:
            hashes = json.loads(admin.get("recovery") or "[]")
        except ValueError:
            hashes = []
        digest = security.recovery_hash(code)
        for stored in hashes:
            if hmac.compare_digest(stored, digest):
                hashes.remove(stored)
                app.store.update_admin(admin["id"], recovery=json.dumps(hashes))
                return True
        return False
    counter = security.verify_totp(admin.get("totp_secret") or "", code, admin.get("totp_last") or 0)
    if counter is None:
        return False
    app.store.update_admin(admin["id"], totp_last=counter)
    return True


@route("POST", "/api/login/mfa", stage="mfa")
def login_mfa(app: App, req: Req):
    if req.session["stage"] == "full":
        return {"ok": True}
    admin = req.admin
    key = req.session["id"]
    if app.mfa_tries.blocked(key) > 0:
        app.store.delete_session(key)
        raise HttpError(429, "Too many wrong codes. Sign in again.", "throttled")
    if not _check_second_factor(app, admin, req.text("code", 40)):
        app.mfa_tries.hit(key)
        app.audit.record(action="signin", outcome="denied", actor=admin, ip=req.ip, target_type="admin",
                         target_id=admin["id"], target_label=admin["email"],
                         summary="Sign-in refused: wrong one-time code")
        raise HttpError(401, "That code is not right. Enter the current code from your authenticator app, "
                             "or one of your recovery codes. If a fresh code is refused, the clock of your phone "
                             "or of the computer running this console is off.", "wrong_code")
    app.store.delete_session(key)                       # a new session, a new cookie: nothing carries over
    token = app.start_session(req, admin, "full")
    app.store.update_admin(admin["id"], last_login=now_iso())
    app.audit.record(action="signin", actor=admin, ip=req.ip, target_type="admin", target_id=admin["id"],
                     target_label=admin["email"], summary="Signed in with a one-time code")
    return Reply({"ok": True}, cookies=[app.cookie(token, req)])


@route("POST", "/api/logout", public=True)
def logout(app: App, req: Req):
    if req.session:
        sent = req.headers.get("x-csrf-token") or ""
        if req.session["stage"] == "full" and not hmac.compare_digest(sent, req.session["csrf"]):
            raise HttpError(403, "This page is out of date. Reload it and try again.", "csrf")
        app.store.delete_session(req.session["id"])
        app.audit.record(action="signout", actor=req.admin, ip=req.ip, target_type="admin",
                         target_id=req.admin["id"], target_label=req.admin["email"], summary="Signed out")
    return Reply({"ok": True}, cookies=[app.cookie("", req, max_age=0)])


@route("POST", "/api/session/elevate", account=True)
def elevate(app: App, req: Req):
    admin = req.admin
    if app.elevate_tries.blocked(admin["id"]) > 0:
        raise HttpError(429, "Too many attempts. Wait a few minutes.", "throttled")
    ok = security.verify_password(str(req.body.get("password") or ""), admin["pw_hash"])
    if ok and admin.get("totp_secret"):
        ok = _check_second_factor(app, admin, req.text("code", 40))
    if not ok:
        app.elevate_tries.hit(admin["id"])
        app.log(req, "elevate", "Confirmation refused: wrong password or code", outcome="denied",
                target_type="admin", target_id=admin["id"], target_label=admin["email"])
        raise HttpError(401, "The password or the one-time code is not right.", "wrong_login")
    until = time.time() + ELEVATION_TIME
    app.store.update_session(req.session["id"], elevated_until=until)
    app.log(req, "elevate", "Confirmed identity for sensitive actions", target_type="admin",
            target_id=admin["id"], target_label=admin["email"])
    return {"ok": True, "elevated_for": ELEVATION_TIME}


@route("POST", "/api/account/password", account=True, action="account.password")
def change_password(app: App, req: Req):
    admin = req.admin
    if not security.verify_password(str(req.body.get("current") or ""), admin["pw_hash"]):
        app.elevate_tries.hit(admin["id"])
        raise HttpError(401, "The current password is not right.", "wrong_login")
    new = req.body.get("new")
    problem = security.password_problem(new, admin["email"], admin["name"])
    if problem:
        raise HttpError(400, problem, "weak_password")
    if security.verify_password(new, admin["pw_hash"]):
        raise HttpError(400, "Choose a password you have not used here before.", "weak_password")
    app.store.update_admin(admin["id"], pw_hash=security.hash_password(new), must_change=0, pw_changed=now_iso())
    ended = app.store.delete_sessions_of(admin["id"], keep=req.session["id"])
    app.log(req, "account.password", "Changed own password", target_type="admin", target_id=admin["id"],
            target_label=admin["email"], detail={"other_sessions_ended": ended})
    return {"ok": True}


@route("POST", "/api/account/mfa/start", account=True, action="account.mfa")
def mfa_start(app: App, req: Req):
    admin = req.admin
    if not security.verify_password(str(req.body.get("password") or ""), admin["pw_hash"]):
        app.elevate_tries.hit(admin["id"])
        raise HttpError(401, "The password is not right.", "wrong_login")
    if admin.get("totp_secret") and not _check_second_factor(app, admin, req.text("code", 40)):
        raise HttpError(401, "Enter a current one-time code to replace your authenticator.", "wrong_code")
    secret = security.new_totp_secret()
    app.store.update_admin(admin["id"], totp_pending=secret)
    return {"secret": secret, "uri": security.totp_uri(secret, admin["email"]),
            "digits": security.TOTP_DIGITS, "period": security.TOTP_STEP}


@route("POST", "/api/account/mfa/confirm", account=True, action="account.mfa")
def mfa_confirm(app: App, req: Req):
    admin = req.admin
    pending = admin.get("totp_pending")
    if not pending:
        raise HttpError(409, "Start the set-up again.", "no_pending")
    counter = security.verify_totp(pending, req.text("code", 20))
    if counter is None:
        raise HttpError(401, "That code is not right. A code works only when your phone and the computer "
                             "running this console both show the right time: check both clocks, then try the next "
                             "code.", "wrong_code")
    codes = security.new_recovery_codes()
    app.store.update_admin(admin["id"], totp_secret=pending, totp_pending=None, totp_last=counter,
                           recovery=json.dumps([security.recovery_hash(c) for c in codes]))
    ended = app.store.delete_sessions_of(admin["id"], keep=req.session["id"])
    app.log(req, "account.mfa", "Set up one-time codes", target_type="admin", target_id=admin["id"],
            target_label=admin["email"], detail={"other_sessions_ended": ended})
    return {"ok": True, "recovery_codes": codes}


@route("GET", "/api/account/sessions", account=True)
def my_sessions(app: App, req: Req):
    rows = []
    for s in app.store.sessions_of(req.admin["id"]):
        if s["stage"] != "full":
            continue
        rows.append({"id": s["id"][:16], "current": s["id"] == req.session["id"], "ip": s["ip"],
                     "agent": s["agent"], "created": s["created"], "seen": s["seen"]})
    return {"sessions": rows}


@route("DELETE", "/api/account/sessions/([0-9a-f]{16})", account=True, action="account.session")
def end_session(app: App, req: Req, short):
    for s in app.store.sessions_of(req.admin["id"]):
        if s["id"].startswith(short) and s["id"] != req.session["id"]:
            app.store.delete_session(s["id"])
            app.log(req, "account.session", "Signed out another session of this account", target_type="admin",
                    target_id=req.admin["id"], target_label=req.admin["email"], detail={"ip": s["ip"]})
            return {"ok": True}
    raise HttpError(404, "That session is not open any more.", "not_found")
