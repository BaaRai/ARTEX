#!/usr/bin/env python3
"""
Spectranox vendor console: sign and publish what the OS reads from the
Firebase Realtime Database, and manage licenses.

There is no admin panel yet; this tool is how the product is operated.

    spectranox-admin.py [global options] COMMAND ...

Global options (accepted before or after the command):
    --db URL               database base URL (default: firebase_db_url in guard.json beside this file)
    --auth FILE            service-account JSON: OAuth2 access token (full access, rules bypassed)
    --db-secret-file FILE  legacy database secret, sent as ?auth=
    --export DIR           no network at all: keep a mirror in <keydir>/control-db.json and write
                           <node>-to-import.json files for the console's "Import JSON"
    --keydir DIR           default /build/keys; guard-private.pem there signs everything
    --ledger FILE          default <keydir>/licenses.json (the ledger new-license.py uses)
    --dry-run              print what would be written and write nothing

Commands:
    init [--force]
    config show | set KEY=JSON... | publish [FILE]
    endpoints cloud URL... [--key PEM_FILE...] | endpoints set NAME=URL...
    catalog add ID --tier T --version V --gguf FILE --ollama-name NAME [...] | remove ID | publish | show
    release publish --channel C --dir DIR [--url URL...] [--notes TEXT | --notes-file F]
                    [--mandatory] [--rollout N]
    links set ARTIFACT URL... | remove ARTIFACT | show
    notice post --title T --body B [...] | list [--license KEY] | remove ID [--license KEY]
    policy global|license KEY  mode M | allow add|remove RULE... | block add|remove RULE...
                               | set NAME=VALUE... | show | clear
    license new [N] --edition E [--credits N] [--expires D] [--max-devices N] [--label T]
    license show KEY | list | set KEY NAME=VALUE... | revoke|unrevoke|suspend|resume KEY [--reason T]
    license cancel KEY --period-end D | credits KEY add|remove|set N | feature KEY NAME=VALUE...
    license devices KEY [list | block MACHINE | unblock MACHINE] | enforce-devices [KEY] | publish [--force]
    events tail [KIND] [--limit N] | feedback list | errors list | presence list
    rules print | doctor

KEY is a license key or its 32-hex hash. Signed documents (config, catalog,
releases) are Ed25519 envelopes the OS verifies against the vendor public key
baked in the image; everything else is protected only by the database rules.
Standard library plus the openssl command.
"""
import argparse
import base64
import copy
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
LLM_DIR = (HERE / ".." / ".." / "llm").resolve()
GUARD_JSON = HERE / "guard.json"
CONTROL_JSON = HERE / "control.json"
RULES_FILE = HERE / "firebase-rules.json"

ROOT = "spectranox"
PUBLIC = ROOT + "/public"
LICENSES = ROOT + "/licenses"
ACTIVATIONS = ROOT + "/activations"
EVENTS = ROOT + "/events"
GATEWAY_DOWNLOADS = ROOT + "/gateway/downloads"
PRESENCE = ROOT + "/presence"

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"      # same as new-license.py (no 0/O or 1/I)
EDITIONS = ("student", "security", "enterprise")
# Features that come with a paid edition. Every licence of that edition carries them, and a new
# licence gets them the instant it is issued, so a paid feature never has to be switched on key by
# key. The free "student" edition sets remote off explicitly, so the OS reads a concrete false and
# shows the upgrade screen rather than guessing from a missing key. A per-licence switch
# ("license feature") overrides the edition default either way.
EDITION_FEATURES = {
    "student": {"remote": False},   # free: remote control off, so the OS shows the upgrade screen
    "security": {"remote": True},
    "enterprise": {"remote": True},
}
# "role" of a licence record: whoever uses the OS with this licence is an administrator of it (the
# OS then opens AI Studio, training and menu editing). Anything else, or no role: an ordinary user.
LICENSE_ROLES = ("admin", "super_admin")
# "role_by" beside it: the role was set or taken away by hand here. Without it the website takes the
# role for its own old one and puts back what follows from the owner's account.
ROLE_BY_HAND = "admin_center"
SEVERITIES = ("info", "warning", "critical")
POLICY_MODES = ("open", "blocklist", "allowlist")
ENFORCEMENTS = ("ai", "tools", "network")
ENDPOINT_NAMES = ("buy_url", "upgrade_url", "credits_url", "account_url", "support_url", "docs_url",
                  "privacy_url")
OAUTH_SCOPES = ("https://www.googleapis.com/auth/firebase.database "
                "https://www.googleapis.com/auth/userinfo.email")
CLOUD_TOKEN_MESSAGE = b"spectranox-cloud-v1"
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
TITLE_LIMIT = 120
BODY_LIMIT = 2000
NOTES_LIMIT = 2000
NOTE_LIMIT = 500

CHANNEL_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
MODEL_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,62}")
NOTICE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
ARTIFACT_RE = re.compile(r"[A-Za-z0-9_-]{1,200}")
HASH_RE = re.compile(r"[0-9a-fA-F]{32}")
MACHINE_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")
DB_KEY_BAD = set(".$#[]/")


class AdminError(Exception):
    """A refusal or failure, reported as one line, never a traceback."""


def INC(n):
    """The database's atomic server-side increment."""
    return {".sv": {"increment": n}}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def say(text="") -> None:
    print(text, flush=True)


def term_safe(text) -> str:
    """Text that holds something a device wrote, safe to print as ONE line.

    Anyone who takes the database address out of the image can write events, so
    nothing read from them may drive the operator's terminal or pass for a line
    of the console's own. Control characters (escape sequences and the like) are
    removed; a line break or a tab becomes a space, so device text can never
    start a line; and the invisible format characters that reorder or hide text
    on screen (direction overrides, zero-width space, byte-order mark) are
    removed. The two joiners that Indian and other scripts need are kept."""
    out = []
    for ch in str(text):
        if ch in "\n\r\t\v\f\u2028\u2029":
            out.append(" ")
            continue
        kind = unicodedata.category(ch)
        if kind == "Cc" or (kind == "Cf" and ch not in "\u200c\u200d"):
            continue
        out.append(ch)
    return "".join(out)


# --------------------------------------------------------------------------- #
# Device modules, loaded by path so the tool and the OS can never disagree
# --------------------------------------------------------------------------- #

def _load_module(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    if not path.is_file():
        raise AdminError(f"device module not found: {path}")
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def hub():
    """llm/spectranox_control.py: signed_message, artifact_id, guard ..."""
    return _load_module("spectranox_control", LLM_DIR / "spectranox_control.py")


def policy_module():
    """llm/spectranox_policy.py: the device's own rule parser."""
    return _load_module("spectranox_policy", LLM_DIR / "spectranox_policy.py")


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def read_json_file(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_json_file(path, value, mode=None) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if mode is not None:
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def host_of(url) -> str:
    try:
        return (urllib.parse.urlsplit(str(url)).hostname or "").lower()
    except ValueError:
        return ""


def https_url(url: str, what="URL") -> str:
    url = str(url or "").strip()
    if not url.startswith("https://") or not host_of(url) or any(c.isspace() for c in url):
        raise AdminError(f"{what} must be an https:// address: {url!r}")
    return url


def _private_host(host: str) -> bool:
    host = (host or "").strip().lower().strip("[]")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


def download_url(url: str, what="URL") -> str:
    """Where a signed file is fetched from: https anywhere, or plain http to an address on the
    local network (a classroom mirror). The device checks every such file against its signature,
    and it applies the same rule, so an http address anywhere else would be ignored there."""
    url = str(url or "").strip()
    if url.startswith("http://") and not any(c.isspace() for c in url) and _private_host(host_of(url)):
        return url
    try:
        return https_url(url, what)
    except AdminError:
        raise AdminError(f"{what} must be an https:// address (plain http:// only for a mirror on the "
                         f"local network): {url!r}") from None


def parse_value(text: str):
    """A NAME=VALUE value: JSON when it parses, otherwise the plain text."""
    try:
        return json.loads(text)
    except ValueError:
        return text


def split_assignment(item: str) -> tuple:
    if "=" not in item:
        raise AdminError(f"expected NAME=VALUE, got {item!r}")
    name, _, value = item.partition("=")
    name = name.strip()
    if not name:
        raise AdminError(f"expected NAME=VALUE, got {item!r}")
    return name, value


def as_bool(value, name) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("true", "yes", "on", "1"):
        return True
    if text in ("false", "no", "off", "0"):
        return False
    raise AdminError(f"{name} must be true or false, got {value!r}")


def as_int(value, name, minimum=0) -> int:
    try:
        if isinstance(value, bool):
            raise ValueError
        n = int(str(value).strip())
    except ValueError:
        raise AdminError(f"{name} must be a whole number, got {value!r}") from None
    if n < minimum:
        raise AdminError(f"{name} must be at least {minimum}, got {n}")
    return n


def check_date(text, name) -> str:
    try:
        datetime.strptime(str(text), "%Y-%m-%d")
    except ValueError:
        raise AdminError(f"{name} must be a date like 2027-06-30, got {text!r}") from None
    return str(text)


def check_time(text, name) -> str:
    """A date or an ISO time, returned as YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC)."""
    s = str(text or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return check_date(s, name)
    try:
        dt = datetime.fromisoformat(s[:-1] + "+00:00" if s[-1:] in "Zz" else s)
    except ValueError:
        raise AdminError(f"{name} must be a date or an ISO time like 2027-01-31T12:00:00Z, got {text!r}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def as_list(value) -> list:
    if isinstance(value, list):
        return [v for v in value if v is not None]
    if isinstance(value, dict) and value and all(isinstance(k, str) and k.isdigit() for k in value):
        return [value[k] for k in sorted(value, key=int) if value[k] is not None]
    return []


def db_key_ok(name: str) -> bool:
    return bool(name) and not (set(name) & DB_KEY_BAD) and all(ord(c) >= 32 for c in name)


def show_value(value, limit=4000) -> str:
    """Printable form of a written value: envelopes show their body, secrets are masked."""
    def clean(v, key=""):
        if isinstance(v, dict):
            if isinstance(v.get("payload"), str) and isinstance(v.get("sig"), str):
                try:
                    body = json.loads(v["payload"])
                except ValueError:
                    body = v["payload"]
                return {"signed body": clean(body), "kid": v.get("kid")}
            return {k: clean(x, k) for k, x in v.items()}
        if isinstance(v, list):
            return [clean(x) for x in v]
        if key == "auth" and isinstance(v, str):
            return "(hash, not shown)"
        return v
    text = json.dumps(clean(value), ensure_ascii=False, sort_keys=True)
    return text if len(text) <= limit else text[:limit] + f"... ({len(text)} characters)"


def _segs(path) -> list:
    return [p for p in str(path).split("/") if p]


# --------------------------------------------------------------------------- #
# Tree operations for the --export mirror (Realtime Database semantics)
# --------------------------------------------------------------------------- #

def _prune(value):
    """Drop nulls, empty objects and empty lists, as the database does."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            v = _prune(v)
            if v is not None:
                out[k] = v
        return out or None
    if isinstance(value, list):
        out = [_prune(v) for v in value]
        out = [v for v in out if v is not None]
        return out or None
    return value


def tree_get(tree, segs):
    node = tree
    for s in segs:
        if isinstance(node, list) and s.isdigit() and int(s) < len(node):
            node = node[int(s)]
        elif isinstance(node, dict):
            node = node.get(s)
        else:
            return None
    return node


def _resolve_sv(value, current):
    if isinstance(value, dict):
        if set(value) == {".sv"}:
            sv = value[".sv"]
            if sv == "timestamp":
                return int(time.time() * 1000)
            if isinstance(sv, dict) and set(sv) == {"increment"}:
                base = current if isinstance(current, (int, float)) and not isinstance(current, bool) else 0
                return base + sv["increment"]
            raise AdminError(f"unknown server value {sv!r}")
        cur = current if isinstance(current, dict) else {}
        return {k: _resolve_sv(v, cur.get(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_sv(v, None) for v in value]
    return value


def tree_set(tree, segs, value):
    """The tree with value set at segs (None removes); returns the new tree (None when empty)."""
    if not segs:
        return _prune(value)
    if isinstance(tree, list):
        node = {str(i): v for i, v in enumerate(tree) if v is not None}
    elif isinstance(tree, dict):
        node = dict(tree)
    else:
        node = {}
    child = tree_set(node.get(segs[0]), segs[1:], value)
    if child is None:
        node.pop(segs[0], None)
    else:
        node[segs[0]] = child
    return node or None


# --------------------------------------------------------------------------- #
# The database: REST (OAuth2 service account or legacy secret) or --export
# --------------------------------------------------------------------------- #

def _loopback(url) -> bool:
    return host_of(url) in ("127.0.0.1", "localhost", "::1")


def http_request(method, url, body=None, headers=None, timeout=30.0, form=None) -> tuple:
    """(status, parsed JSON or None). Network failures raise AdminError without the URL query."""
    data = None
    hdrs = {"User-Agent": "spectranox-admin/1.0", "Accept": "application/json"}
    if form is not None:
        data = urllib.parse.urlencode(form).encode("ascii")
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    opener = (urllib.request.build_opener(urllib.request.ProxyHandler({})) if _loopback(url)
              else urllib.request.build_opener())
    shown = urllib.parse.urlsplit(url)._replace(query="").geturl()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as err:
        raw = err.read() or b""
        status = err.code
    except (urllib.error.URLError, OSError) as err:
        reason = getattr(err, "reason", err)
        raise AdminError(f"cannot reach {shown}: {reason}") from None
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, UnicodeDecodeError):
        parsed = None
    return status, parsed


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Db:
    """get, put, patch, post, delete, increment on the Realtime Database.

    Back ends: REST with an OAuth2 token from a service-account file, REST with
    a legacy secret (?auth=), REST without credentials (reads of public data),
    or --export (no network: a local mirror plus <node>-to-import.json files).
    With dry_run every write is printed and nothing is written."""

    TOKEN_MARGIN_SEC = 300

    def __init__(self, url="", *, auth_file=None, secret_file=None, export_dir=None, mirror_path=None,
                 dry_run=False, timeout=30.0):
        self.url = str(url or "").rstrip("/")
        self.auth_file = auth_file
        self.secret = None
        self.export_dir = Path(export_dir) if export_dir else None
        self.mirror_path = Path(mirror_path) if mirror_path else None
        self.dry_run = bool(dry_run)
        self.timeout = timeout
        self._token = None
        self._token_expiry = 0.0
        self.token_requests = 0
        self._mirror = None
        if secret_file:
            try:
                self.secret = Path(secret_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise AdminError(f"cannot read the database secret file: {exc.strerror or exc}") from None
            if not self.secret:
                raise AdminError("the database secret file is empty")
        if self.export_dir is None:
            if not self.url.startswith("https://") and not (self.url.startswith("http://") and _loopback(self.url)):
                raise AdminError(f"--db must be an https:// database URL, got {self.url!r}")

    # ---- describing the back end
    @property
    def exporting(self) -> bool:
        return self.export_dir is not None

    def describe(self) -> str:
        if self.exporting:
            return f"export mode (no network): mirror {self.mirror_path}, import files in {self.export_dir}"
        how = "service account" if self.auth_file else "database secret" if self.secret else "no credentials"
        return f"{self.url} ({how})"

    # ---- OAuth2
    def _service_account(self) -> dict:
        sa = read_json_file(self.auth_file)
        if not isinstance(sa, dict) or not sa.get("client_email") or not sa.get("private_key"):
            raise AdminError(f"{self.auth_file} is not a service-account key file "
                             "(needs client_email and private_key)")
        return sa

    def _sign_rs256(self, private_pem: str, data: bytes) -> bytes:
        openssl = shutil.which("openssl")
        if not openssl:
            raise AdminError("openssl is not installed")
        with tempfile.TemporaryDirectory(prefix="spx-admin-") as td:
            key_path = os.path.join(td, "sa.pem")
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="ascii") as fh:
                    fh.write(private_pem)
                proc = subprocess.run([openssl, "dgst", "-sha256", "-sign", key_path], input=data,
                                      capture_output=True, timeout=60)
            finally:
                try:
                    os.remove(key_path)
                except OSError:
                    pass
        if proc.returncode != 0 or not proc.stdout:
            raise AdminError("openssl could not sign with the service-account key")
        return proc.stdout

    def access_token(self) -> str:
        if self._token and time.time() < self._token_expiry - self.TOKEN_MARGIN_SEC:
            return self._token
        sa = self._service_account()
        token_uri = str(sa.get("token_uri") or "https://oauth2.googleapis.com/token")
        if not (token_uri.startswith("https://") or (token_uri.startswith("http://") and _loopback(token_uri))):
            raise AdminError("the service account's token_uri must be https")
        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT"}
        if sa.get("private_key_id"):
            header["kid"] = sa["private_key_id"]
        claims = {"iss": sa["client_email"], "scope": OAUTH_SCOPES, "aud": token_uri,
                  "iat": now, "exp": now + 3600}
        signing_input = (_b64url(json.dumps(header, separators=(",", ":")).encode())
                         + "." + _b64url(json.dumps(claims, separators=(",", ":")).encode()))
        sig = self._sign_rs256(sa["private_key"], signing_input.encode("ascii"))
        assertion = signing_input + "." + _b64url(sig)
        self.token_requests += 1
        status, reply = http_request("POST", token_uri, timeout=self.timeout, form={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion})
        if status != 200 or not isinstance(reply, dict) or not reply.get("access_token"):
            why = reply.get("error_description") or reply.get("error") if isinstance(reply, dict) else ""
            raise AdminError(f"the token endpoint refused the service account (HTTP {status}) {why or ''}".strip())
        try:
            life = float(reply.get("expires_in", 3600))
        except (TypeError, ValueError):
            life = 3600.0
        self._token = str(reply["access_token"])
        self._token_expiry = time.time() + life
        return self._token

    # ---- REST
    def _rest(self, method, path, body=None, query=None):
        q = dict(query or {})
        headers = {}
        if self.auth_file:
            headers["Authorization"] = "Bearer " + self.access_token()
        elif self.secret:
            q["auth"] = self.secret
        url = self.url + "/" + urllib.parse.quote(str(path).strip("/"), safe="/-_~") + ".json"
        if q:
            url += "?" + urllib.parse.urlencode(q)
        status, data = http_request(method, url, body=body, headers=headers, timeout=self.timeout)
        if status in (401, 403):
            raise AdminError(f"permission denied: {method} /{str(path).strip('/')} "
                             "(pass --auth SERVICE_ACCOUNT.json or --db-secret-file)")
        if status != 200:
            err = data.get("error") if isinstance(data, dict) else ""
            raise AdminError(f"{method} /{str(path).strip('/')} failed: HTTP {status} {err or ''}".strip())
        return data

    # ---- mirror
    def mirror(self):
        if self._mirror is None:
            data = read_json_file(self.mirror_path, {}) if self.mirror_path else {}
            self._mirror = data if isinstance(data, dict) else {}
        return self._mirror

    def _export_apply(self, writes: list) -> list:
        """writes = [(segs, value)] with server values; returns the touched node names."""
        tree = self.mirror()
        nodes = []
        for segs, value in writes:
            resolved = _resolve_sv(value, tree_get(tree, segs))
            tree = tree_set(tree, segs, resolved) or {}
            node = segs[1] if len(segs) >= 2 and segs[0] == ROOT else (segs[0] if segs else ROOT)
            if node not in nodes:
                nodes.append(node)
        self._mirror = tree
        write_json_file(self.mirror_path, tree, 0o600)
        self.export_dir.mkdir(parents=True, exist_ok=True)
        files = []
        for node in nodes:
            content = tree_get(tree, [ROOT, node]) if node != ROOT else tree_get(tree, [ROOT])
            out = self.export_dir / f"{node}-to-import.json"
            write_json_file(out, content if content is not None else {})
            files.append(out)
        return files

    # ---- the six operations
    def get(self, path, query=None):
        if self.exporting:
            return copy.deepcopy(tree_get(self.mirror(), _segs(path)))
        return self._rest("GET", path, query=query)

    def _write(self, method, path, value, writes):
        where = "/" + "/".join(_segs(path))
        if self.dry_run:
            say(f"would {method} {where}: {show_value(value)}")
            return None
        if self.exporting:
            files = self._export_apply(writes)
            say(f"exported {method} {where}: {show_value(value)}")
            for f in files:
                say(f"  import file: {f}")
            return None
        data = self._rest(method, path, body=value)
        say(f"wrote {method} {where}: {show_value(value)}")
        return data

    def put(self, path, value):
        return self._write("PUT", path, value, [(_segs(path), value)])

    def patch(self, path, mapping: dict):
        if not isinstance(mapping, dict) or not mapping:
            raise AdminError("nothing to update")
        base = _segs(path)
        writes = [(base + _segs(k), v) for k, v in mapping.items()]
        return self._write("PATCH", path, mapping, writes)

    def post(self, path, value):
        if self.dry_run or self.exporting:
            key = "-" + secrets.token_hex(9)
            self._write("POST", path, value, [(_segs(path) + [key], value)])
            return key
        data = self._write("POST", path, value, [])
        return data.get("name") if isinstance(data, dict) else None

    def delete(self, path):
        return self._write("DELETE", path, None, [(_segs(path), None)])

    def increment(self, path, delta):
        return self.put(path, INC(delta))


# --------------------------------------------------------------------------- #
# Context: keys, ledger, database
# --------------------------------------------------------------------------- #

class Ctx:
    def __init__(self, args):
        self.args = args
        self.keydir = Path(args.keydir)
        self.ledger_path = Path(args.ledger) if args.ledger else self.keydir / "licenses.json"
        self.dry_run = bool(args.dry_run)
        db_url = args.db or (read_json_file(GUARD_JSON, {}) or {}).get("firebase_db_url", "")
        self.db = Db(db_url, auth_file=args.auth, secret_file=args.db_secret_file,
                     export_dir=args.export, mirror_path=self.keydir / "control-db.json",
                     dry_run=self.dry_run)
        self._pub_pem = None
        self._fp = None
        self._announced = False

    def has_admin_access(self) -> bool:
        """True when writes carry credentials (or go to import files), so protected nodes can be written."""
        return bool(self.db.auth_file or self.db.secret or getattr(self.db, "export_dir", None) or self.dry_run)

    # ---- signing key
    @property
    def private_key(self) -> Path:
        p = self.keydir / "guard-private.pem"
        if not p.is_file():
            raise AdminError(f"no signing key at {p}. This tool never creates one: use the vendor key "
                             "made by the image build (pass --keydir DIR if it is elsewhere).")
        return p

    def _openssl(self, *argv, data=None) -> bytes:
        openssl = shutil.which("openssl")
        if not openssl:
            raise AdminError("openssl is not installed")
        proc = subprocess.run([openssl, *argv], input=data, capture_output=True, timeout=60)
        if proc.returncode != 0:
            raise AdminError(f"openssl {argv[0]} failed: {proc.stderr.decode('utf-8', 'replace').strip()[:200]}")
        return proc.stdout

    def public_pem(self) -> bytes:
        if self._pub_pem is None:
            self._pub_pem = self._openssl("pkey", "-in", str(self.private_key), "-pubout")
        return self._pub_pem

    def fingerprint(self) -> str:
        if self._fp is None:
            der = self._openssl("pkey", "-in", str(self.private_key), "-pubout", "-outform", "DER")
            self._fp = hashlib.sha256(der).hexdigest()
        return self._fp

    def announce_key(self) -> None:
        if not self._announced:
            say(f"signing key: {self.private_key} (public key fingerprint sha256:{self.fingerprint()})")
            self._announced = True

    def sign(self, message: bytes) -> bytes:
        self.announce_key()
        with tempfile.TemporaryDirectory(prefix="spx-admin-") as td:
            msg, out = os.path.join(td, "msg.bin"), os.path.join(td, "sig.bin")
            with open(msg, "wb") as fh:
                fh.write(message)
            self._openssl("pkeyutl", "-sign", "-inkey", str(self.private_key), "-rawin", "-in", msg, "-out", out)
            with open(out, "rb") as fh:
                sig = fh.read()
        if len(sig) != 64:
            raise AdminError("the signing key is not an Ed25519 key (signature is not 64 bytes)")
        return sig

    def verify(self, message: bytes, sig: bytes) -> bool:
        """Check a signature with the public half of the signing key, through the device's guard."""
        with tempfile.TemporaryDirectory(prefix="spx-admin-") as td:
            pub = Path(td) / "public.pem"
            pub.write_bytes(self.public_pem())
            ok, _why = hub().guard.verify_signature(message, sig, pub)
        return bool(ok)

    # ---- ledger (same file and format as new-license.py)
    def ledger(self) -> dict:
        data = read_json_file(self.ledger_path, None)
        if data is None and self.ledger_path.exists():
            raise AdminError(f"the ledger {self.ledger_path} is not readable JSON; fix it before continuing")
        return data if isinstance(data, dict) else {}

    def save_ledger(self, ledger: dict) -> None:
        if self.dry_run:
            say(f"would save the ledger {self.ledger_path}")
            return
        write_json_file(self.ledger_path, ledger, 0o600)
        say(f"ledger saved: {self.ledger_path}")


# --------------------------------------------------------------------------- #
# Licenses: key format, hashes, records
# --------------------------------------------------------------------------- #

def new_key() -> str:
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(5)) for _ in range(5))


def canonical_key(key: str) -> str:
    """Must match normalize_license_key() in spectranox_guard.py."""
    chars = re.sub(r"[^A-Za-z0-9]", "", key or "").upper()
    if len(chars) != 25:
        return re.sub(r"\s+", "", (key or "").strip().upper())
    return "-".join(chars[i:i + 5] for i in range(0, 25, 5))


def key_hash(key: str) -> str:
    """Must match license_key_hash() in spectranox_guard.py."""
    return hashlib.sha256(("spectranox-license:" + canonical_key(key)).encode()).hexdigest()[:32]


def cloud_token(key: str) -> str:
    return hmac.new(canonical_key(key).encode("ascii"), CLOUD_TOKEN_MESSAGE, hashlib.sha256).hexdigest()


def cloud_auth(key: str) -> str:
    return hashlib.sha256(cloud_token(key).encode("ascii")).hexdigest()


def resolve_key(ref: str, ledger: dict) -> str:
    """The 32-hex hash for a license key or a hash."""
    ref = str(ref or "").strip()
    if HASH_RE.fullmatch(ref):
        return ref.lower()
    if len(re.sub(r"[^A-Za-z0-9]", "", ref)) != 25:
        raise AdminError(f"{ref!r} is neither a license key (25 letters and digits) nor a 32-hex hash")
    return key_hash(ref)


def control_defaults() -> dict:
    data = read_json_file(CONTROL_JSON, {})
    return data if isinstance(data, dict) else {}


def tier_table() -> list:
    rows = control_defaults().get("tiers")
    return [r for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)] if isinstance(rows, list) else []


def check_tier(text) -> str:
    t = str(text or "").strip().lower()
    if not t.endswith("b"):
        t += "b"
    ids = [r["id"] for r in tier_table()]
    if t not in ids:
        raise AdminError(f"unknown tier {text!r}; tiers are {', '.join(ids)}")
    return t


def check_edition(text) -> str:
    e = str(text or "").strip().lower()
    if e not in EDITIONS:
        raise AdminError(f"edition must be one of {', '.join(EDITIONS)}, got {text!r}")
    return e


def edition_default_devices(edition: str) -> int:
    ed = (control_defaults().get("editions") or {}).get(edition) or {}
    v = ed.get("max_devices")
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 1


def license_role(rec) -> str:
    """The OS administrator role of a licence record: "admin", "super_admin", or "" for everybody
    else. An odd value gives no rights (the device reads it the same way)."""
    role = rec.get("role") if isinstance(rec, dict) else None
    return role if isinstance(role, str) and role in LICENSE_ROLES else ""


def keep_role(ledger_rec: dict, live) -> bool:
    """Make the ledger's role the one of the live record, when there is a live record.

    The website changes the role in the database by itself (it follows the owner's account), so the
    database is right and the ledger may be behind: writing the ledger's own value back would hand
    rights back that were taken away. Without a live record the ledger's copy is all there is.
    Returns whether the ledger changed."""
    if not isinstance(live, dict) or live.get("issued") is not True:
        return False
    by_hand = live.get("role_by") == ROLE_BY_HAND
    return set_ledger_role(ledger_rec, license_role(live) or None, by_hand)


def set_ledger_role(ledger_rec: dict, role, by_hand: bool) -> bool:
    """Keep the role and who set it in the ledger; returns whether something changed."""
    changed = False
    for name, value in (("role", role), ("role_by", ROLE_BY_HAND if by_hand else None)):
        if ledger_rec.get(name) != value:
            changed = True
            if value is None:
                ledger_rec.pop(name, None)
            else:
                ledger_rec[name] = value
    return changed


def published_record(rec: dict) -> dict:
    """The license node for the database: hashes only, never the key or the label."""
    key = rec.get("key") or ""
    out = {"issued": True, "created": rec.get("created")}
    if rec.get("expires"):
        out["expires"] = rec["expires"]
    if rec.get("revoked"):
        out["revoked"] = True
        out["revoked_at"] = rec.get("revoked_at")
        if rec.get("reason"):
            out["revoked_reason"] = rec["reason"]
    edition = rec.get("edition") or "student"
    out["edition"] = edition
    md = rec.get("max_devices")
    out["max_devices"] = md if isinstance(md, int) and not isinstance(md, bool) else edition_default_devices(edition)
    credits = rec.get("credits") if isinstance(rec.get("credits"), dict) else {}
    out["credits"] = {"balance": int(credits.get("balance") or 0), "granted": int(credits.get("granted") or 0),
                      "used": int(credits.get("used") or 0), "updated": credits.get("updated") or rec.get("created")}
    if key:
        out["cloud"] = {"auth": cloud_auth(key)}
    if rec.get("status") and rec["status"] != "active":
        out["status"] = rec["status"]
        if rec.get("status_reason"):
            out["status_reason"] = rec["status_reason"]
    for name in ("max_tier", "plan", "devices"):
        if rec.get(name):
            out[name] = copy.deepcopy(rec[name])
    if license_role(rec):
        out["role"] = license_role(rec)
    if rec.get("role_by") == ROLE_BY_HAND:
        out["role_by"] = ROLE_BY_HAND
    # A paid edition carries its features without each one being set by hand, and a licence of
    # that edition gets them the moment it is issued or re-published. A switch set on the licence
    # itself ("license feature") wins over the edition default, so an exception is still possible.
    feats = dict(EDITION_FEATURES.get(edition) or {})
    if isinstance(rec.get("features"), dict):
        feats.update(rec["features"])
    if feats:
        out["features"] = nest_features(feats)
    return out


def nest_features(flat: dict) -> dict:
    """{"ai.cloud": False} -> {"ai": {"cloud": False}}.

    The ledger keeps a feature under its dotted name. The database cannot store a dot in a key,
    so a record carries each dot as one level, and the device joins the levels again."""
    out: dict = {}
    for name, value in flat.items():
        parts = [p for p in str(name).split(".") if p]
        if not parts:
            continue
        node = out
        for part in parts[:-1]:
            if not isinstance(node.get(part), dict):
                node[part] = {}
            node = node[part]
        node[parts[-1]] = copy.deepcopy(value)
    return out


# --------------------------------------------------------------------------- #
# Signed documents
# --------------------------------------------------------------------------- #

def payload_body(env):
    if isinstance(env, dict) and isinstance(env.get("payload"), str):
        try:
            body = json.loads(env["payload"])
        except ValueError:
            return None
        return body if isinstance(body, dict) else None
    return None


def current_rev(ctx, doc_key: str, rev_key) -> int:
    body = payload_body(ctx.db.get(f"{PUBLIC}/{doc_key}")) or {}
    rev = body.get("rev") if isinstance(body.get("rev"), int) else 0
    if rev_key:
        revmap = ctx.db.get(f"{PUBLIC}/rev")
        r = revmap.get(rev_key) if isinstance(revmap, dict) else None
        if isinstance(r, int) and not isinstance(r, bool):
            rev = max(rev, r)
    return max(0, rev)


def make_envelope(ctx, kind: str, fields: dict, rev: int) -> tuple:
    body = {"kind": kind, "rev": rev, "issued": now_iso()}
    for k, v in fields.items():
        if k not in ("kind", "rev", "issued"):
            body[k] = v
    payload = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
    if len(payload.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise AdminError(f"the {kind} document is larger than 2 MiB; the OS would refuse it")
    sig = ctx.sign(hub().signed_message(kind, payload))
    env = {"payload": payload, "sig": base64.b64encode(sig).decode("ascii"), "kid": ctx.fingerprint()[:16]}
    return env, body


def publish_signed(ctx, kind: str, doc_key: str, fields: dict, extra=None) -> dict:
    """Sign fields as kind with rev = previous + 1; write it and its rev-map entry in one PATCH."""
    if kind in ("config", "catalog"):
        rev_key, prev = kind, current_rev(ctx, doc_key, kind)
    else:
        rev_key, prev = "releases", current_rev(ctx, doc_key, None)
    env, body = make_envelope(ctx, kind, fields, prev + 1)
    update = {doc_key: env, f"rev/{rev_key}": body["rev"] if rev_key != "releases" else INC(1)}
    update.update(extra or {})
    ctx.db.patch(PUBLIC, update)
    say(f"published {kind} rev {body['rev']} (issued {body['issued']})")
    return body


def current_doc(ctx, doc_key: str) -> dict:
    return payload_body(ctx.db.get(f"{PUBLIC}/{doc_key}")) or {}


# --------------------------------------------------------------------------- #
# init / config / endpoints
# --------------------------------------------------------------------------- #

def initial_config() -> dict:
    g = read_json_file(GUARD_JSON, {}) or {}
    c = control_defaults()
    lic, site = g.get("license_url", ""), g.get("site_url", "")
    eps = {"cloud": [], "cloud_keys": [], "buy_url": lic, "upgrade_url": lic, "credits_url": lic,
           "account_url": site, "support_url": g.get("support_url", ""), "docs_url": g.get("docs_url", ""),
           "privacy_url": g.get("privacy_url", "")}
    eps = {k: v for k, v in eps.items() if isinstance(v, list) or (isinstance(v, str) and v.startswith("https://"))}
    hosts = []
    for name in ENDPOINT_NAMES:
        h = host_of(eps.get(name, ""))
        if h and h not in hosts:
            hosts.append(h)
    body = {"endpoints": eps, "trusted_link_hosts": hosts}
    for k in ("realtime", "poll_interval_sec", "heartbeat_interval_sec", "diagnostics"):
        if k in c:
            body[k] = c[k]
    return body


def cmd_init(ctx, a) -> int:
    existing = ctx.db.get(f"{PUBLIC}/config")
    if existing is not None and not a.force:
        raise AdminError("the database already has a config; use 'config set' to change it "
                         "(or 'init --force' to replace it with the defaults)")
    ctx.announce_key()
    cfg_rev = current_rev(ctx, "config", "config") + 1
    cat_rev = current_rev(ctx, "catalog", "catalog") + 1
    old_catalog = current_doc(ctx, "catalog")
    models = old_catalog.get("models") if isinstance(old_catalog.get("models"), dict) else {}
    cfg_env, _ = make_envelope(ctx, "config", initial_config(), cfg_rev)
    cat_env, _ = make_envelope(ctx, "catalog", {"models": models}, cat_rev)
    update = {"config": cfg_env, "catalog": cat_env, "rev/config": cfg_rev, "rev/catalog": cat_rev}
    for k in ("releases", "notices", "policy", "links"):
        update[f"rev/{k}"] = INC(0)
    ctx.db.patch(PUBLIC, update)
    say(f"published config rev {cfg_rev} and catalog rev {cat_rev} to {ctx.db.describe()}")
    return 0


def set_dotted(body: dict, name: str, value) -> None:
    parts = name.split(".")
    node = body
    for p in parts[:-1]:
        if not isinstance(node.get(p), dict):
            node[p] = {}
        node = node[p]
    if value is None:
        node.pop(parts[-1], None)
    else:
        node[parts[-1]] = value


def check_config_body(body: dict) -> None:
    eps = body.get("endpoints")
    if eps is not None:
        if not isinstance(eps, dict):
            raise AdminError("endpoints must be an object")
        for name in ENDPOINT_NAMES:
            if eps.get(name):
                https_url(eps[name], f"endpoints.{name}")
        for u in as_list(eps.get("cloud")):
            https_url(u, "endpoints.cloud")
    if "realtime" in body and body["realtime"] not in ("stream", "license", "poll", "off"):
        raise AdminError("realtime must be stream, license, poll or off")
    if "diagnostics" in body and body["diagnostics"] not in ("off", "errors", "full"):
        raise AdminError("diagnostics must be off, errors or full")
    for k in ("poll_interval_sec", "heartbeat_interval_sec"):
        if k in body and (not isinstance(body[k], int) or isinstance(body[k], bool) or body[k] < 1):
            raise AdminError(f"{k} must be a whole number of seconds")
    if "expires" in body and body["expires"] is not None:
        body["expires"] = check_time(body["expires"], "expires")


def cmd_config(ctx, a) -> int:
    if a.action == "show":
        env = ctx.db.get(f"{PUBLIC}/config")
        body = payload_body(env)
        if body is None:
            say("no config published yet (run init)")
            return 0
        if (ctx.keydir / "guard-private.pem").is_file():
            ok = ctx.verify(hub().signed_message("config", env["payload"]), base64.b64decode(env.get("sig") or ""))
            say(f"signature: {'valid' if ok else 'NOT VALID'} under key sha256:{ctx.fingerprint()}")
        say(json.dumps(body, indent=2, ensure_ascii=False))
        return 0
    if a.action == "set":
        body = current_doc(ctx, "config")
        if not body:
            raise AdminError("no config published yet (run init first)")
        for item in a.items:
            name, value = split_assignment(item)
            if name.split(".")[0] in ("kind", "rev", "issued"):
                raise AdminError(f"{name} is set by the signing step and cannot be changed")
            set_dotted(body, name, parse_value(value))
        check_config_body(body)
        publish_signed(ctx, "config", "config", body)
        return 0
    # publish [FILE]
    if a.file:
        body = read_json_file(a.file)
        if not isinstance(body, dict):
            raise AdminError(f"{a.file} is not a JSON object")
    else:
        body = current_doc(ctx, "config")
        if not body:
            raise AdminError("no config published yet (run init first, or pass a FILE)")
    body = {k: v for k, v in body.items() if k not in ("kind", "rev", "issued")}
    check_config_body(body)
    publish_signed(ctx, "config", "config", body)
    return 0


def cmd_endpoints(ctx, a) -> int:
    body = current_doc(ctx, "config")
    if not body:
        raise AdminError("no config published yet (run init first)")
    eps = body.get("endpoints") if isinstance(body.get("endpoints"), dict) else {}
    if a.action == "cloud":
        eps["cloud"] = [https_url(u, "cloud URL") for u in a.urls]
        if a.key:
            keys = []
            for f in a.key:
                try:
                    pem = Path(f).read_text(encoding="ascii")
                except (OSError, UnicodeDecodeError):
                    raise AdminError(f"cannot read the gateway public key {f}") from None
                if "-----BEGIN PUBLIC KEY-----" not in pem or "PRIVATE" in pem:
                    raise AdminError(f"{f} is not a PEM public key")
                ctx._openssl("pkey", "-pubin", "-in", str(f), "-noout")
                keys.append(pem if pem.endswith("\n") else pem + "\n")
            eps["cloud_keys"] = keys
        eps.setdefault("cloud_keys", [])
    else:
        hosts = body.get("trusted_link_hosts") if isinstance(body.get("trusted_link_hosts"), list) else []
        for item in a.items:
            name, url = split_assignment(item)
            if name not in ENDPOINT_NAMES:
                raise AdminError(f"unknown endpoint {name!r}; names are {', '.join(ENDPOINT_NAMES)}")
            eps[name] = https_url(url, name)
            h = host_of(url)
            if h and h not in hosts:
                hosts.append(h)
        body["trusted_link_hosts"] = hosts
    body["endpoints"] = eps
    publish_signed(ctx, "config", "config", body)
    return 0


# --------------------------------------------------------------------------- #
# catalog / release / links
# --------------------------------------------------------------------------- #

def sha256_file(path) -> tuple:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def model_statement(model_id, version, size, sha) -> bytes:
    return f"spectranox-model-v1\n{model_id}\n{version}\n{size}\n{sha}\n".encode("ascii")


def cmd_catalog(ctx, a) -> int:
    body = current_doc(ctx, "catalog")
    models = body.get("models") if isinstance(body.get("models"), dict) else {}
    if a.action == "show":
        if not body:
            say("no catalog published yet")
            return 0
        say(f"catalog rev {body.get('rev')} issued {body.get('issued')}: {len(models)} model(s)")
        say(json.dumps(models, indent=2, ensure_ascii=False))
        return 0
    gateway_writes = {}
    if a.action == "remove":
        if a.id not in models:
            raise AdminError(f"the catalog has no model {a.id!r}")
        old = models.pop(a.id)
        for f in (old.get("files") or []) if isinstance(old, dict) else []:
            if isinstance(f, dict) and f.get("name"):
                gateway_writes[_model_artifact(a.id, old.get("version"), f["name"])] = None
    elif a.action == "add":
        models[a.id], gated_urls = build_model_entry(ctx, a)
        entry = models[a.id]
        aid = _model_artifact(a.id, entry["version"], entry["files"][0]["name"])
        # A gated model's addresses are not public: only the cloud gateway hands them out, to a
        # licensed device whose edition includes that size. An open model clears any older entry.
        gateway_writes[aid] = {"tier": entry["tier"], "urls": gated_urls} if entry["gated"] else None
    # The gateway gets a gated model's addresses BEFORE the catalog announces the model: if that
    # write is refused (no administrator credentials), nothing is published.
    for aid, value in gateway_writes.items():
        if value is not None:
            ctx.db.put(f"{GATEWAY_DOWNLOADS}/{aid}", value)
            say(f"download addresses for the gated model were given to the gateway only ({aid})")
    publish_signed(ctx, "catalog", "catalog", {"models": models})
    for aid, value in gateway_writes.items():
        if value is None and ctx.has_admin_access():
            ctx.db.put(f"{GATEWAY_DOWNLOADS}/{aid}", None)       # an entry that is no longer needed
    return 0


def _model_artifact(model_id, version, file_name) -> str:
    return hub().artifact_id("model", model_id, str(version or ""), file_name)


def build_model_entry(ctx, a) -> dict:
    if not MODEL_ID_RE.fullmatch(a.id):
        raise AdminError("model id must match ^[a-z0-9][a-z0-9_-]{1,62}$")
    version = str(a.version)
    if not version or len(version) > 64 or "\n" in version or not version.isascii():
        raise AdminError("version must be 1 to 64 ASCII characters on one line")
    tier = check_tier(a.tier)
    gguf = Path(a.gguf)
    if not gguf.is_file():
        raise AdminError(f"no such file: {gguf}")
    say(f"hashing {gguf} ...")
    sha, size = sha256_file(gguf)
    sig = ctx.sign(model_statement(a.id, version, size, sha))
    row = next((r for r in tier_table() if r["id"] == tier), {})
    size_mb = math.ceil(size / (1024 * 1024))
    params = {}
    for item in a.param or []:
        k, v = split_assignment(item)
        params[k] = parse_value(v)
    system = None
    if a.system_file:
        try:
            system = Path(a.system_file).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            raise AdminError(f"cannot read the system prompt file {a.system_file}") from None
    entry = {
        "tier": tier,
        "title": a.title or f"Spectranox Security AI {row.get('label') or tier.upper()}",
        "version": version,
        "ollama_name": a.ollama_name,
        "alias_latest": bool(a.alias_latest),
        "edition_min": check_edition(a.edition_min or "student"),
        "gated": bool(a.gated),
        "released": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "requirements": {"vram_mb": a.vram_mb if a.vram_mb is not None else int(row.get("vram_mb") or 0),
                         "ram_mb": a.ram_mb if a.ram_mb is not None else int(row.get("ram_mb") or 0),
                         "disk_mb": 2 * size_mb + 256},
        "context": a.context if a.context else 6144,
        "parameters": params,
        "system": system,
        "template": None,
        "files": [{"name": gguf.name, "role": "weights", "size": size, "sha256": sha,
                   "sig": base64.b64encode(sig).decode("ascii"),
                   "urls": []}],
    }
    if entry["context"] < 256:
        raise AdminError("--context must be at least 256")
    gated_urls = []
    if a.gated:
        # The gateway serves only https addresses, so a gated model's addresses must be https.
        gated_urls = [https_url(u, "gated model URL") for u in (a.url or [])]
        if not gated_urls:
            raise AdminError("a gated model needs at least one --url: the gateway hands these addresses "
                             "to licensed devices")
    else:
        entry["files"][0]["urls"] = [download_url(u, "model URL") for u in (a.url or [])]
    say(f"model {a.id} {version}: {size} bytes, sha256 {sha}; statement signed")
    if not a.gated:
        say(f"download links for it go under: {hub().artifact_id('model', a.id, version, gguf.name)}")
    return entry, gated_urls


def cmd_release(ctx, a) -> int:
    if not CHANNEL_RE.fullmatch(a.channel or ""):
        raise AdminError("channel must match ^[a-z0-9][a-z0-9-]{0,30}$")
    d = Path(a.dir)
    latest = read_json_file(d / "latest.json")
    if not isinstance(latest, dict) or not latest.get("bundle") or not latest.get("version"):
        raise AdminError(f"{d / 'latest.json'} is missing or not what build-update-bundle.sh writes")
    version, bundle_name = str(latest["version"]), str(latest["bundle"])
    if "/" in bundle_name or "\\" in bundle_name or bundle_name.startswith("."):
        raise AdminError("latest.json names a bundle outside its folder")
    bundle = d / bundle_name
    sig_path = d / str(latest.get("sig") or bundle_name + ".sig")
    if not bundle.is_file() or not sig_path.is_file():
        raise AdminError(f"the bundle or its signature is missing in {d}")
    say(f"hashing {bundle} ...")
    sha, size = sha256_file(bundle)
    if sha != str(latest.get("sha256", "")).lower():
        raise AdminError("the bundle's sha256 does not match latest.json; nothing published")
    sig = sig_path.read_bytes()
    if len(sig) != 64 or not ctx.verify(sha.encode("ascii"), sig):
        raise AdminError(f"the bundle signature does not verify with the key in {ctx.keydir}; nothing published")
    if a.notes_file:
        try:
            notes = Path(a.notes_file).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            raise AdminError(f"cannot read {a.notes_file}") from None
    else:
        notes = (a.notes or "").strip()
    if len(notes) > NOTES_LIMIT:
        raise AdminError(f"release notes are {len(notes)} characters; the limit is {NOTES_LIMIT}")
    rollout = a.rollout if a.rollout is not None else 100
    if not 0 <= rollout <= 100:
        raise AdminError("--rollout must be 0 to 100")
    urls = [download_url(u, "release URL") for u in (a.url or [])]
    if not urls:
        base = str((read_json_file(GUARD_JSON, {}) or {}).get("update_url") or "").rstrip("/")
        urls = [https_url(f"{base}/{a.channel}/{bundle_name}", "default release URL")]
    fields = {"version": version, "bundle": bundle_name, "size": size, "sha256": sha,
              "sig": base64.b64encode(sig).decode("ascii"), "urls": urls, "notes": notes,
              "mandatory": bool(a.mandatory), "rollout": {"percent": rollout}, "published": now_iso()}
    say(f"bundle {bundle_name}: {size} bytes, signature verified")
    publish_signed(ctx, f"release:{a.channel}", f"releases/{a.channel}", fields)
    return 0


def cmd_links(ctx, a) -> int:
    if a.action == "show":
        links = ctx.db.get(f"{PUBLIC}/links") or {}
        if not links:
            say("no download links published")
        for k in sorted(links if isinstance(links, dict) else {}):
            say(k)
            for u in as_list(links[k]):
                say(f"  {u}")
        return 0
    if not ARTIFACT_RE.fullmatch(a.artifact or ""):
        raise AdminError("artifact id may contain only letters, digits, '_' and '-' "
                         "(write '.' in versions and file names as '_')")
    if a.action == "set":
        urls = [https_url(u, "link") for u in a.urls]
        ctx.db.patch(PUBLIC, {f"links/{a.artifact}": urls, "rev/links": INC(1)})
    else:
        ctx.db.patch(PUBLIC, {f"links/{a.artifact}": None, "rev/links": INC(1)})
    return 0


# --------------------------------------------------------------------------- #
# notices
# --------------------------------------------------------------------------- #

def notice_base(ctx, a) -> tuple:
    """(database path of the notices node, True when it is the public one)."""
    if getattr(a, "license", None):
        return f"{LICENSES}/{resolve_key(a.license, ctx.ledger())}/notices", False
    return f"{PUBLIC}/notices", True


def cmd_notice(ctx, a) -> int:
    base, public = notice_base(ctx, a)
    if a.action == "list":
        items = ctx.db.get(base) or {}
        if not items:
            say("no notices")
        for nid in sorted(items if isinstance(items, dict) else {}):
            n = items[nid] if isinstance(items[nid], dict) else {}
            say(f"{nid}  {n.get('severity', 'info'):<8} created {n.get('created') or '-'} "
                f"expires {n.get('expires') or '-'}  {n.get('title', '')}")
        return 0
    if a.action == "remove":
        if not NOTICE_ID_RE.fullmatch(a.id or ""):
            raise AdminError("notice id may contain only letters, digits, '_' and '-'")
        if public:
            ctx.db.patch(PUBLIC, {f"notices/{a.id}": None, "rev/notices": INC(1)})
        else:
            ctx.db.delete(f"{base}/{a.id}")
        return 0
    title, body = (a.title or "").strip(), (a.body or "").strip()
    if not title or not body:
        raise AdminError("a notice needs --title and --body")
    if len(title) > TITLE_LIMIT:
        raise AdminError(f"title is {len(title)} characters; the limit is {TITLE_LIMIT}")
    if len(body) > BODY_LIMIT:
        raise AdminError(f"body is {len(body)} characters; the limit is {BODY_LIMIT}")
    if a.severity not in SEVERITIES:
        raise AdminError(f"severity must be one of {', '.join(SEVERITIES)}")
    nid = a.id or ("n-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2))
    if not NOTICE_ID_RE.fullmatch(nid):
        raise AdminError("notice id may contain only letters, digits, '_' and '-' (at most 64)")
    if a.expires and a.days is not None:
        raise AdminError("give --expires or --days, not both")
    expires = None
    if a.expires:
        expires = check_time(a.expires, "--expires")
    elif a.days is not None:
        if a.days < 1:
            raise AdminError("--days must be at least 1")
        expires = (datetime.now(timezone.utc) + timedelta(days=a.days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    notice = {"title": title, "body": body, "severity": a.severity, "created": now_iso(), "expires": expires,
              "popup": not a.no_popup}
    if a.edition:
        notice["audience"] = {"editions": sorted({check_edition(e) for e in a.edition})}
    if a.url:
        notice["url"] = https_url(a.url, "--url")
        if a.url_label:
            notice["url_label"] = a.url_label.strip()
    if public:
        ctx.db.patch(PUBLIC, {f"notices/{nid}": notice, "rev/notices": INC(1)})
    else:
        ctx.db.put(f"{base}/{nid}", notice)
    say(f"notice {nid} posted")
    return 0


# --------------------------------------------------------------------------- #
# scope policy
# --------------------------------------------------------------------------- #

def canonical_rule(text: str) -> str:
    rule = policy_module().parse_rule(text)
    if rule is None:
        raise AdminError(f"{text!r} is not a valid rule (domain, *.domain, =host, IP, CIDR or range); "
                         "nothing written")
    return rule.text


def cmd_policy(ctx, a) -> int:
    if a.scope == "global":
        path, public = f"{PUBLIC}/policy", True
    else:
        path, public = f"{LICENSES}/{resolve_key(a.key, ctx.ledger())}/policy", False
    current = ctx.db.get(path)
    pol = copy.deepcopy(current) if isinstance(current, dict) else {}
    if a.action == "show":
        say(json.dumps(pol, indent=2, ensure_ascii=False) if pol else "no policy (open)")
        return 0
    if a.action == "clear":
        if public:
            ctx.db.patch(PUBLIC, {"policy": None, "rev/policy": INC(1)})
        else:
            ctx.db.delete(path)
        return 0
    if a.action == "mode":
        if a.mode not in POLICY_MODES:
            raise AdminError(f"mode must be one of {', '.join(POLICY_MODES)}")
        pol["mode"] = a.mode
    elif a.action in ("allow", "block"):
        rules = [canonical_rule(r) for r in a.rules]          # all checked before anything changes
        have = [str(x) for x in as_list(pol.get(a.action)) if isinstance(x, str)]
        if a.op == "add":
            for r in rules:
                if r not in have:
                    have.append(r)
        else:
            missing = [r for r in rules if r not in have]
            if missing:
                say(f"not in the {a.action} list: {', '.join(missing)}")
            have = [r for r in have if r not in rules]
        pol[a.action] = have
    elif a.action == "set":
        for item in a.items:
            name, value = split_assignment(item)
            if name in ("allow_private", "report_violations"):
                pol[name] = as_bool(value, name)
            elif name == "enforcement":
                if value not in ENFORCEMENTS:
                    raise AdminError(f"enforcement must be one of {', '.join(ENFORCEMENTS)}")
                pol[name] = value
            elif name == "mode":
                if value not in POLICY_MODES:
                    raise AdminError(f"mode must be one of {', '.join(POLICY_MODES)}")
                pol[name] = value
            elif name == "note":
                if len(value) > NOTE_LIMIT:
                    raise AdminError(f"note is longer than {NOTE_LIMIT} characters")
                pol[name] = value
            else:
                raise AdminError(f"unknown policy setting {name!r} (allow_private, report_violations, "
                                 "enforcement, mode, note)")
    rev = pol.get("rev") if isinstance(pol.get("rev"), int) and not isinstance(pol.get("rev"), bool) else 0
    pol["rev"] = rev + 1
    if public:
        ctx.db.patch(PUBLIC, {"policy": pol, "rev/policy": INC(1)})
    else:
        ctx.db.put(path, pol)
    return 0


# --------------------------------------------------------------------------- #
# licenses
# --------------------------------------------------------------------------- #

def lic_path(h: str, *rest) -> str:
    return "/".join([LICENSES, h, *rest])


def ledger_note(ledger: dict, h: str) -> None:
    if h not in ledger:
        say(f"note: {h} is not in the ledger; only the database was changed")


def cmd_license_new(ctx, a) -> int:
    edition = check_edition(a.edition)
    if a.expires:
        check_date(a.expires, "--expires")
    credits = a.credits or 0
    if credits < 0:
        raise AdminError("--credits cannot be negative")
    max_devices = a.max_devices if a.max_devices is not None else edition_default_devices(edition)
    if max_devices < 1:
        raise AdminError("--max-devices must be at least 1")
    ledger = ctx.ledger()
    created = []
    for _ in range(max(1, a.count)):
        key = new_key()
        while key_hash(key) in ledger:
            key = new_key()
        stamp = now_iso()
        rec = {"key": key, "created": stamp, "label": a.label or "", "expires": a.expires or None,
               "revoked": False, "edition": edition, "max_devices": max_devices,
               "credits": {"balance": credits, "granted": credits, "used": 0, "updated": stamp}}
        ledger[key_hash(key)] = rec
        created.append(key)
    say(f"{'LICENSE KEY':<31} HASH (node under spectranox/licenses)")
    for key in created:
        say(f"{key:<31} {key_hash(key)}")
    ctx.save_ledger(ledger)
    for key in created:
        ctx.db.put(lic_path(key_hash(key)), published_record(ledger[key_hash(key)]))
    return 0


def cmd_license_list(ctx, a) -> int:
    ledger = ctx.ledger()
    if not ledger:
        say("no keys issued yet")
        return 0
    say(f"{'LICENSE KEY':<31} {'HASH':<33} {'EDITION':<11} {'STATE':<10} {'CREDITS':>8} {'EXPIRES':<11} LABEL")
    for h, rec in sorted(ledger.items(), key=lambda kv: kv[1].get("created") or ""):
        state = "revoked" if rec.get("revoked") else (rec.get("status") or "active")
        bal = (rec.get("credits") or {}).get("balance", 0) if isinstance(rec.get("credits"), dict) else 0
        say(f"{rec.get('key', '?'):<31} {h:<33} {rec.get('edition') or 'student':<11} {state:<10} "
            f"{bal:>8} {rec.get('expires') or '-':<11} {rec.get('label') or ''}")
    return 0


def cmd_license_show(ctx, a) -> int:
    ledger = ctx.ledger()
    h = resolve_key(a.key, ledger)
    say(f"license {h}")
    rec = ledger.get(h)
    if rec:
        view = {k: v for k, v in rec.items() if k != "key"}
        say("ledger: " + json.dumps(view, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        say("ledger: not in the ledger")
    live = ctx.db.get(lic_path(h))
    say("database: " + (show_value(live, limit=20000) if live is not None else "no record"))
    acts = _activations(ctx, h)
    if acts:
        say(f"activations ({len(acts)}):")
        for when, m in acts:
            say(term_safe(f"  {m}  {when or '-'}"))
    return 0


LICENSE_SETTABLE = ("edition", "max_tier", "max_devices", "expires")


def cmd_license_set(ctx, a) -> int:
    ledger = ctx.ledger()
    h = resolve_key(a.key, ledger)
    update = {}
    for item in a.items:
        name, value = split_assignment(item)
        clear = value.strip().lower() in ("", "none", "null")
        if name == "edition":
            update[name] = check_edition(value)
        elif name == "max_tier":
            update[name] = None if clear else check_tier(value)
        elif name == "max_devices":
            update[name] = as_int(value, name, 1)
        elif name == "expires":
            update[name] = None if clear else check_date(value, "expires")
        else:
            raise AdminError(f"license set accepts {', '.join(LICENSE_SETTABLE)}; got {name!r}")
    # Changing the edition re-syncs its features, so an upgrade (e.g. student -> security) grants the
    # new edition's paid features at once, and a downgrade drops them. A per-licence switch set with
    # "license feature" always wins, and those live in the ledger, not here, so they are left alone.
    if "edition" in update:
        new_ed = update["edition"]
        old_ed = (ledger.get(h) or {}).get("edition") or ctx.db.get(lic_path(h, "edition")) or "student"
        overrides = (ledger.get(h, {}) or {}).get("features") or {}
        new_feats = EDITION_FEATURES.get(new_ed) or {}
        old_feats = EDITION_FEATURES.get(old_ed) or {}
        for name in set(new_feats) | set(old_feats):
            if name in overrides:
                continue
            path = "features/" + str(name).replace(".", "/")
            update[path] = new_feats[name] if name in new_feats else None
    ctx.db.patch(lic_path(h), update)
    if h in ledger:
        for k, v in update.items():
            if k.startswith("features/"):
                continue  # edition-default features are derived at publish time, never stored in the ledger
            ledger[h][k] = v
        ctx.save_ledger(ledger)
    else:
        ledger_note(ledger, h)
    return 0


def cmd_license_state(ctx, a) -> int:
    ledger = ctx.ledger()
    h = resolve_key(a.key, ledger)
    stamp, reason = now_iso(), (a.reason or "").strip()
    if a.cmd == "revoke":
        update = {"revoked": True, "revoked_at": stamp, "revoked_reason": reason or None}
        ledger_update = {"revoked": True, "revoked_at": stamp, "reason": reason}
    elif a.cmd == "unrevoke":
        update = {"revoked": None, "revoked_at": None, "revoked_reason": None}
        ledger_update = {"revoked": False, "revoked_at": None, "reason": ""}
    elif a.cmd == "suspend":
        update = {"status": "suspended", "status_reason": reason or None}
        ledger_update = {"status": "suspended", "status_reason": reason}
    else:
        update = {"status": None, "status_reason": None}
        ledger_update = {"status": None, "status_reason": None}
    ctx.db.patch(lic_path(h), update)
    if h in ledger:
        ledger[h].update(ledger_update)
        for k in ("status", "status_reason"):
            if ledger[h].get(k) is None:
                ledger[h].pop(k, None)
        ctx.save_ledger(ledger)
    else:
        ledger_note(ledger, h)
    say(f"{a.cmd}: {h}")
    return 0


def cmd_license_cancel(ctx, a) -> int:
    ledger = ctx.ledger()
    h = resolve_key(a.key, ledger)
    end = check_date(a.period_end, "--period-end")
    ctx.db.patch(lic_path(h), {"plan/status": "cancelled", "plan/period_end": end})
    if h in ledger:
        plan = ledger[h].get("plan") if isinstance(ledger[h].get("plan"), dict) else {}
        plan.update(status="cancelled", period_end=end)
        ledger[h]["plan"] = plan
        ctx.save_ledger(ledger)
    else:
        ledger_note(ledger, h)
    return 0


def cmd_license_credits(ctx, a) -> int:
    ledger = ctx.ledger()
    h = resolve_key(a.key, ledger)
    n = as_int(a.amount, "N", 0)
    stamp = now_iso()
    if a.op == "add":
        update = {"credits/balance": INC(n), "credits/granted": INC(n), "credits/updated": stamp}
    elif a.op == "remove":
        bal = ctx.db.get(lic_path(h, "credits", "balance"))
        bal = bal if isinstance(bal, (int, float)) and not isinstance(bal, bool) else 0
        if n > bal:
            raise AdminError(f"the balance is {bal}; cannot remove {n} (use 'set 0' to empty it)")
        update = {"credits/balance": INC(-n), "credits/granted": INC(-n), "credits/updated": stamp}
    else:
        update = {"credits/balance": n, "credits/updated": stamp}
    ctx.db.patch(lic_path(h), update)
    if ctx.dry_run:
        return 0
    live = ctx.db.get(lic_path(h, "credits"))
    if isinstance(live, dict):
        say(f"credits now: balance {live.get('balance')}, granted {live.get('granted')}, used {live.get('used')}")
        if h in ledger:
            ledger[h]["credits"] = {k: live.get(k) for k in ("balance", "granted", "used", "updated")}
            ctx.save_ledger(ledger)
    if h not in ledger:
        ledger_note(ledger, h)
    return 0


def cmd_license_feature(ctx, a) -> int:
    ledger = ctx.ledger()
    h = resolve_key(a.key, ledger)
    update = {}
    for item in a.items:
        name, value = split_assignment(item)
        # A feature is named with dots (ai.cloud). The database cannot store a dot in a key, so
        # each dot becomes one level: features/ai/cloud. The device joins the levels again.
        if not re.fullmatch(r"[a-z0-9_]+(\.[a-z0-9_]+){0,3}", name):
            raise AdminError(f"feature name {name!r} is not valid: use lower-case words joined by dots, "
                             "for example ai.cloud or models.download; nothing written")
        v = parse_value(value)
        update["features/" + name.replace(".", "/")] = v
    ctx.db.patch(lic_path(h), update)
    if h in ledger:
        feats = ledger[h].get("features") if isinstance(ledger[h].get("features"), dict) else {}
        for k, v in update.items():
            name = k.split("/", 1)[1].replace("/", ".")
            if v is None:
                feats.pop(name, None)
            else:
                feats[name] = v
        ledger[h]["features"] = feats
        ctx.save_ledger(ledger)
    return 0


def cmd_license_os_admin(ctx, a) -> int:
    """Make the users of one licence administrators of the OS, or take that away."""
    ledger = ctx.ledger()
    h = resolve_key(a.key, ledger)
    live = ctx.db.get(lic_path(h))
    if not isinstance(live, dict) or live.get("issued") is not True:
        # A role alone would make a record that looks like a licence where there is none.
        raise AdminError(f"there is no licence {h} in the database; nothing written")
    if a.op == "on":
        role = license_role(live) or "admin"            # a super administrator stays one
    else:
        role = None
    if live.get("role") == role and live.get("role_by") == ROLE_BY_HAND:
        say(f"os-admin: {h} is already {a.op}; the database was not changed")
    else:
        ctx.db.patch(lic_path(h), {"role": role, "role_by": ROLE_BY_HAND})
        say(f"os-admin {a.op}: {h}")
    if h not in ledger:
        ledger_note(ledger, h)
    elif set_ledger_role(ledger[h], role, True):
        ctx.save_ledger(ledger)
    return 0


def _activations(ctx, h) -> list:
    """(activated, machine) of a license's activations, oldest first.

    Ordered by "seen", the database's own clock at activation (a number the
    device cannot choose), then by the device's "activated" text. A row without
    "seen" can only have been written before the rules required it, so it is
    older than every row that has one and comes FIRST (among themselves such
    rows are ordered by "activated"). The machines blocked for being over the
    limit are the newest, never the first ones."""
    acts = ctx.db.get(f"{ACTIVATIONS}/{h}")
    rows = []
    for m, v in (acts.items() if isinstance(acts, dict) else []):
        v = v if isinstance(v, dict) else {}
        when = v.get("activated")
        seen = v.get("seen")
        has_seen = isinstance(seen, (int, float)) and not isinstance(seen, bool)
        rows.append(((1, seen) if has_seen else (0, 0), str(when or ""), str(m)))
    rows.sort()
    return [(when, m) for _, when, m in rows]


def cmd_license_devices(ctx, a) -> int:
    ledger = ctx.ledger()
    h = resolve_key(a.key, ledger)
    if a.op == "list":
        devices = ctx.db.get(lic_path(h, "devices"))
        devices = devices if isinstance(devices, dict) else {}
        rows = _activations(ctx, h)
        seen = {m for _, m in rows}
        rows += [("", m) for m in sorted(devices) if m not in seen]
        if not rows:
            say("no devices")
        for when, m in rows:
            d = devices.get(m) if isinstance(devices.get(m), dict) else {}
            state = "blocked" if d.get("blocked") else "allowed"
            say(term_safe(f"{m}  {state:<8} activated {when or '-'}  {d.get('label') or ''}"))
        return 0
    if not a.machine or not MACHINE_RE.fullmatch(a.machine):
        raise AdminError("give the MACHINE id (letters, digits, '_' and '-')")
    blocked = a.op == "block"
    ctx.db.patch(lic_path(h, "devices", a.machine), {"blocked": blocked})
    if h in ledger:
        devs = ledger[h].get("devices") if isinstance(ledger[h].get("devices"), dict) else {}
        devs.setdefault(a.machine, {})["blocked"] = blocked
        ledger[h]["devices"] = devs
        ctx.save_ledger(ledger)
    return 0


def cmd_license_enforce(ctx, a) -> int:
    ledger = ctx.ledger()
    hashes = [resolve_key(a.key, ledger)] if a.key else sorted(ledger)
    total = 0
    for h in hashes:
        rec = ctx.db.get(lic_path(h))
        if not isinstance(rec, dict):
            continue
        md = rec.get("max_devices")
        if not isinstance(md, int) or isinstance(md, bool) or md < 1:
            md = edition_default_devices(rec.get("edition") or "student")
        devices = rec.get("devices") if isinstance(rec.get("devices"), dict) else {}
        rows = _activations(ctx, h)
        allowed = [m for _, m in rows if not (isinstance(devices.get(m), dict) and devices[m].get("blocked"))]
        extra = allowed[md:]
        if not extra:
            say(f"{h}: {len(allowed)} active device(s), limit {md}: nothing to do")
            continue
        ctx.db.patch(lic_path(h), {f"devices/{m}/blocked": True for m in extra})
        say(term_safe(f"{h}: blocked {len(extra)} device(s) beyond the limit of {md}: {', '.join(extra)}"))
        total += len(extra)
        if h in ledger:
            devs = ledger[h].get("devices") if isinstance(ledger[h].get("devices"), dict) else {}
            for m in extra:
                devs.setdefault(m, {})["blocked"] = True
            ledger[h]["devices"] = devs
    if total and any(h in ledger for h in hashes):
        ctx.save_ledger(ledger)
    return 0


def cmd_license_publish(ctx, a) -> int:
    ledger = ctx.ledger()
    if not ledger:
        say("the ledger is empty: nothing to publish")
        return 0
    roles_changed = False
    for h, rec in sorted(ledger.items()):
        if not isinstance(rec, dict) or not HASH_RE.fullmatch(h):
            continue
        live = ctx.db.get(lic_path(h))
        live = live if isinstance(live, dict) else {}
        # The OS administrator role is kept as the database has it, with --force too.
        roles_changed = keep_role(rec, live) or roles_changed
        full = published_record(rec)
        if a.force:
            ctx.db.put(lic_path(h), full)
            continue
        update = {}
        for name in ("issued", "created", "expires", "revoked", "revoked_at", "revoked_reason", "edition",
                     "max_devices", "status", "status_reason", "max_tier"):
            update[name] = full.get(name)
        if live.get("issued") is not True:
            update["role"] = full.get("role")          # a live record keeps its own, untouched
            update["role_by"] = full.get("role_by")
        if "cloud" in full:
            update["cloud/auth"] = full["cloud"]["auth"]
        for k, v in (full.get("plan") or {}).items():
            update[f"plan/{k}"] = v
        # One path per feature, each dot a level (features/ai/cloud): a dotted name is not a
        # key the database accepts, and a whole "features/ai" would wipe its other switches.
        # The edition's own features come first, then the licence's own switches override them,
        # so re-publishing keeps the edition gate (e.g. remote on paid editions) in step.
        feats = dict(EDITION_FEATURES.get(full.get("edition") or "student") or {})
        if isinstance(rec.get("features"), dict):
            feats.update(rec["features"])
        for name, v in feats.items():
            if re.fullmatch(r"[a-z0-9_]+(\.[a-z0-9_]+){0,3}", str(name)):
                update["features/" + str(name).replace(".", "/")] = v
        if not isinstance(live.get("credits"), dict):
            update["credits"] = full["credits"]
        ctx.db.patch(lic_path(h), update)
    if roles_changed:
        ctx.save_ledger(ledger)
    say(f"published {len(ledger)} license record(s)" + ("" if a.force else
        " (live credits and devices kept; --force replaces them with the ledger's view)"))
    if ctx.db.exporting:
        say("WARNING: importing licenses-to-import.json in the console REPLACES the whole licenses node, "
            "including live credit balances, OS administrators and device blocks changed since the "
            "mirror was last updated.")
    return 0


# --------------------------------------------------------------------------- #
# events / presence / rules / doctor
# --------------------------------------------------------------------------- #

def _tail(ctx, kind, limit) -> list:
    if kind:
        if not db_key_ok(kind):
            raise AdminError("event kind may not contain . $ # [ ] /")
        kinds = [kind]
    else:
        top = ctx.db.get(EVENTS, query=None if ctx.db.exporting else {"shallow": "true"})
        kinds = sorted(top) if isinstance(top, dict) else []
    rows = []
    for k in kinds:
        q = {"orderBy": '"$key"', "limitToLast": str(limit)}
        data = ctx.db.get(f"{EVENTS}/{k}", query=None if ctx.db.exporting else q)
        for eid, ev in (data.items() if isinstance(data, dict) else []):
            if isinstance(ev, dict):
                rows.append((str(ev.get("ts") or ""), eid, k, ev))
    rows.sort()
    return rows[-limit:]


def event_detail(ev) -> object:
    """An event's detail as an object.

    Devices send it as one string, the JSON text of the detail (the rules bound
    its length); older events carry the object itself. A string that is not JSON
    is shown as {"raw": <the text>}."""
    detail = ev.get("detail") if isinstance(ev, dict) else None
    if isinstance(detail, str):
        try:
            return json.loads(detail)
        except (ValueError, RecursionError):   # not JSON, or nested too deep to read
            return {"raw": detail}
    return detail


def print_events(rows) -> None:
    if not rows:
        say("no events")
    for ts, eid, kind, ev in rows:
        try:
            detail = json.dumps(event_detail(ev), ensure_ascii=False, sort_keys=True, default=str)
        except (ValueError, TypeError, RecursionError):
            detail = str(ev.get("detail"))
        if len(detail) > 300:
            detail = detail[:300] + "..."
        say(term_safe(f"{ts or '-'}  {kind:<20} {str(ev.get('machine') or '-')[:16]:<16} "
                      f"{str(ev.get('version') or '-'):<8} {eid}  {detail}"))


def cmd_events(ctx, a) -> int:
    if a.limit < 1:
        raise AdminError("--limit must be at least 1")
    print_events(_tail(ctx, a.kind, a.limit))
    return 0


def cmd_feedback(ctx, a) -> int:
    print_events(_tail(ctx, "feedback", a.limit))
    return 0


def cmd_errors(ctx, a) -> int:
    print_events(_tail(ctx, "client_error", a.limit))
    return 0


def cmd_presence(ctx, a) -> int:
    data = ctx.db.get(PRESENCE)
    rows = []
    for h, machines in (data.items() if isinstance(data, dict) else []):
        for m, p in (machines.items() if isinstance(machines, dict) else []):
            if isinstance(p, dict):
                rows.append((str(p.get("ts") or ""), h, m, p))
    if not rows:
        say("no devices have reported presence")
    for ts, h, m, p in sorted(rows, reverse=True):
        say(term_safe(f"{ts or '-'}  {h}  {str(m)[:16]:<16} {str(p.get('version') or '-'):<8} "
                      f"{str(p.get('edition') or '-'):<10} {str(p.get('mode') or '-'):<8} "
                      f"{str(p.get('tier') or '-'):<5} {'live' if p.get('live') is True else 'idle'}"))
    return 0


def cmd_rules(ctx, a) -> int:
    try:
        sys.stdout.write(RULES_FILE.read_text(encoding="utf-8"))
    except OSError:
        raise AdminError(f"the rules file is missing: {RULES_FILE}") from None
    sys.stdout.flush()
    return 0


def cmd_doctor(ctx, a) -> int:
    db = ctx.db
    if db.exporting:
        raise AdminError("doctor checks the live database; it cannot run with --export")
    base = db.url
    probe_hash = next(iter(sorted(ctx.ledger())), None) or secrets.token_hex(16)
    results = []

    def check(name, ok, sentence):
        results.append(ok)
        say(f"{'PASS' if ok else 'FAIL'}  {name}: {sentence}")

    try:
        s, _ = http_request("GET", base + "/.json?shallow=true")
        check("root closed", s in (401, 403),
              "reading the whole database without credentials is denied." if s in (401, 403)
              else f"anyone can read the whole database (HTTP {s}); publish the rules ('rules print').")
    except AdminError as exc:
        check("root closed", False, f"the database did not answer: {exc}")
    try:
        s, _ = http_request("GET", base + f"/{PUBLIC}/rev.json")
        check("public readable", s == 200,
              "devices can read spectranox/public." if s == 200
              else f"devices cannot read spectranox/public (HTTP {s}); they will never see updates.")
    except AdminError as exc:
        check("public readable", False, f"the database did not answer: {exc}")
    try:
        s, _ = http_request("GET", base + f"/{LICENSES}/{probe_hash}.json")
        check("license lookup", s == 200,
              "a device can read its own license record by hash." if s == 200
              else f"a license record cannot be read by hash (HTTP {s}); activation would fail.")
    except AdminError as exc:
        check("license lookup", False, f"the database did not answer: {exc}")
    probe_path = f"{PUBLIC}/doctor_probe"
    if ctx.dry_run:
        say("SKIP  public write-protected: a dry run does not try the unauthenticated write.")
        say("SKIP  nothing else writable: a dry run does not try the unauthenticated writes.")
        return 0 if all(results) else 1
    try:
        s, _ = http_request("PUT", base + f"/{probe_path}.json", body={"probe": now_iso()})
        denied = s in (401, 403)
        check("public write-protected", denied,
              "writing to spectranox/public without credentials is denied." if denied
              else f"anyone can write to spectranox/public (HTTP {s}); publish the rules ('rules print').")
        if not denied and s == 200:
            try:
                db.delete(probe_path)
            except AdminError:
                say(f"  could not remove the probe at /{probe_path}; delete it in the console")
    except AdminError as exc:
        check("public write-protected", False, f"the database did not answer: {exc}")
    try:
        written = []
        probes = write_probes()
        for path, body in probes:
            s, _ = http_request("PUT", base + f"/{path}.json", body=body)
            if s in (401, 403):
                continue
            written.append(f"/{path} (HTTP {s})")
            if s == 200:
                try:
                    db.delete(path)
                except AdminError:
                    say(f"  could not remove the probe at /{path}; delete it in the console")
        check("nothing else writable", not written,
              f"the {len(probes)} writes without credentials that the rules must refuse were refused."
              if not written
              else "anyone can write " + ", ".join(written) + "; publish the rules ('rules print').")
    except AdminError as exc:
        check("nothing else writable", False, f"the database did not answer: {exc}")
    return 0 if all(results) else 1


def write_probes() -> list:
    """(path, body) of writes the rules must refuse without credentials.

    Devices may write only four kinds of bounded records (events, activation
    rows, machine bindings, presence). Each probe is either somewhere else, or
    one of those four that breaks a rule: an unknown field, a detail that is too
    long, or a license that does not exist. Every name is random, so a probe can
    never touch a real license or machine."""
    fake_hash = secrets.token_hex(16)
    machine = secrets.token_hex(12)
    ts = now_iso()
    stamp = re.sub(r"[^0-9A-Za-z]", "", ts)
    event = {"kind": "doctor_probe", "machine": machine, "ts": ts, "detail": "{}"}
    return [
        ("doctor_probe", {"probe": ts}),
        (f"{ROOT}/doctor_probe", {"probe": ts}),
        (f"{LICENSES}/{fake_hash}", {"issued": True, "probe": ts}),
        (f"{ROOT}/usage/doctor_probe", {"probe": ts}),
        (f"{ROOT}/gateway/doctor_probe", {"probe": ts}),
        (f"{EVENTS}/doctor_probe/{machine}-{stamp}-{secrets.token_hex(3)}", dict(event, probe=True)),
        (f"{EVENTS}/doctor_probe/{machine}-{stamp}-{secrets.token_hex(3)}", dict(event, detail="x" * 12001)),
        (f"{ACTIVATIONS}/{fake_hash}/{machine}", {"machine": machine, "activated": ts,
                                                  "seen": {".sv": "timestamp"}}),
        (f"{ROOT}/machines/{machine}", {"key_hash": fake_hash, "activated": ts}),
        (f"{PRESENCE}/{fake_hash}/{machine}", {"ts": ts, "version": "doctor"}),
    ]


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #

def _global_options(parser, suppress: bool) -> None:
    d = (lambda v: argparse.SUPPRESS) if suppress else (lambda v: v)
    parser.add_argument("--db", default=d(None), metavar="URL",
                        help="database base URL (default: firebase_db_url in guard.json beside this file)")
    parser.add_argument("--auth", default=d(None), metavar="FILE",
                        help="service-account JSON key: full access, the database rules do not apply")
    parser.add_argument("--db-secret-file", default=d(None), metavar="FILE",
                        help="file holding a legacy database secret (sent as ?auth=)")
    parser.add_argument("--export", default=d(None), metavar="DIR",
                        help="no network at all: write <node>-to-import.json files here for the console's Import JSON")
    parser.add_argument("--keydir", default=d("/build/keys"), metavar="DIR",
                        help="folder with guard-private.pem, the key that signs everything (default /build/keys)")
    parser.add_argument("--ledger", default=d(None), metavar="FILE",
                        help="the license ledger (default <keydir>/licenses.json)")
    parser.add_argument("--dry-run", action="store_true", default=d(False),
                        help="print what would be written and write nothing")


_COMMANDS_HELP = __doc__.split("Commands:", 1)[1] if __doc__ and "Commands:" in __doc__ else ""


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    _global_options(common, suppress=True)
    raw = argparse.RawDescriptionHelpFormatter
    p = argparse.ArgumentParser(
        prog="spectranox-admin.py", formatter_class=raw,
        description="Spectranox vendor console: sign and publish what the OS reads from the database, "
                    "and manage licenses.",
        epilog="Every command:" + _COMMANDS_HELP if _COMMANDS_HELP else None)
    _global_options(p, suppress=False)
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")

    def leaf(parent, name, func, **kw):
        if "help" in kw and "description" not in kw:
            kw["description"] = kw["help"][:1].upper() + kw["help"][1:] + "."
        sp = parent.add_parser(name, parents=[common], **kw)
        sp.set_defaults(func=func)
        return sp

    def group(name, text, dest="action"):
        return sub.add_parser(name, help=text, description=text[:1].upper() + text[1:] + ".") \
            .add_subparsers(dest=dest, required=True, metavar="ACTION")

    key_help = "the license key, or its 32-character hash"

    x = leaf(sub, "init", cmd_init, help="publish the first config, an empty catalog and the rev map")
    x.add_argument("--force", action="store_true", help="replace an existing config with the defaults")

    cfg = group("config", "the signed config that every device reads (settings, endpoints, editions, switches)")
    leaf(cfg, "show", cmd_config, help="print the config that is live now")
    x = leaf(cfg, "set", cmd_config, help="change values, sign and publish; for example kill.cloud=true")
    x.add_argument("items", nargs="+", metavar="KEY=JSON",
                   help="a dotted name and a JSON value (plain text is taken as a string)")
    x = leaf(cfg, "publish", cmd_config, help="sign and publish the live config again, or the given file")
    x.add_argument("file", nargs="?", help="a JSON file with the whole config body")

    ep = group("endpoints", "addresses the OS uses; change them here when a server or the website moves")
    x = leaf(ep, "cloud", cmd_endpoints, help="set the Spectranox Cloud (RunPod gateway) addresses, in order of preference")
    x.add_argument("urls", nargs="+", metavar="URL", help="https address of a gateway")
    x.add_argument("--key", action="extend", nargs="+", metavar="PEM_FILE",
                   help="public key of each gateway, so devices can check they talk to the real one")
    x = leaf(ep, "set", cmd_endpoints, help="set a named address, for example buy_url=https://...")
    x.add_argument("items", nargs="+", metavar="NAME=URL",
                   help="one of: " + ", ".join(ENDPOINT_NAMES))

    cat = group("catalog", "the signed list of AI models that devices can download")
    x = leaf(cat, "add", cmd_catalog, help="add or replace a model: hashes and signs the file, then publishes the catalog")
    x.add_argument("id", help="model id, for example spectranox-security-ai-4b")
    x.add_argument("--tier", required=True, help="size tier: 1.5b 2b 4b 8b 16b 24b 48b 72b 92b")
    x.add_argument("--version", required=True, help="version of this model, for example 1.2.0")
    x.add_argument("--gguf", required=True, metavar="FILE", help="the model file on this machine (it is read, not uploaded)")
    x.add_argument("--ollama-name", required=True, metavar="NAME",
                   help="name the model gets on the device, for example spectranox-security-ai:4b-v1.2.0")
    x.add_argument("--title", help="name shown to users")
    x.add_argument("--system-file", metavar="FILE", help="text file with the model's system prompt")
    x.add_argument("--param", action="extend", nargs="+", metavar="K=V", help="model parameter, for example temperature=0.35")
    x.add_argument("--url", action="extend", nargs="+", metavar="URL", help="where devices download the file (several = mirrors)")
    x.add_argument("--gated", action="store_true", help="download only through the cloud gateway, for licensed devices")
    x.add_argument("--edition-min", metavar="EDITION", help="lowest edition that may download it (default student)")
    x.add_argument("--context", type=int, metavar="TOKENS", help="context length (default 6144)")
    x.add_argument("--alias-latest", action="store_true", help="make it the default model on devices that install it")
    x.add_argument("--vram-mb", type=int, metavar="MB", help="graphics memory it needs (default: the tier's value)")
    x.add_argument("--ram-mb", type=int, metavar="MB", help="memory it needs on the processor (default: the tier's value)")
    x = leaf(cat, "remove", cmd_catalog, help="remove a model from the catalog and publish")
    x.add_argument("id", help="model id")
    leaf(cat, "publish", cmd_catalog, help="sign and publish the catalog again")
    leaf(cat, "show", cmd_catalog, help="print the catalog that is live now")

    rel = group("release", "signed OS updates")
    x = leaf(rel, "publish", cmd_release, help="announce an update bundle to every device on a channel")
    x.add_argument("--channel", required=True, help="update channel, for example stable or beta")
    x.add_argument("--dir", required=True, metavar="DIR", help="folder made by build-update-bundle.sh (bundle, signature, release.json)")
    x.add_argument("--url", action="extend", nargs="+", metavar="URL", help="where devices download the bundle (several = mirrors)")
    g = x.add_mutually_exclusive_group()
    g.add_argument("--notes", metavar="TEXT", help="what changed, shown to users")
    g.add_argument("--notes-file", metavar="FILE", help="the same, read from a file")
    x.add_argument("--mandatory", action="store_true", help="devices install it without asking")
    x.add_argument("--rollout", type=int, metavar="PERCENT", help="offer it to this share of devices only (0-100)")

    ln = group("links", "download mirrors: plain addresses that can be changed at any time without signing")
    x = leaf(ln, "set", cmd_links, help="set the mirror list of one file")
    x.add_argument("artifact", help="the file's id as 'links show' prints it")
    x.add_argument("urls", nargs="+", metavar="URL", help="https address of the file")
    x = leaf(ln, "remove", cmd_links, help="remove the mirror list of one file")
    x.add_argument("artifact", help="the file's id")
    leaf(ln, "show", cmd_links, help="print every mirror list")

    nt = group("notice", "messages to users: shown as a pop-up and under Settings > Notices")
    x = leaf(nt, "post", cmd_notice, help="send a notice to everyone, to some editions, or to one license")
    x.add_argument("--title", required=True, help="up to 120 characters")
    x.add_argument("--body", required=True, help="up to 2000 characters, plain text")
    x.add_argument("--severity", default="info", help="info, warning or critical (default info)")
    x.add_argument("--edition", action="extend", nargs="+", metavar="EDITION", help="only for these editions")
    x.add_argument("--license", metavar="KEY", help="only for this license")
    x.add_argument("--expires", metavar="DATE", help="stop showing it after this date (YYYY-MM-DD)")
    x.add_argument("--days", type=int, metavar="N", help="stop showing it after N days")
    x.add_argument("--url", help="a link the notice offers")
    x.add_argument("--url-label", metavar="TEXT", help="text of that link's button")
    x.add_argument("--no-popup", action="store_true", help="list it under Settings only, without a pop-up")
    x.add_argument("--id", help="replace the notice with this id instead of creating a new one")
    x = leaf(nt, "list", cmd_notice, help="list the notices that are live")
    x.add_argument("--license", metavar="KEY", help="the notices of one license")
    x = leaf(nt, "remove", cmd_notice, help="take a notice back")
    x.add_argument("id", help="the notice id")
    x.add_argument("--license", metavar="KEY", help="it belongs to this license")

    pol_parser = sub.add_parser("policy", help="which domains and addresses may be scanned",
                                description="Which domains and addresses may be scanned: for everyone (global) "
                                            "or for one license.")
    pol = pol_parser.add_subparsers(dest="scope", required=True, metavar="SCOPE")

    def policy_actions(parent):
        acts = parent.add_subparsers(dest="action", required=True, metavar="ACTION")
        y = leaf(acts, "mode", cmd_policy,
                 help="open = anything; blocklist = anything but the block list; allowlist = only the allow list")
        y.add_argument("mode", choices=POLICY_MODES)
        for name in ("allow", "block"):
            y = leaf(acts, name, cmd_policy, help=f"add or remove entries of the {name} list")
            y.add_argument("op", choices=("add", "remove"))
            y.add_argument("rules", nargs="+", metavar="RULE",
                           help="example.com (with subdomains), *.example.com, =example.com (that host only), "
                                "an address, 10.0.0.0/8, or 10.0.0.5-10.0.0.9")
        y = leaf(acts, "set", cmd_policy,
                 help="other settings: enforcement=ai|tools|network (how deep the rule is enforced), "
                      "allow_private=true|false (lab addresses on the local network), "
                      "report_violations=true|false, note=TEXT (shown to the user)")
        y.add_argument("items", nargs="+", metavar="NAME=VALUE")
        leaf(acts, "show", cmd_policy, help="print the policy")
        leaf(acts, "clear", cmd_policy, help="remove the policy")

    policy_actions(pol.add_parser("global", help="the policy for every device",
                                  description="The policy for every device."))
    pl = pol.add_parser("license", help="the policy of one license (applies on top of the global one)",
                        description="The policy of one license. It applies on top of the global one.")
    pl.add_argument("key", help=key_help)
    policy_actions(pl)

    lic = group("license", "licenses: create, change, revoke, credits, features, devices")
    x = leaf(lic, "new", cmd_license_new, help="create license keys and publish them")
    x.add_argument("count", nargs="?", type=int, default=1, help="how many keys (default 1)")
    x.add_argument("--edition", required=True, help="student, security or enterprise")
    x.add_argument("--credits", type=int, metavar="N", help="starting Spectranox Cloud credits")
    x.add_argument("--expires", metavar="DATE", help="last valid day (YYYY-MM-DD); omit for no end date")
    x.add_argument("--max-devices", type=int, metavar="N", help="how many machines may use the key (default: the edition's)")
    x.add_argument("--label", metavar="TEXT", help="a note for your own records, for example the customer's order number")
    x = leaf(lic, "show", cmd_license_show, help="print one license as the database has it")
    x.add_argument("key", help=key_help)
    leaf(lic, "list", cmd_license_list, help="list the licenses in the ledger")
    x = leaf(lic, "set", cmd_license_set, help="change edition, max_tier, max_devices or expires")
    x.add_argument("key", help=key_help)
    x.add_argument("items", nargs="+", metavar="NAME=VALUE", help="for example edition=security expires=2027-12-31")
    state_help = {"revoke": "switch a license off for good; devices lock within seconds (for a pause use suspend)",
                  "unrevoke": "undo a revoke; the user then enters the key again (Settings, License, or the "
                              "license screen at the next start)",
                  "suspend": "pause a license (for example a failed payment); the AI stops until it is resumed",
                  "resume": "end a suspension"}
    for name in ("revoke", "unrevoke", "suspend", "resume"):
        x = leaf(lic, name, cmd_license_state, help=state_help[name])
        x.add_argument("key", help=key_help)
        x.add_argument("--reason", metavar="TEXT", help="kept with the license record")
        x.set_defaults(cmd=name)
    x = leaf(lic, "cancel", cmd_license_cancel, help="mark a subscription as cancelled; it keeps working until the period ends")
    x.add_argument("key", help=key_help)
    x.add_argument("--period-end", required=True, metavar="DATE", help="last paid day (YYYY-MM-DD)")
    x = leaf(lic, "credits", cmd_license_credits, help="add, remove or set Spectranox Cloud credits")
    x.add_argument("key", help=key_help)
    x.add_argument("op", choices=("add", "remove", "set"))
    x.add_argument("amount", metavar="N", help="number of credits")
    x = leaf(lic, "feature", cmd_license_feature, help="switch a feature on or off for one license, for example ai.cloud=false")
    x.add_argument("key", help=key_help)
    x.add_argument("items", nargs="+", metavar="NAME=VALUE",
                   help="ai.offline, ai.local_server, ai.byo, ai.cloud, ai.cap_custom_local, models.download, ctf, updates; "
                        "VALUE true or false, or null to go back to the edition's default")
    x = leaf(lic, "os-admin", cmd_license_os_admin,
             help="make the users of one license administrators of the OS (AI Studio, training, menus), or take it away")
    x.add_argument("key", help=key_help)
    x.add_argument("op", choices=("on", "off"))
    x = leaf(lic, "devices", cmd_license_devices, help="list the machines of a license, or block one")
    x.add_argument("key", help=key_help)
    x.add_argument("op", nargs="?", default="list", choices=("list", "block", "unblock"))
    x.add_argument("machine", nargs="?", help="machine id as the list prints it")
    x = leaf(lic, "enforce-devices", cmd_license_enforce, help="block the machines that are over a license's device limit")
    x.add_argument("key", nargs="?", help="one license (default: every license)")
    x = leaf(lic, "publish", cmd_license_publish, help="write the ledger's licenses to the database again")
    x.add_argument("--force", action="store_true", help="replace live credits and devices with the ledger's view")

    ev = group("events", "what devices reported (activations, tampering, updates, errors)")
    x = leaf(ev, "tail", cmd_events, help="print the newest events")
    x.add_argument("kind", nargs="?", help="one kind only, for example scope_violation, client_error, integrity_mismatch")
    x.add_argument("--limit", type=int, default=20, metavar="N", help="how many (default 20)")
    for name, func, text in (("feedback", cmd_feedback, "feedback users sent from Settings"),
                             ("errors", cmd_errors, "error reports from devices")):
        s2 = group(name, text)
        x = leaf(s2, "list", func, help="print the newest")
        x.add_argument("--limit", type=int, default=50, metavar="N", help="how many (default 50)")
    s2 = group("presence", "which devices are online now")
    leaf(s2, "list", cmd_presence, help="print them")
    s2 = group("rules", "the database security rules")
    leaf(s2, "print", cmd_rules, help="print firebase-rules.json, to paste into the Firebase console")
    leaf(sub, "doctor", cmd_doctor, help="check from outside that the database rules protect what they should")
    return p


NO_DB_COMMANDS = (cmd_rules,)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 1
    try:
        if func in NO_DB_COMMANDS:
            return func(None, args)
        ctx = Ctx(args)
        if ctx.dry_run:
            say("dry run: nothing will be written")
        return func(ctx, args)
    except AdminError as exc:
        print(f"error: {exc}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
