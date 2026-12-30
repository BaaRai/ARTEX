"""The console's own database: administrators, their sessions, the audit log, and the directory
of organisations, users and groups with what each licence and device is assigned to.

One SQLite file. It holds personal data (names, e-mail addresses) and the administrators' password
hashes, so it lives in the console's data folder, never in the repository and never in the
licence database that every device can reach.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS admins (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    totp_secret TEXT,
    totp_pending TEXT,
    totp_last INTEGER NOT NULL DEFAULT 0,
    recovery TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    must_change INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created TEXT NOT NULL,
    created_by TEXT,
    last_login TEXT,
    pw_changed TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    admin_id TEXT NOT NULL,
    created REAL NOT NULL,
    seen REAL NOT NULL,
    expires REAL NOT NULL,
    ip TEXT,
    agent TEXT,
    csrf TEXT NOT NULL,
    stage TEXT NOT NULL,
    elevated_until REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sessions_admin ON sessions (admin_id);

CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor_id TEXT,
    actor TEXT,
    role TEXT,
    ip TEXT,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    target_label TEXT,
    outcome TEXT NOT NULL,
    summary TEXT NOT NULL,
    detail TEXT NOT NULL,
    prev TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_target ON audit (target_type, target_id);
CREATE INDEX IF NOT EXISTS audit_actor ON audit (actor_id);
CREATE INDEX IF NOT EXISTS audit_action ON audit (action);

CREATE TABLE IF NOT EXISTS orgs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'company',
    contact_name TEXT NOT NULL DEFAULT '',
    contact_email TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL
);

-- A user is the person behind a licence. Most rows are made by the person themself, on their
-- device, right after the licence is verified (source 'device': e-mail, phone and a password
-- verifier); an administrator can also add one by hand (source 'admin', no password).
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    org_id TEXT,
    name TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL DEFAULT '',
    external_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    source TEXT NOT NULL DEFAULT 'admin',
    pw_hash TEXT NOT NULL DEFAULT '',
    email_verified INTEGER NOT NULL DEFAULT 0,
    phone_verified INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL,
    last_seen TEXT,
    auth_uid TEXT NOT NULL DEFAULT '',
    consent TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS users_org ON users (org_id);
CREATE UNIQUE INDEX IF NOT EXISTS users_email ON users (email COLLATE NOCASE) WHERE email <> '';

-- Which account each device belongs to: a device has one account, an account many devices.
CREATE TABLE IF NOT EXISTS user_devices (
    hash TEXT NOT NULL,
    machine TEXT NOT NULL,
    user_id TEXT NOT NULL,
    linked TEXT NOT NULL,
    PRIMARY KEY (hash, machine)
);
CREATE INDEX IF NOT EXISTS user_devices_user ON user_devices (user_id);

-- One-time codes for resetting a forgotten system password: sent to the account's e-mail or
-- phone, or issued by an administrator. Only the hash of a code is kept.
CREATE TABLE IF NOT EXISTS recovery_codes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    hash TEXT NOT NULL,
    machine TEXT NOT NULL,
    channel TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used REAL NOT NULL DEFAULT 0,
    grant_hash TEXT NOT NULL DEFAULT '',
    grant_expires REAL NOT NULL DEFAULT 0,
    issued_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS recovery_codes_device ON recovery_codes (hash, machine);

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    org_id TEXT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    layer TEXT NOT NULL DEFAULT '{}',
    created TEXT NOT NULL,
    updated TEXT
);

CREATE TABLE IF NOT EXISTS license_meta (
    hash TEXT PRIMARY KEY,
    user_id TEXT,
    org_id TEXT,
    group_id TEXT,
    notes TEXT NOT NULL DEFAULT '',
    updated TEXT
);
CREATE INDEX IF NOT EXISTS license_meta_user ON license_meta (user_id);
CREATE INDEX IF NOT EXISTS license_meta_org ON license_meta (org_id);
CREATE INDEX IF NOT EXISTS license_meta_group ON license_meta (group_id);

CREATE TABLE IF NOT EXISTS device_meta (
    hash TEXT NOT NULL,
    machine TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    updated TEXT,
    PRIMARY KEY (hash, machine)
);

-- How each administrator has arranged the console for themself: appearance, the order of the
-- menu, the cards of the home page, table columns. It follows them to every device they use.
CREATE TABLE IF NOT EXISTS admin_prefs (
    admin_id TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    updated TEXT NOT NULL
);

-- Security operations: one row per alert. "dedup" names the rule and what the alert is about,
-- so the same thing happening again adds to the open alert instead of making a second one.
CREATE TABLE IF NOT EXISTS soc_alerts (
    id TEXT PRIMARY KEY,
    rule TEXT NOT NULL,
    dedup TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    hash TEXT NOT NULL DEFAULT '',
    machine TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    count INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    assignee TEXT NOT NULL DEFAULT '',
    closed_reason TEXT NOT NULL DEFAULT '',
    closed_at TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '[]',
    events TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS soc_alerts_status ON soc_alerts (status, last_seen);
CREATE INDEX IF NOT EXISTS soc_alerts_dedup ON soc_alerts (dedup, status);

-- Which events were already looked at by the detection rules.
CREATE TABLE IF NOT EXISTS soc_seen (
    ref TEXT PRIMARY KEY,
    ts REAL NOT NULL
);

-- What still has to be delivered to a SIEM connector.
CREATE TABLE IF NOT EXISTS soc_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    connector TEXT NOT NULL,
    created REAL NOT NULL,
    next_try REAL NOT NULL,
    tries INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS soc_outbox_due ON soc_outbox (next_try);

-- One Free Edition licence per verified phone number, also after its account is gone. The
-- number itself is not kept here, only a keyed hash of it.
CREATE TABLE IF NOT EXISTS free_claims (
    phone_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    hash TEXT NOT NULL,
    day TEXT NOT NULL,
    created TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS free_claims_day ON free_claims (day);

-- Every use of an AI tool or a feature that was charged to a licence. (hash, nonce) names one
-- use: a request that arrives twice is charged once.
CREATE TABLE IF NOT EXISTS credit_spends (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    day      TEXT NOT NULL,
    hash     TEXT NOT NULL,
    machine  TEXT NOT NULL,
    kind     TEXT NOT NULL,
    item     TEXT NOT NULL,
    amount   INTEGER NOT NULL,
    balance  INTEGER NOT NULL,
    edition  TEXT NOT NULL,
    nonce    TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS credit_spends_once ON credit_spends (hash, nonce);
CREATE INDEX IF NOT EXISTS credit_spends_hash ON credit_spends (hash, id);
CREATE INDEX IF NOT EXISTS credit_spends_ts ON credit_spends (ts);

-- Profile pictures of administrators ('admin') and of users ('user'), checked by pictures.py.
-- The picture itself is a file on the Bunny CDN storage (path, inside this console's folder there);
-- tag names its content, so a page can tell when a picture changed.
CREATE TABLE IF NOT EXISTS pictures (
    kind       TEXT NOT NULL,
    id         TEXT NOT NULL,
    mime       TEXT NOT NULL,
    tag        TEXT NOT NULL,
    path       TEXT NOT NULL,
    size       INTEGER NOT NULL DEFAULT 0,
    updated    TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (kind, id)
);

-- Offers: a lower price for an edition for some days, for everyone (scope 'all') or for one
-- computer, licence or account (scope 'user'), or for some groups (scope 'group', group_ids: their
-- ids with commas between; audience.py). offers.py holds the rules. An offer is never
-- deleted: one that was stopped by hand keeps when and by whom (ended_at, ended_by).
CREATE TABLE IF NOT EXISTS offers (
    id          TEXT PRIMARY KEY,
    edition     TEXT NOT NULL,
    label       TEXT NOT NULL,
    price_paise INTEGER NOT NULL,
    starts      TEXT NOT NULL DEFAULT '',
    ends        TEXT NOT NULL DEFAULT '',
    scope       TEXT NOT NULL DEFAULT 'all',
    device      TEXT NOT NULL DEFAULT '',
    license     TEXT NOT NULL DEFAULT '',
    user_id     TEXT NOT NULL DEFAULT '',
    ended_at    TEXT NOT NULL DEFAULT '',
    ended_by    TEXT NOT NULL DEFAULT '',
    created     TEXT NOT NULL,
    created_by  TEXT NOT NULL DEFAULT '',
    updated     TEXT NOT NULL,
    group_ids   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS offers_edition ON offers (edition);

-- Audiences (audience.py): the named groups an administrator makes, and who is in each. A
-- member is an account ('user'), a licence ('license', its hash) or a computer ('device', its
-- device id). Groups by edition and by licence state are worked out, not kept here.
CREATE TABLE IF NOT EXISTS audience_groups (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created     TEXT NOT NULL,
    created_by  TEXT NOT NULL DEFAULT '',
    updated     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audience_members (
    group_id TEXT NOT NULL,
    kind     TEXT NOT NULL,
    ref      TEXT NOT NULL,
    added    TEXT NOT NULL,
    added_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (group_id, kind, ref)
);

-- Banners (banners.py): a short strip the OS shows on the plans screen, the licence screen or
-- the desktop, for some days, for an audience. Never deleted: ended by its last day or by hand.
CREATE TABLE IF NOT EXISTS banners (
    id           TEXT PRIMARY KEY,
    title        TEXT NOT NULL,
    text         TEXT NOT NULL,
    button_label TEXT NOT NULL DEFAULT '',
    target       TEXT NOT NULL DEFAULT '',
    style        TEXT NOT NULL DEFAULT 'info',
    places       TEXT NOT NULL DEFAULT '',
    starts       TEXT NOT NULL DEFAULT '',
    ends         TEXT NOT NULL DEFAULT '',
    audience     TEXT NOT NULL DEFAULT '{"kind":"all"}',
    ended_at     TEXT NOT NULL DEFAULT '',
    ended_by     TEXT NOT NULL DEFAULT '',
    created      TEXT NOT NULL,
    created_by   TEXT NOT NULL DEFAULT '',
    updated      TEXT NOT NULL
);

-- Notices for some groups or for one person (notices.py). A notice for everyone stays where it
-- always was, in the licence database; these reach a computer through the website.
CREATE TABLE IF NOT EXISTS targeted_notices (
    id         TEXT PRIMARY KEY,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    severity   TEXT NOT NULL DEFAULT 'info',
    popup      INTEGER NOT NULL DEFAULT 1,
    url        TEXT NOT NULL DEFAULT '',
    url_label  TEXT NOT NULL DEFAULT '',
    ends       TEXT NOT NULL DEFAULT '',
    audience   TEXT NOT NULL,
    ended_at   TEXT NOT NULL DEFAULT '',
    ended_by   TEXT NOT NULL DEFAULT '',
    created    TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT ''
);

-- Plans (plans.py): another price for an edition, or the edition hidden or shown, for some
-- groups or for one person. What every edition is sold as is kept in meta (edition_plans); its
-- normal price in meta (edition_prices), the one price list Offers measures against too.
CREATE TABLE IF NOT EXISTS plan_overrides (
    id          TEXT PRIMARY KEY,
    edition     TEXT NOT NULL,
    audience    TEXT NOT NULL,
    price_paise INTEGER,
    for_sale    INTEGER,
    note        TEXT NOT NULL DEFAULT '',
    created     TEXT NOT NULL,
    created_by  TEXT NOT NULL DEFAULT '',
    updated     TEXT NOT NULL
);

-- The places of a licence (places.py): held = when this computer was noted as holding one, removed =
-- when it was taken off the licence. '' = not. A removal by the person counts against their limit.
CREATE TABLE IF NOT EXISTS device_places (
    hash    TEXT NOT NULL,
    machine TEXT NOT NULL,
    held    TEXT NOT NULL DEFAULT '',
    removed TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (hash, machine)
);
CREATE TABLE IF NOT EXISTS device_removals (
    id      INTEGER PRIMARY KEY,
    hash    TEXT NOT NULL,
    machine TEXT NOT NULL,
    by_team INTEGER NOT NULL DEFAULT 0,
    ts      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS device_removals_hash ON device_removals (hash, ts);
"""

SCHEMA_VERSION = 6

# Columns added after the first version: a database made by an older server gets them at start.
_ADDED_COLUMNS = (
    ("users", "auth_uid", "TEXT NOT NULL DEFAULT ''"),
    ("users", "consent", "TEXT NOT NULL DEFAULT ''"),
    ("offers", "group_ids", "TEXT NOT NULL DEFAULT ''"),
)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    """All access goes through one connection and one lock: this is a small console, and
    being correct matters more here than answering many requests at once."""

    def __init__(self, path: str):
        self.path = str(path)
        folder = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(folder, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA foreign_keys=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript(SCHEMA)
            for table, column, kind in _ADDED_COLUMNS:
                have = {r["name"] for r in self.db.execute(f"PRAGMA table_info({table})").fetchall()}
                if column not in have:
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
            self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_auth_uid ON users (auth_uid) WHERE auth_uid<>''")
            if self.meta("schema") != str(SCHEMA_VERSION):
                self.set_meta("schema", str(SCHEMA_VERSION))
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self.lock:
            self.db.close()

    # ---- plumbing
    def run(self, sql: str, args=()) -> sqlite3.Cursor:
        with self.lock:
            return self.db.execute(sql, args)

    def all(self, sql: str, args=()) -> list:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def one(self, sql: str, args=()) -> dict | None:
        with self.lock:
            row = self.db.execute(sql, args).fetchone()
            return dict(row) if row is not None else None

    def transaction(self):
        return _Transaction(self)

    def meta(self, key: str, default=None):
        row = self.one("SELECT value FROM meta WHERE key=?", (key,))
        return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        self.run("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, str(value)))

    # ---- administrators
    def admin_count(self) -> int:
        return self.one("SELECT COUNT(*) AS n FROM admins")["n"]

    def admins(self) -> list:
        return self.all("SELECT * FROM admins ORDER BY name COLLATE NOCASE")

    def admin(self, admin_id: str) -> dict | None:
        return self.one("SELECT * FROM admins WHERE id=?", (admin_id,))

    def admin_by_email(self, email: str) -> dict | None:
        return self.one("SELECT * FROM admins WHERE email=? COLLATE NOCASE", (email,))

    def add_admin(self, row: dict) -> None:
        self.run("INSERT INTO admins (id, email, name, role, pw_hash, status, must_change, created, created_by, "
                 "pw_changed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (row["id"], row["email"], row["name"], row["role"], row["pw_hash"], row.get("status", "active"),
                  int(bool(row.get("must_change"))), now_iso(), row.get("created_by"), now_iso()))

    def update_admin(self, admin_id: str, **fields) -> None:
        self._update("admins", "id", admin_id, fields,
                     ("email", "name", "role", "pw_hash", "totp_secret", "totp_pending", "totp_last", "recovery",
                      "status", "must_change", "failed", "locked_until", "last_login", "pw_changed"))

    def delete_admin(self, admin_id: str) -> None:
        with self.transaction():
            self.run("DELETE FROM sessions WHERE admin_id=?", (admin_id,))
            self.run("DELETE FROM pictures WHERE kind='admin' AND id=?", (admin_id,))
            self.run("DELETE FROM admins WHERE id=?", (admin_id,))

    def active_super_admins(self) -> int:
        return self.one("SELECT COUNT(*) AS n FROM admins WHERE role='super_admin' AND status='active'")["n"]

    # ---- sessions
    def add_session(self, row: dict) -> None:
        self.run("INSERT INTO sessions (id, admin_id, created, seen, expires, ip, agent, csrf, stage) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (row["id"], row["admin_id"], row["created"], row["created"], row["expires"], row.get("ip"),
                  (row.get("agent") or "")[:300], row["csrf"], row["stage"]))

    def session(self, session_id: str) -> dict | None:
        return self.one("SELECT * FROM sessions WHERE id=?", (session_id,))

    def update_session(self, session_id: str, **fields) -> None:
        self._update("sessions", "id", session_id, fields, ("seen", "expires", "stage", "elevated_until", "csrf"))

    def delete_session(self, session_id: str) -> None:
        self.run("DELETE FROM sessions WHERE id=?", (session_id,))

    def delete_sessions_of(self, admin_id: str, keep: str | None = None) -> int:
        if keep:
            return self.run("DELETE FROM sessions WHERE admin_id=? AND id<>?", (admin_id, keep)).rowcount
        return self.run("DELETE FROM sessions WHERE admin_id=?", (admin_id,)).rowcount

    def sessions_of(self, admin_id: str) -> list:
        return self.all("SELECT * FROM sessions WHERE admin_id=? ORDER BY seen DESC", (admin_id,))

    def purge_sessions(self, now: float | None = None) -> None:
        self.run("DELETE FROM sessions WHERE expires<?", (time.time() if now is None else now,))

    # ---- directory
    def orgs(self) -> list:
        return self.all("SELECT * FROM orgs ORDER BY name COLLATE NOCASE")

    def org(self, org_id: str) -> dict | None:
        return self.one("SELECT * FROM orgs WHERE id=?", (org_id,))

    def save_org(self, row: dict) -> None:
        self.run("INSERT INTO orgs (id, name, kind, contact_name, contact_email, notes, created) "
                 "VALUES (:id, :name, :kind, :contact_name, :contact_email, :notes, :created) "
                 "ON CONFLICT(id) DO UPDATE SET name=excluded.name, kind=excluded.kind, "
                 "contact_name=excluded.contact_name, contact_email=excluded.contact_email, notes=excluded.notes",
                 row)

    def delete_org(self, org_id: str) -> None:
        with self.transaction():
            self.run("UPDATE users SET org_id=NULL WHERE org_id=?", (org_id,))
            self.run("UPDATE groups SET org_id=NULL WHERE org_id=?", (org_id,))
            self.run("UPDATE license_meta SET org_id=NULL WHERE org_id=?", (org_id,))
            self.run("DELETE FROM orgs WHERE id=?", (org_id,))

    def users(self) -> list:
        return self.all("SELECT * FROM users ORDER BY name COLLATE NOCASE")

    def user(self, user_id: str) -> dict | None:
        return self.one("SELECT * FROM users WHERE id=?", (user_id,))

    def user_by_email(self, email: str) -> dict | None:
        if not email:
            return None
        return self.one("SELECT * FROM users WHERE email=? COLLATE NOCASE", (email,))

    def user_by_auth_uid(self, uid: str) -> dict | None:
        """The account of a person who signs in on the website (their Firebase user id)."""
        if not uid:
            return None
        return self.one("SELECT * FROM users WHERE auth_uid=?", (uid,))

    def users_by_phone(self, phone: str) -> list:
        if not phone:
            return []
        return self.all("SELECT * FROM users WHERE phone=? ORDER BY created", (phone,))

    def save_user(self, row: dict) -> None:
        data = {"org_id": None, "email": "", "phone": "", "external_id": "", "status": "active",
                "source": "admin", "pw_hash": "", "email_verified": 0, "phone_verified": 0, "notes": "",
                "last_seen": None, "auth_uid": "", "consent": ""}
        data.update(row)
        self.run("INSERT INTO users (id, org_id, name, email, phone, external_id, status, source, pw_hash, "
                 "email_verified, phone_verified, notes, created, last_seen, auth_uid, consent) "
                 "VALUES (:id, :org_id, :name, :email, :phone, :external_id, :status, :source, :pw_hash, "
                 ":email_verified, :phone_verified, :notes, :created, :last_seen, :auth_uid, :consent) "
                 "ON CONFLICT(id) DO UPDATE SET org_id=excluded.org_id, name=excluded.name, email=excluded.email, "
                 "phone=excluded.phone, external_id=excluded.external_id, status=excluded.status, "
                 "source=excluded.source, pw_hash=excluded.pw_hash, email_verified=excluded.email_verified, "
                 "phone_verified=excluded.phone_verified, notes=excluded.notes, last_seen=excluded.last_seen, "
                 "auth_uid=excluded.auth_uid, consent=excluded.consent", data)

    # ---- the Free Edition licence a person gets on the website: one per phone number
    def free_claim(self, phone_hash: str) -> dict | None:
        return self.one("SELECT * FROM free_claims WHERE phone_hash=?", (phone_hash,))

    def add_free_claim(self, phone_hash: str, user_id: str, key_hash: str, day: str) -> None:
        self.run("INSERT INTO free_claims (phone_hash, user_id, hash, day, created) VALUES (?, ?, ?, ?, ?)",
                 (phone_hash, user_id, key_hash, day, now_iso()))

    def free_claims_since(self, since_iso: str) -> int:
        """Free Edition licences given out from this moment on (ISO time, UTC)."""
        row = self.one("SELECT COUNT(*) AS n FROM free_claims WHERE created>=?", (since_iso,))
        return int((row or {}).get("n") or 0)

    # ---- credits that were used
    def spend_by_nonce(self, key_hash: str, nonce: str) -> dict | None:
        return self.one("SELECT * FROM credit_spends WHERE hash=? AND nonce=?", (key_hash, nonce))

    def add_spend(self, key_hash: str, machine: str, kind: str, item: str, amount: int, balance: int,
                  edition: str, nonce: str) -> dict:
        ts = now_iso()
        self.run("INSERT INTO credit_spends (ts, day, hash, machine, kind, item, amount, balance, edition, nonce) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (ts, ts[:10], key_hash, machine, kind, item, int(amount), int(balance), edition, nonce))
        return self.spend_by_nonce(key_hash, nonce)

    def spends(self, key_hash: str | None = None, limit: int = 100) -> list:
        limit = max(1, min(int(limit), 1000))
        if key_hash:
            return self.all("SELECT * FROM credit_spends WHERE hash=? ORDER BY id DESC LIMIT ?", (key_hash, limit))
        return self.all("SELECT * FROM credit_spends ORDER BY id DESC LIMIT ?", (limit,))

    def spend_totals(self, since_iso: str) -> dict:
        """What was used from this moment on (ISO time, UTC): in all, and by item."""
        total = self.one("SELECT COALESCE(SUM(amount), 0) AS credits, COUNT(*) AS uses FROM credit_spends "
                         "WHERE ts>=?", (since_iso,)) or {}
        items = self.all("SELECT kind, item, SUM(amount) AS credits, COUNT(*) AS uses FROM credit_spends "
                         "WHERE ts>=? GROUP BY kind, item ORDER BY credits DESC, uses DESC LIMIT 50", (since_iso,))
        return {"credits": int(total.get("credits") or 0), "uses": int(total.get("uses") or 0), "items": items}

    def delete_user(self, user_id: str) -> None:
        with self.transaction():
            self.run("UPDATE license_meta SET user_id=NULL WHERE user_id=?", (user_id,))
            self.run("DELETE FROM user_devices WHERE user_id=?", (user_id,))
            self.run("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))
            self.run("DELETE FROM pictures WHERE kind='user' AND id=?", (user_id,))
            self.run("DELETE FROM users WHERE id=?", (user_id,))

    # ---- profile pictures
    def picture(self, kind: str, owner_id: str) -> dict | None:
        return self.one("SELECT * FROM pictures WHERE kind=? AND id=?", (kind, owner_id))

    def picture_tag(self, kind: str, owner_id: str) -> str | None:
        row = self.one("SELECT tag FROM pictures WHERE kind=? AND id=?", (kind, owner_id))
        return row["tag"] if row else None

    def picture_tags(self, kind: str) -> dict:
        return {r["id"]: r["tag"] for r in self.all("SELECT id, tag FROM pictures WHERE kind=?", (kind,))}

    def set_picture(self, kind: str, owner_id: str, mime: str, tag: str, path: str, size: int, by: str) -> None:
        self.run("INSERT INTO pictures (kind, id, mime, tag, path, size, updated, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                 "ON CONFLICT(kind, id) DO UPDATE SET mime=excluded.mime, tag=excluded.tag, path=excluded.path, "
                 "size=excluded.size, updated=excluded.updated, updated_by=excluded.updated_by",
                 (kind, owner_id, mime, tag, path, int(size), now_iso(), by))

    def remove_picture(self, kind: str, owner_id: str) -> bool:
        return self.run("DELETE FROM pictures WHERE kind=? AND id=?", (kind, owner_id)).rowcount > 0

    # ---- which account a device belongs to
    def device_links(self) -> dict:
        return {(r["hash"], r["machine"]): r for r in self.all("SELECT * FROM user_devices")}

    def device_link(self, key_hash: str, machine: str) -> dict | None:
        return self.one("SELECT * FROM user_devices WHERE hash=? AND machine=?", (key_hash, machine))

    def devices_of_user(self, user_id: str) -> list:
        return self.all("SELECT * FROM user_devices WHERE user_id=? ORDER BY linked", (user_id,))

    def link_device(self, key_hash: str, machine: str, user_id: str) -> None:
        self.run("INSERT INTO user_devices (hash, machine, user_id, linked) VALUES (?, ?, ?, ?) "
                 "ON CONFLICT(hash, machine) DO UPDATE SET user_id=excluded.user_id, linked=excluded.linked",
                 (key_hash, machine, user_id, now_iso()))

    def unlink_device(self, key_hash: str, machine: str) -> None:
        self.run("DELETE FROM user_devices WHERE hash=? AND machine=?", (key_hash, machine))

    # ---- one-time recovery codes
    def add_recovery_code(self, row: dict) -> None:
        self.run("INSERT INTO recovery_codes (id, user_id, hash, machine, channel, code_hash, created, expires, "
                 "issued_by) VALUES (:id, :user_id, :hash, :machine, :channel, :code_hash, :created, :expires, "
                 ":issued_by)", row)

    def open_recovery_codes(self, key_hash: str, machine: str, now: float) -> list:
        return self.all("SELECT * FROM recovery_codes WHERE hash=? AND machine=? AND used=0 AND expires>? "
                        "ORDER BY created DESC", (key_hash, machine, now))

    def recent_recovery_codes(self, key_hash: str, machine: str, since: float) -> int:
        return self.one("SELECT COUNT(*) AS n FROM recovery_codes WHERE hash=? AND machine=? AND created>? "
                        "AND issued_by=''", (key_hash, machine, since))["n"]

    def update_recovery_code(self, code_id: str, **fields) -> None:
        self._update("recovery_codes", "id", code_id, fields,
                     ("attempts", "used", "grant_hash", "grant_expires", "expires"))

    def recovery_code_by_grant(self, grant_hash: str) -> dict | None:
        return self.one("SELECT * FROM recovery_codes WHERE grant_hash=? AND grant_hash<>''", (grant_hash,))

    def purge_recovery_codes(self, now: float) -> None:
        self.run("DELETE FROM recovery_codes WHERE expires<? AND grant_expires<?", (now - 86400, now - 86400))

    def groups(self) -> list:
        rows = self.all("SELECT * FROM groups ORDER BY name COLLATE NOCASE")
        for row in rows:
            row["layer"] = _json(row["layer"])
        return rows

    def group(self, group_id: str) -> dict | None:
        row = self.one("SELECT * FROM groups WHERE id=?", (group_id,))
        if row:
            row["layer"] = _json(row["layer"])
        return row

    def save_group(self, row: dict) -> None:
        data = dict(row, layer=json.dumps(row.get("layer") or {}, sort_keys=True), updated=now_iso())
        self.run("INSERT INTO groups (id, org_id, name, description, layer, created, updated) "
                 "VALUES (:id, :org_id, :name, :description, :layer, :created, :updated) "
                 "ON CONFLICT(id) DO UPDATE SET org_id=excluded.org_id, name=excluded.name, "
                 "description=excluded.description, layer=excluded.layer, updated=excluded.updated", data)

    def delete_group(self, group_id: str) -> None:
        with self.transaction():
            self.run("UPDATE license_meta SET group_id=NULL WHERE group_id=?", (group_id,))
            self.run("DELETE FROM groups WHERE id=?", (group_id,))

    # ---- what a licence and a device are assigned to
    def license_meta(self) -> dict:
        return {r["hash"]: r for r in self.all("SELECT * FROM license_meta")}

    def license_meta_of(self, key_hash: str) -> dict:
        row = self.one("SELECT * FROM license_meta WHERE hash=?", (key_hash,))
        return row or {"hash": key_hash, "user_id": None, "org_id": None, "group_id": None, "notes": "",
                       "updated": None}

    def set_license_meta(self, key_hash: str, **fields) -> None:
        current = self.license_meta_of(key_hash)
        for name in ("user_id", "org_id", "group_id", "notes"):
            if name in fields:
                current[name] = fields[name]
        current["updated"] = now_iso()
        current["notes"] = current.get("notes") or ""
        self.run("INSERT INTO license_meta (hash, user_id, org_id, group_id, notes, updated) "
                 "VALUES (:hash, :user_id, :org_id, :group_id, :notes, :updated) "
                 "ON CONFLICT(hash) DO UPDATE SET user_id=excluded.user_id, org_id=excluded.org_id, "
                 "group_id=excluded.group_id, notes=excluded.notes, updated=excluded.updated", current)

    def group_members(self, group_id: str) -> list:
        return [r["hash"] for r in self.all("SELECT hash FROM license_meta WHERE group_id=? ORDER BY hash",
                                             (group_id,))]

    def device_meta(self) -> dict:
        return {(r["hash"], r["machine"]): r for r in self.all("SELECT * FROM device_meta")}

    def device_meta_of(self, key_hash: str, machine: str) -> dict:
        row = self.one("SELECT * FROM device_meta WHERE hash=? AND machine=?", (key_hash, machine))
        return row or {"hash": key_hash, "machine": machine, "name": "", "notes": "", "updated": None}

    def set_device_meta(self, key_hash: str, machine: str, **fields) -> None:
        current = self.device_meta_of(key_hash, machine)
        for name in ("name", "notes"):
            if name in fields:
                current[name] = fields[name] or ""
        current["updated"] = now_iso()
        self.run("INSERT INTO device_meta (hash, machine, name, notes, updated) "
                 "VALUES (:hash, :machine, :name, :notes, :updated) "
                 "ON CONFLICT(hash, machine) DO UPDATE SET name=excluded.name, notes=excluded.notes, "
                 "updated=excluded.updated", current)

    def delete_device_meta(self, key_hash: str, machine: str) -> None:
        self.run("DELETE FROM device_meta WHERE hash=? AND machine=?", (key_hash, machine))

    # ---- helper
    # ---- an administrator's own arrangement of the console
    def prefs_of(self, admin_id: str) -> dict:
        row = self.one("SELECT data FROM admin_prefs WHERE admin_id=?", (admin_id,))
        if not row:
            return {}
        try:
            data = json.loads(row["data"])
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def set_prefs(self, admin_id: str, data: dict) -> None:
        self.run("INSERT INTO admin_prefs (admin_id, data, updated) VALUES (?, ?, ?) "
                 "ON CONFLICT(admin_id) DO UPDATE SET data=excluded.data, updated=excluded.updated",
                 (admin_id, json.dumps(data, sort_keys=True, separators=(",", ":")), now_iso()))

    def delete_prefs(self, admin_id: str) -> None:
        self.run("DELETE FROM admin_prefs WHERE admin_id=?", (admin_id,))

    def json_meta(self, key: str, default=None):
        """A meta value that holds JSON (rules, appearance): the value, or default when unreadable."""
        raw = self.meta(key)
        if raw is None:
            return default
        try:
            return json.loads(raw)
        except ValueError:
            return default

    def set_json_meta(self, key: str, value) -> None:
        self.set_meta(key, json.dumps(value, sort_keys=True, separators=(",", ":")))

    # ---- security operations
    _ALERT_JSON = ("notes", "events")

    def _alert(self, row: dict | None) -> dict | None:
        if row is None:
            return None
        for name in self._ALERT_JSON:
            try:
                row[name] = json.loads(row.get(name) or "[]")
            except ValueError:
                row[name] = []
        return row

    def soc_alert(self, alert_id: str) -> dict | None:
        return self._alert(self.one("SELECT * FROM soc_alerts WHERE id=?", (alert_id,)))

    def soc_alert_by_dedup(self, dedup: str) -> dict | None:
        """The alert about this thing that is still being worked on, if there is one."""
        return self._alert(self.one("SELECT * FROM soc_alerts WHERE dedup=? AND status<>'closed' "
                                    "ORDER BY last_seen DESC LIMIT 1", (dedup,)))

    def soc_alerts(self, *, status: str = "", severity: str = "", machine: str = "", key_hash: str = "",
                   since: str = "", limit: int = 200) -> list:
        where, args = [], []
        if status == "active":
            where.append("status<>'closed'")
        elif status:
            where.append("status=?")
            args.append(status)
        for column, value in (("severity", severity), ("machine", machine), ("hash", key_hash)):
            if value:
                where.append(f"{column}=?")
                args.append(value)
        if since:
            where.append("last_seen>=?")
            args.append(since)
        sql = "SELECT * FROM soc_alerts" + (" WHERE " + " AND ".join(where) if where else "") \
              + " ORDER BY last_seen DESC, id DESC LIMIT ?"
        return [self._alert(r) for r in self.all(sql, (*args, int(limit)))]

    def save_soc_alert(self, row: dict) -> None:
        data = dict(row)
        for name in self._ALERT_JSON:
            data[name] = json.dumps(data.get(name) or [], ensure_ascii=False, separators=(",", ":"))
        columns = ("id", "rule", "dedup", "severity", "status", "title", "summary", "category", "hash", "machine",
                   "subject", "count", "first_seen", "last_seen", "assignee", "closed_reason", "closed_at", "notes",
                   "events")
        self.run("INSERT OR REPLACE INTO soc_alerts (%s) VALUES (%s)" % (", ".join(columns), ", ".join("?" * len(columns))),
                 tuple(data.get(c, "") for c in columns))

    def soc_counts(self) -> dict:
        """{status: {severity: n}} for every alert."""
        out: dict = {}
        for r in self.all("SELECT status, severity, COUNT(*) AS n FROM soc_alerts GROUP BY status, severity"):
            out.setdefault(r["status"], {})[r["severity"]] = r["n"]
        return out

    def soc_seen(self, ref: str) -> bool:
        return self.one("SELECT 1 AS x FROM soc_seen WHERE ref=?", (ref,)) is not None

    def mark_soc_seen(self, refs: list) -> None:
        now = time.time()
        with self.lock:
            self.db.executemany("INSERT OR IGNORE INTO soc_seen (ref, ts) VALUES (?, ?)", [(r, now) for r in refs])

    def purge_soc_seen(self, before: float) -> None:
        self.run("DELETE FROM soc_seen WHERE ts<?", (before,))

    def queue_soc(self, connector: str, payload: str) -> None:
        now = time.time()
        self.run("INSERT INTO soc_outbox (connector, created, next_try, payload) VALUES (?, ?, ?, ?)",
                 (connector, now, now, payload))

    def due_soc(self, now: float, limit: int = 50) -> list:
        return self.all("SELECT * FROM soc_outbox WHERE next_try<=? ORDER BY seq ASC LIMIT ?", (now, int(limit)))

    def soc_delivered(self, seq: int) -> None:
        self.run("DELETE FROM soc_outbox WHERE seq=?", (seq,))

    def soc_retry(self, seq: int, tries: int, next_try: float, error: str) -> None:
        self.run("UPDATE soc_outbox SET tries=?, next_try=?, error=? WHERE seq=?", (tries, next_try, error[:300], seq))

    def soc_queue_sizes(self) -> dict:
        return {r["connector"]: r["n"] for r in
                self.all("SELECT connector, COUNT(*) AS n FROM soc_outbox GROUP BY connector")}

    def drop_soc_queue(self, connector: str) -> int:
        return self.run("DELETE FROM soc_outbox WHERE connector=?", (connector,)).rowcount

    def _update(self, table: str, key: str, value, fields: dict, allowed: tuple) -> None:
        names = [n for n in fields if n in allowed]
        if not names:
            return
        sql = "UPDATE %s SET %s WHERE %s=?" % (table, ", ".join(f"{n}=?" for n in names), key)
        self.run(sql, [fields[n] for n in names] + [value])


class _Transaction:
    """BEGIN IMMEDIATE ... COMMIT under the store's lock; rolled back when the block raises."""

    def __init__(self, store: Store):
        self.store = store
        self.outer = False

    def __enter__(self):
        self.store.lock.acquire()
        self.outer = self.store.db.in_transaction
        if not self.outer:
            self.store.db.execute("BEGIN IMMEDIATE")
        return self

    def __exit__(self, kind, value, tb):
        try:
            if not self.outer:
                self.store.db.execute("ROLLBACK" if kind else "COMMIT")
        finally:
            self.store.lock.release()
        return False


def _json(text, default=None):
    try:
        value = json.loads(text) if isinstance(text, str) else None
    except ValueError:
        value = None
    return value if value is not None else ({} if default is None else default)
