"""Audiences: who something is for. One answer for offers, banners, notices and plans.

An audience is one of three things:

    {"kind": "all"}                                           everyone
    {"kind": "groups", "groups": ["ag-...", "edition:security", "state:ended"]}
                                                              everybody who is in at least one of these groups
    {"kind": "person", "device": "", "license": "", "user_id": ""}
                                                              one person: a computer (its device id), a licence
                                                              or an account, at least one of them

Groups are of two kinds:

    named       made by an administrator and filled by hand with accounts, licences and computers
                (id "ag-" and 12 hex digits; tables audience_groups, audience_members)
    automatic   worked out from what the console knows, never filled by hand:
                "edition:<id>"   people whose best licence that has not ended is of this edition
                "state:active"   people with a licence that works now
                "state:ended"    people whose licences have all expired or were revoked
                "state:unpaid"   people without a paid licence: none at all, only the free edition,
                                 or a paid one that has ended

includes() is the one place that answers "is this computer, licence or account part of this
audience?". The most specific audience wins wherever several apply: one person, then a group,
then everyone (rank()).

Showing and paying are not the same question. To show something, the device id that came with a
request is enough. For a price (paying=True) the buyer must be signed in, and a device id that
only came with the request counts only while nobody else is known to own that computer.
"""
from __future__ import annotations

import json
import re

from . import security
from .backend import HASH_RE, MACHINE_RE, Backend, BackendError
from .store import Store, now_iso

GROUP_RE = re.compile(r"ag-[0-9a-f]{12}")
AUTO_RE = re.compile(r"(edition:[a-z]{3,16}|state:(?:active|ended|unpaid))")
USER_RE = re.compile(r"[a-z]{1,4}-[0-9a-f]{12}")
KINDS = ("all", "groups", "person")
MEMBER_KINDS = ("user", "license", "device")
NAME_MAX, ABOUT_MAX = 60, 200
GROUPS_MAX = 10                       # groups in one audience
MEMBERS_AT_ONCE = 2000
STATES = {"state:active": ("Licence works now", "People with a licence that works today."),
          "state:ended": ("Licence has ended", "People whose licences have all run out or were taken back."),
          "state:unpaid": ("No paid licence", "People with the free edition, with a paid licence that has ended, "
                                              "or with no licence.")}
_WORKS = ("active", "cancelled")                  # a cancelled licence works until its period ends
_HELD = _WORKS + ("suspended",)                   # still theirs, so it still says which edition they have
_OVER = ("expired", "revoked")
ALL = {"kind": "all"}
# Two characters that join letters in Indian scripts (and build some emoji). They are not seen
# by themselves; the OS keeps them, so they are allowed wherever other unseen signs are not.
_JOINERS = str.maketrans("", "", "\u200c\u200d")
# What the plans screens of the OS take for an address or a phone number, the same two rules as in
# llm/spectranox_plans.py: a name or a line that fits one of them is not shown there at all.
_OS_ADDRESS_RE = re.compile(
    r"(?i)\b[a-z][a-z0-9+.-]{1,15}\s*:\s*/\s*/|\bwww\s*\.|\b(?:mailto|javascript)\s*:"
    r"|\b\d{1,3}(?:\s*\.\s*\d{1,3}){3}\b"
    r"|[^\W\d_][\w-]*\.(?:[\w-]+\.)*[^\W\d_]{2,24}\b"
    r"|[^\W\d_][\w-]*(?:\s+[.,]\s*|,)[^\W\d_]{2,24}\b"
    r"|[^\W\d_][\w-]*\.\s+(?:com|net|org|info|biz|xyz)\b"
    r"|\bdot\s+(?:com|net|org|in|io|co|info|biz|xyz)\b")
_OS_NUMBER_RE = re.compile(r"\d(?:[ ().-]{0,3}\d){7,}")


class RuleError(BackendError):
    """Something that was entered is not acceptable: one sentence for the administrator, and a
    short code for the page (which field it belongs to)."""

    def __init__(self, message: str, code: str = "bad_request", status: int = 400):
        super().__init__(message, status)
        self.code = code


class AudienceError(RuleError):
    pass


def without_joiners(text: str) -> str:
    """The text as it is checked: without the characters that only join letters."""
    return text.translate(_JOINERS)


def os_refuses(text: str) -> str:
    """Why a plans screen of the OS would leave out this name or line, as the sentence that says
    what to change; "" when it shows it."""
    if _OS_NUMBER_RE.search(text):
        return ("too many digits together. Leave out phone numbers and long dates, or write a date "
                "like 5 January")
    if _OS_ADDRESS_RE.search(text):
        return "it reads like a web address. Put a space after each comma and full stop, and none before it"
    return ""


def plain(value, what: str, limit: int, *, required: bool = True, code: str = "bad_text") -> str:
    """Text that a screen of the OS shows as it is: one line, no markup, no web address."""
    text = " ".join(value.split()) if isinstance(value, str) else ""
    seen = without_joiners(text)
    if not seen.strip():
        if required:
            raise RuleError(f"{what} is missing.", code)
        return ""
    if len(text) > limit:
        raise RuleError(f"{what} can be at most {limit} characters long.", code)
    if not seen.isprintable() or re.search(r"[<>{}\\`]", seen) \
            or re.search(r"(?i)\bwww\.|://|\b[a-z0-9-]+\.(?:com|in|net|org|io|co|info|biz|xyz)\b", seen):
        raise RuleError(f"{what}: use plain words, and no web address or markup.", code)
    return text


def load(text) -> dict:
    """An audience as it was kept (JSON text). Anything unreadable is for nobody."""
    try:
        value = json.loads(text) if isinstance(text, str) else text
    except ValueError:
        value = None
    if isinstance(value, dict) and value.get("kind") in KINDS:
        return value
    return {"kind": "groups", "groups": []}


def dump(audience: dict) -> str:
    return json.dumps(audience, sort_keys=True, separators=(",", ":"))


def rank(audience: dict) -> int:
    """0 for one person, 1 for groups, 2 for everyone: the lowest wins."""
    return {"person": 0, "groups": 1}.get(audience.get("kind"), 2)


def scope(audience: dict) -> str:
    """The word the OS is told: "user", "group" or "all"."""
    return {"person": "user", "groups": "group"}.get(audience.get("kind"), "all")


class Audiences:
    def __init__(self, store: Store, backend: Backend):
        self.store, self.backend = store, backend

    # ------------------------------------------------------------------ named groups
    def groups(self) -> list:
        return self.store.all("SELECT * FROM audience_groups ORDER BY name COLLATE NOCASE, id")

    def group(self, group_id) -> dict | None:
        if not isinstance(group_id, str) or not GROUP_RE.fullmatch(group_id):
            return None
        return self.store.one("SELECT * FROM audience_groups WHERE id=?", (group_id,))

    def members(self, group_id: str) -> list:
        return self.store.all("SELECT kind, ref, added, added_by FROM audience_members WHERE group_id=? "
                              "ORDER BY kind, added, ref", (group_id,))

    def member_counts(self) -> dict:
        out: dict = {}
        for r in self.store.all("SELECT group_id, kind, COUNT(*) AS n FROM audience_members GROUP BY group_id, kind"):
            out.setdefault(r["group_id"], {})[r["kind"]] = r["n"]
        return out

    def _fields(self, raw, old: dict | None) -> dict:
        if not isinstance(raw, dict):
            raise AudienceError("The group could not be read.")
        out = dict(old) if old else {"description": ""}
        if old is None or "name" in raw:
            out["name"] = plain(raw.get("name"), "The name of the group", NAME_MAX, code="bad_name")
        if "description" in raw:
            out["description"] = plain(raw.get("description"), "The description", ABOUT_MAX, required=False,
                                       code="bad_description")
        other = self.store.one("SELECT id FROM audience_groups WHERE name=? COLLATE NOCASE AND id<>?",
                               (out["name"], (old or {}).get("id", "")))
        if other:
            raise AudienceError("Another group already has this name.", "name_taken", 409)
        return out

    def create_group(self, raw, by: str) -> dict:
        with self.store.transaction():
            row = self._fields(raw, None)
            now = now_iso()
            row.update(id=security.new_id("ag"), created=now, created_by=by, updated=now)
            self.store.run("INSERT INTO audience_groups (id, name, description, created, created_by, updated) "
                           "VALUES (:id, :name, :description, :created, :created_by, :updated)", row)
        return self.group(row["id"])

    def change_group(self, group_id: str, raw) -> tuple:
        """(before, after)."""
        with self.store.transaction():
            old = self.group(group_id)
            if not old:
                raise AudienceError("There is no such group.", "not_found", 404)
            new = self._fields(raw, old)
            if (new["name"], new["description"]) == (old["name"], old["description"]):
                raise AudienceError("Nothing to change.", "empty")
            self.store.run("UPDATE audience_groups SET name=?, description=?, updated=? WHERE id=?",
                           (new["name"], new["description"], now_iso(), group_id))
        return old, self.group(group_id)

    def delete_group(self, group_id: str, used_by: list) -> dict:
        """used_by: what still uses the group (names), as the caller found it. A group in use stays."""
        with self.store.transaction():
            old = self.group(group_id)
            if not old:
                raise AudienceError("There is no such group.", "not_found", 404)
            if used_by:
                shown = ", ".join(used_by[:4]) + (" and more" if len(used_by) > 4 else "")
                raise AudienceError(f"This group is still used by: {shown}. End or change those first.", "in_use", 409)
            self.store.run("DELETE FROM audience_members WHERE group_id=?", (group_id,))
            self.store.run("DELETE FROM audience_groups WHERE id=?", (group_id,))
        return old

    def _member(self, item) -> tuple:
        """(kind, ref) of one member as it was sent: {"kind": "user" | "license" | "device", "ref": ...}."""
        kind = item.get("kind") if isinstance(item, dict) else None
        ref = item.get("ref") if isinstance(item, dict) else None
        ref = ref.strip().lower() if isinstance(ref, str) else ""
        pattern = {"user": USER_RE, "license": HASH_RE, "device": MACHINE_RE}.get(kind)
        if pattern is None or not pattern.fullmatch(ref):
            raise AudienceError({"device": "A device id is 24 characters: the digits 0 to 9 and the letters a to f.",
                                 "license": "Choose the licence from the list.",
                                 "user": "Choose the person from the list."}.get(kind, "A member is a person, a "
                                                                                 "licence or a computer."), "bad_member")
        return kind, ref

    def set_members(self, group_id: str, add, remove, by: str) -> tuple:
        """Add and remove members. Returns (added, removed): what really changed."""
        add = add if isinstance(add, list) else []
        remove = remove if isinstance(remove, list) else []
        if not add and not remove:
            raise AudienceError("Nothing to change.", "empty")
        if len(add) + len(remove) > MEMBERS_AT_ONCE:
            raise AudienceError(f"Change at most {MEMBERS_AT_ONCE:,} members at a time.", "too_many")
        added, removed = [], []
        with self.store.transaction():
            if not self.group(group_id):
                raise AudienceError("There is no such group.", "not_found", 404)
            snap = self.backend.snapshot()
            now = now_iso()
            for kind, ref in (self._member(i) for i in add):
                if kind == "user" and not self.store.user(ref):
                    raise AudienceError("There is no such person.", "bad_member")
                if kind == "license" and ref not in snap["licenses"] and ref not in snap["ledger"]:
                    raise AudienceError("There is no such licence.", "bad_member")
                done = self.store.run("INSERT OR IGNORE INTO audience_members (group_id, kind, ref, added, added_by) "
                                      "VALUES (?, ?, ?, ?, ?)", (group_id, kind, ref, now, by))
                if done.rowcount:
                    added.append({"kind": kind, "ref": ref})
            for kind, ref in (self._member(i) for i in remove):
                done = self.store.run("DELETE FROM audience_members WHERE group_id=? AND kind=? AND ref=?",
                                      (group_id, kind, ref))
                if done.rowcount:
                    removed.append({"kind": kind, "ref": ref})
            if not added and not removed:
                raise AudienceError("Nothing to change.", "empty")
            self.store.run("UPDATE audience_groups SET updated=? WHERE id=?", (now, group_id))
        return added, removed

    # ------------------------------------------------------------------ automatic groups
    def automatic(self, editions: dict | None = None) -> list:
        """The groups that are worked out: one per edition, then what follows from the licences."""
        editions = editions if editions is not None else self.backend.editions()
        ranked = sorted(editions, key=lambda k: (editions[k].get("rank") or 0, k))
        out = [{"id": "edition:" + k, "name": self.backend.edition_name(k, editions), "automatic": True,
                "description": "People whose licence is of this edition now."} for k in ranked]
        out += [{"id": k, "name": name, "automatic": True, "description": about} for k, (name, about) in STATES.items()]
        return out

    def group_name(self, group_id: str, editions: dict | None = None) -> str:
        if group_id in STATES:
            return STATES[group_id][0]
        if group_id.startswith("edition:"):
            return self.backend.edition_name(group_id[8:], editions)
        row = self.group(group_id)
        return row["name"] if row else "A removed group"

    def _automatic_of(self, licences, snap: dict, editions: dict) -> set:
        """The automatic groups somebody with these licences is in."""
        states = {}
        for h in licences:
            rec, led = snap["licenses"].get(h), snap["ledger"].get(h)
            rec = rec if isinstance(rec, dict) else None
            led = led if isinstance(led, dict) else None
            if rec is None and led is None:
                continue
            state, _ = self.backend.license_state(rec, led)
            edition = (rec or led).get("edition")
            states[h] = (state, edition if edition in editions else "student")
        out = set()
        if any(state in _WORKS for state, _ in states.values()):
            out.add("state:active")
        elif any(state in _OVER for state, _ in states.values()):
            out.add("state:ended")
        held = [edition for state, edition in states.values() if state in _HELD]
        if held:
            out.add("edition:" + max(held, key=lambda e: (editions[e].get("rank") or 0, e)))
        # A paid licence counts until it has ended (one that is not in the database yet too). While
        # the licence database does not answer nobody is called unpaid: a customer would be taken
        # for a stranger and get a price or a message that is not meant for them.
        paid = any(state not in _OVER and (editions[edition].get("rank") or 0) > 1
                   for state, edition in states.values())
        if not paid and not snap.get("errors"):
            out.add("state:unpaid")
        return out

    # ------------------------------------------------------------------ what was entered
    def clean(self, raw, *, allow_all: bool = True) -> dict:
        """The audience as it will be kept. Raises AudienceError with the sentence to show."""
        if raw is None and allow_all:
            return dict(ALL)
        kind = raw.get("kind") if isinstance(raw, dict) else None
        if kind not in KINDS or (kind == "all" and not allow_all):
            raise AudienceError("Choose who it is for: " + ("everyone, " if allow_all else "")
                                + "some groups, or one person.", "bad_scope")
        if kind == "all":
            return dict(ALL)
        if kind == "groups":
            groups = raw.get("groups")
            if not isinstance(groups, list) or not groups:
                raise AudienceError("Choose at least one group.", "bad_group")
            if len(groups) > GROUPS_MAX:
                raise AudienceError(f"Choose at most {GROUPS_MAX} groups.", "bad_group")
            editions = self.backend.editions()
            for g in groups:
                known = isinstance(g, str) and (
                    (GROUP_RE.fullmatch(g) and self.group(g))
                    or g in STATES or (g.startswith("edition:") and g[8:] in editions))
                if not known:
                    raise AudienceError("One of the chosen groups does not exist any more.", "bad_group")
            return {"kind": "groups", "groups": sorted(set(groups))}
        out = {"kind": "person"}
        for name, pattern, what in (("device", MACHINE_RE, "The device id is 24 characters: the digits "
                                                           "0 to 9 and the letters a to f."),
                                    ("license", HASH_RE, "Choose the licence from the list."),
                                    ("user_id", USER_RE, "Choose the person from the list.")):
            value = raw.get(name)
            value = value.strip().lower() if isinstance(value, str) else ""
            if value and not pattern.fullmatch(value):
                raise AudienceError(what, "bad_target")
            out[name] = value
        if not (out["device"] or out["license"] or out["user_id"]):
            raise AudienceError("Say who it is for: a device id, a licence or a person.", "bad_target")
        if out["user_id"] and not self.store.user(out["user_id"]):
            raise AudienceError("There is no such person.", "bad_target")
        return out

    def words(self, audience: dict, editions: dict | None = None) -> str:
        """For the audit log: "everyone", "one person", "the groups Free Edition, Batch 12"."""
        if audience.get("kind") == "person":
            return "one person"
        if audience.get("kind") == "groups":
            names = [self.group_name(g, editions) for g in audience.get("groups") or []]
            return ("the group " if len(names) == 1 else "the groups ") + ", ".join(names)
        return "everyone"

    def uses(self, audience: dict, group_id: str) -> bool:
        return audience.get("kind") == "groups" and group_id in (audience.get("groups") or [])

    # ------------------------------------------------------------------ who is asking
    def who(self, device: str = "", user_id: str = "", licence: str = "") -> dict:
        """What this server knows about the one who asks: the computer's device id, the licences
        that computer is activated on (or that the account owns), the accounts behind them and the
        automatic groups that follow from those licences.

        device: a device id that came with the request. It is good enough to *show* something
        (the plans screen of that computer), and to give a price made for that computer when
        nobody else is known to own it.
        licence: the licence (its hash) the computer says it runs on. It is believed, for showing
        only, when the console knows the licence and does not know the computer on another one
        (a console that cannot see activations knows no computer at all). Then the computer is
        shown what is for the owner of that licence and for the accounts connected through it, and
        nothing of somebody who had the computer before. Without such a licence a connection
        counts while the computer is not known on other licences only."""
        device = device if isinstance(device, str) and MACHINE_RE.fullmatch(device) else ""
        licence = licence if isinstance(licence, str) and HASH_RE.fullmatch(licence) else ""
        licences, users, devices = set(), set(), set()
        snap = self.backend.snapshot()
        meta = self.store.license_meta()
        links = self.store.device_links()
        acts = snap.get("activations") if isinstance(snap.get("activations"), dict) else {}

        def machines_of(key_hash: str) -> set:
            found = acts.get(key_hash)
            return {str(m) for m in found} if isinstance(found, dict) else set()

        if user_id:
            users.add(user_id)
            licences.update(h for h, m in meta.items() if m.get("user_id") == user_id)
            for (key_hash, machine), link in links.items():
                if link["user_id"] == user_id:
                    devices.add(machine)
            for key_hash in licences:
                devices.update(machines_of(key_hash))
        owners_of_device = set()
        if device:
            on = {key_hash for key_hash in acts if device in machines_of(key_hash)}
            if licence and (licence in snap["licenses"] or licence in snap["ledger"]) and (not on or licence in on):
                on.add(licence)
            now = {licence} & on or on                    # the licence it runs on, or all it is known on
            for key_hash in on:
                owner = (meta.get(key_hash) or {}).get("user_id") or ""
                if owner:
                    owners_of_device.add(owner)
                if not user_id and key_hash in now:
                    licences.add(key_hash)
                    if owner:
                        users.add(owner)
            for (key_hash, machine), link in links.items():
                if machine == device:
                    owners_of_device.add(link["user_id"])
                    if not user_id and (key_hash in now or not now):
                        users.add(link["user_id"])
            if not user_id:
                devices.add(device)
        return {"device": device, "user_id": user_id, "licences": licences, "users": users, "devices": devices,
                "owners_of_device": owners_of_device,
                "automatic": self._automatic_of(licences, snap, self.backend.editions(snap))
                if device or user_id else set()}         # nobody is named: only what is for everyone

    @staticmethod
    def _named(targets: dict, who: dict, paying: bool) -> bool:
        """Is the one who asks one of these accounts, licences or computers?"""
        if targets["users"] & who["users"] or targets["licences"] & who["licences"] \
                or targets["devices"] & who["devices"]:
            return True
        if paying and who["device"] in targets["devices"] and who["user_id"]:
            return not (who["owners_of_device"] - {who["user_id"]})
        return False

    def _targets(self, group_id: str) -> dict:
        out = {"users": set(), "licences": set(), "devices": set()}
        names = {"user": "users", "license": "licences", "device": "devices"}
        for r in self.store.all("SELECT kind, ref FROM audience_members WHERE group_id=?", (group_id,)):
            if r["kind"] in names:
                out[names[r["kind"]]].add(r["ref"])
        return out

    def includes(self, audience: dict, who: dict, paying: bool = False) -> bool:
        """Is this audience for the one who asks (who())? paying: the answer decides a price."""
        kind = audience.get("kind")
        if kind == "all":
            return True
        if paying and not who["user_id"]:
            return False             # a price for some people needs the buyer signed in
        if kind == "person":
            return self._named({"users": {audience.get("user_id")} - {"", None},
                                "licences": {audience.get("license")} - {"", None},
                                "devices": {audience.get("device")} - {"", None}}, who, paying)
        if kind == "groups":
            for g in audience.get("groups") or []:
                if not isinstance(g, str):
                    continue
                if g in who["automatic"]:
                    return True
                if GROUP_RE.fullmatch(g) and self._named(self._targets(g), who, paying):
                    return True
        return False

    # ------------------------------------------------------------------ for a website that keeps its own list
    def expand(self, audience: dict) -> dict:
        """The device ids and licences an audience comes to at this moment: {"devices", "licences"}.
        No names, no e-mail addresses, no phone numbers."""
        snap = self.backend.snapshot()
        acts = snap.get("activations") if isinstance(snap.get("activations"), dict) else {}
        meta = self.store.license_meta()
        licences, devices = set(), set()

        def take_user(user_id: str) -> None:
            who = self.who("", user_id)
            licences.update(who["licences"])
            devices.update(who["devices"])

        def take_licence(key_hash: str) -> None:
            licences.add(key_hash)
            if isinstance(acts.get(key_hash), dict):
                devices.update(str(m) for m in acts[key_hash])

        kind = audience.get("kind")
        if kind == "person":
            if audience.get("user_id"):
                take_user(audience["user_id"])
            if audience.get("license"):
                take_licence(audience["license"])
            if audience.get("device"):
                devices.add(audience["device"])
        elif kind == "groups":
            wanted = set(audience.get("groups") or [])
            for g in wanted:
                if isinstance(g, str) and GROUP_RE.fullmatch(g):
                    t = self._targets(g)
                    for user_id in t["users"]:
                        take_user(user_id)
                    for key_hash in t["licences"]:
                        take_licence(key_hash)
                    devices.update(t["devices"])
            if any(isinstance(g, str) and AUTO_RE.fullmatch(g) for g in wanted):
                editions = self.backend.editions(snap)
                owned: dict = {}
                for h in set(snap["licenses"]) | {h for h in snap["ledger"] if HASH_RE.fullmatch(h)}:
                    owner = (meta.get(h) or {}).get("user_id") or ""
                    owned.setdefault(owner or "licence:" + h, set()).add(h)
                for theirs in owned.values():
                    if self._automatic_of(theirs, snap, editions) & wanted:
                        for h in theirs:
                            take_licence(h)
        return {"devices": sorted(d for d in devices if MACHINE_RE.fullmatch(d)), "licences": sorted(licences)}
