#!/usr/bin/env python3
"""The plans of Spectranox Security OS, read from the website for the screens that show them.

The license screen and Settings show every plan (Free, Security, Ultimate, and any plan the
website adds later) with its price and what it includes, mark the plan this computer has, and
give one button per plan that opens the website. Names, prices and the lines of each plan come
from the website every time, so a price changed there is shown here at the next refresh
(REFRESH_SECONDS).

    answer = fetch()                      # in a background thread: it waits for the network
    if answer["ok"]:
        for card in cards(answer["plans"], current_edition_id, None, licensed, usable):
            ...                           # card["label"], card["price_text"], card["button"], card["url"],
                                          # card["emphasis"]; a line of kind "offline" is a limit, not a gain
                                          # card["offer"]: None, or a lower price that runs for a time
            strip = offer_banner(...)     # one sentence for a strip above the cards ("" without an offer)
    else:
        show(answer["reason"])            # one fixed plain sentence; compare answer["code"], never the text
    answer["banners"], answer["notices"]  # what the website says to this computer (None: it did not answer)
    banners_at(answer["banners"], "plans")                        # the banners of one screen, first one first

Rules this file keeps (docs/PLANS-LIMITS-AND-OLD-VERSIONS.md, "Plans view"; docs/ERROR-MESSAGES.md):
- The request says two things about the computer: the anonymous id of the computer that the
  license check already sends (spectranox_guard.machine_id, 24 hex characters), as the field
  "device" of the address, and, on an activated computer, the fingerprint of its license (32 hex
  characters) as the field "licence", so that the website can pick what is meant for this user or
  the user's group. Nothing else: never the license key, no name, no cookie. fetch(device="",
  licence="") sends not even that.
- An offer (a lower price for a time, for everyone, a group or one user) is believed only when its
  price is lower than the normal price of a plan that is sold, its name is a short clean text
  and its last day has not passed. Any other offer is left out without a word (the detail goes
  to the root-only log) and the normal price is shown.
- https only (plain http only to this computer or the host of a test machine), no redirect to
  another address, at most MAX_BYTES of answer.
- fetch() is back after at most 2 x timeout, whatever the server does (slow headers, a body that
  trickles, redirects): the request runs in a worker that is ended at that moment.
- Nothing the website sends is trusted as text: every name and line is cleaned (clean_text) and
  holds only Latin letters, digits, common punctuation and the rupee sign: no markup, no address,
  no long number, no letter of another script and no character that cannot be seen. A text is
  safe to put into a label as it is; it never holds "<", ">" or "&".
- Banners and notices are messages people write, in any language: they are kept as plain text
  (_message_text), so a screen shows them as text and never as markup. A banner holds no address,
  and its button can do three things only (BANNER_TARGETS). What does not fit its rule is left out
  one by one; the rest of the answer stays.
- A fault never shows as its own text. The answer carries a code and a fixed sentence; the detail
  goes to the root-only detail log.

Standard library only, no GTK. This file decides nothing about a license.
"""
from __future__ import annotations

import datetime
import http.client
import importlib.util
import json
import os
import re
import socket
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

REFRESH_SECONDS = 60            # how often a screen that is open asks again
MAX_BYTES = 512 * 1024          # the largest answer that is read
MAX_PLANS = 6
MAX_LINES = 12
LINE_CHARS = 120
LABEL_CHARS = 60
MAX_PRICE_PAISE = 10 ** 9       # one crore rupees; anything above is not believed
MAX_REDIRECTS = 3
MAX_WAITING = 3                 # requests that may still be waiting somewhere when a new one is asked for
USER_AGENT = "Spectranox"       # the same for every computer
TEST_HOSTS = ("127.0.0.1", "localhost", "10.0.2.2")
OFFER_LABEL_CHARS = 40
OFFER_SCOPES = ("all", "group", "user")
OFFER_ONLY_YOU = "This offer is only for you."
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December")
LINE_KINDS = ("computers", "model", "online", "offline", "scan", "more")
MAX_BANNERS = 6
BANNER_STYLES = ("info", "offer", "warning")
BANNER_PLACES = ("plans", "licence", "desktop")
BANNER_SCOPES = ("all", "group", "user")
BANNER_TARGETS = ("plans", "edition", "notices")
BANNER_TITLE_CHARS, BANNER_TEXT_CHARS, BANNER_LABEL_CHARS = 60, 140, 24
MAX_NOTICES = 20
NOTICE_SEVERITIES = ("info", "warning", "critical")
NOTICE_SCOPES = ("group", "user")
NOTICE_TITLE_CHARS, NOTICE_BODY_CHARS, NOTICE_LABEL_CHARS, NOTICE_URL_CHARS = 120, 2000, 60, 500
INDIA = datetime.timezone(datetime.timedelta(hours=5, minutes=30))    # the last day of an offer is a day there

CODES = ("ok", "offline", "server_problem", "not_available")
REASONS = {
    "ok": "",
    "offline": "The plans could not be loaded. Check the internet connection and try again.",
    "server_problem": ("The plans could not be loaded right now. Nothing is wrong with your computer. "
                       "Try again later, or see the plans on the Spectranox website."),
    "not_available": "The plans cannot be shown here yet. You can see them on the Spectranox website.",
}
BUTTONS = {"current": "Your plan", "upgrade": "Upgrade", "downgrade": "Downgrade", "get": "Get this plan",
           "renew": "Renew"}
# The free (student) edition's acquire button reads "Start For Free".
FREE_BUTTON = "Start For Free"
PRICE_FREE = "Free"
PRICE_ON_REQUEST = "Price on request"

_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
_OFFER_ID_RE = re.compile(r"[a-z0-9-]{1,32}")                  # what an offer's id may be in an address
_DEVICE_RE = re.compile(r"[0-9a-f]{24}")                       # the anonymous id of this computer
_LICENCE_RE = re.compile(r"[0-9a-f]{32}")                      # the fingerprint of this computer's license
_BANNER_ID_RE = re.compile(r"b-[0-9a-f]{12}")
_NOTICE_ID_RE = re.compile(r"tn-[0-9a-f]{12}")
_MOMENT_RE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")
_DATE_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
# what a banner may never hold: a sign of markup or an address (the rule of the Admin Center)
_NOT_IN_BANNER_RE = re.compile(r"(?i)[<>{}\\`]|\bwww\.|://|\b[a-z0-9-]+\.(?:com|in|net|org|io|co|info|biz|xyz)\b")
_PATH_PIECE_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")           # what a plan's id may be in an address
_MARKUP_RE = re.compile(r"<[^<>]{0,400}>|&#?\w{1,32};")
_LETTER = r"[^\W\d_]"
_ADDRESS_RE = re.compile(
    r"(?i)\b[a-z][a-z0-9+.-]{1,15}\s*:\s*/\s*/"                       # scheme://
    r"|\bwww\s*\."                                                     # www.
    r"|\b(?:mailto|javascript)\s*:"
    r"|\b\d{1,3}(?:\s*\.\s*\d{1,3}){3}\b"                              # 10.0.0.1
    rf"|{_LETTER}[\w-]*\.(?:[\w-]+\.)*{_LETTER}{{2,24}}\b"            # name.tld
    rf"|{_LETTER}[\w-]*(?:\s+[.,]\s*|,){_LETTER}{{2,24}}\b"             # name . tld, name ,tld, name,tld
    rf"|{_LETTER}[\w-]*\.\s+(?:com|net|org|info|biz|xyz)\b"             # name. com
    r"|\bdot\s+(?:com|net|org|in|io|co|info|biz|xyz)\b")                # name dot com
# a phone number, an account number, a payment handle: 8 or more digits, also written in groups
_LONG_NUMBER_RE = re.compile(r"\d(?:[ ().-]{0,3}\d){7,}")
_PUNCTUATION = frozenset(" .,:;!?'\"()/+-%*#\u20b9")
_SAME = {"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2013": "-", "\u2014": "-",
         "\u2212": "-", "\u2010": "-", "\u2011": "-", "\u00a0": " ", "\u2022": "*", "\u00d7": "x",
         "\u2044": "/", "\u3002": ".", "\u00b7": "."}
_ASCII_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ASCII_DIGITS = frozenset("0123456789")


def _latin(ch: str) -> bool:
    """Is this letter a to z, or a to z with an accent (e with acute, n with tilde)? Every other
    letter (Cyrillic, Greek, Hebrew, Arabic, Devanagari, and Latin look-alikes such as a dotless
    i) is not: it can be mistaken for another letter or turn the reading direction of a line."""
    if ch in _ASCII_LETTERS:
        return True
    parts = unicodedata.normalize("NFD", ch)
    return (len(parts) > 1 and parts[0] in _ASCII_LETTERS
            and all(unicodedata.category(p) == "Mn" for p in parts[1:]))


# --------------------------------------------------------------------------- #
# Texts from the website
# --------------------------------------------------------------------------- #

def clean_text(value, limit: int) -> str:
    """`value` as a text that is safe to show: Latin letters, digits, common punctuation and the
    rupee sign, single spaces, at most `limit` characters. "" when it is not a text, and "" when
    it holds a letter or a digit of another script (such a text is not shown at all, because a
    look-alike letter or a right-to-left word changes what the rest of it says)."""
    if not isinstance(value, str):
        return ""
    text = unicodedata.normalize("NFKC", value[:limit * 16 + 64])
    out = []
    for ch in text:
        ch = _SAME.get(ch, ch)
        if ch == "&":
            out.append(" and ")
            continue
        cat = unicodedata.category(ch)
        if cat[0] == "L" or cat[0] == "N":
            if not (_latin(ch) if cat[0] == "L" else ch in _ASCII_DIGITS):
                return ""
            out.append(ch)
        elif ch in _PUNCTUATION:
            out.append(ch)
        elif cat[0] in "ZPS" or ch in "\t\n\r":
            out.append(" ")                     # another sign or a picture leaves a space, so that the
                                                # words on its two sides do not grow into one
        # everything else (marks, characters that are not seen) is dropped
    text = " ".join("".join(out).split())
    if len(text) > limit:
        cut = text[:limit]
        if not text[limit].isspace() and " " in cut[int(limit * 0.6):]:
            cut = cut[:cut.rindex(" ")]
        text = cut.rstrip(" ,;:-/(+*#")
    return text


def has_address(text: str) -> bool:
    """Does the text hold a web address, a host name or a mail address? Also one written to slip
    past a reader of addresses: "evil . com", "evil,com", "evil dot com"."""
    return bool(_ADDRESS_RE.search(text))


def has_long_number(text: str) -> bool:
    """Does the text hold 8 or more digits in a row (spaces, dashes, dots and brackets between
    them do not break the row)? That is a phone number or a payment handle, never a plan's line."""
    return bool(_LONG_NUMBER_RE.search(text))


def _shown_text(value, limit: int) -> str:
    """A text of the website as it is shown, or "" when it must not be shown at all."""
    if not isinstance(value, str) or _MARKUP_RE.search(unicodedata.normalize("NFKC", value[:limit * 16 + 64])):
        return ""
    text = clean_text(value, limit)
    return "" if not text or has_address(text) or has_long_number(text) else text


def price_text(paise: int) -> str:
    """749900 -> "₹7,499", 123456789 -> "₹12,34,567.89" (grouped the Indian way)."""
    rupees, rest = divmod(int(paise), 100)
    digits = str(rupees)
    head, tail = digits[:-3], digits[-3:]
    groups = []
    while len(head) > 2:
        groups.insert(0, head[-2:])
        head = head[:-2]
    if head:
        groups.insert(0, head)
    return "\u20b9" + ",".join(groups + [tail]) + (f".{rest:02d}" if rest else "")


def per_text(months: int) -> str:
    """What stands beside a price: "a year", "a month", "for 6 months"."""
    return {12: "a year", 1: "a month"}.get(months, f"for {months} months" if months > 0 else "")


def _int(value, low: int, high: int):
    """`value` when it is a whole number between low and high, else None. True is not a number."""
    return value if type(value) is int and low <= value <= high else None


def _day(value):
    """A day written as "2027-01-05" as a date, else None."""
    m = _DATE_RE.fullmatch(value) if isinstance(value, str) else None
    if not m:
        return None
    try:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def ends_text(ends, today=None) -> str:
    """"Ends 5 January" for the last day of an offer; the year is added when that day is more
    than half a year away. "" when there is no last day."""
    if not isinstance(ends, datetime.date):
        return ""
    text = f"Ends {ends.day} {MONTHS[ends.month - 1]}"
    if isinstance(today, datetime.date) and (ends - today).days > 180:
        text += f" {ends.year}"
    return text


def _offer(raw, plan_id, plan_label, price, for_sale, today):
    """(the offer of a plan as this file hands it on, "") or (None, why it is not shown).

    `price` is the normal price of the plan in paise (None when it has none), `today` the day
    it is (a datetime.date; None when the caller does not say, and then an offer with a last
    day cannot be checked and is left out)."""
    if not isinstance(raw, dict):
        return None, "not an offer"
    oid = raw.get("id")
    if not isinstance(oid, str) or not _OFFER_ID_RE.fullmatch(oid):
        return None, "its id cannot be used"
    if price is None or not for_sale:
        return None, "the plan is free or not sold here"
    cut = _int(raw.get("price_paise"), 1, MAX_PRICE_PAISE)
    if cut is None or cut >= price:
        return None, "its price is not a whole number below the normal price"
    label = _shown_text(raw.get("label"), OFFER_LABEL_CHARS)
    if not label:
        return None, "its name cannot be shown"
    scope = raw.get("scope", "all")
    if not isinstance(scope, str) or scope not in OFFER_SCOPES:
        return None, "it does not say who it is for"
    ends = None
    if raw.get("ends") is not None:
        ends = _day(raw.get("ends"))
        if ends is None:
            return None, "its last day is not a date"
        if not isinstance(today, datetime.date):
            return None, "its last day cannot be checked (the day it is was not given)"
        if ends < today:
            return None, "it has ended"
    shown = {"id": oid, "label": label, "price_text": price_text(cut), "was_text": price_text(price),
             "ends_text": ends_text(ends, today), "save_text": "Save " + price_text(price - cut),
             "save_paise": price - cut, "scope": scope, "ends": ends.isoformat() if ends else ""}
    shown["banner"] = _banner(shown, plan_label)
    return shown, ""


def _banner(offer, plan_label) -> str:
    """The one sentence above the cards: "New Year offer: Security Edition for ₹4,999. Ends 5 January."."""
    text = f"{offer['label'].rstrip(' .:;,!?')}: {plan_label} for {offer['price_text']}."
    if offer["ends_text"]:
        text += f" {offer['ends_text']}."
    if offer["scope"] == "user":
        text += " " + OFFER_ONLY_YOU
    return text


# --------------------------------------------------------------------------- #
# Messages from the website: banners and notices
# --------------------------------------------------------------------------- #

def _message_text(value, limit: int, lines: bool = False) -> str:
    """A message as plain text, in any language, or "" when it cannot be shown: not a text, empty
    or longer than `limit`. Characters that are not seen, that turn the reading direction or that
    pile up on one letter are taken out. `lines` keeps the line breaks (a notice)."""
    if not isinstance(value, str) or len(value) > limit:
        return ""
    out, marks = [], 0
    for ch in value.replace("\r\n", "\n").replace("\r", "\n"):
        cat = unicodedata.category(ch)
        if cat in ("Mn", "Me"):
            marks += 1
            if marks > 3 or not out:
                continue
        elif ch not in "\u200c\u200d":                 # these two join letters in Indian languages
            marks = 0
            if ch == "\n" and lines:
                pass
            elif cat[0] == "Z" or ch in "\n\t":
                ch = " "
            elif cat[0] == "C":
                continue
        out.append(ch)
    rows = [" ".join(row.split()) for row in "".join(out).split("\n")]
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(rows)).strip()
    return text if text.strip("\u200c\u200d \n") else ""


def _choice(value, allowed) -> bool:
    return isinstance(value, str) and value in allowed


def _moment(value) -> bool:
    """Is this a real moment written as "2026-12-27T10:00:00Z"?"""
    m = _MOMENT_RE.fullmatch(value) if isinstance(value, str) else None
    return bool(m and _day(m.group(1)) and int(m.group(2)) < 24 and int(m.group(3)) < 60 and int(m.group(4)) < 60)


def _button(raw):
    """The button of a banner, or None when it would do anything but the three things it may."""
    if not isinstance(raw, dict) or not _choice(raw.get("target"), BANNER_TARGETS):
        return None
    label = _message_text(raw.get("label"), BANNER_LABEL_CHARS)
    if not label or _NOT_IN_BANNER_RE.search(label):
        return None
    out = {"label": label, "target": raw["target"]}
    if raw["target"] == "edition":
        edition = raw.get("edition")
        if not isinstance(edition, str) or not _ID_RE.fullmatch(edition):
            return None
        out["edition"] = edition
    return out


def _read_banner(raw):
    """(a banner as this file hands it on, "") or (None, why it is left out)."""
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not _BANNER_ID_RE.fullmatch(raw["id"]):
        return None, "its id cannot be used"
    title = _message_text(raw.get("title"), BANNER_TITLE_CHARS)
    text = _message_text(raw.get("text"), BANNER_TEXT_CHARS)
    if not title or not text or _NOT_IN_BANNER_RE.search(title) or _NOT_IN_BANNER_RE.search(text):
        return None, "its words cannot be shown"
    if not _choice(raw.get("style"), BANNER_STYLES) or not _choice(raw.get("scope", "all"), BANNER_SCOPES):
        return None, "its style or who it is for is not known"
    given = raw.get("places")
    if not isinstance(given, list) or not given or not all(_choice(p, BANNER_PLACES) for p in given):
        return None, "its places are not known"
    ends = raw.get("ends")
    if ends not in (None, "") and _day(ends) is None:
        return None, "its last day is not a date"
    return {"id": raw["id"], "title": title, "text": text, "style": raw["style"],
            "places": [p for p in BANNER_PLACES if p in given], "ends": ends or "", "scope": raw.get("scope", "all"),
            "button": _button(raw.get("button"))}, ""


def _read_notice(raw):
    """(a notice as this file hands it on, "") or (None, why it is left out). Whether its address
    may become a button is decided where it is shown (the signed list of trusted hosts)."""
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not _NOTICE_ID_RE.fullmatch(raw["id"]):
        return None, "its id cannot be used"
    title = _message_text(raw.get("title"), NOTICE_TITLE_CHARS)
    body = _message_text(raw.get("body"), NOTICE_BODY_CHARS, lines=True)
    if not title or not body:
        return None, "its words cannot be shown"
    if not _choice(raw.get("severity"), NOTICE_SEVERITIES) or not _choice(raw.get("scope", "user"), NOTICE_SCOPES):
        return None, "its kind or who it is for is not known"
    expires = raw.get("expires")
    if not _moment(raw.get("created")) or (expires is not None and not _moment(expires)):
        return None, "its time is not a time"
    out = {"id": raw["id"], "title": title, "body": body, "severity": raw["severity"], "created": raw["created"],
           "expires": expires, "popup": raw.get("popup") is True, "scope": raw.get("scope", "user")}
    url = raw.get("url")
    if isinstance(url, str) and len(url) <= NOTICE_URL_CHARS and (_origin(url) or ("",))[0] == "https":
        out["url"] = url
        out["url_label"] = _message_text(raw.get("url_label"), NOTICE_LABEL_CHARS)
    return out, ""


def _read_all(raw, read, most: int, what: str, notes) -> list:
    out, ids = [], set()
    for item in raw[:200] if isinstance(raw, list) else []:
        got, why = read(item)
        if got is None:
            if isinstance(notes, list):
                notes.append(f"a {what} is not shown: {why}")
        elif got["id"] not in ids and len(out) < most:
            ids.add(got["id"])
            out.append(got)
    return out


def read_banners(raw, notes=None) -> list:
    """The banners of a decoded answer in their order, at most MAX_BANNERS; [] for anything else."""
    return _read_all(raw, _read_banner, MAX_BANNERS, "banner", notes)


def read_notices(raw, notes=None) -> list:
    """The notices of a decoded answer in their order, at most MAX_NOTICES; [] for anything else."""
    return _read_all(raw, _read_notice, MAX_NOTICES, "notice", notes)


def banners_at(banners, place: str, today=None) -> list:
    """The banners that one screen shows now ("plans", "licence" or "desktop"): not one whose last
    day has passed (`today`, a datetime.date; None takes the day it is in India)."""
    today = today if isinstance(today, datetime.date) else india_today()
    return [b for b in read_banners(banners) if place in b["places"] and (not b["ends"] or _day(b["ends"]) >= today)]


def india_today():
    """The day it is in India, by the clock of this computer."""
    return datetime.datetime.now(INDIA).date()


OFFER_CARD_FIELDS = ("label", "price_text", "was_text", "ends_text", "save_text", "save_paise", "scope", "banner")


def _card_offer(plan, today=None):
    """The offer of a plan as a card carries it, or None: no offer, or one whose last day has
    passed since the plans were read (`today`, a datetime.date, when the caller says it)."""
    offer = plan.get("offer")
    if not isinstance(offer, dict) or not plan.get("for_sale") or plan.get("free") is True:
        return None
    if isinstance(today, datetime.date) and offer.get("ends"):
        ends = _day(offer.get("ends"))
        if ends is None or ends < today:
            return None
    try:
        return {key: offer[key] for key in OFFER_CARD_FIELDS}
    except KeyError:
        return None


def offer_banner(cards) -> str:
    """The sentence for the strip above the cards, from the best offer among them (the one
    that saves the most money; the first of them when two save the same), or "" when no card
    has an offer."""
    best = None
    for card in cards if isinstance(cards, (list, tuple)) else ():
        offer = card.get("offer") if isinstance(card, dict) else None
        if not isinstance(offer, dict) or not isinstance(offer.get("banner"), str) or not offer["banner"]:
            continue
        saved = offer.get("save_paise")
        saved = saved if type(saved) is int else 0
        if best is None or saved > best[0]:
            best = (saved, offer["banner"])
    return best[1] if best else ""


def _plan(raw, today=None, notes=None):
    """One plan of the website as this file hands it on, or None when it cannot be shown.
    `notes`, a list, gets one line for an offer that is left out."""
    if not isinstance(raw, dict):
        return None
    pid = raw.get("id")
    rank = _int(raw.get("rank"), 0, 1000)
    label = _shown_text(raw.get("label"), LABEL_CHARS)
    if not isinstance(pid, str) or not _ID_RE.fullmatch(pid) or rank is None or not label:
        return None
    free = raw.get("free") is True
    price = None if free else _int(raw.get("price_paise"), 1, MAX_PRICE_PAISE)
    months = _int(raw.get("months"), 1, 120) or 0
    lines, seen = [], set()
    for row in raw.get("lines") if isinstance(raw.get("lines"), list) else []:
        if len(lines) >= MAX_LINES:
            break
        if isinstance(row, str):                                # a line without a kind
            row = {"text": row}
        if not isinstance(row, dict):
            continue
        text = _shown_text(row.get("text"), LINE_CHARS)
        if text and text not in seen:
            seen.add(text)
            kind = row.get("kind")
            lines.append({"kind": kind if isinstance(kind, str) and kind in LINE_KINDS else "more", "text": text})
    for_sale = raw.get("for_sale") is True and price is not None
    offer = None
    if raw.get("offer") is not None:
        offer, why = _offer(raw.get("offer"), pid, label, price, for_sale, today)
        if offer is None and isinstance(notes, list):
            notes.append(f"the offer of {pid} is not shown: {why}")
    return {"id": pid, "label": label, "rank": rank, "free": free,
            # a plan without a price that can be believed is not sold from here: its button
            # opens the plans page of the website, where the real price stands
            "for_sale": for_sale, "offer": offer,
            "price_text": PRICE_FREE if free else PRICE_ON_REQUEST if price is None else price_text(price),
            "per_text": "" if free or price is None else per_text(months),
            "lines": lines}


def read_plans(editions, today=None, notes=None) -> list:
    """The plans of a decoded answer, at most MAX_PLANS, in the order the website gives them (its
    number "order"; without one the rank counts), then by rank, then by name.

    `today` (a datetime.date) is the day it is, for the last day of an offer; this function
    never asks the clock itself. Without it an offer that has a last day is left out. `notes`,
    a list, gets one line for every offer that is left out (for the root-only log)."""
    plans, ids = [], set()
    for raw in editions[:50] if isinstance(editions, list) else []:
        plan = _plan(raw, today, notes)
        if plan and plan["id"] not in ids:
            ids.add(plan["id"])
            order = _int(raw.get("order"), 0, 1000)
            plans.append((plan["rank"] if order is None else order, plan["rank"], plan["label"], plan))
    plans.sort(key=lambda row: row[:3])
    return [row[3] for row in plans[:MAX_PLANS]]


# --------------------------------------------------------------------------- #
# The request
# --------------------------------------------------------------------------- #

def _load_sibling(name: str):
    """Load a Spectranox runtime module by file path, once per process."""
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox"):
        path = os.path.join(base, name + ".py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(mod)
                sys.modules[name] = mod
            except BaseException:
                sys.modules.pop(name, None)
                raise
            return mod
    raise ImportError(f"Spectranox module not found: {name}")


def _detail(code: str, detail: str) -> None:
    """Keep the detail of a fault for root (the root-only detail log). Never raises."""
    try:
        _load_sibling("spectranox_guard").detail_log("plans", code, detail)
    except Exception:
        pass


def _exc_text(exc) -> str:
    """Kind and text of an exception, for the detail log only."""
    return f"{type(exc).__name__}: {exc}"


def _endpoints() -> dict:
    """The addresses of the OS (spectranox_control.endpoints()); {} when they cannot be read."""
    try:
        got = _load_sibling("spectranox_control").endpoints()
        return got if isinstance(got, dict) else {}
    except Exception as exc:
        _detail("not_available", "the addresses could not be read: " + _exc_text(exc))
        return {}


def _origin(url):
    """(scheme, host, port) of an address this file may ask or open, else None: https, or plain
    http to this computer or the host of a test machine; no name or password inside."""
    if not isinstance(url, str) or not url or len(url) > 400:
        return None
    if any(ord(ch) <= 32 or ord(ch) >= 127 or ch in "\\<>\"'`{}|^" for ch in url):
        return None
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if not host or parts.username is not None or parts.password is not None:
        return None
    if scheme == "https" or (scheme == "http" and host in TEST_HOSTS):
        return scheme, host, port or (443 if scheme == "https" else 80)
    return None


class _Refused(Exception):
    """The answer is not taken (a redirect to another address, too many redirects)."""


class _TookTooLong(OSError):
    """The request was ended because its time was over."""


class _Call:
    """One request: its last moment and the connections it opened, so that fetch() can end it
    from outside however slowly the other side sends."""

    def __init__(self, deadline: float):
        self.deadline = deadline
        self.lock = threading.Lock()
        self.handles: list = []
        self.ended = False
        self.dropped = False                     # fetch() is back already: the result is for nobody
        self.done = threading.Event()
        self.result = None

    def connect(self, address, timeout=None, source_address=None):
        """In place of socket.create_connection for this request. No try to connect lasts past
        the deadline, and a second handle of every connection is kept: end() shuts the connection
        through it, which wakes a read that waits on it (also below TLS)."""
        host, port = address[0], address[1]
        last = None
        for family, kind, proto, _name, where in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
            left = self.deadline - time.monotonic()
            if self.ended or left <= 0:
                raise _TookTooLong("the answer took too long")
            wait = timeout if isinstance(timeout, (int, float)) and timeout > 0 else left
            sock = handle = None
            try:
                sock = socket.socket(family, kind, proto)
                sock.settimeout(min(wait, left))
                sock.connect(where)
                sock.settimeout(wait)
                handle = sock.dup()
            except OSError as exc:
                last = exc
                if sock is not None:
                    sock.close()
                continue
            with self.lock:
                if not self.ended:
                    self.handles.append(handle)
                    return sock
            handle.close()
            sock.close()
            raise _TookTooLong("the answer took too long")
        raise last if last is not None else OSError("no address for the host")

    def end(self) -> None:
        """Shut and let go of every connection of this request. Safe to call twice."""
        with self.lock:
            self.ended = True
            handles, self.handles = self.handles, []
        for handle in handles:
            try:
                handle.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                handle.close()
            except OSError:
                pass


def _connection(base, call):
    def make(host, **kw):
        conn = base(host, **kw)
        conn._create_connection = call.connect
        return conn
    return make


class _Http(urllib.request.HTTPHandler):
    def __init__(self, call):
        super().__init__()
        self._call = call

    def http_open(self, req):
        return self.do_open(_connection(http.client.HTTPConnection, self._call), req)


class _Https(urllib.request.HTTPSHandler):
    def __init__(self, call):
        super().__init__()
        self._call = call

    def https_open(self, req):
        context = getattr(self, "_context", None)
        extra = {"context": context} if context is not None else {}
        return self.do_open(_connection(http.client.HTTPSConnection, self._call), req, **extra)


class _SameAddressOnly(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if _origin(newurl) is None or _origin(newurl) != _origin(req.full_url):
            raise _Refused(f"redirect ({code}) from {req.full_url} to another address: {str(newurl)[:300]}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener(origin, call):
    handlers = [_SameAddressOnly(), _Http(call), _Https(call)]
    if origin[1] in TEST_HOSTS:
        handlers.append(urllib.request.ProxyHandler({}))       # a test address is never asked through a proxy
    return urllib.request.build_opener(*handlers)


def _answer(code: str, plans=None, said=None) -> dict:
    said = said or {}
    return {"ok": code == "ok", "code": code, "reason": REASONS[code], "plans": plans or [],
            "banners": said.get("banners"), "notices": said.get("notices"), "fetched": int(time.time())}


def _fail(code: str, detail: str, said=None) -> dict:
    _detail(code, detail)
    return _answer(code, said=said)


def _why(code: str, detail: str, plans=None, said=None) -> tuple:
    """What a request came to: the code, the detail for the root-only log, the plans, and the
    messages of the website (None, for both or for one kind, when nothing that can be believed
    came back)."""
    return code, detail, plans, said


_WAITING_LOCK = threading.Lock()
_WAITING: set = set()            # the requests of this program that have not ended yet


def waiting() -> int:
    """How many requests of this program have not ended yet (never more than MAX_WAITING)."""
    with _WAITING_LOCK:
        return len(_WAITING)


def own_device() -> str:
    """The anonymous id of this computer, the one the license check sends (24 hex characters),
    or "" when it cannot be read."""
    try:
        got = _load_sibling("spectranox_guard").machine_id()
        return got if isinstance(got, str) and _DEVICE_RE.fullmatch(got) else ""
    except Exception as exc:
        _detail("ok", "the id of this computer could not be read: " + _exc_text(exc))
        return ""


def own_licence() -> str:
    """The fingerprint of the license this computer is activated with (32 hex characters; never the
    key itself), or "" when there is none or it cannot be read."""
    try:
        got = _load_sibling("spectranox_control")._active_key_hash()
        return got if isinstance(got, str) and _LICENCE_RE.fullmatch(got) else ""
    except Exception as exc:
        _detail("ok", "the license of this computer could not be read: " + _exc_text(exc))
        return ""


def ask_address(url, device, licence="") -> str:
    """The address that is asked: `url` with "device=<id>" and "licence=<fingerprint>" added to its
    question part. One that has not its exact shape (24 and 32 hex characters) is left away."""
    if "#" in url:
        return url
    for name, value, shape in (("device", device, _DEVICE_RE), ("licence", licence, _LICENCE_RE)):
        if isinstance(value, str) and shape.fullmatch(value):
            url += ("&" if "?" in url else "?") + name + "=" + value
    return url


def fetch(endpoints=None, timeout=10.0, opener=None, today=None, device=None, licence=None) -> dict:
    """Ask the website for the plans. Waits for the network: call it from a background thread.

    `today` (a datetime.date) is the day it is, for the last day of an offer; None takes the
    day the website says it is, else the day in India by this computer's clock. `device` is the
    anonymous id of this computer that is sent so that the website can pick what is made for this
    user: None sends the id the license check sends (own_device), "" sends none. `licence` is the
    fingerprint of its license: None sends the one it is activated with (own_licence), "" none.

    Returns {"ok", "code", "reason", "plans", "banners", "notices", "fetched"}: banners and notices
    are lists (read_banners, read_notices) whenever the website answered, also when it has no plans
    to show, and None when it did not. code is "ok", "offline" (nothing
    answered, or not in time), "server_problem" (something answered, but not with a list of
    plans) or "not_available" (the plans are not published at this address, or are switched
    off); reason is the fixed sentence of the code ("" when ok); plans is in the order of
    the website and empty unless ok.

    It is back after at most 2 x timeout, whatever the other side does: the request runs in a
    worker, and when the time is over its connections are shut and the answer is "offline".
    Never raises."""
    try:
        return _fetch(endpoints, timeout, opener, today, device, licence)
    except Exception as exc:                                   # a fault of this file: still no raw text
        return _fail("server_problem", "unexpected: " + _exc_text(exc))


def _fetch(endpoints, timeout, opener, today=None, device=None, licence=None) -> dict:
    start = time.monotonic()
    ep = endpoints if isinstance(endpoints, dict) else _endpoints()
    url = ep.get("plans_api")
    origin = _origin(url)
    if origin is None:
        return _fail("not_available", f"no usable address for the plans: {str(url)[:300]!r}")
    asked = ask_address(url, own_device() if device is None else device,
                        own_licence() if licence is None else licence)
    if _origin(asked) != origin:
        asked = url
    try:
        timeout = min(max(float(timeout), 0.2), 60.0)
    except (TypeError, ValueError):
        timeout = 10.0
    if timeout != timeout:                                      # not a number
        timeout = 10.0
    spare = min(1.0, 0.3 * timeout)             # kept back for ending the request and coming back
    call = _Call(start + 2 * timeout - spare)

    def work():
        try:
            call.result = _ask(asked, origin, timeout, opener, call, today, shown=url)
        except Exception as exc:
            call.result = _why("server_problem", "unexpected: " + _exc_text(exc))
        finally:
            call.end()
            with _WAITING_LOCK:
                _WAITING.discard(call)
            call.done.set()

    with _WAITING_LOCK:
        busy = len(_WAITING) >= MAX_WAITING
        if not busy:
            _WAITING.add(call)
    if busy:
        # Earlier requests were given up and still wait somewhere they cannot be woken (a name
        # that does not resolve). Nothing answers there, so no further one is started.
        return _fail("offline", f"no_answer: GET {url}: {MAX_WAITING} earlier requests have not ended yet")
    try:
        threading.Thread(target=work, name="spectranox-plans", daemon=True).start()
    except Exception:
        with _WAITING_LOCK:
            _WAITING.discard(call)
        raise
    if not call.done.wait(max(0.0, call.deadline - time.monotonic())):
        call.dropped = True
        call.end()                                              # wakes the worker: it ends by itself
        call.done.wait(spare / 2)
        return _fail("offline", f"no_answer: GET {url}: no complete answer within {2 * timeout - spare:.1f} s")
    code, detail, plans, said = call.result
    if code != "ok":
        return _fail(code, detail, said)
    if detail:
        _detail("ok", detail)
    return _answer("ok", plans, said)


def _ask(url, origin, timeout, opener, call, today=None, shown=None) -> tuple:
    """The request itself, in the worker. Returns _why(...); writes nothing to the log.
    `shown` is the address as the detail log names it (without the id of the computer and the
    fingerprint of its license)."""
    req = urllib.request.Request(url, method="GET", headers={
        "User-Agent": USER_AGENT, "Accept": "application/json", "Cache-Control": "no-cache"})
    url = shown or url
    try:
        with (opener or _opener(origin, call)).open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            final = resp.geturl()
            kind = str(resp.headers.get("Content-Type", ""))[:80]
            raw = b""
            while len(raw) <= MAX_BYTES:
                if call.ended or time.monotonic() > call.deadline:
                    raise _TookTooLong("the answer took too long")
                piece = resp.read(min(16384, MAX_BYTES + 1 - len(raw)))
                if not piece:
                    break
                raw += piece
    except urllib.error.HTTPError as exc:
        # 404: nothing is published at this address (the state until the website is uploaded).
        with exc:                                               # closes the reply
            return _why("not_available" if exc.code == 404 else "server_problem",
                        f"http_error: GET {url}: HTTP {exc.code}, {str(exc.headers.get('Content-Type', ''))[:80]}")
    except _Refused as exc:
        return _why("server_problem", "redirect: " + _exc_text(exc))
    except http.client.HTTPException as exc:                    # something answered, not as a web server does
        return _why("offline" if call.ended else "server_problem", f"bad_reply: GET {url}: {_exc_text(exc)}")
    except (urllib.error.URLError, OSError) as exc:             # nothing answered, or not in time
        return _why("offline", f"no_answer: GET {url}: {_exc_text(exc)}")
    where = f"GET {url}: HTTP {status}, {kind}, {len(raw)} bytes"
    if _origin(final) != origin:
        return _why("server_problem", f"redirect: {where}, answered from another address: {str(final)[:300]}")
    if status != 200:
        return _why("server_problem", f"http_status: {where}")
    if len(raw) > MAX_BYTES:
        return _why("server_problem", f"too_large: {where} (more than {MAX_BYTES} are not read)")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        return _why("server_problem", f"not_json: {where}, begins {raw[:80]!r}; {_exc_text(exc)}")
    if not isinstance(data, dict) or data.get("success") is not True:
        return _why("server_problem", f"wrong_shape: {where}, begins {raw[:80]!r}")
    notes: list = []
    said = {}
    for name, read in (("banners", read_banners), ("notices", read_notices)):
        given = data.get(name, [])                              # an older website does not send them: none
        said[name] = read(given, notes) if isinstance(given, list) else None    # damaged: not answered
        if said[name] is None:
            notes.append(f"the {name} are not a list")
    unsaid = "".join("; " + note for note in notes[:MAX_PLANS])
    if data.get("enabled") is False:
        return _why("not_available", f"switched_off: {where}{unsaid}", said=said)
    editions = data.get("editions")
    if not isinstance(editions, list):
        return _why("server_problem", f"wrong_shape: {where}, no list of plans{unsaid}", said=said)
    if not editions:
        return _why("not_available", f"no_plans: {where}{unsaid}", said=said)
    if not isinstance(today, datetime.date):
        today = _day(data.get("today")) or india_today()
    offers: list = []
    plans = read_plans(editions, today, offers)
    if not plans:
        return _why("server_problem", f"wrong_shape: {where}, none of {len(editions)} plans can be shown{unsaid}",
                    said=said)
    left_out = ""
    if len(plans) < min(len(editions), MAX_PLANS):
        left_out = f"left_out: {where}, {len(editions) - len(plans)} of {len(editions)} plans cannot be shown"
    notes = offers[:MAX_PLANS] + notes[:MAX_PLANS]
    if notes:
        left_out = "; ".join([left_out or f"{'offers' if offers else 'messages'}: {where}"] + notes)
    return _why("ok", left_out, plans, said)


# --------------------------------------------------------------------------- #
# The cards of a screen
# --------------------------------------------------------------------------- #

def _page(url) -> str:
    return url if _origin(url) is not None else ""


def buy_address(buy_page, plan_id, offer_id="") -> str:
    """The page of the website that sells one plan, or "" when it cannot be built safely.

    With the id of an offer (lower-case letters, digits and "-" only) the address ends in
    "?offer=<id>", so that the website charges the price of the offer; an id of another shape
    is left away and the address is the one without an offer.

    The id becomes exactly one piece of the path (letters, digits, "-" and "_" only) and never a
    part of the host name: "https://spectranox.in" + "fo" is https://spectranox.in/fo, not
    spectranox.info. A buy_page without a path gets "/", one that does not end in "/" gets one.
    A buy_page with a question mark or a "#" part, or an id of another shape, gives ""."""
    if _origin(buy_page) is None or not isinstance(plan_id, str) or not _PATH_PIECE_RE.fullmatch(plan_id):
        return ""
    parts = urllib.parse.urlsplit(buy_page)
    if parts.query or parts.fragment or "?" in buy_page or "#" in buy_page:
        return ""
    path = parts.path if parts.path.endswith("/") else parts.path + "/"
    url = f"{parts.scheme}://{parts.netloc}{path}{plan_id}"
    if isinstance(offer_id, str) and _OFFER_ID_RE.fullmatch(offer_id):
        url += "?offer=" + offer_id
    return url if _origin(url) == _origin(buy_page) else ""


def cards(plans, current_id, endpoints=None, licensed=True, usable=True, today=None, current_rank=None) -> list:
    """One card for each plan, with the button it gets on this computer.

    current_id is the id of the edition this computer has (None when there is none). licensed
    False (no license on this computer) or an id the website does not list makes every card
    "Get this plan". A plan in use that the website hides has no card; with its rank
    (`current_rank`) the others still get "Upgrade" and "Downgrade".

    usable False says the license is there but has run out or was taken back:
    its plan then gets "Renew" (action "renew", current True) and opens the page that sells it.
    The button of a plan in use is not active (url ""). A plan that is for sale opens its own
    page of the website (buy_address), every other plan the plans page.

    "emphasis" is True for at most one card, the one a screen draws as the main choice: the plan
    to renew; else the next plan above the one in use (none when the highest is in use); without
    a license the lowest plan that is for sale. A "Downgrade" card is never the main choice.
    Every line keeps its "kind"; kind "offline" is a limit and is drawn with a neutral dot.

    "offer" is None, or the offer that runs on the plan: {"label", "price_text" (the lower
    price), "was_text" (the normal price), "ends_text" ("Ends 5 January", "" without a last
    day), "save_text" ("Save ₹2,500"), "save_paise", "scope" ("all", "group" or "user"), "banner" (the
    sentence for the strip above the cards, see offer_banner)}. The card's own "price_text"
    stays the normal price. The address of a plan with an offer carries the id of the offer.
    `today` (a datetime.date), when given, leaves out an offer whose last day has passed since
    the plans were read."""
    ep = endpoints if isinstance(endpoints, dict) else _endpoints()
    plans_page = _page(ep.get("plans_url"))
    plans = [p for p in plans if isinstance(p, dict)] if isinstance(plans, list) else []
    mine = None
    if licensed and isinstance(current_id, str):
        mine = next((p for p in plans if p.get("id") == current_id), None)
        if mine is None and current_id and usable and _int(current_rank, 0, 1000) is not None:
            mine = {"id": current_id, "rank": current_rank}      # in use, and hidden on the website
    renew = mine is not None and not usable
    if renew:
        main = mine
    elif mine is not None:
        main = min((p for p in plans if p["rank"] > mine["rank"]), key=lambda p: p["rank"], default=None)
    else:
        main = min((p for p in plans if p.get("for_sale")), key=lambda p: p["rank"], default=None)
    out = []
    for p in plans:
        if mine is None:
            action = "get"
        elif p["id"] == mine["id"]:
            action = "renew" if renew else "current"
        elif p["rank"] > mine["rank"]:
            action = "upgrade"
        elif p["rank"] < mine["rank"]:
            action = "downgrade"
        else:
            action = "get"
        offer = _card_offer(p, today)
        offer_id = p["offer"]["id"] if offer else ""
        url = ""
        if action != "current":
            own = buy_address(ep.get("buy_page"), p["id"], offer_id) if p.get("for_sale") else ""
            url = own or plans_page
        is_free = p.get("free") is True
        button = FREE_BUTTON if (is_free and action == "get") else BUTTONS[action]
        out.append({"id": p["id"], "label": p["label"], "price_text": p["price_text"], "per_text": p["per_text"],
                    "lines": [dict(line) for line in p["lines"]], "current": action in ("current", "renew"),
                    "action": action, "button": button, "url": url, "free": is_free, "offer": offer,
                    "emphasis": p is main})            # never a plan below the one in use
    return out
