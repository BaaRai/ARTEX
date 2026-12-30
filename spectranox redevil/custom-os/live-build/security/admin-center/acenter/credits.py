"""Credits: what costs them, and charging a licence for one use.

Every licence has a balance of credits. An administrator can give an AI tool or a feature a price,
for every edition and for one edition (whose own entry wins; 0 there means "included in this
edition"). The prices are part of the signed configuration:

    prices                      {"tools": {name: credits}, "features": {name: credits}}
    editions.<id>.prices        the same, for one edition

so a device can show them and knows they come from the vendor.

A device asks this server to charge its licence for one use (device API,
/device/v1/credits/spend). Rules this module keeps:

  * The price is worked out here, from this server's own copy of the configuration and the
    licence record. What a device says about a price or a balance is never used.
  * A device proves its licence the way it does for accounts (a token derived from the key), and
    the licence database must hold that machine's activation. A blocked machine, a suspended,
    revoked or expired licence is not charged and gets a refusal.
  * One use is charged once: a request names its use (nonce), and the same request again gets
    the first answer. The balance never goes below nothing: when it does not cover the price the
    answer is a refusal that says how much is needed.

What a price can reach: the AI assistant asks before it runs a priced tool, and the features that
are priced here have one place where a use starts (FEATURES below). A tool that somebody runs by
hand in a terminal is not charged.
"""
from __future__ import annotations

import re
import threading
from datetime import datetime, timedelta, timezone

from . import layers, security
from .backend import HASH_RE, MACHINE_RE, Backend, BackendError
from .store import Store, now_iso

NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
ITEM_RE = re.compile(r"^[a-z][a-z0-9_.]{1,63}$")

# Features with a place on the device where one use starts, and what one use is.
FEATURES = {
    "ctf": {"label": "CTF engine", "unit": "one run", "about": "Charged when a run of the built-in solver starts."},
    "models.download": {"label": "Model download", "unit": "one download",
                        "about": "Charged when the download of a model from the catalog starts."},
}
FAMILY_FEATURES = "Features"


class CreditError(BackendError):
    """A refusal with the sentence the device shows."""

    def __init__(self, message: str, status: int = 400, code: str = "refused"):
        super().__init__(message, status)
        self.code = code


def items(backend: Backend) -> list:
    """Everything that can be given a price: the AI tools, then the features."""
    out = [{"kind": "tools", "id": t["id"], "label": t["label"], "family": t["family"], "unit": "one run"}
           for t in layers.tool_catalog(backend)]
    out += [{"kind": "features", "id": name, "label": info["label"], "family": FAMILY_FEATURES,
             "unit": info["unit"], "about": info["about"]} for name, info in FEATURES.items()]
    return out


def _known(backend: Backend) -> dict:
    known = {"tools": set(), "features": set()}
    for item in items(backend):
        known[item["kind"]].add(item["id"])
    return known


def table(backend: Backend, snap: dict, editions: dict | None = None) -> dict:
    """The prices as they are set: for every edition and for each edition on its own."""
    hub = backend.mod.hub()
    config = snap["config"] if isinstance(snap["config"], dict) else {}
    editions = editions if editions is not None else backend.editions(snap)
    signed = config.get("editions") if isinstance(config.get("editions"), dict) else {}
    base = backend.control_defaults()
    baked = base.get("editions") if isinstance(base.get("editions"), dict) else {}
    own = {}
    for name in editions:
        merged = hub.deep_merge(baked.get(name) if isinstance(baked.get(name), dict) else {},
                                signed.get(name) if isinstance(signed.get(name), dict) else {})
        own[name] = hub.clean_prices(merged.get("prices"))
    everyone = hub.clean_prices(hub.deep_merge({"prices": base.get("prices")} if isinstance(base.get("prices"), dict) else {},
                                               {"prices": config.get("prices")} if isinstance(config.get("prices"), dict) else {}
                                               ).get("prices"))
    return {"everyone": everyone, "editions": own}


def effective(backend: Backend, snap: dict, edition: str) -> dict:
    """What one use costs for a licence of *edition*, worked out by the device's own function."""
    hub = backend.mod.hub()
    return hub.price_table(hub._vendor_cfg(backend.control_defaults(), snap["config"]), edition)


def clean(backend: Backend, raw, everyone: bool) -> dict:
    """One column of prices as entered, checked. For every edition a price of nothing is left
    out; for one edition 0 is kept: it says "included here" against a price for everyone."""
    hub = backend.mod.hub()
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise CreditError("the prices must be an object")
    known = _known(backend)
    out: dict = {}
    for kind in hub.PRICE_KINDS:
        part = raw.get(kind)
        if part in (None, {}):
            continue
        if not isinstance(part, dict):
            raise CreditError(f"the prices of the {kind} must be an object")
        for name, value in part.items():
            if value in (None, ""):
                continue
            if name not in known[kind]:
                raise CreditError(f"'{name}' is not something that can be given a price")
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= hub.PRICE_MAX:
                raise CreditError(f"a price is a whole number of credits from 0 to {hub.PRICE_MAX}")
            if value == 0 and everyone:
                continue
            out.setdefault(kind, {})[name] = value
    extra = sorted(set(raw) - set(hub.PRICE_KINDS))
    if extra:
        raise CreditError(f"the prices have a part this console does not know: {extra[0]}")
    return out


def config_items(everyone: dict | None, editions: dict) -> dict:
    """The dotted settings of the signed configuration that hold the prices (None removes one)."""
    out = {}
    if everyone is not None:
        out["prices"] = everyone or None
    for name, prices in editions.items():
        out[f"editions.{name}.prices"] = prices or None
    return out


class Credits:
    def __init__(self, store: Store, backend: Backend, audit, accounts):
        self.store, self.backend, self.audit, self.accounts = store, backend, audit, accounts
        self.by_ip = security.Throttle(1200, 600)          # charges asked from one address
        self.by_device = security.Throttle(240, 600)       # ... and by one machine
        self.wrong_proof = security.Throttle(10, 3600)     # wrong licence proofs from one address
        self._locks: dict = {}
        self._locks_guard = threading.Lock()

    def _lock_of(self, key_hash: str):
        with self._locks_guard:
            return self._locks.setdefault(key_hash, threading.Lock())

    def _wait(self, throttle, key) -> None:
        wait = throttle.blocked(key)
        if wait > 0:
            minutes = max(1, int(wait // 60) + 1)
            raise CreditError(f"Too many requests. Try again in {minutes} minute{'s' if minutes != 1 else ''}.",
                              429, "throttled")

    def _denied(self, ip: str, key_hash: str, machine: str, why: str) -> None:
        self.audit.record(action="credits.denied", summary="A request to use credits was refused: " + why,
                          actor={"id": "", "email": "device", "role": "device"}, outcome="denied", ip=ip,
                          target_type="device", target_id=f"{key_hash}/{machine}",
                          detail={"license": key_hash, "machine": machine, "reason": why})

    # ---- what a device asks
    def spend(self, body: dict, ip: str) -> dict:
        hub = self.backend.mod.hub()
        key_hash, machine = str(body.get("key_hash") or "").lower(), str(body.get("machine") or "").lower()
        kind, item, nonce = body.get("kind"), str(body.get("item") or ""), str(body.get("nonce") or "")
        if (not HASH_RE.fullmatch(key_hash) or not MACHINE_RE.fullmatch(machine)
                or kind not in hub.PRICE_KINDS or not ITEM_RE.fullmatch(item) or not NONCE_RE.fullmatch(nonce)):
            raise CreditError("The request was not understood.", 400, "bad_request")
        self._wait(self.by_ip, ip)
        self._wait(self.wrong_proof, ip)
        self._wait(self.by_device, (key_hash, machine))
        self.by_ip.hit(ip)
        self.by_device.hit((key_hash, machine))
        if self.backend.mode() in ("readonly", "export"):
            raise CreditError("Credits cannot be used at the moment.", 503, "unavailable")

        with self._lock_of(key_hash):
            snap = self.backend.snapshot(fresh=True)
            rec = snap["licenses"].get(key_hash)
            if not isinstance(rec, dict) or not (rec.get("issued") or rec.get("edition")):
                self.wrong_proof.hit(ip)
                raise CreditError("This licence is not known.", 403, "license_unknown")
            if not self.accounts._proof_ok(key_hash, rec, body.get("token")):
                self.wrong_proof.hit(ip)
                self._denied(ip, key_hash, machine, "the proof of the licence was wrong")
                raise CreditError("This system could not prove its licence.", 403, "bad_proof")
            state, _reason = self.backend.license_state(rec)
            if state != "active":
                raise CreditError(f"This licence is {state}, so its credits cannot be used.", 403, "license_inactive")
            activation = snap["activations"].get(key_hash)
            if not isinstance(activation, dict) or not isinstance(activation.get(machine), dict) \
                    or not self.accounts.holds_place(key_hash, machine):
                self._denied(ip, key_hash, machine, "the machine has not activated this licence")
                raise CreditError("This device has not activated this licence.", 403, "not_activated")
            devices = rec.get("devices") if isinstance(rec.get("devices"), dict) else {}
            if isinstance(devices.get(machine), dict) and devices[machine].get("blocked") is True:
                raise CreditError("This device is blocked, so credits cannot be used on it.", 403, "device_blocked")

            done = self.store.spend_by_nonce(key_hash, nonce)
            if done:                                    # the same use, asked again: the first answer
                return {"charged": done["amount"], "balance": done["balance"], "repeat": True}

            editions = self.backend.editions(snap)
            edition = rec.get("edition") if rec.get("edition") in editions else "student"
            price = int(effective(self.backend, snap, edition).get(kind, {}).get(item, 0))
            credits = rec.get("credits") if isinstance(rec.get("credits"), dict) else {}
            balance = credits.get("balance")
            balance = int(balance) if isinstance(balance, (int, float)) and not isinstance(balance, bool) else 0
            if price <= 0:
                return {"charged": 0, "balance": max(0, balance)}
            if balance < price:
                raise CreditError(
                    f"This costs {price} credit{'s' if price != 1 else ''} and this licence has "
                    f"{max(0, balance)}. Add credits under Settings, License.", 402, "no_credits")
            m = self.backend.mod
            self.backend.patch(m.lic_path(key_hash), {"credits/balance": m.INC(-price), "credits/used": m.INC(price),
                                                      "credits/updated": now_iso()})
            left = self.backend.get(m.lic_path(key_hash, "credits", "balance"))
            left = int(left) if isinstance(left, (int, float)) and not isinstance(left, bool) else balance - price
            if left < 0:
                # Something else used the same credits at the same moment (the gateway charges AI
                # calls on its own): give these back and refuse, so the balance never stays below 0.
                self.backend.patch(m.lic_path(key_hash), {"credits/balance": m.INC(price), "credits/used": m.INC(-price),
                                                          "credits/updated": now_iso()})
                raise CreditError(
                    f"This costs {price} credit{'s' if price != 1 else ''} and this licence does not have "
                    "that many left. Add credits under Settings, License.", 402, "no_credits")
            self.store.add_spend(key_hash, machine, kind, item, price, left, edition, nonce)
            return {"charged": price, "balance": left}

    # ---- for the console's pages
    def summary(self, snap: dict) -> dict:
        """Rolling windows (the last 24 hours, 7 days, 30 days): a calendar day starts at different
        hours for the server, for UTC and for the administrator looking at the page."""
        now = datetime.now(timezone.utc)
        since = lambda **ago: (now - timedelta(**ago)).strftime("%Y-%m-%dT%H:%M:%SZ")      # noqa: E731
        day = self.store.spend_totals(since(hours=24))
        week = self.store.spend_totals(since(days=7))
        month = self.store.spend_totals(since(days=30))
        held = empty = with_credits = 0
        for rec in snap["licenses"].values():
            if not isinstance(rec, dict) or not (rec.get("issued") or rec.get("edition")):
                continue
            credits = rec.get("credits") if isinstance(rec.get("credits"), dict) else {}
            balance = credits.get("balance")
            balance = int(balance) if isinstance(balance, (int, float)) and not isinstance(balance, bool) else 0
            held += max(0, balance)
            if balance > 0:
                with_credits += 1
            else:
                empty += 1
        return {"held": held, "licenses_with": with_credits, "licenses_without": empty,
                "last_day": {"credits": day["credits"], "uses": day["uses"]},
                "last_week": {"credits": week["credits"], "uses": week["uses"]},
                "last_month": {"credits": month["credits"], "uses": month["uses"], "items": month["items"]}}
