"""The device API: what a Spectranox OS machine may ask this server, with no administrator
signed in. Six calls, all POST with a JSON body, all throttled (accounts.py, credits.py):

    /device/v1/account/status      {key_hash, machine}
    /device/v1/account/register    {key_hash, machine, token, email, phone, name, verifier}
    /device/v1/recovery/start      {key_hash, machine, email, phone}
    /device/v1/recovery/verify     {key_hash, machine, code}
    /device/v1/recovery/complete   {key_hash, machine, grant, verifier}
    /device/v1/credits/spend       {key_hash, machine, token, kind, item, nonce}
    /device/v1/remote/token        {key_hash, machine, token}

A refusal answers {"error": {"code": ..., "message": ...}} with a 4xx status; the message is the
sentence the device shows. These calls carry no cookie and need none, so a web page open in
somebody's browser gains nothing by making them.
"""
from __future__ import annotations

from .accounts import VERIFIER_ROUNDS
from .app import App, HttpError, Req

PREFIX = "/device/v1/"


def handle(app: App, req: Req) -> dict:
    if req.method != "POST":
        raise HttpError(405, "Method not allowed")
    if not isinstance(req.body, dict):
        raise HttpError(400, "The request was not understood.", "bad_request")
    name = req.path[len(PREFIX):]
    acc = app.accounts
    if name == "account/status":
        out = acc.status(req.body.get("key_hash"), req.body.get("machine"), req.ip)
        out["verifier"] = {"scheme": "pbkdf2-sha256", "rounds": VERIFIER_ROUNDS,
                           "salt_prefix": "spectranox-account-v1:"}
        return out
    if name == "account/register":
        return acc.register(req.body, req.ip)
    if name == "recovery/start":
        return acc.recovery_start(req.body, req.ip)
    if name == "recovery/verify":
        return acc.recovery_verify(req.body, req.ip)
    if name == "recovery/complete":
        return acc.recovery_complete(req.body, req.ip)
    if name == "credits/spend":
        return app.credits.spend(req.body, req.ip)
    if name == "remote/token":
        # A short-lived Firebase sign-in for this device's own area of the conversation store.
        # The device proves its licence the same way it does to register; the uid belongs to the
        # account that owns the licence, and the token carries this machine as a claim so the
        # rules let it write only its own device path.
        uid, machine = acc.resolve_uid_for_device(req.body, req.ip)
        out = app.remote.mint_for(uid, {"machine": machine}, app.db_url())
        return out
    raise HttpError(404, "Not found")
