#!/usr/bin/env python3
"""The device endpoint POST /device/v1/remote/token: it proves the licence, resolves the owner's
uid, and mints a sign-in. The Firebase minting is stubbed here (the harness has no service-account
or web key), so these tests cover the proof, activation and uid-resolution path and the shape of
the answer, not the real Google exchange."""
from __future__ import annotations

import unittest

from harness import Case, MACHINE_A, MACHINE_B, accounts

EMAIL = "asha@example.com"
PHONE = "+919812345678"
PW = "My-System-Pass-42"


class Device:
    def __init__(self, case, key, machine):
        self.case, self.machine = case, machine
        self.key_hash = case.m.key_hash(key)
        self.token = accounts.account_token(key, case.m.canonical_key)
        self.http = case.browser()

    def call(self, endpoint, /, **body):
        return self.http.call("POST", "/device/v1/" + endpoint,
                              dict(body, key_hash=self.key_hash, machine=self.machine))

    def register(self):
        return self.call("account/register", token=self.token, email=EMAIL, phone=PHONE, name="Asha",
                         verifier=accounts.password_verifier(PW, EMAIL))


class RemoteEndpoint(Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for status, body in (cls.root.elevate(), cls.root.post("/api/settings/init")):
            assert status == 200, body

    def setUp(self):
        for t in (self.app.accounts.by_ip, self.app.accounts.by_device,
                  self.app.accounts.by_account, self.app.accounts.wrong_proof):
            t._hits.clear()
        # stub the minter so no outside host is touched; record what uid/claims it was asked for
        self.minted = []

        def fake_mint(uid, claims, db_url):
            self.minted.append((uid, claims, db_url))
            return {"ok": True, "uid": uid, "id_token": "ID-" + uid, "db": db_url, "expires": 3600}

        self.app.remote.mint_for = fake_mint

    def _device(self, machine=MACHINE_A, edition="security", activate=True, register=True) -> Device:
        made = self.issue(1, edition)[0]
        if activate:
            self.activate(made["hash"], machine)
        dev = Device(self, made["key"], machine)
        if register:
            self.ok(dev.register())
        return dev

    def test_registered_device_gets_a_token_scoped_to_its_machine(self):
        dev = self._device()
        out = self.ok(dev.call("remote/token", token=dev.token))
        self.assertTrue(out["ok"])
        self.assertTrue(out["id_token"].startswith("ID-"))
        self.assertEqual(out["expires"], 3600)
        uid, claims, _ = self.minted[-1]
        self.assertEqual(claims, {"machine": MACHINE_A})      # the token can write only this machine's path
        self.assertTrue(uid)

    def test_each_machine_token_is_scoped_to_its_own_machine(self):
        # A device-registered account is tied to the device it registered on, so a second
        # machine of the same licence needs its own registration. Whichever account each
        # device belongs to, its sign-in may write only its own machine path.
        made = self.issue(1, "security")[0]
        self.activate(made["hash"], MACHINE_A)
        d1 = Device(self, made["key"], MACHINE_A)
        self.ok(d1.register())
        self.ok(d1.call("remote/token", token=d1.token))
        uid_a, claims_a, _ = self.minted[-1]
        self.assertEqual(claims_a, {"machine": MACHINE_A})
        # a different account's device gets a different uid and its own machine claim
        made2 = self.issue(1, "security")[0]
        self.activate(made2["hash"], MACHINE_B)
        d2 = Device(self, made2["key"], MACHINE_B)
        d2.register = lambda: d2.call("account/register", token=d2.token, email="bob@example.com",
                                      phone="+919812345000", name="Bob",
                                      verifier=accounts.password_verifier(PW, "bob@example.com"))
        self.ok(d2.register())
        self.ok(d2.call("remote/token", token=d2.token))
        uid_b, claims_b, _ = self.minted[-1]
        self.assertEqual(claims_b, {"machine": MACHINE_B})
        self.assertNotEqual(uid_a, uid_b)

    def test_wrong_proof_is_refused(self):
        dev = self._device()
        dev.token = "0" * 64
        self.refused(dev.call("remote/token", token=dev.token), 403, "proof_failed")

    def test_unactivated_device_is_refused(self):
        dev = self._device(machine=MACHINE_A, activate=False, register=False)
        self.refused(dev.call("remote/token", token=dev.token), 403, "not_activated")

    def test_no_account_is_refused(self):
        # activated, licence proven, but nobody registered and no website owner
        dev = self._device(register=False)
        self.refused(dev.call("remote/token", token=dev.token), 403, "no_account")
        self.assertEqual(self.minted, [])      # nothing is minted without an account

    def test_unavailable_passes_through(self):
        # when the server has no keys the real minter returns unavailable; the endpoint relays it
        dev = self._device()
        self.app.remote.mint_for = lambda uid, claims, db: {"ok": False, "reason": "unavailable"}
        out = self.ok(dev.call("remote/token", token=dev.token))
        self.assertEqual(out, {"ok": False, "reason": "unavailable"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
