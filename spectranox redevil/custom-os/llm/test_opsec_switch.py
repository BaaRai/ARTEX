#!/usr/bin/env python3
"""Tests for the OPSEC one-switch.

No root, no real firewall and no real network are needed: the command runner is replaced with a
recorder and every network probe is faked, so we can prove the two things that actually matter —
the kill-switch is armed BEFORE any tunnel step, and a failure anywhere leaves the machine SEALED
(fail-closed), never quietly re-exposed.
"""
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import spectranox_opsec_switch as opsec


def _ok(cmd):
    return subprocess.CompletedProcess(cmd, 0, "", "")


class OpsecBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self._old_env = os.environ.get("SPECTRANOX_STATE_DIR")
        os.environ["SPECTRANOX_STATE_DIR"] = self._tmp

        # Pretend we are root on a Linux box with every tool installed.
        self._saved = {}
        # On a real system the light for the desktop is a file under /run, and root's second
        # choice for the notes is there too. A test keeps both in its own temporary folder.
        self._saved["_INDICATOR_PATH"] = opsec._INDICATOR_PATH
        self._saved["_ROOT_FALLBACK_DIR"] = opsec._ROOT_FALLBACK_DIR
        opsec._INDICATOR_PATH = os.path.join(self._tmp, "run", "opsec-indicator.json")
        opsec._ROOT_FALLBACK_DIR = os.path.join(self._tmp, "run", "state")
        # The settings files of the system that the switch changes: stand-ins in the same folder.
        for name, leaf in (("_TORRC_DROPIN", "torrc.d/spectranox-opsec.conf"), ("_TORRC_MAIN", "torrc"),
                           ("_RESOLV_CONF", "resolv.conf")):
            self._saved[name] = getattr(opsec, name)
            setattr(opsec, name, os.path.join(self._tmp, "etc", *leaf.split("/")))
        os.makedirs(os.path.join(self._tmp, "etc"))
        def save(name):
            self._saved[name] = getattr(opsec, name)
        for n in ("_is_root", "_have", "_default_iface", "_public_ip_direct", "_iface_mac",
                  "_tor_uid", "_tor_bootstrapped", "_tor_exit_ip", "_killswitch_armed",
                  "_check_direct_blocked", "_check_dns_direct_blocked", "_ensure_torrc_include",
                  "_pin_dns_tor", "_restore_dns", "_vpn_iface", "_randomize_mac", "_tor_transport_up",
                  "_check_names_resolve", "_check_through_tunnel", "_physical_iface", "_proxy_answers",
                  "_public_ip_via_proxy", "_boot_id", "_verify", "_run", "_progress"):
            save(n)

        opsec._is_root = lambda: True
        opsec._have = lambda _b: True
        opsec._default_iface = lambda: "eth0"
        opsec._public_ip_direct = lambda timeout=6.0: "5.6.7.8"
        opsec._iface_mac = lambda iface: "aa:bb:cc:dd:ee:ff"
        opsec._tor_uid = lambda: 123
        opsec._tor_bootstrapped = lambda *a, **k: True
        opsec._tor_exit_ip = lambda *a, **k: "185.100.200.1"
        opsec._killswitch_armed = lambda: True
        opsec._check_direct_blocked = lambda *a, **k: True
        opsec._check_dns_direct_blocked = lambda *a, **k: True
        opsec._ensure_torrc_include = lambda: None
        opsec._vpn_iface = lambda: "tun0"
        opsec._check_names_resolve = lambda *a, **k: True
        opsec._check_through_tunnel = lambda *a, **k: True
        opsec._physical_iface = lambda *a, **k: "eth0"
        opsec._proxy_answers = lambda proxy: True
        opsec._public_ip_via_proxy = lambda *a, **k: "198.51.100.7"
        opsec._progress = lambda pct, note: None

        # A command runner that records but never executes (so no real iptables/tor is touched).
        self.ran = []
        def fake_run(self_plan, cmd, timeout=20.0, check=False, input_text=None):
            self_plan.steps.append(list(cmd))
            self.ran.append(list(cmd))
            return _ok(cmd)
        self._saved["_Plan.run"] = opsec._Plan.run
        opsec._Plan.run = fake_run

        # Looking at the firewall after switching off reads the real one: a stand-in that says
        # what self.output_policy holds. Every other command that only reads runs as before.
        self.output_policy = "ACCEPT"
        real_run = opsec._run
        def fake_look(cmd, *args, **kwargs):
            if list(cmd[1:]) == ["-S", "OUTPUT"]:
                return subprocess.CompletedProcess(cmd, 0, f"-P OUTPUT {self.output_policy}\n", "")
            return real_run(cmd, *args, **kwargs)
        opsec._run = fake_look

        # Helpers that aren't shell commands still get recorded in self.ran so tests can see them.
        def rec(entry):
            self.ran.append(entry)

        def fake_pin(plan):
            rec(["write", "/etc/resolv.conf"])
        def fake_restore_dns(plan):
            rec(["restore", "/etc/resolv.conf"])
        def fake_mac(plan, iface):
            rec(["ip", "link", "set", "dev", iface, "address", "02:11:22:33:44:55"])
            return True, "aa:bb:cc:dd:ee:ff", "02:11:22:33:44:55"
        # The real Tor transport does real file writes and a bootstrap wait; the non-dry tests use a
        # stand-in that records the one rule the ordering test cares about. (Rule/ordering tests below
        # exercise the REAL rule generation through dry-run instead.)
        def fake_tor_up(plan):
            rec(["iptables", "-A", "OUTPUT", "-m", "owner", "--uid-owner", "123", "-j", "ACCEPT"])
            return True, ""
        opsec._pin_dns_tor = fake_pin
        opsec._restore_dns = fake_restore_dns
        opsec._randomize_mac = fake_mac
        opsec._tor_transport_up = fake_tor_up

    def tearDown(self):
        for n, v in self._saved.items():
            if n == "_Plan.run":
                opsec._Plan.run = v
            else:
                setattr(opsec, n, v)
        if self._old_env is None:
            os.environ.pop("SPECTRANOX_STATE_DIR", None)
        else:
            os.environ["SPECTRANOX_STATE_DIR"] = self._old_env

    def _joined(self):
        return [" ".join(c) for c in self.ran]


class TestRandomMac(unittest.TestCase):
    def test_locally_administered_unicast(self):
        for _ in range(500):
            mac = opsec._random_mac()
            self.assertRegex(mac, r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
            first = int(mac.split(":")[0], 16)
            self.assertTrue(first & 0b10, "locally-administered bit must be set")
            self.assertFalse(first & 0b01, "must be a unicast address")


class TestKillSwitchOrdering(OpsecBase):
    """These exercise the REAL rule generation through dry-run (which skips file I/O and the bootstrap
    wait but emits the full canonical plan), so the rules and their order are what a real boot runs."""

    def setUp(self):
        super().setUp()
        # Undo the stand-ins so the real rule generators run; dry-run keeps them off the real system.
        opsec._tor_transport_up = self._saved["_tor_transport_up"]
        opsec._randomize_mac = self._saved["_randomize_mac"]

    def _plan(self, mode="tor"):
        res = opsec.cover(mode, dry_run=True)
        return res["plan"]

    def test_killswitch_before_any_tunnel_and_mac_before_seal(self):
        plan = self._plan()
        i_drop = next(i for i, c in enumerate(plan) if c == "iptables -P OUTPUT DROP")
        # The MAC step begins by downing the link (macchanger or manual); it must precede the seal.
        i_mac = next(i for i, c in enumerate(plan) if "link set dev eth0 down" in c)
        self.assertLess(i_mac, i_drop, "MAC must be set before the kill-switch seals the box")
        i_tunnel = next(i for i, c in enumerate(plan) if "--uid-owner 123 -j ACCEPT" in c)
        self.assertLess(i_drop, i_tunnel, "kill-switch must be armed before any tunnel is allowed out")

    def test_ipv6_fully_blocked(self):
        plan = self._plan()
        self.assertIn("ip6tables -P OUTPUT DROP", plan)
        self.assertIn("ip6tables -P INPUT DROP", plan)
        self.assertIn("ip6tables -P FORWARD DROP", plan)

    def test_dns_redirected_to_tor(self):
        plan = self._plan()
        self.assertTrue(any("--dport 53 -j REDIRECT --to-ports 5353" in c for c in plan))
        self.assertTrue(any("--syn -j REDIRECT --to-ports 9040" in c for c in plan))

    def test_a_name_lookup_on_this_computer_reaches_tor_too(self):
        """The system's own settings send every look-up to 127.0.0.1, where nothing listens. The
        rule that hands look-ups to Tor must therefore stand BEFORE the rule that lets traffic on
        this computer pass untouched; the other way round no name could be looked up at all."""
        nat = [c for c in self._plan() if c.startswith("iptables -t nat -A OUTPUT")]
        self.assertEqual(nat, [
            "iptables -t nat -A OUTPUT -m owner --uid-owner 123 -j RETURN",
            "iptables -t nat -A OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 5353",
            "iptables -t nat -A OUTPUT -o lo -j RETURN",
            "iptables -t nat -A OUTPUT -p tcp --syn -j REDIRECT --to-ports 9040"])

    def test_the_kill_switch_rules_are_the_same_as_before(self):
        """Nothing in the block itself was loosened: the same rules, in the same order."""
        plan = self._plan()
        seal = plan[plan.index("iptables -P OUTPUT DROP"):plan.index("ip6tables -A INPUT -i lo -j ACCEPT") + 1]
        self.assertEqual(seal, [
            "iptables -P OUTPUT DROP", "iptables -P INPUT DROP", "iptables -P FORWARD DROP",
            "iptables -F", "iptables -t nat -F",
            "iptables -A OUTPUT -o lo -j ACCEPT", "iptables -A INPUT -i lo -j ACCEPT",
            "iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
            "iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
            "iptables -A OUTPUT -p udp --sport 68 --dport 67 -j ACCEPT",
            "iptables -A INPUT -p udp --sport 67 --dport 68 -j ACCEPT",
            "ip6tables -P OUTPUT DROP", "ip6tables -P INPUT DROP", "ip6tables -P FORWARD DROP",
            "ip6tables -F", "ip6tables -A OUTPUT -o lo -j ACCEPT", "ip6tables -A INPUT -i lo -j ACCEPT"])
        accepts = [c for c in plan if c.startswith("iptables -A OUTPUT") and c.endswith("-j ACCEPT")]
        self.assertEqual(accepts[3:], [
            "iptables -A OUTPUT -m owner --uid-owner 123 -j ACCEPT",
            "iptables -A OUTPUT -d 127.0.0.1 -p tcp --dport 9040 -j ACCEPT",
            "iptables -A OUTPUT -d 127.0.0.1 -p udp --dport 5353 -j ACCEPT"])

    def test_dhcp_allowed_through_killswitch(self):
        plan = self._plan()
        self.assertTrue(any("--sport 68 --dport 67 -j ACCEPT" in c for c in plan),
                        "DHCP must survive the kill-switch or the lease cannot renew")


class TestFailClosed(OpsecBase):
    def test_transport_failure_stays_sealed(self):
        opsec._tor_transport_up = lambda plan: (False, "tor did not bootstrap")
        res = opsec.cover("tor")
        self.assertFalse(res["ok"])
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        # Still marked active (sealed) and NOT restored to normal networking.
        self.assertTrue(opsec.is_active())
        self.assertFalse(any("iptables-restore" in " ".join(c) for c in self.ran),
                         "a failed turn-on must NOT restore the firewall (that would re-expose)")

    def test_verify_failure_stays_sealed(self):
        # Tunnel comes up, but a leak check fails: must refuse to say 'covered' and stay sealed.
        opsec._check_direct_blocked = lambda *a, **k: False   # a direct packet got out = leak
        res = opsec.cover("tor")
        self.assertFalse(res["ok"])
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        self.assertFalse(res["checks"]["covered"])
        self.assertTrue(opsec.is_active())

    def test_dns_leak_fails_closed(self):
        opsec._check_dns_direct_blocked = lambda *a, **k: False
        res = opsec.cover("tor")
        self.assertFalse(res["ok"])
        self.assertFalse(res["checks"]["dns_direct_blocked"])
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")


class TestLifecycle(OpsecBase):
    def test_status_inactive_is_exposed(self):
        res = opsec.status()
        self.assertEqual(res["indicator"], "EXPOSED")
        self.assertFalse(res["active"])

    def test_cover_then_status_then_expose(self):
        opsec.cover("tor")
        st = opsec.status()
        self.assertEqual(st["indicator"], "COVERED")
        off = opsec.expose()
        self.assertEqual(off["indicator"], "EXPOSED")
        self.assertFalse(opsec.is_active())
        # expose restores DNS, MAC and the saved firewall.
        joined = self._joined()
        self.assertTrue(any("restore /etc/resolv.conf" == c for c in joined))

    def test_double_on_refused(self):
        opsec.cover("tor")
        res = opsec.cover("tor")
        self.assertFalse(res["ok"])
        self.assertIn("already on", res["message"].lower())

    def test_expose_when_off_is_fine(self):
        res = opsec.expose()
        self.assertTrue(res["ok"])
        self.assertEqual(res["indicator"], "EXPOSED")


class TestNonRoot(OpsecBase):
    def test_cover_needs_root(self):
        opsec._is_root = lambda: False
        res = opsec.cover("tor")
        self.assertFalse(res["ok"])
        self.assertIn("sudo", res["message"].lower())
        self.assertFalse(opsec.is_active())


class TestRunAction(OpsecBase):
    def test_routing(self):
        self.assertEqual(opsec.run_action("on", mode="tor")["indicator"], "COVERED")
        self.assertEqual(opsec.run_action("status")["indicator"], "COVERED")
        self.assertEqual(opsec.run_action("off")["indicator"], "EXPOSED")
        self.assertFalse(opsec.run_action("nonsense")["ok"])


class TestVpnMode(OpsecBase):
    def test_vpn_lock(self):
        res = opsec.cover("vpn", vpn_server="203.0.113.9:1194")
        self.assertEqual(res["indicator"], "COVERED")
        joined = self._joined()
        self.assertTrue(any("-o tun0 -j ACCEPT" in c for c in joined))
        self.assertTrue(any("-d 203.0.113.9 --dport 1194" in c for c in joined))

    def test_vpn_refused_without_iface(self):
        opsec._vpn_iface = lambda: ""
        res = opsec.cover("vpn", vpn_server="203.0.113.9:1194")
        self.assertFalse(res["ok"])
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        self.assertTrue(opsec.is_active())   # sealed even though the VPN lock could not be applied


# =============================================================================
# OPSEC-1: status without administrator rights reads the file for other programs
# =============================================================================
class TestIndicatorFile(OpsecBase):
    def light(self):
        with open(opsec._INDICATOR_PATH, encoding="utf-8") as fh:
            return json.load(fh)

    def test_the_agreed_form(self):
        before = int(time.time())
        opsec.cover("tor")
        got = self.light()
        self.assertEqual(sorted(got), ["checked", "mode", "state"])
        self.assertEqual((got["state"], got["mode"]), ("covered", "tor"))
        self.assertIsInstance(got["checked"], int)
        self.assertTrue(before <= got["checked"] <= int(time.time()) + 1)
        opsec._check_direct_blocked = lambda *a, **k: False
        opsec.status()
        self.assertEqual(self.light()["state"], "locked")
        opsec.expose()
        self.assertEqual(self.light(), {"state": "exposed", "mode": "", "checked": self.light()["checked"]})

    def test_a_check_by_root_renews_the_time(self):
        opsec.cover("tor")
        later = time.time() + 4000
        with mock.patch.object(opsec.time, "time", return_value=later):
            opsec.status()
        self.assertEqual(self.light()["checked"], int(later))

    def test_a_word_that_is_not_known_is_written_as_exposed(self):
        opsec._write_indicator("SOMETHING ELSE", "tor")
        self.assertEqual(self.light()["state"], "exposed")


class TestStatusWithoutRoot(OpsecBase):
    """Before: a user without administrator rights was told EXPOSED while the cover was on,
    because the notes are root's and the user's own folder is empty."""

    def setUp(self):
        super().setUp()
        def no_checks(*a, **k):
            raise AssertionError("a user without administrator rights must not start the checks")
        opsec._verify = no_checks

    def as_user(self):
        opsec._is_root = lambda: False
        # the user's own folder for notes: empty, as on a real system
        os.environ["SPECTRANOX_STATE_DIR"] = os.path.join(self._tmp, "users-own")
        return opsec.status()

    def write(self, state, age=0, mode="tor"):
        os.makedirs(os.path.dirname(opsec._INDICATOR_PATH), exist_ok=True)
        with open(opsec._INDICATOR_PATH, "w", encoding="utf-8") as fh:
            json.dump({"state": state, "mode": mode, "checked": int(time.time() - age)}, fh)

    def test_covered_is_said_as_covered(self):
        real_verify = self._saved["_verify"]
        opsec._verify = real_verify
        self.assertEqual(opsec.cover("tor")["indicator"], "COVERED")
        res = self.as_user()
        self.assertEqual(res["indicator"], "COVERED")
        self.assertTrue(res["active"])
        self.assertTrue(res["covered"])
        self.assertIn("You are COVERED", res["message"])
        self.assertIn("less than a minute ago", res["message"])
        self.assertNotIn("EXPOSED", res["message"])
        self.assertFalse(os.path.exists(os.path.join(self._tmp, "users-own")), "the user's folder was made")

    def test_locked_is_said_as_locked(self):
        self.write("locked", age=120, mode="vpn")
        res = self.as_user()
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        self.assertFalse(res["covered"])
        self.assertIn("2 minutes ago", res["message"])
        self.assertEqual(res["mode"], "vpn")

    def test_an_old_check_is_not_checked_lately(self):
        for state, word in (("covered", "COVERED"), ("locked", "LOCKED")):
            self.write(state, age=opsec.INDICATOR_MAX_AGE + 60)
            res = self.as_user()
            self.assertEqual(res["indicator"], word + " (NOT CHECKED LATELY)")
            self.assertFalse(res["covered"], "an old check must not count as covered")
            self.assertFalse(res["fresh"])
            self.assertIn("not checked lately", res["message"])
            self.assertIn("11 minutes ago", res["message"])
        self.write("covered", age=opsec.INDICATOR_MAX_AGE - 30)
        self.assertEqual(self.as_user()["indicator"], "COVERED")

    def test_no_file_or_a_broken_one_means_exposed(self):
        self.assertEqual(self.as_user()["indicator"], "EXPOSED")
        os.makedirs(os.path.dirname(opsec._INDICATOR_PATH), exist_ok=True)
        for text in ("", "not json", "[1, 2]", '{"state": "sealed"}', '{"indicator": "COVERED"}'):
            with open(opsec._INDICATOR_PATH, "w", encoding="utf-8") as fh:
                fh.write(text)
            res = self.as_user()
            self.assertEqual((res["indicator"], res["active"]), ("EXPOSED", False), text)
            self.assertEqual(res["message"], opsec.MSG_EXPOSED)

    def test_a_time_that_is_no_number_is_not_checked_lately(self):
        os.makedirs(os.path.dirname(opsec._INDICATOR_PATH), exist_ok=True)
        with open(opsec._INDICATOR_PATH, "w", encoding="utf-8") as fh:
            fh.write('{"state": "covered", "mode": "tor", "checked": "soon"}')
        self.assertEqual(self.as_user()["indicator"], "COVERED (NOT CHECKED LATELY)")

    def test_what_other_programs_can_ask(self):
        self.write("covered", age=30)
        got = opsec.read_indicator()
        self.assertEqual((got["state"], got["mode"], got["fresh"]), ("covered", "tor", True))
        self.assertFalse(opsec.read_indicator(now=time.time() + 700)["fresh"])
        os.remove(opsec._INDICATOR_PATH)
        self.assertEqual(opsec.read_indicator()["state"], "exposed")


# =============================================================================
# OPSEC-2: the checks ask the right question, so COVERED can be reached, and still fail closed
# =============================================================================
class FakeNet:
    """Stands in for the network. *udp_out*, *tcp_ok* and *dns* answer for (address, port, card)."""

    def __init__(self, udp_out=lambda ip, port, dev: False, tcp_ok=lambda ip, port, dev: False,
                 dns=lambda ip, dev: None, can_bind=True):
        self.udp_out, self.tcp_ok, self.dns, self.can_bind = udp_out, tcp_ok, dns, can_bind
        self.sent, self.connects = [], []

    def socket(self, family=socket.AF_INET, kind=socket.SOCK_STREAM, proto=0):
        return FakeSock(self)


class FakeSock:
    def __init__(self, net):
        self.net, self.dev, self.reply = net, "", None

    def setsockopt(self, level, opt, value):
        if opt == opsec._SO_BINDTODEVICE:
            if not self.net.can_bind:
                raise PermissionError(1, "Operation not permitted")
            self.dev = value.rstrip(b"\0").decode()

    def settimeout(self, _t):
        pass

    def sendto(self, data, addr):
        ip, port = addr[0], addr[1]
        self.net.sent.append((ip, port, self.dev))
        answer = self.net.dns(ip, self.dev) if port == 53 else None
        if answer is not None:
            self.reply = answer(data)
            return len(data)
        if not self.net.udp_out(ip, port, self.dev):
            raise PermissionError(1, "Operation not permitted")
        return len(data)

    def recvfrom(self, _n):
        if self.reply is None:
            raise socket.timeout("timed out")
        return self.reply, ("192.0.2.1", 53)

    def connect(self, addr):
        self.net.connects.append((addr[0], addr[1], self.dev))
        if not self.net.tcp_ok(addr[0], addr[1], self.dev):
            raise socket.timeout("timed out")

    def close(self):
        pass


def dns_reply(answers=1, rcode=0, same_id=True, is_answer=True):
    def build(query):
        ident = query[:2] if same_id else bytes([query[0] ^ 0xFF, query[1]])
        flags = bytes([0x81 if is_answer else 0x01, 0x80 | rcode])
        return ident + flags + b"\x00\x01" + answers.to_bytes(2, "big") + b"\x00\x00\x00\x00" + query[12:]
    return build


class TestTheChecks(OpsecBase):
    def setUp(self):
        super().setUp()
        for n in ("_check_direct_blocked", "_check_dns_direct_blocked", "_check_names_resolve",
                  "_check_through_tunnel", "_physical_iface", "_proxy_answers", "_public_ip_via_proxy"):
            setattr(opsec, n, self._saved[n])          # the real ones: this class is about them

    def net(self, **kw):
        net = FakeNet(**kw)
        patcher = mock.patch.object(opsec.socket, "socket", net.socket)
        patcher.start()
        self.addCleanup(patcher.stop)
        return net

    # ---- Tor ------------------------------------------------------------------------------------
    def tor_net(self, **kw):
        """A computer on which Tor takes every connection and every look-up, as under the switch."""
        base = dict(udp_out=lambda ip, port, dev: False,
                    tcp_ok=lambda ip, port, dev: True,              # Tor accepts whatever is handed to it
                    dns=lambda ip, dev: dns_reply())                # and answers every look-up
        base.update(kw)
        return self.net(**base)

    def test_tor_what_goes_through_tor_is_not_called_a_leak(self):
        """The fault that kept COVERED from ever being said: under Tor every connection and every
        look-up is taken by Tor, so "it got an answer" is what must happen, not a leak."""
        net = self.tor_net()
        self.assertTrue(opsec._check_direct_blocked("tor"))
        self.assertTrue(opsec._check_dns_direct_blocked("tor"))
        self.assertEqual(net.connects, [(opsec.PROBE_NOWHERE_IP, 80, "")])
        self.assertIn((opsec.PROBE_NOWHERE_IP, 53, ""), net.sent)
        self.assertNotIn(opsec.LEAK_PROBE_IP, [c[0] for c in net.connects])

    def test_tor_a_packet_tor_cannot_carry_must_be_refused(self):
        self.tor_net(udp_out=lambda ip, port, dev: ip == opsec.LEAK_PROBE_IP)
        self.assertFalse(opsec._check_direct_blocked("tor"))

    def test_tor_the_newer_kind_of_address_must_be_refused_too(self):
        self.tor_net(udp_out=lambda ip, port, dev: ip == opsec.LEAK_PROBE_IP6)
        self.assertFalse(opsec._check_direct_blocked("tor"))

    def test_tor_a_connection_that_tor_does_not_take_proves_nothing(self):
        self.tor_net(tcp_ok=lambda ip, port, dev: False)
        self.assertFalse(opsec._check_direct_blocked("tor"))

    def test_tor_a_lookup_that_tor_does_not_answer_proves_nothing(self):
        self.tor_net(dns=lambda ip, dev: None)
        self.assertFalse(opsec._check_dns_direct_blocked("tor"))
        self.assertFalse(opsec._check_names_resolve())

    def test_a_name_must_give_an_address(self):
        net = self.tor_net()
        self.assertTrue(opsec._check_names_resolve())
        self.assertEqual(net.sent, [("127.0.0.1", 53, "")])
        for bad in (dns_reply(answers=0), dns_reply(rcode=2), dns_reply(same_id=False), dns_reply(is_answer=False),
                    lambda query: b"\x00"):
            self.tor_net(dns=lambda ip, dev, bad=bad: bad)
            self.assertFalse(opsec._check_names_resolve())

    def test_tor_the_page_of_tor_decides(self):
        said = {"out": '{"IsTor":true,"IP":"185.100.200.1"}'}
        opsec._run = lambda cmd, timeout=15.0: subprocess.CompletedProcess(cmd, 0, said["out"], "")
        opsec._public_ip_direct = lambda timeout=6.0: "5.6.7.8"
        self.assertTrue(opsec._check_through_tunnel("5.6.7.8"))
        said["out"] = '{"IsTor":false,"IP":"185.100.200.1"}'
        self.assertFalse(opsec._check_through_tunnel("9.9.9.9"), "the page said no: nothing else may say yes")
        said["out"] = "<html>busy</html>"                       # the page gives no answer
        self.assertFalse(opsec._check_through_tunnel("5.6.7.8"), "the address is the one from before")
        self.assertFalse(opsec._check_through_tunnel(""), "the address from before is not known")
        self.assertTrue(opsec._check_through_tunnel("9.9.9.9"))
        opsec._public_ip_direct = lambda timeout=6.0: ""
        self.assertFalse(opsec._check_through_tunnel("9.9.9.9"))

    def test_tor_covered_needs_every_check(self):
        for n in ("_check_direct_blocked", "_check_dns_direct_blocked", "_check_names_resolve",
                  "_check_through_tunnel"):
            setattr(opsec, n, lambda *a, **k: True)
        self.assertTrue(opsec._verify("tor", "5.6.7.8")["covered"])
        for n in ("_killswitch_armed", "_tor_bootstrapped", "_check_direct_blocked", "_check_dns_direct_blocked",
                  "_check_names_resolve", "_check_through_tunnel"):
            keep = getattr(opsec, n)
            setattr(opsec, n, lambda *a, **k: False)
            self.assertFalse(opsec._verify("tor", "5.6.7.8")["covered"], n)
            setattr(opsec, n, keep)
        opsec._tor_exit_ip = lambda *a, **k: ""
        self.assertFalse(opsec._verify("tor", "5.6.7.8")["covered"])

    # ---- VPN ------------------------------------------------------------------------------------
    def test_vpn_what_leaves_through_the_vpn_is_not_called_a_leak(self):
        """Through the VPN everything gets out (that is the point); past it, on the real card, nothing."""
        # (the newer kind of address is blocked completely, also inside the VPN)
        net = self.net(udp_out=lambda ip, port, dev: dev != "wlan0" and ":" not in ip,
                       tcp_ok=lambda ip, port, dev: dev != "wlan0")
        st = {"phys": "wlan0"}
        self.assertTrue(opsec._check_direct_blocked("vpn", st))
        self.assertTrue(opsec._check_dns_direct_blocked("vpn", st))
        self.assertIn((opsec.LEAK_PROBE_IP, 80, "wlan0"), net.connects)
        self.assertIn((opsec.LEAK_PROBE_DNS, 53, "wlan0"), net.sent)

    def test_vpn_something_that_gets_out_on_the_real_card_is_a_leak(self):
        st = {"phys": "wlan0"}
        self.net(udp_out=lambda ip, port, dev: True)
        self.assertFalse(opsec._check_direct_blocked("vpn", st))
        self.assertFalse(opsec._check_dns_direct_blocked("vpn", st))
        self.net(tcp_ok=lambda ip, port, dev: True)
        self.assertFalse(opsec._check_direct_blocked("vpn", st))

    def test_vpn_a_probe_that_cannot_be_put_on_the_real_card_proves_nothing(self):
        self.net(can_bind=False)
        self.assertFalse(opsec._check_direct_blocked("vpn", {"phys": "wlan0"}))
        self.assertFalse(opsec._check_dns_direct_blocked("vpn", {"phys": "wlan0"}))
        self.assertIsNone(opsec._tcp_connects(opsec.LEAK_PROBE_IP, 80, 1.0, "wlan0"))
        with mock.patch.object(opsec, "_udp_refused", lambda *a, **k: True):
            self.assertFalse(opsec._check_direct_blocked("vpn", {"phys": "wlan0"}),
                             "a connection that could not be tried on the real card was counted as blocked")
        self.net()
        opsec._physical_iface = lambda *a, **k: ""                # the real card is not known
        self.assertFalse(opsec._check_direct_blocked("vpn", {}))
        self.assertFalse(opsec._check_dns_direct_blocked("vpn", {}))

    def test_the_real_card_is_not_the_vpn(self):
        routes = {"get": "203.0.113.9 via 192.168.1.1 dev wlan0 src 192.168.1.20 uid 0",
                  "show": "default dev tun0 scope link\ndefault via 192.168.1.1 dev wlan0 proto dhcp"}
        opsec._run = lambda cmd, timeout=15.0: subprocess.CompletedProcess(cmd, 0, routes[cmd[3]], "")
        self.assertEqual(opsec._physical_iface("203.0.113.9"), "wlan0")
        routes["get"] = "203.0.113.9 dev wg0 table 51820 src 10.2.0.2 uid 0"   # the way there names the VPN
        self.assertEqual(opsec._physical_iface("203.0.113.9"), "wlan0")
        self.assertEqual(opsec._physical_iface(), "wlan0")
        routes["show"] = "default dev tun0 scope link"
        self.assertEqual(opsec._physical_iface(), "")

    # ---- proxy ----------------------------------------------------------------------------------
    def test_proxy_is_really_checked(self):
        """Before: with a proxy COVERED was said without any check of the proxy at all."""
        for n in ("_check_direct_blocked", "_check_dns_direct_blocked"):
            setattr(opsec, n, lambda *a, **k: True)
        st = {"proxy": ["socks5", "198.51.100.4", "1080"]}
        asked = []
        opsec._proxy_answers = lambda proxy: asked.append(list(proxy)) or True
        opsec._public_ip_via_proxy = lambda proxy, timeout=15.0: "198.51.100.7"
        self.assertTrue(opsec._verify("proxychains", "5.6.7.8", st)["covered"])
        self.assertEqual(asked, [["socks5", "198.51.100.4", "1080"]])
        opsec._public_ip_via_proxy = lambda proxy, timeout=15.0: ""
        got = opsec._verify("proxychains", "5.6.7.8", st)
        self.assertEqual((got["tunnel_reachable"], got["covered"]), (False, False))
        opsec._proxy_answers = lambda proxy: False
        got = opsec._verify("proxychains", "5.6.7.8", st)
        self.assertEqual((got["tunnel_up"], got["covered"]), (False, False))
        self.assertEqual(opsec._proxy_of({}), ["socks5", "127.0.0.1", "9050"])

    def test_proxy_direct_traffic_must_not_get_out(self):
        net = self.net()
        self.assertTrue(opsec._check_direct_blocked("proxychains"))
        self.assertTrue(opsec._check_dns_direct_blocked("proxychains"))
        self.assertEqual(net.connects, [(opsec.LEAK_PROBE_IP, 80, "")])
        self.net(tcp_ok=lambda ip, port, dev: True)
        self.assertFalse(opsec._check_direct_blocked("proxychains"))
        self.net(udp_out=lambda ip, port, dev: port == 53)
        self.assertFalse(opsec._check_dns_direct_blocked("proxychains"))

    def test_the_proxy_that_was_named_is_the_one_that_is_checked(self):
        for n in ("_check_direct_blocked", "_check_dns_direct_blocked"):
            setattr(opsec, n, lambda *a, **k: True)
        asked = []
        opsec._proxy_answers = lambda proxy: asked.append(list(proxy)) or True
        opsec._public_ip_via_proxy = lambda proxy, timeout=15.0: asked.append(list(proxy)) or "198.51.100.7"
        self.assertEqual(opsec.cover("proxychains", proxy="socks5://198.51.100.4:1080")["indicator"], "COVERED")
        self.assertEqual(opsec.status()["indicator"], "COVERED")
        self.assertEqual(asked, [["socks5", "198.51.100.4", "1080"]] * 4)

    def test_the_proxy_is_asked_where_it_was_set(self):
        net = self.net(tcp_ok=lambda ip, port, dev: (ip, port) == ("198.51.100.4", 1080))
        self.assertTrue(opsec._proxy_answers(["socks5", "198.51.100.4", "1080"]))
        self.assertFalse(opsec._proxy_answers(["socks5", "198.51.100.4", "1081"]))
        self.assertFalse(opsec._proxy_answers(["socks5", "198.51.100.4", "no number"]))
        ran = []
        opsec._run = lambda cmd, timeout=15.0: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "198.51.100.7\n", "")
        self.assertEqual(opsec._public_ip_via_proxy(["socks5", "198.51.100.4", "1080"]), "198.51.100.7")
        self.assertIn("socks5h://198.51.100.4:1080", ran[0])


class TestTorGetsTimeToConnect(OpsecBase):
    def slow_tor(self, ready_after):
        calls = []
        def exit_ip(*a, **k):
            calls.append(1)
            return "185.100.200.1" if len(calls) > ready_after else ""
        opsec._tor_exit_ip = exit_ip
        return calls

    def test_a_slow_start_of_tor_is_waited_for(self):
        calls = self.slow_tor(ready_after=opsec.TOR_READY_TRIES - 1)
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "COVERED", res["message"])
        self.assertIn("185.100.200.1", res["message"])
        self.assertEqual(len(calls), opsec.TOR_READY_TRIES, "Tor was asked again after it had answered")

    def test_a_tor_that_never_connects_is_not_called_covered(self):
        calls = self.slow_tor(ready_after=10 ** 6)
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        self.assertFalse(res["checks"]["tunnel_reachable"])
        self.assertIn("the internet cannot be reached through Tor right now", res["message"])
        self.assertEqual(len(calls), opsec.TOR_READY_TRIES)
        self.assertTrue(opsec.is_active())


class TestVpnKeepsItsConnection(OpsecBase):
    """With the VPN connected, "the way to the internet" is the VPN itself. The card whose address
    is changed and the card the VPN's own connection is let out through must be the real one."""

    def setUp(self):
        super().setUp()
        opsec._default_iface = lambda: "tun0"
        opsec._physical_iface = lambda server_ip="": "wlan0"
        opsec._randomize_mac = self._saved["_randomize_mac"]

    def test_the_vpn_is_let_out_through_the_real_card_and_no_card_is_taken_down(self):
        res = opsec.cover("vpn", vpn_server="203.0.113.9:1194")
        self.assertEqual(res["indicator"], "COVERED")
        joined = self._joined()
        self.assertIn("iptables -A OUTPUT -o wlan0 -p udp -d 203.0.113.9 --dport 1194 -j ACCEPT", joined)
        self.assertFalse(any("-o tun0 -p udp -d 203.0.113.9" in c for c in joined))
        self.assertFalse(any("link set dev" in c or "macchanger" in c for c in joined),
                         "a network card was taken down while the VPN is connected through it")
        self.assertNotIn("new address", res["message"])
        with open(opsec._state_file(), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["phys"], "wlan0")
        self.ran.clear()
        opsec.expose()
        self.assertFalse(any("link set dev" in c for c in self._joined()))


# =============================================================================
# OPSEC-4: after a restart the computer is honestly exposed, and what is left is put back
# =============================================================================
class TestAfterARestart(OpsecBase):
    def restart(self):
        """What a restart does: /run is empty, the firewall is the system's own, and the notes
        (in root's home folder) still say "on"."""
        os.remove(opsec._on_marker())
        opsec._boot_id = lambda: "another-start"
        opsec._killswitch_armed = lambda: False
        os.remove(opsec._INDICATOR_PATH)
        self.ran.clear()
        def no_checks(*a, **k):
            raise AssertionError("after a restart nothing is covered: there is nothing to check")
        opsec._verify = no_checks

    def test_the_marker_is_under_run_and_goes_with_off(self):
        opsec.cover("tor")
        self.assertEqual(opsec._on_marker(), os.path.join(opsec._ROOT_FALLBACK_DIR, "opsec-on"))
        self.assertTrue(self._saved["_ROOT_FALLBACK_DIR"].startswith("/run/"))
        self.assertTrue(os.path.isfile(opsec._on_marker()))
        self.assertEqual(os.stat(opsec._on_marker()).st_mode & 0o777, 0o600)
        opsec.expose()
        self.assertFalse(os.path.exists(opsec._on_marker()))

    def test_status_says_exposed_and_puts_back_what_is_left(self):
        opsec.cover("tor")
        notes = opsec._state_file()
        with open(notes, encoding="utf-8") as fh:
            saved = json.load(fh)["saved_rules"]
        self.restart()
        self.assertFalse(opsec.is_active())
        res = opsec.status()
        self.assertEqual((res["indicator"], res["active"]), ("EXPOSED", False))
        self.assertEqual(res["message"], opsec.MSG_EXPOSED_AFTER_RESTART)
        joined = self._joined()
        self.assertIn("restore /etc/resolv.conf", joined)
        self.assertFalse(any("iptables" in c for c in joined), "the firewall of this start was touched")
        self.assertFalse(os.path.exists(notes))
        for path in saved.values():
            self.assertFalse(os.path.exists(path), "rules from before the restart were kept")
        with open(opsec._INDICATOR_PATH, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["state"], "exposed")
        self.assertEqual(opsec.status()["message"], opsec.MSG_EXPOSED)      # and it is over

    def test_off_does_the_same_and_does_not_claim_it_was_on(self):
        opsec.cover("tor")
        self.restart()
        res = opsec.expose()
        self.assertEqual((res["ok"], res["indicator"], res["message"]), (True, "EXPOSED", opsec.MSG_OFF_AFTER_RESTART))
        self.assertIn("restore /etc/resolv.conf", self._joined())
        self.assertFalse(any("iptables" in c for c in self._joined()))
        self.assertEqual(opsec.expose()["message"], opsec.MSG_ALREADY_OFF)

    def test_on_after_a_restart_starts_anew(self):
        opsec.cover("tor")
        self.restart()
        opsec._killswitch_armed = lambda: True
        opsec._verify = self._saved["_verify"]
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "COVERED", res["message"])
        self.assertLess(self._joined().index("restore /etc/resolv.conf"), self._joined().index("iptables -P OUTPUT DROP"))
        self.assertTrue(opsec.is_active())

    def test_the_card_address_is_put_back_only_when_it_is_still_the_changed_one(self):
        opsec.cover("tor")
        self.restart()                              # the stand-in card has its real address again
        opsec.status()
        self.assertFalse(any("link set dev" in c or "macchanger" in c for c in self._joined()))
        opsec._boot_id = self._saved["_boot_id"]
        opsec._killswitch_armed = lambda: True
        opsec._verify = self._saved["_verify"]
        opsec.cover("tor")
        self.restart()
        opsec._iface_mac = lambda iface: "02:11:22:33:44:55"      # still the changed one
        opsec.status()
        self.assertIn("ip link set dev eth0 down", self._joined())

    def test_without_a_restart_a_lost_marker_does_not_turn_it_off(self):
        """Fail closed: when only the marker is gone, the firewall is still closed. The switch
        stays on, so that `off` can still open it again."""
        opsec.cover("tor")
        os.remove(opsec._on_marker())
        self.assertTrue(opsec.is_active())
        self.assertEqual(opsec.status()["indicator"], "COVERED")
        self.assertEqual(opsec.expose()["message"], opsec.MSG_OFF_DONE)

    def test_notes_without_a_start_id_are_from_before_a_restart(self):
        """Notes written by the earlier form of the switch name no start of the computer. Without
        the marker they must not count as on."""
        opsec.cover("tor")
        with open(opsec._state_file(), encoding="utf-8") as fh:
            notes = json.load(fh)
        del notes["boot_id"]
        opsec._write_json_private(opsec._state_file(), notes)
        self.assertTrue(opsec.is_active())
        os.remove(opsec._on_marker())
        self.assertFalse(opsec.is_active())

    def test_the_marker_alone_is_enough(self):
        opsec.cover("tor")
        opsec._boot_id = lambda: ""                  # cannot be read
        self.assertTrue(opsec.is_active())
        os.remove(opsec._on_marker())
        self.assertFalse(opsec.is_active())

    def test_a_user_is_told_what_is_left_after_a_restart(self):
        opsec.cover("tor")
        self.restart()
        with open(opsec._RESOLV_CONF, "w", encoding="utf-8") as fh:
            fh.write(opsec._RESOLV_MARK + " names through Tor\nnameserver 127.0.0.1\n")
        opsec._is_root = lambda: False
        res = opsec.status()
        self.assertEqual((res["indicator"], res["message"]), ("EXPOSED", opsec.MSG_EXPOSED_RESTART_LEFT))
        self.assertIn(opsec.CMD_OFF, res["message"])
        with open(opsec._RESOLV_CONF, "w", encoding="utf-8") as fh:
            fh.write("nameserver 192.168.1.1\n")
        self.assertEqual(opsec.status()["message"], opsec.MSG_EXPOSED)


class TestTheFirewallMustBeSeenClosed(OpsecBase):
    """LOCKED is said only when the firewall is seen to be closed. Before, "still SEALED (nothing
    can leak)" was said whatever the firewall looked like."""

    def test_status_with_an_open_firewall_is_exposed_not_locked(self):
        opsec.cover("tor")
        opsec._killswitch_armed = lambda: False
        res = opsec.status()
        self.assertEqual(res["indicator"], "EXPOSED")
        self.assertTrue(res["active"])
        self.assertFalse(res["covered"])
        self.assertEqual(res["message"], opsec.MSG_NOT_CLOSED)
        self.assertNotIn("LOCKED", res["message"])
        with open(opsec._INDICATOR_PATH, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["state"], "exposed")
        self.assertTrue(opsec.is_active(), "`off` must still be able to put everything back")

    def test_turning_on_with_a_firewall_that_does_not_close(self):
        opsec._killswitch_armed = lambda: False
        res = opsec.cover("tor")
        self.assertEqual((res["ok"], res["indicator"], res["message"]), (False, "EXPOSED", opsec.MSG_NOT_CLOSED))
        self.assertFalse(any("--uid-owner" in c for c in self._joined()), "Tor was let out of an open firewall")
        self.assertTrue(opsec.is_active())
        self.assertEqual(opsec.expose()["indicator"], "EXPOSED")


class TestNotesInAnotherFolder(OpsecBase):
    def setUp(self):
        super().setUp()
        opsec.cover("tor")
        os.environ["SPECTRANOX_STATE_DIR"] = os.path.join(self._tmp, "another-folder")
        self.ran.clear()

    def test_off_undoes_nothing_on_a_guess_and_does_not_say_already_off(self):
        res = opsec.expose()
        self.assertEqual((res["ok"], res["code"], res["message"]), (False, "notes_elsewhere", opsec.MSG_NOTES_ELSEWHERE))
        self.assertEqual(self.ran, [])

    def test_status_says_what_the_file_for_other_programs_says(self):
        self.assertEqual(opsec.status()["indicator"], "COVERED")

    def test_root_without_notes_is_not_sent_to_a_command_that_could_do_nothing(self):
        os.remove(opsec._on_marker())
        with open(opsec._RESOLV_CONF, "w", encoding="utf-8") as fh:
            fh.write(opsec._RESOLV_MARK + "\nnameserver 127.0.0.1\n")
        self.assertEqual(opsec.status()["message"], opsec.MSG_EXPOSED)

    def test_on_is_not_done_twice(self):
        res = opsec.cover("tor")
        self.assertEqual((res["ok"], res["message"]), (False, opsec.MSG_ALREADY_ON))
        self.assertEqual(self.ran, [])


class TestTheSettingsFilesOfTheSystem(OpsecBase):
    """The real steps for Tor and the name look-ups, on stand-in files."""
    TORRC = "## Tor settings of the system\n#%include /etc/tor/torrc.d/*.conf\nSocksPort 9050\n"

    def setUp(self):
        super().setUp()
        for n in ("_tor_transport_up", "_pin_dns_tor", "_restore_dns", "_ensure_torrc_include"):
            setattr(opsec, n, self._saved[n])
        with open(opsec._TORRC_MAIN, "w", encoding="utf-8") as fh:
            fh.write(self.TORRC)
        with open(opsec._RESOLV_CONF, "w", encoding="utf-8") as fh:
            fh.write("nameserver 192.168.1.1\n")

    def read(self, path):
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def test_a_line_behind_a_hash_does_not_count(self):
        self.assertFalse(opsec._torrc_includes_dropins(self.TORRC))
        self.assertTrue(opsec._torrc_includes_dropins(self.TORRC + "%include /etc/tor/torrc.d/*.conf\n"))

    def test_on_then_off_leaves_every_file_as_it_was(self):
        self.assertEqual(opsec.cover("tor")["indicator"], "COVERED")
        self.assertTrue(self.read(opsec._TORRC_MAIN).endswith("\n%include /etc/tor/torrc.d\n"))
        self.assertIn("TransPort 127.0.0.1:9040", self.read(opsec._TORRC_DROPIN))
        self.assertIn("DNSPort 127.0.0.1:5353", self.read(opsec._TORRC_DROPIN))
        self.assertTrue(self.read(opsec._RESOLV_CONF).startswith(opsec._RESOLV_MARK))
        self.assertIn("nameserver 127.0.0.1", self.read(opsec._RESOLV_CONF))
        opsec.expose()
        self.assertEqual(self.read(opsec._TORRC_MAIN), self.TORRC, "the line the switch added was left behind")
        self.assertFalse(os.path.exists(opsec._TORRC_DROPIN))
        self.assertEqual(self.read(opsec._RESOLV_CONF), "nameserver 192.168.1.1\n")

    def test_a_line_that_was_there_before_is_left(self):
        mine = self.TORRC + "%include /etc/tor/torrc.d\nLog notice syslog\n"
        with open(opsec._TORRC_MAIN, "w", encoding="utf-8") as fh:
            fh.write(mine)
        opsec.cover("tor")
        self.assertEqual(self.read(opsec._TORRC_MAIN), mine)
        opsec.expose()
        self.assertEqual(self.read(opsec._TORRC_MAIN), mine)

    def test_only_the_added_line_is_taken_out(self):
        opsec.cover("tor")
        with open(opsec._TORRC_MAIN, "a", encoding="utf-8") as fh:
            fh.write("Log notice syslog\n")                    # written by the person while it was on
        opsec.expose()
        self.assertEqual(self.read(opsec._TORRC_MAIN), self.TORRC + "\nLog notice syslog\n")

    def test_after_a_restart_the_files_are_put_back_too(self):
        opsec.cover("tor")
        os.remove(opsec._on_marker())
        opsec._boot_id = lambda: "another-start"
        self.ran.clear()
        self.assertEqual(opsec.status()["message"], opsec.MSG_EXPOSED_AFTER_RESTART)
        self.assertEqual(self.read(opsec._TORRC_MAIN), self.TORRC)
        self.assertFalse(os.path.exists(opsec._TORRC_DROPIN))
        self.assertEqual(self.read(opsec._RESOLV_CONF), "nameserver 192.168.1.1\n")
        self.assertIn("systemctl try-restart tor@default.service", self._joined())
        self.assertFalse(any("iptables" in c for c in self._joined()))


# =============================================================================
# The regular check: while the switch is on, the system repeats the check of `status` as root, so
# that the file for other programs does not grow older than ten minutes. Every command is only
# recorded here; nothing is started.
# =============================================================================
class TestTheRegularCheck(OpsecBase):
    SWITCH = "/usr/local/lib/spectranox/spectranox_opsec_switch.py"
    UNITS = ["spectranox-opsec-check.timer", "spectranox-opsec-check.service"]
    STOP = ["systemctl", "stop"] + UNITS
    FORGET = ["systemctl", "reset-failed"] + UNITS

    def setUp(self):
        super().setUp()
        for name, value in (("_switch_file_is_roots", lambda: True), ("_switch_file", lambda: self.SWITCH)):
            patcher = mock.patch.object(opsec, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def start(self, folder=None):
        import sys as _sys
        return ["systemd-run", "--quiet", "--unit=spectranox-opsec-check",
                "--on-active=240s", "--on-unit-active=240s", "--timer-property=AccuracySec=15s",
                "--property=RuntimeMaxSec=180s",
                "--setenv=SPECTRANOX_STATE_DIR=" + (self._tmp if folder is None else folder),
                _sys.executable, self.SWITCH, "status"]

    def named(self):
        return [c for c in self.ran if any("spectranox-opsec-check" in part for part in c)]

    def test_on_starts_it_with_exactly_these_arguments(self):
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "COVERED", res["message"])
        self.assertEqual(self.named(), [self.STOP, self.FORGET, self.start()])
        self.assertIs(res["kept_fresh"], True)
        self.assertNotIn("note", res)
        # Only after the firewall is closed and the notes say "on".
        self.assertLess(self.ran.index(["iptables", "-P", "OUTPUT", "DROP"]), self.ran.index(self.start()))

    def test_it_is_one_fixed_list_and_no_shell(self):
        opsec.cover("tor")
        cmd = self.named()[-1]
        self.assertEqual(cmd[0], "systemd-run")
        self.assertTrue(all(isinstance(part, str) for part in cmd))
        for part in cmd:
            self.assertNotIn(part, ("sh", "bash", "/bin/sh", "/bin/bash", "-c"))
            self.assertIsNone(__import__("re").search(r"[;&|`$<>]", part), part)
        self.assertEqual(cmd[-2:], [self.SWITCH, "status"])        # the switch's own check, nothing else
        import inspect
        self.assertNotIn("shell=True", inspect.getsource(opsec))

    def test_it_runs_often_enough_for_the_ten_minutes(self):
        self.assertEqual(opsec.CHECK_EVERY, 240)
        self.assertEqual(opsec.CHECK_UNIT, "spectranox-opsec-check")
        self.assertLess(opsec.CHECK_EVERY + opsec.CHECK_MAX_RUN + 60, opsec.INDICATOR_MAX_AGE)

    def test_it_looks_at_the_same_notes_as_on(self):
        other = os.path.join(self._tmp, "notes of root")
        with mock.patch.dict(os.environ, {"SPECTRANOX_STATE_DIR": other}):
            opsec.cover("tor")
            self.assertEqual(self.named()[-1], self.start(other))
            self.assertTrue(os.path.isfile(os.path.join(other, "opsec.json")))

    def test_off_stops_it_before_anything_is_put_back(self):
        opsec.cover("tor")
        self.ran.clear()
        res = opsec.expose()
        self.assertEqual(res["message"], opsec.MSG_OFF_DONE)
        self.assertEqual(self.ran[:2], [self.STOP, self.FORGET])
        self.assertEqual(self.named(), [self.STOP, self.FORGET])
        self.assertLess(self.ran.index(self.STOP), self.ran.index(["restore", "/etc/resolv.conf"]))

    def test_off_says_so_when_the_firewall_stays_closed(self):
        opsec.cover("tor")
        self.output_policy = "DROP"
        res = opsec.expose()
        self.assertEqual((res["ok"], res["code"], res["message"]),
                         (False, "firewall_still_closed", opsec.MSG_OFF_FIREWALL_CLOSED))

    def test_without_the_starter_the_switch_still_turns_on_and_says_so(self):
        opsec._have = lambda tool: tool != "systemd-run"
        res = opsec.cover("tor")
        self.assertTrue(res["ok"])
        self.assertEqual(res["indicator"], "COVERED")
        self.assertTrue(opsec.is_active())
        self.assertIs(res["kept_fresh"], False)
        self.assertEqual(res["note"], opsec.MSG_NOT_KEPT_FRESH)
        self.assertNotIn("not checked lately", res["message"])
        self.assertEqual(self.named(), [])

    def test_a_starter_that_fails_gives_the_same_sentence(self):
        recorder = opsec._Plan.run
        def failing(self_plan, cmd, timeout=20.0, check=False, input_text=None):
            done = recorder(self_plan, cmd, timeout, check, input_text)
            return subprocess.CompletedProcess(cmd, 1, "", "") if cmd[0] == "systemd-run" else done
        opsec._Plan.run = failing
        res = opsec.cover("tor")
        self.assertEqual((res["ok"], res["indicator"]), (True, "COVERED"))
        self.assertIs(res["kept_fresh"], False)
        self.assertEqual(res["note"], opsec.MSG_NOT_KEPT_FRESH)
        self.assertIn(self.start(), self.ran)
        with open(opsec._INDICATOR_PATH, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["state"], "covered")

    def test_a_file_somebody_else_could_change_is_never_handed_to_root(self):
        with mock.patch.object(opsec, "_switch_file_is_roots", lambda: False):
            res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "COVERED")
        self.assertEqual(res["note"], opsec.MSG_NOT_KEPT_FRESH)
        self.assertEqual(self.named(), [])

    def test_the_sentence_is_one_plain_sentence_with_the_command(self):
        from plain_text_checks import assert_plain
        text = opsec.MSG_NOT_KEPT_FRESH
        assert_plain(text, sentence=True, where="MSG_NOT_KEPT_FRESH")
        self.assertIn('"not checked lately"', text)
        self.assertIn('"sudo spectranox opsec status"', text)
        self.assertEqual(text.count(". ") + text.endswith("."), 1, "one sentence")
        for word in ("systemd", "timer", "unit", "service"):
            self.assertNotIn(word, text.lower())

    def test_locked_is_kept_fresh_too_and_says_so_when_it_cannot_be(self):
        opsec._tor_transport_up = lambda plan: (False, opsec.WHY_TOR_SLOW)
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        self.assertIn(self.start(), self.ran)
        self.assertNotIn("note", res)
        opsec.expose()
        opsec._have = lambda tool: tool != "systemd-run"
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        self.assertEqual(res["note"], opsec.MSG_NOT_KEPT_FRESH)
        opsec.expose()
        opsec._tor_transport_up = lambda plan: (True, "")
        opsec._check_direct_blocked = lambda *a, **k: False
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        self.assertEqual(res["note"], opsec.MSG_NOT_KEPT_FRESH)

    def test_a_firewall_that_did_not_close_starts_nothing(self):
        opsec._killswitch_armed = lambda: False
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "EXPOSED")
        self.assertEqual(self.named(), [])
        self.assertNotIn("note", res)

    def test_exposed_at_the_check_gets_no_note_about_the_light(self):
        opsec._have = lambda tool: tool != "systemd-run"
        seen = iter([True])                        # closed when it was closed, open at the check
        opsec._killswitch_armed = lambda: next(seen, False)
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "EXPOSED")
        self.assertIs(res["kept_fresh"], False)
        self.assertNotIn("note", res)              # the light never says "not checked lately" for exposed

    def test_the_tidy_up_after_a_restart_does_not_need_it(self):
        for call in (opsec.status, opsec.expose):
            opsec._boot_id = self._saved["_boot_id"]
            opsec.cover("tor")
            os.remove(opsec._on_marker())
            opsec._boot_id = lambda: "another-start"
            self.ran.clear()
            res = call()
            self.assertEqual(res["indicator"], "EXPOSED")
            self.assertEqual(self.named(), [], "a restart ends the regular check by itself")
            self.assertTrue(self.ran, "the tidy-up itself did run")

    def test_a_trial_run_lists_it_and_starts_nothing(self):
        opsec.cover("tor")
        self.ran.clear()
        opsec._Plan.run = self._saved["_Plan.run"]     # the real runner: a trial run must not reach a command
        with mock.patch.object(subprocess, "run", side_effect=AssertionError("a command was run")):
            off = opsec.expose(dry_run=True)
            on = opsec.cover("tor", dry_run=True)
        self.assertIn(" ".join(self.start("<folder of the notes>")), on["plan"])
        self.assertIn(" ".join(self.STOP), on["plan"])
        self.assertEqual(off["plan"][:2], [" ".join(self.STOP), " ".join(self.FORGET)])
        self.assertTrue(opsec.is_active(), "a trial run of off turned it off")

    def test_no_systemctl_means_nothing_to_stop(self):
        opsec.cover("tor")
        self.ran.clear()
        opsec._have = lambda tool: tool != "systemctl"
        self.assertEqual(opsec.expose()["message"], opsec.MSG_OFF_DONE)
        self.assertEqual(self.named(), [])

    # ---- what the regular check runs is `status` itself: it says what a check by hand says

    def check_as_the_system_runs_it(self):
        import contextlib, io
        cmd = self.start()
        self.assertEqual(cmd[-1:], ["status"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = opsec.main(cmd[-1:])
        self.assertEqual(code, 0)
        with open(opsec._INDICATOR_PATH, encoding="utf-8") as fh:
            return json.load(fh), out.getvalue()

    def make_old(self, state="covered"):
        with open(opsec._INDICATOR_PATH, "w", encoding="utf-8") as fh:
            json.dump({"state": state, "mode": "tor", "checked": int(time.time()) - 3000}, fh)
        self.assertFalse(opsec.read_indicator()["fresh"])

    def test_each_run_renews_the_file(self):
        opsec.cover("tor")
        self.make_old()
        said, _ = self.check_as_the_system_runs_it()
        self.assertEqual(said["state"], "covered")
        self.assertLess(abs(said["checked"] - time.time()), 30)
        self.assertTrue(opsec.read_indicator()["fresh"])
        with mock.patch.object(opsec, "_is_root", lambda: False):
            self.assertEqual(opsec.status()["indicator"], "COVERED")     # a normal user, the top bar

    def test_a_check_that_fails_makes_it_locked(self):
        opsec.cover("tor")
        self.make_old()
        for broken in ("_check_direct_blocked", "_check_dns_direct_blocked", "_check_names_resolve",
                       "_check_through_tunnel", "_tor_bootstrapped"):
            with mock.patch.object(opsec, broken, lambda *a, **k: False):
                said, shown = self.check_as_the_system_runs_it()
                by_hand = opsec.status()
            self.assertEqual(said["state"], "locked", broken)
            self.assertEqual(by_hand["indicator"], "LOCKED (NOT COVERED)", broken)
            self.assertIn(by_hand["message"], shown)
        said, _ = self.check_as_the_system_runs_it()
        self.assertEqual(said["state"], "covered")

    def test_an_open_firewall_makes_it_exposed(self):
        opsec.cover("tor")
        with mock.patch.object(opsec, "_killswitch_armed", lambda: False):
            said, shown = self.check_as_the_system_runs_it()
            by_hand = opsec.status()
        self.assertEqual(said["state"], "exposed")
        self.assertEqual(by_hand["indicator"], "EXPOSED")
        self.assertIn(opsec.MSG_NOT_CLOSED, shown)

    def test_a_check_that_never_runs_leaves_the_file_to_grow_old(self):
        opsec.cover("tor")
        self.make_old()
        with mock.patch.object(opsec, "_is_root", lambda: False):
            res = opsec.status()
        self.assertEqual(res["indicator"], "COVERED (NOT CHECKED LATELY)")
        self.assertIs(res["covered"], False)

    def test_the_note_is_shown_on_a_line_of_its_own(self):
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            opsec._print_human({"indicator": "COVERED", "message": "You are COVERED.", "mode": "tor",
                                "checks": {"killswitch": True}, "note": opsec.MSG_NOT_KEPT_FRESH})
            opsec._print_human({"indicator": "COVERED", "message": "You are COVERED.", "checks": {}})
        lines = out.getvalue().splitlines()
        self.assertEqual(lines.count(opsec.MSG_NOT_KEPT_FRESH), 1)
        self.assertEqual(lines[3], opsec.MSG_NOT_KEPT_FRESH)


class TestSupportIsNamedAsInTheOtherParts(unittest.TestCase):
    """The update part and the Tor part say "contact support", with no name and no address."""

    def test_the_same_words_as_the_update_and_tor_parts(self):
        here = os.path.dirname(os.path.abspath(opsec.__file__))
        for other in ("spectranox_update.py", "spectranox_tor_identity.py"):
            with open(os.path.join(here, other), encoding="utf-8") as fh:
                self.assertIn("contact support.", fh.read(), other)
        said = [text for name, text in vars(opsec).items()
                if name.startswith("MSG_") and isinstance(text, str) and "support" in text.lower()]
        self.assertEqual(len(said), 2)
        for text in said:
            self.assertTrue(text.endswith("If it stays like this, contact support."), text)
            self.assertNotIn("Spectranox support", text)
            self.assertIsNone(__import__("re").search(r"https?://|www\.|@", text), text)
        with open(opsec.__file__, encoding="utf-8") as fh:
            self.assertNotIn("Spectranox support", fh.read())


class TestTheSwitchFileMustBeRoots(unittest.TestCase):
    """The real look at the file the regular check would run (no stand-in for it here)."""

    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("needs root rights, as in the builder")
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.file = os.path.join(self.tmp, "switch.py")
        with open(self.file, "w", encoding="utf-8") as fh:
            fh.write("# stand-in\n")
        os.chmod(self.file, 0o644)
        patcher = mock.patch.object(opsec, "_switch_file", lambda: self.file)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def test_a_file_only_root_can_change_passes(self):
        self.assertTrue(opsec._switch_file_is_roots())

    def test_a_file_others_can_change_does_not(self):
        for mode in (0o664, 0o646, 0o666, 0o777):
            os.chmod(self.file, mode)
            self.assertFalse(opsec._switch_file_is_roots(), oct(mode))

    def test_a_file_of_another_user_does_not(self):
        os.chown(self.file, 12345, 0)
        self.assertFalse(opsec._switch_file_is_roots())

    def test_a_folder_others_can_change_does_not(self):
        os.chmod(self.tmp, 0o777)
        self.assertFalse(opsec._switch_file_is_roots())

    def test_a_link_or_a_missing_file_does_not(self):
        link = os.path.join(self.tmp, "link.py")
        os.symlink(self.file, link)
        with mock.patch.object(opsec, "_switch_file", lambda: link):
            self.assertFalse(opsec._switch_file_is_roots())
        with mock.patch.object(opsec, "_switch_file", lambda: os.path.join(self.tmp, "none.py")):
            self.assertFalse(opsec._switch_file_is_roots())
        folder = os.path.join(self.tmp, "folder.py")           # root's own, but not a file
        os.mkdir(folder, 0o755)
        with mock.patch.object(opsec, "_switch_file", lambda: folder):
            self.assertFalse(opsec._switch_file_is_roots())

    def test_the_file_is_this_module(self):
        patcher_free = self._testMethodName          # the stand-in is taken away for this one
        mock.patch.stopall()
        self.assertEqual(opsec._switch_file(), os.path.abspath(opsec.__file__))


class TheFirewallIsOpenAgainAfterOff(unittest.TestCase):
    """Seen on a real start (24 December 2026): a computer without any firewall rule gives an
    EMPTY saved rule set; restoring that changed nothing, the closed firewall of the cover stayed
    and "off" still said the internet was direct again."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ran = []
        self.policy = {"iptables": "-P OUTPUT DROP", "ip6tables": "-P OUTPUT DROP"}
        self.restore_rc = 0

        def run(cmd, timeout=20.0, check=False, input_text=None):
            self.ran.append(list(cmd))
            tool = cmd[0]
            if tool in self.policy and cmd[1:3] == ["-P", "OUTPUT"]:
                self.policy[tool] = "-P OUTPUT " + cmd[3]
            if tool.endswith("-restore"):
                if self.restore_rc == 0 and ":OUTPUT ACCEPT" in (input_text or ""):
                    self.policy[tool.replace("-restore", "")] = "-P OUTPUT ACCEPT"
                return subprocess.CompletedProcess(cmd, self.restore_rc, "", "")
            return _ok(cmd)

        def look(cmd, timeout=10):
            return subprocess.CompletedProcess(cmd, 0, self.policy.get(cmd[0], "") + "\n", "")

        self.plan = opsec._Plan(False)
        self.plan.run = run
        for name, value in (("_have", lambda tool: True), ("_run", look), ("_log", lambda *a, **k: None)):
            patcher = mock.patch.object(opsec, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def saved(self, v4, v6=""):
        out = {}
        for key, text in (("v4", v4), ("v6", v6)):
            path = os.path.join(self.tmp.name, "rules." + key)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            out[key] = path
        return out

    def test_an_empty_saved_rule_set_opens_the_firewall(self):
        self.assertTrue(opsec._restore_firewall(self.plan, self.saved("", "")))
        for tool in ("iptables", "ip6tables"):
            for chain in ("OUTPUT", "INPUT", "FORWARD"):
                self.assertIn([tool, "-P", chain, "ACCEPT"], self.ran)
            self.assertIn([tool, "-F"], self.ran)
        self.assertIn(["iptables", "-t", "nat", "-F"], self.ran, "the cover's own redirect rules go too")
        self.assertNotIn(["iptables-restore"], self.ran, "nothing to restore from an empty save")
        self.assertEqual(self.policy, {"iptables": "-P OUTPUT ACCEPT", "ip6tables": "-P OUTPUT ACCEPT"})

    def test_saved_rules_without_the_nat_table_still_lose_the_redirect(self):
        rules = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
        self.assertTrue(opsec._restore_firewall(self.plan, self.saved(rules, rules)))
        self.assertIn(["iptables-restore"], self.ran)
        self.assertIn(["iptables", "-t", "nat", "-F"], self.ran)
        self.assertNotIn(["iptables", "-F"], self.ran, "a table the save holds is restored, not emptied")

    def test_a_restore_that_fails_opens_the_firewall_instead(self):
        self.restore_rc = 2
        rules = "*filter\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n*nat\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
        self.assertTrue(opsec._restore_firewall(self.plan, self.saved(rules, "")))
        self.assertIn(["iptables", "-P", "OUTPUT", "ACCEPT"], self.ran)

    def test_rules_that_were_closed_before_the_cover_stay_closed(self):
        rules = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\nCOMMIT\n*nat\nCOMMIT\n"
        self.assertTrue(opsec._restore_firewall(self.plan, self.saved(rules, rules)))
        self.assertNotIn(["iptables", "-P", "OUTPUT", "ACCEPT"], self.ran, "the person's own closed firewall is theirs")

    def test_a_firewall_that_cannot_be_opened_is_said_so(self):
        def stuck(cmd, timeout=20.0, check=False, input_text=None):
            self.ran.append(list(cmd))
            return _ok(cmd)
        self.plan.run = stuck                      # nothing changes the policy any more
        self.assertFalse(opsec._restore_firewall(self.plan, self.saved("", "")))
        self.assertIn("firewall could not be opened", opsec.MSG_OFF_FIREWALL_CLOSED)
        self.assertNotIn("back as they were", opsec.MSG_OFF_FIREWALL_CLOSED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
