#!/usr/bin/env python3
"""The checks of test-protocol-netns.sh. Runs INSIDE the test: in the image's own
root (an overlay), in a private network namespace whose only way out is the link
`spxa0` to a second namespace that plays "the network" (10.99.0.2).

It drives the real, installed `protocol` command and looks at what really
happened: can the other side still be reached, is the firewall table loaded, is
the link down, are the driver files gone and are they back, byte for byte.
"""

import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time

PEER = ("10.99.0.2", 8099)
LINK = "spxa0"
ADDR = "10.99.0.1/24"
CODE = "NETNS-TEST-CODE-2026"
STUB_LOG = "/tmp/spx-stub.log"
HANG = "/tmp/spx-hang"
ARMED = "/etc/spectranox/doomsday.armed"
LOCKED = "/run/spectranox/doomsday.locked"
LOCKDOWN_RECORD = "/var/lib/spectranox/doomsday/lockdown.json"
BACKUP = "/var/lib/spectranox/doomsday/driver-backup"
MODCONF = "/etc/modprobe.d/spectranox-doomsday.conf"
LICENSE = "/var/lib/spectranox/guard/license.json"
DROPIN = "/etc/systemd/system/%s.d/90-spectranox-doomsday.conf"
NET_DIRS = ("kernel/drivers/net", "kernel/drivers/bluetooth", "kernel/drivers/nfc",
            "kernel/net/wireless", "kernel/net/mac80211", "kernel/net/bluetooth",
            "kernel/net/nfc", "kernel/net/wwan")

results = []


def check(name, good, detail=""):
    results.append(bool(good))
    print(("  ok    " if good else "  FAIL  ") + name + (f"   [{detail}]" if detail and not good else ""),
          flush=True)
    return bool(good)


def sh(*argv, timeout=120):
    p = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def protocol(*args, timeout=900, env=None):
    e = dict(os.environ)
    e.pop("container", None)
    if env:
        e.update(env)
    p = subprocess.run(["/usr/local/bin/protocol", *args], capture_output=True, text=True,
                       timeout=timeout, env=e, stdin=subprocess.DEVNULL)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def reach(addr=PEER, timeout=2.0):
    try:
        with socket.create_connection(addr, timeout=timeout):
            return True
    except OSError:
        return False


def link_up(name=LINK):
    try:
        return bool(int(open(f"/sys/class/net/{name}/flags").read().strip(), 16) & 1)
    except (OSError, ValueError):
        return None


def table_loaded():
    return sh("/usr/sbin/nft", "list", "table", "inet", "spectranox_doomsday")[0] == 0


def has_addr():
    return "10.99.0.1" in sh("/usr/sbin/ip", "-4", "addr", "show", "dev", LINK)[1]


def stub_calls():
    try:
        return [line.rstrip("\n") for line in open(STUB_LOG, encoding="utf-8")]
    except OSError:
        return []


def clear_stub_log():
    open(STUB_LOG, "w").close()


def set_active(*units):
    with open("/tmp/spx-active", "w", encoding="utf-8") as fh:
        fh.write("\n".join(units) + "\n")


def active_units():
    try:
        return sorted(u for u in open("/tmp/spx-active", encoding="utf-8").read().split() if u)
    except OSError:
        return []


def tree_manifest(kver):
    """Every file and link of the network driver folders: path, kind, size, content."""
    out = {}
    base = f"/lib/modules/{kver}"
    for rel in NET_DIRS:
        top = os.path.join(base, rel)
        if not os.path.lexists(top):
            continue
        for root, dirs, files in os.walk(top):
            for name in sorted(dirs + files):
                full = os.path.join(root, name)
                key = os.path.relpath(full, base)
                st = os.lstat(full)
                if stat.S_ISLNK(st.st_mode):
                    out[key] = ("link", os.readlink(full))
                elif stat.S_ISDIR(st.st_mode):
                    out[key] = ("dir", stat.S_IMODE(st.st_mode))
                else:
                    h = hashlib.sha256()
                    with open(full, "rb") as fh:
                        for block in iter(lambda: fh.read(1 << 20), b""):
                            h.update(block)
                    out[key] = ("file", st.st_size, stat.S_IMODE(st.st_mode), h.hexdigest())
    return out


def file_hash(path):
    """The module index as a set of lines (the order of the lines is not part of
    its meaning, so two indexes with the same lines are the same index)."""
    try:
        lines = sorted(open(path, "rb").read().splitlines())
    except OSError:
        return None
    return hashlib.sha256(b"\n".join(lines)).hexdigest()


def modprobe_plan(kver, module):
    """What modprobe WOULD do for a module (nothing is loaded: -n)."""
    return sh("/usr/sbin/modprobe", "-n", "-v", "-S", kver, module)[1].strip()


def loopback_server():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 8098))
    srv.listen(8)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()


def main():
    kernels = sorted(d for d in os.listdir("/lib/modules") if os.path.isdir(f"/lib/modules/{d}"))
    kver = kernels[-1]
    wired = next((m for m in ("e1000e", "r8169", "igb") if "insmod" in modprobe_plan(kver, m)), "e1000e")
    print(f"image python {sys.version.split()[0]}, kernel folders {kernels}, sample driver {wired}")
    loopback_server()
    set_active("NetworkManager.service", "wpa_supplicant.service", "ollama.service",
               "spectranox-control.service")

    print("\n[1] before anything")
    check("the other side can be reached", reach())
    check("the link is up", link_up() is True)
    check("no firewall table of ours", not table_loaded())
    rc, out = protocol("status")
    check("status says normal", rc == 0 and "normal" in out, out)
    before = tree_manifest(kver)
    dep_before = file_hash(f"/lib/modules/{kver}/modules.dep")
    plan_before = modprobe_plan(kver, wired)
    check(f"the image has network drivers to work on ({len(before)} entries)", len(before) > 100)
    check(f"modprobe would load {wired} from its file", "insmod" in plan_before, plan_before)

    print("\n[2] a dry run changes nothing, wherever the option is written")
    clear_stub_log()
    for argv in (("--dry-run", "lockdown", "-y"), ("lockdown", "--dry-run"),
                 ("--dry-run", "doomsday", "-y"), ("doomsday", "-y", "--dry-run"),
                 ("--dry-run", "doomsday", "stop")):
        rc, out = protocol(*argv)
        check("dry run: " + " ".join(argv), rc == 0 and "dry run" in out and reach()
              and not table_loaded() and not os.path.exists(ARMED) and not os.path.exists(LOCKED), out[-300:])
    check("a dry run executed no command at all", stub_calls() == [], str(stub_calls()[:5]))
    check("the driver files are untouched", tree_manifest(kver) == before)

    print("\n[3] the command refuses to run for real in a container")
    rc, out = protocol("lockdown", "-y", env={"container": "docker"})
    check("refused with exit code 3", rc == 3 and "container" in out and reach(), out)

    print("\n[4] lockdown")
    clear_stub_log()
    rc, out = protocol("lockdown", "-y")
    check("the command reports success", rc == 0 and "Lockdown active" in out, out[-400:])
    check("the firewall table is loaded", table_loaded())
    check("the link is down", link_up() is False)
    check("the other side can NOT be reached", not reach())
    check("this computer can still talk to itself", reach(("127.0.0.1", 8098)))
    check("the address is kept (so that it can be undone)", has_addr())
    calls = stub_calls()
    check("only the network services that were running were stopped",
          sorted(c.split()[-1] for c in calls if c.startswith("systemctl stop")) ==
          ["NetworkManager.service", "wpa_supplicant.service"], str(calls))
    check("the local AI was left alone", "ollama.service" in active_units())
    check("nothing was masked, unloaded or deleted", not any(
        c.startswith(("systemctl mask", "modprobe -r", "rmmod")) for c in calls)
        and tree_manifest(kver) == before and not os.path.exists(MODCONF))
    rc, out = protocol("status")
    check("status says LOCKDOWN", "LOCKDOWN active" in out, out)

    print("\n[5] a link that somebody brings back up during a lockdown")
    sh("/usr/sbin/ip", "link", "set", "dev", LINK, "up")
    time.sleep(0.5)
    check("is up again", link_up() is True)
    check("the other side still can NOT be reached (the firewall holds)", not reach())
    rc, out = protocol("netdown", f"/sys/devices/virtual/net/{LINK}")
    check("the device rule's command takes it down again", rc == 0 and link_up() is False, out)
    sh("/usr/sbin/ip", "link", "add", "spxdummy9", "type", "dummy")
    sh("/usr/sbin/ip", "link", "set", "dev", "spxdummy9", "up")
    rc, out = protocol("netdown", "/sys/devices/virtual/net/spxdummy9")
    check("a NEW interface is taken down too", rc == 0 and link_up("spxdummy9") is False, out)
    sh("/usr/sbin/ip", "link", "del", "spxdummy9")

    print("\n[6] lockdown stop")
    clear_stub_log()
    rc, out = protocol("lockdown", "stop")
    check("the command reports success", rc == 0 and "Lockdown lifted" in out, out[-400:])
    check("the firewall table is gone", not table_loaded())
    check("the link is up again", link_up() is True)
    check("the other side can be reached again", reach(timeout=4.0))
    calls = stub_calls()
    check("only what was running before was started again",
          sorted(c.split()[-1] for c in calls if c.startswith("systemctl start")) ==
          ["NetworkManager.service", "wpa_supplicant.service"], str(calls))
    check("no firewall rule of the machine's own was touched",
          not any(c.startswith(("iptables", "ip6tables")) for c in calls))
    check("the records are gone", not os.path.exists(LOCKED) and not os.path.exists(LOCKDOWN_RECORD))
    rc, out = protocol("lockdown", "stop")
    check("a second stop finds nothing to do", rc == 0 and "No lockdown is in force" in out, out)

    print("\n[7] doomsday")
    clear_stub_log()
    rc, out = protocol("doomsday", "-y", "--recovery-pass", CODE)
    check("the command reports success", rc == 0 and "Doomsday armed" in out, out[-600:])
    check("it explains how to get back in after a restart", "spectranox-noactivate" in out)
    armed = {}
    try:
        armed = json.load(open(ARMED, encoding="utf-8"))
    except (OSError, ValueError):
        pass
    mode = stat.S_IMODE(os.stat(ARMED).st_mode) if os.path.exists(ARMED) else None
    check("the arming record is complete and readable by root only",
          armed.get("stage") == "armed" and mode == 0o600 and bool(armed.get("recovery")), f"{armed.get('stage')} {mode}")
    check("the firewall table is loaded", table_loaded())
    check("the link is down and its address is removed", link_up() is False and not has_addr())
    check("the other side can NOT be reached", not reach())
    after = tree_manifest(kver)
    check("the network driver files are deleted", len(after) == 0, f"{len(after)} left")
    check("a backup of them exists, for root only",
          os.path.isdir(f"{BACKUP}/{kver}/kernel/drivers/net") and stat.S_IMODE(os.stat(BACKUP).st_mode) == 0o700)
    plan = modprobe_plan(kver, wired)
    check(f"modprobe would refuse {wired} now", "install /bin/false" in plan and "insmod" not in plan, plan)
    plan = modprobe_plan(kver, "cfg80211")
    check("modprobe would refuse the Wi-Fi stack", "install /bin/false" in plan and "insmod" not in plan, plan)
    held = [u for u in ("NetworkManager.service", "ollama.service", "spectranox-control.service", "ssh.service")
            if "ConditionPathExists=!/etc/spectranox/doomsday.armed" in (open(DROPIN % u).read() if os.path.exists(DROPIN % u) else "")]
    check("the services are held off by a condition on the arming flag", len(held) == 4, str(held))
    calls = stub_calls()
    check("nothing was masked", not any(c.startswith("systemctl mask") for c in calls))
    check("the local AI services were stopped", "ollama.service" not in active_units()
          and "spectranox-control.service" not in active_units(), str(active_units()))
    check("the license record is set aside", not os.path.exists(LICENSE)
          and os.path.exists(LICENSE + ".doomsday-revoked"))
    rc, out = protocol("lockdown", "stop")
    check("`lockdown stop` does not lift it", rc == 1 and table_loaded() and os.path.exists(ARMED), out)
    rc, out = protocol("status")
    check("status says DOOMSDAY ARMED, recoverable", "DOOMSDAY ARMED" in out and "recovery code" in out, out)

    print("\n[8] after a restart (the table is gone, the link is back up): the boot command")
    sh("/usr/sbin/nft", "delete", "table", "inet", "spectranox_doomsday")
    sh("/usr/sbin/ip", "addr", "add", ADDR, "dev", LINK)
    sh("/usr/sbin/ip", "link", "set", "dev", LINK, "up")
    for name in os.listdir("/run/spectranox") if os.path.isdir("/run/spectranox") else []:
        os.remove(os.path.join("/run/spectranox", name))
    set_active("NetworkManager.service")            # something started it again
    time.sleep(0.5)
    check("(the other side can be reached again, as after a restart)", reach(timeout=4.0))
    rc, out = protocol("enforce")
    check("the boot command succeeds", rc == 0, out)
    check("the firewall table is back", table_loaded())
    check("the link is down and its address is removed", link_up() is False and not has_addr())
    check("the other side can NOT be reached", not reach())
    check("the service that had started is stopped again", "NetworkManager.service" not in active_units())

    print("\n[9] recovery")
    rc, out = protocol("doomsday", "stop", "--recovery-pass", "WRONG-CODE-WRONG-CODE")
    check("a wrong code changes nothing", rc == 1 and "wrong" in out and table_loaded()
          and len(tree_manifest(kver)) == 0 and os.path.exists(ARMED), out)
    clear_stub_log()
    rc, out = protocol("doomsday", "stop", "--recovery-pass", CODE.lower())
    check("the right code (typed in lower case) is accepted", rc == 0 and "Doomsday disarmed" in out, out[-600:])
    restored = tree_manifest(kver)
    diff = [k for k in set(before) | set(restored) if before.get(k) != restored.get(k)]
    check(f"every driver file is back, identical ({len(restored)} entries)", restored == before, str(diff[:5]))
    check("the module index is identical to before", file_hash(f"/lib/modules/{kver}/modules.dep") == dep_before)
    check(f"modprobe would load {wired} again, exactly as before", modprobe_plan(kver, wired) == plan_before,
          modprobe_plan(kver, wired))
    check("the block list and the holds are gone", not os.path.exists(MODCONF)
          and not any(os.path.exists(DROPIN % u) for u in ("NetworkManager.service", "ollama.service")))
    check("the backup is removed once restored", not os.path.exists(BACKUP))
    check("the license record is back", os.path.exists(LICENSE) and not os.path.exists(LICENSE + ".doomsday-revoked"))
    check("the arming record is gone and the firewall table too", not os.path.exists(ARMED) and not table_loaded())
    calls = stub_calls()
    check("only what was running before arming was started",
          sorted(c.split()[-1] for c in calls if c.startswith("systemctl start")) ==
          ["NetworkManager.service", "ollama.service", "spectranox-control.service", "wpa_supplicant.service"], str(calls))
    check("nothing was unmasked and no firewall rule of the machine's own was touched",
          not any(c.startswith(("systemctl unmask", "iptables", "ip6tables")) for c in calls))
    check("the link is up again", link_up() is True)
    sh("/usr/sbin/ip", "addr", "add", ADDR, "dev", LINK)   # doomsday removed it; a network service would put it back
    check("with its address back, the other side can be reached", reach(timeout=4.0))
    rc, out = protocol("status")
    check("status says normal", "normal" in out, out)

    print("\n[10] a run that is killed half way (as by a power cut), then the next start")
    set_active("NetworkManager.service", "wpa_supplicant.service", "ollama.service",
               "spectranox-control.service")
    open(HANG, "w").close()                              # the stand-in for systemctl now hangs at daemon-reload
    env = dict(os.environ)
    env.pop("container", None)
    proc = subprocess.Popen(["/usr/local/bin/protocol", "doomsday", "-y", "--recovery-pass", CODE],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
                            stdin=subprocess.DEVNULL)
    deadline = time.time() + 60
    while time.time() < deadline and not os.path.exists("/tmp/spx-hanging"):
        time.sleep(0.2)
    reached = os.path.exists("/tmp/spx-hanging")
    proc.kill()
    proc.wait(timeout=30)
    sh("/usr/bin/pkill", "-9", "-f", "spx-hang-sleep")
    os.remove(HANG)
    if os.path.exists("/tmp/spx-hanging"):
        os.remove("/tmp/spx-hanging")
    check("the run was killed in the middle", reached)
    try:
        armed = json.load(open(ARMED, encoding="utf-8"))
    except (OSError, ValueError):
        armed = {}
    check("the arming record is already there, marked unfinished, with the recovery code's hash",
          armed.get("stage") == "arming" and bool((armed.get("recovery") or {}).get("sha256")), str(armed.get("stage")))
    check("the driver files had not been deleted yet", tree_manifest(kver) == before)
    check("the other side is already cut off", not reach())
    rc, out = protocol("status")
    check("status says the arming is not finished", "ARMING" in out, out)
    rc, out = protocol("enforce")
    check("the next start finishes the job", rc == 0 and len(tree_manifest(kver)) == 0
          and json.load(open(ARMED)).get("stage") == "armed", out)
    rc, out = protocol("doomsday", "stop", "--recovery-pass", CODE)
    check("and it can be recovered with the code", rc == 0 and tree_manifest(kver) == before
          and not os.path.exists(ARMED), out[-400:])
    check("the module index is identical to before", file_hash(f"/lib/modules/{kver}/modules.dep") == dep_before)

    print("\n[11] a recovery that is killed half way, then finished")
    rc, out = protocol("doomsday", "-y", "--recovery-pass", CODE)
    check("(armed again)", rc == 0 and len(tree_manifest(kver)) == 0, out[-300:])
    open(HANG, "w").close()
    proc = subprocess.Popen(["/usr/local/bin/protocol", "doomsday", "stop", "--recovery-pass", CODE],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
                            stdin=subprocess.DEVNULL)
    deadline = time.time() + 60
    while time.time() < deadline and not os.path.exists("/tmp/spx-hanging"):
        time.sleep(0.2)
    reached = os.path.exists("/tmp/spx-hanging")
    proc.kill()
    proc.wait(timeout=30)
    sh("/usr/bin/pkill", "-9", "-f", "spx-hang-sleep")
    os.remove(HANG)
    if os.path.exists("/tmp/spx-hanging"):
        os.remove("/tmp/spx-hanging")
    check("the recovery was killed in the middle", reached)
    stage = None
    try:
        stage = json.load(open(ARMED, encoding="utf-8")).get("stage")
    except (OSError, ValueError):
        pass
    check("the record says the recovery is not finished", stage == "disarming", str(stage))
    sh("/usr/sbin/ip", "link", "set", "dev", LINK, "up")
    rc, out = protocol("enforce")
    check("the next start leaves the half-restored machine alone", rc == 0 and link_up() is True, out)
    rc, out = protocol("doomsday", "stop", "--recovery-pass", CODE)
    check("running the recovery again finishes it", rc == 0 and tree_manifest(kver) == before
          and not os.path.exists(ARMED) and not table_loaded(), out[-400:])
    check("the module index is identical to before", file_hash(f"/lib/modules/{kver}/modules.dep") == dep_before)
    check("the license record is back", os.path.exists(LICENSE))

    bad = results.count(False)
    print(f"\n{len(results)} checks, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
