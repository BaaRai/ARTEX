---
name: net-scan
description: "Invoke this skill to reach UDP services (SNMP, DNS, NTP) on an authorized, in-scope target from the worker, through the egress proxy's SOCKS5 UDP relay via the artex-udp-bridge helper. The worker has no direct route and the bundled nmap shim refuses UDP, so UDP probing otherwise fails closed. Scope and the audit log still gate every datagram. An SNMP sysDescr/entPhysicalSoftwareRev read over this path is a confirmed build string bound to the target; treat an unauthenticated community-string guess as a lead, not a finding."
---

# net-scan: UDP services through the egress proxy

The worker has **no direct route** to any target: its only way out is the per-task
egress proxy (HTTP/CONNECT + SOCKS5), which applies the task scope, the never-list
and the JSONL audit log. Two consequences shape scanning here:

- **TCP connect scans** already work through the bundled `nmap` (the audited
  `artex-nmap` shim at `/usr/local/bin/nmap`, ahead of stock nmap on PATH). It runs
  one SOCKS5 CONNECT per port through the proxy: `nmap -sT -Pn -n <in-scope-host> -p <ports>`.
  Do **not** run `/usr/bin/nmap` — with no route its results read "filtered" and are
  inconclusive, not evidence.
- **UDP** is refused by that shim (`-sU`), and stock UDP tools have no route. Use the
  SOCKS5 UDP relay described below.

## Reaching a UDP service (SNMP, DNS, NTP)

Start the `artex-udp-bridge` helper for the one target you need, then point the tool at
the local loopback port the bridge listens on:

```
artex-udp-bridge 127.0.0.1:1161 <in-scope-host>:161 &
snmpget -v2c -c public -r1 -t3 127.0.0.1:1161 1.3.6.1.2.1.1.1.0      # sysDescr.0
snmpget -v2c -c public 127.0.0.1:1161 1.3.6.1.2.1.47.1.1.1.1.10.1    # entPhysicalSoftwareRev
```

The bridge does the SOCKS5 UDP ASSOCIATE handshake with the proxy, then forwards each
datagram you send it to the target and returns the replies. The proxy scope-checks and
pins **every datagram's destination**, exactly as it does TCP, and logs an `allow`/`deny`
line per destination with `"protocol":"socks5-udp"`.

- One bridge instance maps **one** `local:port` → **one** `target:port`. Start another
  bridge on a different local port for a second target or service (e.g. `:1053` → `:53`).
- The target must be **in task scope**. A literal-IP target must be covered by a scope
  CIDR; the proxy drops out-of-scope datagrams, so the tool simply times out (no reply),
  which is not evidence of a closed port.
- UDP is unreliable: rely on the tool's own retry/timeout (`-r`/`-t` for net-snmp).
- Kill the bridge (or let the task end) when done; it holds one proxy association open
  while alive.

## Turning results into evidence

- An SNMP `sysDescr.0` / `entPhysicalSoftwareRev` read over the bridge is a **confirmed**
  build string bound to the target's management plane — not a banner inference. Record it
  with its OID and the community string used.
- A reachable SNMP service answering a **guessed** community string (`public`/`private`)
  is itself a finding (weak/default credentials); say so explicitly rather than burying it.
- No reply means inconclusive (filtered, wrong community, host silent, or out of scope) —
  never report it as "closed".

## Known limitations (state these honestly in findings)

- **No UDP port sweep.** The bridge probes a service you name; it is not a `-sU` scanner.
  Enumerate specific known UDP ports (161, 53, 123, 500), not ranges.
- **No raw-packet modes.** No SYN scan, OS fingerprint, ICMP ping, or traceroute — the
  worker cannot send raw packets.
- **No PTR / reverse DNS over the scan path.** Map hostnames from TLS SANs, HTTP
  redirects, or forward-confirmed records.
