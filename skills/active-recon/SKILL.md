---
name: active-recon
description: Invoke this skill when you need basic network-layer connectivity and service-banner recon from ARTEX's own container — traceroute/ping reachability checks, telnet/netcat banner grabbing on a specific host:port, or staging a netcat listener to catch a callback connection during an authorized engagement.
trigger: active recon, active reconnaissance, traceroute, netcat, nc listener, telnet banner, ping sweep, service probe, port connect, reverse shell listener, nc listen
---

# Active Recon Cheatsheet

Source: https://rich-sec.github.io/secnotes/cheatsheets/activerecon.html (a general cheatsheet; commands below are
adjusted for ARTEX's own Debian Linux container, not the Windows/mixed examples in the original).

**Boundary**: this is connectivity/banner-grab recon, not exploitation. A reachable port or a grabbed banner is a lead,
not a finding. Hand confirmed live services off to **network-services-pentesting** (service-specific attack
technique) or, once a vulnerability is actually exploited, to **windows-privesc** / **linux-privesc** /
**active-directory-attacks** as appropriate for the target OS/role. The listener section below only stages
infrastructure to *catch* a callback — it assumes a payload or exploit chain built elsewhere (e.g.
**exploit-development**, **linux-privesc**, **windows-privesc**) is what actually triggers the connect-back; setting
up `nc -lnvp` by itself does nothing offensive.

**Environment note**: `ping`, `telnet`, and `nc` (netcat-openbsd) are confirmed installed in ARTEX's container.
`traceroute` is not on the confirmed-installed list — verify it's present (`which traceroute`) before relying on it;
if it's missing, `nc`/`fping`/`arping`/`scapy` (all confirmed installed) can substitute for most path-probing needs,
or fetch `traceroute` via `apt-get install traceroute` if package access is available.

## Basic Connectivity & Routing

| Purpose | Command |
|---------|---------|
| Trace path to host | `traceroute <IP>` (verify installed first, see note above) |
| Test connectivity | `ping -c 4 <IP>` |
| Count-limited ping | `ping -c 4 <IP>` |

Note: Linux `ping` runs continuously by default until `Ctrl-C` — there is no `-t` flag for "continuous" like
Windows `ping`; on Linux, `-t <ttl>` sets the IP time-to-live instead and takes a numeric argument. Always use
`-c <count>` to bound how long a probe runs.

## Service Probing

| Purpose | Command |
|---------|---------|
| Connect via telnet (banner grab) | `telnet <IP> <PORT>` |
| Connect via netcat | `nc -nvv <IP> <PORT>` |
| Connect with DNS resolution | `nc -vv <DOMAIN> <PORT>` |
| Verbose connect | `nc -v <IP> <PORT>` |

## Listeners (Catch Reverse Shells)

| Purpose | Command |
|---------|---------|
| Basic listener | `nc -lnvp <PORT>` |
| Listener (no DNS, verbose) | `nc -lvp <PORT>` |

## Banner Grabbing

```bash
# HTTP banner via netcat
echo -e "HEAD / HTTP/1.0\r\n\r\n" | nc <IP> 80

# HTTPS banner via openssl
openssl s_client -connect <IP>:443

# FTP banner
nc -nvv <IP> 21

# SMTP banner
nc -nvv <IP> 25
```

## Common Bug Bounty Active Recon Workflow

```bash
# 1. Check if host is alive
ping -c 3 <target>

# 2. Trace routing path
traceroute <target>

# 3. Grab HTTP banner
echo -e "HEAD / HTTP/1.0\r\n\r\n" | nc <target> 80

# 4. Probe specific service port
nc -nvv <target> <port>

# 5. Set up listener for reverse shell callback
nc -lnvp 4444
```

## Netcat Flags Reference

| Flag | Meaning |
|------|---------|
| `-l` | Listen mode |
| `-n` | No DNS resolution |
| `-v` | Verbose |
| `-vv` | Very verbose |
| `-p` | Specify port |
| `-e` | Execute program after connect (not always available) |
| `-u` | UDP mode |
