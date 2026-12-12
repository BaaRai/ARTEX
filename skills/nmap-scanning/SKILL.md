---
name: nmap-scanning
description: NMAP port scanning cheatsheet — scan types, service/version detection, OS detection, NSE scripts, output formats, evasion, and pentesting methodology workflows.
trigger: nmap, port scan, port scanning, nmap scan, syn scan, udp scan, nmap flags, nmap evasion, nmap decoy, nmap stealth, nmap recon, service detection, os detection, nse scripts, nmap scripts, nmap output, nmap aggressive, version detection
---

# NMAP Scanning Cheatsheet

## Environment fit

`nmap` and the full Nmap Scripting Engine (NSE, bundled with it) are confirmed installed in
ARTEX's container and run directly as shown throughout this file. **Companion fast-scanners
referenced elsewhere in the broader pentest literature — `masscan`, `zmap`, `rustscan` — are not
pre-installed here.** If a scan truly needs masscan-class raw throughput (e.g. a very large
external range) that nmap's own `--min-rate`/`-T4`/`-p-` two-phase workflow below can't cover
quickly enough, note that as a gap rather than assuming one of those tools is available — they'd
need to be fetched/compiled at runtime and that hasn't been verified for this environment.

## Scan Types

| Scan Type | Command | Notes |
|-----------|---------|-------|
| ARP Scan | `sudo nmap -PR -sn <CIDR>` | Host discovery on local network |
| ICMP Echo Scan | `sudo nmap -PE -sn <CIDR>` | Ping sweep |
| ICMP Timestamp Scan | `sudo nmap -PP -sn <CIDR>` | Bypass firewalls that block echo |
| ICMP Address Mask Scan | `sudo nmap -PM -sn <CIDR>` | Alternative ICMP type |
| TCP SYN Ping Scan | `sudo nmap -PS22,80,443 -sn <CIDR>` | Host discovery via SYN |
| TCP ACK Ping Scan | `sudo nmap -PA22,80,443 -sn <CIDR>` | Useful when SYN is filtered |
| UDP Ping Scan | `sudo nmap -PU53,161,162 -sn <CIDR>` | Host discovery via UDP |
| TCP Connect Scan | `nmap -sT <target>` | Full 3-way handshake; no root needed |
| TCP SYN Scan | `sudo nmap -sS <target>` | Half-open; stealthier than -sT |
| UDP Scan | `sudo nmap -sU <target>` | Slow; misses many UDP services without -sV |
| TCP Null Scan | `sudo nmap -sN <target>` | No flags set; bypasses some stateless firewalls |
| TCP FIN Scan | `sudo nmap -sF <target>` | Only FIN flag; RFC-compliant closed ports reply RST |
| TCP Xmas Scan | `sudo nmap -sX <target>` | FIN+PSH+URG flags |
| TCP Maimon Scan | `sudo nmap -sM <target>` | FIN+ACK; BSD systems drop open port packets |
| TCP ACK Scan | `sudo nmap -sA <target>` | Maps firewall rules, not open ports |
| TCP Window Scan | `sudo nmap -sW <target>` | Differentiates open/closed via window size |
| Custom TCP Scan | `sudo nmap --scanflags URGACKPSHRSTSYNFIN <target>` | Set arbitrary TCP flags |

## Service and Version Detection

Version detection probes open ports to fingerprint the running service and software version. Results feed directly into exploit searches (step 4 of pentest methodology).

| Flag | Purpose |
|------|---------|
| `-sV` | Enable service/version detection |
| `--version-intensity 0` | Lightest probe set — fastest, least accurate |
| `--version-intensity 5` | Default intensity (1–9 scale) |
| `--version-intensity 9` | Try every probe — slowest, most accurate |
| `--version-light` | Alias for `--version-intensity 2` |
| `--version-all` | Alias for `--version-intensity 9` |
| `--version-trace` | Print detailed version detection activity for debugging |

```bash
# Standard version scan
nmap -sV -p 22,80,443,8080 <target>

# Max accuracy on unknown service
nmap -sV --version-all -p <port> <target>

# UDP version detection (critical — UDP scan alone marks many ports open|filtered)
sudo nmap -sU -sV --version-intensity 0 --top-ports 20 <target>
```

## OS Detection

OS detection sends a series of TCP/UDP/ICMP probes and matches responses against a fingerprint database. Requires at least one open and one closed port for reliable results.

| Flag | Purpose |
|------|---------|
| `-O` | Enable OS detection |
| `--osscan-limit` | Only attempt OS detection on promising hosts (open + closed port) |
| `--osscan-guess` | Guess aggressively when no exact match; shows closest match with % confidence |
| `--max-os-tries 1` | Limit retries for faster scans |

```bash
# Basic OS detection
sudo nmap -O <target>

# Force a guess even with poor match
sudo nmap -O --osscan-guess <target>

# OS + version together
sudo nmap -O -sV <target>
```

**Tip:** If only filtered ports are found, OS detection will fail. Run a full SYN scan first to confirm open/closed ports before running `-O`.

## NSE Scripts

The Nmap Scripting Engine (NSE) extends nmap with Lua scripts. Scripts are grouped into categories.

### Script Categories

| Category | Description |
|----------|-------------|
| `auth` | Authentication bypass and credential tests |
| `broadcast` | LAN discovery via broadcast probes |
| `brute` | Credential brute-force against services |
| `default` | Safe, fast, high-value scripts — run with `-sC` |
| `discovery` | Gather more target info: SNMP, DNS, SMB shares |
| `dos` | Denial-of-service tests — use with care |
| `exploit` | Active exploitation attempts |
| `external` | Queries third-party databases (Shodan, etc.) |
| `fuzzer` | Send malformed/random data to find crashes |
| `intrusive` | Likely to crash/alter target; not in `default` |
| `malware` | Backdoor/trojan detection |
| `safe` | Low impact; unlikely to crash services |
| `version` | Version detection helpers (used with `-sV`) |
| `vuln` | CVE/misconfiguration checks — popular for quick wins |

### Running Scripts

```bash
# Run default scripts (equivalent to -sC)
nmap --script=default <target>
nmap -sC <target>

# Run a specific category
nmap --script=vuln <target>
nmap --script=auth <target>

# Run multiple categories
nmap --script="default,vuln" <target>

# Run a single named script
nmap --script=http-enum <target>

# Run scripts matching a pattern
nmap --script="smb-vuln-*" <target>

# Pass arguments to a script
nmap --script=http-brute --script-args userdb=users.txt,passdb=pass.txt <target>
```

### Common Scripts by Service

**HTTP / HTTPS**
```bash
nmap --script=http-enum,http-methods,http-headers,http-title -p 80,443,8080 <target>
nmap --script=http-shellshock -p 80 <target>
nmap --script=http-auth-finder,http-default-accounts -p 80,443 <target>
```

**SMB / Windows**
```bash
nmap --script=smb-vuln-ms17-010 -p 445 <target>          # EternalBlue
nmap --script=smb-vuln-ms08-067 -p 445 <target>          # MS08-067
nmap --script=smb-enum-shares,smb-enum-users -p 445 <target>
nmap --script=smb-security-mode -p 445 <target>
nmap --script="smb-vuln-*" -p 445 <target>               # All SMB vulns
```

**FTP**
```bash
nmap --script=ftp-anon,ftp-bounce,ftp-proftpd-backdoor -p 21 <target>
```

**SSH**
```bash
nmap --script=ssh-auth-methods,ssh-hostkey,ssh2-enum-algos -p 22 <target>
```

**DNS**
```bash
nmap --script=dns-zone-transfer,dns-recursion,dns-cache-snoop -p 53 <target>
```

**SMTP**
```bash
nmap --script=smtp-enum-users,smtp-commands,smtp-open-relay -p 25,587 <target>
```

**SSL/TLS**
```bash
nmap --script=ssl-cert,ssl-enum-ciphers,ssl-dh-params -p 443 <target>
nmap --script=ssl-heartbleed -p 443 <target>              # Heartbleed
```

**SNMP**
```bash
nmap --script=snmp-info,snmp-brute,snmp-sysdescr -sU -p 161 <target>
```

**MySQL / MSSQL**
```bash
nmap --script=mysql-info,mysql-empty-password,mysql-databases -p 3306 <target>
nmap --script=ms-sql-info,ms-sql-empty-password,ms-sql-config -p 1433 <target>
```

**RDP**
```bash
nmap --script=rdp-enum-encryption,rdp-vuln-ms12-020 -p 3389 <target>
```

## Output Formats

Always save output during engagements. Use `-oA` to capture all formats at once.

| Flag | Format | Use Case |
|------|--------|----------|
| `-oN <file>` | Normal (human-readable) | Default review |
| `-oX <file>` | XML | Import into Metasploit, custom parsers |
| `-oG <file>` | Grepable | Quick `grep`/`awk` pipelines |
| `-oS <file>` | Script kiddie | Novelty only |
| `-oA <basename>` | All three (normal + XML + grepable) | Standard engagement practice |

```bash
# Save all formats with a single flag
sudo nmap -sS -sV -sC -p- -T4 <target> -oA scan_results

# Grep open ports from grepable output
grep "open" scan_results.gnmap

# Extract just port numbers for follow-up scan
grep "open" scan_results.gnmap | grep -oP '\d+/open' | cut -d/ -f1 | sort -u
```

## Verbosity and Open-Port Filtering

| Flag | Purpose |
|------|---------|
| `-v` | Verbose — print results as discovered |
| `-vv` | Very verbose — more detail per result |
| `--open` | Show only open (and open\|filtered) ports; suppress closed/filtered noise |
| `--reason` | Show reason for each port state (e.g. syn-ack, reset) |
| `-d` | Debug mode |
| `-dd` | Enhanced debug detail |
| `--packet-trace` | Print every packet sent/received |
| `--traceroute` | Execute traceroute to target |

```bash
# Real-time results + open-only filter
sudo nmap -sS -p- --min-rate 5000 -v --open <target>
```

## Aggressive Scan Mode

`-A` is a shorthand that enables OS detection (`-O`), version detection (`-sV`), default scripts (`-sC`), and traceroute simultaneously.

```bash
# Full aggressive scan
sudo nmap -A <target>

# Aggressive scan on specific ports
sudo nmap -A -p 22,80,443,445,3389 <target>

# Aggressive + all ports + save output
sudo nmap -A -p- -T4 <target> -oA aggressive_full
```

**Note:** `-A` is loud. Use only when stealth is not required or a cover already exists.

## Port Selection

| Flag | Purpose |
|------|---------|
| `-p-` | All 65535 ports |
| `-p 1-1023` | Ports 1–1023 |
| `-p 22,80,443` | Specific ports |
| `-F` | Top 100 most common ports |
| `--top-ports 1000` | Top N most common ports |
| `-r` | Scan ports in consecutive order (no randomization) |

## Speed and Timing

| Flag | Purpose |
|------|---------|
| `-T0` | Paranoid — very slow, IDS evasion |
| `-T1` | Sneaky |
| `-T2` | Polite |
| `-T3` | Normal (default) |
| `-T4` | Aggressive — faster, louder |
| `-T5` | Insane — fastest, most detectable |
| `--max-rate 50` | Cap at 50 packets/sec |
| `--min-rate 15` | Floor at 15 packets/sec |
| `--min-parallelism 100` | At least 100 parallel probes |
| `--scan-delay <ms>` | Wait N ms between probes (IDS evasion) |
| `--max-scan-delay <ms>` | Cap adaptive delay at N ms |

## Evasion Techniques

### Basic Evasion

| Technique | Command |
|-----------|---------|
| Spoofed Source IP | `sudo nmap -S <SPOOFED_IP> <target>` |
| Spoofed MAC Address | `sudo nmap --spoof-mac <SPOOFED_MAC> <target>` |
| Spoof MAC as vendor prefix | `sudo nmap --spoof-mac Dell <target>` |
| Decoy Scan | `nmap -D <DECOY_IP>,ME <target>` |
| Random decoys | `nmap -D RND:10 <target>` |
| Idle (Zombie) Scan | `sudo nmap -sI <ZOMBIE_IP> <target>` |
| Fragment packets (8 bytes) | `sudo nmap -f <target>` |
| Fragment packets (16 bytes) | `sudo nmap -ff <target>` |
| Custom MTU fragmentation | `sudo nmap --mtu 24 <target>` |
| Custom source port | `sudo nmap --source-port 53 <target>` |
| Append random data | `sudo nmap --data-length 25 <target>` |
| Randomize host scan order | `nmap --randomize-hosts -iL hosts.txt` |

### Advanced Firewall/IDS Evasion

```bash
# Source port 53 or 80 — often allowed through stateless ACLs
sudo nmap -sS --source-port 53 <target>
sudo nmap -sS --source-port 80 <target>

# Combine decoys + fragmentation + random data + timing
sudo nmap -sS -D RND:5,ME -f --data-length 15 -T2 --scan-delay 500ms <target>

# Zombie/idle scan — your IP never appears in target logs
# First find a suitable zombie (low traffic, predictable IPID)
sudo nmap -sI <zombie_ip>:<zombie_port> <target>

# Bad TCP checksum — some IDS/IPS pass invalid packets that hosts reject
sudo nmap --badsum <target>

# Append hex data to packets to confuse signature matching
sudo nmap --data-string "GET / HTTP/1.0\r\n" <target>

# IPv6 scan — many security appliances have weaker IPv6 inspection
nmap -6 <ipv6_target>

# Use a specific network interface
sudo nmap -e eth0 <target>
```

### Idle Scan (Fully Blind / Stealthy)

The idle scan uses a "zombie" host with a predictable IP ID sequence. Your IP address never contacts the target directly.

```bash
# Step 1: Verify the zombie has a predictable IPID
sudo nmap -O -sV --script=ipidseq <zombie_ip>
# Look for "Incremental" or "Broken little-endian incremental" in output

# Step 2: Run the idle scan
sudo nmap -sI <zombie_ip> <target> -p 80,443,445

# Step 3: Specify zombie source port if needed
sudo nmap -sI <zombie_ip>:80 <target>
```

## Two-Phase Recon Workflow (HackTricks Methodology)

The HackTricks pentesting methodology (step 3: port scan / service discovery) recommends a two-phase approach to balance speed and accuracy.

### Phase 1: Fast Port Discovery

```bash
# All-ports SYN sweep — find every open port quickly
sudo nmap -sS -p- --min-rate 5000 -T4 --open -v <target> -oG phase1.gnmap

# Extract discovered ports
open_ports=$(grep "open" phase1.gnmap | grep -oP '\d+/open' | cut -d/ -f1 | tr '\n' ',' | sed 's/,$//')
echo "Open ports: $open_ports"
```

### Phase 2: Deep Enumeration on Discovered Ports

```bash
# Service version + default scripts + OS detection on confirmed open ports only
sudo nmap -sS -sV -sC -O --osscan-guess -p "$open_ports" <target> -oA phase2_deep

# Vulnerability scripts on confirmed ports
nmap --script=vuln -p "$open_ports" <target> -oN phase2_vuln.txt
```

### Full One-Line Aggressive Scan

```bash
# Single command: all ports, version, scripts, OS, save all formats
sudo nmap -A -p- -T4 --min-rate 5000 --open -v <target> -oA fullscan
```

### UDP Top Ports

```bash
# Fast UDP top-20 (version detection avoids open|filtered ambiguity)
sudo nmap -sU -sV --version-intensity 0 --top-ports 20 <target> -oN udp_scan.txt

# Comprehensive UDP top-100
sudo nmap -sU -sV --top-ports 100 <target> -oN udp_top100.txt
```

### Stealth + Enumeration Combination

```bash
# Stealth discovery with decoys, then normal service scan
sudo nmap -sS -D RND:10 --source-port 53 -T2 -p- <target> -oG stealth_ports.gnmap

open_ports=$(grep "open" stealth_ports.gnmap | grep -oP '\d+/open' | cut -d/ -f1 | tr '\n' ',' | sed 's/,$//')
nmap -sV -sC -p "$open_ports" <target> -oA stealth_services
```

### Internal Network Discovery

```bash
# ARP sweep local subnet
sudo nmap -PR -sn 192.168.1.0/24 -oG arp_hosts.gnmap

# Extract live hosts
grep "Up" arp_hosts.gnmap | awk '{print $2}' > live_hosts.txt

# Scan live hosts
sudo nmap -sS -sV -sC --top-ports 1000 -iL live_hosts.txt -oA internal_scan
```

## Post-Scan: Feed Results Into Exploit Search

After phase 2, service versions from `-sV` map directly to CVE searches:

```bash
# Extract service/version strings from XML output (requires xmllint or python)
python3 -c "
import xml.etree.ElementTree as ET
tree = ET.parse('phase2_deep.xml')
for port in tree.findall('.//port'):
    svc = port.find('service')
    if svc is not None:
        print(f\"{port.get('portid')}/{port.get('protocol')} {svc.get('name','')} {svc.get('product','')} {svc.get('version','')}\"
)" 

# Search exploits with searchsploit (Kali/WSL)
searchsploit "apache 2.4.49"
searchsploit "vsftpd 2.3.4"
```

## Quick Reference Card

```bash
# Host discovery only (no port scan)
sudo nmap -sn 192.168.1.0/24

# Fast top-1000 ports
nmap --top-ports 1000 <target>

# Full port + version + scripts (standard engagement start)
sudo nmap -sS -sV -sC -p- -T4 --open <target> -oA full

# Aggressive all-in-one
sudo nmap -A -p- <target> -oA aggressive

# Stealth SYN with decoys
sudo nmap -sS -D RND:10 -T2 <target>

# UDP top 20 with version
sudo nmap -sU -sV --top-ports 20 <target>

# Vuln scripts on web ports
nmap --script=vuln -p 80,443 <target>

# SMB EternalBlue check
nmap --script=smb-vuln-ms17-010 -p 445 <target>

# SSL/TLS audit
nmap --script=ssl-cert,ssl-enum-ciphers -p 443 <target>

# Save all output formats
sudo nmap -sS -sV -sC -O -p- -T4 <target> -oA results
```

---

## Related Skills

- **[external-recon](../external-recon/SKILL.md)** / **[web-pentesting](../web-pentesting/SKILL.md)** — broader recon/pentest workflows that call into these scan techniques
- **[network-services-pentesting](../network-services-pentesting/SKILL.md)** — the deeper per-protocol enumeration (SMB/LDAP/Kerberos/MSSQL) that picks up once this file's scans find those ports open
