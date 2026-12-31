#!/usr/bin/env python3
"""
Spectranox Security OS — Universal Kali Linux & Parrot Security Tools Engine
============================================================================
Zero-external-dependency (Python 3 standard library only) catalog, intent
resolver, web/YouTube browser launcher, and privileged Kali tool runner for
Spectranox Security AI on Spectranox Security OS.

Capabilities:
  1. Comprehensive structured catalog covering all 14 Kali Linux + Parrot OS
     tool categories (network capture, scanning, web auditing, DNS/OSINT, TLS,
     SMB/AD/SNMP, wireless, forensics, reverse engineering, system auditing,
     privacy/Tor, database/socket diagnostics, lab frameworks & desktop apps).
  2. Live system discovery of all installed `/usr/share/applications/kali-*.desktop`
     and CLI security binaries on Spectranox OS.
  3. Smart `run_kali_tool` execution engine:
     - Runs CLI tools with full root/sudo privilege when invoked under `sudo`.
     - Launches GUI capture/security tools cleanly on the live XFCE desktop:
       * Packet capture GUIs (`wireshark`) keep root capture capability while
         forwarding the active desktop user's `DISPLAY` & `XAUTHORITY` (so X11
         never rejects root!).
       * Standard desktop GUI apps (`firefox-esr`, `torbrowser-launcher`,
         `burpsuite`, `zaproxy`, `ghidra`, `maltego`, `codium`, `zed`) run
         cleanly under the desktop user's session environment.
     - Launches interactive console tools (`msfconsole`, `kismet`, `wifite`,
       `bettercap`, `airgeddon`, `radare2`, `gdb`) in a dedicated `xfce4-terminal`
       window when no non-interactive flags are supplied.
  4. Smart `open_web_url` launcher:
     - Opens any URL, website shortcut (`youtube`, `google`, `github`,
       `skillsuprise`, `spotify`, etc.), or YouTube search/autoplay query
       directly in the desktop browser (`firefox-esr` / `torbrowser-launcher` /
       `spectranox-redevil`).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

try:
    import spectranox_os_actions as osa  # type: ignore
except ImportError:
    osa = None  # type: ignore

_BASE_NAME = re.compile(r"(?<![A-Za-z0-9])(kali|offsec|backtrack)(?![A-Za-z0-9])", re.IGNORECASE)  # SiriKali stays
_BASE_PREFIX = re.compile(r"(?i)^(?:kali|offsec)-")   # the base system's prefix on menu ids (kali-nmap)
APPS_DIR = Path("/usr/share/applications")
APP_OVERRIDES = Path("/usr/local/share/applications")   # where the OS hides entries


def _noop_log(tag: str, msg: str) -> None:
    pass


# GUI tools that require root/cap_net_raw for live packet capture (forward XAUTHORITY!)
ROOT_GUI_TOOLS: set[str] = {
    "wireshark",
    "etherape",
    "zenmap",
    "fern-wifi-cracker",
    "gparted",
}

# GUI desktop tools that should drop privileges to the desktop user under `sudo`
USER_GUI_TOOLS: set[str] = {
    "firefox",
    "firefox-esr",
    "torbrowser-launcher",
    "tor-browser",
    "chromium",
    "google-chrome",
    "spectranox-redevil",
    "burpsuite",
    "zaproxy",
    "owasp-zap",
    "ghidra",
    "maltego",
    "autopsy",
    "dirbuster",
    "johnny",
    "ophcrack",
    "anonsurf-gtk",
    "zulucrypt-gui",
    "zulumount-gui",
    "encryptpad",
    "codium",
    "zed",
    "logseq",
    "rocket",
    "thunar",
    "xfce4-terminal",
    "qterminal",
    "vlc",
    "gimp",
    "mousepad",
    "spiderfoot",
}

# Interactive console/TUI tools: spawn a visible terminal window if invoked bare (no non-interactive flags)
INTERACTIVE_TUI_TOOLS: set[str] = {
    "msfconsole",
    "kismet",
    "wifite",
    "airgeddon",
    "bettercap",
    "ettercap",
    "mitmproxy",
    "responder",
    "htop",
    "btop",
    "top",
    "iftop",
    "nethogs",
    "tcpdump-live",
    "r2",
    "radare2",
    "rizin",
    "gdb",
    "testdisk",
    "photorec",
    "mc",
    "nano",
    "vim",
    "nvim",
    "tmux",
    "scapy",
    "evil-winrm",
}

# What a user may see when the launcher itself fails (docs/ERROR-MESSAGES.md): fixed plain
# sentences. Python's own error text and the command line go to the root-only detail log.
MSG_TOOL_NOT_STARTED = "{tool} could not be started. It may not be installed."
MSG_TOOL_NO_RIGHTS = "{tool} could not be started: you do not have the rights for it."
MSG_TOOL_TOO_SLOW = "{tool} took too long to start and was stopped. Try again."


def _not_started_sentence(tool: str, exc: BaseException) -> str:
    """Why a tool did not start, as far as it is known: missing rights and "too slow" are not
    "it may not be installed"."""
    if isinstance(exc, PermissionError):
        return MSG_TOOL_NO_RIGHTS.format(tool=tool)
    if isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
        return MSG_TOOL_TOO_SLOW.format(tool=tool)
    return MSG_TOOL_NOT_STARTED.format(tool=tool)
MSG_BROWSER_NOT_STARTED = "The web browser could not be started. It may not be installed."
_GUARD_FOR_DETAILS: list = []


def _detail(code: str, detail: Any = "") -> None:
    """Keep the detail of a fault for root (the root-only detail log). Never raises, never prints."""
    try:
        if not _GUARD_FOR_DETAILS:
            found = None
            for folder in ("/usr/local/lib/spectranox", os.path.dirname(os.path.abspath(__file__))):
                candidate = os.path.join(folder, "spectranox_guard.py")
                if os.path.isfile(candidate):
                    spec = importlib.util.spec_from_file_location("spectranox_guard", candidate)
                    found = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(found)  # type: ignore[union-attr]
                    break
            _GUARD_FOR_DETAILS.append(found)
        if _GUARD_FOR_DETAILS[0] is not None:
            _GUARD_FOR_DETAILS[0].detail_log("tools", code, detail)
    except Exception:
        pass


# Catastrophic host-destruction guards (ONLY blocks wiping/bricking the host OS itself)
CATASTROPHIC_DESTRUCTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/|/\*|~|\$HOME)(?:\s|$|;|&&|\|)"), "It would delete the whole system or your whole home folder."),
    (re.compile(r"\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(?:/|/\*|~|\$HOME)(?:\s|$|;|&&|\|)"), "It would delete the whole system or your whole home folder."),
    (re.compile(r"\brm\s+.*--no-preserve-root", re.IGNORECASE), "It would delete the whole system."),
    (re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b", re.IGNORECASE), "It would erase a disk by formatting it."),
    (re.compile(r"\bdd\b.*\bof=/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z])(?:\s|$)", re.IGNORECASE), "It would overwrite a whole disk."),
    (re.compile(r"\bwipefs\b.*/dev/", re.IGNORECASE), "It would wipe a disk."),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"), "It would start copies of itself without end, until this computer stops answering."),
    (re.compile(r"\bchmod\s+-R\s+777\s+/(?:\s|$)", re.IGNORECASE), "It would let everybody change every file of the system."),
]

# Well-known web platforms for natural-language "open youtube", "play song", etc.
WEB_SITE_SHORTCUTS: dict[str, str] = {
    "youtube": "https://www.youtube.com",
    "yt": "https://www.youtube.com",
    "google": "https://www.google.com",
    "github": "https://github.com",
    "skillsuprise": "https://skillsuprise.com",
    "skills uprise": "https://skillsuprise.com",
    "gmail": "https://mail.google.com",
    "spotify": "https://open.spotify.com",
    "wikipedia": "https://en.wikipedia.org",
    "reddit": "https://www.reddit.com",
    "shodan": "https://www.shodan.io",
    "virustotal": "https://www.virustotal.com",
    "exploitdb": "https://www.exploit-db.com",
    "kali docs": "https://www.kali.org/docs/",
    "kali tools": "https://www.kali.org/tools/",
    "owasp": "https://owasp.org",
    "cve": "https://cve.mitre.org",
    "nvd": "https://nvd.nist.gov",
    "hackthebox": "https://www.hackthebox.com",
    "tryhackme": "https://tryhackme.com",
    "duckduckgo": "https://duckduckgo.com",
}

# Master catalog of core Kali Linux & Parrot OS security tools (tool -> metadata)
KALI_TOOL_CATALOG: dict[str, dict[str, Any]] = {
    # 1. Packet Capture & Network Traffic Analysis
    "wireshark": {
        "category": "packet_capture",
        "mode": "gui",
        "default_cmd": "wireshark -i any -k",
        "summary": "GUI network protocol analyzer for live packet capture and deep traffic inspection",
        "keywords": ["capture network logs", "sniff packets", "packet capture", "network traffic", "wireshark", "inspect packets", "live traffic"],
    },
    "tshark": {
        "category": "packet_capture",
        "mode": "cli",
        "default_cmd": "tshark -i any -c 25",
        "summary": "Terminal/CLI Wireshark protocol analyzer for packet capture and PCAP filtering",
        "keywords": ["tshark", "cli packet capture", "terminal capture", "read pcap", "analyze pcap"],
    },
    "tcpdump": {
        "category": "packet_capture",
        "mode": "cli",
        "default_cmd": "tcpdump -i any -n -c 25",
        "summary": "Lightweight CLI packet sniffer for network headers, TCP/UDP/DNS/ICMP capture",
        "keywords": ["tcpdump", "dump packets", "sniff network cli", "network log cli"],
    },
    "arp-scan": {
        "category": "network_discovery",
        "mode": "cli",
        "default_cmd": "arp-scan --localnet",
        "summary": "Fast ARP scanner to discover all active devices and MAC vendors on the local LAN",
        "keywords": ["devices on network", "lan devices", "arp scan", "who is on my wifi", "local network hosts"],
    },
    "netdiscover": {
        "category": "network_discovery",
        "mode": "cli",
        "default_cmd": "netdiscover -P -N -c 2 -r 192.168.1.0/24",
        "summary": "Active/passive ARP reconnaissance tool for discovering live hosts on local subnets",
        "keywords": ["netdiscover", "discover lan hosts", "subnet discovery"],
    },
    "nmap": {
        "category": "network_discovery",
        "mode": "cli",
        "default_cmd": "nmap -sV --top-ports 100",
        "summary": "Network mapper for host discovery, port scanning, OS & service version detection",
        "keywords": ["nmap", "port scan", "open ports", "service version", "network scan"],
    },
    "masscan": {
        "category": "network_discovery",
        "mode": "cli",
        "default_cmd": "masscan --top-ports 100 --rate 500",
        "summary": "Ultra-fast asynchronous TCP port scanner for large IP ranges",
        "keywords": ["masscan", "fast port scan", "high speed scan"],
    },
    "fping": {
        "category": "network_discovery",
        "mode": "cli",
        "default_cmd": "fping -a -g 192.168.1.0/24 2>/dev/null",
        "summary": "Parallel ICMP ping sweeper for live host discovery",
        "keywords": ["ping sweep", "fping", "alive hosts"],
    },
    "p0f": {
        "category": "packet_capture",
        "mode": "terminal",
        "default_cmd": "p0f",
        "summary": "Passive OS fingerprinting from live network traffic without sending probes",
        "keywords": ["passive os fingerprint", "p0f"],
    },
    # 2. Web Application Analysis & Vulnerability Scanning
    "nikto": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "nikto -h",
        "summary": "Web server vulnerability scanner checking outdated software, headers, and misconfigurations",
        "keywords": ["nikto", "web server scan", "web vulnerabilities", "http vulnerability scan"],
    },
    "gobuster": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "gobuster dir -w /usr/share/wordlists/dirb/common.txt -u",
        "summary": "Fast directory, file, DNS, and vhost brute-force discovery tool",
        "keywords": ["gobuster", "hidden directories", "directory scan", "dir busting", "find web paths"],
    },
    "feroxbuster": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "feroxbuster --no-state -w /usr/share/wordlists/dirb/common.txt -u",
        "summary": "Recursive high-speed Rust content/directory discovery scanner",
        "keywords": ["feroxbuster", "recursive directory scan"],
    },
    "ffuf": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "ffuf -w /usr/share/wordlists/dirb/common.txt -u",
        "summary": "Fast web fuzzer for paths, parameters, headers, and virtual hosts",
        "keywords": ["ffuf", "fuzz web", "parameter fuzzing", "vhost fuzzing"],
    },
    "dirb": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "dirb",
        "summary": "Web content scanner searching for hidden directories and files using wordlists",
        "keywords": ["dirb", "web directory scanner"],
    },
    "dirsearch": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "dirsearch -u",
        "summary": "Python web path and extension scanner",
        "keywords": ["dirsearch"],
    },
    "whatweb": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "whatweb -v",
        "summary": "Website technology stack fingerprinter (CMS, frameworks, servers, headers)",
        "keywords": ["whatweb", "fingerprint website", "tech stack", "cms detection"],
    },
    "wafw00f": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "wafw00f",
        "summary": "Web Application Firewall (WAF) detector and fingerprinter",
        "keywords": ["wafw00f", "detect waf", "check firewall website", "web application firewall"],
    },
    "wpscan": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "wpscan --url",
        "summary": "WordPress security scanner for themes, plugins, users, and config posture",
        "keywords": ["wpscan", "wordpress scan", "audit wordpress"],
    },
    "nuclei": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "nuclei -u",
        "summary": "Template-based fast vulnerability and misconfiguration scanner",
        "keywords": ["nuclei", "template vulnerability scan", "cve scan"],
    },
    "httpx": {
        "category": "web_security",
        "mode": "cli",
        "default_cmd": "httpx -title -tech-detect -status-code -u",
        "summary": "Fast multi-purpose HTTP prober for status codes, titles, and tech detection",
        "keywords": ["httpx", "probe http"],
    },
    "burpsuite": {
        "category": "web_security",
        "mode": "gui",
        "default_cmd": "burpsuite",
        "summary": "GUI intercepting HTTP/HTTPS proxy and web application security workbench",
        "keywords": ["burp", "burp suite", "burpsuite", "intercept http", "web proxy"],
    },
    "zaproxy": {
        "category": "web_security",
        "mode": "gui",
        "default_cmd": "zaproxy",
        "summary": "OWASP ZAP GUI web application security scanner and intercepting proxy",
        "keywords": ["zap", "owasp zap", "zaproxy"],
    },
    "sqlmap": {
        "category": "database_assessment",
        "mode": "cli",
        "default_cmd": "sqlmap --batch -u",
        "summary": "Automated SQL injection detection and database auditing tool for authorized targets",
        "keywords": ["sqlmap", "sql injection test", "check sqli", "test database injection"],
    },
    # 3. DNS, OSINT & Subdomain Enumeration
    "dnsrecon": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "dnsrecon -d",
        "summary": "Comprehensive DNS enumeration (A/AAAA/MX/NS/TXT/SRV/AXFR zone transfer checks)",
        "keywords": ["dnsrecon", "dns enumeration", "dns records", "zone transfer"],
    },
    "dnsenum": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "dnsenum",
        "summary": "Multithreaded DNS record, nameserver, and subdomain enumeration",
        "keywords": ["dnsenum"],
    },
    "fierce": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "fierce --domain",
        "summary": "DNS reconnaissance tool for locating non-contiguous IP space and hostnames",
        "keywords": ["fierce"],
    },
    "dig": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "dig ANY +noall +answer",
        "summary": "DNS lookup utility for querying A, AAAA, MX, NS, TXT, SPF, DMARC records",
        "keywords": ["dig", "dns lookup", "mx records", "txt records"],
    },
    "whois": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "whois",
        "summary": "Domain and IP block registration / registrar / ASN intelligence lookup",
        "keywords": ["whois", "domain owner", "registrar lookup"],
    },
    "subfinder": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "subfinder -silent -d",
        "summary": "Fast passive subdomain discovery tool aggregating public OSINT sources",
        "keywords": ["subfinder", "passive subdomains"],
    },
    "amass": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "amass enum -passive -d",
        "summary": "OWASP Amass attack surface mapping and passive subdomain discovery",
        "keywords": ["amass", "attack surface mapping"],
    },
    "theHarvester": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "theHarvester -b crtsh,hackertarget -d",
        "summary": "OSINT gatherer for public emails, subdomains, hosts, and banners",
        "keywords": ["theharvester", "harvest emails", "osint gather"],
    },
    "sherlock": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "sherlock --timeout 8",
        "summary": "OSINT username lookup across hundreds of public social networks",
        "keywords": ["sherlock", "find username", "social media osint"],
    },
    "maltego": {
        "category": "dns_osint",
        "mode": "gui",
        "default_cmd": "maltego",
        "summary": "Visual OSINT link-analysis and entity graph platform",
        "keywords": ["maltego", "osint graph"],
    },
    "spiderfoot": {
        "category": "dns_osint",
        "mode": "cli",
        "default_cmd": "spiderfoot -l 127.0.0.1:5001",
        "summary": "Automated OSINT intelligence collection framework",
        "keywords": ["spiderfoot"],
    },
    # 4. SSL / TLS Analysis
    "sslscan": {
        "category": "tls_crypto",
        "mode": "cli",
        "default_cmd": "sslscan --no-colour",
        "summary": "Fast TLS/SSL protocol, cipher suite, and certificate vulnerability analyzer",
        "keywords": ["sslscan", "ssl ciphers", "tls audit", "check ssl vulnerabilities"],
    },
    "sslyze": {
        "category": "tls_crypto",
        "mode": "cli",
        "default_cmd": "sslyze",
        "summary": "Deep SSL/TLS server configuration scanner (Heartbleed, ROBOT, HSTS, cert chain)",
        "keywords": ["sslyze", "deep tls scan"],
    },
    # 5. SMB / SNMP / Directory / Network Service Auditing
    "enum4linux": {
        "category": "service_enum",
        "mode": "cli",
        "default_cmd": "enum4linux -a",
        "summary": "Windows/Samba SMB share, user, group, and policy enumerator",
        "keywords": ["enum4linux", "smb enumeration", "enumerate windows shares", "samba enum"],
    },
    "enum4linux-ng": {
        "category": "service_enum",
        "mode": "cli",
        "default_cmd": "enum4linux-ng -A",
        "summary": "Next-generation SMB/RPC/LDAP enumerator with structured output",
        "keywords": ["enum4linux-ng"],
    },
    "smbclient": {
        "category": "service_enum",
        "mode": "cli",
        "default_cmd": "smbclient -N -L",
        "summary": "SMB/CIFS client to list and access shared folders on Windows/Samba hosts",
        "keywords": ["smbclient", "list smb shares", "shared folders"],
    },
    "smbmap": {
        "category": "service_enum",
        "mode": "cli",
        "default_cmd": "smbmap -H",
        "summary": "SMB share permissions auditor showing read/write access across shares",
        "keywords": ["smbmap", "smb permissions"],
    },
    "nxc": {
        "category": "service_enum",
        "mode": "cli",
        "default_cmd": "nxc smb",
        "summary": "NetExec (formerly CrackMapExec) multi-protocol network/AD auditing tool",
        "keywords": ["netexec", "nxc", "crackmapexec", "active directory enum"],
    },
    "snmpwalk": {
        "category": "service_enum",
        "mode": "cli",
        "default_cmd": "snmpwalk -v2c -c public",
        "summary": "SNMP MIB tree walker for auditing routers, switches, and managed devices",
        "keywords": ["snmpwalk", "snmp audit", "snmp enumeration"],
    },
    "ldapsearch": {
        "category": "service_enum",
        "mode": "cli",
        "default_cmd": "ldapsearch -x -H",
        "summary": "LDAP directory query tool for Active Directory & OpenLDAP inspection",
        "keywords": ["ldapsearch", "ldap query", "ldap enum"],
    },
    # 6. Password & Hash Analysis (Authorized Lab/Audit Context)
    "hashid": {
        "category": "password_audit",
        "mode": "cli",
        "default_cmd": "hashid",
        "summary": "Identifies cryptographic hash algorithms (MD5, SHA-256, bcrypt, NTLM, etc.)",
        "keywords": ["hashid", "identify hash", "what hash type", "hash identifier"],
    },
    "john": {
        "category": "password_audit",
        "mode": "cli",
        "default_cmd": "john",
        "summary": "John the Ripper offline password strength auditor and hash recovery tool",
        "keywords": ["john", "john the ripper", "audit password hash", "crack hash"],
    },
    "hashcat": {
        "category": "password_audit",
        "mode": "cli",
        "default_cmd": "hashcat",
        "summary": "High-performance GPU/CPU offline password hash auditing utility",
        "keywords": ["hashcat", "gpu hash audit"],
    },
    "hydra": {
        "category": "password_audit",
        "mode": "cli",
        "default_cmd": "hydra",
        "summary": "Authorized network authentication strength tester across SSH/HTTP/FTP/RDP",
        "keywords": ["hydra", "login audit"],
    },
    "crunch": {
        "category": "password_audit",
        "mode": "cli",
        "default_cmd": "crunch",
        "summary": "Custom pattern wordlist generator for authorized password audits",
        "keywords": ["crunch", "generate wordlist"],
    },
    "cewl": {
        "category": "password_audit",
        "mode": "cli",
        "default_cmd": "cewl",
        "summary": "Custom website keyword spider for building targeted audit wordlists",
        "keywords": ["cewl", "site wordlist"],
    },
    # 7. Wireless & Bluetooth Tools
    "airmon-ng": {
        "category": "wireless",
        "mode": "cli",
        "default_cmd": "airmon-ng",
        "summary": "Inspect wireless interfaces and manage monitor mode",
        "keywords": ["airmon-ng", "monitor mode", "wireless interfaces", "wifi adapter"],
    },
    "airodump-ng": {
        "category": "wireless",
        "mode": "terminal",
        "default_cmd": "airodump-ng",
        "summary": "802.11 wireless access point and client packet capture monitor",
        "keywords": ["airodump-ng", "capture wifi packets", "wifi monitor"],
    },
    "aircrack-ng": {
        "category": "wireless",
        "mode": "cli",
        "default_cmd": "aircrack-ng",
        "summary": "Wireless WEP/WPA/WPA2 handshake security auditing suite",
        "keywords": ["aircrack-ng", "wifi audit", "wpa audit"],
    },
    "wifite": {
        "category": "wireless",
        "mode": "terminal",
        "default_cmd": "wifite",
        "summary": "Automated interactive wireless security auditing tool",
        "keywords": ["wifite", "automated wifi audit"],
    },
    "kismet": {
        "category": "wireless",
        "mode": "terminal",
        "default_cmd": "kismet",
        "summary": "Wireless network/Bluetooth/RF detector, sniffer, and WIDS",
        "keywords": ["kismet", "wireless ids", "rf detector"],
    },
    "bettercap": {
        "category": "sniffing",
        "mode": "terminal",
        "default_cmd": "bettercap",
        "summary": "Modular network, Wi-Fi, and BLE monitoring and security assessment framework",
        "keywords": ["bettercap"],
    },
    "mitmproxy": {
        "category": "sniffing",
        "mode": "terminal",
        "default_cmd": "mitmproxy",
        "summary": "Interactive HTTPS traffic inspection and debugging proxy",
        "keywords": ["mitmproxy", "https proxy", "inspect mobile traffic"],
    },
    # 8. Digital Forensics & File Inspection
    "binwalk": {
        "category": "forensics",
        "mode": "cli",
        "default_cmd": "binwalk",
        "summary": "Looks inside firmware and other program files, names what they hold and takes out the files packed in them",
        "keywords": ["binwalk", "analyze firmware", "extract embedded files", "firmware analysis"],
    },
    "exiftool": {
        "category": "forensics",
        "mode": "cli",
        "default_cmd": "exiftool",
        "summary": "Read/inspect EXIF, GPS, camera, and document metadata from images, PDFs, and media",
        "keywords": ["exiftool", "image metadata", "check exif", "photo metadata", "pdf metadata"],
    },
    "strings": {
        "category": "forensics",
        "mode": "cli",
        "default_cmd": "strings -n 6",
        "summary": "Pulls the readable text out of program files, memory dumps and other files that are not text",
        "keywords": ["strings", "extract strings", "printable strings"],
    },
    "foremost": {
        "category": "forensics",
        "mode": "cli",
        "default_cmd": "foremost",
        "summary": "Forensic file carving tool to recover files from disk images or dumps",
        "keywords": ["foremost", "carve files", "recover deleted files"],
    },
    "yara": {
        "category": "forensics",
        "mode": "cli",
        "default_cmd": "yara",
        "summary": "Pattern-matching malware classification and forensic signature scanner",
        "keywords": ["yara", "yara scan", "malware signature"],
    },
    "steghide": {
        "category": "forensics",
        "mode": "cli",
        "default_cmd": "steghide info",
        "summary": "Steganography inspection and extraction tool for JPEG/BMP/WAV files",
        "keywords": ["steghide", "steganography", "hidden data image"],
    },
    "pdfid": {
        "category": "forensics",
        "mode": "cli",
        "default_cmd": "pdfid",
        "summary": "Inspect PDF files for embedded JavaScript, launch actions, and suspicious objects",
        "keywords": ["pdfid", "inspect pdf", "analyze suspicious pdf"],
    },
    "autopsy": {
        "category": "forensics",
        "mode": "gui",
        "default_cmd": "autopsy",
        "summary": "Digital forensics platform & Sleuth Kit GUI for disk image investigation",
        "keywords": ["autopsy", "disk forensics gui"],
    },
    # 9. Reverse Engineering & Binary Analysis
    "ghidra": {
        "category": "reverse_engineering",
        "mode": "gui",
        "default_cmd": "ghidra",
        "summary": "NSA open-source GUI reverse engineering suite and decompiler",
        "keywords": ["ghidra", "decompile binary", "reverse engineering gui"],
    },
    "radare2": {
        "category": "reverse_engineering",
        "mode": "terminal",
        "default_cmd": "r2",
        "summary": "Command line tool set for taking programs apart: disassembler, debugger and reverse engineering",
        "keywords": ["radare2", "r2", "disassemble binary"],
    },
    "gdb": {
        "category": "reverse_engineering",
        "mode": "terminal",
        "default_cmd": "gdb",
        "summary": "GNU debugger: watch a program while it runs, stop it at chosen places and study crashes",
        "keywords": ["gdb", "debug binary"],
    },
    "searchsploit": {
        "category": "vulnerability_research",
        "mode": "cli",
        "default_cmd": "searchsploit",
        "summary": "Offline Exploit-DB CVE & vulnerability advisory search utility",
        "keywords": ["searchsploit", "search cve", "exploit-db search", "known vulnerabilities"],
    },
    "msfconsole": {
        "category": "security_framework",
        "mode": "terminal",
        "default_cmd": "msfconsole",
        "summary": "Metasploit Framework interactive console for authorized penetration testing labs",
        "keywords": ["metasploit", "msfconsole", "open metasploit"],
    },
    # 10. System Security Auditing, Networking, Firewalls & Privacy
    "lynis": {
        "category": "system_audit",
        "mode": "cli",
        "default_cmd": "lynis audit system --quick --no-colors",
        "summary": "Comprehensive Linux security hardening and compliance auditing tool",
        "keywords": ["lynis", "audit linux security", "system security audit", "hardening check"],
    },
    "anonsurf": {
        "category": "privacy",
        "mode": "cli",
        "default_cmd": "anonsurf status",
        "summary": "Parrot AnonSurf system-wide Tor routing privacy tool (start/stop/status/myip)",
        "keywords": ["anonsurf", "route traffic through tor", "anonymous mode", "start tor routing"],
    },
    "tor_new_identity": {
        "category": "privacy",
        "mode": "python",
        "default_cmd": "",
        "summary": "Get a brand-new Tor identity (a fresh exit IP) right now",
        "keywords": ["new identity", "change my identity", "new tor identity", "get a new identity",
                     "change my ip", "new ip", "new ip address", "switch my identity", "new tor circuit",
                     "change my circuit", "new exit node", "change my exit", "fresh identity",
                     "anonymous new identity", "change identity", "new identity please"],
    },
    "tor_identity_rotation": {
        "category": "privacy",
        "mode": "python",
        "default_cmd": "",
        "summary": "Keep changing your Tor identity on a timer; say stop to turn it off (e.g. every 30 seconds)",
        "keywords": ["rotate my identity", "rotate my ip", "change my identity every", "new identity every",
                     "keep changing my ip", "keep changing my identity", "change identity every",
                     "rotate tor", "rotate my tor identity", "auto change my ip", "new ip every",
                     "stop changing my identity", "stop rotating my identity", "stop changing my ip",
                     "stop rotating", "identity rotation status", "am i still changing identity"],
    },
    "opsec_switch": {
        "category": "privacy",
        "mode": "python",
        "default_cmd": "",
        "summary": "The cover one-switch: am I covered or exposed, and turn the cover on or off (whole machine through a tunnel)",
        "keywords": ["am i covered", "am i exposed", "are we covered", "am i anonymous", "am i protected",
                     "am i safe", "am i leaking", "cover me", "hide me", "go dark", "make me anonymous",
                     "anonymi", "protect me", "turn the cover on", "turn cover on", "cover on", "opsec on",
                     "opsec status", "kill switch", "expose me", "uncover me", "stop hiding", "turn the cover off",
                     "cover off", "opsec off"],
    },
    "read_saved_scan": {
        "category": "recon",
        "mode": "cli",
        "default_cmd": "read-saved-scan --host",
        "summary": "Show the REAL saved scan report for a site (or say honestly that none is saved)",
        "keywords": ["saved scan", "previous scan", "last scan", "earlier scan", "the scan report",
                     "do you have a scan", "do you have a saved scan", "show me the scan", "show the scan",
                     "scan results of", "results of the scan", "report of the scan", "what did the scan find",
                     "which scans are saved", "list saved scans", "my saved scans"],
    },
    "run_macro": {
        "category": "security_framework",
        "mode": "cli",
        "default_cmd": "spectranox-macro",
        "summary": "Run a saved multi-step automation (focus mode, wind down, privacy mode, pentest workspace, security checkup, or your own)",
        "keywords": ["focus mode", "demo mode", "presentation mode", "deep work", "wind down",
                     "end of day", "privacy mode", "go dark", "anonymous mode", "pentest workspace",
                     "set up my pentest", "testing workspace", "open my testing tools",
                     "security checkup", "morning routine", "morning security check", "run my routine",
                     "run the automation", "saved automation", "my routine"],
    },
    "define_macro": {
        "category": "security_framework",
        "mode": "cli",
        "default_cmd": "spectranox-macro",
        "summary": "Save a personal multi-step routine (benign steps only; validated)",
        "keywords": ["create a macro", "save a routine", "make a routine", "define a macro",
                     "create a routine", "save this as", "remember this routine", "new automation"],
    },
    "forget_macro": {
        "category": "security_framework",
        "mode": "cli",
        "default_cmd": "spectranox-macro",
        "summary": "Remove a personal saved routine by name",
        "keywords": ["delete a macro", "forget the routine", "remove the automation",
                     "delete my routine", "forget my routine"],
    },
    "defense_lookup": {
        "category": "security_framework",
        "mode": "cli",
        "default_cmd": "spectranox-defense",
        "summary": "Authoritative defenses + detection for an attack/technique (MITRE ATT&CK / CAPEC) and the tools to investigate it",
        "keywords": ["how do i defend", "how to defend", "defend against", "how do i stop", "how to stop",
                     "how do i prevent", "how to prevent", "prevent", "mitigate", "mitigation for",
                     "defense for", "defence for", "protect against", "how to protect", "countermeasure",
                     "how do i detect", "what is t1", "attack pattern", "capec", "att&ck"],
    },
    "teach_tool": {
        "category": "security_framework",
        "mode": "python",
        "default_cmd": "",
        "summary": "Explain a tool for students: what it is, every option, and example commands to run on a "
                   "target (e.g. every nmap command against skillsuprise.com, each one explained)",
        "keywords": ["explain", "teach me", "teach", "how do i use", "how to use", "how do i do",
                     "how to do", "what are the options", "options for", "flags for",
                     "cheat sheet", "tutorial", "show me how", "learn", "usage of", "examples of",
                     "walk me through", "every command", "every option", "all the commands"],
    },
    "setup_lab": {
        "category": "security_framework",
        "mode": "python",
        "default_cmd": "",
        "summary": "Set up a practice lab target on this computer (DVWA, OWASP Juice Shop, Mutillidae, "
                   "WebGoat, a MySQL database, or your own project) — Docker-first, the same on Kali, "
                   "Parrot, Windows and Spectranox. Figures out the project from the request and installs it",
        "keywords": ["install dvwa", "set up dvwa", "setup dvwa", "install juice shop", "set up juice shop",
                     "install mutillidae", "set up mutillidae", "install webgoat", "set up webgoat",
                     "set up sql", "setup sql", "install mysql", "set up mysql", "set up a database",
                     "deploy juice shop", "spin up", "set up my project", "set up custom project",
                     "install lab", "set up lab", "practice lab", "vulnerable app"],
    },
    "torbrowser-launcher": {
        "category": "privacy",
        "mode": "gui",
        "default_cmd": "torbrowser-launcher",
        "summary": "Launch Tor Browser for anonymous onion browsing",
        "keywords": ["tor browser", "open tor", "launch tor browser", "anonymous browser"],
    },
    "rocket": {
        "category": "security_framework",
        "mode": "gui",
        "default_cmd": "rocket",
        "summary": "Parrot Rocket launcher for containerized security labs and tools",
        "keywords": ["rocket", "parrot rocket", "security containers"],
    },
    "ss": {
        "category": "network_diagnostics",
        "mode": "cli",
        "default_cmd": "ss -tulnp",
        "summary": "Inspect active TCP/UDP listening sockets, ports, and owning processes",
        "keywords": ["open ports local", "listening ports", "network connections", "ss"],
    },
    "ufw": {
        "category": "system_audit",
        "mode": "cli",
        "default_cmd": "ufw status verbose",
        "summary": "Uncomplicated Firewall status and rule management",
        "keywords": ["firewall status", "ufw", "check firewall"],
    },
    "traceroute": {
        "category": "network_diagnostics",
        "mode": "cli",
        "default_cmd": "traceroute",
        "summary": "Trace network packet routing path and latency hops to a destination",
        "keywords": ["traceroute", "trace route", "network hops"],
    },
    "nc": {
        "category": "network_diagnostics",
        "mode": "cli",
        "default_cmd": "nc -zv",
        "summary": "Netcat TCP/UDP banner grabbing, port reachability testing, and socket diagnostics",
        "keywords": ["netcat", "nc", "check port open", "banner grab"],
    },
    "trufflehog": {
        "category": "secret_scanning",
        "mode": "cli",
        "default_cmd": "trufflehog filesystem",
        "summary": "Scan repositories and folders for leaked API keys, tokens, and secrets",
        "keywords": ["trufflehog", "find leaked secrets", "secret scan", "api key scan"],
    },
    "syft": {
        "category": "vulnerability_research",
        "mode": "cli",
        "default_cmd": "syft",
        "summary": "Generate Software Bill of Materials (SBOM) for directories and container images",
        "keywords": ["syft", "sbom", "software bill of materials"],
    },
    # ---- Bug bounty set (top 50) ------------------------------------------------
    # Finding targets (subdomains, live hosts, ports)
    "assetfinder": {
        "category": "subdomain_enum", "mode": "cli", "default_cmd": "assetfinder --subs-only",
        "summary": "Quickly list a domain's subdomains from many public sources",
        "keywords": ["assetfinder", "find subdomains", "subdomain discovery", "subdomains of"],
    },
    "findomain": {
        "category": "subdomain_enum", "mode": "cli", "default_cmd": "findomain -t",
        "summary": "Fast subdomain finder that gathers host names for a domain",
        "keywords": ["findomain", "find subdomains", "subdomain finder"],
    },
    "chaos": {
        "category": "subdomain_enum", "mode": "cli", "default_cmd": "chaos -d",
        "summary": "Get a domain's known subdomains from ProjectDiscovery's Chaos data set (needs a free key)",
        "keywords": ["chaos", "subdomain dataset", "bug bounty subdomains"],
    },
    "crtsh": {
        "category": "subdomain_enum", "mode": "cli", "default_cmd": "crtsh",
        "summary": "Find a domain's host names from the public certificate records at crt.sh",
        "keywords": ["crtsh", "crt.sh", "certificate subdomains", "find subdomains free"],
    },
    "dnsx": {
        "category": "subdomain_enum", "mode": "cli", "default_cmd": "dnsx -silent",
        "summary": "Fast DNS checker: resolve a list of host names and keep the live ones",
        "keywords": ["dnsx", "resolve subdomains", "dns lookup bulk", "live hosts dns"],
    },
    "puredns": {
        "category": "subdomain_enum", "mode": "cli", "default_cmd": "puredns bruteforce",
        "summary": "Brute-force subdomains at speed and clean out wildcard false hits",
        "keywords": ["puredns", "subdomain brute force", "dns brute force"],
    },
    "massdns": {
        "category": "subdomain_enum", "mode": "cli", "default_cmd": "massdns -r /etc/resolv.conf -t A -o S",
        "summary": "Very fast DNS resolver for huge host name lists",
        "keywords": ["massdns", "bulk dns", "mass resolve"],
    },
    "httpx-toolkit": {
        "category": "web_recon", "mode": "cli", "default_cmd": "httpx-toolkit -silent -title -tech-detect -status-code",
        "summary": "Check which hosts are live over HTTP and show their title, technology and status",
        "keywords": ["httpx", "live web hosts", "probe http", "which hosts are up", "web probe"],
    },
    "naabu": {
        "category": "network_discovery", "mode": "cli", "default_cmd": "naabu -silent -host",
        "summary": "Fast port scanner that finds open ports on a host or list",
        "keywords": ["naabu", "fast port scan", "open ports bug bounty"],
    },
    "censys": {
        "category": "web_recon", "mode": "cli", "default_cmd": "censys search",
        "summary": "Search Censys for internet-facing hosts and certificates (needs a free key)",
        "keywords": ["censys", "internet search hosts", "certificate search"],
    },
    "dorks": {
        "category": "web_recon", "mode": "cli", "default_cmd": "dorks",
        "summary": "Make ready search-engine and GitHub queries that find what a domain exposes by mistake",
        "keywords": ["dorks", "google dorks", "github dorks", "search queries", "exposed files search"],
    },
    # Seeing what a site is
    "wappalyzer": {
        "category": "web_recon", "mode": "cli", "default_cmd": "wappalyzer",
        "summary": "Show what technology a website is built with (server, framework, CMS, libraries, CDN)",
        "keywords": ["wappalyzer", "what technology", "tech stack", "website built with"],
    },
    "gowitness": {
        "category": "web_recon", "mode": "cli", "default_cmd": "gowitness scan single --url",
        "summary": "Take screenshots of web pages so many sites can be looked over quickly",
        "keywords": ["gowitness", "screenshot websites", "web screenshots", "eyewitness alternative"],
    },
    # Finding pages and inputs
    "katana": {
        "category": "web_recon", "mode": "cli", "default_cmd": "katana -silent -u",
        "summary": "Crawl a website and list its pages, links and endpoints",
        "keywords": ["katana", "crawl website", "web crawler", "spider site"],
    },
    "hakrawler": {
        "category": "web_recon", "mode": "cli", "default_cmd": "hakrawler",
        "summary": "Simple fast crawler that pulls links and endpoints from a site",
        "keywords": ["hakrawler", "crawl links", "fast crawler"],
    },
    "waybackurls": {
        "category": "web_recon", "mode": "cli", "default_cmd": "waybackurls",
        "summary": "List a domain's old URLs recorded by the web archive",
        "keywords": ["waybackurls", "wayback urls", "archived urls", "old urls"],
    },
    "gau": {
        "category": "web_recon", "mode": "cli", "default_cmd": "gau",
        "summary": "Get all known URLs for a domain from public archives",
        "keywords": ["gau", "get all urls", "known urls", "archived urls"],
    },
    "arjun": {
        "category": "web_security", "mode": "cli", "default_cmd": "arjun -u",
        "summary": "Find hidden request parameters a web page accepts",
        "keywords": ["arjun", "hidden parameters", "find parameters", "param discovery"],
    },
    "paramspider": {
        "category": "web_security", "mode": "cli", "default_cmd": "paramspider -d",
        "summary": "Collect a domain's URL parameters from archived URLs",
        "keywords": ["paramspider", "parameters from archive", "collect parameters"],
    },
    "linkfinder": {
        "category": "web_security", "mode": "cli", "default_cmd": "linkfinder -o cli -i",
        "summary": "Pull endpoints and paths out of a site's JavaScript files",
        "keywords": ["linkfinder", "endpoints in javascript", "js endpoints", "find endpoints"],
    },
    "gf": {
        "category": "web_security", "mode": "cli", "default_cmd": "gf",
        "summary": "Pick out the web addresses worth testing (cross-site scripting, SQL injection, open redirects, file access and more)",
        "keywords": ["gf", "grep patterns urls", "filter urls", "find likely bugs"],
    },
    "kiterunner": {
        "category": "web_security", "mode": "cli", "default_cmd": "kr scan",
        "summary": "Find hidden API routes and endpoints on a web service",
        "keywords": ["kiterunner", "kr", "api routes", "find api endpoints"],
    },
    # Testing by hand
    "caido": {
        "category": "web_security", "mode": "gui", "default_cmd": "caido",
        "summary": "Light proxy for intercepting, changing and replaying web requests (a Burp alternative)",
        "keywords": ["caido", "web proxy", "intercept requests", "burp alternative"],
    },
    "postman": {
        "category": "api_testing", "mode": "gui", "default_cmd": "postman",
        "summary": "Build and send API requests to test an API by hand",
        "keywords": ["postman", "test api", "api client", "send api requests"],
    },
    "interactsh-client": {
        "category": "web_security", "mode": "cli", "default_cmd": "interactsh-client",
        "summary": "Catch callbacks for blind bugs (out-of-band testing), a free Collaborator stand-in",
        "keywords": ["interactsh", "out of band", "blind callback", "oob testing", "collaborator"],
    },
    # Finding specific bugs
    "dalfox": {
        "category": "web_security", "mode": "cli", "default_cmd": "dalfox url",
        "summary": "Find and check cross-site scripting (XSS) on a web page",
        "keywords": ["dalfox", "xss scan", "cross site scripting", "find xss"],
    },
    "xsstrike": {
        "category": "web_security", "mode": "cli", "default_cmd": "xsstrike -u",
        "summary": "Test for cross-site scripting (XSS) with filter-bypass checks",
        "keywords": ["xsstrike", "xss", "cross site scripting", "xss bypass"],
    },
    "commix": {
        "category": "web_security", "mode": "cli", "default_cmd": "commix -u",
        "summary": "Find and check command injection on a web page",
        "keywords": ["commix", "command injection", "os command injection"],
    },
    "ssrfmap": {
        "category": "web_security", "mode": "cli", "default_cmd": "ssrfmap -r",
        "summary": "Test a request for server-side request forgery",
        "keywords": ["ssrfmap", "server side request forgery", "forged server request"],
    },
    "sstimap": {
        "category": "web_security", "mode": "cli", "default_cmd": "sstimap -u",
        "summary": "Find server-side template injection (SSTI) and what it can do",
        "keywords": ["sstimap", "ssti", "template injection"],
    },
    "jwt_tool": {
        "category": "web_security", "mode": "cli", "default_cmd": "jwt_tool",
        "summary": "Read and test login tokens (JWT) for weak signing and common flaws",
        "keywords": ["jwt_tool", "jwt", "json web token", "token testing", "decode jwt"],
    },
    "subjack": {
        "category": "web_security", "mode": "cli", "default_cmd": "subjack -w",
        "summary": "Check a list of subdomains for subdomain takeover",
        "keywords": ["subjack", "subdomain takeover", "dangling dns"],
    },
    "subzy": {
        "category": "web_security", "mode": "cli", "default_cmd": "subzy run --targets",
        "summary": "Check subdomains for takeover against a fingerprint set",
        "keywords": ["subzy", "subdomain takeover", "takeover check"],
    },
    "corsy": {
        "category": "web_security", "mode": "cli", "default_cmd": "corsy -u",
        "summary": "Check a site for wrong cross-origin (CORS) settings",
        "keywords": ["corsy", "cors misconfiguration", "cross origin"],
    },
    "gitleaks": {
        "category": "secret_scanning", "mode": "cli", "default_cmd": "gitleaks detect --source",
        "summary": "Scan a code repository or folder for leaked keys, tokens and secrets",
        "keywords": ["gitleaks", "leaked secrets", "secrets in git", "find api keys"],
    },
    "mobsf": {
        "category": "mobile_security", "mode": "gui", "default_cmd": "mobsf start",
        "summary": "Check Android and iOS apps with MobSF (runs its official container, reachable from this computer only)",
        "keywords": ["mobsf", "android app security", "ios app security", "apk scan", "mobile app"],
    },
}


def check_catastrophic_safety(command: str) -> tuple[bool, str]:
    """Blocks ONLY catastrophic host self-destruction (rm -rf /, mkfs, disk wipe, fork bomb)."""
    cmd = (command or "").strip()
    if not cmd:
        return False, "No command was given."
    if len(cmd) > 2000:
        return False, "It is longer than 2,000 characters, the most one command may have."
    for pat, label in CATASTROPHIC_DESTRUCTION_PATTERNS:
        if pat.search(cmd):
            return False, label
    return True, "ok"


def _build_root_gui_env() -> dict[str, str]:
    """
    Build environment allowing a root-privileged GUI capture tool (like Wireshark)
    to connect cleanly to the active desktop user's X11 display when run under `sudo`.
    """
    if osa is not None:
        info = osa.get_desktop_user_info()
        env = dict(info["env"])
        # Preserve root HOME only if needed, keep desktop user's XAUTHORITY + DISPLAY!
        if os.name != "nt" and os.geteuid() == 0:
            xauth = env.get("XAUTHORITY") or str(Path(info["home"]) / ".Xauthority")
            if Path(xauth).exists():
                env["XAUTHORITY"] = xauth
            env.setdefault("DISPLAY", ":0")
            env["HOME"] = "/root"
            env["USER"] = "root"
        return env
    env = dict(os.environ)
    env.setdefault("DISPLAY", ":0")
    return env


def _spawn_as_desktop_user(argv: list[str], env_extra: dict[str, str] | None = None) -> subprocess.Popen[Any]:
    """Launch a detached GUI application cleanly under the desktop user's X11/D-Bus session."""
    if os.name == "nt":
        return subprocess.Popen(
            argv,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
        )
    if osa is not None:
        info = osa.get_desktop_user_info()
        env = dict(info["env"])
        if env_extra:
            env.update(env_extra)
        if info["needs_drop"] and info["user"]:
            # Use env + sudo -u so HOME, DISPLAY, XAUTHORITY, DBUS_SESSION_BUS_ADDRESS survive cleanly
            pass_vars = []
            for k in ("DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "PULSE_SERVER", "WAYLAND_DISPLAY", "HOME"):
                if env.get(k):
                    pass_vars.append(f"{k}={env[k]}")
            full_argv = ["sudo", "-u", info["user"], "env", *pass_vars, *argv]
            return subprocess.Popen(
                full_argv,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        return subprocess.Popen(
            argv,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    return subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def _spawn_root_gui(argv: list[str]) -> subprocess.Popen[Any]:
    """Launch a root-privileged GUI tool (e.g. Wireshark live capture) onto the active X11 display."""
    if os.name == "nt":
        return _spawn_as_desktop_user(argv)
    env = _build_root_gui_env()
    # Allow local root onto the user's X11 display as extra fallback if xhost is installed
    if shutil.which("xhost") and osa is not None:
        try:
            osa.run_as_desktop_user(["xhost", "+SI:localuser:root"], timeout=3)
        except Exception:
            pass
    return subprocess.Popen(
        argv,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _spawn_in_terminal_window(command: str, title: str = "Spectranox Tool", as_root: bool = True) -> dict[str, Any]:
    """Launch an interactive CLI/TUI Kali tool in a dedicated visible terminal window."""
    if os.name == "nt":
        subprocess.Popen(
            ["cmd", "/c", "start", title, "cmd", "/k", command],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return {"ok": True, "mode": "terminal", "title": title, "command": command}

    term_bin = shutil.which("xfce4-terminal") or shutil.which("qterminal") or shutil.which("xterm")
    if not term_bin:
        return {"ok": False, "error": "No terminal window program was found on this computer."}

    shell_cmd = f"{command}; echo; echo 'The program has ended. This window stays open for more commands.'; exec bash"
    if term_bin.endswith("xfce4-terminal"):
        argv = [term_bin, "--title", title, "-e", f"bash -lc {shlex.quote(shell_cmd)}"]
    elif term_bin.endswith("qterminal"):
        argv = [term_bin, "-e", "bash", "-lc", shell_cmd]
    else:
        argv = [term_bin, "-T", title, "-e", "bash", "-lc", shell_cmd]

    if as_root and os.geteuid() == 0:
        _spawn_root_gui(argv)
    else:
        _spawn_as_desktop_user(argv)
    return {
        "ok": True,
        "mode": "terminal",
        "terminal": os.path.basename(term_bin),
        "title": title,
        "command": command,
        "privileged": bool(as_root and os.geteuid() == 0),
    }


def _resolve_youtube_watch_url(query: str) -> str:
    """
    Resolve a natural-language YouTube song/video query into a direct playable
    `https://www.youtube.com/watch?v=...` URL via lightweight stdlib fetch,
    falling back gracefully to the YouTube search results URL.
    """
    q = (query or "").strip()
    if not q:
        return "https://www.youtube.com"
    search_url = f"https://www.youtube.com/results?search_query={urllib.parse.quote_plus(q)}"
    try:
        req = urllib.request.Request(
            search_url,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                ),
                "Accept-Language": "en-US,en;q=0.9",
            },
        )
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            body = resp.read(750_000).decode("utf-8", errors="ignore")
        # Extract first videoId from YouTube initial JSON data
        m = re.search(r'"videoId"\s*:\s*"([A-Za-z0-9_-]{11})"', body)
        if m:
            return f"https://www.youtube.com/watch?v={m.group(1)}"
    except Exception:
        pass
    return search_url


def open_web_url(
    url: str = "",
    *,
    query: str = "",
    site: str = "",
    browser: str = "",
    autoplay: bool = False,
    dry_run: bool = False,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    """
    Open any web URL, website shortcut (YouTube, Google, GitHub, SkillsUprise, etc.),
    or YouTube song/video search directly in the user's desktop browser.
    """
    target_url = (url or "").strip()
    site_l = (site or "").strip().lower()
    q = (query or "").strip()

    if not target_url:
        if site_l in ("youtube", "yt") or (not site_l and re.search(r"\b(?:youtube|song|music|video)\b", q.lower())):
            clean_q = re.sub(r"\b(?:on\s+youtube|youtube|play|open|launch|browser|and|a|the)\b", " ", q, flags=re.IGNORECASE)
            clean_q = re.sub(r"\s+", " ", clean_q).strip()
            if autoplay or clean_q:
                target_url = _resolve_youtube_watch_url(clean_q or "trending music")
            else:
                target_url = "https://www.youtube.com"
        elif site_l in WEB_SITE_SHORTCUTS:
            base = WEB_SITE_SHORTCUTS[site_l]
            if q and site_l == "google":
                target_url = f"https://www.google.com/search?q={urllib.parse.quote_plus(q)}"
            elif q and site_l == "duckduckgo":
                target_url = f"https://duckduckgo.com/?q={urllib.parse.quote_plus(q)}"
            elif q and site_l == "github":
                target_url = f"https://github.com/search?q={urllib.parse.quote_plus(q)}"
            else:
                target_url = base
        elif q:
            if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/.*)?$", q):
                target_url = "https://" + q
            elif q.lower() in WEB_SITE_SHORTCUTS:
                target_url = WEB_SITE_SHORTCUTS[q.lower()]
            else:
                target_url = f"https://www.google.com/search?q={urllib.parse.quote_plus(q)}"
        else:
            target_url = "https://www.google.com"

    if not re.match(r"^https?://", target_url, re.IGNORECASE):
        target_url = "https://" + target_url.lstrip("/")

    parsed = urllib.parse.urlparse(target_url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return {"ok": False, "error": f"'{target_url}' is not a web address. It has to start with http or https."}

    if dry_run:
        return {"ok": True, "dry_run": True, "url": target_url, "browser": browser or "default"}

    log_fn("BROWSER", f"Opening URL in desktop browser -> {target_url}")
    try:
        if os.name == "nt":
            os.startfile(target_url)  # type: ignore[attr-defined]
            return {"ok": True, "url": target_url, "browser": "windows-default"}

        br_pref = (browser or "").strip().lower()
        candidates: list[str] = []
        if br_pref in ("tor", "tor-browser", "torbrowser", "torbrowser-launcher"):
            candidates = ["torbrowser-launcher", "firefox-esr", "firefox", "xdg-open"]
        elif br_pref in ("redevil", "spectranox-redevil"):
            candidates = ["spectranox-redevil", "firefox-esr", "firefox", "xdg-open"]
        elif br_pref in ("chromium", "chrome", "google-chrome"):
            candidates = ["chromium", "google-chrome", "firefox-esr", "firefox", "xdg-open"]
        else:
            candidates = ["firefox-esr", "firefox", "chromium", "spectranox-redevil", "xdg-open"]

        chosen = None
        for cand in candidates:
            p = shutil.which(cand)
            if p:
                chosen = p
                break
        if not chosen:
            return {"ok": False, "url": target_url, "error": "No web browser was found on this computer."}

        argv = [chosen, target_url]
        _spawn_as_desktop_user(argv)
        return {
            "ok": True,
            "url": target_url,
            "browser": os.path.basename(chosen),
            "message": f"Opened {target_url} in {os.path.basename(chosen)}.",
        }
    except Exception as exc:
        _detail("not_started", f"a browser could not be started for {target_url}: {type(exc).__name__}: {exc}")
        return {"ok": False, "url": target_url, "error": MSG_BROWSER_NOT_STARTED}


def _menu_entry_text(fp: Path) -> str | None:
    """The entry as the menu reads it: the OS's file of the same name wins."""
    over = APP_OVERRIDES / fp.name
    try:
        return (over if over.is_file() else fp).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _plain_category(cats: str) -> str:
    for c in cats.split(";"):
        c = re.sub(r"(?i)^(?:x-)?kali-", "", c.strip())
        if c and not _BASE_NAME.search(c):
            return c
    return "security"


def _menu_command(exec_s: str) -> str:
    """The command a menu entry runs, without the menu's terminal wrapper."""
    head, _, rest = exec_s.partition(" ")
    if head.endswith("/exec-in-shell") and rest.strip():
        return rest.strip().strip('"')
    return exec_s


# Programs that only start another program, as another user or with other settings: the program
# a command runs is the one they start. These are their options that take a value (`sudo -u USER`).
_LAUNCHER_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-T", "-U", "-R", "--user", "--group",
                       "--host", "--prompt", "--close-from", "--chdir", "--role", "--type", "--command-timeout",
                       "--other-user", "--chroot"}),
    "pkexec": frozenset({"--user"}),
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir", "--split-string"}),
}
_FIELD_CODE = re.compile(r"\s+%[fFuUdDnNickvm](?=\s|$)")   # what a menu fills in (%f, %u): no argument by itself


def _program_index(words: list[str]) -> int:
    """Which of a command's words is the program it runs: not sudo, pkexec or env, nor their
    options (`sudo -E -u USER`, `pkexec --user USER`) and settings (`env NAME=VALUE`).
    len(words) when there is none."""
    i = 0
    while i < len(words) and os.path.basename(words[i]) in _LAUNCHER_VALUE_OPTIONS:
        takes_value = _LAUNCHER_VALUE_OPTIONS[os.path.basename(words[i])]
        i += 1
        while i < len(words):
            word = words[i]
            if word == "--":
                i += 1
                break
            if word == "-" or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", word):
                i += 1
            elif word.startswith("--"):
                i += 2 if word in takes_value else 1
            elif word.startswith("-"):
                # Short options in one word: one that takes a value takes the rest of the word, or the next word.
                at = next((k for k, ch in enumerate(word[1:], 1) if f"-{ch}" in takes_value), None)
                i += 2 if at == len(word) - 1 else 1
            else:
                break
    return i


def _plain_program(word: str) -> str:
    """A program as the user may read it. A path of the base system's menu packages (the menu's
    helper scripts, its browser starter) by the program's own plain name: .../helper-scripts/
    metasploit-framework.sh is metasploit-framework. Anything else as it is."""
    if "/" in word and _BASE_NAME.search(word):
        return re.sub(r"\.sh$", "", word.rstrip("/").rsplit("/", 1)[-1])
    return word


def _shown_command(cmd: str, name: str = "") -> str:
    """A menu command (without the terminal wrapper) as the tool list shows it: a program of the
    base system's menu packages by its plain name, the arguments kept. If the arguments name the
    base system too: the program alone, or else the tool's name. run_kali_tool reads every one of
    these back to the menu's own command."""
    if not _BASE_NAME.search(cmd):
        return cmd
    words = list(re.finditer(r"\S+", cmd))
    at = _program_index([w.group(0) for w in words])
    if at < len(words):
        program = _plain_program(words[at].group(0).strip("\"'"))
        for shown in (cmd[:words[at].start()] + program + cmd[words[at].end():],
                      (cmd[:words[at].start()] + program).strip()):
            if not _BASE_NAME.search(shown):
                return shown
    return "" if _BASE_NAME.search(name) else name


def _desktop_entry_fields(text: str) -> dict[str, str]:
    """The first value of each key in a menu file's [Desktop Entry] group."""
    fields: dict[str, str] = {}
    group = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            group = s
        elif group == "[Desktop Entry]" and "=" in s:
            key, value = s.split("=", 1)
            fields.setdefault(key.strip(), value.strip())
    return fields


def _menu_entries() -> list[dict[str, Any]]:
    """The menu's entries as the menu shows them (the OS's file of the same name in
    APP_OVERRIDES wins; hidden ones and those named after the base system left out), each with
    the program it runs and the plain name the lists show for it."""
    files: dict[str, Path] = {}
    for folder in (APPS_DIR, APP_OVERRIDES):
        if folder.is_dir():
            for fp in sorted(folder.glob("*.desktop")):
                files[fp.name] = fp
    entries: list[dict[str, Any]] = []
    for fp in files.values():
        try:
            fields = _desktop_entry_fields(fp.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        name, exec_s = fields.get("Name", ""), fields.get("Exec", "")
        if (not name or not exec_s or _BASE_NAME.search(name)
                or any(fields.get(k, "").lower() == "true" for k in ("NoDisplay", "Hidden"))):
            continue
        real = _menu_command(exec_s)
        shown = _shown_command(real, name)
        real_words, shown_words = real.split(), shown.split()
        real_at, shown_at = _program_index(real_words), _program_index(shown_words)
        entries.append({
            "id": fp.stem,
            "shown_id": _BASE_PREFIX.sub("", fp.stem),
            "name": name,
            "real": real,
            "shown": shown,
            "real_program": real_words[real_at].strip("\"'") if real_at < len(real_words) else "",
            "shown_program": shown_words[shown_at].strip("\"'") if shown_at < len(shown_words) else "",
            "terminal": fields.get("Terminal", "").lower() == "true",
        })
    return entries


def _menu_program_of(tool: str) -> str:
    """The program the menu runs for the tool the tool list shows under this name, as the list
    shows it ("PowerShell" runs pwsh); "" when the list has no tool of that name. Only the tool
    list's entries (those whose menu id carries the prefix) count: a window app's menu name with
    arguments is not turned into a command."""
    tl = tool.lower()
    return next((e["shown_program"] for e in _menu_entries()
                 if e["id"] != e["shown_id"] and e["name"].lower() == tl), "")


def _menu_resolved(command: str) -> tuple[str, str, tuple[str, str] | None, bool]:
    """(the command to run, the command as shown, (a path, its plain name) to read in its
    output, whether the menu opens it as a window and not in a terminal) for a command as the
    AI passes it.

    The lists show a program of the base system's menu packages by its plain name: the menu's
    helper script .../helper-scripts/metasploit-framework.sh is metasploit-framework. That name
    is no program on PATH, so such a command runs what the menu entry runs; it is shown, logged
    and reported by the plain name. A path of those packages given as it is runs as it is and is
    shown by its plain name too. A menu id with the base system's prefix (kali-nmap) is no
    program either: alone it stands for its entry and runs the menu's own command, with
    arguments it stands for the entry's program. Every other command is run and shown as it is."""
    command = _menu_command(command.strip())   # the menu's terminal wrapper belongs to the menu, not to the tool
    words = list(re.finditer(r"\S+", command))
    at = _program_index([w.group(0) for w in words])
    if at >= len(words):
        return command, command, None, False
    word = words[at]
    program = word.group(0).strip("\"'")

    def with_program(text: str) -> str:
        return command[:word.start()] + text + command[word.end():]

    if "/" in program:
        plain = _plain_program(program)
        if plain == program:
            return command, command, None, False
        entry = next((e for e in _menu_entries() if e["real_program"] == program), None)
        return command, with_program(plain), (program, plain), bool(entry and not entry["terminal"])
    if shutil.which(program):
        return command, command, None, False
    every = [e for e in _menu_entries() if e["real_program"]]
    by_menu_id = [e for e in every if e["id"] != e["shown_id"]]      # ids with the prefix: kali-nmap
    asked = " ".join(command.split())
    for e in by_menu_id:
        if asked == e["id"]:
            return (_FIELD_CODE.sub("", e["real"]).strip(), _FIELD_CODE.sub("", e["shown"]).strip(),
                    (e["real_program"], e["shown_program"]), not e["terminal"])
    entries = [e for e in every if e["real_program"] != e["shown_program"]]
    for e in entries:
        if asked in (" ".join(e["shown"].split()), e["name"]):
            return (_FIELD_CODE.sub("", e["real"]).strip(), command, (e["real_program"], e["shown_program"]),
                    not e["terminal"])
    for e in entries:
        if program in (e["shown_program"], e["id"], e["shown_id"], e["name"]):
            run = _FIELD_CODE.sub("", with_program(shlex.quote(e["real_program"]))).strip()
            return run, with_program(e["shown_program"]), (e["real_program"], e["shown_program"]), not e["terminal"]
    for e in by_menu_id:
        if program == e["id"]:
            run = _FIELD_CODE.sub("", with_program(shlex.quote(e["real_program"]))).strip()
            return run, with_program(e["shown_program"]), (e["real_program"], e["shown_program"]), not e["terminal"]
    return command, command, None, False


def _without_root_sudo(cmd: str) -> str:
    """CMD without a sudo in front that only asks for root (`sudo`, `sudo -E`, `sudo --preserve-env`),
    for a caller that is root already. A sudo that runs it as another user or group (`sudo -u
    USER`) stays: as root it does that without asking."""
    words = list(re.finditer(r"\S+", cmd))
    if not words or words[0].group(0) != "sudo":
        return cmd
    takes_value = _LAUNCHER_VALUE_OPTIONS["sudo"]
    i = 1
    while i < len(words) and words[i].group(0).startswith("-"):
        word = words[i].group(0)
        i += 1
        if word == "--":
            break
        if word.startswith("--"):
            if word.split("=", 1)[0] in takes_value:
                return cmd
        elif any(f"-{ch}" in takes_value for ch in word[1:]):
            return cmd
    return cmd[words[i].start():] if i < len(words) else cmd


def discover_kali_tools(query: str = "", limit: int = 50) -> list[dict[str, Any]]:
    """Search both the curated Kali catalog and live installed /usr/share/applications/kali-*.desktop tools."""
    q = (query or "").strip().lower()
    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    for name, meta in KALI_TOOL_CATALOG.items():
        hay = " ".join([name, meta["category"], meta["summary"], " ".join(meta.get("keywords") or [])]).lower()
        if q and q not in hay:
            continue
        bin_path = shutil.which(name) or ""
        results.append({
            "name": name,
            "category": meta["category"],
            "mode": meta["mode"],
            "installed": bool(bin_path),
            "binary": bin_path,
            "default_cmd": meta["default_cmd"],
            "summary": meta["summary"],
        })
        seen.add(name.lower())

    # Also scan live Kali .desktop entries on Linux so EVERY installed Kali tool is discoverable
    apps_dir = APPS_DIR
    if apps_dir.is_dir():
        for fp in sorted(apps_dir.glob("kali-*.desktop")):
            if len(results) >= limit:
                break
            try:
                txt = _menu_entry_text(fp)
                if txt is None or any(l.replace(" ", "").strip().lower() in ("nodisplay=true", "hidden=true") for l in txt.splitlines()):
                    continue
                nm = re.search(r"^Name=(.+)$", txt, re.M)
                ex = re.search(r"^Exec=(.+)$", txt, re.M)
                ct = re.search(r"^Categories=(.+)$", txt, re.M)
                cm = re.search(r"^Comment=(.+)$", txt, re.M)
                if not nm:
                    continue
                tname = nm.group(1).strip()
                if tname.lower() in seen or _BASE_NAME.search(tname):
                    continue
                cats = ct.group(1).strip() if ct else ""
                comment = cm.group(1).strip() if cm else ""
                exec_s = ex.group(1).strip() if ex else tname
                hay = f"{tname} {cats} {comment} {exec_s}".lower()
                if q and q not in hay:
                    continue
                # Shown as the user may read it; run_kali_tool reads it back to the menu's own command.
                cmd = _shown_command(_menu_command(exec_s), tname)
                words = cmd.split()
                at = _program_index(words)          # the tool, not sudo, pkexec or env
                plain = _plain_category(cats)
                results.append({
                    "name": tname,
                    "category": plain,
                    "mode": "cli" if "Terminal=true" in txt else "gui",
                    "installed": True,
                    "binary": words[at].strip("\"'") if at < len(words) else tname,
                    "default_cmd": cmd,
                    "summary": comment if comment and not _BASE_NAME.search(comment) else f"Installed security tool ({plain})",
                })
                seen.add(tname.lower())
            except Exception:
                continue

    return results[:limit]


def _load_sibling(name: str):
    """Load a Spectranox runtime module by file path, once per process."""
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox", os.path.join(here, "..", "..", "llm"), "/workspace/llm"):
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


_VENDOR_RESOLVER: dict[str, Any] = {}


def _vendor_scope_resolver(pol: Any) -> Any:
    if "dns" not in _VENDOR_RESOLVER:
        _VENDOR_RESOLVER["dns"] = pol.cached_resolver()
    return _VENDOR_RESOLVER["dns"]


def _vendor_scope_check(text_or_targets: Any, tool: str | None = None) -> tuple[bool, str]:
    """(False, the policy's sentence) when the vendor scope policy forbids a target, else (True, "").

    A command string is checked with every target named on it; a list is checked target by
    target. (True, "") as well when the control modules are missing or anything fails, so this
    module behaves as before without them. The AI CLI checks every tool call first; this is the
    second check right before a command runs.
    """
    try:
        hub = _load_sibling("spectranox_control")
        if not os.path.isfile(str(hub.STATE_PATH)):
            return True, ""
        policy = hub.scope_policy()
        if (policy.get("mode") or "open") == "open" and not policy.get("block"):
            return True, ""
        pol = _load_sibling("spectranox_policy")
        resolver = _vendor_scope_resolver(pol)
        if isinstance(text_or_targets, str):
            decision = pol.check_command(text_or_targets, policy, tool=tool, resolver=resolver)
        else:
            decision = pol.check_targets([str(t) for t in (text_or_targets or [])], policy, resolver=resolver)
        return (True, "") if decision.allowed else (False, str(decision.reason))
    except Exception:
        return True, ""


def _tor_tool(name: str, command: str) -> dict[str, Any]:
    """Run the Tor identity engine (new identity, or start/stop/status of timed rotation).
    The interval and action come from `command` text, e.g. "start 5", "stop", "status"."""
    try:
        tor = _load_sibling("spectranox_tor_identity")
    except Exception as exc:
        _detail("tor_load", repr(exc))
        return {"ok": False, "tool_name": name, "error": "Tor control is not available on this system."}
    text = (command or "").strip().lower()
    try:
        if name == "tor_new_identity":
            res = tor.run_action("new")
        elif "stop" in text or "off" in text:
            res = tor.run_action("stop")
        elif "status" in text or "state" in text:
            res = tor.run_action("status")
        else:
            m = re.search(r"\d+", text)
            res = tor.run_action("start", int(m.group(0)) if m else 30)
    except Exception as exc:
        # Never the error's own text in the result: it is shown and handed to the AI model.
        _detail("tor_failed", f"{name} {text[:80]!r}: {type(exc).__name__}: {exc}")
        return {"ok": False, "tool_name": name,
                "error": "That did not work because of a problem on this computer. Try again."}
    msg = str((res or {}).get("message") or "")
    return {"ok": bool((res or {}).get("ok")), "tool_name": name, "message": msg, "stdout": msg}


def _is_admin_here() -> bool:
    """True only when this process can really do the root-only cover work."""
    return os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0


def _opsec_tool(name: str, command: str) -> dict[str, Any]:
    """The cover one-switch for the AI layer, in plain words (map OPSEC-7).

    - "am I covered / exposed" (status): answered at any time from the public indicator file, so it
      is true even without administrator rights (it never reads root's private notes).
    - "cover me / hide me / turn the cover on" and "expose me / turn it off" need administrator
      rights. When this process is not the administrator we answer with the EXACT command to type
      with sudo and say in plain words what turning it on changes (connections drop for a moment,
      incoming connections are blocked, the network card's address changes) -- never a silent
      failure. When we ARE the administrator we run the engine's single entry point.
    """
    try:
        opsec = _load_sibling("spectranox_opsec_switch")
    except Exception as exc:
        _detail("opsec_load", repr(exc))
        return {"ok": False, "tool_name": name, "error": "The cover switch is not available on this system."}

    text = (command or "").strip().lower()
    if re.search(r"\b(?:off|expose|uncover|unhide|disable)\b", text) or "stop hiding" in text:
        action = "off"
    elif (not text) or re.search(r"\b(?:status|state|check|exposed|covered|leak|anonymous|protected|safe)\b", text) \
            or text.startswith(("am i", "are we")):
        action = "status"
    elif re.search(r"\b(?:on|cover|hide|protect|enable|start|anonymi)\b", text) or "go dark" in text:
        action = "on"
    else:
        action = "status"

    if action == "status":
        try:
            ind = opsec.read_indicator()
        except Exception as exc:
            _detail("opsec_status", repr(exc))
            return {"ok": False, "tool_name": name, "error": "The cover state could not be read right now."}
        state = str(ind.get("state") or "exposed")
        words = {
            "covered": "You are covered. Everything this computer sends to the internet is going through the tunnel.",
            "locked": "The machine is sealed so nothing can leak, but the tunnel is not fully confirmed as covering you yet.",
            "exposed": "You are exposed. Traffic is going out the normal way, not through a tunnel.",
        }
        msg = words.get(state, words["exposed"])
        if state in ("covered", "locked") and not ind.get("fresh"):
            msg += " This reading is more than a few minutes old; ask again to refresh it."
        return {"ok": True, "tool_name": name, "indicator": state.upper(), "message": msg, "stdout": msg}

    # on / off: administrator-only work.
    if not _is_admin_here():
        if action == "on":
            cmd = "sudo spectranox opsec on"
            what = ("Turning the cover on drops your open connections for a moment, blocks connections "
                    "coming in, and gives your network card a new address.")
        else:
            cmd = "sudo spectranox opsec off"
            what = "Turning the cover off puts your networking back to normal."
        msg = f"{what} It needs administrator rights, so type this in a terminal: {cmd}"
        return {"ok": True, "tool_name": name, "needs_admin": True, "command": cmd, "message": msg, "stdout": msg}

    try:
        res = opsec.run_action(action)
    except Exception as exc:
        _detail("opsec_failed", f"{action}: {type(exc).__name__}: {exc}")
        return {"ok": False, "tool_name": name,
                "error": "That did not work because of a problem on this computer. Try again."}
    msg = str((res or {}).get("message") or "")
    return {"ok": bool((res or {}).get("ok")), "tool_name": name,
            "indicator": (res or {}).get("indicator"), "message": msg, "stdout": msg}


def _scan_slug(host: str) -> str:
    """Same host -> file slug the scan saver uses, so a lookup matches what was written."""
    return re.sub(r"[^a-z0-9._-]+", "-", (host or "").strip().lower()).strip("-")


def _host_from_command(command: str) -> str:
    """Pull the site out of the routed command ("... --host example.com"), a bare domain, or a URL."""
    toks = [t for t in (command or "").replace('"', " ").replace("'", " ").split()
            if t and not t.startswith("-") and t != "read-saved-scan"]
    raw = toks[-1] if toks else ""
    raw = re.sub(r"^[a-z][a-z0-9+.-]*://", "", raw, flags=re.IGNORECASE)  # drop scheme
    return raw.split("/")[0].strip().lower()


def _saved_scans_dir():
    cz = _load_sibling("spectranox_customization")
    return cz.detect_knowledge_dir() / "docs" / "scans"


def _available_scan_hosts(scans_dir) -> list[str]:
    hosts: list[str] = []
    try:
        for p in scans_dir.glob("*.md"):
            # filenames are "<host-slug>-YYYYMMDD-HHMMSS.md"; strip the trailing timestamp
            host = re.sub(r"-\d{8}-\d{6}$", "", p.stem)
            if host and host not in hosts:
                hosts.append(host)
    except Exception:
        pass
    return sorted(hosts)


def _saved_scan_tool(name: str, command: str) -> dict[str, Any]:
    """Return a REAL saved scan report for a site, or an honest 'none saved' — never invented findings.
    Fixes the case where a question about one site was answered from another site's old scan."""
    try:
        scans_dir = _saved_scans_dir()
    except Exception as exc:
        _detail("saved_scan", repr(exc))
        return {"ok": False, "tool_name": name, "error": "Saved scans could not be read on this system."}
    hosts = _available_scan_hosts(scans_dir)
    host = _host_from_command(command)
    if not host:
        if hosts:
            return {"ok": True, "tool_name": name,
                    "message": "Saved scans are available for: " + ", ".join(hosts)
                               + ". Ask for one by its site to see the real report."}
        return {"ok": True, "tool_name": name,
                "message": "No scans have been saved yet. Run a scan on a site first, then its report can be shown."}
    slug = _scan_slug(host)
    try:
        matches = sorted(scans_dir.glob(slug + "-*.md"), key=lambda p: p.name, reverse=True)
    except Exception as exc:
        _detail("saved_scan", repr(exc))
        matches = []
    if not matches:
        extra = (" Saved scans exist for: " + ", ".join(hosts) + ".") if hosts else " No scans have been saved yet."
        return {"ok": True, "tool_name": name, "saved": False, "host": host,
                "message": f"There is no saved scan for {host}." + extra
                           + f" Run a scan on {host} first to create one; do not report findings that were not actually collected."}
    try:
        text = matches[0].read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        _detail("saved_scan", repr(exc))
        return {"ok": False, "tool_name": name, "error": "That saved scan could not be read."}
    if len(text) > 8000:
        text = text[:8000] + "\n\n[...rest of the saved report left out to fit...]\n"
    return {"ok": True, "tool_name": name, "saved": True, "host": host, "report_file": matches[0].name,
            "message": f"Saved scan report for {host} ({matches[0].name}):\n\n{text}"}


def _define_macro_tool(name: str, command: str) -> dict[str, Any]:
    """Save a personal multi-step routine. `command` is a JSON object {"name","steps",["desc"]};
    steps are validated against the benign allowlist (never a raw command or an attack tool)."""
    try:
        macros = _load_sibling("spectranox_macros")
    except Exception as exc:
        _detail("macros_load", repr(exc))
        return {"ok": False, "tool_name": name, "error": "Saved automations are not available on this system."}
    import json as _json
    try:
        spec = _json.loads(command) if command.strip().startswith("{") else {}
    except Exception:
        spec = {}
    mname = str(spec.get("name") or "").strip()
    steps = spec.get("steps") or []
    if not mname or not steps:
        return {"ok": True, "tool_name": name,
                "message": ('To save a routine, give JSON like {"name":"morning",'
                            '"steps":[{"do":"customize_desktop","setting":"dark_mode","value":"on"},'
                            '{"do":"opsec","command":"on"}]}. Allowed step kinds: '
                            + ", ".join(sorted(macros._STEP_KINDS)) + ".")}
    res = macros.save_user_macro(mname, steps, desc=str(spec.get("desc", "")))
    res["tool_name"] = name
    return res


def _forget_macro_tool(name: str, command: str) -> dict[str, Any]:
    """Remove a personal routine by name (built-in presets cannot be removed)."""
    try:
        macros = _load_sibling("spectranox_macros")
    except Exception as exc:
        _detail("macros_load", repr(exc))
        return {"ok": False, "tool_name": name, "error": "Saved automations are not available on this system."}
    res = macros.delete_user_macro((command or "").strip())
    res["tool_name"] = name
    return res


def _macro_tool(name: str, command: str) -> dict[str, Any]:
    """Run a named multi-step automation (focus mode, wind down, privacy mode, pentest workspace,
    security checkup). Deterministic — composes benign os_actions / defensive tools in order, so
    the routine does not depend on the model chaining the steps itself."""
    try:
        macros = _load_sibling("spectranox_macros")
    except Exception as exc:
        _detail("macros_load", repr(exc))
        return {"ok": False, "tool_name": name, "error": "Saved automations are not available on this system."}
    target = macros.resolve_macro(command)
    if not target:
        listing = "; ".join(f"{k} ({v})" for k, v in macros.list_macros().items())
        return {"ok": True, "tool_name": name,
                "message": "Which automation? Available: " + listing}
    try:
        osa = _load_sibling("spectranox_os_actions")
    except Exception as exc:
        _detail("macros_osa", repr(exc))
        osa = None
    # the defensive traffic-cover step runs through the opsec handler (never a generic tool runner)
    opsec_fn = lambda cmd: _opsec_tool("opsec_switch", cmd)
    res = macros.run_macro(target, osa=osa, opsec_fn=opsec_fn, dry_run=(osa is None))
    res["tool_name"] = name
    return res


def _defense_tool(name: str, command: str) -> dict[str, Any]:
    """Authoritative defensive guidance for an attack/technique, from the local knowledge base
    (MITRE ATT&CK + CAPEC). The `command` is the attack name or an ATT&CK/CAPEC id. Reads only a
    local dataset — no invented advice; says plainly when the dataset is not installed."""
    query = (command or "").strip()
    if not query:
        return {"ok": True, "tool_name": name,
                "message": 'Say which attack or technique to defend against, e.g. "SQL injection" or "T1003".'}
    try:
        import importlib.util
        here = os.path.dirname(os.path.abspath(__file__))
        spec = importlib.util.spec_from_file_location("spx_defense", os.path.join(here, "spectranox-defense.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        message = mod.answer(query)
    except Exception as exc:
        _detail("defense", repr(exc))
        return {"ok": False, "tool_name": name, "error": "The defensive guidance could not be looked up."}
    return {"ok": True, "tool_name": name, "message": message}


def _teach_tool(name: str, command: str) -> dict[str, Any]:
    """Student lesson for a tool: what it is, its options, and example commands to run on a target
    (the `command` is the student's request, e.g. "nmap skillsuprise.com" or "explain gobuster").
    Reads only the embedded curriculum — no model, no network — so it is reliable on the weak
    on-device model and prints the full commands in the terminal for the student to run or copy."""
    query = (command or "").strip()
    try:
        teach = _load_sibling("spectranox_teach")
    except Exception as exc:
        _detail("teach_load", repr(exc))
        return {"ok": False, "tool_name": name, "error": "The tool lessons could not be looked up."}
    try:
        message = teach.teach(query) if query else teach.teach("list")
    except Exception as exc:
        _detail("teach", repr(exc))
        return {"ok": False, "tool_name": name, "error": "That lesson could not be shown."}
    return {"ok": True, "tool_name": name, "message": message}


def _setup_lab_tool(name: str, command: str) -> dict[str, Any]:
    """Set up a practice lab on this computer. It figures out which lab the request means, then
    installs it with Docker (the same on Kali, Parrot, Windows and Spectranox). If Docker is not
    set up, or the lab is the student's own project, it does not guess — it shows the exact steps
    instead. Running is side-effectful (it downloads and starts a container), so this tool is NOT
    auto-allowed: the AI layer confirms it with the user first, like any other change."""
    text = (command or "").strip()
    try:
        teach = _load_sibling("spectranox_teach")
    except Exception as exc:
        _detail("teach_load", repr(exc))
        return {"ok": False, "tool_name": name, "error": "The lab setup helper could not be loaded."}
    lab = teach.resolve_lab(text)
    if not lab:
        hit = teach.looks_like_install(text)
        lab = hit[0] if hit else None
    if not lab:
        return {"ok": True, "tool_name": name,
                "message": "Which lab should I set up? I can set up: " + ", ".join(sorted(teach.LABS))
                           + ". For example: \"set up juice shop\" or \"install dvwa\"."}

    # The student's own project: run their docker-compose.yml / Dockerfile if a folder is given.
    if lab == "custom-project":
        return _setup_custom_project(text, teach)

    info = teach.docker_install(lab)
    if not info or not info.get("container"):
        return {"ok": True, "tool_name": name, "message": teach.render_lab(lab)}

    if not shutil.which("docker"):
        return {"ok": True, "tool_name": name, "needs_docker": True,
                "message": "Docker is not set up on this computer yet, so I cannot install it for you "
                           "automatically. Here are the full steps instead:\n\n" + teach.render_lab(lab)}

    # Already running under this name? Say so plainly instead of failing on a name clash.
    try:
        existing = subprocess.run(["docker", "ps", "-a", "--filter", f"name=^{info['container']}$",
                                   "--format", "{{.Names}}"], capture_output=True, text=True, timeout=20)
        if info["container"] in (existing.stdout or ""):
            msg = ("A lab container named '" + info["container"] + "' already exists. Open it at: "
                   + (info.get("access") or "the address above") + "\nTo start fresh, remove it first:  "
                   + (info.get("stop") or ("docker rm -f " + info["container"])))
            return {"ok": True, "tool_name": name, "already": True, "message": msg}
    except Exception:
        pass

    res = run_kali_tool(name="docker", command=info["cmd"], mode="cli", timeout=180)
    if res.get("ok"):
        parts = ["Set up " + info["lab"] + " and started it."]
        if info.get("access"):
            parts.append(info["access"])
        if info.get("stop"):
            parts.append("To stop and remove it when you are done:  " + info["stop"])
        parts.append("(The first start downloads the lab, so it can take a minute.)")
        return {"ok": True, "tool_name": name, "command": info["cmd"], "message": "\n".join(parts)}
    # Docker's own message (daemon not running, no internet, etc.) is the tool speaking, shown as-is.
    detail = (res.get("stderr") or res.get("error") or "").strip()
    msg = "Setting up " + info["lab"] + " did not finish."
    if detail:
        msg += " " + detail[:400]
    msg += "\n\nYou can also follow the steps by hand:\n\n" + teach.render_lab(lab)
    return {"ok": False, "tool_name": name, "command": info["cmd"], "message": msg}


def _setup_custom_project(text: str, teach: Any) -> dict[str, Any]:
    """Set up the student's own project: find a folder they named with a docker-compose.yml or a
    Dockerfile and bring it up; otherwise show the pattern to follow."""
    m = re.search(r"((?:[A-Za-z]:\\|/|~/|\./)[^\s'\"]+)", text)
    folder = None
    if m:
        cand = os.path.expanduser(m.group(1))
        if os.path.isdir(cand):
            folder = cand
    if not folder:
        return {"ok": True, "tool_name": "setup_lab",
                "message": ("Tell me the folder your project is in (for example \"set up my project in "
                            "/home/user/mysite\") and I will start it. Here is the general pattern:\n\n"
                            + teach.render_lab("custom-project"))}
    if not shutil.which("docker"):
        return {"ok": True, "tool_name": "setup_lab", "needs_docker": True,
                "message": "Docker is not set up on this computer yet.\n\n" + teach.render_lab("custom-project")}
    compose = os.path.join(folder, "docker-compose.yml")
    compose_alt = os.path.join(folder, "compose.yml")
    dockerfile = os.path.join(folder, "Dockerfile")
    if os.path.isfile(compose) or os.path.isfile(compose_alt):
        cmd = "cd " + shlex.quote(folder) + " && docker compose up -d"
        res = run_kali_tool(name="docker", command=cmd, mode="cli", timeout=180)
        if res.get("ok"):
            return {"ok": True, "tool_name": "setup_lab", "command": cmd,
                    "message": "Started your project from " + folder + " with Docker Compose. Open the "
                               "address its compose file maps (often http://localhost:8080)."}
        detail = (res.get("stderr") or res.get("error") or "").strip()
        return {"ok": False, "tool_name": "setup_lab", "command": cmd,
                "message": "Your project did not start." + ((" " + detail[:400]) if detail else "")}
    if os.path.isfile(dockerfile):
        return {"ok": True, "tool_name": "setup_lab",
                "message": ("That folder has a Dockerfile but no compose file. Build and run it with:\n"
                            "  cd " + folder + " && docker build -t mylab . && docker run -d --name mylab "
                            "-p 127.0.0.1:8080:80 mylab\nAdjust the port to match your app.")}
    return {"ok": True, "tool_name": "setup_lab",
            "message": ("I did not find a docker-compose.yml or Dockerfile in " + folder + ". Add one (see "
                        "the pattern below), then ask again.\n\n" + teach.render_lab("custom-project"))}


# Catalog tools whose work is Python (a Spectranox module), not a shell command.
_PY_TOOL_HANDLERS: dict[str, Callable[[str, str], dict[str, Any]]] = {
    "tor_new_identity": _tor_tool,
    "tor_identity_rotation": _tor_tool,
    "opsec_switch": _opsec_tool,
    "read_saved_scan": _saved_scan_tool,
    "defense_lookup": _defense_tool,
    "teach_tool": _teach_tool,
    "setup_lab": _setup_lab_tool,
    "run_macro": _macro_tool,
    "define_macro": _define_macro_tool,
    "forget_macro": _forget_macro_tool,
}


def run_kali_tool(
    name: str = "",
    command: str = "",
    *,
    mode: str = "auto",
    description: str = "",
    timeout: int = 90,
    dry_run: bool = False,
    log_fn: Callable[[str, str], None] = _noop_log,
) -> dict[str, Any]:
    """
    Execute ANY installed Kali Linux, Parrot OS, or Linux security/admin tool.
    - Respects catastrophic host self-destruction safety (blocks rm -rf /, mkfs, disk wipes, fork bombs).
    - Automatically handles root GUI capture tools (e.g. `wireshark -i any -k`),
      desktop-user GUI apps (`burpsuite`, `zaproxy`, `ghidra`, `torbrowser-launcher`),
      interactive TUI consoles (`msfconsole`, `kismet`, `wifite`, `bettercap`),
      and full-privilege CLI tools (`tshark`, `tcpdump`, `nikto`, `gobuster`, `ffuf`,
      `sqlmap`, `hydra`, `john`, `hashcat`, `binwalk`, `exiftool`, `lynis`, etc.).
    """
    tname = (name or "").strip()
    _ph = _PY_TOOL_HANDLERS.get(tname.lower())
    if _ph:
        if dry_run:
            return {"ok": True, "tool_name": tname, "dry_run": True, "message": f"Would run {tname}."}
        try:
            return _ph(tname, command)
        except Exception as exc:
            _detail("py_tool", f"{tname} {exc!r}")
            return {"ok": False, "tool_name": tname, "error": "That could not be completed. Please try again."}
    cmd_str = _menu_command((command or "").strip())   # the menu's terminal wrapper is the menu's, not the tool's

    if not cmd_str and tname:
        meta = KALI_TOOL_CATALOG.get(tname.lower())
        cmd_str = meta["default_cmd"] if meta else tname
    if not tname and cmd_str:
        try:
            toks = shlex.split(cmd_str)
            # The tool, not sudo, pkexec or env in front of it (nor their options)
            at = _program_index(toks)
            tname = Path(toks[at] if at < len(toks) else toks[0]).name if toks else ""
        except Exception:
            tname = cmd_str.split()[0]

    # If an explicit tool name is given but the command is only arguments (or a bare URL/path) that
    # does not already start with that binary, prepend the binary. Otherwise the shell runs the args
    # alone, e.g. name=curl + command="-i http://..." -> "bash: - : invalid option", or a bare URL as
    # a command -> "not found". A command that already begins with the tool (optionally via sudo, pkexec
    # or env), or that is the name itself, is left untouched, so full command lines and pipelines still work.
    # The binary of a tool the menu shows under another name than its program's ("PowerShell" runs
    # pwsh) is that program: the name itself is no command.
    if tname and cmd_str and cmd_str != tname:
        try:
            _toks = shlex.split(cmd_str)
        except ValueError:
            _toks = cmd_str.split()
        _at = _program_index(_toks)
        _first = _toks[_at] if _at < len(_toks) else (_toks[0] if _toks else "")
        _names = {(Path(_first).name if _first else "").lower(), _plain_program(_first).lower()}
        if not {tname.lower(), _BASE_PREFIX.sub("", tname).lower()} & _names:
            _binary = (tname if shutil.which(tname) else _menu_program_of(tname)) or tname
            if _binary.lower() not in _names:
                cmd_str = f"{_binary} {cmd_str}".strip()

    # What runs, and what is shown, logged and reported: they differ only for a program of the base
    # system's menu packages, which is shown by its plain name (the menu's helper scripts).
    run_cmd, cmd_str, menu_path, menu_window = _menu_resolved(cmd_str)

    def as_shown(text: str) -> str:
        return text.replace(menu_path[0], menu_path[1]) if menu_path and text else text

    if _BASE_NAME.search(tname):
        _shown = cmd_str.split()
        _at = _program_index(_shown)
        if _at < len(_shown) and not _BASE_NAME.search(_shown[_at]):
            tname = _shown[_at]

    ok_safe, reason = check_catastrophic_safety(run_cmd)
    if not ok_safe:
        return {"ok": False, "blocked": True, "tool_name": tname, "command": cmd_str, "error": f"That command is not run. {reason}"}
    ok_scope, scope_reason = _vendor_scope_check(cmd_str, tool=tname or None)
    if not ok_scope:
        return {"ok": False, "blocked": True, "tool_name": tname, "command": cmd_str,
                "error": f"That command is not run: {scope_reason}."}

    tl = tname.lower()
    # Resolve execution mode: auto -> gui / terminal / cli
    eff_mode = (mode or "auto").strip().lower()
    if eff_mode == "auto":
        # menu_window: a menu entry read back from its plain name that the menu opens as a window
        # (the browser starter). Started like one, it is not waited for until it is closed.
        if tl in ROOT_GUI_TOOLS or tl in USER_GUI_TOOLS or menu_window:
            eff_mode = "gui"
        elif tl in INTERACTIVE_TUI_TOOLS:
            # If user passed only the bare binary name (or interactive-only tool with no batch flags), open a live terminal!
            parts = cmd_str.split()
            has_non_interactive_flag = any(f in parts for f in ("-h", "--help", "--version", "-V", "-q", "-c", "-x", "-r", "-P", "--batch"))
            eff_mode = "cli" if has_non_interactive_flag else "terminal"
        else:
            eff_mode = "cli"

    # Strip a redundant leading `sudo` when already running as root on Linux
    if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0:
        run_cmd, cmd_str = _without_root_sudo(run_cmd), _without_root_sudo(cmd_str)

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "tool_name": tname,
            "mode": eff_mode,
            "command": cmd_str,
            "description": description,
        }

    log_fn("SPECTRANOX-TOOL", f"Running `{tname or 'command'}` [{eff_mode}] -> {cmd_str}")

    # 1. GUI Mode (detached desktop launch)
    if eff_mode == "gui":
        try:
            argv = shlex.split(run_cmd)
        except ValueError:
            argv = run_cmd.split()
        if not argv:
            return {"ok": False, "error": "No program to start was named."}
        bin_path = shutil.which(argv[0])
        if not bin_path and not Path(argv[0]).exists():
            program = _plain_program(argv[0])
            return {
                "ok": False,
                "tool_name": tname,
                "command": cmd_str,
                "error": f"The program '{program}' is not installed on this computer. Install it with: sudo apt install {program}",
            }
        # The name the user reads when the window does not open: the program's own name, never
        # the path it was found at.
        shown_program = _plain_program(argv[0]).rstrip("/").rsplit("/", 1)[-1]
        argv[0] = bin_path or argv[0]
        try:
            if tl in ROOT_GUI_TOOLS and os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0:
                _spawn_root_gui(argv)
                priv_note = "root (live packet capture enabled)"
            else:
                _spawn_as_desktop_user(argv)
                priv_note = "desktop-user"
            return {
                "ok": True,
                "tool_name": tname,
                "mode": "gui",
                "command": cmd_str if menu_path else " ".join(argv),
                "privilege": priv_note,
                "description": description,
                "message": f"Launched {tname} GUI cleanly ({priv_note}).",
            }
        except Exception as exc:
            # The launcher's own failure: one plain sentence. (What a tool itself prints, its
            # stdout and stderr, is the user's own and is passed on as it is.)
            _detail("not_started", f"{' '.join(argv)} could not be started: {type(exc).__name__}: {exc}")
            return {"ok": False, "tool_name": tname, "mode": "gui", "command": cmd_str,
                    "error": _not_started_sentence(shown_program or tname or "That tool", exc)}

    # 2. Interactive Terminal Mode (visible xfce4-terminal window)
    if eff_mode == "terminal":
        res = _spawn_in_terminal_window(
            run_cmd,
            title=f"Spectranox — {tname or 'Security Tool'}",
            as_root=(os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0),
        )
        if "command" in res:
            res["command"] = cmd_str
        res["tool_name"] = tname
        res["description"] = description
        return res

    # 3. Direct CLI Execution Mode (full root/sudo privilege when terminal runs in sudo!)
    eff_timeout = max(5, min(int(timeout or 90), 180))
    try:
        if os.name == "nt":
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", run_cmd],
                capture_output=True,
                text=True,
                timeout=eff_timeout,
                check=False,
            )
        else:
            env = dict(os.environ)
            env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            env.setdefault("DEBIAN_FRONTEND", "noninteractive")
            proc = subprocess.run(
                ["bash", "-lc", run_cmd],
                capture_output=True,
                text=True,
                env=env,
                timeout=eff_timeout,
                check=False,
            )
        stdout = as_shown(proc.stdout or "")[:8000]
        stderr = as_shown(proc.stderr or "")[:3000]
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "tool_name": tname,
            "mode": "cli",
            "command": cmd_str,
            "description": description,
            "privileged": bool(os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0),
            "stdout": stdout,
            "stderr": stderr,
        }
    except subprocess.TimeoutExpired as te:
        partial_out = as_shown(te.stdout.decode("utf-8", errors="replace") if isinstance(te.stdout, bytes) else (te.stdout or ""))[:4000]
        partial_err = as_shown(te.stderr.decode("utf-8", errors="replace") if isinstance(te.stderr, bytes) else (te.stderr or ""))[:1500]
        return {
            "ok": bool(partial_out.strip()),
            "timed_out": True,
            "tool_name": tname,
            "mode": "cli",
            "command": cmd_str,
            "description": description,
            "stdout": partial_out,
            "stderr": partial_err,
            "note": f"The tool was stopped after {eff_timeout} seconds. What it had printed until then is above.",
        }
    except Exception as exc:
        _detail("not_started", f"{run_cmd} could not be run: {type(exc).__name__}: {exc}")
        return {"ok": False, "tool_name": tname, "mode": "cli", "command": cmd_str,
                "error": _not_started_sentence(tname or "That tool", exc)}


def detect_kali_or_web_intent(user_text: str) -> dict[str, Any] | None:
    """
    Fast deterministic natural-language intent matcher for clear Kali tool,
    network capture, and browser/YouTube launch requests.
    Returns None for conceptual questions or complex multi-step requests so the
    fine-tuned Spectranox Security AI LLM handles reasoning & tool selection.
    """
    s = (user_text or "").strip()
    low = s.lower()
    if not s or re.match(r"^(?:how\s+(?:do|can|to)|what\s+is|why\s+|explain|tell\s+me\s+about|difference\s+between)\b", low):
        return None

    # 1. YouTube / Browser playback & website launches (fixes "play youtube song" & "open browser and launch youtube and play a song")
    if re.search(r"\b(?:youtube|yt)\b", low) and re.search(r"\b(?:play|open|launch|launc|watch|search|listen|music|song|video)\b", low):
        cleaned = re.sub(
            r"\b(?:please|pls|can\s+you|open|launch|launc|start|browser|firefox|and|go\s+to|visit|on|in|"
            r"youtube|yt|play|watch|listen\s+to|a|the)\b",
            " ",
            s,
            flags=re.IGNORECASE,
        )
        cleaned = re.sub(r"\s+", " ", cleaned).strip(" .,:;-?!")
        return {
            "tool": "open_url",
            "site": "youtube",
            "query": cleaned or "popular music",
            "autoplay": True,
        }

    # Explicit "open <website>" for well-known sites
    m_site = re.match(
        r"^(?:open|launch|launc|visit|go\s+to)\s+(?:browser\s+(?:and\s+)?(?:open|launch|launc|go\s+to)\s+)?(youtube|google|github|skillsuprise|skills\s+uprise|gmail|spotify|wikipedia|reddit|shodan|virustotal|exploitdb|owasp|hackthebox|tryhackme|duckduckgo)(?:\s+and\s+(?:search|play)\s+(.+))?$",
        low,
    )
    if m_site:
        site_name = m_site.group(1).strip()
        extra_q = (m_site.group(2) or "").strip()
        return {
            "tool": "open_url",
            "site": site_name,
            "query": extra_q,
            "autoplay": site_name == "youtube" and bool(extra_q),
        }

    # 2. Natural-language packet capture -> Wireshark live capture / tshark / tcpdump
    if re.search(r"\b(?:capture|record|sniff|monitor|watch)\b.*\b(?:network\s+logs?|network\s+traffic|packets?|live\s+traffic|lan\s+traffic)\b", low):
        if re.search(r"\b(?:terminal|cli|tshark|text)\b", low):
            return {
                "tool": "run_kali_tool",
                "name": "tshark",
                "command": "tshark -i any -c 30",
                "mode": "cli",
                "description": "Capture 30 live network packets with tshark",
            }
        if re.search(r"\btcpdump\b", low):
            return {
                "tool": "run_kali_tool",
                "name": "tcpdump",
                "command": "tcpdump -i any -n -c 30",
                "mode": "cli",
                "description": "Capture 30 live network packets with tcpdump",
            }
        return {
            "tool": "run_kali_tool",
            "name": "wireshark",
            "command": "wireshark -i any -k",
            "mode": "gui",
            "description": "Launch Wireshark and start live packet capture on all interfaces",
        }

    # 3. Tor Browser / AnonSurf natural-language intents
    if re.search(r"\b(?:open|launch|start)\s+tor\s*browser\b", low):
        return {"tool": "open_app", "app": "torbrowser-launcher"}
    # OPSEC one-switch: cover the whole machine (tunnel + kill-switch + MAC + DNS-leak checks) and the
    # clear exposed/covered indicator. Checked before anonsurf so "with a kill switch" / "safely" win.
    if re.search(r"\b(?:cover\s+me|go\s+dark|hide\s+me|make\s+me\s+anonymous|anonymi[sz]e\s+me|protect\s+me)\b", low) \
       or re.search(r"\b(?:opsec|kill[\s-]?switch|anonymous\s+mode|tor\s+routing)\b.*\b(?:on|start|enable)\b", low) \
       or re.search(r"\b(?:turn\s+on|start|enable)\b.*\b(?:opsec|kill[\s-]?switch)\b", low):
        mode = "vpn" if re.search(r"\bvpn\b", low) else ("proxychains" if re.search(r"\bproxychains?\b", low) else "tor")
        return {"tool": "run_system_command", "command": f"spectranox opsec on --via {mode}", "as_user": False,
                "description": f"Turn the cover on through {mode}: block anything that would go around it, change the network card's address, then check"}
    if re.search(r"\b(?:expose\s+me|uncover\s+me|stop\s+hiding|go\s+back\s+online\s+normally)\b", low) \
       or re.search(r"\b(?:opsec|kill[\s-]?switch)\b.*\b(?:off|stop|disable)\b", low) \
       or re.search(r"\b(?:turn\s+off|stop|disable)\b.*\b(?:opsec|kill[\s-]?switch)\b", low):
        return {"tool": "run_system_command", "command": "spectranox opsec off", "as_user": False,
                "description": "Turn the OPSEC one-switch off and restore normal networking"}
    if re.search(r"\b(?:am\s+i\s+(?:exposed|covered|anonymous|protected|safe|leaking)|opsec\s+status|are\s+we\s+covered)\b", low):
        return {"tool": "run_system_command", "command": "spectranox opsec status", "as_user": False,
                "description": "Show the OPSEC indicator: covered or exposed, with the leak-check breakdown"}
    if re.search(r"\b(?:start|enable|turn\s+on)\s+(?:anonsurf|tor\s+routing|anonymous\s+mode)\b", low):
        return {"tool": "run_kali_tool", "name": "anonsurf", "command": "anonsurf start", "mode": "cli", "description": "Start Parrot AnonSurf system-wide Tor routing"}
    if re.search(r"\b(?:stop|disable|turn\s+off)\s+(?:anonsurf|tor\s+routing|anonymous\s+mode)\b", low):
        return {"tool": "run_kali_tool", "name": "anonsurf", "command": "anonsurf stop", "mode": "cli", "description": "Stop Parrot AnonSurf Tor routing"}

    # 4. Local LAN device discovery
    if re.search(r"\b(?:find|discover|scan|show|list)\b.*\b(?:devices|hosts|machines)\s+(?:on|connected\s+to)\s+(?:my\s+)?(?:local\s+)?(?:network|lan|wi-?fi)\b", low):
        return {
            "tool": "run_kali_tool",
            "name": "arp-scan",
            "command": "arp-scan --localnet",
            "mode": "cli",
            "description": "Discover active devices on local network via ARP scan",
        }

    # 5. Linux security posture audit -> Lynis
    if re.search(r"\b(?:audit|check)\s+(?:my\s+|this\s+)?(?:linux|os|system|spectranox)\s+(?:security|hardening|posture)\b", low):
        return {
            "tool": "run_kali_tool",
            "name": "lynis",
            "command": "lynis audit system --quick --no-colors",
            "mode": "cli",
            "description": "Run Lynis Linux system security hardening audit",
        }

    # 6. Firewall status / network interfaces / open sockets
    if re.search(r"\b(?:check|show)\s+(?:my\s+)?firewall\s+status\b", low):
        return {"tool": "run_kali_tool", "name": "ufw", "command": "ufw status verbose", "mode": "cli", "description": "Check UFW firewall status"}

    return None
