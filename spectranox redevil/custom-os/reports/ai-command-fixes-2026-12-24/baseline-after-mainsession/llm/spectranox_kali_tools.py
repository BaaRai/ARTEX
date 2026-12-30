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
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/|/\*|~|\$HOME)(?:\s|$|;|&&|\|)"), "Catastrophic recursive root/home deletion"),
    (re.compile(r"\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(?:/|/\*|~|\$HOME)(?:\s|$|;|&&|\|)"), "Catastrophic recursive root/home deletion"),
    (re.compile(r"\brm\s+.*--no-preserve-root", re.IGNORECASE), "Catastrophic root deletion (--no-preserve-root)"),
    (re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b", re.IGNORECASE), "Disk formatting command blocked"),
    (re.compile(r"\bdd\b.*\bof=/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z])(?:\s|$)", re.IGNORECASE), "Raw OS disk overwrite blocked"),
    (re.compile(r"\bwipefs\b.*/dev/", re.IGNORECASE), "Disk signature wipe blocked"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"), "Fork bomb blocked"),
    (re.compile(r"\bchmod\s+-R\s+777\s+/(?:\s|$)", re.IGNORECASE), "Recursive root chmod 777 blocked"),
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
        "summary": "Firmware and binary file signature analyzer and embedded-file extractor",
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
        "summary": "Extract printable ASCII/UTF-8 strings from binary files, dumps, or executables",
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
        "summary": "Powerful CLI binary disassembler, debugger, and reverse engineering framework",
        "keywords": ["radare2", "r2", "disassemble binary"],
    },
    "gdb": {
        "category": "reverse_engineering",
        "mode": "terminal",
        "default_cmd": "gdb",
        "summary": "GNU debugger for binary runtime inspection, breakpoints, and crash analysis",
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
}


def check_catastrophic_safety(command: str) -> tuple[bool, str]:
    """Blocks ONLY catastrophic host self-destruction (rm -rf /, mkfs, disk wipe, fork bomb)."""
    cmd = (command or "").strip()
    if not cmd:
        return False, "Empty command"
    if len(cmd) > 2000:
        return False, "Command exceeds max length (2000 chars)"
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
        return {"ok": False, "error": "No GUI terminal emulator (xfce4-terminal/qterminal/xterm) found."}

    shell_cmd = f"{command}; echo; echo '[Spectranox] Process exited. Press Enter or continue in shell...'; exec bash"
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
        return {"ok": False, "error": f"Invalid HTTP/HTTPS URL: {target_url!r}"}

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
            return {"ok": False, "url": target_url, "error": "No web browser (firefox-esr/firefox/chromium/xdg-open) found."}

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
            sys.modules[name] = mod
            try:
                spec.loader.exec_module(mod)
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
        return {"ok": False, "blocked": True, "tool_name": tname, "command": cmd_str, "error": f"Blocked catastrophic command: {reason}"}
    ok_scope, scope_reason = _vendor_scope_check(cmd_str, tool=tname or None)
    if not ok_scope:
        return {"ok": False, "blocked": True, "tool_name": tname, "command": cmd_str,
                "error": f"Blocked by the license scope policy: {scope_reason}"}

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
            return {"ok": False, "error": "Empty GUI command."}
        bin_path = shutil.which(argv[0])
        if not bin_path and not Path(argv[0]).exists():
            program = _plain_program(argv[0])
            return {
                "ok": False,
                "tool_name": tname,
                "command": cmd_str,
                "error": f"GUI binary '{program}' is not installed on this machine. Install it with `apt install {program}`.",
            }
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
                    "error": MSG_TOOL_NOT_STARTED.format(tool=_plain_program(argv[0]) or tname or "That tool")}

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
            "note": f"Command reached {eff_timeout}s capture/scan window and returned collected output above.",
        }
    except Exception as exc:
        _detail("not_started", f"{run_cmd} could not be run: {type(exc).__name__}: {exc}")
        return {"ok": False, "tool_name": tname, "mode": "cli", "command": cmd_str,
                "error": MSG_TOOL_NOT_STARTED.format(tool=tname or "That tool")}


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
                "description": f"Cover the whole machine via {mode}: kill-switch, MAC randomization and DNS-leak checks, then verify"}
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
