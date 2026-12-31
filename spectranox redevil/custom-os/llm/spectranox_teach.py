#!/usr/bin/env python3
"""Spectranox Security AI — Tool Teacher (student curriculum).

Answers "explain nmap", "how do I do an nmap scan to skillsuprise.com", "teach me
gobuster", "what are the options for sqlmap", "nmap cheat sheet" and the like with a
clear, student-level lesson: what the tool is, when to reach for it, every option a
learner actually uses, and a ladder of ready-to-run example commands against a target
(Skills Uprise's own site by default) — each command followed by a plain-words line on
exactly what it does and what the student will see.

It is deterministic and offline: the whole curriculum is embedded here, so it works the
same in the Spectranox AI terminal (the commands print in full so a student can read,
copy, or run them), in document chat, and from the `spectranox` command — with no
dependence on the on-device model answering well. Tools that have no hand-written lesson
yet still get a correct short card built from the live tool catalog, and never an
invented option: those point the student at the tool's own `--help` / `man` page.

Nothing here attacks anything by itself; it only shows and explains commands. The example
target is skillsuprise.com, Skills Uprise's own website, used for authorized class
practice. Every lesson reminds students to test only sites they own or have written
permission to test.
"""
from __future__ import annotations

import importlib.util
import os
import re
import sys
from typing import Any

DEFAULT_TARGET = "skillsuprise.com"

# Plain-English definitions for a complete beginner. The renderer adds the ones a lesson actually
# uses, so a learner never meets a word the lesson did not explain. Each is (surface patterns, the
# word as shown, its plain meaning). Keep every meaning jargon-free.
GLOSSARY: list[tuple[tuple[str, ...], str, str]] = [
    (("port", "ports"), "port",
     "a numbered doorway on a computer where one kind of network service listens (web pages usually "
     "use port 80 or 443)"),
    (("service", "services"), "service",
     "a program that answers over the network, such as a web server or a mail server"),
    (("host", "hosts"), "host", "one computer or device on a network"),
    (("version", "versions"), "version",
     "which release of a program is running — an old version may have known weaknesses"),
    (("dns",), "DNS",
     "the internet's address book: it turns a website name into the number computers use to reach it"),
    (("subdomain", "subdomains"), "subdomain",
     "a name in front of the main domain, like mail.example.com or dev.example.com"),
    (("packet", "packets"), "packet",
     "a small piece of data sent across a network; everything online travels as many packets"),
    (("hash", "hashes"), "hash",
     "a scrambled fingerprint of a password or file — you cannot read the original straight back from it"),
    (("waf", "web application firewall"), "WAF (web application firewall)",
     "a shield in front of a website that blocks or filters attacks"),
    (("cms",), "CMS", "a system for building a website without coding, such as WordPress"),
    (("smb",), "SMB", "the way Windows computers share files and folders over a network"),
    (("tls", "ssl"), "TLS/SSL", "the lock that encrypts a website — the 's' in https"),
    (("cipher", "ciphers"), "cipher", "a method used to encrypt data; some older ones are weak"),
    (("certificate", "certificates"), "certificate",
     "the file that proves a website is genuine and sets up the https lock"),
    (("brute force", "brute-force", "brute"), "brute force",
     "trying many guesses (passwords or names) until one works"),
    (("wordlist", "word list", "wordlists"), "wordlist", "a text file full of words to try, one per line"),
    (("fuzz", "fuzzer", "fuzzing"), "fuzzing",
     "throwing many different inputs at something to see what reacts"),
    (("enumerate", "enumeration", "enumerator"), "enumeration",
     "listing what a target has — users, shares, folders — so you know what is there"),
    (("osint",), "OSINT",
     "open-source intelligence: facts gathered from public sources, without touching the target"),
    (("sudo", "root"), "sudo / root",
     "administrator power; putting sudo in front of a command runs it with that power"),
    (("sql injection", "sqli"), "SQL injection",
     "a flaw where typing database commands into a web form lets you tamper with its database"),
    (("xss", "cross-site scripting"), "XSS (cross-site scripting)",
     "a flaw where a site runs attacker text as code in a visitor's browser"),
    (("metadata",), "metadata",
     "hidden information stored inside a file, such as when and where a photo was taken"),
    (("container", "docker"), "Docker / container",
     "Docker runs an app inside a sealed box (a container) so it does not touch the rest of your "
     "computer and is easy to remove"),
    (("monitor mode",), "monitor mode",
     "a special Wi-Fi mode that lets an adapter see all nearby wireless traffic, not just its own"),
    (("pcap", ".pcap"), "pcap",
     "a saved file of captured network packets you can open later"),
]

# ----------------------------------------------------------------------------------------
# The curriculum. Each tool: plain concept, when to use it, the real options a learner
# uses (flag, plain meaning), and an example ladder (label, command with {target}, what it
# does). {target} is replaced with the site the student asked about. Only real flags are
# listed — nothing invented.
# ----------------------------------------------------------------------------------------
TEACH: dict[str, dict[str, Any]] = {
    "nmap": {
        "category": "network_discovery",
        "aliases": ["nmap scan", "port scan", "port scanning", "scan ports", "open ports",
                    "network scan", "service scan", "service version"],
        "concept": "Nmap (Network Mapper) knocks on a computer's doors (its ports) and reports which "
                   "are open, what program is answering on each, and often which version it is. It is the "
                   "classic first step of looking at a target: you learn what is running before anything else.",
        "when": "Use it at the start of any assessment to find live hosts, open ports, and the services "
                "behind them. Everything later (web testing, service checks) builds on what Nmap finds.",
        "options": [
            ("-sV", "find the version of the program answering on each open port"),
            ("-sC", "run Nmap's safe default scripts for extra detail (banners, titles, basic checks)"),
            ("-A", "all-in-one: version detection, default scripts, OS guess, and traceroute together"),
            ("-O", "guess the operating system of the target"),
            ("-p", "choose which ports to check, e.g. -p 80,443 or -p 1-65535 for every port"),
            ("--top-ports", "check only the N most common ports, e.g. --top-ports 100 (fast)"),
            ("-p-", "shorthand for every one of the 65535 ports"),
            ("-sS", "SYN scan: a quieter, faster port scan (needs administrator rights)"),
            ("-sT", "full-connect scan: works without admin rights, a little louder"),
            ("-sU", "scan UDP ports (DNS, SNMP, etc.) instead of TCP"),
            ("-Pn", "skip the ping and treat the host as up (use when the site ignores pings)"),
            ("-T4", "go faster (timing 0 slowest .. 5 fastest); -T4 is a good default on a stable link"),
            ("-oN", "save the readable report to a file, e.g. -oN scan.txt"),
            ("-oA", "save the report in all three formats at once (normal, grepable, XML)"),
            ("--script", "run a chosen script or category, e.g. --script vuln or --script http-title"),
            ("-v", "be verbose — show progress and results as they come in"),
        ],
        "examples": [
            ("Quick first look (most common ports)",
             "nmap {target}",
             "Checks the 1000 most common ports on {target} and lists the open ones. The usual first command."),
            ("Fast scan of the top 100 ports",
             "nmap --top-ports 100 -T4 {target}",
             "Only the 100 busiest ports, at a quick pace — a speedy snapshot when you are in a hurry."),
            ("Find service names and versions",
             "nmap -sV {target}",
             "For each open port, names the program answering and its version (e.g. nginx 1.24, OpenSSH 9.6). "
             "Versions are what you later check for known weaknesses."),
            ("Service versions plus safe scripts",
             "nmap -sV -sC {target}",
             "Adds Nmap's safe default scripts on top of version detection: web page titles, certificate "
             "details, and other handy facts, with no risky actions."),
            ("The all-in-one scan",
             "nmap -A {target}",
             "Version detection, default scripts, an OS guess, and a traceroute in one go. Rich output, "
             "but slower and noisier — great for learning what a target looks like."),
            ("Every port (full sweep)",
             "nmap -p- {target}",
             "Checks all 65535 ports, not just the common ones, so nothing hiding on an unusual port is "
             "missed. Takes longer; add -T4 to speed it up."),
            ("Specific ports only",
             "nmap -p 80,443,8080 {target}",
             "Looks at just the web ports. Use -p when you already know which ports you care about."),
            ("Web ports with versions and scripts",
             "nmap -p 80,443 -sV -sC {target}",
             "A focused web look: confirms the web server, its version, the page title, and the HTTPS "
             "certificate on {target}."),
            ("Scan when pings are blocked",
             "nmap -Pn {target}",
             "Many sites ignore pings. -Pn says 'assume it is up' so Nmap scans anyway instead of giving up."),
            ("Guess the operating system",
             "sudo nmap -O {target}",
             "Tries to tell whether the host runs Linux, Windows, etc., from how it replies. Needs "
             "administrator rights, so it is run with sudo."),
            ("UDP services",
             "sudo nmap -sU --top-ports 50 {target}",
             "Scans the 50 most common UDP ports (DNS, SNMP, NTP...). UDP is slower and needs sudo, so "
             "keep the port count small."),
            ("Check for known weaknesses",
             "nmap -sV --script vuln {target}",
             "Runs Nmap's 'vuln' scripts, which match the detected versions against known problems. A "
             "learning aid — always confirm anything it flags."),
            ("Save the report to a file",
             "nmap -sV -oN {target}-scan.txt {target}",
             "Does the version scan and writes a tidy report you can re-read or hand in, named after the site."),
            ("Thorough, saved, named scan (study scan)",
             "nmap -p- -sV -sC -T4 -oA {target}-full {target}",
             "Every port, with versions and safe scripts, at a brisk pace, saved in all formats. A complete "
             "picture of {target} to study afterwards."),
        ],
        "safety": "Scan only sites you own or have written permission to test.",
        "see_also": ["masscan", "whatweb", "nikto"],
    },
    "masscan": {
        "category": "network_discovery",
        "aliases": ["fast port scan", "mass scan", "massscan"],
        "concept": "Masscan is a very fast port scanner built for huge ranges of addresses. It trades "
                   "Nmap's detail for raw speed, finding open ports across the internet in minutes.",
        "when": "Use it when you have many hosts or a whole network to sweep quickly for open ports, then "
                "hand the interesting ones to Nmap for the detailed look.",
        "options": [
            ("-p", "which ports to scan, e.g. -p80,443 or -p0-65535"),
            ("--top-ports", "scan the N most common ports instead of naming them"),
            ("--rate", "packets per second — higher is faster but harder on the network, e.g. --rate 1000"),
            ("-oL", "save results to a list file"),
            ("--ping", "also send a ping to see if the host is alive"),
        ],
        "examples": [
            ("Scan the common ports fast",
             "sudo masscan {target} --top-ports 100 --rate 1000",
             "Blasts the 100 busiest ports at 1000 packets a second and lists what is open. Needs sudo. "
             "Keep the rate modest on a shared link."),
            ("Scan the two web ports",
             "sudo masscan {target} -p80,443 --rate 500",
             "A quick check of just the web ports on {target}."),
            ("Every port, saved to a file",
             "sudo masscan {target} -p0-65535 --rate 1000 -oL {target}-masscan.txt",
             "Sweeps all ports and saves the open ones, ready to feed into Nmap for versions."),
        ],
        "safety": "Masscan is fast enough to disturb a network. Use it only on hosts you own or may test, "
                  "and keep the rate low on shared links.",
        "see_also": ["nmap"],
    },
    "arp-scan": {
        "category": "network_discovery",
        "aliases": ["devices on my network", "who is on my wifi", "lan devices", "local network hosts"],
        "concept": "arp-scan asks every device on your local network 'who is there?' using ARP, the "
                   "low-level way computers find each other on the same LAN. It lists each device's address "
                   "and the maker of its network card.",
        "when": "Use it to see what is connected to your own local network or Wi-Fi — handy for an inventory "
                "or spotting a device that should not be there.",
        "options": [
            ("--localnet", "scan the whole local network your computer is on"),
            ("-I", "choose which network card to use, e.g. -I eth0"),
            ("-l", "same as --localnet"),
        ],
        "examples": [
            ("List everything on your LAN",
             "sudo arp-scan --localnet",
             "Shows every device on your local network with its address and card maker. Needs sudo. This "
             "is a local scan, so no website target is needed."),
            ("Scan one range",
             "sudo arp-scan 192.168.1.0/24",
             "Checks the 256 addresses of a home-style network and lists the live devices."),
        ],
        "safety": "Use on your own network only.",
        "see_also": ["netdiscover", "nmap"],
    },
    "netdiscover": {
        "category": "network_discovery",
        "aliases": ["discover lan hosts", "subnet discovery"],
        "concept": "netdiscover finds live devices on a local network using ARP, either by listening "
                   "quietly or by actively probing a range of addresses.",
        "when": "Use it as an alternative to arp-scan when you want a live, updating view of who is on the "
                "local network.",
        "options": [
            ("-r", "the address range to scan, e.g. -r 192.168.1.0/24"),
            ("-p", "passive mode: just listen, send nothing"),
            ("-N", "do not print the header lines"),
        ],
        "examples": [
            ("Scan a home network range",
             "sudo netdiscover -r 192.168.1.0/24",
             "Actively finds live devices on that range and keeps the list updating."),
            ("Listen quietly",
             "sudo netdiscover -p",
             "Watches the network without sending anything — the stealthy way to see who is talking."),
        ],
        "safety": "Use on your own network only.",
        "see_also": ["arp-scan"],
    },
    "whois": {
        "category": "dns_osint",
        "aliases": ["domain owner", "who owns", "registrar lookup", "whois lookup"],
        "concept": "whois looks up the public registration record of a domain or address block: who "
                   "registered it, when, through which company, and when it expires.",
        "when": "Use it at the very start of looking at a target to learn who owns the domain and get "
                "contact and date details — pure public lookup, nothing is sent to the target.",
        "options": [
            ("-H", "hide the long legal disclaimer text"),
        ],
        "examples": [
            ("Look up a domain",
             "whois {target}",
             "Prints the public registration record for {target}: owner or privacy service, registrar, "
             "and the created / updated / expiry dates."),
        ],
        "safety": "Public records only; always safe to run.",
        "see_also": ["dig", "dnsrecon"],
    },
    "dig": {
        "category": "dns_osint",
        "aliases": ["dns lookup", "mx records", "txt records", "name server lookup", "resolve domain"],
        "concept": "dig asks the Domain Name System what a domain points to: its addresses (A/AAAA), mail "
                   "servers (MX), name servers (NS), and text records (TXT, including SPF and DMARC).",
        "when": "Use it to map a domain's DNS: where it is hosted, who handles its mail, and how it protects "
                "its email. A clean public lookup.",
        "options": [
            ("ANY", "ask for all record types at once (some servers limit this)"),
            ("A / AAAA / MX / NS / TXT", "ask for one record type, e.g. dig MX {target}"),
            ("+short", "print just the answer, no extra detail"),
            ("+noall +answer", "show only the answer section, tidily"),
            ("@server", "ask a specific DNS server, e.g. @8.8.8.8"),
        ],
        "examples": [
            ("Find the addresses",
             "dig {target} +short",
             "Prints just the IP address(es) {target} points to."),
            ("Find the mail servers",
             "dig MX {target} +short",
             "Lists the mail servers that handle email for {target}."),
            ("Read the text records",
             "dig TXT {target} +short",
             "Shows TXT records, including SPF and DMARC lines that say how the domain protects its email."),
            ("All answers, tidily",
             "dig ANY {target} +noall +answer",
             "Asks for every record type and prints just the clean answers."),
            ("Ask a public resolver",
             "dig {target} @8.8.8.8 +short",
             "Resolves {target} using Google's public DNS, useful to compare answers."),
        ],
        "safety": "Public DNS lookups; always safe.",
        "see_also": ["whois", "dnsrecon", "dnsenum"],
    },
    "dnsrecon": {
        "category": "dns_osint",
        "aliases": ["dns enumeration", "dns records", "zone transfer"],
        "concept": "dnsrecon gathers a domain's DNS information in one sweep: its records, its name "
                   "servers, and whether a name server will mistakenly hand over its whole zone (a common "
                   "misconfiguration worth noting).",
        "when": "Use it to enumerate a domain's DNS more thoroughly than a single dig, and to check for a "
                "zone transfer that would leak every host name.",
        "options": [
            ("-d", "the domain to look at, e.g. -d {target}"),
            ("-t", "the type of check: std (standard records), axfr (zone transfer), brt (name guessing)"),
            ("-a", "attempt a zone transfer (AXFR) from the name servers"),
            ("-D", "a word list of names to try, with -t brt"),
        ],
        "examples": [
            ("Standard DNS enumeration",
             "dnsrecon -d {target}",
             "Collects the common records and name servers for {target} in one tidy report."),
            ("Check for a zone transfer",
             "dnsrecon -d {target} -t axfr",
             "Asks each name server to hand over the whole zone. If one does, that is a finding — it leaks "
             "every host name."),
        ],
        "safety": "Reading DNS is safe; note findings, do not act on them without permission.",
        "see_also": ["dig", "dnsenum", "fierce"],
    },
    "dnsenum": {
        "category": "dns_osint",
        "aliases": [],
        "concept": "dnsenum enumerates a domain's DNS — records, name servers, and guessed subdomains — "
                   "using several threads for speed.",
        "when": "Use it as another way to map DNS and find subdomains, alongside dnsrecon.",
        "options": [
            ("--enum", "a shortcut turning on common enumeration options"),
            ("-f", "a word list of names to guess"),
            ("--threads", "how many lookups to run at once"),
        ],
        "examples": [
            ("Enumerate a domain",
             "dnsenum {target}",
             "Collects records, name servers, and tries to find subdomains of {target}."),
        ],
        "safety": "Public DNS lookups; safe to run.",
        "see_also": ["dnsrecon", "fierce"],
    },
    "subfinder": {
        "category": "dns_osint",
        "aliases": ["passive subdomains", "find subdomains", "subdomain discovery"],
        "concept": "subfinder finds a domain's subdomains (like mail.site.com, dev.site.com) by asking many "
                   "public data sources — it does not touch the target itself, so it is quiet and fast.",
        "when": "Use it early to map how big a target really is: each subdomain is another place to look.",
        "options": [
            ("-d", "the domain, e.g. -d {target}"),
            ("-silent", "print just the subdomains, nothing else — tidy for piping into other tools"),
            ("-all", "use every source (slower, more results)"),
            ("-o", "save the list to a file"),
        ],
        "examples": [
            ("Find subdomains quietly",
             "subfinder -d {target} -silent",
             "Lists the subdomains of {target} gathered from public sources, one per line."),
            ("Use every source and save",
             "subfinder -d {target} -all -o {target}-subs.txt",
             "A deeper search across all sources, saved to a file for the next step."),
            ("Feed live web servers into httpx",
             "subfinder -d {target} -silent | httpx -silent -title -status-code",
             "Finds subdomains, then checks which are live web servers and shows each one's title and status."),
        ],
        "safety": "Passive — nothing is sent to the target. Safe to run.",
        "see_also": ["amass", "httpx", "dnsrecon"],
    },
    "amass": {
        "category": "dns_osint",
        "aliases": ["attack surface mapping", "owasp amass"],
        "concept": "OWASP Amass maps a domain's whole attack surface by discovering subdomains and related "
                   "infrastructure from many public sources. It can stay fully passive or also confirm "
                   "findings with DNS.",
        "when": "Use it for the most thorough subdomain and infrastructure map, especially on a larger target.",
        "options": [
            ("enum", "the subcommand that runs an enumeration"),
            ("-d", "the domain, e.g. -d {target}"),
            ("-passive", "only read public sources, never probe the target"),
            ("-o", "save the found names to a file"),
        ],
        "examples": [
            ("Passive subdomain map",
             "amass enum -passive -d {target}",
             "Collects subdomains of {target} from public sources only — thorough and quiet."),
            ("Passive map saved to a file",
             "amass enum -passive -d {target} -o {target}-amass.txt",
             "The same passive enumeration, saved so you can study and re-use the list."),
        ],
        "safety": "Passive mode sends nothing to the target. Safe to run.",
        "see_also": ["subfinder", "dnsrecon"],
    },
    "theharvester": {
        "category": "dns_osint",
        "aliases": ["theharvester", "harvest emails", "osint gather", "the harvester"],
        "concept": "theHarvester gathers public footprint information about a domain — email addresses, "
                   "host names, and subdomains — from search engines and public data sources.",
        "when": "Use it in the reconnaissance phase to see what about an organization is already exposed "
                "publicly, without touching the target.",
        "options": [
            ("-d", "the domain, e.g. -d {target}"),
            ("-b", "which sources to use, e.g. -b crtsh,hackertarget,bing"),
            ("-l", "limit how many results to fetch"),
            ("-f", "save the report to a file"),
        ],
        "examples": [
            ("Gather public footprint",
             "theHarvester -d {target} -b crtsh,hackertarget",
             "Collects emails, host names and subdomains of {target} from those public sources."),
            ("Save the report",
             "theHarvester -d {target} -b bing,duckduckgo -f {target}-osint",
             "The same gathering, saved to a report file."),
        ],
        "safety": "Public sources only; nothing is sent to the target. Safe to run.",
        "see_also": ["subfinder", "amass", "sherlock"],
    },
    "sherlock": {
        "category": "dns_osint",
        "aliases": ["find username", "social media osint", "username search"],
        "concept": "Sherlock checks hundreds of social networks and sites to see where a given username is "
                   "registered, building a quick picture of a person's public presence.",
        "when": "Use it in people-focused reconnaissance to find an account's footprint across many sites.",
        "options": [
            ("--timeout", "how long to wait per site before giving up"),
            ("--site", "check only one named site"),
            ("-o", "save the results to a file"),
        ],
        "examples": [
            ("Find a username everywhere",
             "sherlock skillsuprise",
             "Checks many sites for the username 'skillsuprise' and lists where it exists."),
        ],
        "safety": "Public lookups. Respect privacy and only investigate what you are authorized to.",
        "see_also": ["theharvester"],
    },
    "whatweb": {
        "category": "web_security",
        "aliases": ["fingerprint website", "tech stack", "what is the site built with", "cms detection"],
        "concept": "WhatWeb fingerprints a website: it names the web server, the framework or CMS (like "
                   "WordPress), analytics, and other technologies the site uses.",
        "when": "Use it right after you find a web target to learn what it is built with — that guides every "
                "later choice of tool.",
        "options": [
            ("-v", "verbose: show the detail behind each finding"),
            ("-a", "aggression level 1-4 (1 is a light, polite check; higher sends more requests)"),
            ("--log-json", "save findings as JSON"),
        ],
        "examples": [
            ("Fingerprint a site",
             "whatweb {target}",
             "Names the server, framework/CMS, and other technologies behind {target}."),
            ("See the detail",
             "whatweb -v {target}",
             "The same, with the evidence for each guess — good for learning why it decided what it did."),
        ],
        "safety": "A light scan; keep aggression low on sites you do not own.",
        "see_also": ["wafw00f", "httpx", "nikto"],
    },
    "wafw00f": {
        "category": "web_security",
        "aliases": ["detect waf", "web application firewall", "is there a firewall"],
        "concept": "wafw00f checks whether a website sits behind a Web Application Firewall (a WAF) and, if "
                   "so, tries to name which one. A WAF blocks or filters attacks, so knowing it is there "
                   "changes how you test.",
        "when": "Use it before web testing so you understand what is filtering your requests.",
        "options": [
            ("-a", "test for all known WAFs, not just the first match"),
            ("-v", "show more detail about how it decided"),
        ],
        "examples": [
            ("Check for a firewall",
             "wafw00f {target}",
             "Tells you whether {target} is behind a WAF and, if it can, which product."),
            ("Check thoroughly",
             "wafw00f -a {target}",
             "Tests against every known WAF signature instead of stopping at the first match."),
        ],
        "safety": "A light check; safe on your own sites.",
        "see_also": ["whatweb"],
    },
    "gobuster": {
        "category": "web_security",
        "aliases": ["hidden directories", "directory scan", "dir busting", "find web paths",
                    "directory brute force", "content discovery"],
        "concept": "Gobuster finds hidden pages and folders on a website by trying a long list of common "
                   "names and keeping the ones the server answers to. It can also brute-force DNS "
                   "subdomains and virtual hosts.",
        "when": "Use it after fingerprinting to uncover admin panels, backups, and pages that are not linked "
                "anywhere — a core web-content discovery step.",
        "options": [
            ("dir", "the mode for finding directories and files on a website"),
            ("dns", "the mode for finding subdomains"),
            ("-u", "the website address to test, e.g. -u https://{target}"),
            ("-w", "the word list of names to try, e.g. -w /usr/share/wordlists/dirb/common.txt"),
            ("-x", "also try these file endings, e.g. -x php,html,txt"),
            ("-t", "how many tries to run at once (threads), e.g. -t 50"),
            ("-s / -b", "which response codes to keep / to ignore"),
            ("-o", "save the results to a file"),
        ],
        "examples": [
            ("Find hidden folders",
             "gobuster dir -u https://{target} -w /usr/share/wordlists/dirb/common.txt",
             "Tries a common list of names against {target} and lists the folders and files that exist."),
            ("Also look for common file types",
             "gobuster dir -u https://{target} -w /usr/share/wordlists/dirb/common.txt -x php,html,txt",
             "The same, but also tries each name with .php, .html and .txt endings — catches pages and "
             "leftover files."),
            ("A faster, bigger scan",
             "gobuster dir -u https://{target} -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -t 50",
             "Uses a larger word list and 50 parallel tries for deeper, quicker coverage of {target}."),
            ("Find subdomains instead",
             "gobuster dns -d {target} -w /usr/share/wordlists/amass/subdomains-top1mil-5000.txt",
             "Switches to DNS mode and guesses subdomains of {target} from a word list."),
        ],
        "safety": "This sends many requests. Run it only on sites you own or may test; keep threads modest.",
        "see_also": ["feroxbuster", "ffuf", "dirb"],
    },
    "feroxbuster": {
        "category": "web_security",
        "aliases": ["recursive directory scan", "ferox"],
        "concept": "feroxbuster finds hidden web content like Gobuster, but it recurses automatically: when "
                   "it finds a folder, it keeps digging inside it, and it tunes its own speed.",
        "when": "Use it when you want deep, recursive content discovery with little fuss.",
        "options": [
            ("-u", "the website address, e.g. -u https://{target}"),
            ("-w", "the word list of names to try"),
            ("-x", "also try these file endings, e.g. -x php,html,txt"),
            ("-d", "how deep to recurse (1 = no recursion)"),
            ("-t", "how many requests at once"),
            ("-o", "save the results to a file"),
        ],
        "examples": [
            ("Recursive content discovery",
             "feroxbuster -u https://{target} -w /usr/share/wordlists/dirb/common.txt",
             "Finds folders and files on {target} and automatically digs into each folder it finds."),
            ("With file endings",
             "feroxbuster -u https://{target} -w /usr/share/wordlists/dirb/common.txt -x php,html,txt",
             "The same, also trying .php, .html and .txt versions of each name."),
        ],
        "safety": "Sends many requests and recurses — use only on sites you own or may test.",
        "see_also": ["gobuster", "ffuf"],
    },
    "ffuf": {
        "category": "web_security",
        "aliases": ["fuzz web", "parameter fuzzing", "vhost fuzzing", "web fuzzer"],
        "concept": "ffuf is a fast web fuzzer: you put the word FUZZ where you want it to try each word "
                   "from a list — in the path, a parameter, or a header — and it reports which tries the "
                   "server treats differently.",
        "when": "Use it for flexible content discovery and for finding hidden parameters or virtual hosts, "
                "wherever you need to try many values in one spot.",
        "options": [
            ("-u", "the address, with FUZZ marking where words go, e.g. -u https://{target}/FUZZ"),
            ("-w", "the word list of values to try"),
            ("-H", "add a header (used for virtual-host fuzzing)"),
            ("-mc", "which response codes count as a match, e.g. -mc 200,301"),
            ("-fc", "hide these response codes, e.g. -fc 404"),
            ("-fs", "hide responses of this size (to remove a repeated 'not found' page)"),
            ("-recursion", "dig into folders it finds"),
        ],
        "examples": [
            ("Find hidden folders and files",
             "ffuf -w /usr/share/wordlists/dirb/common.txt -u https://{target}/FUZZ",
             "Tries each word in place of FUZZ in the URL and lists the ones {target} answers to."),
            ("Hide the noise",
             "ffuf -w /usr/share/wordlists/dirb/common.txt -u https://{target}/FUZZ -mc 200,301,302",
             "Keeps only the useful response codes so real pages stand out from 'not found' replies."),
            ("Fuzz a parameter value",
             "ffuf -w /usr/share/wordlists/dirb/common.txt -u 'https://{target}/page?id=FUZZ' -fs 0",
             "Tries each word as the value of ?id= and hides empty replies — a way to probe a parameter."),
            ("Look for virtual hosts",
             "ffuf -w /usr/share/wordlists/amass/subdomains-top1mil-5000.txt -H 'Host: FUZZ.{target}' -u https://{target} -fs 0",
             "Tries each name as a Host header to find extra sites served from the same address."),
        ],
        "safety": "Sends many requests — use only on sites you own or may test.",
        "see_also": ["gobuster", "feroxbuster"],
    },
    "dirb": {
        "category": "web_security",
        "aliases": ["web directory scanner"],
        "concept": "dirb is a simple web content scanner that tries a built-in list of common names to find "
                   "hidden folders and files on a website.",
        "when": "Use it for a quick, no-setup directory scan when you do not need Gobuster's options.",
        "options": [
            ("(url)", "the first argument is the site, e.g. dirb https://{target}"),
            ("(wordlist)", "an optional second argument naming a word list to use"),
            ("-X", "also try these file endings"),
        ],
        "examples": [
            ("Quick directory scan",
             "dirb https://{target}",
             "Tries dirb's built-in list against {target} and reports the folders and files it finds."),
        ],
        "safety": "Sends many requests — use only on sites you own or may test.",
        "see_also": ["gobuster", "ffuf"],
    },
    "nikto": {
        "category": "web_security",
        "aliases": ["web server scan", "web vulnerabilities", "http vulnerability scan"],
        "concept": "Nikto scans a web server for thousands of known problems: outdated software, risky "
                   "default files, missing security headers, and common misconfigurations.",
        "when": "Use it for a fast first pass over a web server to surface low-hanging issues to look into.",
        "options": [
            ("-h", "the host or URL to scan, e.g. -h https://{target}"),
            ("-p", "the port, if not the default"),
            ("-ssl", "force an HTTPS scan"),
            ("-o", "save the report to a file (with -Format for the type)"),
            ("-Tuning", "limit to certain test categories"),
        ],
        "examples": [
            ("Scan a web server",
             "nikto -h https://{target}",
             "Checks {target} against Nikto's long list of known web-server problems and prints what it finds."),
            ("Scan and save a report",
             "nikto -h https://{target} -o {target}-nikto.html -Format htm",
             "The same scan, saved as a readable HTML report."),
        ],
        "safety": "Nikto is noisy and clearly identifies itself. Run it only on sites you own or may test.",
        "see_also": ["whatweb", "nuclei", "wpscan"],
    },
    "nuclei": {
        "category": "web_security",
        "aliases": ["template vulnerability scan", "cve scan", "nuclei scan"],
        "concept": "Nuclei checks a target against a big community library of templates — small recipes that "
                   "each test for one known weakness or misconfiguration. It is fast and the templates are "
                   "updated often.",
        "when": "Use it to check a site or list of sites for known issues quickly, after you know what the "
                "target is.",
        "options": [
            ("-u", "the target URL, e.g. -u https://{target}"),
            ("-l", "a file listing many targets, one per line"),
            ("-t", "run only certain templates, e.g. -t http/cves/"),
            ("-severity", "keep only findings of a chosen severity, e.g. -severity high,critical"),
            ("-o", "save the findings to a file"),
            ("-silent", "print only the findings"),
        ],
        "examples": [
            ("Scan one site",
             "nuclei -u https://{target}",
             "Runs the template library against {target} and lists any known issues it matches."),
            ("Only serious findings",
             "nuclei -u https://{target} -severity high,critical",
             "The same scan, but shows only the high and critical matches so you focus on what matters."),
            ("Only known-CVE templates",
             "nuclei -u https://{target} -t http/cves/ -o {target}-nuclei.txt",
             "Checks {target} just for known published vulnerabilities and saves the results."),
        ],
        "safety": "Some templates send real test requests. Run it only on sites you own or may test.",
        "see_also": ["nikto", "httpx", "nmap"],
    },
    "httpx": {
        "category": "web_security",
        "aliases": ["probe http", "check live websites", "http probe"],
        "concept": "httpx takes a list of hosts and quickly checks which are live web servers, then reports "
                   "each one's status code, page title, and the technology it runs.",
        "when": "Use it to turn a big list of subdomains into the handful that are actually live websites "
                "worth looking at.",
        "options": [
            ("-u", "a single target, e.g. -u https://{target}"),
            ("-l", "a file of many targets, one per line"),
            ("-title", "show each site's page title"),
            ("-status-code", "show each site's response code"),
            ("-tech-detect", "name the technologies each site uses"),
            ("-mc", "keep only certain status codes, e.g. -mc 200"),
            ("-silent", "print only the results"),
        ],
        "examples": [
            ("Probe one site",
             "httpx -u https://{target} -title -status-code -tech-detect",
             "Confirms {target} is live and shows its status code, page title, and detected technologies."),
            ("Probe a list of subdomains",
             "subfinder -d {target} -silent | httpx -silent -title -status-code",
             "Finds the subdomains of {target}, then shows which are live and each one's title and status."),
        ],
        "safety": "A light probe — safe on your own targets.",
        "see_also": ["subfinder", "whatweb", "nuclei"],
    },
    "wpscan": {
        "category": "web_security",
        "aliases": ["wordpress scan", "audit wordpress"],
        "concept": "WPScan audits a WordPress site: it finds the version, the installed themes and plugins "
                   "(and their known weaknesses), and users — the things that most often let a WordPress "
                   "site be broken into.",
        "when": "Use it once WhatWeb tells you a site runs WordPress.",
        "options": [
            ("--url", "the WordPress site, e.g. --url https://{target}"),
            ("--enumerate", "what to list: vp (vulnerable plugins), u (users), t (themes), e.g. --enumerate vp,u"),
            ("--plugins-detection", "how hard to look for plugins: passive, mixed, or aggressive"),
            ("--api-token", "a free token that adds known-vulnerability details to the report"),
        ],
        "examples": [
            ("Scan a WordPress site",
             "wpscan --url https://{target}",
             "Finds the WordPress version, themes and plugins on {target}, and flags known issues."),
            ("List users and weak plugins",
             "wpscan --url https://{target} --enumerate u,vp",
             "Also lists the site's user names and any plugins with known weaknesses."),
        ],
        "safety": "Use only on WordPress sites you own or may test.",
        "see_also": ["whatweb", "nikto"],
    },
    "sqlmap": {
        "category": "database_assessment",
        "aliases": ["sql injection test", "check sqli", "test database injection", "sqlmap"],
        "concept": "sqlmap automatically tests whether a web input is vulnerable to SQL injection (where a "
                   "page lets you tamper with its database query) and, if it is, can safely demonstrate "
                   "reading the database. It is for authorized testing only.",
        "when": "Use it when you have permission to test a form or URL parameter that talks to a database.",
        "options": [
            ("-u", "the URL to test, with the parameter, e.g. -u 'https://{target}/page?id=1'"),
            ("--batch", "answer all prompts with the sensible default (no questions)"),
            ("--dbs", "if injectable, list the database names"),
            ("--tables", "list the tables in a database (with -D name)"),
            ("--dump", "read out the contents of a table (with -D and -T) — use carefully"),
            ("--level / --risk", "how hard and how risky the tests are (1-5 / 1-3)"),
            ("--data", "test a form's POST data instead of a URL parameter"),
        ],
        "examples": [
            ("Test a URL parameter",
             "sqlmap -u 'https://{target}/page?id=1' --batch",
             "Checks whether the id parameter on that page can be injected, answering prompts automatically."),
            ("If injectable, list databases",
             "sqlmap -u 'https://{target}/page?id=1' --batch --dbs",
             "When a parameter is injectable, lists the database names — the first, careful step of showing impact."),
            ("Test a login form's data",
             "sqlmap -u 'https://{target}/login' --data 'user=a&pass=b' --batch",
             "Tests the submitted form fields instead of a URL parameter."),
        ],
        "safety": "SQL injection testing changes what you send to a site and can read real data. Do it ONLY "
                  "on sites you own or have explicit written permission to test, and avoid --dump on data "
                  "that is not yours to read.",
        "see_also": ["nikto", "nuclei"],
    },
    "sslscan": {
        "category": "tls_crypto",
        "aliases": ["ssl ciphers", "tls audit", "check ssl", "https security"],
        "concept": "sslscan checks a site's HTTPS: which protocol versions and ciphers it accepts, and "
                   "whether any are old and weak. Weak HTTPS settings are a common, easy-to-fix finding.",
        "when": "Use it to audit the HTTPS health of any site you are assessing.",
        "options": [
            ("--no-colour", "plain output with no colour codes (tidy for saving)"),
            ("(host)", "the site, e.g. sslscan {target}"),
        ],
        "examples": [
            ("Check a site's HTTPS",
             "sslscan {target}",
             "Lists the TLS versions and ciphers {target} accepts and flags the weak or outdated ones."),
        ],
        "safety": "A read-only check; safe to run.",
        "see_also": ["sslyze"],
    },
    "sslyze": {
        "category": "tls_crypto",
        "aliases": ["deep tls scan"],
        "concept": "sslyze does a deeper HTTPS analysis than sslscan: protocols, ciphers, certificate "
                   "chain, and specific known weaknesses, in a structured report.",
        "when": "Use it when you want a thorough, structured HTTPS audit of a server.",
        "options": [
            ("(host)", "the site, e.g. sslyze {target}"),
            ("--mozilla_config", "compare the server against a recommended configuration"),
        ],
        "examples": [
            ("Deep HTTPS analysis",
             "sslyze {target}",
             "Runs a full set of HTTPS checks on {target} and prints a structured report."),
        ],
        "safety": "A read-only check; safe to run.",
        "see_also": ["sslscan"],
    },
    "enum4linux": {
        "category": "service_enum",
        "aliases": ["smb enumeration", "enumerate windows shares", "samba enum", "windows shares"],
        "concept": "enum4linux asks a Windows or Samba computer about its shared folders, users, groups, "
                   "and password policy over SMB — the file-sharing protocol. It gathers a lot in one go.",
        "when": "Use it when a target has SMB open (ports 139/445) and you want to see what it reveals.",
        "options": [
            ("-a", "do all the checks (shares, users, groups, policy)"),
            ("-U", "list users only"),
            ("-S", "list shares only"),
        ],
        "examples": [
            ("Enumerate a Windows/Samba host",
             "enum4linux -a {target}",
             "Runs every check against {target} over SMB and reports shares, users, groups and policy."),
        ],
        "safety": "Use only on hosts you own or may test.",
        "see_also": ["enum4linux-ng", "smbclient", "smbmap", "nxc"],
    },
    "enum4linux-ng": {
        "category": "service_enum",
        "aliases": [],
        "concept": "enum4linux-ng is a rewritten enum4linux with cleaner, structured output and more "
                   "checks — it asks a Windows/Samba host about its shares, users, and policy over SMB.",
        "when": "Use it in place of enum4linux when you want tidier, machine-readable results.",
        "options": [
            ("-A", "do all the checks"),
            ("-oJ / -oY", "save the output as JSON or YAML"),
        ],
        "examples": [
            ("Enumerate with structured output",
             "enum4linux-ng -A {target}",
             "Runs all SMB checks against {target} and prints neat, structured results."),
        ],
        "safety": "Use only on hosts you own or may test.",
        "see_also": ["enum4linux", "smbmap"],
    },
    "smbclient": {
        "category": "service_enum",
        "aliases": ["list smb shares", "shared folders", "connect to share"],
        "concept": "smbclient is an FTP-like client for Windows/Samba file shares: it can list the shares a "
                   "host offers and connect to one to browse its files.",
        "when": "Use it to list shares and, where allowed, open one to see what is inside.",
        "options": [
            ("-L", "list the shares on a host, e.g. -L //{target}"),
            ("-N", "no password (try an anonymous connection)"),
            ("-U", "connect as a named user"),
        ],
        "examples": [
            ("List a host's shares anonymously",
             "smbclient -N -L //{target}",
             "Asks {target} which shared folders it offers, without a password."),
            ("Connect to a share as a user",
             "smbclient //{target}/share -U student",
             "Opens the named share as the user 'student' so you can browse it (asks for the password)."),
        ],
        "safety": "Use only on hosts you own or may test.",
        "see_also": ["smbmap", "enum4linux"],
    },
    "smbmap": {
        "category": "service_enum",
        "aliases": ["smb permissions"],
        "concept": "smbmap lists a host's SMB shares and, importantly, shows what access you have on each "
                   "(read, write, or none) — so you quickly see which shares matter.",
        "when": "Use it to map share permissions across a host at a glance.",
        "options": [
            ("-H", "the host, e.g. -H {target}"),
            ("-u / -p", "the user name and password to try"),
            ("-R", "recurse into folders you can read"),
        ],
        "examples": [
            ("Map share permissions",
             "smbmap -H {target}",
             "Lists {target}'s shares and marks your access to each (read / write / none)."),
        ],
        "safety": "Use only on hosts you own or may test.",
        "see_also": ["smbclient", "enum4linux-ng"],
    },
    "nxc": {
        "category": "service_enum",
        "aliases": ["netexec", "crackmapexec", "active directory enum"],
        "concept": "NetExec (command nxc, formerly CrackMapExec) checks many computers at once over SMB and "
                   "other protocols: whether a login works, what shares exist, and what you can enumerate. "
                   "It is a workhorse for Windows and Active Directory assessments.",
        "when": "Use it on authorized Windows/AD networks to test logins and enumerate at scale.",
        "options": [
            ("smb", "the protocol module (nxc smb <target> ...); others include ldap, winrm, ssh"),
            ("-u / -p", "the user name and password (use -u '' -p '' to test anonymous access)"),
            ("-H", "use a password hash instead of a password (pass-the-hash)"),
            ("--shares", "list the shares and your access to each"),
            ("--users", "list the user accounts"),
            ("--rid-brute", "discover users by asking for each account id in turn"),
            ("--local-auth", "treat the login as a local account, not a domain one"),
        ],
        "examples": [
            ("Test anonymous SMB access",
             "nxc smb {target} -u '' -p ''",
             "Checks whether {target} allows a no-name, no-password SMB connection (an 'anonymous' or null session)."),
            ("List shares with a login",
             "nxc smb {target} -u student -p 'Passw0rd!' --shares",
             "Logs in and lists {target}'s shares and your read/write access to each."),
            ("List the users",
             "nxc smb {target} -u student -p 'Passw0rd!' --users",
             "Logs in and lists the account names on {target}."),
        ],
        "safety": "This tests real logins. Use only on networks you own or have written permission to test.",
        "see_also": ["enum4linux", "smbmap", "ldapsearch"],
    },
    "snmpwalk": {
        "category": "service_enum",
        "aliases": ["snmp audit", "snmp enumeration"],
        "concept": "snmpwalk reads the management information a device (router, switch, printer) exposes "
                   "over SNMP. Devices left on the default community string 'public' often reveal a lot.",
        "when": "Use it when UDP port 161 (SNMP) is open to see what a managed device discloses.",
        "options": [
            ("-v2c", "use SNMP version 2c (common); -v1 and -v3 also exist"),
            ("-c", "the community string (a shared word), often 'public', e.g. -c public"),
            ("(host)", "the device address"),
        ],
        "examples": [
            ("Read a device over SNMP",
             "snmpwalk -v2c -c public {target}",
             "Walks the whole management tree of {target} using the common 'public' string and prints it."),
        ],
        "safety": "Use only on devices you own or may test.",
        "see_also": ["nmap"],
    },
    "ldapsearch": {
        "category": "service_enum",
        "aliases": ["ldap query", "ldap enum", "active directory query"],
        "concept": "ldapsearch queries an LDAP directory — most often Active Directory — for users, groups, "
                   "computers, and their attributes. A lot of a Windows domain's structure lives here.",
        "when": "Use it when a target runs a directory service (port 389/636) you are authorized to query.",
        "options": [
            ("-x", "simple authentication"),
            ("-H", "the server address, e.g. -H ldap://{target}"),
            ("-b", "the base of the tree to search from (the search root)"),
            ("-D / -w", "the user to bind as and its password"),
        ],
        "examples": [
            ("Query a directory",
             "ldapsearch -x -H ldap://{target} -b 'dc=example,dc=com'",
             "Asks the directory on {target} for entries under that base and prints them."),
        ],
        "safety": "Use only on directories you own or may query with permission.",
        "see_also": ["nxc", "enum4linux"],
    },
    "hashid": {
        "category": "password_audit",
        "aliases": ["identify hash", "what hash type", "hash identifier"],
        "concept": "hashid looks at a scrambled password value (a hash) and tells you which algorithm most "
                   "likely produced it — the first thing you need before trying to audit it.",
        "when": "Use it whenever you have a hash and need to know what kind it is.",
        "options": [
            ("-m", "also show the matching Hashcat mode number"),
            ("(hash)", "the hash text, or -f for a file of hashes"),
        ],
        "examples": [
            ("Identify a hash",
             "hashid '5f4dcc3b5aa765d61d8327deb882cf99'",
             "Names the likely algorithm(s) for that value (here, a classic MD5 shape)."),
        ],
        "safety": "A local identification; no network, always safe.",
        "see_also": ["john", "hashcat"],
    },
    "john": {
        "category": "password_audit",
        "aliases": ["john the ripper", "audit password hash", "crack hash"],
        "concept": "John the Ripper tests how strong password hashes are by trying many guesses offline. In "
                   "an authorized audit it shows which passwords are weak enough to be recovered.",
        "when": "Use it on hashes from systems you own or are authorized to audit, to prove weak passwords.",
        "options": [
            ("--wordlist", "try words from a list, e.g. --wordlist=/usr/share/wordlists/rockyou.txt"),
            ("--format", "say what kind of hash it is, e.g. --format=raw-md5"),
            ("--rules", "also try common variations of each word (adding numbers, etc.)"),
            ("--show", "show the passwords already recovered for a file"),
        ],
        "examples": [
            ("Audit a hash file with a word list",
             "john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt",
             "Tries each word in the famous rockyou list against the hashes and reports any it recovers."),
            ("Show what was recovered",
             "john --show hashes.txt",
             "Lists the hashes already solved and their passwords."),
        ],
        "safety": "Password auditing is offensive. Use ONLY on hashes from systems you own or are "
                  "explicitly authorized to audit.",
        "see_also": ["hashcat", "hashid"],
    },
    "hashcat": {
        "category": "password_audit",
        "aliases": ["gpu hash audit", "crack with gpu"],
        "concept": "Hashcat is like John the Ripper but uses the graphics card for speed, so it tests far "
                   "more guesses per second. Same purpose: prove weak passwords in an authorized audit.",
        "when": "Use it for large authorized password audits where speed matters.",
        "options": [
            ("-m", "the hash type as a number, e.g. -m 0 for MD5, -m 1000 for Windows NTLM (hashid -m helps)"),
            ("-a", "the attack type, e.g. -a 0 for a word list"),
            ("(hashfile wordlist)", "the file of hashes, then the word list"),
            ("--show", "show the passwords already recovered"),
        ],
        "examples": [
            ("Audit MD5 hashes with a word list",
             "hashcat -m 0 -a 0 hashes.txt /usr/share/wordlists/rockyou.txt",
             "Tries the rockyou list against MD5 hashes using the graphics card, and reports any recovered."),
        ],
        "safety": "Password auditing is offensive. Use ONLY on hashes from systems you own or are "
                  "explicitly authorized to audit.",
        "see_also": ["john", "hashid"],
    },
    "hydra": {
        "category": "password_audit",
        "aliases": ["login audit", "online brute force", "password spray"],
        "concept": "Hydra tests how well a live login (SSH, a web form, FTP, RDP...) resists password "
                   "guessing by trying many user/password pairs against it. Because it hits a live service, "
                   "it is strictly for systems you are authorized to test.",
        "when": "Use it in an authorized test to show that a service accepts weak or default credentials.",
        "options": [
            ("-l / -L", "one user name, or -L for a file of user names"),
            ("-p / -P", "one password, or -P for a file of passwords"),
            ("(service)", "what to test, e.g. ssh, ftp, http-post-form"),
            ("-t", "how many tries at once (keep it low to be gentle)"),
            ("-f", "stop at the first working pair"),
        ],
        "examples": [
            ("Test an SSH login (authorized lab)",
             "hydra -l student -P /usr/share/wordlists/rockyou.txt {target} ssh -t 4 -f",
             "Tries the rockyou passwords for the user 'student' over SSH on {target}, four at a time, "
             "stopping at the first that works. Only on a host you are authorized to test."),
        ],
        "safety": "Online password guessing can lock accounts and is clearly hostile. Use ONLY on systems "
                  "you own or have explicit written permission to test, and keep the pace low.",
        "see_also": ["john", "nxc"],
    },
    "searchsploit": {
        "category": "vulnerability_research",
        "aliases": ["search cve", "exploit-db search", "known vulnerabilities", "find exploit"],
        "concept": "searchsploit searches a local copy of the Exploit-DB archive for known weaknesses and "
                   "proof-of-concept code matching a product and version — all offline.",
        "when": "Use it after Nmap gives you a service and version, to see what is publicly known about it.",
        "options": [
            ("(terms)", "the product and version words, e.g. searchsploit apache 2.4"),
            ("-w", "show the Exploit-DB web links instead of local paths"),
            ("-x", "open and read a specific entry"),
        ],
        "examples": [
            ("Search for a product's known issues",
             "searchsploit openssh 9.6",
             "Lists Exploit-DB entries that mention OpenSSH 9.6, so you can read what is publicly known."),
        ],
        "safety": "A local search; safe. Acting on anything it finds needs authorization.",
        "see_also": ["nmap", "nuclei"],
    },
    "nc": {
        "category": "network_diagnostics",
        "aliases": ["netcat", "check port open", "banner grab"],
        "concept": "Netcat (nc) is a simple tool to open a raw network connection to a port. You can use it "
                   "to check whether a port is open and to read the banner a service prints when you connect.",
        "when": "Use it for quick, manual checks: is this port open, and what answers on it?",
        "options": [
            ("-z", "just check if the port is open, send no data"),
            ("-v", "be verbose (say what happened)"),
            ("-n", "do not look up names, use numbers (faster)"),
            ("(host port)", "the target and port, e.g. nc {target} 80"),
        ],
        "examples": [
            ("Check if a port is open",
             "nc -zv {target} 443",
             "Tells you whether port 443 (HTTPS) on {target} is open, without sending anything."),
            ("Grab a service banner",
             "nc -nv {target} 80",
             "Opens a raw connection to the web port so you can type a request and read the raw reply."),
        ],
        "safety": "A basic connection tool; use it on your own targets.",
        "see_also": ["nmap", "ss"],
    },
    "tcpdump": {
        "category": "packet_capture",
        "aliases": ["dump packets", "sniff network cli", "capture packets terminal"],
        "concept": "tcpdump captures and prints the network packets going in and out of your computer, so "
                   "you can see exactly what is being sent. It is the command-line way to inspect traffic.",
        "when": "Use it to watch live traffic, confirm what a program is sending, or save packets for later.",
        "options": [
            ("-i", "which network card to watch, e.g. -i any for all"),
            ("-n", "show numbers, not names (faster, clearer)"),
            ("-c", "stop after this many packets, e.g. -c 50"),
            ("-w", "save packets to a file instead of printing, e.g. -w out.pcap"),
            ("(filter)", "limit what to capture, e.g. port 80 or host {target}"),
        ],
        "examples": [
            ("Capture 50 packets",
             "sudo tcpdump -i any -n -c 50",
             "Watches all network cards and prints the next 50 packets with numbers. Needs sudo."),
            ("Capture only traffic to one host",
             "sudo tcpdump -i any -n host {target}",
             "Shows only the packets going to or from {target}."),
            ("Save packets to a file",
             "sudo tcpdump -i any -w capture.pcap",
             "Saves live packets to capture.pcap, which you can open later in Wireshark."),
        ],
        "safety": "Capturing traffic can include private data. Capture only on networks you are allowed to.",
        "see_also": ["tshark", "wireshark"],
    },
    "tshark": {
        "category": "packet_capture",
        "aliases": ["cli packet capture", "terminal capture", "read pcap"],
        "concept": "tshark is Wireshark without the windows — it captures and dissects packets in the "
                   "terminal and can read saved capture files, with Wireshark's rich understanding of "
                   "protocols.",
        "when": "Use it when you want Wireshark-level detail in a script or over a terminal.",
        "options": [
            ("-i", "which card to capture on, e.g. -i any"),
            ("-c", "stop after this many packets"),
            ("-r", "read a saved file instead of capturing, e.g. -r capture.pcap"),
            ("-Y", "a display filter to keep only matching packets, e.g. -Y http"),
        ],
        "examples": [
            ("Capture 30 packets",
             "sudo tshark -i any -c 30",
             "Captures and dissects the next 30 packets in the terminal. Needs sudo."),
            ("Read a saved capture",
             "tshark -r capture.pcap -Y http",
             "Opens capture.pcap and shows only the HTTP packets."),
        ],
        "safety": "Capturing traffic can include private data. Capture only where you are allowed to.",
        "see_also": ["tcpdump", "wireshark"],
    },
    "wireshark": {
        "category": "packet_capture",
        "aliases": ["inspect packets", "packet capture gui", "sniff packets"],
        "concept": "Wireshark is the graphical network analyzer: it shows every packet with its full "
                   "structure and lets you filter and follow conversations. It is the best way to learn "
                   "how a protocol actually looks on the wire.",
        "when": "Use it when you want to see and explore traffic visually, live or from a saved file.",
        "options": [
            ("-i", "which card to capture on, e.g. -i any"),
            ("-k", "start capturing immediately on launch"),
            ("-r", "open a saved capture file"),
        ],
        "examples": [
            ("Open Wireshark and start capturing",
             "wireshark -i any -k",
             "Opens the Wireshark window and immediately captures on all network cards."),
            ("Open a saved capture",
             "wireshark -r capture.pcap",
             "Opens the saved packets so you can explore them visually."),
        ],
        "safety": "Capturing traffic can include private data. Capture only where you are allowed to.",
        "see_also": ["tshark", "tcpdump"],
    },
    "exiftool": {
        "category": "forensics",
        "aliases": ["image metadata", "check exif", "photo metadata", "pdf metadata"],
        "concept": "exiftool reads the hidden information inside files — photos, PDFs, documents: camera "
                   "model, date, GPS location, author, and software used. This 'metadata' often reveals "
                   "more than the file's visible content.",
        "when": "Use it to inspect files for hidden details during OSINT or forensics.",
        "options": [
            ("(file)", "the file to read, e.g. exiftool photo.jpg"),
            ("-gps*", "show only the GPS location fields"),
            ("-a", "show duplicated tags too"),
        ],
        "examples": [
            ("Read a file's hidden details",
             "exiftool photo.jpg",
             "Prints all the metadata in photo.jpg — camera, date, GPS, software, and more."),
        ],
        "safety": "Reads files you give it; safe. Respect the privacy of what you find.",
        "see_also": ["strings", "binwalk"],
    },
    "binwalk": {
        "category": "forensics",
        "aliases": ["analyze firmware", "extract embedded files", "firmware analysis"],
        "concept": "binwalk looks inside a program or firmware file, names the pieces packed within it "
                   "(file systems, images, compressed blocks), and can pull those pieces out.",
        "when": "Use it to take apart firmware or any file you suspect hides other files inside.",
        "options": [
            ("(file)", "the file to inspect"),
            ("-e", "also extract the pieces it finds"),
            ("-Me", "extract and keep digging into what it extracts (recursive)"),
        ],
        "examples": [
            ("See what is inside a file",
             "binwalk firmware.bin",
             "Lists the known parts packed inside firmware.bin and where each starts."),
            ("Extract the pieces",
             "binwalk -e firmware.bin",
             "Pulls the embedded files out into a folder so you can study them."),
        ],
        "safety": "Reads files you give it. Treat extracted files as untrusted.",
        "see_also": ["strings", "exiftool"],
    },
    "strings": {
        "category": "forensics",
        "aliases": ["extract strings", "readable text in binary"],
        "concept": "strings pulls the human-readable text out of a file that is mostly not text — a program "
                   "or a memory dump. Those snippets often reveal messages, paths, or even secrets.",
        "when": "Use it as a quick first look inside any binary file.",
        "options": [
            ("-n", "only show runs of at least N characters, e.g. -n 8"),
            ("(file)", "the file to read"),
        ],
        "examples": [
            ("Read the text inside a binary",
             "strings -n 8 program.bin",
             "Prints every run of 8+ readable characters found in program.bin."),
        ],
        "safety": "Reads files you give it; safe.",
        "see_also": ["binwalk", "exiftool"],
    },
    "traceroute": {
        "category": "network_diagnostics",
        "aliases": ["trace route", "network hops", "path to server"],
        "concept": "traceroute shows the path your packets take across the internet to reach a destination "
                   "— each router (hop) along the way and how long each step takes.",
        "when": "Use it to understand where a site is, how your traffic reaches it, and where delays happen.",
        "options": [
            ("(host)", "the destination, e.g. traceroute {target}"),
            ("-n", "show numbers, not names (faster)"),
            ("-T", "use TCP instead of UDP (often gets further through firewalls)"),
        ],
        "examples": [
            ("Trace the path to a site",
             "traceroute {target}",
             "Lists each router between you and {target} and the time to each."),
            ("Trace with TCP",
             "sudo traceroute -T {target}",
             "Uses TCP, which often passes through firewalls that block the default probes."),
        ],
        "safety": "A standard diagnostic; safe to run.",
        "see_also": ["nmap", "nc"],
    },
    "ss": {
        "category": "network_diagnostics",
        "aliases": ["listening ports", "open ports local", "network connections"],
        "concept": "ss shows your own computer's network sockets: which ports are listening, which "
                   "connections are open, and which program owns each. It is the modern replacement for "
                   "netstat.",
        "when": "Use it to see what your own machine is listening on or connected to.",
        "options": [
            ("-t / -u", "show TCP / UDP"),
            ("-l", "show only listening ports"),
            ("-n", "show numbers, not names"),
            ("-p", "show which program owns each socket"),
        ],
        "examples": [
            ("See what your machine is listening on",
             "sudo ss -tulnp",
             "Lists every listening TCP and UDP port on your own computer and the program behind each."),
        ],
        "safety": "Reads your own machine's state; safe.",
        "see_also": ["nc", "nmap"],
    },
    "lynis": {
        "category": "system_audit",
        "aliases": ["audit linux security", "system security audit", "hardening check"],
        "concept": "Lynis audits the security of a Linux system from the inside: it checks settings, "
                   "installed software, and hardening, then scores the system and suggests fixes.",
        "when": "Use it to check how well your own Spectranox or Linux machine is hardened.",
        "options": [
            ("audit system", "run a full system audit"),
            ("--quick", "do not pause between sections"),
            ("--no-colors", "plain output for saving"),
        ],
        "examples": [
            ("Audit this Linux system",
             "sudo lynis audit system --quick",
             "Checks this computer's security settings and prints findings, a score, and suggestions."),
        ],
        "safety": "Audits your own machine; safe.",
        "see_also": ["ufw", "ss"],
    },
}

# ----------------------------------------------------------------------------------------
# Practice labs: how to set up the deliberately-vulnerable targets students learn on, and a
# custom project, across Docker, Kali, Parrot OS, Windows and Spectranox OS. Docker is given
# first because the SAME command works on all of them (Spectranox already has Docker set up).
# image/port/cport let the installer build the real command; steps are (label, command, what).
# Nothing here is run by this module — it only shows and explains. The installer tool runs it,
# and only after the usual confirmation.
# ----------------------------------------------------------------------------------------
LABS: dict[str, dict[str, Any]] = {
    "dvwa": {
        "aliases": ["dvwa", "damn vulnerable web app", "damn vulnerable web application"],
        "concept": "DVWA (Damn Vulnerable Web Application) is a small PHP/MySQL website built on purpose to "
                   "be insecure, with a dial that sets the difficulty from Low to Impossible. It is the "
                   "classic first lab for learning web attacks safely.",
        "learn": "SQL injection, cross-site scripting (XSS), command injection, file upload flaws, CSRF, "
                 "and brute force — each at four difficulty levels so you can see secure vs insecure code.",
        "image": "vulnerables/web-dvwa", "port": 80, "cport": 80,
        "access": "Open http://localhost in your browser, log in as admin / password, then click "
                  "'Create / Reset Database' on the setup page before you start.",
        "docker": [
            ("Start DVWA",
             "docker run -d --name dvwa -p 127.0.0.1:80:80 vulnerables/web-dvwa",
             "Downloads DVWA the first time and runs it in the background. Binding to 127.0.0.1 keeps it "
             "reachable only from your own computer — never exposed to the internet."),
            ("Check it is running",
             "docker ps",
             "Lists running containers; you should see 'dvwa' with port 80."),
        ],
        "native": "On Kali or Parrot without Docker: DVWA is a PHP site, so install a web stack and the "
                  "code: sudo apt update && sudo apt install -y apache2 mariadb-server php php-mysqli ; "
                  "sudo git clone https://github.com/digininja/DVWA /var/www/html/dvwa ; start MariaDB "
                  "(sudo systemctl start mariadb), create the dvwa database and user, copy "
                  "config/config.inc.php.dist to config/config.inc.php and fill in the database login, "
                  "then open http://localhost/dvwa.  On Windows the easy path is Docker Desktop (the "
                  "command above) or XAMPP with the DVWA files in htdocs.",
        "stop": "docker rm -f dvwa",
        "safety": "DVWA is deliberately insecure. Run it only on your own machine and never put it on the "
                  "internet. The 127.0.0.1 binding above means only your computer can reach it.",
        "see_also": ["juice-shop", "mutillidae", "mysql"],
    },
    "juice-shop": {
        "aliases": ["juice shop", "juice-shop", "owasp juice shop", "juiceshop"],
        "concept": "OWASP Juice Shop is a modern, realistic shopping website built to be full of "
                   "vulnerabilities, with built-in challenges and a scoreboard. It covers the whole OWASP "
                   "Top 10 and is great for a guided, gamified lab.",
        "learn": "A broad modern set: injection, broken authentication, XSS, access-control flaws, and "
                 "many hidden challenges you solve and see on a scoreboard.",
        "image": "bkimminich/juice-shop", "port": 3000, "cport": 3000,
        "access": "Open http://localhost:3000 . No login is needed to start; part of the fun is making "
                  "your own account and finding the challenges.",
        "docker": [
            ("Start Juice Shop",
             "docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop",
             "Downloads Juice Shop the first time and runs it in the background on port 3000, reachable "
             "only from your own computer."),
            ("Check it is running",
             "docker ps",
             "You should see 'juice-shop' listening on port 3000."),
        ],
        "native": "Without Docker you can run it from source with Node.js: sudo apt install -y nodejs npm ; "
                  "git clone https://github.com/juice-shop/juice-shop ; cd juice-shop ; npm install ; "
                  "npm start , then open http://localhost:3000 . Docker is far simpler and is the same on "
                  "every system.",
        "stop": "docker rm -f juice-shop",
        "safety": "Juice Shop is deliberately vulnerable. Keep it local (the 127.0.0.1 binding) and never "
                  "expose it to the internet.",
        "see_also": ["dvwa", "mutillidae", "webgoat"],
    },
    "mutillidae": {
        "aliases": ["mutillidae", "owasp mutillidae", "nowasp"],
        "concept": "OWASP Mutillidae II is a deliberately vulnerable PHP/MySQL web app with dozens of "
                   "lessons and hints built in, and a security-level switch. It pairs well with DVWA for "
                   "practising web attacks.",
        "learn": "The OWASP Top 10 hands-on — SQL injection, XSS, command injection and more — with "
                 "built-in hints and a toggle between secure and insecure modes.",
        "image": "citizenstig/nowasp", "port": 80, "cport": 80,
        "access": "Open http://localhost . Use the 'Toggle Security' and 'Hints' buttons at the top; no "
                  "login is needed to begin.",
        "docker": [
            ("Start Mutillidae (single-image build)",
             "docker run -d --name mutillidae -p 127.0.0.1:80:80 citizenstig/nowasp",
             "Downloads and runs Mutillidae (the NOWASP image, web and database in one) in the background, "
             "reachable only from your own computer."),
            ("Check it is running",
             "docker ps",
             "You should see 'mutillidae' on port 80."),
        ],
        "native": "For the latest Mutillidae, the project ships a multi-container setup: git clone "
                  "https://github.com/webpwnized/mutillidae-docker ; cd mutillidae-docker ; "
                  "docker compose -f .build/docker-compose.yml up -d , which also brings up its database "
                  "and admin consoles. The single citizenstig/nowasp image above is the quickest for a "
                  "first lab.",
        "stop": "docker rm -f mutillidae",
        "safety": "Deliberately vulnerable — keep it local and off the internet.",
        "see_also": ["dvwa", "juice-shop"],
    },
    "webgoat": {
        "aliases": ["webgoat", "web goat", "owasp webgoat"],
        "concept": "OWASP WebGoat is a guided, lesson-by-lesson vulnerable Java web app that teaches each "
                   "weakness with explanation and an exercise. A companion app, WebWolf, helps with some "
                   "lessons.",
        "learn": "A teacher-led tour of web weaknesses with step-by-step lessons, good for understanding "
                 "the 'why' behind each attack.",
        "image": "webgoat/webgoat", "port": 8080, "cport": 8080,
        "access": "Open http://localhost:8080/WebGoat , register a local account, and follow the lessons. "
                  "WebWolf, if you map it, is on http://localhost:9090/WebWolf .",
        "docker": [
            ("Start WebGoat",
             "docker run -d --name webgoat -p 127.0.0.1:8080:8080 -p 127.0.0.1:9090:9090 webgoat/webgoat",
             "Downloads and runs WebGoat (and its WebWolf helper on 9090) in the background, reachable only "
             "from your own computer."),
            ("Check it is running",
             "docker ps",
             "You should see 'webgoat' on ports 8080 and 9090."),
        ],
        "native": "Without Docker, download the WebGoat release .jar from the project's GitHub releases and "
                  "run it with Java 17+: java -jar webgoat-*.jar , then open http://localhost:8080/WebGoat .",
        "stop": "docker rm -f webgoat",
        "safety": "A learning app — keep it local and off the internet.",
        "see_also": ["juice-shop", "dvwa"],
    },
    "mysql": {
        "aliases": ["mysql", "mariadb", "set up sql", "setup sql", "sql database", "open mysql",
                    "database server", "sql db", "set up a database"],
        "concept": "MySQL (and its drop-in sibling MariaDB, which Kali and Parrot actually install) is the "
                   "database server most practice web apps use. You start the service, then open a database "
                   "shell to create databases and users for your lab app.",
        "learn": "How to start a database server, open its shell, and create a database and user for a web "
                 "app to connect to — the groundwork for any custom lab.",
        "access": "After starting it, open the database shell with:  sudo mysql   (on Kali/Parrot the "
                  "'mysql' command talks to MariaDB).",
        "docker": [
            ("Run a throwaway MySQL in Docker",
             "docker run -d --name lab-mysql -e MYSQL_ROOT_PASSWORD=labpass -p 127.0.0.1:3306:3306 mysql:8",
             "Starts a MySQL 8 server in the background with the root password 'labpass', reachable only "
             "from your own computer on port 3306."),
            ("Open its shell",
             "docker exec -it lab-mysql mysql -uroot -plabpass",
             "Opens the SQL prompt inside that container so you can create databases and users."),
        ],
        "native": "On Kali or Parrot (MariaDB is pre-installed or one apt away):\n"
                  "  sudo apt update && sudo apt install -y mariadb-server   (if it is not already there)\n"
                  "  sudo systemctl start mariadb                            (start it now)\n"
                  "  sudo systemctl enable mariadb                           (start it at every boot)\n"
                  "  sudo mysql_secure_installation                          (set a root password, remove "
                  "test data — answer the prompts)\n"
                  "  sudo mysql                                              (open the database shell)\n"
                  "Inside the shell, a lab database and user look like:\n"
                  "  CREATE DATABASE labdb;\n"
                  "  CREATE USER 'labuser'@'localhost' IDENTIFIED BY 'labpass';\n"
                  "  GRANT ALL ON labdb.* TO 'labuser'@'localhost'; FLUSH PRIVILEGES;\n"
                  "On Windows, install MySQL Community Server or run the Docker command above.",
        "stop": "docker rm -f lab-mysql   (only if you used the Docker option)",
        "safety": "Use simple passwords only on a local lab database. Never open the database port to the "
                  "internet, and use strong passwords anywhere real.",
        "see_also": ["dvwa", "custom-project"],
    },
    "custom-project": {
        "aliases": ["custom project", "custom web project", "my own project", "my project", "my web app",
                    "my own web app", "custom web app", "own lab", "my lab app"],
        "concept": "You can run your own web project in the same kind of lab, with its own database. The "
                   "tidiest way is Docker Compose: one file describes your app and a database side by side, "
                   "and one command starts both.",
        "learn": "How to package your own app plus a database into a repeatable lab you can start, stop, "
                 "and share — the way real projects are run.",
        "access": "Open the address your app serves (often http://localhost:8080 or the port your "
                  "docker-compose.yml maps).",
        "docker": [
            ("If your project already has a docker-compose.yml",
             "cd /path/to/your/project && docker compose up -d",
             "Starts every service your compose file defines (your app and its database) in the background. "
             "This is also what the installer runs when you point it at a project folder."),
            ("If your project has only a Dockerfile",
             "cd /path/to/your/project && docker build -t mylab . && docker run -d --name mylab -p 127.0.0.1:8080:80 mylab",
             "Builds an image from your Dockerfile and runs it locally on port 8080."),
            ("A starting docker-compose.yml with a database",
             "printf 'services:\\n  app:\\n    build: .\\n    ports: [\"127.0.0.1:8080:80\"]\\n    depends_on: [db]\\n  db:\\n    image: mariadb:11\\n    environment:\\n      MARIADB_ROOT_PASSWORD: labpass\\n      MARIADB_DATABASE: labdb\\n' > docker-compose.yml",
             "Writes a simple compose file: your app (built from the Dockerfile in this folder) plus a "
             "MariaDB database called labdb. Edit it to match your app, then run 'docker compose up -d'."),
        ],
        "native": "Without Docker, run your app the usual way for its language (for a PHP project, copy it "
                  "into a web folder and set up MySQL/MariaDB as in the 'mysql' guide; for Node.js, npm "
                  "install and npm start; for Python, a virtual environment and the app's run command), and "
                  "point its database settings at the local database you created.",
        "stop": "docker compose down   (from the project folder)",
        "safety": "Keep lab projects bound to 127.0.0.1 and off the internet while you are testing them.",
        "see_also": ["mysql", "dvwa"],
    },
}

# What a student types -> a lab key.
LAB_ALIASES: dict[str, str] = {a: name for name, e in LABS.items() for a in e.get("aliases", [])}

_INSTALL_VERBS = re.compile(
    r"\b(install|set\s*up|setup|deploy|spin\s+up|bring\s+up|stand\s+up|get\s+me|start|run|launch|"
    r"configure|create)\b",
    re.IGNORECASE,
)
_OS_HINTS = {
    "kali": "Kali", "parrot": "Parrot OS", "windows": "Windows", "win": "Windows",
    "spectranox": "Spectranox OS", "docker": "Docker",
}


def resolve_lab(text: str) -> str | None:
    """Which practice lab the student means, or None."""
    low = (text or "").lower()
    for alias, name in sorted(LAB_ALIASES.items(), key=lambda kv: len(kv[0]), reverse=True):
        if re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", low):
            return name
    return None


def _os_hint(text: str) -> str:
    low = (text or "").lower()
    for key, label in _OS_HINTS.items():
        if re.search(r"(?<![a-z])" + re.escape(key) + r"(?![a-z])", low):
            return label
    return ""


def render_lab(lab: str, os_hint: str = "") -> str:
    """The full setup guide for a practice lab, as plain text with every command shown."""
    entry = LABS.get(lab) or LABS.get(LAB_ALIASES.get(lab, ""), None)
    if entry is None:
        names = ", ".join(sorted(LABS))
        return "I do not have a setup guide for that yet. Labs I can set up: " + names + "."
    name = lab if lab in LABS else LAB_ALIASES.get(lab, lab)
    title = {"dvwa": "DVWA", "juice-shop": "OWASP Juice Shop", "mutillidae": "OWASP Mutillidae II",
             "webgoat": "OWASP WebGoat", "mysql": "MySQL / MariaDB (lab database)",
             "custom-project": "your own project"}.get(name, name)
    lines = ["=== Setting up " + title + " ===", ""]
    lines.append("What it is: " + entry.get("concept", ""))
    if entry.get("learn"):
        lines.append("What you can practise: " + entry["learn"])
    lines.append("")
    docker_steps = entry.get("docker") or []
    if docker_steps:
        lines.append("Fastest way — Docker (the same command on Kali, Parrot OS, Windows and Spectranox OS):")
        lines.append("New to Docker? It runs the lab inside a sealed box, so it is easy to remove and does "
                     "not change the rest of your computer. Install it first if you do not have it: Docker "
                     "Desktop on Windows, or 'sudo apt install -y docker.io' on Kali/Parrot. On Spectranox "
                     "it is already set up.")
        lines.append("")
        for i, (label, cmd, explain) in enumerate(docker_steps, 1):
            tag = "  (start here)" if i == 1 else ""
            lines.append("  " + str(i) + ") " + label + tag)
            lines.append("     $ " + cmd)
            lines.append("       -> " + explain)
            lines.append("")
    if entry.get("access"):
        lines.append("Open it: " + entry["access"])
        lines.append("")
    if entry.get("native"):
        lines.append("Other ways (without Docker):")
        lines.append("  " + entry["native"].replace("\n", "\n  "))
        lines.append("")
    lines.append("On Spectranox OS: Docker is already set up, so the Docker steps above work exactly as "
                 "written — nothing extra to install.")
    if entry.get("stop"):
        lines.append("")
        lines.append("Stop and remove it when you are done:")
        lines.append("  $ " + entry["stop"])
    if entry.get("safety"):
        lines.append("")
        lines.append("Safety: " + entry["safety"])
    see = entry.get("see_also") or []
    if see:
        lines.append("Related labs you can also set up: " + ", ".join(see))
    if os_hint:
        lines.append("")
        lines.append("(You mentioned " + os_hint + ": the Docker steps are identical there; the non-Docker "
                     "notes above cover the system-specific parts.)")
    return "\n".join(lines).rstrip()


def docker_install(lab: str) -> dict[str, Any] | None:
    """The real Docker command to set up a lab, with its container name and how to reach/stop it,
    so the installer can run it. None for a lab with no single ready command (e.g. a custom
    project, which needs the student's own folder)."""
    name = lab if lab in LABS else LAB_ALIASES.get(lab, "")
    entry = LABS.get(name)
    if not entry:
        return None
    steps = entry.get("docker") or []
    if not steps:
        return None
    cmd = steps[0][1]
    m = re.search(r"--name\s+(\S+)", cmd)
    if not m:                      # no single named-container command (custom project / compose)
        return None
    return {"lab": name, "cmd": cmd, "container": m.group(1),
            "access": entry.get("access", ""), "stop": entry.get("stop", "")}


def looks_like_install(text: str) -> tuple[str, str] | None:
    """(lab, os_hint) when TEXT asks to actually SET UP / INSTALL a known lab (an instruction, not a
    'how do I...' question), else None. The teaching question is handled by looks_like_teach instead."""
    s = (text or "").strip()
    if not s or _TEACH_VERBS.search(s):   # a 'how do I / explain' question is teaching, not doing
        return None
    if not _INSTALL_VERBS.search(s):
        return None
    lab = resolve_lab(s)
    if not lab:
        return None
    return lab, _os_hint(s)


# Plain-English concepts a student might ask about without naming a tool -> the tool to teach.
CONCEPT_TO_TOOL = {
    "port scan": "nmap", "port scanning": "nmap", "scan ports": "nmap", "open ports": "nmap",
    "scan a website": "nmap", "scan a site": "nmap", "network scan": "nmap",
    "find subdomains": "subfinder", "subdomain": "subfinder", "subdomains": "subfinder",
    "hidden directories": "gobuster", "hidden pages": "gobuster", "directory brute": "gobuster",
    "find directories": "gobuster", "content discovery": "gobuster",
    "sql injection": "sqlmap", "sqli": "sqlmap",
    "wordpress": "wpscan",
    "dns record": "dig", "dns records": "dig", "dns lookup": "dig",
    "who owns": "whois", "domain owner": "whois",
    "tech stack": "whatweb", "what is the site built with": "whatweb", "fingerprint": "whatweb",
    "web application firewall": "wafw00f", "detect waf": "wafw00f",
    "capture packets": "tcpdump", "sniff traffic": "tcpdump", "network traffic": "tcpdump",
    "crack password": "john", "crack hash": "john", "audit password": "john",
    "identify hash": "hashid", "what hash": "hashid",
    "ssl": "sslscan", "tls": "sslscan", "https security": "sslscan", "check certificate": "sslscan",
    "smb shares": "smbclient", "windows shares": "enum4linux", "file shares": "smbclient",
    "active directory": "nxc",
    "image metadata": "exiftool", "exif": "exiftool", "photo location": "exiftool",
    "known vulnerabilities": "searchsploit", "find exploit": "searchsploit",
    "subdomain takeover": "subfinder",
}

# Catalog entries that are mechanisms, not tools a student is taught about. resolve_tool skips them.
_META_HANDLERS = {"teach_tool", "setup_lab", "run_macro", "define_macro", "study_app"}

_TEACH_VERBS = re.compile(
    r"\b(explain|teach|learn|tutorial|walk\s+me\s+through|how\s+(?:do|can|would)\s+i|how\s+to|"
    r"what\s+(?:is|are|does)|ways?\s+to|show\s+me\s+how|guide\s+to|usage\s+of|examples?\s+of|"
    r"cheat\s*sheet|options?\s+(?:for|of)|flags?\s+(?:for|of)|help\s+with)\b",
    re.IGNORECASE,
)

_DOMAIN_RE = re.compile(r"\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,})\b")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"\bhttps?://[^\s'\"]+", re.IGNORECASE)
# Words that look like a domain but are a filename or a phrase, not a target.
_NOT_A_TARGET = re.compile(r"\.(?:py|sh|md|txt|json|html?|css|js|conf|cfg|log|pcap|bin)$", re.IGNORECASE)


def _load_catalog() -> dict[str, dict[str, Any]]:
    """The live Kali/Parrot tool catalog, or {} if it cannot be loaded. Lazy — never fails."""
    try:
        import spectranox_kali_tools as kt  # type: ignore
        return dict(getattr(kt, "KALI_TOOL_CATALOG", {}) or {})
    except Exception:
        pass
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox", "/workspace/llm"):
        path = os.path.join(base, "spectranox_kali_tools.py")
        if os.path.isfile(path):
            try:
                spec = importlib.util.spec_from_file_location("spectranox_kali_tools", path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)  # type: ignore[union-attr]
                return dict(getattr(mod, "KALI_TOOL_CATALOG", {}) or {})
            except Exception:
                return {}
    return {}


def extract_target(text: str) -> str:
    """The site/host the student named, or the default class target (skillsuprise.com)."""
    t = text or ""
    m = _URL_RE.search(t)
    if m:
        host = re.sub(r"^https?://", "", m.group(0), flags=re.IGNORECASE).split("/")[0]
        if host:
            return host.lower()
    for m in _DOMAIN_RE.finditer(t):
        cand = m.group(1)
        if _NOT_A_TARGET.search(cand):
            continue
        return cand.lower()
    m = _IP_RE.search(t)
    if m:
        return m.group(0)
    return DEFAULT_TARGET


def _known_tool_names(catalog: dict[str, dict[str, Any]] | None = None) -> set[str]:
    cat = catalog if catalog is not None else _load_catalog()
    return set(TEACH) | {n.lower() for n in cat}


def resolve_tool(text: str, catalog: dict[str, dict[str, Any]] | None = None) -> str | None:
    """Which tool the student is asking about: a named tool, a catalog tool, or a plain concept.

    The meta-handlers in the catalog (teach_tool, setup_lab, run_macro, define_macro) are not
    themselves tools a student is taught about, and their keywords are generic verbs ("explain",
    "teach") or lab/macro phrases handled elsewhere. Matching them here would make any teaching-verb
    sentence with no real tool named (e.g. "explain what HSTS protects against") resolve to a tool,
    which would wrongly claim it as a tool lesson, so they are left out."""
    low = (text or "").lower()
    cat = catalog if catalog is not None else _load_catalog()
    real = {n for n in cat if n.lower() not in _META_HANDLERS}

    # 1. A tool named outright (word boundary), hand-written lessons first (longest name wins).
    for name in sorted(set(TEACH) | {n.lower() for n in real}, key=len, reverse=True):
        if re.search(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", low):
            return name
    # 2. An alias of a hand-written lesson.
    for name, entry in TEACH.items():
        for alias in entry.get("aliases", []):
            if alias and alias in low:
                return name
    # 3. A plain-English concept.
    for phrase, name in sorted(CONCEPT_TO_TOOL.items(), key=lambda kv: len(kv[0]), reverse=True):
        if phrase in low:
            return name
    # 4. A catalog keyword (real tools only, not the meta-handlers).
    best: tuple[int, str | None] = (0, None)
    for name, meta in cat.items():
        if name.lower() in _META_HANDLERS:
            continue
        score = sum(1 for kw in (meta.get("keywords") or []) if kw and kw in low)
        if score > best[0]:
            best = (score, name.lower())
    return best[1]


def _explicit_topic(text: str) -> str | None:
    """A tool or lab the student named outright (by word boundary), hand-written lessons and labs
    first. Returns a tool name, or 'lab:<name>' for a lab."""
    low = (text or "").lower()
    for name in sorted(TEACH, key=len, reverse=True):
        if re.search(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", low):
            return name
    lab = resolve_lab(low)
    if lab:
        return "lab:" + lab
    for name, entry in TEACH.items():
        for alias in entry.get("aliases", []):
            if alias and alias in low:
                return name
    return None


def looks_like_teach(text: str, catalog: dict[str, dict[str, Any]] | None = None) -> tuple[str, str] | None:
    """(topic, target) when TEXT is a request to be taught about a security tool or a practice lab,
    else None.

    Used by the terminal's fast path: it only claims a prompt that both reads like a teaching
    question AND resolves to a real tool or lab, so it never steals an ordinary instruction
    ("set dark mode", "scan skillsuprise.com and run it")."""
    s = (text or "").strip()
    if not s or not _TEACH_VERBS.search(s):
        return None
    cat = catalog if catalog is not None else _load_catalog()
    topic = _explicit_topic(s)
    if topic:
        return topic, ("" if topic.startswith("lab:") else extract_target(s))
    tool = resolve_tool(s, cat)
    if not tool:
        return None
    return tool, extract_target(s)


def _generic_entry(tool: str, catalog: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """A correct short card for a catalog tool with no hand-written lesson — built only from the
    catalog's own facts, with NO invented options. Points the student at the tool's own help."""
    meta = None
    for name, m in catalog.items():
        if name.lower() == tool.lower():
            meta, tool = m, name
            break
    if meta is None:
        return None
    default_cmd = str(meta.get("default_cmd") or tool).strip()
    examples: list[tuple[str, str, str]] = []
    if default_cmd and meta.get("mode") != "python":
        examples.append((
            "A typical starting command",
            default_cmd + (" {target}" if _needs_target(default_cmd, tool) else ""),
            "A common way to start " + tool + ". Run it with no extra options first to see what it does, "
            "then add options from its help.",
        ))
    return {
        "category": str(meta.get("category") or "tool"),
        "aliases": list(meta.get("keywords") or []),
        "concept": str(meta.get("summary") or ("The " + tool + " security tool.")),
        "when": "",
        "options": [],
        "examples": examples,
        "safety": "Run it only on systems you own or have written permission to test.",
        "see_also": [],
        "generic": True,
        "help_hint": "To see every option this version supports, run:  " + tool + " --help    (or:  man "
                     + tool + ")",
    }


def _needs_target(default_cmd: str, tool: str) -> bool:
    """Does this catalog command end wanting a target appended? Only when its default_cmd stops at
    an option that takes one (`-u`, `--url`, `-h`, `-d`, `--host`, `--domain`, `--target`). A bare
    tool name is NOT assumed to take a web target — many tools (yara, binwalk, strings, john) work
    on files or hashes, so a web address would be wrong and misleading."""
    c = default_cmd.strip().lower()
    return bool(re.search(r"(?:^|\s)(?:-u|--url|-h|-d|--host|--domain|--target)$", c))


def entry_for(tool: str, catalog: dict[str, dict[str, Any]] | None = None) -> dict[str, Any] | None:
    cat = catalog if catalog is not None else _load_catalog()
    if tool in TEACH:
        return TEACH[tool]
    for name, entry in TEACH.items():
        if name.lower() == tool.lower():
            return entry
    return _generic_entry(tool, cat)


def _fill(text: str, target: str) -> str:
    return (text or "").replace("{target}", target)


def _glossary_for(body: str, limit: int = 10) -> list[str]:
    """Plain-English definitions for the jargon that actually appears in BODY, so a beginner never
    meets an unexplained word. At most `limit`, in the order they are listed."""
    low = (body or "").lower()
    out: list[str] = []
    for patterns, word, meaning in GLOSSARY:
        for p in patterns:
            if " " in p or "." in p or "-" in p:
                hit = p in low
            else:
                hit = re.search(r"(?<![a-z0-9])" + re.escape(p) + r"(?![a-z0-9])", low) is not None
            if hit:
                out.append(word + " = " + meaning)
                break
        if len(out) >= limit:
            break
    return out


def render(tool: str, target: str | None = None, catalog: dict[str, dict[str, Any]] | None = None) -> str:
    """The full teaching card for TOOL, with example commands filled in for TARGET, as plain text
    the terminal prints so a student can read, copy, or run each command."""
    cat = catalog if catalog is not None else _load_catalog()
    target = (target or DEFAULT_TARGET).strip() or DEFAULT_TARGET
    entry = entry_for(tool, cat)
    if entry is None:
        names = sorted(set(TEACH) | {n.lower() for n in cat})
        sample = ", ".join(sorted(TEACH)[:14])
        return ("I do not have a lesson for that yet. Ask me to explain a specific tool, for example:\n  "
                + sample + "\n(" + str(len(names)) + " tools can be explained.)")
    name = tool if tool in TEACH else next((n for n in TEACH if n.lower() == tool.lower()), tool)
    lines: list[str] = []
    lines.append("=== " + name + " — how to use it ===")
    lines.append("")
    lines.append("What it is: " + _fill(entry.get("concept", ""), target))
    if entry.get("when"):
        lines.append("When to use it: " + _fill(entry["when"], target))
    lines.append("")
    lines.append("New to this? Read 'What it is' above, then try the first command below — every "
                 "command is followed by a plain line saying exactly what it does.")
    lines.append("")
    opts = entry.get("options") or []
    if opts:
        lines.append("The options you will use:")
        width = max((len(o[0]) for o in opts), default=0)
        for flag, meaning in opts:
            lines.append("  " + flag.ljust(width) + "   " + _fill(meaning, target))
        lines.append("")
    examples = entry.get("examples") or []
    if examples:
        lines.append("Commands to try on " + target + " — read one, copy it, or run it right here:")
        lines.append("")
        for i, (label, cmd, explain) in enumerate(examples, 1):
            tag = "  (start here)" if i == 1 else ""
            lines.append("  " + str(i) + ") " + label + tag)
            lines.append("     $ " + _fill(cmd, target))
            lines.append("       -> " + _fill(explain, target))
            lines.append("")
    if entry.get("help_hint"):
        lines.append(entry["help_hint"])
        lines.append("")
    body_so_far = "\n".join(lines)
    glossary = _glossary_for(body_so_far)
    if glossary:
        lines.append("Words that may be new:")
        for g in glossary:
            lines.append("  - " + g)
        lines.append("")
    if entry.get("safety"):
        safety = _fill(entry["safety"], target)
        if target == DEFAULT_TARGET:
            safety += (" (" + DEFAULT_TARGET + " is Skills Uprise's own site, used here for class "
                       "practice.)")
        lines.append("Safety: " + safety)
    see = entry.get("see_also") or []
    if see:
        lines.append("Related tools you can also ask about: " + ", ".join(see))
    return "\n".join(lines).rstrip()


def list_tools(catalog: dict[str, dict[str, Any]] | None = None) -> list[str]:
    cat = catalog if catalog is not None else _load_catalog()
    return sorted(set(TEACH) | {n.lower() for n in cat})


def teach(query: str) -> str:
    """Answer a free-text teaching request: find the tool and the target, then render the lesson."""
    cat = _load_catalog()
    q = (query or "").strip()
    if not q or re.fullmatch(r"(?:list|tools|\?|help)", q.lower()):
        names = list_tools(cat)
        return ("Ask me to explain any security tool and I will show what it is, its options, and example "
                "commands you can run. Tools I can teach include:\n  " + ", ".join(sorted(TEACH))
                + "\n…and " + str(len(names)) + " in total. I can also set up practice labs: "
                + ", ".join(sorted(LABS)) + ".\nFor example: \"explain nmap\", \"how do I do an nmap scan "
                "to skillsuprise.com\", or \"how do I install DVWA in Docker\".")
    topic = _explicit_topic(q)
    if topic and topic.startswith("lab:"):
        return render_lab(topic[4:], _os_hint(q))
    if topic:
        return render(topic, extract_target(q), cat)
    lab = resolve_lab(q)
    if lab:
        return render_lab(lab, _os_hint(q))
    tool = resolve_tool(q, cat)
    if not tool:
        return teach("list")
    return render(tool, extract_target(q), cat)


# The AI terminal / chat reach this the same way they reach the defensive lookup.
def answer(query: str) -> str:
    return teach(query)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(teach("list"))
        return 0
    print(teach(" ".join(argv)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
