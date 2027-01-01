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
    (("jwt", "json web token"), "JWT (JSON web token)",
     "a signed login token a website gives your browser to prove who you are — a long string in three "
     "parts separated by dots"),
    (("dork", "dorks", "dorking"), "dork",
     "a cleverly-worded search-engine query that digs out pages or files a site did not mean to expose"),
    (("reverse engineering", "reverse-engineering", "disassemble"), "reverse engineering",
     "taking apart a finished program to work out how it works inside, without its original source code"),
    (("zone transfer",), "zone transfer",
     "a DNS feature that, if left open by mistake, hands over a domain's whole list of records at once"),
    (("secret", "secrets"), "secret",
     "a password, API key or token that should stay private — sometimes left in code by mistake"),
    (("api",), "API",
     "the behind-the-scenes way one program talks to another, such as a phone app talking to its server"),
    (("ssti", "server-side template injection", "server side template injection", "template injection"),
     "SSTI (server-side template injection)",
     "a flaw where text you enter is run as part of the template a site uses to build a page — at worst it "
     "runs commands on the server"),
    (("ssrf", "server-side request forgery", "server side request forgery"), "SSRF (server-side request forgery)",
     "a flaw where you can make the server fetch a web address you choose, reaching systems you could not "
     "reach yourself"),
    (("out-of-band", "out of band", "oob", "call-back", "call back"), "out-of-band / call-back",
     "catching a flaw by making the target quietly contact an address you control, instead of showing a "
     "visible result"),
    (("cors", "cross-origin", "cross origin"), "CORS (cross-origin)",
     "the rules that say which other websites may read a site's data; a loose rule can leak private data"),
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
        "aliases": ["httpx-toolkit", "probe http", "check live websites", "http probe"],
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
    "metasploit": {
        "category": "exploitation",
        "aliases": ["metasploit", "msfconsole", "msf", "metasploit framework", "exploit framework"],
        "concept": "Metasploit is a large toolbox of ready-made exploits and helper modules. You search for a "
                   "module that matches a weakness you found, set a few values (the target, your listener), "
                   "and run it. msfconsole is the command-line way in.",
        "when": "Use it after scanning, once you know a service and version that has a known weakness, to "
                "confirm and demonstrate the flaw on a system you are allowed to test.",
        "options": [
            ("search <term>", "find modules by name, service or CVE, e.g. search vsftpd"),
            ("use <module>", "select a module to work with"),
            ("show options", "list the values the chosen module needs"),
            ("set RHOSTS <target>", "set the target address"),
            ("set LHOST <your-ip>", "set your own address for the connection to come back to"),
            ("run  (or exploit)", "launch the selected module"),
            ("sessions -l", "list the access you have opened"),
        ],
        "examples": [
            ("Start Metasploit",
             "msfconsole",
             "Opens the Metasploit prompt (msf6 >). The first start builds its database and can take a "
             "minute — this is normal."),
            ("Find modules for a service you saw in Nmap",
             "msfconsole -q -x 'search type:exploit name:vsftpd'",
             "Starts quietly and searches for exploit modules matching vsftpd, then leaves you at the "
             "prompt. Swap vsftpd for whatever Nmap reported."),
            ("Check a target with a safe auxiliary module",
             "msfconsole -q -x 'use auxiliary/scanner/http/http_version; set RHOSTS {target}; run; exit'",
             "Runs one harmless scanner module against {target} to read its web-server banner, then exits — "
             "a gentle first taste before any real exploit."),
        ],
        "safety": "Metasploit can take control of a machine. Point it only at targets you own or have written "
                  "permission to test. Prefer auxiliary (scanner) modules while learning.",
        "see_also": ["nmap", "searchsploit", "nc"],
    },
    "burpsuite": {
        "category": "web_proxy",
        "aliases": ["burp", "burp suite", "burpsuite", "intercept proxy", "web proxy"],
        "concept": "Burp Suite sits between your browser and a website and lets you see and change every "
                   "request before it is sent. It is the main tool for hands-on web testing: repeat a "
                   "request, tweak one field, and watch how the site responds.",
        "when": "Use it whenever you are testing a web app by hand — to study requests, resend them with "
                "changes (Repeater), or try many values in one field (Intruder).",
        "options": [
            ("Proxy tab", "turn 'Intercept' on to pause each request so you can read or edit it"),
            ("Repeater", "send one request over and over with small changes (Ctrl-R sends a request there)"),
            ("Intruder", "automatically try a list of values in a chosen spot (limited in the free edition)"),
            ("Target -> Site map", "the tree of everything your browsing has touched on the site"),
        ],
        "examples": [
            ("Start Burp Suite",
             "burpsuite &",
             "Opens Burp in the background. Choose a temporary project and the default settings to begin."),
            ("Point your browser at it",
             "echo 'Set the browser proxy to 127.0.0.1:8080, then browse http://{target}'",
             "Burp listens on 127.0.0.1:8080 by default. With the browser using that proxy, every request "
             "to {target} appears in Burp's Proxy tab for you to read and replay."),
        ],
        "safety": "Burp only shows and edits traffic you generate. Test only sites you are allowed to. To see "
                  "https sites without warnings, install Burp's CA certificate in your test browser only.",
        "see_also": ["zaproxy", "mitmproxy", "ffuf"],
    },
    "zaproxy": {
        "category": "web_proxy",
        "aliases": ["zap", "owasp zap", "zaproxy", "zed attack proxy"],
        "concept": "OWASP ZAP is a free intercepting proxy and web scanner, much like Burp. It can sit "
                   "between your browser and a site, spider the pages, and run an automated scan for common "
                   "web weaknesses.",
        "when": "Use it as a free alternative to Burp, or for its one-click automated scan of a test site.",
        "options": [
            ("Automated Scan", "point ZAP at a URL and let it crawl and test automatically"),
            ("Manual Explore", "browse the site through ZAP so it records every request"),
            ("-daemon", "run with no window (for scripting), e.g. on a server"),
            ("-quickurl / -quickout", "from the command line, scan one URL and save a report"),
        ],
        "examples": [
            ("Start ZAP (window)",
             "zaproxy &",
             "Opens the ZAP window. Choose 'Automated Scan', paste your test URL, and press Attack."),
            ("Quick command-line scan to a report",
             "zaproxy -cmd -quickurl http://{target} -quickout ~/zap-{target}.html",
             "Crawls and scans {target} without opening a window and writes an HTML report to your home "
             "folder. Run this only against a site you own or may test."),
        ],
        "safety": "The active scan sends real test requests and can change data. Use it only on your own or "
                  "authorized test sites; use passive/manual mode elsewhere.",
        "see_also": ["burpsuite", "nikto", "nuclei"],
    },
    "commix": {
        "category": "web_exploitation",
        "aliases": ["commix", "command injection tool", "command injection exploit"],
        "concept": "Commix automatically finds and exploits command-injection flaws — where a web form "
                   "passes your input to the operating system. If it succeeds it can give you a shell on the "
                   "web server.",
        "when": "Use it when you suspect a page runs system commands from user input (for example a 'ping' or "
                "'lookup' box), to confirm the flaw and show its impact.",
        "options": [
            ("-u", "the target URL, including the parameter to test, in quotes"),
            ("--data", "the body to send for a POST form, e.g. --data=\"ip=127.0.0.1\""),
            ("--cookie", "send a session cookie so you test as a logged-in user"),
            ("--os-shell", "drop into an interactive shell on the target if injection works"),
            ("--batch", "accept the default answers instead of asking you each time"),
        ],
        "examples": [
            ("Test a parameter for command injection",
             "commix -u \"http://{target}/vulnerabilities/exec/?ip=127.0.0.1\" --batch",
             "Tries a range of command-injection techniques on the 'ip' parameter and reports whether the "
             "page runs your commands. The path shown is DVWA's command-injection page — point it at your "
             "own lab."),
        ],
        "safety": "This actively exploits a flaw and can run commands on the target. Use only on your own lab "
                  "(such as DVWA) or a site you have written permission to test.",
        "see_also": ["sqlmap", "dvwa", "nc"],
    },
    "dalfox": {
        "category": "web_exploitation",
        "aliases": ["dalfox", "xss scanner", "xss finder"],
        "concept": "Dalfox is a fast scanner for cross-site scripting (XSS) — flaws where a site reflects "
                   "your input back as code a browser will run. It tests parameters and reports which ones "
                   "are injectable.",
        "when": "Use it to check a URL or a list of URLs for XSS, especially after a crawler (katana, gau) "
                "has collected links with parameters.",
        "options": [
            ("url <target>", "scan a single URL (this word comes before the URL)"),
            ("file <list>", "scan every URL in a text file"),
            ("pipe", "read URLs from another command through a pipe"),
            ("-b", "a callback address to confirm blind XSS that fires later"),
            ("-o", "save the findings to a file"),
        ],
        "examples": [
            ("Scan one URL with a parameter",
             "dalfox url \"http://{target}/search?q=test\"",
             "Tests the 'q' parameter (and any others) for XSS and prints any injectable spots with a proof "
             "payload."),
            ("Scan a list of URLs a crawler found",
             "dalfox file urls.txt -o xss-results.txt",
             "Reads each URL from urls.txt, tests them, and saves findings to xss-results.txt."),
        ],
        "safety": "Dalfox sends test payloads to the target. Scan only sites you own or are authorized to "
                  "test.",
        "see_also": ["xsstrike", "katana", "gau"],
    },
    "xsstrike": {
        "category": "web_exploitation",
        "aliases": ["xsstrike", "xss strike"],
        "concept": "XSStrike is an XSS detection tool that studies how a site handles your input and builds "
                   "payloads to match, rather than just trying a fixed list. It is good for understanding why "
                   "a particular spot is or is not injectable.",
        "when": "Use it to test a single parameter closely, or to crawl a site and test what it finds.",
        "options": [
            ("-u", "the target URL, with the parameter to test"),
            ("--crawl", "crawl the site and test the links it discovers"),
            ("--data", "test a POST form by giving its body"),
            ("-f", "use a specific payload file"),
        ],
        "examples": [
            ("Test one parameter",
             "xsstrike -u \"http://{target}/search?q=test\"",
             "Analyses the 'q' parameter and reports whether it is injectable, with a working payload if so."),
            ("Crawl then test",
             "xsstrike -u \"http://{target}\" --crawl",
             "Crawls {target}, then tests the parameters it finds for XSS."),
        ],
        "safety": "Sends test payloads — authorized targets only.",
        "see_also": ["dalfox", "katana"],
    },
    "katana": {
        "category": "web_crawl",
        "aliases": ["katana", "web crawler", "crawl site", "spider site"],
        "concept": "Katana is a fast web crawler from ProjectDiscovery. It walks a site and lists every URL "
                   "and parameter it can reach — the raw material for testing (feed the list to dalfox, ffuf, "
                   "nuclei, and so on).",
        "when": "Use it early on a web target to map pages and find parameters worth testing.",
        "options": [
            ("-u", "the site to crawl"),
            ("-d", "how deep to follow links, e.g. -d 3"),
            ("-jc", "also parse JavaScript files for more endpoints"),
            ("-kf", "crawl known files like robots.txt and sitemap.xml"),
            ("-o", "save the found URLs to a file"),
        ],
        "examples": [
            ("Crawl a site",
             "katana -u http://{target}",
             "Walks {target} and prints every URL it finds."),
            ("Deeper crawl, read JavaScript, save the list",
             "katana -u http://{target} -d 3 -jc -o urls.txt",
             "Follows links three levels deep, also reads JavaScript for hidden endpoints, and saves "
             "everything to urls.txt for the next tool."),
        ],
        "safety": "Crawling sends many requests. Crawl only sites you own or are authorized to test.",
        "see_also": ["gau", "waybackurls", "hakrawler", "dalfox"],
    },
    "gau": {
        "category": "web_crawl",
        "aliases": ["gau", "getallurls", "get all urls"],
        "concept": "gau ('get all URLs') fetches URLs a domain has had in the past from public archives (the "
                   "Wayback Machine and others) — without touching the target at all. Old URLs often reveal "
                   "forgotten pages and parameters.",
        "when": "Use it at the start of web recon to gather known URLs quietly, before crawling the live "
                "site.",
        "options": [
            ("--subs", "include subdomains of the domain"),
            ("--threads", "how many workers to use, e.g. --threads 5"),
            ("--o", "save the URLs to a file"),
        ],
        "examples": [
            ("Collect known URLs for a domain",
             "gau {target}",
             "Prints URLs seen for {target} in public archives — no request is sent to the target itself."),
            ("Include subdomains and save",
             "gau --subs {target} --o urls.txt",
             "Gathers archived URLs for {target} and its subdomains and saves them to urls.txt."),
        ],
        "safety": "gau reads public archives, so it is quiet and low-risk. Still only act on the results "
                  "against authorized targets.",
        "see_also": ["waybackurls", "katana", "subfinder"],
    },
    "waybackurls": {
        "category": "web_crawl",
        "aliases": ["waybackurls", "wayback urls", "wayback machine urls"],
        "concept": "waybackurls pulls every URL the Wayback Machine has recorded for a domain. Like gau, it "
                   "finds old and hidden paths without sending anything to the target.",
        "when": "Use it alongside gau to build a wide list of historical URLs for a domain.",
        "options": [
            ("(domain)", "give the domain as the only argument"),
            ("--dates", "show the date each URL was archived"),
        ],
        "examples": [
            ("Get archived URLs",
             "waybackurls {target} > wayback.txt",
             "Saves every URL the Wayback Machine knows for {target} into wayback.txt — quiet recon that "
             "never touches the live site."),
        ],
        "safety": "Reads public archives only; quiet and low-risk.",
        "see_also": ["gau", "katana"],
    },
    "hakrawler": {
        "category": "web_crawl",
        "aliases": ["hakrawler", "hak crawler"],
        "concept": "hakrawler is a very fast, simple crawler: you pipe it a URL and it prints the links, "
                   "forms and assets it finds on the live site. Handy for a quick map before deeper tools.",
        "when": "Use it for a quick look at what a page links to, or to feed URLs into other tools.",
        "options": [
            ("-d", "crawl depth, e.g. -d 2"),
            ("-subs", "include subdomains in the results"),
            ("-u", "show only unique URLs"),
        ],
        "examples": [
            ("Quick crawl of a site",
             "echo http://{target} | hakrawler",
             "Crawls {target} from the URL you pipe in and prints the links and assets it finds."),
        ],
        "safety": "Sends requests to the target — authorized sites only.",
        "see_also": ["katana", "gau"],
    },
    "dirsearch": {
        "category": "web_content",
        "aliases": ["dirsearch", "directory search", "dir search", "find hidden pages"],
        "concept": "dirsearch looks for hidden pages and folders on a website by requesting many likely names "
                   "from a wordlist and keeping the ones that exist. It is a popular, batteries-included "
                   "alternative to gobuster/feroxbuster.",
        "when": "Use it to uncover admin panels, backups, and pages not linked anywhere, once you know a site "
                "is in scope.",
        "options": [
            ("-u", "the target URL"),
            ("-e", "file extensions to try, e.g. -e php,html,txt"),
            ("-w", "use your own wordlist (it ships with a good default)"),
            ("-x", "hide these response codes, e.g. -x 403,404"),
            ("-r", "also search inside folders it finds (recursive)"),
            ("-o", "save the results to a file"),
        ],
        "examples": [
            ("Search a site for hidden pages",
             "dirsearch -u http://{target} -e php,html,txt",
             "Requests many common names ending in .php, .html and .txt on {target} and lists the ones that "
             "exist, with their response codes."),
            ("Quieter run, hide 403s, save results",
             "dirsearch -u http://{target} -x 403,404 -o found.txt",
             "Hides forbidden/not-found noise and saves the real hits to found.txt."),
        ],
        "safety": "This sends many requests and can look like an attack. Use it only on sites you own or are "
                  "authorized to test.",
        "see_also": ["gobuster", "feroxbuster", "ffuf"],
    },
    "steghide": {
        "category": "forensics_stego",
        "aliases": ["steghide", "steganography", "hide data in image", "extract hidden data"],
        "concept": "Steghide hides a file inside a picture or audio file (and pulls it back out), optionally "
                   "locked with a passphrase. Common in CTF challenges where a flag is tucked inside an "
                   "image.",
        "when": "Use it to check whether a JPEG/BMP/WAV image carries hidden data, or to learn how "
                "steganography works.",
        "options": [
            ("embed", "hide a file inside a carrier (with -cf and -ef)"),
            ("extract", "pull a hidden file out of a carrier (with -sf)"),
            ("-cf", "the cover file (the image/audio to hide data in)"),
            ("-ef", "the secret file to embed"),
            ("-sf", "the file to extract hidden data from"),
            ("-p", "the passphrase (leave empty with -p '' if there is none)"),
        ],
        "examples": [
            ("Hide a secret inside a picture",
             "steghide embed -cf photo.jpg -ef secret.txt",
             "Embeds secret.txt inside photo.jpg and asks for a passphrase. The picture still looks normal."),
            ("Extract hidden data from a picture",
             "steghide extract -sf photo.jpg",
             "Pulls any hidden file back out of photo.jpg, asking for the passphrase you set. Try -p '' if "
             "you think there was none."),
        ],
        "safety": "Works on your own files; safe. Useful for CTF practice and understanding stego.",
        "see_also": ["binwalk", "exiftool", "strings"],
    },
    "cewl": {
        "category": "password_wordlists",
        "aliases": ["cewl", "custom wordlist", "wordlist from website", "spider wordlist"],
        "concept": "CeWL crawls a website and builds a wordlist from the words it finds there. People often "
                   "base passwords on their company, product and project words, so a site-specific list can "
                   "crack passwords a generic list misses.",
        "when": "Use it before a password-guessing attack to make a target-tailored wordlist.",
        "options": [
            ("-d", "crawl depth, e.g. -d 2"),
            ("-m", "shortest word to keep, e.g. -m 5"),
            ("-w", "save the wordlist to a file"),
            ("--with-numbers", "also keep words that contain numbers"),
        ],
        "examples": [
            ("Build a wordlist from a site",
             "cewl http://{target} -d 2 -m 5 -w site-words.txt",
             "Crawls {target} two levels deep, keeps words of 5+ letters, and saves them to site-words.txt "
             "for use with hydra, john or hashcat."),
        ],
        "safety": "Crawling sends requests to the site. Build lists only from sites you are authorized to "
                  "test, and guess passwords only against authorized targets.",
        "see_also": ["crunch", "hydra", "john"],
    },
    "crunch": {
        "category": "password_wordlists",
        "aliases": ["crunch", "generate wordlist", "make wordlist", "password list generator"],
        "concept": "Crunch generates wordlists by rule — every combination of a length and character set, or "
                   "from a pattern you give. Use it when you know the shape of a password (say, 4 digits) but "
                   "not the value.",
        "when": "Use it to build a targeted list (a PIN range, a known prefix) rather than trying truly "
                "everything, which is usually far too large.",
        "options": [
            ("<min> <max>", "the shortest and longest length to generate (the first two numbers)"),
            ("-o", "save to a file instead of the screen"),
            ("-t", "a pattern, e.g. -t pass@@@@ where @ is a lowercase letter"),
            ("-d", "limit repeated characters to keep the list sensible"),
        ],
        "examples": [
            ("Generate all 4-digit PINs",
             "crunch 4 4 0123456789 -o pins.txt",
             "Writes every 4-digit number (0000–9999) to pins.txt — a small, useful list for a known "
             "PIN-style secret."),
            ("Generate from a known pattern",
             "crunch 8 8 -t pass@@@@ -o guesses.txt",
             "Builds every 8-character word starting with 'pass' followed by four lowercase letters."),
        ],
        "safety": "Making a list is harmless. Huge length/charset combinations create enormous files — keep "
                  "lengths small. Use the list only against authorized targets.",
        "see_also": ["cewl", "hashcat", "hydra"],
    },
    "wifite": {
        "category": "wireless",
        "aliases": ["wifite", "wifi attack", "wireless attack", "crack wifi"],
        "concept": "Wifite automates attacking nearby Wi-Fi networks: it puts your adapter into monitor mode, "
                   "lists networks, and runs the right capture/attack for each. It wraps the aircrack-ng "
                   "tools behind one menu.",
        "when": "Use it to practise Wi-Fi security on your OWN network, with a wireless adapter that supports "
                "monitor mode (most built-in laptop cards do not).",
        "options": [
            ("(no options)", "run it and pick targets from the list it shows"),
            ("--wpa", "focus on WPA/WPA2 networks"),
            ("--dict", "a wordlist to use when cracking a captured handshake"),
            ("--kill", "stop services that interfere with monitor mode"),
        ],
        "examples": [
            ("Start Wifite",
             "sudo wifite",
             "Puts your wireless adapter into monitor mode and lists nearby networks; press Ctrl-C when the "
             "network you own appears, then choose it. Needs a monitor-mode-capable adapter."),
        ],
        "safety": "Attacking Wi-Fi you do not own is illegal in most places. Use Wifite only on your own "
                  "network, or one you have written permission to test. It needs a compatible adapter and "
                  "usually a virtual machine with USB Wi-Fi passthrough.",
        "see_also": ["aircrack-ng", "airmon-ng", "airodump-ng"],
    },
    "aircrack-ng": {
        "category": "wireless",
        "aliases": ["aircrack", "aircrack-ng", "wifi password crack", "wpa handshake"],
        "concept": "Aircrack-ng is the classic Wi-Fi security suite. The flow is: put the adapter in monitor "
                   "mode (airmon-ng), capture traffic and a WPA handshake (airodump-ng), then crack the "
                   "handshake against a wordlist (aircrack-ng).",
        "when": "Use it to learn how WPA/WPA2 security works and is tested, on your own network.",
        "options": [
            ("airmon-ng start wlan0", "put interface wlan0 into monitor mode (becomes wlan0mon)"),
            ("airodump-ng wlan0mon", "list networks and clients; note the target's channel and BSSID"),
            ("-w", "when cracking: the wordlist to try"),
            ("-b", "when cracking: the target network's BSSID (its MAC address)"),
        ],
        "examples": [
            ("Step 1 — monitor mode",
             "sudo airmon-ng start wlan0",
             "Turns your wireless card into a listening device called wlan0mon."),
            ("Step 2 — capture a handshake",
             "sudo airodump-ng --bssid AA:BB:CC:DD:EE:FF -c 6 -w capture wlan0mon",
             "Listens to your network (its BSSID on channel 6) and saves traffic to capture-01.cap, waiting "
             "for a device to connect (the handshake)."),
            ("Step 3 — crack the handshake",
             "aircrack-ng -w /usr/share/wordlists/rockyou.txt -b AA:BB:CC:DD:EE:FF capture-01.cap",
             "Tries each password in the wordlist against the captured handshake and shows the key if it is "
             "in the list."),
        ],
        "safety": "Only ever against your own Wi-Fi or a network you have written permission to test. Needs a "
                  "monitor-mode-capable adapter.",
        "see_also": ["wifite", "crunch", "hashcat"],
    },
    "crtsh": {
        "category": "subdomain_enum",
        "aliases": ["crtsh", "crt.sh", "certificate subdomains", "find subdomains free",
                    "certificate transparency"],
        "concept": "crtsh is a Spectranox command that finds a domain's host names (subdomains) by reading "
                   "public certificate records at crt.sh. Every https certificate a site gets is logged in "
                   "the open, so this lists names quietly without ever touching the target.",
        "when": "Use it at the very start of recon to gather subdomains for free — no scanning, no requests "
                "to the target, just public records.",
        "options": [
            ("(domain)", "the domain to look up, e.g. crtsh skillsuprise.com"),
            ("-o FILE", "also save the names to a file"),
            ("--json", "print the names as a JSON list (for other tools)"),
            ("--expired", "also include names from expired certificates (more, but noisier)"),
            ("--timeout N", "seconds to wait for an answer (default 30)"),
        ],
        "examples": [
            ("Find a domain's subdomains from certificate records",
             "crtsh {target}",
             "Lists the host names seen in public certificates for {target} — a quiet first list of where "
             "to look, gathered without touching the site."),
            ("Save them and feed the next tool",
             "crtsh {target} -o subs.txt",
             "Saves the names to subs.txt; pass that to httpx-toolkit or dnsx to see which are live."),
        ],
        "safety": "Reads public records only, so it is quiet and safe. Act on the results only against "
                  "targets you are authorized to test.",
        "see_also": ["subfinder", "amass", "assetfinder", "dnsx"],
    },
    "dorks": {
        "category": "osint",
        "aliases": ["dorks", "google dorks", "google dorking", "search dorks", "dorking"],
        "concept": "dorks is a Spectranox command that prints ready-made search-engine queries ('Google "
                   "dorks') that reveal what a domain has exposed by mistake — login pages, left-over "
                   "documents, backups, config files. You run the searches; nothing touches the target.",
        "when": "Use it early to see what is already public about a target through ordinary search engines, "
                "before any active testing.",
        "options": [
            ("(domain)", "the domain, e.g. dorks skillsuprise.com"),
            ("--category NAME", "only one group of queries (see --list-categories)"),
            ("--list-categories", "show the group names and stop"),
            ("--github", "only the GitHub code-search queries (leaked code and secrets)"),
            ("--urls", "print full clickable search addresses, not just the query text"),
            ("--open N", "open the first N queries in the browser (10 at most)"),
            ("-o FILE", "also save what is printed to a file"),
        ],
        "examples": [
            ("See what a domain exposes to search engines",
             "dorks {target}",
             "Prints grouped search queries for {target} — logins, exposed files, backups and more — ready "
             "to paste into a search engine."),
            ("Only the exposed-documents group, as clickable links",
             "dorks {target} --category files --urls",
             "Shows just the 'documents left in public' queries as full addresses you can click."),
        ],
        "safety": "Only prints and opens searches — it never touches the target. Use the findings "
                  "responsibly and only against authorized targets.",
        "see_also": ["theharvester", "crtsh", "whatweb"],
    },
    "wappalyzer": {
        "category": "web_recon",
        "aliases": ["wappalyzer", "what is this site built with", "site technology", "tech stack",
                    "technology fingerprint"],
        "concept": "wappalyzer is a Spectranox command that tells you what a website is built with: its web "
                   "server, framework, CMS, JavaScript libraries and CDN. Knowing the stack points you at "
                   "the weaknesses worth checking.",
        "when": "Use it right after finding a live site, to learn the technology before choosing deeper "
                "tests (for example, WordPress -> try wpscan).",
        "options": [
            ("(url)", "one or more website addresses, e.g. wappalyzer https://skillsuprise.com"),
            ("-l FILE", "read many addresses from a file, one per line"),
            ("--json", "print the full result as JSON lines"),
            ("--timeout N", "seconds to wait for each site (default 15)"),
        ],
        "examples": [
            ("See a site's technology",
             "wappalyzer https://{target}",
             "Fetches {target} and lists the technologies it detects — server, framework, CMS, libraries."),
            ("Check many sites from a list",
             "crtsh {target} | wappalyzer",
             "Finds subdomains with crtsh and pipes them straight into wappalyzer to fingerprint each one."),
        ],
        "safety": "Sends a normal request to each site to read its pages. Fingerprint only sites you own or "
                  "are authorized to test.",
        "see_also": ["whatweb", "wpscan", "httpx"],
    },
    "naabu": {
        "category": "network_discovery",
        "aliases": ["naabu", "fast port scan", "quick port scan"],
        "concept": "Naabu is a very fast port scanner from ProjectDiscovery. It quickly finds which ports are "
                   "open, then you hand those to Nmap for the detailed version work. Think 'find open ports "
                   "fast, then look closely with Nmap'.",
        "when": "Use it to sweep ports quickly across one or many hosts before the slower, deeper Nmap pass.",
        "options": [
            ("-host", "the target to scan"),
            ("-p -", "scan all 65535 ports (default is the top 100)"),
            ("-top-ports", "scan the N most common ports, e.g. -top-ports 1000"),
            ("-silent", "print only the results, no banner"),
            ("-o", "save the open ports to a file"),
        ],
        "examples": [
            ("Fast scan of the common ports",
             "naabu -silent -host {target}",
             "Quickly lists the open ports among the top 100 on {target}."),
            ("All ports, then pass them to Nmap",
             "naabu -host {target} -p - -silent | tee ports.txt",
             "Scans every port and saves the open ones; feed ports.txt to 'nmap -sV' for version detail."),
        ],
        "safety": "Port scanning can look hostile. Scan only hosts you own or are authorized to test.",
        "see_also": ["nmap", "masscan", "dnsx"],
    },
    "dnsx": {
        "category": "dns",
        "aliases": ["dnsx", "resolve subdomains", "dns toolkit", "check live subdomains"],
        "concept": "dnsx is a fast DNS tool from ProjectDiscovery. Its main job for a student: take a big "
                   "list of possible subdomains and quickly keep only the ones that really exist and "
                   "resolve to an address.",
        "when": "Use it after a subdomain finder (crtsh, subfinder, assetfinder) to trim a long list down to "
                "the names that are actually live.",
        "options": [
            ("-l", "the file of names to check"),
            ("-resp", "also show the IP address each name resolves to"),
            ("-a", "look up A records (addresses) specifically"),
            ("-silent", "print only the results"),
        ],
        "examples": [
            ("Keep only the subdomains that resolve",
             "dnsx -silent -l subs.txt -resp",
             "Reads names from subs.txt and prints just the ones that exist, each with its IP address."),
            ("Chain it straight after crtsh",
             "crtsh {target} | dnsx -silent -resp",
             "Finds subdomains of {target} and immediately keeps the live ones with their addresses."),
        ],
        "safety": "DNS lookups are light and normal, but only act on the results against authorized targets.",
        "see_also": ["crtsh", "subfinder", "assetfinder", "naabu"],
    },
    "assetfinder": {
        "category": "subdomain_enum",
        "aliases": ["assetfinder", "find subdomains", "asset finder"],
        "concept": "assetfinder quickly gathers subdomains of a domain from many public sources. It is a "
                   "simple, fast way to widen your list of a target's host names.",
        "when": "Use it alongside crtsh and subfinder to collect as many subdomains as possible before "
                "checking which are live.",
        "options": [
            ("--subs-only", "print only subdomains (the usual choice)"),
            ("(domain)", "the domain to search"),
        ],
        "examples": [
            ("Collect subdomains",
             "assetfinder --subs-only {target}",
             "Prints subdomains of {target} found across public sources; combine with crtsh/subfinder and "
             "pipe into dnsx to find the live ones."),
        ],
        "safety": "Uses public sources; quiet. Authorized targets only for anything you do next.",
        "see_also": ["subfinder", "crtsh", "findomain", "dnsx"],
    },
    "findomain": {
        "category": "subdomain_enum",
        "aliases": ["findomain", "find domain", "subdomain finder"],
        "concept": "Findomain is a fast subdomain finder that pulls names from certificate logs and other "
                   "public feeds. Same goal as crtsh and assetfinder — more sources mean a fuller list.",
        "when": "Use it as one of several subdomain finders; the more you run, the more complete your map.",
        "options": [
            ("-t", "the target domain"),
            ("-u", "save the results to a file"),
            ("-r", "also resolve the names to see which are live"),
        ],
        "examples": [
            ("Find subdomains",
             "findomain -t {target}",
             "Lists subdomains of {target} from public sources."),
            ("Find and save them",
             "findomain -t {target} -u subs.txt",
             "Saves the subdomains to subs.txt for the next tool."),
        ],
        "safety": "Public sources; quiet. Authorized targets only for follow-up.",
        "see_also": ["crtsh", "assetfinder", "subfinder"],
    },
    "fierce": {
        "category": "dns",
        "aliases": ["fierce", "dns recon", "dns scan"],
        "concept": "Fierce is a DNS reconnaissance tool: it looks up a domain, tries to list its name "
                   "servers, attempts a zone transfer, and guesses common subdomains. A friendly all-in-one "
                   "first look at a domain's DNS.",
        "when": "Use it early to understand a domain's DNS layout and catch an easy win like an open zone "
                "transfer.",
        "options": [
            ("--domain", "the domain to investigate"),
            ("--subdomains", "a list of names to try guessing"),
            ("--dns-servers", "use specific DNS servers for the lookups"),
        ],
        "examples": [
            ("Recon a domain's DNS",
             "fierce --domain {target}",
             "Finds {target}'s name servers, tries a zone transfer, and guesses common subdomains, printing "
             "what it discovers."),
        ],
        "safety": "DNS queries are normal traffic; still, investigate only domains you are authorized to "
                  "test.",
        "see_also": ["dnsrecon", "dnsenum", "dig"],
    },
    "gowitness": {
        "category": "web_recon",
        "aliases": ["gowitness", "screenshot websites", "web screenshots", "screenshot subdomains"],
        "concept": "gowitness takes screenshots of web pages automatically. Given a big list of subdomains "
                   "or URLs, it visits each and saves a picture, so you can eyeball dozens of sites at once "
                   "and spot the interesting ones (login panels, dashboards, error pages).",
        "when": "Use it after finding many hosts, to triage them visually instead of opening each by hand.",
        "options": [
            ("scan single --url", "screenshot one URL"),
            ("scan file -f", "screenshot every URL listed in a file"),
            ("report server", "open a local web page to browse the screenshots"),
        ],
        "examples": [
            ("Screenshot one site",
             "gowitness scan single --url http://{target}",
             "Visits {target} and saves a screenshot to the screenshots folder."),
            ("Screenshot a whole list of hosts",
             "gowitness scan file -f live-hosts.txt",
             "Opens each URL in live-hosts.txt and saves a picture of each — browse them to find the ones "
             "worth a closer look."),
        ],
        "safety": "Loads each page like a browser would. Screenshot only sites you are authorized to test.",
        "see_also": ["httpx", "katana", "dnsx"],
    },
    "gitleaks": {
        "category": "secret_scanning",
        "aliases": ["gitleaks", "find secrets in code", "scan git for secrets", "leaked keys"],
        "concept": "Gitleaks searches source code (and its git history) for secrets left in by mistake — "
                   "passwords, API keys, tokens. Developers commit these more often than you would think, "
                   "and the history keeps them even after they are 'deleted'.",
        "when": "Use it on a code repository you are allowed to review, to find hard-coded credentials.",
        "options": [
            ("detect --source", "scan a folder/repository, history included"),
            ("-r", "write a report file of what it finds"),
            ("--no-git", "scan the files as they are, ignoring git history"),
        ],
        "examples": [
            ("Scan a repository for secrets",
             "gitleaks detect --source /path/to/repo",
             "Walks the repository and its git history and reports any secrets it recognises, with the file "
             "and line."),
        ],
        "safety": "Scan only code you own or are authorized to review. Treat anything it finds as sensitive.",
        "see_also": ["trufflehog", "strings"],
    },
    "trufflehog": {
        "category": "secret_scanning",
        "aliases": ["trufflehog", "truffle hog", "verify leaked secrets"],
        "concept": "TruffleHog hunts for secrets in code, files and many other sources, and — unlike most — "
                   "it can verify a found key by safely checking whether it still works, so you see which "
                   "leaks are real and live.",
        "when": "Use it to scan a folder, repository or file set for secrets and learn which are still "
                "valid.",
        "options": [
            ("filesystem <path>", "scan files and folders at a path"),
            ("git <url-or-path>", "scan a git repository, history included"),
            ("--only-verified", "show only secrets confirmed to still work"),
        ],
        "examples": [
            ("Scan a folder for secrets",
             "trufflehog filesystem /path/to/project",
             "Searches the files under that path and reports secrets, marking which were verified as still "
             "active."),
            ("Scan a git repository",
             "trufflehog git https://github.com/example/repo",
             "Scans the repository and its whole history for secrets."),
        ],
        "safety": "Scan only code you own or may review. Verification contacts the service the key is for — "
                  "expected here, but be aware it reaches out.",
        "see_also": ["gitleaks", "strings"],
    },
    "jwt_tool": {
        "category": "web_exploitation",
        "aliases": ["jwt", "jwt_tool", "jwt tool", "json web token", "token tampering"],
        "concept": "jwt_tool reads and tampers with JSON Web Tokens (JWTs) — the signed login tokens modern "
                   "web apps hand out. It shows what a token contains and tests classic weaknesses, like a "
                   "server that accepts a token with its signature removed.",
        "when": "Use it when an app uses a JWT (you will see a long three-part string separated by dots), to "
                "inspect it and test whether it is validated properly.",
        "options": [
            ("(token)", "the token to read"),
            ("-T", "tamper mode: change the contents and re-build the token"),
            ("-X", "run a known-attack mode, e.g. the 'none' algorithm trick"),
        ],
        "examples": [
            ("Read what a token contains",
             "jwt_tool eyJhbGciOi...your.token.here",
             "Decodes the token and prints its header and contents in readable form (swap in the token you "
             "copied from the app)."),
        ],
        "safety": "Reading a token is harmless. Test tampering only against an app you own or are authorized "
                  "to test; use your own session token.",
        "see_also": ["burpsuite", "juice-shop"],
    },
    "arjun": {
        "category": "web_content",
        "aliases": ["arjun", "find parameters", "hidden parameters", "parameter discovery"],
        "concept": "Arjun finds hidden HTTP parameters — inputs a page accepts but does not advertise. "
                   "Undocumented parameters often skip the usual checks, so they are prime spots to test "
                   "for flaws.",
        "when": "Use it on a page or API endpoint to discover extra parameters before testing them.",
        "options": [
            ("-u", "the target URL"),
            ("-m", "the method to test, e.g. -m GET or -m POST"),
            ("-oT / -oJ", "save results as text or JSON"),
        ],
        "examples": [
            ("Discover hidden parameters on a page",
             "arjun -u http://{target}/search",
             "Tries a large list of parameter names against the page and reports the ones it actually "
             "accepts — test those with sqlmap, dalfox, and the like."),
        ],
        "safety": "Sends many requests. Use only on sites you own or are authorized to test.",
        "see_also": ["paramspider", "ffuf", "dalfox"],
    },
    "paramspider": {
        "category": "web_content",
        "aliases": ["paramspider", "param spider", "parameters from archives"],
        "concept": "ParamSpider collects URLs that contain parameters for a domain from public web archives "
                   "— a quiet way to find lots of parameters to test without crawling the live site.",
        "when": "Use it early to build a list of parameterised URLs, then feed them to a scanner like dalfox "
                "or sqlmap.",
        "options": [
            ("-d", "the target domain"),
            ("-s", "stream/show the results"),
        ],
        "examples": [
            ("Gather parameterised URLs from archives",
             "paramspider -d {target}",
             "Pulls URLs with parameters for {target} from public archives and saves them — feed the list "
             "to dalfox (XSS) or sqlmap (SQL injection)."),
        ],
        "safety": "Reads public archives; quiet. Test the results only against authorized targets.",
        "see_also": ["arjun", "gau", "waybackurls", "dalfox"],
    },
    "foremost": {
        "category": "forensics_stego",
        "aliases": ["foremost", "file carving", "recover files", "carve files"],
        "concept": "Foremost recovers files from a disk image or any raw data by recognising each file "
                   "type's tell-tale header and footer — 'carving' them out even when the file system is "
                   "gone. Common in forensics and CTF challenges.",
        "when": "Use it to pull images, documents and archives out of a disk image, memory dump, or a file "
                "hiding other files.",
        "options": [
            ("-i", "the input file/image to carve"),
            ("-o", "the output folder for recovered files (must be empty)"),
            ("-t", "only carve certain types, e.g. -t jpg,pdf,zip"),
        ],
        "examples": [
            ("Carve files out of a disk image",
             "foremost -i evidence.dd -o recovered",
             "Scans evidence.dd and drops every file it recognises into the 'recovered' folder, sorted by "
             "type, with a report of what it found."),
        ],
        "safety": "Works on files you provide; safe. Great for practising forensics and CTF challenges.",
        "see_also": ["binwalk", "strings", "exiftool"],
    },
    "yara": {
        "category": "forensics_stego",
        "aliases": ["yara", "pattern matching", "malware rules", "scan files for patterns"],
        "concept": "YARA matches files against rules you write — patterns of text or bytes that describe, "
                   "say, a family of malware or a specific marker. It is the standard way analysts label and "
                   "hunt for known-bad files.",
        "when": "Use it to scan files or folders for known patterns, or to learn how detection rules work.",
        "options": [
            ("(rulefile) (target)", "the rules file, then the file or folder to scan"),
            ("-r", "scan a folder and everything under it"),
            ("-s", "show the exact strings that matched"),
        ],
        "examples": [
            ("Scan a file with a rule set",
             "yara rules.yar suspicious_file.bin",
             "Checks suspicious_file.bin against the patterns in rules.yar and prints which rules matched."),
            ("Scan a whole folder",
             "yara -r rules.yar /path/to/samples",
             "Applies the rules to every file under the folder and lists the matches."),
        ],
        "safety": "Reads files you point it at; safe. Handle any real malware samples only in an isolated "
                  "lab.",
        "see_also": ["strings", "binwalk"],
    },
    "radare2": {
        "category": "reverse_engineering",
        "aliases": ["radare2", "r2", "reverse engineering", "disassemble", "reverse a binary"],
        "concept": "radare2 (run as r2) is a free reverse-engineering toolkit: it opens a compiled program "
                   "and lets you disassemble it, read its functions, and step through it to understand what "
                   "it does. Powerful, with its own short commands.",
        "when": "Use it to analyse a binary in a CTF or malware exercise — to find a password check, a "
                "hidden function, or how a flag is built.",
        "options": [
            ("aaa", "analyse the whole program (run this first, inside r2)"),
            ("afl", "list the functions it found"),
            ("pdf @ main", "print the disassembly of the main function"),
            ("-d", "open the program under a debugger to run it step by step"),
        ],
        "examples": [
            ("Open a program for analysis",
             "r2 ./challenge",
             "Opens ./challenge at the r2 prompt. Type 'aaa' to analyse, 'afl' to list functions, then "
             "'pdf @ main' to read the main function. Quit with 'q'."),
        ],
        "safety": "Analysing a binary is safe as long as you only read it. Run unknown programs ('-d') only "
                  "inside an isolated lab.",
        "see_also": ["gdb", "strings", "binwalk"],
    },
    "gdb": {
        "category": "reverse_engineering",
        "aliases": ["gdb", "gnu debugger", "debug a program", "debugger"],
        "concept": "GDB is the GNU debugger: it runs a program under your control so you can pause it, look "
                   "at memory and variables, and step one line at a time. Essential for understanding and "
                   "exploiting native programs.",
        "when": "Use it to see exactly what a program does as it runs — in CTF binary challenges and when "
                "learning how memory bugs work.",
        "options": [
            ("break <where>", "pause at a function or line, e.g. break main"),
            ("run", "start the program"),
            ("next / step", "run the next line (step goes into function calls)"),
            ("info registers", "show the CPU registers"),
            ("x/<n> <addr>", "examine memory at an address"),
        ],
        "examples": [
            ("Debug a program",
             "gdb ./challenge",
             "Opens ./challenge in GDB. Type 'break main', then 'run', then 'next' to step through it; "
             "'info registers' shows the CPU state. Many people add the GEF or pwndbg add-on for a clearer "
             "view."),
        ],
        "safety": "Debugging your own or a challenge binary is safe. Run unknown programs only in an "
                  "isolated lab.",
        "see_also": ["radare2", "strings"],
    },
    "mitmproxy": {
        "category": "web_proxy",
        "aliases": ["mitmproxy", "mitm proxy", "intercept https", "proxy traffic"],
        "concept": "mitmproxy is a console tool that sits between a client and a server and shows every "
                   "request and response flowing through — including https, once its certificate is trusted. "
                   "Great for inspecting app and API traffic, not just browsers.",
        "when": "Use it to watch and tamper with traffic from a phone app, a script, or a browser, "
                "especially when you want a scriptable, terminal-based proxy.",
        "options": [
            ("mitmproxy", "the interactive console view"),
            ("mitmweb", "the same proxy with a web interface"),
            ("mitmdump", "no interface — just log or script the traffic"),
            ("-p", "listen on a chosen port (default 8080)"),
        ],
        "examples": [
            ("Start the proxy and watch traffic",
             "mitmproxy",
             "Starts listening on 127.0.0.1:8080. Point your browser or app at that proxy and every request "
             "appears in the list; press Enter on one to inspect it. Quit with q."),
        ],
        "safety": "Only shows traffic you route through it. To read https you install its certificate — do "
                  "that only on your own test device, and proxy only traffic you are allowed to.",
        "see_also": ["burpsuite", "zaproxy"],
    },
    "spiderfoot": {
        "category": "osint",
        "aliases": ["spiderfoot", "spider foot", "osint automation", "automated osint"],
        "concept": "SpiderFoot automates open-source intelligence (OSINT): give it a domain, name, email or "
                   "address and it queries dozens of public sources and maps what it finds — subdomains, "
                   "emails, leaks, related hosts — in one place.",
        "when": "Use it to gather a broad public picture of a target from many sources at once, through a "
                "simple web interface.",
        "options": [
            ("-l 127.0.0.1:5001", "start the web interface on that address"),
            ("(then use the browser)", "open the address and start a scan from there"),
        ],
        "examples": [
            ("Start SpiderFoot",
             "spiderfoot -l 127.0.0.1:5001",
             "Starts SpiderFoot's web interface. Open http://127.0.0.1:5001 in your browser, enter a target "
             "and choose which sources to use, then start the scan and read the results there."),
        ],
        "safety": "Mostly passive (public sources), but some modules can touch the target — read each "
                  "module's note. Research only targets you are authorized to.",
        "see_also": ["theharvester", "dorks", "crtsh"],
    },
    "bettercap": {
        "category": "network_attacks",
        "aliases": ["bettercap", "mitm", "man in the middle", "arp spoof", "network sniffing"],
        "concept": "Bettercap is a Swiss-army knife for local-network attacks and monitoring: it can watch "
                   "who is on the network, pretend to be the router (ARP spoofing) to sit in the middle of "
                   "traffic, and capture what flows past. You drive it with short module commands.",
        "when": "Use it on a network you own to learn how man-in-the-middle attacks and network sniffing "
                "work, and how to spot them.",
        "options": [
            ("-iface", "which network card to use, e.g. -iface eth0"),
            ("net.probe on", "find the devices on the network (typed at the bettercap prompt)"),
            ("net.recon on", "keep the list of devices up to date"),
            ("arp.spoof on", "pretend to be the router so traffic passes through you"),
            ("net.sniff on", "capture and show interesting traffic passing through"),
        ],
        "examples": [
            ("Start bettercap and look at the network",
             "sudo bettercap -iface eth0",
             "Opens the bettercap prompt on the eth0 card. Type 'net.probe on' then 'net.show' to list the "
             "devices it finds. Change eth0 to your own interface (see it with 'ip a')."),
        ],
        "safety": "ARP spoofing and sniffing other people's traffic is illegal off your own network. Use "
                  "bettercap only on a network you own or are explicitly authorized to test.",
        "see_also": ["tcpdump", "wireshark", "ettercap"],
    },
    "ghidra": {
        "category": "reverse_engineering",
        "aliases": ["ghidra", "decompiler", "decompile", "reverse engineering gui"],
        "concept": "Ghidra is a free reverse-engineering suite from the NSA with a friendly window. Its star "
                   "feature is the decompiler: it turns a compiled program back into readable C-like code, so "
                   "you can understand what it does without reading raw assembly.",
        "when": "Use it for a comfortable, visual look at a binary — often easier for beginners than r2 or "
                "gdb for reading logic.",
        "options": [
            ("(launch)", "run 'ghidra' to open the window"),
            ("New Project", "make a project, then File -> Import File to add your binary"),
            ("Analyze", "say Yes when it offers to analyse — this builds the decompiled view"),
            ("Decompile window", "double-click a function to read it as C-like code"),
        ],
        "examples": [
            ("Open Ghidra",
             "ghidra",
             "Launches the Ghidra window. Create a project, import your program (File -> Import File), let it "
             "analyse, then double-click 'main' to read the decompiled code on the right."),
        ],
        "safety": "Reading a binary is safe. Only analyse programs you are allowed to, and handle real "
                  "malware only in an isolated lab.",
        "see_also": ["radare2", "gdb", "strings"],
    },
    "gf": {
        "category": "web_content",
        "aliases": ["gf", "gf patterns", "grep patterns", "filter urls"],
        "concept": "gf is a friendly wrapper around grep with ready-made patterns. Point it at a big list of "
                   "URLs and it picks out the ones worth testing — those that look like they could have XSS, "
                   "SQL injection, SSRF and so on.",
        "when": "Use it to sift a large URL list (from gau, katana, waybackurls) down to the promising ones "
                "before you test them.",
        "options": [
            ("-list", "show the pattern names you can use"),
            ("<pattern>", "filter input by a pattern, e.g. gf xss or gf sqli"),
        ],
        "examples": [
            ("See which URLs look injectable",
             "cat urls.txt | gf xss",
             "Reads your URL list and prints only the URLs whose parameters look like possible XSS spots — "
             "feed those to dalfox."),
            ("List the available patterns",
             "gf -list",
             "Shows the pattern names (xss, sqli, ssrf, redirect and more) you can filter with."),
        ],
        "safety": "gf only filters text you give it; harmless. Test the results only against authorized "
                  "targets.",
        "see_also": ["gau", "katana", "dalfox"],
    },
    "ufw": {
        "category": "defense",
        "aliases": ["ufw", "firewall", "uncomplicated firewall", "block ports", "allow ports"],
        "concept": "UFW (Uncomplicated Firewall) is the easy way to control which network connections your "
                   "Linux machine accepts. It is a defender's tool: close everything, then open only the "
                   "ports you truly need.",
        "when": "Use it to harden your own machine — block incoming connections you do not want, allow the "
                "few services you run.",
        "options": [
            ("enable / disable", "turn the firewall on or off"),
            ("status verbose", "show the current rules in detail"),
            ("allow <port>", "permit a port or service, e.g. allow 22/tcp or allow ssh"),
            ("deny <port>", "block a port or service"),
            ("default deny incoming", "start from 'block everything coming in'"),
        ],
        "examples": [
            ("Turn the firewall on with a safe default",
             "sudo ufw default deny incoming && sudo ufw allow ssh && sudo ufw enable",
             "Blocks all incoming connections except SSH, then switches the firewall on — a sensible "
             "starting point for your own machine."),
            ("See what is allowed",
             "sudo ufw status verbose",
             "Lists the current rules so you can check nothing unwanted is open."),
        ],
        "safety": "This protects your own computer; safe to use. Take care not to lock yourself out of a "
                  "remote machine (allow SSH before enabling, as above).",
        "see_also": ["ss", "lynis"],
    },
    "anonsurf": {
        "category": "anonymity",
        "aliases": ["anonsurf", "anonymous", "route through tor", "hide my traffic"],
        "concept": "AnonSurf sends your whole machine's traffic through the Tor network, so your real "
                   "address is hidden from the sites you reach. It is the one-switch privacy tool from "
                   "Parrot OS (Spectranox has its own 'spectranox opsec' for the same job).",
        "when": "Use it when you want your outgoing traffic to go through Tor, for privacy while researching.",
        "options": [
            ("start", "send all traffic through Tor"),
            ("stop", "return to your normal connection"),
            ("status", "show whether it is on"),
            ("change", "get a new Tor route (a new apparent address)"),
        ],
        "examples": [
            ("Route everything through Tor",
             "sudo anonsurf start",
             "Sends your machine's traffic through Tor. Check it worked by visiting a 'what is my IP' site "
             "before and after. Turn it off with 'sudo anonsurf stop'."),
        ],
        "safety": "Tor hides your address but is not a licence to attack — you are still responsible for what "
                  "you do. Some sites block Tor. On Spectranox, prefer 'spectranox opsec on'.",
        "see_also": ["opsec_switch", "whois"],
    },
    "p0f": {
        "category": "network_discovery",
        "aliases": ["p0f", "passive fingerprint", "passive os detection"],
        "concept": "p0f guesses what operating systems and devices are talking on a network purely by "
                   "watching traffic — it never sends a single packet of its own. That makes it completely "
                   "silent, unlike an active scanner such as Nmap.",
        "when": "Use it when you want to learn about hosts without touching them — passive recon on a network "
                "you are monitoring.",
        "options": [
            ("-i", "the network card to listen on, e.g. -i eth0"),
            ("-r", "read from a saved capture file instead of live traffic"),
            ("-o", "write the findings to a log file"),
        ],
        "examples": [
            ("Watch the network and guess the systems",
             "sudo p0f -i eth0",
             "Listens on eth0 and, as traffic flows, prints its best guess of each host's operating system "
             "— without sending anything itself."),
        ],
        "safety": "Purely passive, so it is silent and low-risk. Only monitor a network you are authorized "
                  "to.",
        "see_also": ["nmap", "tcpdump", "wireshark"],
    },
    "mobsf": {
        "category": "mobile_security",
        "aliases": ["mobsf", "mobile security framework", "analyse apk", "analyze apk", "test mobile app"],
        "concept": "MobSF (Mobile Security Framework) is a Spectranox command that studies a mobile app file "
                   "(.apk for Android, .ipa for iPhone) and reports its weaknesses — exposed secrets, unsafe "
                   "settings, risky permissions — through a simple web page.",
        "when": "Use it to examine a mobile app you are allowed to test, without needing to read its code by "
                "hand.",
        "options": [
            ("start", "start MobSF (the first run downloads about 2 GB)"),
            ("(then the browser)", "open the address it prints and drop your app file on the page"),
        ],
        "examples": [
            ("Start MobSF and analyse an app",
             "mobsf start",
             "Starts MobSF and, when ready, gives you http://127.0.0.1:8000 . Open that, drag an .apk or "
             ".ipa onto the page, and read the report it builds."),
        ],
        "safety": "Analyse only apps you own or are authorized to test. The report can contain sensitive "
                  "findings — treat it carefully.",
        "see_also": ["jwt_tool", "postman"],
    },
    "postman": {
        "category": "api_testing",
        "aliases": ["postman", "api client", "send api requests"],
        "concept": "Postman is a friendly window for building and sending requests to a web API and reading "
                   "the replies. It is how you explore and test an API by hand — set the address, method, "
                   "headers and body, and press Send.",
        "when": "Use it to poke at an API you are testing: try endpoints, change values, and watch how the "
                "server responds.",
        "options": [
            ("(launch)", "run 'postman' to open the window"),
            ("New Request", "choose the method (GET/POST/...), type the URL, press Send"),
            ("Headers / Body", "set authentication headers or the data to send"),
            ("Collections", "save groups of requests to reuse"),
        ],
        "examples": [
            ("Open Postman",
             "postman",
             "Launches Postman. Make a new request, set the method and the API address, add any auth header, "
             "and press Send to see the response."),
        ],
        "safety": "Send requests only to APIs you own or are authorized to test. Keep real tokens out of "
                  "shared collections.",
        "see_also": ["jwt_tool", "httpx"],
    },
    "corsy": {
        "category": "web_exploitation",
        "aliases": ["corsy", "cors", "cors misconfiguration", "cross origin"],
        "concept": "Corsy checks a site for CORS misconfigurations — mistakes in the rules that say which "
                   "other websites may read a site's data. A weak rule can let an attacker's page read a "
                   "logged-in user's private data.",
        "when": "Use it on a web target to see whether its cross-origin rules are too loose.",
        "options": [
            ("-u", "the target URL"),
            ("-i", "a file of URLs to test"),
            ("-t", "how many to test at once (threads)"),
        ],
        "examples": [
            ("Check a site's CORS rules",
             "corsy -u http://{target}",
             "Tests {target}'s cross-origin rules and reports any misconfiguration it finds, with the type "
             "of weakness."),
        ],
        "safety": "Sends test requests. Check only sites you own or are authorized to test.",
        "see_also": ["ffuf", "burpsuite"],
    },
    "linkfinder": {
        "category": "web_content",
        "aliases": ["linkfinder", "link finder", "endpoints in javascript", "js endpoints"],
        "concept": "LinkFinder digs through a site's JavaScript files to find hidden links and API endpoints "
                   "— addresses that never appear on the page itself but the code talks to. A rich source of "
                   "things to test.",
        "when": "Use it after finding a site's JavaScript, to reveal endpoints a normal crawl would miss.",
        "options": [
            ("-i", "the input: a URL, a .js file, or a folder"),
            ("-o", "the output, e.g. -o cli to print, or a file name for an HTML report"),
            ("-d", "also fetch and scan JavaScript files linked from the page"),
        ],
        "examples": [
            ("Find endpoints in a site's JavaScript",
             "linkfinder -i https://{target} -d -o cli",
             "Fetches {target} and its JavaScript, then prints the links and API endpoints it finds in the "
             "code — feed the interesting ones to your other tools."),
        ],
        "safety": "Fetches and reads the site's files. Use only on sites you own or are authorized to test.",
        "see_also": ["katana", "gau", "arjun"],
    },
    "subjack": {
        "category": "subdomain_enum",
        "aliases": ["subjack", "subdomain takeover", "takeover"],
        "concept": "Subjack checks a list of subdomains for 'subdomain takeover' — a subdomain that points "
                   "at a cloud service which has been removed, so an attacker could claim it and serve their "
                   "own content from the victim's name.",
        "when": "Use it after collecting subdomains, to find any that are dangling and vulnerable to "
                "takeover.",
        "options": [
            ("-w", "the file of subdomains to check"),
            ("-ssl", "also check over https"),
            ("-t", "how many to check at once (threads)"),
            ("-c", "the fingerprints file that says which services are vulnerable"),
            ("-v", "show each check (verbose)"),
        ],
        "examples": [
            ("Check subdomains for takeover",
             "subjack -w subs.txt -ssl -t 100 -v",
             "Goes through each name in subs.txt and flags any that point at an unclaimed service — a "
             "possible takeover. Confirm by hand before reporting."),
        ],
        "safety": "Checking is light, but never actually claim a subdomain that is not yours. Report findings "
                  "to the owner.",
        "see_also": ["crtsh", "subfinder", "dnsx"],
    },
    "massdns": {
        "category": "dns",
        "aliases": ["massdns", "mass dns", "bulk dns", "resolve many names"],
        "concept": "MassDNS resolves huge lists of host names very fast by asking many public DNS servers at "
                   "once. It is the engine behind large subdomain brute-forcing: generate millions of names, "
                   "then let MassDNS find which exist.",
        "when": "Use it when you have a very large list of possible names to resolve quickly.",
        "options": [
            ("-r", "a file of DNS servers (resolvers) to ask"),
            ("-t", "the record type, e.g. -t A for addresses"),
            ("-o S", "simple output format"),
            ("-w", "write results to a file"),
        ],
        "examples": [
            ("Resolve a big list of names",
             "massdns -r resolvers.txt -t A -o S -w live.txt subs.txt",
             "Asks the DNS servers in resolvers.txt to look up every name in subs.txt and saves the ones "
             "that resolve to live.txt. Keep a fresh resolvers list for best results."),
        ],
        "safety": "Sends many DNS queries. Use public resolvers responsibly and act on results only against "
                  "authorized targets.",
        "see_also": ["dnsx", "subfinder", "crtsh"],
    },
    "autopsy": {
        "category": "forensics_stego",
        "aliases": ["autopsy", "forensic browser", "disk forensics", "analyse a disk image"],
        "concept": "Autopsy is a digital-forensics tool with a web interface for examining a disk image: it "
                   "lists files (deleted ones included), timelines, and lets you search the contents. The "
                   "version Kali ships starts a local web page you open in your browser.",
        "when": "Use it to investigate a disk or memory image — recover deleted files, build a timeline, and "
                "search for evidence.",
        "options": [
            ("(launch)", "run 'autopsy' to start the local forensic web server"),
            ("-p", "use a different port (default 9999)"),
            ("(then the browser)", "open the address it prints and create a Case, then add your image"),
        ],
        "examples": [
            ("Start Autopsy and open a case",
             "sudo autopsy",
             "Starts the Autopsy Forensic Browser on your own machine and prints a link. Open "
             "http://localhost:9999/autopsy in your browser, create a new case, and add the disk image you "
             "want to examine."),
        ],
        "safety": "Examine only images you are authorized to investigate. Autopsy listens on localhost only, "
                  "so it stays on your machine.",
        "see_also": ["foremost", "binwalk", "exiftool"],
    },
    "kismet": {
        "category": "wireless",
        "aliases": ["kismet", "wifi sniffer", "wireless detector", "wifi monitor"],
        "concept": "Kismet passively watches the airwaves: it detects Wi-Fi (and other wireless) networks "
                   "and devices just by listening, without sending anything. It shows everything through a "
                   "web interface and logs it for later.",
        "when": "Use it to survey the wireless networks and devices around you — a quiet, listen-only map of "
                "the air, on your own equipment.",
        "options": [
            ("-c", "the capture source (adapter), e.g. -c wlan0"),
            ("(web UI)", "open http://localhost:2501 ; the first run asks you to create a login"),
        ],
        "examples": [
            ("Start Kismet watching an adapter",
             "sudo kismet -c wlan0",
             "Listens with the wlan0 adapter and serves its dashboard at http://localhost:2501 . Open that, "
             "make the login it asks for, and watch the networks appear. Use a monitor-capable adapter and "
             "change wlan0 to yours."),
        ],
        "safety": "Kismet only listens, so it is passive — but monitoring airwaves can still be regulated. "
                  "Use it on your own equipment and networks.",
        "see_also": ["wifite", "aircrack-ng", "airodump-ng"],
    },
    "sstimap": {
        "category": "web_exploitation",
        "aliases": ["sstimap", "ssti", "server side template injection", "template injection"],
        "concept": "SSTImap finds and exploits server-side template injection (SSTI) — a flaw where a site "
                   "builds a page from a template and accidentally runs your input as template code. At worst "
                   "it leads to running commands on the server.",
        "when": "Use it when a value you enter is reflected in a way that might be evaluated (for example a "
                "name that comes back as a calculation), to test for SSTI.",
        "options": [
            ("-u", "the target URL, including the parameter, in quotes"),
            ("-X POST -d", "test a POST form by giving its method and body"),
            ("-i", "interactive mode: set the URL, then type 'run' to test it"),
            ("--os-shell", "try for a command shell if injection succeeds"),
        ],
        "examples": [
            ("Test a parameter for template injection",
             "sstimap -u \"http://{target}/?name=test\"",
             "Checks the 'name' parameter for SSTI and reports the template engine and what it could do if "
             "it is injectable."),
        ],
        "safety": "This actively tests for and can exploit a serious flaw. Use only on your own lab or a "
                  "target you have written permission to test.",
        "see_also": ["commix", "sqlmap", "dalfox"],
    },
    "interactsh-client": {
        "category": "web_exploitation",
        "aliases": ["interactsh", "interactsh-client", "out of band", "oob testing", "blind vulnerability"],
        "concept": "interactsh-client gives you a throwaway web/DNS address and shows you whenever anything "
                   "contacts it. That is how you catch 'blind' flaws — ones with no visible response — by "
                   "making the target reach out to your address if the flaw fires.",
        "when": "Use it for blind SSRF, blind XSS, blind command injection and similar: plant your address "
                "in the target, then watch for a call-back here.",
        "options": [
            ("(run it)", "start it and it prints a unique address to use"),
            ("-json", "print interactions as JSON"),
            ("-v", "show full details of each interaction"),
        ],
        "examples": [
            ("Get a call-back address and watch it",
             "interactsh-client",
             "Prints a unique address such as abc123.oast.fun and then waits. Put that address where you "
             "suspect a blind flaw in the target; if the target contacts it, the hit (with its type and "
             "source) appears here."),
        ],
        "safety": "The address is yours to use in authorized testing only. Seeing a call-back proves the "
                  "target reached out — act on it only against targets you may test.",
        "see_also": ["ssrfmap", "dalfox", "nuclei"],
    },
    "ssrfmap": {
        "category": "web_exploitation",
        "aliases": ["ssrfmap", "ssrf", "server side request forgery"],
        "concept": "SSRFMap exploits server-side request forgery (SSRF) — a flaw where you can make the "
                   "server fetch a URL of your choosing. That can reach internal systems the server can see "
                   "but you cannot. It works from a saved request, so you mark the vulnerable parameter.",
        "when": "Use it when you have found a parameter that makes the server fetch a URL, to explore what "
                "the server can reach from the inside.",
        "options": [
            ("-r", "a saved HTTP request file (for example exported from Burp)"),
            ("-p", "the parameter in that request that is vulnerable to SSRF"),
            ("-m", "the module to run, e.g. -m portscan or -m readfiles"),
        ],
        "examples": [
            ("Explore an SSRF from a saved request",
             "ssrfmap -r request.txt -p url -m portscan",
             "Reads the request in request.txt, injects into the 'url' parameter, and port-scans the "
             "server's internal network through the flaw. Save the request from your proxy first."),
        ],
        "safety": "SSRF can reach internal systems — powerful and sensitive. Use only on your own lab or a "
                  "target you have written permission to test.",
        "see_also": ["interactsh-client", "burpsuite", "commix"],
    },
    "airmon-ng": {
        "category": "wireless",
        "aliases": ["airmon-ng", "airmon", "monitor mode", "enable monitor mode"],
        "concept": "airmon-ng is the first step of the aircrack-ng suite: it switches your wireless adapter "
                   "into 'monitor mode', which lets it listen to all nearby Wi-Fi traffic instead of only "
                   "its own. It also spots background programs that would get in the way.",
        "when": "Use it before capturing Wi-Fi traffic, to turn your adapter into a listening device.",
        "options": [
            ("start <iface>", "put an adapter into monitor mode, e.g. start wlan0 (becomes wlan0mon)"),
            ("stop <iface>", "return the adapter to normal mode"),
            ("check kill", "stop the background programs that interfere with monitor mode"),
        ],
        "examples": [
            ("Turn on monitor mode",
             "sudo airmon-ng check kill && sudo airmon-ng start wlan0",
             "Stops interfering programs, then puts wlan0 into monitor mode as wlan0mon — ready for "
             "airodump-ng. Needs a monitor-capable adapter; swap wlan0 for yours (see it with 'iwconfig')."),
        ],
        "safety": "Monitoring airwaves is regulated in many places. Use it only on your own equipment and "
                  "network.",
        "see_also": ["airodump-ng", "aircrack-ng", "wifite"],
    },
    "airodump-ng": {
        "category": "wireless",
        "aliases": ["airodump-ng", "airodump", "capture handshake", "list wifi networks"],
        "concept": "airodump-ng listens with an adapter already in monitor mode and shows every nearby Wi-Fi "
                   "network and the devices on it. Pointed at one network, it also captures the WPA "
                   "handshake that aircrack-ng later cracks.",
        "when": "Use it after airmon-ng: first to survey the air, then to record traffic and the handshake "
                "for your own network.",
        "options": [
            ("<iface>", "the monitor-mode adapter, e.g. wlan0mon — lists all networks"),
            ("--bssid", "focus on one network by its MAC address"),
            ("-c", "lock to the target's channel number"),
            ("-w", "write what it captures to files with this name"),
        ],
        "examples": [
            ("Survey the nearby networks",
             "sudo airodump-ng wlan0mon",
             "Lists networks (top) and devices (bottom) with their BSSID and channel. Note your own "
             "network's BSSID and channel, then press Ctrl-C."),
            ("Capture your network's handshake",
             "sudo airodump-ng --bssid AA:BB:CC:DD:EE:FF -c 6 -w capture wlan0mon",
             "Records traffic for that network on channel 6 into capture-01.cap, waiting for a device to "
             "connect so it grabs the handshake for aircrack-ng."),
        ],
        "safety": "Only capture on your own network or one you have written permission to test.",
        "see_also": ["airmon-ng", "aircrack-ng", "wifite"],
    },
    "torbrowser-launcher": {
        "category": "anonymity",
        "aliases": ["torbrowser-launcher", "tor browser", "torbrowser", "browse anonymously"],
        "concept": "torbrowser-launcher downloads, checks and starts the Tor Browser — a version of Firefox "
                   "that sends your browsing through the Tor network so websites do not see your real "
                   "address. The first run fetches the browser; later runs just open it.",
        "when": "Use it when you want to browse privately, or reach an .onion site, from your own machine.",
        "options": [
            ("(run it)", "launch it to download (first time) and open Tor Browser"),
            ("--settings", "open its settings, e.g. to set a download mirror"),
        ],
        "examples": [
            ("Download and open Tor Browser",
             "torbrowser-launcher",
             "The first time, it downloads and verifies the Tor Browser, then opens it; after that it just "
             "opens. Browse inside that window to go through Tor."),
        ],
        "safety": "Tor hides your address but does not make anything you do legal. Do not log in to your "
                  "personal accounts in it if you want to stay anonymous.",
        "see_also": ["anonsurf", "opsec_switch"],
    },
    "syft": {
        "category": "supply_chain",
        "aliases": ["syft", "sbom", "software bill of materials", "list dependencies"],
        "concept": "Syft lists everything inside a container image, a folder, or an app — every library and "
                   "its version — producing a 'software bill of materials' (SBOM). Knowing exactly what is "
                   "inside is the first step to checking it for known vulnerabilities.",
        "when": "Use it to inventory what a project or image is built from, then feed the list to a "
                "vulnerability scanner (its sister tool grype).",
        "options": [
            ("dir:<path>", "scan a folder on disk"),
            ("<image>", "scan a container image, e.g. syft alpine:latest"),
            ("-o", "choose the output format, e.g. -o table or -o json"),
        ],
        "examples": [
            ("List what a project is built from",
             "syft dir:.",
             "Scans the current folder and prints every package and version it finds — the project's "
             "software bill of materials."),
            ("Inventory a container image",
             "syft alpine:latest -o table",
             "Lists the packages inside the alpine image as a neat table."),
        ],
        "safety": "Reads files and images you point it at; safe. Great for understanding and auditing what "
                  "is inside software.",
        "see_also": ["trufflehog", "gitleaks"],
    },
    "fping": {
        "category": "network_discovery",
        "aliases": ["fping", "ping sweep", "which hosts are up", "find live hosts"],
        "concept": "fping is a faster ping that can check many addresses at once. Point it at a whole "
                   "network range and it quickly tells you which addresses answer — the live hosts worth "
                   "scanning further.",
        "when": "Use it at the very start on a local network to find which machines are switched on, before "
                "a detailed Nmap scan.",
        "options": [
            ("-a", "show only the addresses that are alive"),
            ("-g", "treat the input as a range to generate, e.g. -g 192.168.1.0/24"),
            ("-q", "quiet: skip the per-host error lines"),
        ],
        "examples": [
            ("Find the live hosts on a network",
             "fping -a -g 192.168.1.0/24 2>/dev/null",
             "Pings every address in that range and prints just the ones that answer — your list of live "
             "machines. Change the range to match your own network."),
        ],
        "safety": "A ping sweep is light but visible. Sweep only networks you own or are authorized to test.",
        "see_also": ["nmap", "arp-scan", "netdiscover"],
    },
    "pdfid": {
        "category": "forensics_stego",
        "aliases": ["pdfid", "analyse pdf", "analyze pdf", "suspicious pdf", "pdf malware"],
        "concept": "pdfid scans a PDF and counts the features that malicious PDFs abuse — embedded "
                   "JavaScript, actions that run when the file opens, launch commands. A quick first triage "
                   "of whether a PDF is worth worrying about.",
        "when": "Use it to check a suspicious PDF (for example a phishing attachment) before opening it "
                "normally.",
        "options": [
            ("(file)", "the PDF to inspect"),
            ("-f", "force it to scan even if the file looks unusual"),
        ],
        "examples": [
            ("Check a PDF for risky features",
             "pdfid suspicious.pdf",
             "Lists how many times risky elements appear — look for /JavaScript, /JS, /OpenAction or /Launch "
             "above zero, which mean the PDF can run code when opened."),
        ],
        "safety": "pdfid only reads and counts — it never runs the PDF, so it is safe. Examine real "
                  "suspicious files in an isolated machine.",
        "see_also": ["exiftool", "binwalk", "strings"],
    },
    "maltego": {
        "category": "osint",
        "aliases": ["maltego", "link analysis", "osint graph", "relationship map"],
        "concept": "Maltego is a visual OSINT tool: you drop in a starting point (a person, domain, email or "
                   "company) and run 'transforms' that pull in related facts from public sources, drawing "
                   "them as a graph of connections you can explore.",
        "when": "Use it to map how things relate — a domain to its subdomains and emails, a person to their "
                "accounts — in one picture.",
        "options": [
            ("(launch)", "run 'maltego' to open the window; sign in with a free account to begin"),
            ("New Graph", "drop an entity (domain, email, person) onto the canvas"),
            ("Run transforms", "right-click an entity and run transforms to expand its connections"),
        ],
        "examples": [
            ("Open Maltego",
             "maltego",
             "Launches the Maltego window. Sign in (the free Community edition is enough to learn), start a "
             "new graph, drop a domain on it, then right-click and run transforms to grow the map of what "
             "is connected to it."),
        ],
        "safety": "Maltego gathers public information. Research only people and organisations you are "
                  "authorized to, and handle what you find responsibly.",
        "see_also": ["spiderfoot", "theharvester", "crtsh"],
    },
    "caido": {
        "category": "web_proxy",
        "aliases": ["caido", "modern web proxy", "burp alternative"],
        "concept": "Caido is a modern intercepting web proxy — a newer, lighter alternative to Burp and ZAP. "
                   "It sits between your browser and a site so you can read, replay and tamper with "
                   "requests, through a clean interface.",
        "when": "Use it for hands-on web testing if you prefer a modern, fast proxy to Burp or ZAP.",
        "options": [
            ("(launch)", "start 'caido' and open the address it shows"),
            ("Intercept", "pause requests to read or edit them before they go"),
            ("Replay", "resend a request with changes to see how the site responds"),
        ],
        "examples": [
            ("Start Caido",
             "caido",
             "Starts Caido and prints the address to open in your browser. Point your browser's proxy at "
             "Caido, then browse the site you are testing to see its requests appear."),
        ],
        "safety": "Caido only shows and edits traffic you generate. Test only sites you own or are "
                  "authorized to. Install its certificate (in your test browser only) to read https.",
        "see_also": ["burpsuite", "zaproxy", "mitmproxy"],
    },
    "subzy": {
        "category": "subdomain_enum",
        "aliases": ["subzy", "subdomain takeover check", "modern takeover"],
        "concept": "Subzy checks a list of subdomains for subdomain takeover — the same idea as subjack, but "
                   "a newer tool with up-to-date fingerprints. It flags names that point at a service which "
                   "has been removed and could be claimed by someone else.",
        "when": "Use it after collecting subdomains, to find dangling ones vulnerable to takeover.",
        "options": [
            ("run --targets", "run a scan against a file of subdomains"),
            ("run --target", "scan one subdomain (or a comma-separated list)"),
            ("--concurrency", "how many to check at once (default 10)"),
            ("--vuln", "show only the vulnerable ones"),
        ],
        "examples": [
            ("Check a list of subdomains for takeover",
             "subzy run --targets subs.txt",
             "Goes through each name in subs.txt and flags any that point at an unclaimed service — a "
             "possible takeover. Confirm by hand before reporting. (Older builds use -targets with a single "
             "dash — run 'subzy run -h' to check.)"),
        ],
        "safety": "Checking is light, but never claim a subdomain that is not yours. Report findings to the "
                  "owner. Authorized targets only.",
        "see_also": ["subjack", "crtsh", "subfinder"],
    },
    "puredns": {
        "category": "dns",
        "aliases": ["puredns", "pure dns", "dns bruteforce", "bruteforce subdomains"],
        "concept": "PureDNS brute-forces subdomains and resolves huge name lists accurately, carefully "
                   "filtering out 'wildcard' DNS that would otherwise give false hits. It uses massdns "
                   "underneath for speed.",
        "when": "Use it to discover subdomains by trying a big wordlist against a domain, with clean results "
                "you can trust.",
        "options": [
            ("bruteforce <wordlist> <domain>", "try every name in the wordlist against the domain"),
            ("resolve <file>", "resolve a list of full names you already have"),
            ("-r", "the resolvers file (DNS servers to ask); keep a fresh list"),
            ("--rate-limit", "slow down to be gentle on the resolvers"),
        ],
        "examples": [
            ("Brute-force subdomains of a domain",
             "puredns bruteforce wordlist.txt {target} -r resolvers.txt",
             "Tries every name in wordlist.txt against {target}, checks them with the DNS servers in "
             "resolvers.txt, and prints the real, existing subdomains (wildcards filtered out)."),
        ],
        "safety": "Brute-forcing sends many DNS queries. Use public resolvers responsibly and only against "
                  "domains you are authorized to test.",
        "see_also": ["massdns", "dnsx", "subfinder"],
    },
    "kiterunner": {
        "category": "web_content",
        "aliases": ["kiterunner", "kr", "api routes", "find api endpoints", "api content discovery"],
        "concept": "Kiterunner (run as kr) is a content-discovery tool built for APIs. Instead of guessing "
                   "plain folder names, it sends real API-style requests (right methods, headers and paths) "
                   "to uncover hidden API endpoints that ordinary directory brute-forcers miss.",
        "when": "Use it on a web API to find undocumented routes, after a normal directory scan.",
        "options": [
            ("scan <url>", "scan a target for API routes"),
            ("-w", "a routes wordlist (a .kite or .txt file of API paths)"),
            ("-A", "use a built-in Assetnote wordlist by name, e.g. -A=apiroutes-latest"),
            ("-x", "how many requests at once"),
        ],
        "examples": [
            ("Scan a site for hidden API routes",
             "kr scan https://{target} -w routes.kite",
             "Sends API-style requests to {target} using the routes wordlist and lists the endpoints that "
             "answer. Get a routes wordlist from the kiterunner project, or use -A with a built-in one."),
        ],
        "safety": "This sends a lot of requests and can look like an attack. Use only on sites you own or "
                  "are authorized to test.",
        "see_also": ["ffuf", "dirsearch", "arjun"],
    },
    "chaos": {
        "category": "subdomain_enum",
        "aliases": ["chaos", "chaos-client", "projectdiscovery chaos", "subdomains from chaos"],
        "concept": "Chaos is ProjectDiscovery's subdomain dataset: their 'chaos' command asks that online "
                   "database for the known subdomains of a domain. It needs a free API key, and returns a "
                   "lot of names very quickly.",
        "when": "Use it as one more subdomain source, alongside crtsh and subfinder, when you have a free "
                "ProjectDiscovery key.",
        "options": [
            ("-d", "the domain to look up"),
            ("-silent", "print only the names"),
            ("-key", "your API key (or set it once in the PDCP_API_KEY environment variable)"),
        ],
        "examples": [
            ("Get subdomains from the Chaos dataset",
             "chaos -d {target} -silent",
             "Lists subdomains of {target} from ProjectDiscovery's database. Set your free key first with "
             "'export PDCP_API_KEY=your-key' (get one at cloud.projectdiscovery.io). The service is rate-"
             "limited, so it is a supplement to crtsh and subfinder, not a replacement."),
        ],
        "safety": "Reads a public dataset; quiet. Keep your API key private and act on results only against "
                  "authorized targets.",
        "see_also": ["subfinder", "crtsh", "assetfinder"],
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
        "walkthrough": {
            "intro": "Your first exercise: SQL injection on the Low level. It shows how a simple lookup box "
                     "can be tricked into handing back the whole table. Do this only on your own DVWA.",
            "steps": [
                ("Set the difficulty to Low",
                 "In the left menu click 'DVWA Security', choose Low, click Submit.",
                 "The app now runs its most insecure code — the easiest place to see the flaw clearly."),
                ("Open the SQL Injection page",
                 "In the left menu click 'SQL Injection'.",
                 "You get a box that asks for a User ID."),
                ("Try a normal value first",
                 "Type  1  and click Submit.",
                 "It shows the first name and surname for user 1 — ordinary, expected behaviour."),
                ("Now inject",
                 "Type  1' OR '1'='1  and click Submit.",
                 "Instead of one user it lists every user: your quote ended the text the code expected and "
                 "OR '1'='1' is always true, so the hidden query matched every row."),
                ("Pull out the logins",
                 "Type  1' UNION SELECT user, password FROM users-- -  and click Submit.",
                 "Now it lists each account name and its password hash. A hash is a scrambled password — turn "
                 "to the john or hashcat lesson to try to crack it. On higher levels this exact input is "
                 "blocked, which is the point: compare Low vs High to see the fix."),
            ],
            "exercises": [
                {"name": "Reflected XSS (Low)", "steps": [
                    ("Open 'XSS (Reflected)' and in the 'What's your name?' box enter  "
                     "<script>alert(document.cookie)</script>  then submit.",
                     "A pop-up appears showing your session cookie. The page put your input straight into "
                     "the HTML, so the browser ran it as code — an attacker could use this to steal a "
                     "logged-in user's cookie."),
                    ("Raise DVWA Security to Medium, then High, and try the same input again.",
                     "It stops working: Medium strips <script> and High encodes your input, so it shows as "
                     "text instead of running. That is the fix."),
                ]},
                {"name": "Stored XSS (Low)", "steps": [
                    ("Open 'XSS (Stored)', and in the Message box enter  <script>alert('stored')</script>  "
                     "then sign the guestbook.",
                     "The pop-up fires now — and again every time the page is opened, by anyone. 'Stored' "
                     "means it is saved and served to every visitor, so it is more dangerous than reflected."),
                ]},
                {"name": "Command Injection (Low)", "steps": [
                    ("Open 'Command Injection' and in the IP box enter  127.0.0.1; whoami  then submit.",
                     "You get the ping output followed by the server's username. The app passed your input "
                     "to the system shell, and the ';' let you run a second command."),
                    ("Now try  127.0.0.1; cat /etc/passwd",
                     "The server's user list is printed — proof you can run arbitrary commands. On higher "
                     "levels DVWA filters the ';' and other separators."),
                ]},
                {"name": "File Inclusion / path traversal (Low)", "steps": [
                    ("Open 'File Inclusion'. The address ends with  ?page=include.php . Change it to  "
                     "?page=/etc/passwd  and load it.",
                     "The server's password file is shown inside the page: it includes whatever file you "
                     "name. This is local file inclusion."),
                    ("Try climbing directories:  ?page=../../../../etc/passwd",
                     "The '../' steps up folders to reach the file from anywhere — 'path traversal'. Raising "
                     "the level blocks these patterns."),
                ]},
                {"name": "File Upload -> web shell (Low)", "steps": [
                    ("Make a tiny file called  shell.php  containing exactly:  <?php system($_GET['c']); ?>",
                     "That one line runs whatever command is given in a 'c' parameter — a minimal 'web "
                     "shell'."),
                    ("Open 'File Upload' and upload shell.php.",
                     "At Low it is accepted and the page prints the path it was saved to, such as "
                     "../../hackable/uploads/shell.php ."),
                    ("Browse to it with a command, e.g.  http://localhost/hackable/uploads/shell.php?c=id",
                     "The server runs 'id' and shows the result — you are now running commands on the "
                     "server. The Medium/High levels check the file type and block a .php upload."),
                ]},
                {"name": "CSRF -> change the password with a link (Low)", "steps": [
                    ("Open 'CSRF'. It is a change-password form with no hidden secret (no anti-CSRF token).",
                     "That missing token is the flaw: the server cannot tell a real form submit from a "
                     "forged one."),
                    ("While logged in, load this address:  "
                     "http://localhost/vulnerabilities/csrf/?password_new=hacked&password_conf=hacked&Change=Change",
                     "The password changes just because you visited a URL. An attacker could hide that link "
                     "on another page; higher levels add a token that makes the forged request fail."),
                ]},
            ],
            "more": [
                ("Brute force",
                 "the 'Brute Force' login page pairs with the hydra lesson — practise guessing the password "
                 "against it (hydra's http-get-form mode, using your logged-in cookie)"),
                ("Blind SQL injection",
                 "the 'SQL Injection (Blind)' page returns yes/no instead of data — try sqlmap against it to "
                 "see how a scanner handles a blind flaw"),
            ],
        },
        "safety": "DVWA is deliberately insecure. Run it only on your own machine and never put it on the "
                  "internet. The 127.0.0.1 binding above means only your computer can reach it.",
        "see_also": ["juice-shop", "mutillidae", "mysql", "sqlmap", "john", "hashcat"],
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
        "walkthrough": {
            "intro": "Your first challenge: log in as the administrator without knowing the password, then "
                     "find the hidden scoreboard that tracks every challenge you solve.",
            "steps": [
                ("Open the login page",
                 "Click the 'Account' menu (top right), then 'Login'.",
                 "You see an email box and a password box."),
                ("Bypass the login with SQL injection",
                 "In the Email box type  ' OR 1=1--  (with a space after the two dashes), put anything in "
                 "the password box, and click 'Log in'.",
                 "You are logged in as the first account in the database — the admin. The email box was fed "
                 "straight into a database query, and your input made it always true."),
                ("Find the scoreboard",
                 "In the address bar go to  http://localhost:3000/#/score-board",
                 "The 'Login Admin' challenge is now green. Finding this page is itself one of the first "
                 "challenges — the scoreboard lists every task, easiest first."),
                ("See your login token",
                 "Press F12 to open the browser tools, open the 'Application' (or 'Storage') tab, and look "
                 "at Cookies / Local Storage for a 'token' value.",
                 "That long string is your session token. Later challenges are about reading and tampering "
                 "with it."),
            ],
            "exercises": [
                {"name": "DOM cross-site scripting", "steps": [
                    ("In the search box at the top, paste  <iframe src=\"javascript:alert(`xss`)\">  and "
                     "press search.",
                     "A pop-up appears. The search term was written into the page without being made safe, "
                     "so the browser ran it — this solves one of the first XSS challenges."),
                ]},
                {"name": "Confidential document (exposed files)", "steps": [
                    ("Open  http://localhost:3000/ftp  in the address bar.",
                     "You get a listing of files the site left reachable."),
                    ("Open  acquisitions.md  from that listing.",
                     "You are reading a confidential document you were never meant to see — the "
                     "'Confidential Document' challenge goes green on the scoreboard."),
                ]},
                {"name": "Broken access control (view another basket)", "steps": [
                    ("Log in (use the admin bypass above or your own account), add an item to your basket, "
                     "and open the basket. Press F12 -> Network tab and find the request that loads it (a "
                     "call like /rest/basket/<number>).",
                     "You can see the exact request the app makes, including your basket's number and your "
                     "token."),
                    ("Resend that request with a different number (right-click -> resend/edit in the "
                     "Network tab, or replay it in Burp), e.g. change basket 1 to 2.",
                     "You see someone else's basket. The server checked that you are logged in but not that "
                     "the basket is yours — broken access control, the same idea as VAmPI's API lab."),
                ]},
            ],
            "more": [
                ("Pick from the scoreboard",
                 "open the scoreboard and start with any 1-star challenge; each one names exactly what to "
                 "find"),
            ],
        },
        "safety": "Juice Shop is deliberately vulnerable. Keep it local (the 127.0.0.1 binding) and never "
                  "expose it to the internet.",
        "see_also": ["dvwa", "mutillidae", "webgoat", "sqlmap"],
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
        "walkthrough": {
            "intro": "Your first exercise: log in as any user without a password, using SQL injection, with "
                     "Mutillidae's own hints turned on so you can check your thinking.",
            "steps": [
                ("Turn the defences off and hints on",
                 "At the top, click 'Toggle Security' until it reads 'Security Level: 0 (Hosed)', and click "
                 "'Toggle Hints' until hints are on.",
                 "Level 0 runs the insecure code; hints add a help panel that explains each page."),
                ("Open the login page",
                 "From the menu choose  OWASP 2017 -> A1 - Injection (SQL) -> SQLi - Extract Data -> "
                 "User Info (SQL), or simply click 'Login' at the top.",
                 "You get a Name and Password box that both feed a database query."),
                ("Bypass the login",
                 "In the Name box type  ' OR 1=1-- -  (note the trailing space), leave or fill the password, "
                 "and submit.",
                 "You are logged in as the first user. The hint panel shows the query your input broke, so "
                 "you can see exactly why it worked."),
                ("Read more from the database",
                 "On the User Info page, in the Name box type  ' UNION SELECT username,password,mysignature "
                 "FROM accounts-- -  and submit.",
                 "The page lists account names and passwords. Compare this with Security Level 5 on the same "
                 "page to see the input being rejected — the same lesson DVWA teaches with its dial."),
            ],
            "exercises": [
                {"name": "Reflected XSS (DNS Lookup)", "steps": [
                    ("At Security Level 0, open  OWASP 2017 -> A7 - XSS -> Reflected (First Order) -> DNS "
                     "Lookup , and in the hostname/IP box enter  <script>alert(1)</script>  then submit.",
                     "A pop-up appears — the page echoed your input back into the HTML and the browser ran "
                     "it. Turn Security up and the input is escaped instead."),
                ]},
                {"name": "Command injection (DNS Lookup)", "steps": [
                    ("On that same DNS Lookup page, in the box enter  127.0.0.1; whoami  and submit.",
                     "You see the lookup result followed by the server's username — the app passed your "
                     "input to the system shell, and ';' ran a second command."),
                ]},
            ],
            "more": [
                ("Use the built-in hints",
                 "turn the Hints panel on (top of the page) — Mutillidae gives its own step-by-step guidance "
                 "for whatever exercise you are on, which is great when you get stuck"),
            ],
        },
        "safety": "Deliberately vulnerable — keep it local and off the internet.",
        "see_also": ["dvwa", "juice-shop", "sqlmap"],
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
        "walkthrough": {
            "intro": "WebGoat teaches itself, one lesson at a time. Your first exercise: register, then do "
                     "the SQL injection lesson, which walks you through the flaw with boxes to fill in.",
            "steps": [
                ("Register a local account",
                 "Open  http://localhost:8080/WebGoat , click 'Register new user', and make any username and "
                 "password (it stays on your own machine).",
                 "You land on the lesson menu down the left side."),
                ("Open the SQL injection lesson",
                 "In the left menu open  (A1) Injection -> SQL Injection (intro)  and read the first pages, "
                 "clicking the arrows to move on.",
                 "Each page explains one idea, then gives you a box to try it — the app tells you straight "
                 "away whether you solved it."),
                ("Solve the classic step",
                 "On the lesson page that asks you to change a query so it returns every row, enter  "
                 "or  1 = 1 --  where it asks (the page shows the exact box and column).",
                 "WebGoat marks the step complete and explains why the input worked — the 'why' is the whole "
                 "point of WebGoat, unlike the free-for-all of DVWA."),
            ],
            "more": [
                ("Start with the Introduction lessons",
                 "the 'Introduction' and 'General -> HTTP Basics' lessons are the gentlest start — they "
                 "teach how a request and response work, which every later lesson builds on"),
                ("Work the lesson menu top to bottom",
                 "the left menu is grouped by weakness (Injection, Authentication, XSS, Access Control) — "
                 "each lesson is self-marking, so you always know when you solved it"),
                ("Cross-site scripting lessons",
                 "open the (A7) Cross-Site Scripting group and follow its steps to see XSS explained and "
                 "then solve it in the box provided"),
                ("Use WebWolf for the call-back lessons",
                 "some lessons need WebWolf (on http://localhost:9090/WebWolf) to catch a request — the "
                 "lesson tells you when, much like the interactsh-client idea"),
            ],
        },
        "safety": "A learning app — keep it local and off the internet.",
        "see_also": ["juice-shop", "dvwa", "mutillidae"],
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
        "walkthrough": {
            "intro": "Learn SQL queries hands-on in the shell you just opened (sudo mysql, or the Docker "
                     "shell). Type each line and press Enter; every SQL statement ends with a semicolon.",
            "steps": [
                ("Make a database and a table",
                 "CREATE DATABASE shop;  then  USE shop;  then  CREATE TABLE users (id INT PRIMARY KEY "
                 "AUTO_INCREMENT, name VARCHAR(50), email VARCHAR(100), city VARCHAR(50));",
                 "You now have an empty table called users with four columns. AUTO_INCREMENT fills the id "
                 "for you."),
                ("Add some rows",
                 "INSERT INTO users (name, email, city) VALUES ('Asha','asha@x.com','Pune'), "
                 "('Ravi','ravi@x.com','Delhi'), ('Meena','meena@x.com','Pune');",
                 "Three people are stored. One INSERT can add several rows separated by commas."),
                ("Read the data back",
                 "SELECT * FROM users;   then try   SELECT name, city FROM users WHERE id = 1;",
                 "The first shows every column of every row; the second shows only the name and city of the "
                 "user whose id is 1. WHERE filters the rows."),
            ],
            "exercises": [
                {"name": "Filter, sort and search", "steps": [
                    ("SELECT name FROM users WHERE city = 'Pune';",
                     "Only the people in Pune. '=' matches exactly."),
                    ("SELECT * FROM users ORDER BY name ASC;   and   SELECT * FROM users WHERE email LIKE "
                     "'%@x.com';",
                     "ORDER BY sorts the results (ASC = A->Z); LIKE with % matches a pattern — here any "
                     "email ending in @x.com."),
                ]},
                {"name": "Join two tables", "steps": [
                    ("CREATE TABLE orders (id INT PRIMARY KEY AUTO_INCREMENT, user_id INT, item VARCHAR(50)); "
                     " INSERT INTO orders (user_id, item) VALUES (1,'Book'),(1,'Pen'),(2,'Bag');",
                     "A second table linking each order to a user by user_id."),
                    ("SELECT users.name, orders.item FROM users JOIN orders ON users.id = orders.user_id;",
                     "A JOIN stitches the two tables together on the matching id, so you see each person's "
                     "name next to the item they ordered."),
                ]},
                {"name": "See WHY SQL injection works", "steps": [
                    ("Picture the query a login page builds by gluing your input into text:  SELECT * FROM "
                     "users WHERE name = '<what you typed>';",
                     "If you type  Asha , it becomes  WHERE name = 'Asha'  — normal."),
                    ("Now imagine typing   ' OR '1'='1   so the query becomes:  SELECT * FROM users WHERE "
                     "name = '' OR '1'='1';   — run that exact line in your shop database.",
                     "It returns EVERY user: your quote closed the text early and OR '1'='1' is always "
                     "true. That is SQL injection at the query level — and why real code must use "
                     "parameterised queries instead of gluing input into the text. Now go try it for real "
                     "on DVWA's SQL Injection page."),
                ]},
            ],
        },
        "safety": "Use simple passwords only on a local lab database. Never open the database port to the "
                  "internet, and use strong passwords anywhere real.",
        "see_also": ["dvwa", "custom-project", "sqlmap"],
    },
    "vampi": {
        "aliases": ["vampi", "vulnerable api", "api lab", "vulnerable rest api", "practice api"],
        "concept": "VAmPI is a small, deliberately vulnerable REST API — think 'DVWA for APIs'. It has a "
                   "built-in switch to run vulnerable or secure, so you can practise API attacks and then "
                   "see them fixed. It is the lab to pair with the API playbook.",
        "learn": "The OWASP API weaknesses hands-on: broken authentication (JWT), broken object-level "
                 "authorization (reading another user's data), and SQL injection through API parameters.",
        "image": "erev0s/vampi:latest", "port": 5000, "cport": 5000,
        "access": "Open http://localhost:5000/ui for the interactive Swagger page where you can try every "
                  "endpoint. First call  GET /createdb  once to fill it with dummy users.",
        "docker": [
            ("Start VAmPI (vulnerable mode)",
             "docker run -d --name vampi -e vulnerable=1 -p 127.0.0.1:5000:5000 erev0s/vampi:latest",
             "Runs the API in vulnerable mode on port 5000, reachable only from your own computer. Set "
             "-e vulnerable=0 to run the fixed version and compare."),
            ("Seed the dummy data",
             "curl http://localhost:5000/createdb",
             "Creates and fills the database with sample users so the endpoints have something to return "
             "(you can also open that URL in the browser)."),
        ],
        "native": "Without Docker: git clone https://github.com/erev0s/VAmPI ; cd VAmPI ; "
                  "pip install -r requirements.txt ; python app.py , then open http://localhost:5000/ui . "
                  "Edit the 'vuln' variable in app.py (1 = vulnerable, 0 = secure).",
        "stop": "docker rm -f vampi",
        "walkthrough": {
            "intro": "Your first API exercises: explore the endpoints in Swagger, then see broken "
                     "authorization — reading data that should not be yours. Vulnerable mode only.",
            "steps": [
                ("Seed and open the API",
                 "Visit  http://localhost:5000/createdb  once, then open  http://localhost:5000/ui .",
                 "The Swagger page lists every endpoint with a 'Try it out' button — no separate tool "
                 "needed to start."),
                ("List the users",
                 "Run  GET /users/v1  from the Swagger page (or  curl http://localhost:5000/users/v1 ).",
                 "It returns the usernames in the database — information an anonymous caller should not "
                 "always get."),
                ("Read one user, then try another",
                 "Run  GET /users/v1/{username}  for your own user, then change {username} to a different "
                 "user and run it again.",
                 "You can read another user's record — 'broken object-level authorization', the most common "
                 "API flaw. Restart with -e vulnerable=0 and watch it be refused."),
            ],
            "more": [
                ("Get and tamper with a token",
                 "register with  POST /users/v1/register , log in with  POST /users/v1/login  to receive a "
                 "JWT, then inspect it with the jwt_tool lesson"),
                ("Broken function-level authorization",
                 "try an admin-only call such as  DELETE /users/v1/{username}  as a normal user and see "
                 "whether the API wrongly allows it in vulnerable mode"),
            ],
        },
        "safety": "VAmPI is deliberately vulnerable. Keep it on 127.0.0.1 and never expose it to the "
                  "internet.",
        "see_also": ["juice-shop", "jwt_tool", "sqlmap"],
    },
    "bwapp": {
        "aliases": ["bwapp", "buggy web application", "bee-box", "bee box"],
        "concept": "bWAPP ('buggy web application') is an older but classic vulnerable PHP app with over a "
                   "hundred bugs across every category, picked from a dropdown, each at Low/Medium/High "
                   "security. It is great for breadth — once you know DVWA, bWAPP has far more to try.",
        "learn": "A very wide set: SQL injection, XSS, command injection, XXE, SSRF, file inclusion and "
                 "many more — each selectable from a menu and adjustable by security level.",
        "image": "raesene/bwapp", "port": 8080, "cport": 80,
        "access": "After starting, open  http://localhost:8080/install.php  once and click 'install' to "
                  "create the database, then log in at  http://localhost:8080/login.php  as  bee / bug . "
                  "Pick a bug from the dropdown and set the security level.",
        "docker": [
            ("Start bWAPP",
             "docker run -d --name bwapp -p 127.0.0.1:8080:80 raesene/bwapp",
             "Runs bWAPP on port 8080 (mapped from the container's port 80), reachable only from your own "
             "computer. Port 8080 is used so it does not clash with DVWA/Mutillidae on 80."),
            ("Install the database (first run only)",
             "echo 'Open http://localhost:8080/install.php and click install, then log in bee / bug'",
             "bWAPP needs its database set up once from the install page before you can log in."),
        ],
        "native": "bWAPP is old PHP/MySQL. The Docker image above is by far the easiest way; otherwise the "
                  "project ships a 'bee-box' virtual-machine appliance you import into VirtualBox. The "
                  "source is deliberately dated software, so keep it off the internet.",
        "stop": "docker rm -f bwapp",
        "walkthrough": {
            "intro": "Your first bug: SQL injection through a search box. Install, log in, pick the bug, "
                     "and inject — the same idea as DVWA but from bWAPP's bug menu.",
            "steps": [
                ("Install and log in",
                 "Open  http://localhost:8080/install.php , click install, then log in at /login.php as "
                 "bee / bug .",
                 "You land on the bug chooser: a dropdown of over 100 bugs and a security-level selector."),
                ("Choose the SQL injection bug",
                 "Select  'SQL Injection (GET/Search)'  from the dropdown, set the security level to low, "
                 "and click Hack.",
                 "You get a search box for movies."),
                ("Inject",
                 "Search for  iron' or '1'='1  and submit.",
                 "Instead of one film it lists the whole table: your quote broke out of the query and the "
                 "always-true OR matched every row. Raise the security level and watch bWAPP block it."),
            ],
            "more": [
                ("Explore the bug menu",
                 "the dropdown has XSS, command injection, XXE, SSRF and many more — each one is its own "
                 "mini-lab with a Low/Medium/High switch, so you can practise a whole syllabus here"),
            ],
        },
        "safety": "bWAPP is deliberately vulnerable and built on dated software. Keep it on 127.0.0.1 and "
                  "never expose it to the internet.",
        "see_also": ["dvwa", "mutillidae", "juice-shop"],
    },
    "dvga": {
        "aliases": ["dvga", "graphql", "vulnerable graphql", "damn vulnerable graphql", "graphql lab",
                    "test graphql"],
        "concept": "DVGA (Damn Vulnerable GraphQL Application) is a deliberately vulnerable GraphQL server. "
                   "GraphQL works very differently from a normal REST API — one endpoint, a typed schema you "
                   "can ask about — so it needs its own practice, which this lab gives you.",
        "learn": "GraphQL-specific attacks: dumping the whole schema with introspection, injection through "
                 "query arguments, denial-of-service by deep/batched queries, and authorization flaws.",
        "image": "dolevf/dvga", "port": 5013, "cport": 5013,
        "access": "Open  http://localhost:5013  — it has a built-in GraphiQL editor for running queries, "
                  "and the GraphQL endpoint itself is at  /graphql .",
        "docker": [
            ("Start DVGA",
             "docker run -d --name dvga -e WEB_HOST=0.0.0.0 -p 127.0.0.1:5013:5013 dolevf/dvga",
             "Runs the vulnerable GraphQL server on port 5013, reachable only from your own computer. "
             "WEB_HOST=0.0.0.0 lets the container serve it."),
            ("Open it",
             "echo 'Open http://localhost:5013 and use the GraphiQL editor'",
             "The page includes an editor where you type GraphQL queries and see the response."),
        ],
        "native": "Without Docker: git clone https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application ; "
                  "cd into it ; pip install -r requirements.txt ; python3 app.py , then open "
                  "http://localhost:5013 (older code may not like the newest Python — use 3.8/3.9 if it "
                  "complains).",
        "stop": "docker rm -f dvga",
        "walkthrough": {
            "intro": "Your first GraphQL exercise: introspection — asking the API to describe its own whole "
                     "schema. GraphQL exposes this by default, which hands an attacker a map of everything.",
            "steps": [
                ("Open the editor",
                 "Go to  http://localhost:5013  and find the GraphiQL query editor on the page.",
                 "A two-pane editor: your query on the left, the response on the right."),
                ("Run an introspection query",
                 "Paste and run:  { __schema { queryType { name } types { name kind } } }",
                 "The API returns its entire schema — every type and query it supports. This one built-in "
                 "feature tells you the whole attack surface, which is why it is the first thing to check on "
                 "any GraphQL target."),
                ("Read some data the schema revealed",
                 "From the types you just saw, query the pastes, e.g.  { pastes { id title content } }",
                 "You get the stored pastes back. Now you can explore the other queries and mutations the "
                 "schema listed, and test each one's arguments for injection."),
            ],
            "more": [
                ("Turn off introspection and compare",
                 "DVGA has an 'expert mode' / difficulty switch on the page — raise it and try the "
                 "introspection query again to see the defence, the same Low-vs-High idea as DVWA"),
                ("Injection through arguments",
                 "pass crafted values into a query's arguments (for example a search field) and watch for "
                 "errors or extra data leaking — GraphQL arguments are an injection point like any other"),
            ],
        },
        "safety": "DVGA is deliberately vulnerable. Keep it on 127.0.0.1 and never expose it to the "
                  "internet.",
        "see_also": ["vampi", "juice-shop", "jwt_tool"],
    },
    "sqli-labs": {
        "aliases": ["sqli-labs", "sqli labs", "sql injection labs", "sqli practice", "sqli lab",
                    "sql injection practice"],
        "concept": "SQLi-Labs is a lab made entirely of SQL injection challenges — dozens of numbered "
                   "lessons from easy to hard (error-based, union-based, blind, GET and POST). It is the "
                   "place to drill SQL injection until it clicks.",
        "learn": "Every style of SQL injection, one lesson at a time (Less-1, Less-2, ...), each a little "
                 "harder than the last — the perfect follow-on from the MySQL lab and the sqlmap lesson.",
        "image": "acgpiano/sqli-labs:latest", "port": 8082, "cport": 80,
        "access": "Open  http://localhost:8082  and click 'Setup/reset Database' once. Then start lesson 1 "
                  "at  http://localhost:8082/Less-1/?id=1 .",
        "docker": [
            ("Start SQLi-Labs",
             "docker run -d --name sqli-labs -p 127.0.0.1:8082:80 acgpiano/sqli-labs:latest",
             "Runs the lab on port 8082 (the container serves on 80), reachable only from your own "
             "computer. 8082 avoids clashing with DVWA/Mutillidae on 80."),
            ("Set up its database (first run only)",
             "echo 'Open http://localhost:8082 and click Setup/reset Database'",
             "SQLi-Labs needs its database created once from the front page before the lessons work."),
        ],
        "native": "Without Docker: git clone https://github.com/Audi-1/sqli-labs into a PHP/MySQL web root, "
                  "edit the db-creds file, and open it in the browser. The Docker image above is far "
                  "quicker.",
        "stop": "docker rm -f sqli-labs",
        "walkthrough": {
            "intro": "Your first exercise: union-based SQL injection on Lesson 1, the classic way to pull "
                     "data straight out of the database.",
            "steps": [
                ("Load the lesson normally",
                 "Open  http://localhost:8082/Less-1/?id=1",
                 "It shows the login name and password for user 1 — normal behaviour."),
                ("Break the query with a quote",
                 "Change it to  ?id=1'  (add one single quote).",
                 "You get a SQL syntax error mentioning '1'' — proof your quote reached the database and "
                 "broke its query. That error confirms it is injectable."),
                ("Find how many columns",
                 "Try  ?id=1' order by 3-- -  (works) then  ?id=1' order by 4-- -  (errors).",
                 "ORDER BY works up to the number of columns the query selects; the jump from OK to error "
                 "tells you there are 3."),
                ("Dump data with UNION",
                 "Run  ?id=-1' union select 1,database(),version()-- -",
                 "The page now shows the database name and version in place of a user — you have pulled data "
                 "out through the injection. Later lessons hide the error and make you work blind."),
            ],
        },
        "safety": "Deliberately vulnerable and an old image — keep it on 127.0.0.1 and off the internet.",
        "see_also": ["dvwa", "mysql", "sqlmap"],
    },
    "dvna": {
        "aliases": ["dvna", "vulnerable nodejs", "damn vulnerable nodejs", "node app lab",
                    "vulnerable node app"],
        "concept": "DVNA (Damn Vulnerable NodeJS Application) is a vulnerable Node.js/Express app covering "
                   "the OWASP Top 10. It is worth its own lab because Node apps behave differently from the "
                   "PHP ones (DVWA, bWAPP), so the same bugs look a little different.",
        "learn": "The OWASP Top 10 in a Node.js setting — injection, broken authentication, XSS, insecure "
                 "deserialization and more, grouped by category.",
        "image": "appsecco/dvna:sqlite", "port": 9090, "cport": 9090,
        "access": "Open  http://localhost:9090  and register an account; the left menu groups the "
                  "vulnerabilities by OWASP category.",
        "docker": [
            ("Start DVNA (SQLite build — simplest)",
             "docker run -d --name dvna -p 127.0.0.1:9090:9090 appsecco/dvna:sqlite",
             "Runs DVNA with a built-in SQLite database (no separate database container needed), reachable "
             "only from your own computer on port 9090."),
        ],
        "native": "Without Docker: git clone https://github.com/appsecco/dvna ; npm install ; set up the "
                  "database from its README (or use the sqlite image above) ; npm start , then open "
                  "http://localhost:9090 .",
        "stop": "docker rm -f dvna",
        "walkthrough": {
            "intro": "Your first exercise: get in, then use the OWASP-categorised menu to try the same kinds "
                     "of bugs you met in DVWA, but in a Node app.",
            "steps": [
                ("Register and sign in",
                 "Open  http://localhost:9090 , register a user, and log in.",
                 "You land on the app with a left menu grouped like the OWASP Top 10 (A1 Injection, A2 "
                 "Broken Auth, and so on)."),
                ("Try the injection page",
                 "Open the 'A1 - Injection' area and submit a value with a single quote, then an  OR 1=1  "
                 "style input, in the field it gives you.",
                 "As with DVWA's SQLi, the app returns more than it should — the flaw works the same, even "
                 "though the code behind it is JavaScript, not PHP."),
            ],
            "more": [
                ("Work through the OWASP menu",
                 "each menu entry is its own mini-lab; compare how a Node app handles the bug versus how "
                 "DVWA (PHP) did, which teaches that the flaw is in the logic, not the language"),
            ],
        },
        "safety": "Deliberately vulnerable and an old image — keep it on 127.0.0.1 and off the internet.",
        "see_also": ["dvwa", "juice-shop"],
    },
    "vulhub": {
        "aliases": ["vulhub", "cve lab", "practice a cve", "real vulnerabilities", "cve practice",
                    "reproduce a cve", "known cve"],
        "concept": "Vulhub is a large collection of ready-made vulnerable environments for REAL past "
                   "vulnerabilities (CVEs) — Log4Shell, Struts, and hundreds more. Each folder is one known "
                   "bug with its own docker-compose, so you can stand up the exact vulnerable software and "
                   "reproduce the real exploit safely.",
        "learn": "How published, real-world vulnerabilities actually work, end to end — the gap between "
                 "practice apps and the real software you will meet on the job.",
        "access": "Each vulnerability folder has a README.md that says which port it serves on and the exact "
                  "steps to exploit it — read that file after you start the environment.",
        "docker": [
            ("Get Vulhub",
             "git clone https://github.com/vulhub/vulhub.git",
             "Downloads the whole collection of vulnerable environments (one folder per CVE)."),
            ("Pick a vulnerability and start it",
             "cd vulhub/<app>/<cve>  then  docker compose up -d",
             "Stands up that one vulnerable environment. For example  cd vulhub/log4j/CVE-2021-44228  for "
             "Log4Shell (check the exact folder name in the repo). Then read that folder's README.md for "
             "how to reach and exploit it."),
        ],
        "native": "Vulhub is Docker-only by design — each environment is defined by its docker-compose file. "
                  "On Spectranox OS Docker is already set up, so it works as written.",
        "stop": "docker compose down   (run it inside the CVE folder you started)",
        "safety": "These are REAL, serious vulnerabilities. Run Vulhub only on an isolated machine with no "
                  "access to anything you care about, keep it on your own host, and never expose it to a "
                  "network. Tear each environment down with 'docker compose down' when finished.",
        "see_also": ["searchsploit", "nuclei", "metasploit"],
    },
    "mobile-target": {
        "aliases": ["mobile target", "vulnerable android app", "vulnerable apk", "practice mobile",
                    "mobile lab", "insecurebankv2", "insecure bank", "insecureshop", "diva android",
                    "vulnerable mobile app"],
        "concept": "To practise mobile testing you need a deliberately vulnerable app to look at. These come "
                   "as prebuilt APK files you download and analyse — there is no server to run. Well-known "
                   "ones are InsecureBankv2, InsecureShop and DIVA/PIVAA. You read them with MobSF.",
        "learn": "The OWASP Mobile Top 10 hands-on: secrets hard-coded in the app, unsafe data storage, "
                 "cleartext network settings, exported components, and broken authentication.",
        "access": "There is no web server to open — you load the downloaded .apk into MobSF (static "
                  "analysis) and read its report; optionally install the app on an Android emulator to test "
                  "it live.",
        "docker": [
            ("Get a vulnerable app (prebuilt APK)",
             "echo 'InsecureBankv2: github.com/dineshshetty/Android-InsecureBankv2 (APK in the repo).  "
             "InsecureShop: github.com/hax0rgb/InsecureShop (prebuilt APK under Releases).  DIVA/PIVAA: "
             "github.com/payatu/diva-android'",
             "Download one APK from its official project page. The file is data you analyse, not something "
             "you run on your own phone."),
            ("Start MobSF and analyse the APK",
             "mobsf start",
             "Starts MobSF; open http://127.0.0.1:8000 and drag the .apk onto the page to get a full "
             "report. See the mobsf tool lesson for more."),
        ],
        "native": "MobSF can also be run from its source or official image; either way you upload the same "
                  "APK. To test the app live, install it on an Android emulator (Android Studio's AVD) and "
                  "proxy its traffic as in the mobile playbook.",
        "stop": "docker rm -f mobsf   (to stop MobSF when you are done)",
        "walkthrough": {
            "intro": "Your first mobile exercise: analyse a vulnerable app's APK and find secrets the "
                     "developer left inside it — all static, nothing to run.",
            "steps": [
                ("Download an APK",
                 "Get InsecureBankv2's APK from its GitHub repo (or InsecureShop's from its Releases).",
                 "You now have a single .apk file — the whole app in one package."),
                ("Analyse it in MobSF",
                 "Run  mobsf start , open  http://127.0.0.1:8000 , and drop the .apk on the page.",
                 "MobSF unpacks the app and builds a report of its permissions, components and code "
                 "findings."),
                ("Read the findings",
                 "In the report, look at 'Hardcoded Secrets', the manifest's exported components, and the "
                 "network security settings.",
                 "You will find things like API keys or passwords baked into the app and traffic allowed in "
                 "cleartext — the most common real mobile mistakes."),
            ],
            "more": [
                ("Go dynamic with an emulator",
                 "install the APK on an Android emulator and point its traffic through mitmproxy/Burp (the "
                 "mobile playbook) to watch and test the app's API calls live"),
            ],
        },
        "safety": "These apps are deliberately insecure. Analyse them in a test setup, and if you run one, "
                  "use an emulator or a spare test device — never your daily phone.",
        "see_also": ["mobsf", "jwt_tool"],
    },
    "crapi": {
        "aliases": ["crapi", "completely ridiculous api", "owasp crapi", "realistic api lab"],
        "concept": "crAPI ('completely ridiculous API') is OWASP's most realistic vulnerable API: a whole "
                   "car-services app with a web front end, several back-end services and a built-in mail "
                   "catcher. It covers the OWASP API Security Top 10 in a lifelike setting.\n"
                   "HEAVY LAB: crAPI runs many containers at once and needs a well-resourced machine "
                   "(several GB of free RAM). It is NOT suited to a low-memory (1-2 GB) Spectranox install "
                   "— use the lighter VAmPI lab there, and save crAPI for a bigger machine.",
        "learn": "The OWASP API Top 10 end to end — broken object-level authorization (reading another "
                 "user's data), broken authentication (JWT), mass assignment and SSRF — with a real "
                 "front end and email flow.",
        "access": "After it starts, open  http://localhost:8888 and sign up. The confirmation email (and "
                  "other mail) appears in the MailHog inbox at  http://localhost:8025 .",
        "docker": [
            ("Download crAPI",
             "curl -L -o crapi.zip https://github.com/OWASP/crAPI/archive/refs/heads/main.zip && "
             "unzip crapi.zip && cd crAPI-main/deploy/docker",
             "Gets the project and moves into its Docker deploy folder (it ships a docker-compose, not a "
             "single image). Needs Docker Compose 1.27 or newer: check with  docker compose version ."),
            ("Start all the services (heavy — several GB RAM)",
             "docker compose pull && docker compose -f docker-compose.yml --compatibility up -d",
             "Pulls and starts every crAPI service in the background. The first pull is large and startup "
             "takes a while. Then open http://localhost:8888 ."),
        ],
        "native": "crAPI is a multi-service application — Docker Compose (as above) or the project's Vagrant "
                  "setup are the only supported ways to run it; there is no single-container option.",
        "stop": "docker compose down   (run it inside the crAPI-main/deploy/docker folder)",
        "walkthrough": {
            "intro": "Your first crAPI exercise: sign up, confirm via the mail catcher, then find broken "
                     "object-level authorization — reaching another user's data. Heavy lab; give it time "
                     "to start.",
            "steps": [
                ("Sign up and confirm",
                 "Open  http://localhost:8888 , register, then open  http://localhost:8025  (MailHog) to "
                 "find the confirmation/OTP email crAPI 'sent'.",
                 "You are in. The mail catcher standing in for a real inbox is part of the realism."),
                ("Explore the app and watch the API",
                 "Use the app (add a vehicle, view your profile/orders) with the browser's F12 Network tab "
                 "open to see the API requests it makes.",
                 "You learn the real endpoints and see your own user/vehicle/order ids in the requests."),
                ("Try broken object-level authorization",
                 "Replay an authenticated request (in Burp or the Network tab) but change the id to another "
                 "user's — for example another vehicle or order id.",
                 "If it returns someone else's data, that is BOLA — crAPI's headline lesson and the most "
                 "common real API flaw. From here work the other challenges (broken auth, mass assignment, "
                 "SSRF) with the API playbook."),
            ],
        },
        "safety": "Deliberately vulnerable AND resource-heavy. Run it only on a machine with plenty of RAM, "
                  "keep it on your own host (not exposed to a network), and tear it down with 'docker "
                  "compose down' when finished. On a low-memory Spectranox box, use VAmPI instead.",
        "see_also": ["vampi", "dvga", "juice-shop"],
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
             "vampi": "VAmPI (vulnerable API)", "bwapp": "bWAPP (buggy web application)",
             "dvga": "DVGA (vulnerable GraphQL)", "sqli-labs": "SQLi-Labs (SQL injection practice)",
             "dvna": "DVNA (vulnerable Node.js app)", "vulhub": "Vulhub (real-CVE environments)",
             "mobile-target": "a vulnerable mobile app (APK)", "crapi": "crAPI (realistic vulnerable API)",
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
    walk = entry.get("walkthrough")
    if walk:
        lines.append("Using it — your first exercise, step by step:")
        if walk.get("intro"):
            lines.append("  " + walk["intro"])
        lines.append("")
        for i, (title_s, do_s, see_s) in enumerate(walk.get("steps", []), 1):
            tag = "  (start here)" if i == 1 else ""
            lines.append("  " + str(i) + ") " + title_s + tag)
            lines.append("     Do: " + do_s)
            lines.append("     You see: " + see_s)
            lines.append("")
        exercises = walk.get("exercises") or []
        for ex in exercises:
            lines.append("  Exercise: " + ex["name"])
            for do_s, see_s in ex["steps"]:
                lines.append("     Do: " + do_s)
                lines.append("     You see: " + see_s)
            lines.append("")
        more = walk.get("more") or []
        if more:
            lines.append("  More exercises to try on your own:")
            for name_s, how_s in more:
                lines.append("   - " + name_s + ": " + how_s)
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
        related_labs = [s for s in see if s in LABS]
        related_tools = [s for s in see if s not in LABS]
        if related_labs:
            lines.append("Related labs you can also set up: " + ", ".join(related_labs))
        if related_tools:
            lines.append("Tool lessons that help here (ask 'explain <name>'): " + ", ".join(related_tools))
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
    "subdomain takeover": "subjack",
    # Web attack concepts -> the tool that tests them.
    "cross-site scripting": "dalfox", "cross site scripting": "dalfox", "find xss": "dalfox",
    "test for xss": "dalfox", "reflected xss": "dalfox",
    "command injection": "commix", "os command injection": "commix",
    "template injection": "sstimap", "ssti": "sstimap",
    "server-side request forgery": "ssrfmap", "ssrf": "ssrfmap",
    "cors misconfiguration": "corsy", "cross-origin": "corsy",
    "scan a web server": "nikto", "web server vulnerabilities": "nikto",
    "vulnerability scan": "nuclei", "known web vulnerabilities": "nuclei", "web vulnerability scanner": "nuclei",
    "hidden parameters": "arjun", "find parameters": "arjun",
    "api endpoints": "kiterunner", "find api routes": "kiterunner",
    "crawl a site": "katana", "spider a site": "katana",
    # Networking / shells.
    "reverse shell": "nc", "bind shell": "nc", "listener": "nc", "netcat listener": "nc",
    "fast port scan": "naabu", "quick port scan": "naabu",
    "devices on my network": "netdiscover", "local network hosts": "arp-scan", "ping sweep": "fping",
    # Tokens, secrets, supply chain.
    "decode a token": "jwt_tool", "inspect a jwt": "jwt_tool", "json web token": "jwt_tool",
    "secrets in code": "gitleaks", "leaked credentials": "gitleaks", "hardcoded password": "gitleaks",
    "verify a leaked key": "trufflehog",
    "software bill of materials": "syft", "list dependencies": "syft",
    # Recon / OSINT.
    "find emails": "theharvester", "harvest emails": "theharvester", "employee emails": "theharvester",
    "certificate transparency": "crtsh", "google dorks": "dorks", "dorking": "dorks",
    "site technology": "wappalyzer", "what is the site running": "wappalyzer",
    "screenshot websites": "gowitness", "screenshot hosts": "gowitness",
    "resolve subdomains": "dnsx", "bruteforce dns": "puredns",
    # Forensics / RE / stego.
    "analyse a pcap": "wireshark", "analyze a pcap": "wireshark", "read a capture": "wireshark",
    "inspect traffic": "wireshark",
    "recover deleted files": "foremost",
    "hidden data in image": "steghide", "data hidden in a picture": "steghide",
    "decompile a program": "ghidra", "reverse a binary": "radare2", "debug a program": "gdb",
    "analyse a pdf": "pdfid", "analyze a pdf": "pdfid", "suspicious pdf": "pdfid",
    "scan files for patterns": "yara",
    # Mobile / proxy / defense / anonymity.
    "analyse an apk": "mobsf", "analyze an apk": "mobsf", "test a mobile app": "mobsf",
    "intercept requests": "burpsuite", "intercepting proxy": "burpsuite",
    "block ports on my machine": "ufw", "my firewall": "ufw",
    "hide my ip": "anonsurf", "route through tor": "anonsurf",
    "build a wordlist from a site": "cewl", "generate a wordlist": "crunch",
}

# ----------------------------------------------------------------------------------------
# Playbooks: ordered, end-to-end methods that chain the tools above into a workflow, so a
# student learns HOW to approach a target, not only one tool at a time. Each step names a
# real lesson the student can then drill into with "explain <tool>". Every tool referenced
# here has its own verified lesson above, so the sequence is accurate. {target} is filled in.
# ----------------------------------------------------------------------------------------
PLAYBOOKS: dict[str, dict[str, Any]] = {
    "web-app": {
        "title": "Testing a website, step by step",
        "aliases": ["test a website", "test a web app", "test a web application", "web pentest",
                    "web app pentest", "web application pentest", "pentest a website", "pentest a web",
                    "hack a website", "hack a web", "assess a website", "website methodology",
                    "web methodology", "web app methodology", "how do i start testing a site",
                    "where do i start on a website", "how do i test a site", "web app testing",
                    "website testing", "approach a website", "attack a website"],
        "concept": "A beginner-friendly order for looking at a website: learn what it is, map it, then test "
                   "the inputs you found. Each step points to a tool you can open with 'explain <tool>'.",
        "steps": [
            ("Fingerprint it — what is it built with?", "wappalyzer",
             "Start by learning the technology (server, framework, CMS). It tells you what to test: e.g. "
             "WordPress -> wpscan. Try:  wappalyzer https://{target}"),
            ("Map the pages and parameters", "katana",
             "Crawl the site to list its URLs and inputs:  katana -u http://{target} -d 3 -o urls.txt . "
             "Add waybackurls/gau for old URLs."),
            ("Find hidden pages and folders", "gobuster",
             "Look for admin panels, backups and unlinked pages with gobuster, feroxbuster, ffuf or "
             "dirsearch against {target}."),
            ("Look for known weaknesses", "nuclei",
             "Run nuclei's community templates over the live URLs for quick, known issues. Also check the "
             "server with nikto."),
            ("Test the inputs you found", "sqlmap",
             "For each parameter: sqlmap for SQL injection, dalfox/xsstrike for XSS, commix for command "
             "injection. Test only what is in scope."),
            ("Study and replay requests by hand", "burpsuite",
             "Use Burp (or ZAP/Caido) to intercept a request, change one field, and watch the response — "
             "how you confirm and understand a finding."),
        ],
        "safety": "Only test a website you own or have written permission to test. skillsuprise.com is "
                  "Skills Uprise's own site, used here for class practice.",
        "see_also_labs": ["dvwa", "juice-shop"],
    },
    "host-network": {
        "title": "Testing a machine or network, step by step",
        "aliases": ["test a machine", "test a box", "test a host", "test a server", "test a network",
                    "where do i start on a box", "where do i start on a machine", "how do i start a box",
                    "pentest a machine", "pentest a server", "pentest a box", "attack a machine",
                    "hack a box", "hack a machine", "host methodology", "machine methodology",
                    "network methodology", "enumerate a machine", "enumerate a host"],
        "concept": "How to approach an IP address or machine: find it, see what services it runs, then look "
                   "closely at each service. Each step links to a tool lesson.",
        "steps": [
            ("Find live hosts (on a network)", "fping",
             "On a local network, sweep for live machines:  fping -a -g 192.168.1.0/24 . For one known IP, "
             "skip to the next step."),
            ("Scan the ports and services", "nmap",
             "The core step:  nmap -sV -sC {target} . This shows open ports, the service on each, and its "
             "version — everything later builds on this."),
            ("Look at each service you found", "enum4linux",
             "Match the tool to the service: SMB -> enum4linux/smbclient/smbmap; SNMP -> snmpwalk; LDAP -> "
             "ldapsearch; a web port -> switch to the website playbook."),
            ("Search for known exploits", "searchsploit",
             "Take the service and version Nmap reported and look them up:  searchsploit <service> <version> "
             ". Read before you run anything."),
            ("Confirm a weakness carefully", "metasploit",
             "If a service has a known flaw, confirm it with Metasploit (prefer auxiliary/scanner modules "
             "while learning) — only on a target you may test."),
        ],
        "safety": "Scanning and exploiting are only legal on systems you own or have written permission to "
                  "test. Build a lab (see the practice labs) to do this safely.",
        "see_also_labs": ["mysql"],
    },
    "recon": {
        "title": "Reconnaissance on a domain, step by step",
        "aliases": ["recon a domain", "reconnaissance", "information gathering", "gather information",
                    "osint a domain", "footprint a domain", "footprinting", "map a domain",
                    "find everything about a domain", "recon methodology", "recon workflow",
                    "how do i do recon", "enumerate subdomains", "subdomain enumeration"],
        "concept": "Quietly learn as much as you can about a target before touching it — mostly from public "
                   "sources, so it is low-risk. Each step links to a tool lesson.",
        "steps": [
            ("Who owns it?", "whois",
             "Start with ownership and registration:  whois {target} . Then look at DNS with dig."),
            ("Find subdomains (passively)", "crtsh",
             "Gather host names from public records:  crtsh {target} . Add subfinder, assetfinder, findomain "
             "and chaos for more sources."),
            ("See what is exposed to search engines", "dorks",
             "Check what search engines already reveal:  dorks {target} . And gather emails/names with "
             "theharvester."),
            ("Keep only the live hosts", "dnsx",
             "Resolve your subdomain list and keep the ones that exist:  crtsh {target} | dnsx -silent -resp "
             ". Then find the live websites with httpx."),
            ("Triage them visually", "gowitness",
             "Screenshot every live host so you can spot the interesting ones fast:  gowitness scan file -f "
             "live-hosts.txt ."),
        ],
        "safety": "Recon here reads mostly public data, so it is quiet — but act on what you find only "
                  "against targets you are authorized to test.",
        "see_also_labs": [],
    },
    "passwords": {
        "title": "Cracking a password or hash, step by step",
        "aliases": ["crack a password", "crack passwords", "password cracking", "crack a hash",
                    "cracking workflow", "how do i crack", "recover a password", "break a password",
                    "password attack", "brute force a login", "bruteforce a login"],
        "concept": "The usual order for password work: know what you have, build a good wordlist, then crack "
                   "offline (a hash) or online (a login). Each step links to a tool lesson.",
        "steps": [
            ("Identify the hash", "hashid",
             "If you have a hash, find out its type first:  hashid '<hash>' . That decides the mode for the "
             "cracker."),
            ("Build a wordlist", "cewl",
             "Use rockyou for a start; make a target-specific list from the site with cewl, or generate one "
             "by pattern with crunch."),
            ("Crack a hash offline", "hashcat",
             "For captured hashes, hashcat (GPU) or john (CPU) try the wordlist against them — fast and "
             "quiet because nothing touches the target."),
            ("Guess a live login (in scope only)", "hydra",
             "To test a real login form or service, hydra tries the wordlist against it — noisy and "
             "touches the target, so authorized targets only."),
        ],
        "safety": "Crack only hashes you are allowed to, and guess logins only on systems you own or have "
                  "written permission to test.",
        "see_also_labs": ["dvwa"],
    },
    "wifi": {
        "title": "Testing your own Wi-Fi, step by step",
        "aliases": ["test wifi", "test my wifi", "wifi methodology", "wireless methodology",
                    "how do i test wifi", "wifi workflow", "crack my wifi", "audit my wifi",
                    "wireless pentest", "wifi pentest"],
        "concept": "How WPA/WPA2 testing works, on your OWN network, with a monitor-mode adapter. Each step "
                   "links to a tool lesson.",
        "steps": [
            ("Put the adapter in monitor mode", "airmon-ng",
             " sudo airmon-ng check kill && sudo airmon-ng start wlan0  turns your card into a listener "
             "(wlan0mon). Needs a monitor-capable adapter."),
            ("Survey the networks", "airodump-ng",
             " sudo airodump-ng wlan0mon  lists networks; note YOUR network's BSSID and channel."),
            ("Capture the handshake", "airodump-ng",
             " sudo airodump-ng --bssid <yours> -c <ch> -w capture wlan0mon  records until a device "
             "connects (the handshake)."),
            ("Crack it against a wordlist", "aircrack-ng",
             " aircrack-ng -w rockyou.txt -b <yours> capture-01.cap  tries the wordlist against the "
             "handshake. Or let wifite automate the whole flow."),
        ],
        "safety": "Only ever on your own Wi-Fi or a network you have written permission to test. Attacking "
                  "others' Wi-Fi is illegal in most places.",
        "see_also_labs": [],
    },
    "ctf": {
        "title": "Approaching a CTF challenge, step by step",
        "aliases": ["ctf", "capture the flag", "ctf approach", "ctf methodology", "how do i solve a ctf",
                    "ctf workflow", "solve a ctf", "ctf challenge", "where do i start ctf"],
        "concept": "CTF challenges come in categories; first work out which you are looking at, then reach "
                   "for the matching tools. Each points to a lesson.",
        "steps": [
            ("Web challenge", "sqlmap",
             "A website to break into: use the website playbook — sqlmap, dalfox, commix, and Burp to "
             "replay requests. Practise on DVWA/Juice Shop first."),
            ("A file to examine (forensics)", "binwalk",
             "Given a file or image: strings, exiftool, binwalk, and foremost to pull out hidden data; "
             "steghide for data hidden inside pictures."),
            ("A program to reverse", "ghidra",
             "Given a binary: ghidra (decompiler) or radare2 to read it, gdb to run it step by step and "
             "find the check or flag."),
            ("Network capture", "wireshark",
             "Given a .pcap: open it in wireshark (or tshark) and follow the streams to find the flag in "
             "the traffic."),
            ("A blind / out-of-band trick", "interactsh-client",
             "If nothing shows on screen, make the target call back to an address you watch with "
             "interactsh-client."),
        ],
        "safety": "CTF targets are made to be attacked — safe to practise on. Do not point these tools at "
                  "anything else without permission.",
        "see_also_labs": ["juice-shop", "dvwa"],
    },
    "reporting": {
        "title": "Recording and writing up a finding, step by step",
        "aliases": ["write a report", "write up a finding", "report a vulnerability", "pentest report",
                    "bug report", "how do i report", "document a finding", "reporting a bug",
                    "write a pentest report", "evidence", "take notes", "reporting methodology"],
        "concept": "Finding a bug is half the job; showing it clearly and honestly is the other half. A "
                   "simple, professional way to record and write up what you find — the skill that turns "
                   "practice into real work.",
        "steps": [
            ("Record as you go", None,
             "Save every tool's output and note the exact command and time. Nmap:  nmap -oA scan {target}  "
             "saves all formats; screenshot web findings (gowitness for many at once). You cannot write up "
             "what you did not capture."),
            ("Write each finding in plain parts", None,
             "For every issue put: what it is, where (the exact URL/host/parameter), how to reproduce it "
             "step by step, what the impact is, and how to fix it. Short and clear beats clever."),
            ("Rate how serious it is", None,
             "Give each a plain severity — critical/high/medium/low — from how bad the impact is and how "
             "easy it is to pull off. Say why you chose it."),
            ("Prove it, never fabricate", None,
             "Include the real evidence: the exact request and response, or a screenshot. If you could not "
             "prove it, say 'suspected, not confirmed' — never invent a result."),
            ("Tell them how to fix it", None,
             "End each finding with a concrete fix (e.g. 'use parameterised queries', 'encode output', "
             "'require authentication'). A report that helps them fix it is the one they value."),
        ],
        "safety": "Only report on systems you were authorized to test, and share the report only with the "
                  "people who own them. A report is sensitive — handle it carefully.",
        "see_also_labs": [],
    },
    "active-directory": {
        "title": "Testing a Windows / Active Directory network, step by step",
        "aliases": ["active directory", "windows domain", "ad pentest", "test active directory",
                    "pentest active directory", "windows network", "domain controller",
                    "active directory methodology", "ad methodology", "attack active directory"],
        "concept": "A first approach to a Windows domain you are authorized to test: find the machines and "
                   "the domain services, list what they expose, then try credentials. Each step links to a "
                   "tool lesson.",
        "steps": [
            ("Scan the hosts and find the domain services", "nmap",
             " nmap -sV -sC {target}  shows the Windows services — SMB (445), LDAP (389), Kerberos (88), "
             "RDP (3389). These tell you it is a domain and where the controller is."),
            ("Enumerate SMB and the domain", "enum4linux",
             "List shares, users and policies with enum4linux (or enum4linux-ng), and browse shares with "
             "smbclient / smbmap — often you can read files without any login."),
            ("Query the directory over LDAP", "ldapsearch",
             "ldapsearch pulls users, groups and computers straight from the directory, which helps you map "
             "the domain and spot accounts to target."),
            ("Test credentials across the network", "nxc",
             "netexec (nxc) checks a username/password (or hash) against many machines at once — over SMB, "
             "WinRM and more — and shows where it works and what it can read."),
            ("Guess or crack where allowed", "hydra",
             "For a service with no working credential, hydra guesses (in scope only); crack any captured "
             "hashes offline with hashcat. Then confirm access with Metasploit's scanner modules."),
        ],
        "safety": "Windows/AD testing is only legal on a domain you own or have written permission to test. "
                  "Build a small lab to practise — never a network that is not yours.",
        "see_also_labs": [],
    },
    "mobile": {
        "title": "Testing a mobile app, step by step",
        "aliases": ["test a mobile app", "mobile app testing", "mobile pentest", "test an apk",
                    "android app testing", "mobile app methodology", "analyse a mobile app",
                    "pentest a mobile app", "how do i test an android app"],
        "concept": "How to look at a mobile app (an .apk or .ipa) you are allowed to test: scan the file "
                   "itself, then watch and test the traffic it sends to its server. Each step links to a "
                   "tool lesson.",
        "steps": [
            ("Scan the app file", "mobsf",
             " mobsf start  opens MobSF; drop your .apk/.ipa on the page to get a report of exposed "
             "secrets, risky permissions and unsafe settings inside the app."),
            ("Watch the app's traffic", "mitmproxy",
             "Point the phone (or emulator) at mitmproxy (or Burp) so you can see every request the app "
             "sends to its server — the real attack surface is usually the API behind it."),
            ("Test the login token", "jwt_tool",
             "Mobile apps often carry a JWT; read and test it with jwt_tool to check the server validates "
             "it properly."),
            ("Test the backend API", "kiterunner",
             "Treat the app's server as a web API: use the API playbook (kiterunner, arjun, sqlmap) against "
             "the endpoints you saw in the traffic."),
        ],
        "safety": "Test only an app and backend you own or are authorized to test. Do this on a test "
                  "device/emulator, not your daily phone.",
        "see_also_labs": ["mobile-target"],
    },
    "api": {
        "title": "Testing a web API, step by step",
        "aliases": ["test an api", "api testing", "api methodology", "pentest an api", "how do i test an api",
                    "api pentest", "attack an api", "test a rest api"],
        "concept": "APIs hide their inputs, so discovery matters most. Find the endpoints and parameters, "
                   "then test them. Each step links to a lesson.",
        "steps": [
            ("Find the endpoints", "kiterunner",
             "APIs are not crawled like pages: kiterunner (kr scan) sends API-style requests to find "
             "routes; linkfinder digs endpoints out of the site's JavaScript."),
            ("Find hidden parameters", "arjun",
             "For each endpoint, arjun discovers parameters the docs do not mention — often the weak "
             "spots."),
            ("Send and tamper with requests", "postman",
             "Use Postman to build requests by hand, set auth headers, and read replies; or Burp to replay "
             "and change them."),
            ("Inspect the login token", "jwt_tool",
             "If the API uses a JWT, read and test it with jwt_tool — many APIs validate tokens poorly."),
            ("Test for injection and SSRF", "sqlmap",
             "Test parameters with sqlmap, and if an input makes the server fetch a URL, try ssrfmap with a "
             "saved request."),
        ],
        "safety": "Test only an API you own or are authorized to test. Keep real tokens private.",
        "see_also_labs": ["vampi", "dvga", "juice-shop", "crapi"],
    },
}

# What a student types -> a playbook key.
PLAYBOOK_ALIASES: dict[str, str] = {a: name for name, e in PLAYBOOKS.items() for a in e.get("aliases", [])}


def resolve_playbook(text: str) -> str | None:
    """Which methodology playbook the student means, or None. Longest alias wins; word-boundary
    matched so a short alias never fires inside another word."""
    low = (text or "").lower()
    for alias, name in sorted(PLAYBOOK_ALIASES.items(), key=lambda kv: len(kv[0]), reverse=True):
        if re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", low):
            return name
    return None


def render_playbook(name: str, target: str | None = None) -> str:
    """The full step-by-step playbook as plain text, with each step pointing at a tool lesson."""
    entry = PLAYBOOKS.get(name) or PLAYBOOKS.get(PLAYBOOK_ALIASES.get(name, ""), None)
    if entry is None:
        names = ", ".join(sorted(PLAYBOOKS))
        return "I do not have a playbook for that yet. Playbooks I can walk you through: " + names + "."
    target = (target or DEFAULT_TARGET).strip() or DEFAULT_TARGET
    lines = ["=== Playbook: " + entry["title"] + " ===", ""]
    lines.append("What this is: " + entry.get("concept", ""))
    lines.append("")
    lines.append("New to this? Follow the steps in order; for any step, ask 'explain <tool>' to get its "
                 "full lesson and ready-to-run commands.")
    lines.append("")
    for i, (phase, tool, guidance) in enumerate(entry.get("steps", []), 1):
        tag = "  (start here)" if i == 1 else ""
        lines.append("  " + str(i) + ") " + phase + tag)
        if tool:
            lines.append("     Tool: " + tool + "   (ask 'explain " + tool + "')")
        lines.append("     -> " + _fill(guidance, target))
        lines.append("")
    tools = [t for _, t, _ in entry.get("steps", []) if t]
    if tools:
        lines.append("Tools in this playbook: " + ", ".join(dict.fromkeys(tools)))
    labs = entry.get("see_also_labs") or []
    if labs:
        lines.append("Practise it safely in a lab first: " + ", ".join(labs)
                     + "  (ask 'set up " + labs[0] + "')")
    if entry.get("safety"):
        lines.append("")
        lines.append("Safety: " + entry["safety"])
    return "\n".join(lines).rstrip()

# Catalog entries that are mechanisms, not tools a student is taught about. resolve_tool skips them.
_META_HANDLERS = {"teach_tool", "setup_lab", "run_macro", "define_macro", "study_app"}

_TEACH_VERBS = re.compile(
    r"\b(explain|teach|learn|tutorial|walk\s+me\s+through|walkthrough|how\s+(?:do|can|would)\s+i|"
    r"how\s+to|what\s+(?:is|are|does)|ways?\s+to|show\s+me\s+how|guide\s+to|usage\s+of|examples?\s+of|"
    r"cheat\s*sheet|options?\s+(?:for|of)|flags?\s+(?:for|of)|help\s+with|methodology|workflow|"
    r"step[-\s]by[-\s]step|playbook|where\s+do\s+i\s+start)\b",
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
    lab = resolve_lab(s)
    if lab:
        return "lab:" + lab, ""
    play = resolve_playbook(s)
    if play:
        return "playbook:" + play, extract_target(s)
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


# How to get a tool, where it differs from the safe generic below. Kept deliberately small and only
# where the fact is certain, so no package name is ever invented. Everything else uses _install_hint's
# honest generic (pre-installed on Kali/Parrot/Spectranox; otherwise the distro package or the tool's
# own page) — which never asserts an exact package name.
INSTALL: dict[str, str] = {
    "crtsh": "This is one of Spectranox OS's own commands — already built in, nothing to install. It is "
             "not a standard Kali or Parrot package.",
    "dorks": "This is one of Spectranox OS's own commands — already built in, nothing to install. It is "
             "not a standard Kali or Parrot package.",
    "wappalyzer": "This is one of Spectranox OS's own commands — already built in, nothing to install. It "
                  "is not a standard Kali or Parrot package.",
    "mobsf": "On Spectranox OS this is a built-in command ('mobsf start') — nothing to install. Elsewhere, "
             "MobSF runs as a container from its official image.",
    "postman": "A free app you download from the Postman website on any system. Spectranox OS already "
               "includes it as the 'postman' command.",
    "metasploit": "Already on Kali, Parrot and Spectranox OS. On a minimal system the Kali package is "
                  "metasploit-framework:  sudo apt install -y metasploit-framework .",
}
_INSTALL_GENERIC = ("Kali, Parrot and Spectranox OS come with this in their security tool set, so it is "
                    "usually already there — just run it. If a slim install is missing it, install it from "
                    "your system's package manager or the tool's official page.")


def _install_hint(name: str) -> str:
    """One honest line on how to get the tool, never inventing a package name."""
    return INSTALL.get(name, _INSTALL_GENERIC)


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
    lines.append("Getting it: " + _install_hint(name))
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
        play_titles = ", ".join(PLAYBOOKS[p]["title"].replace(", step by step", "") for p in PLAYBOOKS)
        return ("Ask me to explain any security tool and I will show what it is, its options, and example "
                "commands you can run. Tools I can teach include:\n  " + ", ".join(sorted(TEACH))
                + "\n…and " + str(len(names)) + " in total.\n\nI can also:\n"
                "  - set up practice labs: " + ", ".join(sorted(LABS)) + "\n"
                "  - walk you through a whole method (a 'playbook'): " + play_titles + "\n\n"
                "For example: \"explain nmap\", \"how do I do an nmap scan to skillsuprise.com\", "
                "\"how do I install DVWA in Docker\", or \"how do I test a website\".")
    topic = _explicit_topic(q)
    if topic and topic.startswith("lab:"):
        return render_lab(topic[4:], _os_hint(q))
    if topic:
        return render(topic, extract_target(q), cat)
    lab = resolve_lab(q)
    if lab:
        return render_lab(lab, _os_hint(q))
    play = resolve_playbook(q)
    if play:
        return render_playbook(play, extract_target(q))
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
