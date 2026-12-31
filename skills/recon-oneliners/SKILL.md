---
name: recon-oneliners
description: "Invoke this skill for fast authorized recon: curated one-liners and pipelines for subdomain/DNS enumeration, HTTP probing, port scanning, URL/JS collection, parameter discovery, content fuzzing, TLS/certificate recon, cloud storage checks, OSINT and screenshots, with safe defaults and rate limits."
---

# Recon one-liners

Authorized targets only. Use these one-liners as building blocks inside the worker; prefer the kit custom tools (`dns_lookup`, `subfinder_enum`, `httpx_probe`, `nmap_scan`, `ffuf_fuzz`, `tls_inspect`, `robots_sitemap`, `tech_fingerprint`) when you want validated output and a realistic User-Agent.

## References

- `references/oneliners.md` — full categorized collection with tool availability notes, safe defaults and examples.
- `${SKILL_DIR}/references/oneliners.md` — resolved absolute path inside the worker.

## Rules

1. Confirm target scope before running any command; keep concurrency/rate low (`httpx -rl`, `ffuf -rate`, `nuclei -rl`).
2. Use a consistent realistic `User-Agent`; avoid default scanner signatures where stealth matters.
3. Prefer passive/low-touch first (DNS, certificates, archive URLs, JS files), then active probing.
4. Save raw outputs inside the task workspace with timestamps; record important results as ARTEX facts with exact evidence.
5. Never pipe untrusted remote content into a shell, never run destructive scans, and respect program rate limits and WAF blocks.
6. Tools in the ARTEX worker image include `subfinder`, `httpx`, `katana`, `nuclei`, `ffuf`, `dalfox`, `nmap`, `dig`, `whois`, `openssl`, `curl`, `jq`, `python3`; others (gau, waybackurls, dnsx, amass, massdns) may be absent — check `command -v` first.
