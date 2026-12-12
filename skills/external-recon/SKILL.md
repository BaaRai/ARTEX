---
name: external-recon
description: Invoke this skill when mapping a target organization's full external attack surface from little or no starting knowledge — company/subsidiary discovery, ASN/CIDR and reverse-whois pivoting, subdomain enumeration (passive OSINT, brute force, permutation), live-host/port discovery, cloud asset and GitHub secret-leak discovery, and subdomain-takeover checks.
trigger: external recon, subdomain enumeration, asn enumeration, shodan, censys, amass, subfinder, httpx, waybackurls, github leaks, cloud recon, attack surface, passive recon, certificate transparency, crt.sh, fofa, favicon hash, reverse ip lookup, autonomous system, ip range, asset discovery, recon methodology, pentesting methodology
---

# External Recon Methodology

Complete external attack surface discovery pipeline — from zero knowledge of a target to a fully enumerated asset list ready for vulnerability assessment.

**Boundary**: this is asset-discovery recon, not exploitation. It stops at "here is the live, in-scope surface" (and,
for Phase 9/subdomain-takeover and Phase 5/public-bucket checks, "here is a misconfiguration that is itself the
finding"). Hand the enumerated live hosts off to the matching exploitation skill: **api-recon**→**api-security** for
API/web app surfaces, **network-services-pentesting** for non-HTTP services found during port scanning,
**active-directory-attacks** if an exposed AD-related service (LDAP/Kerberos/SMB) turns up, **brute-force** for any
credential-testing against a discovered login surface, and **dns-recon**/**active-recon** for
the narrower companion recon tasks this file's phases reference. Phase 10's `nuclei` run is template-matching
triage, not confirmed exploitation — treat its hits the same way: a lead for the matching exploitation skill, not a
finished finding. This repo already has a dedicated **bbot-recon** skill for orchestrating bbot itself — use that
for bbot specifics and treat the bbot commands below as this file's own quick-reference copy, not a duplicate
authority.

**Environment note on tool availability**: ARTEX's container has **no Go toolchain confirmed present**. `httpx`,
`subfinder`, `katana`, `ffuf`, `dalfox`, `sqlmap`, `nuclei` (with templates), and `bbot` are pre-installed and can be
invoked directly — skip their install steps below. `amass` and `gobuster` are confirmed **not** pre-installed, and
neither is anything else below shown with a `go install ...@latest` line (naabu, massdns, shuffledns, puredns, dnsx,
gau, alterx, assetfinder, gowitness, EyeWitness, Aquatone, masscan, TruffleHog, Gitleaks, Nosey Parker, ggshield's
non-pip path, dnsrecon's Go-adjacent cousins, VHostScan, wfuzz, brutespray) — don't assume `go install`/`snap
install` will work for these; fetch a prebuilt release binary via `curl`/`wget`, or use `pip`/`git clone` where the
tool is actually Python-based (`cloud_enum`, `dnsgen`, `dnsrecon`, `ggshield`, several of the secret-scanners).
Where a pre-installed tool already covers the same role, prefer it over chasing a missing one: `ffuf` for vhost/dir
fuzzing instead of `gobuster`/`wfuzz`, `subfinder`+`httpx` for subdomain work instead of `amass`, `nmap` (confirmed
installed) for port scanning instead of `masscan`, Playwright (confirmed installed, see **playwright-cli**) for
screenshotting instead of `gowitness`/`EyeWitness`/`Aquatone`. Treat the heavier all-in-one frameworks (`reconFTW`,
`Recon-ng`, `reNgine`, `Osmedeus`) as optional/lower-priority — their install scripts pull large dependency trees
that may not fit this lean container; `bbot` (already installed) covers most of the same ground.

Several of the free passive-DNS/subdomain APIs referenced below (e.g. `sonar.omnisint.io`) are small
community-run endpoints that go offline without notice — **`sonar.omnisint.io` specifically is confirmed dead** (the
Rapid7 Project Sonar dataset backing it was pulled and the public instance was taken down; self-hosting the
successor `Crobat`/`SonarSearch` project is the only current option, see
[Cgboal/SonarSearch](https://github.com/Cgboal/SonarSearch)). Treat a 404/connection-refused from any of these free
APIs as "this source is currently dead," not a target-side signal — log it and move to the next source rather than
retrying.

---

## Phase 0: Scope Definition & Recon Pipeline Overview

Before starting, clarify scope: "everything belonging to company X" means you need companies + assets + domains + subdomains + IPs + cloud assets + leaked data.

### Modern 2025 Recon Pipeline (run in order)

```bash
# 1. Aggregate subdomains, cloud assets, code leaks, web findings in a single pass
bbot -t company.com -p subdomain-enum cloud-enum code-enum email-enum spider

# 2. Validate live HTTP(S) endpoints, fingerprint tech/favicon/ASN/JARM
httpx -l hosts.txt -sc -title -td -favicon -jarm -asn -jsonl -o httpx.jsonl

# 3. Crawl endpoints from JavaScript, forms, XHR/fetch traffic (essential for SPAs)
katana -list live_hosts.txt -jc -js-crawl -kf all -xhr -fx -jsonl -o katana.jsonl

# 4. Port scan validated live set only (reduce noise)
naabu -list live_hosts.txt -top-ports 1000 -exclude-cdn -json -o naabu.jsonl

# 5. Template-based vuln checks against validated live hosts
nuclei -list live_hosts.txt -as -jsonl -o nuclei.jsonl

# 6. Screenshot interesting hosts (expensive — do after narrowing)
httpx -l interesting_hosts.txt -ss -jsonl -o httpx-screenshots.jsonl
```

Keep every phase in JSONL to diff re-runs after new credentials or footholds are obtained.

---

## Phase 1: Asset Discovery (Company & IP Ranges)

### 1.1 Corporate Structure — Acquisitions & Subsidiaries

Find all companies in scope before enumerating assets:

- **Crunchbase**: https://www.crunchbase.com — search company → click "acquisitions"
- **Wikipedia**: search company → acquisitions section
- **SEC/EDGAR filings**: investor relations pages for public companies
- **Companies House** (UK): https://find-and-update.company-information.service.gov.uk/
- **OpenCorporates**: https://opencorporates.com — global corporate trees and subsidiaries
- **GLEIF LEI database**: https://www.gleif.org — legal entity identifiers

### 1.2 ASN Enumeration (IP Range Discovery)

An Autonomous System Number (ASN) maps to IP blocks owned by the organization.

**Lookup tools:**
- https://bgp.he.net — search by company name, IP, or domain
- https://bgpview.io
- https://ipinfo.io
- http://asnlookup.com — free API
- http://ipv4info.com — IP and ASN from domain

**Regional RIRs:**
- AFRINIC (Africa): https://www.afrinic.net
- ARIN (North America): https://www.arin.net
- APNIC (Asia): https://www.apnic.net
- LACNIC (Latin America): https://www.lacnic.net
- RIPE NCC (Europe): https://www.ripe.net

**Amass ASN discovery:**
```bash
amass intel -org "Tesla"
amass intel -asn 8911,50313,394161
```

**BBOT (auto-aggregates ASNs at scan end):**
```bash
bbot -t tesla.com -f subdomain-enum
# Output includes ASN table with CIDR blocks and org names
```

### 1.3 Reverse Whois (Loop Technique)

Mine WHOIS records for org names, addresses, emails, phones — then pivot to find additional assets by searching those fields in other WHOIS registries. This is recursive — apply to every new domain found.

**Free tools:**
- https://ip.thc.org/ — free web and API
- https://viewdns.info/reversewhois/
- https://domaineye.com/reverse-whois
- https://www.reversewhois.io

**Paid tools:**
- https://www.whoxy.com — free web, paid API
- https://securitytrails.com — API (not free)
- https://whoisfreaks.com — API (not free)
- https://www.domainiq.com
- http://reversewhois.domaintools.com

**Automated:**
```bash
# DomLink (requires whoxy API key)
# https://github.com/vysecurity/DomLink

# Amass reverse whois
amass intel -d tesla.com -whois
```

### 1.4 Tracker ID Pivoting

Shared Google Analytics, Adsense, or other tracker IDs across pages indicate same operator. Search shared trackers to find additional assets:

- **BuiltWith**: https://builtwith.com
- **Udon**: https://github.com/dhn/udon
- **Sitesleuth**: https://www.sitesleuth.io
- **Publicwww**: https://publicwww.com
- **SpyOnWeb**: http://spyonweb.com

### 1.5 Favicon Hash Pivoting

Find related domains/subdomains by searching for identical favicon hashes in Shodan/Censys.

**Compute favicon hash:**
```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

**Search Shodan by hash:**
```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
```

**Bulk favicon extraction:**
```bash
# favihash.py
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s

# httpx bulk favicon collection
httpx -l targets.txt -favicon
```

### 1.6 Shodan / Censys / SSL Pivoting

```bash
# Search by org name
shodan search org:"Tesla, Inc."

# Search TLS certs for org name (finds all hosts with that cert field)
ssl:"Tesla Motors"

# Search HTML content for unique copyright strings
shodan search http.html:"Copyright 2024 Target Corp"
```

**sslsearch**: https://github.com/HarshVaragiya/sslsearch — bulk TLS cert org-name search

### 1.7 Copyright / Unique String Search

Find a unique string embedded in the target's pages (copyright notice, internal code) and search for it:

```bash
shodan search http.html:"Unique Internal String"
# Also search Google, Bing, and other engines
```

### 1.8 Certificate Transparency — CRT Time Correlation

Certificate renewals via automated cron jobs (e.g., certbot every 10 days) create clusters of certificates issued at similar times. Use CT logs to discover related domains:

- https://crt.sh
- https://certspotter.com
- https://search.censys.io
- https://chaos.projectdiscovery.io + chaos-client

```bash
# crt.sh API query for all subdomains
crt(){
  curl -s "https://crt.sh/?q=%25.$1" \
   | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
   | sort -u
}
crt tesla.com
```

### 1.9 Passive DNS / Historical DNS

Find forgotten records that still resolve or are takeover candidates:

- https://securitytrails.com — subdomain history, IP history
- https://community.riskiq.com — PassiveTotal
- https://www.domaintools.com/products/iris
- https://www.farsightsecurity.com/solutions/dnsdb

### 1.10 Reverse DNS on IP Ranges

```bash
dnsrecon -r <DNS_RANGE> -n <IP_DNS>
dnsrecon -d facebook.com -r 157.240.221.35/24   # Use target's DNS
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1        # Cloudflare resolver
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8        # Google resolver
```

For large ranges use massdns or dnsx:
- **massdns**: https://github.com/blechschmidt/massdns
- **dnsx**: https://github.com/projectdiscovery/dnsx
- Online: http://ptrarchive.com

### 1.11 DMARC Subdomain Discovery

Domains sharing DMARC records often belong to the same organization:

- https://dmarc.live/info/google.com
- https://github.com/Tedixx/dmarc-subdomains
- **spoofcheck**: https://github.com/BishopFox/spoofcheck
- **dmarcian**: https://dmarcian.com

### 1.12 Passive Subdomain Takeover (Cloud IP Pivoting)

Spawn cloud VMs and check if abandoned DNS records point to the new IP:

- Spawn DigitalOcean VM → get IPv4 → search VirusTotal for subdomain records pointing to it
- Reference: https://kmsec.uk/blog/passive-takeover/

---

## Phase 2: Domain Enumeration

### 2.1 Zone Transfer Attempt

Always try — misconfigured DNS servers leak the full zone:

```bash
dnsrecon -a -d tesla.com
```

### 2.2 OSINT Subdomain Enumeration (Passive)

Configure API keys in each tool for maximum coverage.

**BBOT (recommended — broadest passive coverage):**
```bash
bbot -t tesla.com -f subdomain-enum               # Active + passive
bbot -t tesla.com -f subdomain-enum -rf passive   # Passive only
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .  # + port scan + screenshots
```

**Amass:**
```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com
```

**subfinder:**
```bash
./subfinder-linux-amd64 -d tesla.com [-silent]
```

**findomain:**
```bash
./findomain-linux -t tesla.com [--quiet]
```

**OneForAll:**
```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

**assetfinder:**
```bash
assetfinder --subs-only <domain>
```

**theHarvester (multi-source):**
```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, otx, projectdiscovery, rapiddns, rocketreach, securityTrails, threatcrowd, threatminer, urlscan, virustotal, yahoo, zoomeye"
```

**Free APIs (curl-accessible, treat each as possibly offline — see environment note above):**
```bash
# IP.THC.ORG
curl https://ip.thc.org/tesla.com

# Sonar/Omnisint — CONFIRMED DEAD, public instance taken offline after Rapid7 pulled dataset access; skip this one
# curl https://sonar.omnisint.io/subdomains/tesla.com | jq -r ".[]"

# JLDC (unverified — check it responds before relying on it)
curl https://jldc.me/anubis/subdomains/tesla.com | jq -r ".[]"

# RapidDNS
rapiddns(){ curl -s "https://rapiddns.io/subdomain/$1?full=1" | grep -oE "[\.a-zA-Z0-9-]+\.$1" | sort -u; }
rapiddns tesla.com

# crt.sh
crt(){ curl -s "https://crt.sh/?q=%25.$1" | grep -oE "[\.a-zA-Z0-9-]+\.$1" | sort -u; }
crt tesla.com
```

**GAU — URL history mining:**
```bash
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

**JS file subdomain scraping:**
```bash
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f 1
```

**chaos.projectdiscovery.io** — free dataset of all bug-bounty-program subdomains:
- https://chaos.projectdiscovery.io
- https://github.com/projectdiscovery/chaos-public-program-list

**securitytrails.com** — free API for subdomains and IP history

### 2.3 DNS Brute Force

**Wordlists:**
- https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056
- https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt
- https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS

**Trusted resolver lists:**
- https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt
- Validate with **dnsvalidator**: https://github.com/vortexau/dnsvalidator

**Brute-force tools:**

```bash
# massdns — fastest, prone to false positives
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt

# gobuster
gobuster dns -d mysite.com -t 50 -w subdomains.txt

# shuffledns (massdns wrapper, handles wildcards)
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt

# puredns (massdns wrapper)
puredns bruteforce all.txt domain.com

# aiodnsbrute (async)
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### 2.4 Permutation / Mutation (Second Brute Force Round)

Generate permutations of discovered subdomains to find more:

```bash
# dnsgen
cat subdomains.txt | dnsgen -

# goaltdns
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt

# gotator
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]

# altdns
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3

# dmut (brute-forces results, no wildcard support)
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt

# alterx
alterx -list subdomains.txt -enrich -o alterx-out.txt

# regulator (smart — extracts patterns from found subdomains)
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid

# subzuf (DNS-response-guided fuzzer)
echo www | subzuf facebook.com
```

### 2.5 VHost Enumeration

When an IP serves multiple virtual hosts, fuzz the Host header to discover hidden vhosts:

```bash
# ffuf with auto-calibration (preferred)
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac

# wfuzz
wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt \
  --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

# gobuster vhost
gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

# VHostScan
VHostScan -t example.com

# HostHunter (OSINT-based VHost discovery)
# https://github.com/SpiderLabs/HostHunter
```

### 2.6 CORS Brute Force

Some endpoints reveal valid subdomains via CORS Allow-Origin reflection:

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 \
  -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### 2.7 Subdomain Monitoring

Monitor Certificate Transparency logs for new subdomains in real time:

- **sublert**: https://github.com/yassineaboukir/sublert

---

## Phase 3: IP Enumeration & Port Scanning

### 3.1 Collect All IPs

- DNS-resolve all found domains and subdomains
- Collect historical IPs from SecurityTrails to find CloudFlare bypass candidates
- Use **hakip2host** to pivot from IP → domains: https://github.com/hakluke/hakip2host

### 3.2 Port Scanning

Skip CDN IPs — scan only direct IPs:

```bash
# masscan — fastest for large ranges
masscan -p80,443,8080,8443 10.0.0.0/8 --rate=10000

# nmap
nmap -sV -sC -p- --open -T4 <target>

# naabu (projectdiscovery)
naabu -list live_hosts.txt -top-ports 1000 -exclude-cdn -json -o naabu.jsonl

# Shodan (passive — no active scan)
shodan host <ip>
shodan search "net:8.8.8.0/24"
```

---

## Phase 4: Web Server Discovery & Fingerprinting

### 4.1 Probe for Live Web Servers

```bash
# httprobe
cat /tmp/domains.txt | httprobe
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443

# httpx (preferred — more features)
httpx -l domains.txt -sc -title -td -favicon -jarm -asn -jsonl -o httpx.jsonl

# fprobe
cat domains.txt | fprobe
```

### 4.2 Web Screenshots (Visual Triage)

Take screenshots of all live web servers — visually triage for interesting/anomalous endpoints:

```bash
# gowitness
gowitness file -f live_hosts.txt --screenshot-path ./screenshots/

# EyeWitness
python3 EyeWitness.py -f live_hosts.txt --web

# Aquatone
cat live_hosts.txt | aquatone -out ./aquatone/

# webscreenshot
python webscreenshot.py -i live_hosts.txt -o screenshots/
```

**eyeballer** — ML model to classify screenshots by vulnerability likelihood:
https://github.com/BishopFox/eyeballer

### 4.3 Web Crawling & Endpoint Extraction

```bash
# katana — best for SPAs and JS-heavy apps
katana -list live_hosts.txt -jc -js-crawl -kf all -xhr -fx -jsonl -o katana.jsonl

# GAU — historical URLs from Wayback, OTX, Common Crawl
gau tesla.com

# Waybackurls
waybackurls tesla.com | sort -u

# Authenticated crawl (attach to existing browser session)
google-chrome --remote-debugging-port=9222
katana -headless -list live_hosts.txt \
  -cwu ws://127.0.0.1:9222/devtools/browser/<id> \
  -xhr -fx -jc -jsonl -o katana-auth.jsonl
```

---

## Phase 5: Cloud Asset Discovery

### 5.1 Generate Target Keyword List

Combine: company name, domain name, subdomain names, known product names, abbreviations.

Example for a crypto company: `["crypto", "wallet", "dao", "company-domain", "subdomain"]`

### 5.2 Bucket / Cloud Storage Enumeration

**Wordlists for bucket names:**
- https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt
- https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt
- https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt

**Tools:**
```bash
# cloud_enum — checks AWS S3, Azure Blob, GCP Storage
python3 cloud_enum.py -k target -k targetcorp -k target-dev

# CloudScraper
python3 CloudScraper.py -l keywords.txt

# cloudlist (projectdiscovery)
cloudlist -config cloudlist.yaml -silent | httpx -silent

# S3Scanner
python3 s3scanner.py --bucket-file keywords.txt
```

Look beyond S3: Azure Blob containers, GCP buckets, Firebase, Heroku, Azure Functions, Lambda URLs, API Gateways.

---

## Phase 6: Email Harvesting

### 6.1 Email Discovery Tools

```bash
# theHarvester
theHarvester -d tesla.com -b "google, bing, hunter, linkedin"

# hunter.io API (free tier)
curl "https://api.hunter.io/v2/domain-search?domain=tesla.com&api_key=KEY"
```

**Other services:**
- https://hunter.io — free API tier
- https://app.snov.io — free version
- https://minelead.io — free version

Emails are useful for: brute-forcing web logins, SSH, phishing campaigns, OSINT on personnel.

---

## Phase 7: Credential & Secret Leak Discovery

### 7.1 Credential Leak Databases

- https://leak-lookup.com
- https://www.dehashed.com

### 7.2 GitHub / GitLab Secret Scanning

**Scanning tools:**

| Tool | Command |
|------|---------|
| TruffleHog v3 | `trufflehog github --org <ORG> --results=verified --include-wikis --issue-comments --pr-comments --gist-comments` |
| Gitleaks v8 | `gitleaks detect --source <repo> --log-opts="--all"` |
| Nosey Parker | `noseyparker scan --datastore np.db <path>` then `noseyparker report --datastore np.db` |
| ggshield | `ggshield secret scan repo <path-or-url>` |
| gitGraber | real-time GitHub monitoring |
| GitDorker | GitHub dork automation |

**Where secrets leak in GitHub:**
- Repository files in default AND non-default branches
- Full git history (clone and run `git log -p --all`)
- Issues, PRs, comments, descriptions
- GitHub Actions logs and artifacts
- Wikis and release assets
- Gists

**Org-wide scanning — TruffleHog:**
```bash
export GITHUB_TOKEN=<token>
trufflehog github --org Target --results=verified \
  --include-wikis --issue-comments --pr-comments --gist-comments
```

**Org-wide scanning — Gitleaks via gh CLI:**
```bash
gh repo list Target --limit 1000 --json nameWithOwner,url \
| jq -r '.[].url' | while read -r r; do
  tmp=$(mktemp -d); git clone --depth 1 "$r" "$tmp" && \
  gitleaks detect --source "$tmp" -v || true; rm -rf "$tmp"
done
```

**Nosey Parker over monorepo checkout:**
```bash
noseyparker scan --datastore np.db org/ && noseyparker report --datastore np.db
```

**ggshield full history:**
```bash
ggshield secret scan path -r .
ggshield secret scan repo <path-or-url>
```

**Note:** GitHub's REST code search API does not support regex — use the web UI for regex searches, or clone and scan locally for thoroughness.

### 7.3 GitHub Dorks

Search GitHub for secrets using these patterns (prefix with `org:Target` for org-scoped searches):

**Modern token prefixes:**
- GitHub tokens: `ghp_` `gho_` `ghu_` `ghs_` `ghr_` `github_pat_`
- Slack tokens: `xoxb-` `xoxp-` `xoxa-` `xoxs-` `xoxc-` `xoxe-`
- AWS: `AWS_ACCESS_KEY_ID` `AWS_SECRET_ACCESS_KEY` `aws_session_token`
- Cloud: `GOOGLE_API_KEY` `AZURE_TENANT_ID` `AZURE_CLIENT_SECRET`
- AI: `OPENAI_API_KEY` `ANTHROPIC_API_KEY`

**Key file-targeting dorks:**
```
filename:.env DB_USERNAME NOT homestead
filename:.env MAIL_HOST=smtp.gmail.com
filename:.bash_history
filename:.bash_profile aws
filename:.bashrc password
filename:.git-credentials
filename:.npmrc _auth
filename:.netrc password
filename:.pgpass
filename:.s3cfg
filename:wp-config.php
filename:settings.py SECRET_KEY
filename:config.json auths
filename:id_rsa
filename:id_dsa
extension:pem private
extension:ppk private
extension:sql mysql dump password
extension:env
extension:cfg
```

**Content-targeting dorks:**
```
org:Target "AWS_ACCESS_KEY_ID"
org:Target "aws_access_key"
org:Target "aws_secret_key"
org:Target "S3_BUCKET"
org:Target "bucket_name"
"access_token"
"api_key"
"client_secret"
"private_key"
"database_password"
"connectionstring"
"oauth_token"
SECRET_KEY_BASE=
AWS_SECRET_ACCESS_KEY
xoxp OR xoxb OR xoxa
```

**Automation tools:**
- **GitDorker**: https://github.com/obheda12/GitDorker
- **github-dorks**: https://github.com/techgaun/github-dorks
- **Leakos**: https://github.com/carlospolop/Leakos (download all org repos + run gitleaks)

### 7.4 Wide Source Code Search (Cross-Platform)

Search for leaked secrets or vulnerability patterns across millions of repositories:

| Platform | URL | Notes |
|----------|-----|-------|
| SourceGraph | https://sourcegraph.com/search | Millions of repos, regex support, free tier |
| GitHub Search | https://github.com/search | Regex support, size limits on indexed files |
| GitHub Code Search | https://cs.github.com | Alternative GitHub search interface |
| GitLab Advanced Search | https://docs.gitlab.com/ee/user/search/advanced_search.html | GitLab projects, regex |
| SearchCode | https://searchcode.com | Millions of projects |
| Sourcebot | https://www.sourcebot.dev | Open source, self-hosted |

**Warning:** When scanning repos with `git log -p`, always check all branches — other branches may contain secrets not visible on the default branch.

### 7.5 Paste Site Scanning

```bash
# Pastos — searches 80+ paste sites simultaneously
# https://github.com/carlospolop/Pastos
python3 pastos.py -q "target.com"
```

### 7.6 Google Dorks

```bash
# Gorks — run the full google-hacking-database
# https://github.com/carlospolop/Gorks
# Note: Google will rate-limit/block bulk automated searches

# Best manual dorks for quick wins:
site:target.com filetype:sql
site:target.com filetype:env
site:target.com inurl:admin
site:target.com "index of"
site:target.com "api_key" OR "apikey" OR "api key"
```

Full database: https://www.exploit-db.com/google-hacking-database

---

## Phase 8: Open Source Code Review

If the target has public code repositories, analyze them for vulnerabilities:

**Static analysis by language** — use language-specific SAST tools.

**Free public repo scanners:**
- **Snyk**: https://app.snyk.io — scans public repos for known vulnerable dependencies and code issues

---

## Phase 9: Subdomain Takeover Assessment

### 9.1 Domain Takeover

Check if the company lost ownership of a domain they're still referencing. Register it (if cheap) and report.

### 9.2 Subdomain Takeover

Check all subdomains for CNAME records pointing to unclaimed cloud services:

- S3 buckets (NoSuchBucket response)
- GitHub Pages (404 on github.io)
- Heroku apps (no-such-app.heroku.com)
- Azure (azurewebsites.net, cloudapp.net)
- Fastly, Pantheon, Shopify, etc.

If a subdomain points to an S3 bucket, always check bucket permissions for public read/write.

---

## Phase 10: Vulnerability Scanning

After full enumeration, run automated scanners against the validated live set:

```bash
# Nuclei — template-based, low false-positive rate
nuclei -list live_hosts.txt -as -jsonl -o nuclei.jsonl

# Authenticated nuclei run (after obtaining session)
# nuclei-auth.yaml:
# static:
#   - type: cookie
#     domains: [app.company.com]
#     cookies: [{key: session, value: <SESSION_COOKIE>}]
nuclei -l live_hosts.txt -auth nuclei-auth.yaml -jsonl -o nuclei-auth.jsonl

# Nessus / OpenVAS — for hosts not behind CDN
# brutespray — brute-force discovered services
brutespray --file nmap.xml --threads 5 --concurrency 25
```

---

## Full Recon Automation Frameworks

For end-to-end pipeline automation:

| Framework | URL | Notes |
|-----------|-----|-------|
| Recon-ng | Built-in | Modular Python framework |
| reNgine | https://github.com/yogeshojha/rengine | Web UI, workflows |
| Osmedeus | https://github.com/j3ssie/Osmedeus | Workflow engine |
| reconFTW | https://github.com/six2dez/reconftw | Shell script, comprehensive |
| BBOT | https://github.com/blacklanternsecurity/bbot | Python, modular, actively maintained |

---

## Recon Checklist (Full Scope)

1. **Companies**: All acquisitions/subsidiaries in scope identified
2. **ASNs**: IP ranges mapped via bgp.he.net / BBOT
3. **Reverse Whois**: Additional domains found via org name, registrant email
4. **Domains**: All root domains for all in-scope companies
5. **Subdomains**: OSINT + brute force + permutations + VHosts + CORS
6. **IPs**: All IPs resolved, CDNs excluded, historical IPs checked
7. **Ports**: All non-CDN IPs port-scanned
8. **Web Servers**: Live HTTP/S endpoints probed, screenshotted
9. **Cloud Assets**: S3/Azure Blob/GCP buckets enumerated for company keywords
10. **Emails**: Harvested via theHarvester/hunter.io for phishing/brute-force
11. **Credential Leaks**: dehashed/leak-lookup queried
12. **GitHub/Source Leaks**: TruffleHog/Gitleaks across org repos + dorks
13. **Paste Sites**: Pastos run against company keywords
14. **Google Dorks**: Key queries from GHDB run
15. **Subdomain Takeovers**: All CNAMEs checked for unclaimed cloud services
16. **Bucket Permissions**: All discovered buckets checked for public access
17. **Vuln Scan**: Nuclei + service-specific checks on validated live hosts

---

## Key Tool Reference

| Tool | Purpose | Install |
|------|---------|---------|
| amass | ASN, subdomain, whois enumeration | `go install github.com/owasp-amass/amass/v4/...@latest` |
| subfinder | Passive subdomain discovery | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| httpx | HTTP probing, fingerprinting | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| katana | Web crawling, JS endpoint extraction | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| nuclei | Template-based vulnerability scanning | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| naabu | Port scanning | `go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest` |
| BBOT | All-in-one recon framework | `pip install bbot` |
| shuffledns | Wildcard-aware DNS brute force | `go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest` |
| massdns | High-performance DNS resolver | Build from source |
| puredns | DNS brute force + wildcard handling | `go install github.com/d3mondev/puredns/v2@latest` |
| alterx | Subdomain permutation generator | `go install github.com/projectdiscovery/alterx/cmd/alterx@latest` |
| dnsx | DNS toolkit | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| gau | Historical URL fetching | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| trufflehog | Secret scanning in git repos | `pip install trufflehog` or binary release |
| gitleaks | Secret scanning | Binary from GitHub releases |
| noseyparker | High-throughput secret scanning | Binary from GitHub releases |
| ggshield | GitGuardian CLI, CI/pre-commit | `pip install ggshield` |
| ffuf | HTTP fuzzer (VHosts, paths) | `go install github.com/ffuf/ffuf/v2@latest` |
| gobuster | DNS/VHost/directory brute force | `go install github.com/OJ/gobuster/v3@latest` |
| assetfinder | Related domain/subdomain discovery | `go install github.com/tomnomnom/assetfinder@latest` |
| cloud_enum | Cloud asset enumeration (AWS/Azure/GCP) | `pip install cloud-enum` |
| gowitness | Web screenshots | `go install github.com/sensepost/gowitness@latest` |
| EyeWitness | Web screenshots + report | Python, GitHub |

---

## References

- HackTricks External Recon Methodology: https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology
- Bug Hunter's Methodology v4.0 by @Jhaddix: https://www.youtube.com/watch?v=p4JgIu1mceI
- Subdomain Enumeration Tool Face-Off: https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off
- TruffleHog v3: https://github.com/trufflesecurity/trufflehog
- Keeping secrets out of public repositories (GitHub Blog): https://github.blog/news-insights/product-news/keeping-secrets-out-of-public-repositories/
- Trickest Full Subdomain Discovery Workflow: https://trickest.com/blog/full-subdomain-discovery-using-workflow/
- ProjectDiscovery Authenticated Scans: https://docs.projectdiscovery.io/opensource/nuclei/authenticated-scans
