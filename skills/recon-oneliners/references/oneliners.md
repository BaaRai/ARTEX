# Recon one-liners (authorized targets only)

Check tool availability first: `for t in subfinder httpx katana nuclei ffuf dalfox nmap dig whois openssl curl jq python3; do command -v "$t" >/dev/null && echo "ok $t" || echo "missing $t"; done`.

Use a consistent realistic User-Agent and keep rate limits conservative. Save outputs in the task workspace.

## 1. Subdomain and DNS recon

```bash
# Passive subdomains
subfinder -d example.com -silent | tee subs.txt

# Resolve and probe live hosts (HTTP/HTTPS, status, title, tech)
cat subs.txt | httpx -silent -status-code -title -tech-detect -web-server -H "User-Agent: Mozilla/5.0"

# DNS records (kit tool dns_lookup also works)
for t in A AAAA CNAME MX NS TXT SOA SRV; do echo "== $t"; dig +short -type "$t" example.com; done

# Zone transfer check (authorized nameservers only)
dig AXFR example.com @ns1.example.com

# Wildcard DNS check
dig +short "random-$(date +%s).example.com"

# Reverse DNS / PTR
dig -x 203.0.113.10 +short

# CNAME chain / takeover candidate review
dig +short CNAME sub.example.com
```

## 2. HTTP probing and screenshots

```bash
# Probe hosts with realistic UA and JSON output
cat subs.txt | httpx -silent -json -status-code -title -tech-detect -web-server -cdn -H "User-Agent: Mozilla/5.0"

# Single URL headers + security header audit
curl -sS -D - -o /dev/null -A "Mozilla/5.0" https://example.com | sed -n '1,40p'

# robots.txt and sitemap
curl -sS -A "Mozilla/5.0" https://example.com/robots.txt
curl -sS -A "Mozilla/5.0" https://example.com/sitemap.xml | head -50

# Redirect chain
curl -sS -IL -A "Mozilla/5.0" https://example.com | rg -i '^(HTTP/|location:)'

# TLS certificate and protocol details
echo | openssl s_client -connect example.com:443 -servername example.com 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```

## 3. Ports and services

```bash
# Fast TCP connect scan (top ports)
nmap -Pn -sT --top-ports 1000 --max-retries 1 -T3 example.com

# Full TCP scan (authorized hosts only)
nmap -Pn -sT -p- --max-retries 1 -T3 --min-rate 500 example.com -oN nmap-full.txt

# Service/version detection on open ports
nmap -Pn -sT -sV --version-light -p 22,80,443,445,3389 example.com

# UDP top ports (slow; only with permission)
nmap -Pn -sU --top-ports 50 example.com
```

## 4. URLs, JS and parameters

```bash
# Crawl and collect URLs + JS
katana -u https://example.com -silent -d 3 -jc -kf all | tee urls.txt

# Filter interesting URLs
rg -i '(\?|\.js|\.json|\.xml|\.env|\.git|admin|debug|api|graphql|upload|redirect)' urls.txt | sort -u

# Extract JS files from a page
curl -sS -A "Mozilla/5.0" https://example.com | rg -o 'src="[^"]+\.js[^"]*"' | cut -d'"' -f2 | sort -u

# Find endpoints and secrets in JS bundles
for js in $(cat jsfiles.txt); do curl -sS -A "Mozilla/5.0" "$js"; done | rg -o '(/api/[A-Za-z0-9_/{}-]+|https?://[A-Za-z0-9./_-]+)' | sort -u

# Common paths (use bundled wordlists)
ffuf -u https://example.com/FUZZ -w /opt/wordlists/common.txt -mc 200,204,301,302,307,401,403 -rate 20 -s -H "User-Agent: Mozilla/5.0"

# API path discovery
ffuf -u https://example.com/FUZZ -w /opt/wordlists/api.txt -mc 200,204,301,302,307,401,403 -rate 20 -s -H "User-Agent: Mozilla/5.0"

# Parameter name fuzzing
ffuf -u 'https://example.com/search?FUZZ=test' -w /opt/wordlists/params.txt -mc all -fs 0 -rate 20 -s
```

## 5. Vulnerability leads (not proof)

```bash
# Nuclei lead scan with conservative rate and realistic UA
nuclei -u https://example.com -silent -duc -severity low,medium,high,critical -rl 20 -H "User-Agent: Mozilla/5.0"

# Reflected XSS lead check (dalfox)
dalfox url https://example.com/search?q=test --silent --user-agent "Mozilla/5.0"

# SQL injection check (bounded)
sqlmap -u "https://example.com/item?id=1" --batch --smart --level=1 --risk=1 --user-agent "Mozilla/5.0"

# GraphQL introspection
curl -sS -A "Mozilla/5.0" -H 'Content-Type: application/json' -d '{"query":"{__schema{types{name}}}"}' https://example.com/graphql | head -c 2000
```

## 6. Cloud and storage recon (authorized)

```bash
# Check public S3 bucket listing (authorized buckets only)
curl -sS -o /dev/null -w '%{http_code}\n' 'https://bucket-name.s3.amazonaws.com/?list-type=2'

# Check Azure Blob container public access
curl -sS -o /dev/null -w '%{http_code}\n' 'https://account.blob.core.windows.net/container?restype=container&comp=list'

# Check GCS bucket listing
curl -sS -o /dev/null -w '%{http_code}\n' 'https://storage.googleapis.com/bucket-name'

# Cloud metadata SSRF verification (only inside an authorized SSRF finding)
# curl -sS http://169.254.169.254/latest/meta-data/   (from the vulnerable server, not from your host)
```

## 7. Certificates and OSINT

```bash
# Certificate transparency lookup (if egress allows)
curl -sS 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u

# WHOIS summary
whois example.com | rg -i 'registrar|creation|updated|expiry|name server|status'

# DNS TXT records (SPF/DMARC/verification tokens)
dig +short TXT example.com
dig +short TXT _dmarc.example.com

# ASN / netblock hints from TLS or IP
whois 203.0.113.10 | rg -i 'netrange|cidr|orgname|netname'
```

## 8. Local source/secret recon

```bash
# Search a workspace for common secret patterns (use kit secret_scan for safer masking)
rg -n -i '(api[_-]?key|secret|password|passwd|token|private key|AKIA[0-9A-Z]{16})' /workspace

# Find interesting files in a repo
rg --files /workspace | rg -i '(\.env|\.git|config|backup|dump|\.sql|\.bak|id_rsa|\.pem|\.kdbx)'

# Git history secrets (if git repo in workspace)
git -C /workspace log --all -p | rg -n -i '(password|secret|token|api[_-]?key|AKIA[0-9A-Z]{16})' | head -100
```

## 9. Safe pipeline patterns

```bash
# Resolve -> probe -> nuclei with conservative pacing
subfinder -d example.com -silent | httpx -silent -H "User-Agent: Mozilla/5.0" | nuclei -silent -duc -rl 20 -H "User-Agent: Mozilla/5.0"

# Keep timestamps and evidence
OUT="recon-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$OUT"
subfinder -d example.com -silent > "$OUT/subs.txt"
httpx -l "$OUT/subs.txt" -silent -status-code -title -tech-detect -H "User-Agent: Mozilla/5.0" > "$OUT/live.txt"
```
