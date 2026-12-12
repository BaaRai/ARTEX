---
name: google-dorking
description: Invoke this skill when searching Google/GitHub/Shodan/Censys/FOFA with advanced operators to find exposed files, admin panels, leaked credentials, or sensitive data for a target domain or org, or when scanning GitHub/GitLab repos (via trufflehog/gitleaks/noseyparker/ggshield) for committed secrets.
trigger: google dork, google dorking, google hacking, search operators, filetype dork, site dork, inurl dork, intitle dork, osint google, exposed files, google recon, shodan dork, sensitive files google, github dork, github leak, trufflehog, gitleaks, secret scanning, source code search, censys, fofa, wide source search, noseyparker, ggshield, gitgraber
---

# Google Dorking & Source Code Secret Hunting Cheatsheet

Sources: https://rich-sec.github.io/secnotes/cheatsheets/googledorking.html | HackTricks GitHub Dorks & Leaks | HackTricks Wide Source Code Search

**Boundary**: this is dork/search-based recon and secret *discovery* — finding a leaked credential is not the same
as using it. A found secret is a lead: confirm it's live (where the engagement's rules allow a safe, non-destructive
check) and hand off based on what it unlocks — **active-directory-attacks** for AD/domain credentials,
**api-security** for an API key against a mapped API, **brute-force** if it's a partial/pattern lead rather than a
full credential, or straight into the finding report if it's an unambiguous exposed secret on its own (e.g. a
plaintext key committed to a public repo).

**Environment note**: `trufflehog`, `gitleaks`, `noseyparker`, `ggshield`, and the GitHub `gh` CLI are **not** on
ARTEX's confirmed-pre-installed list. `ggshield` is pip-installable (`pip install ggshield`) and works as shown.
`trufflehog`/`gitleaks`/`noseyparker` ship as Go release binaries — fetch the appropriate release tarball with
`curl`/`wget` (git/curl/wget are confirmed installed) rather than assuming a `go install` toolchain is present (it
isn't confirmed either). `gh` likewise needs its own binary release fetched the same way, or substitute plain
`git clone` + local `gitleaks`/`trufflehog filesystem` scans where an org-wide `gh repo list` loop isn't available.

---

## Core Google Search Operators

| Operator | Purpose | Example |
|----------|---------|---------|
| `"phrase"` | Exact phrase match | `"admin panel"` |
| `filetype:` | Filter by file type | `filetype:pdf confidential` |
| `site:` | Restrict to domain | `site:target.com` |
| `-site:` | Exclude domain | `pentest -site:example.com` |
| `intitle:` | Term in page title | `intitle:"index of"` |
| `inurl:` | Term in URL | `inurl:admin` |
| `intext:` | Term in page body | `intext:"password"` |
| `cache:` | Google cached version | `cache:target.com` |
| `link:` | Pages linking to URL | `link:target.com` |
| `related:` | Similar sites | `related:target.com` |

---

## Bug Bounty Google Dork Patterns

### Exposed Configuration & Credentials
```
site:target.com filetype:env
site:target.com filetype:config
site:target.com filetype:xml inurl:config
site:target.com "DB_PASSWORD" OR "API_KEY" OR "SECRET"
site:target.com inurl:".git"
```

### Admin & Login Panels
```
site:target.com inurl:admin
site:target.com intitle:"admin login"
site:target.com inurl:login filetype:php
site:target.com intitle:"dashboard" inurl:admin
```

### Exposed Files & Directories
```
site:target.com intitle:"index of"
site:target.com filetype:log
site:target.com filetype:bak
site:target.com filetype:sql
site:target.com filetype:xls OR filetype:xlsx
```

### API Keys & Tokens
```
site:target.com inurl:api_key
site:target.com "apikey" OR "api_key" OR "access_token"
site:github.com "target.com" "api_key"
site:pastebin.com "target.com" password
```

### Subdomains & Infrastructure
```
site:*.target.com
site:*.target.com -site:www.target.com
site:target.com inurl:dev OR inurl:staging OR inurl:test
```

### Sensitive Documents
```
site:target.com filetype:pdf "confidential"
site:target.com filetype:docx "internal use only"
site:target.com filetype:ppt "proprietary"
```

### Error Pages (Information Disclosure)
```
site:target.com "SQL syntax"
site:target.com "Warning: mysql_"
site:target.com intitle:"500 Internal Server Error"
site:target.com "ORA-00933"
```

### OSINT Extensions
```
# GitHub credential leaks
site:github.com "target.com" password
site:github.com "target.com" secret

# Pastebin leaks
site:pastebin.com "target.com"

# AWS S3 buckets
site:s3.amazonaws.com "target"
intitle:"index of" "target.com" s3
```

### Combining Operators
```
site:target.com intitle:"login" inurl:admin filetype:php
site:target.com -site:www.target.com intitle:"index of"
site:*.target.com filetype:env OR filetype:config
```

---

## GitHub Code Search (github.com/search)

GitHub's code search supports regex and advanced qualifiers. Use the web UI for full regex support; the `gh` CLI and REST API use the legacy API which does not support regex.

> The dork patterns below run through `github.com/search?q=...&type=...` — GitHub exposes 11 search types (code/repositories/issues/pullrequests/discussions/users/commits/packages/wikis/topics/marketplace), each with its own qualifier table, reachable via the web UI or the GitHub search API.

### GitHub Search Qualifiers

| Qualifier | Purpose | Example |
|-----------|---------|---------|
| `filename:` | Match by exact filename | `filename:.env` |
| `extension:` | Match by file extension | `extension:pem` |
| `language:` | Filter by code language | `language:python` |
| `org:` | Scope to a GitHub org | `org:Target` |
| `user:` | Scope to a user account | `user:targetuser` |
| `repo:` | Scope to a specific repo | `repo:owner/name` |
| `path:` | Match within file path | `path:config` |
| `NOT` | Exclude term | `filename:.env NOT homestead` |

### GitHub Dorks — Credential & Key Patterns

Search these strings scoped to an org or repo. Replace `Target` with the org name.

```
org:Target "AWS_ACCESS_KEY_ID"
org:Target "AWS_SECRET_ACCESS_KEY"
org:Target "aws_access_key"
org:Target "aws_secret_key"
org:Target "bucket_name"
org:Target "S3_ACCESS_KEY_ID"
org:Target "S3_BUCKET"
org:Target "S3_ENDPOINT"
org:Target "S3_SECRET_ACCESS_KEY"
org:Target "list_aws_accounts"
org:Target "AZURE_CLIENT_SECRET"
org:Target "AZURE_TENANT_ID"
org:Target "GOOGLE_API_KEY"
org:Target "OPENAI_API_KEY"
org:Target "ANTHROPIC_API_KEY"
org:Target "HEROKU_API_KEY"
org:Target "gh_token" OR "github_token" OR "GITHUB_TOKEN"
org:Target "slack_token" OR "SLACK_BOT_TOKEN"
org:Target "DATABASE_URL"
org:Target "connectionstring"
org:Target "client_secret"
```

### GitHub Dorks — Filename Patterns

```
filename:.bash_history
filename:.bash_history DOMAIN-NAME
filename:.bash_profile aws
filename:.bashrc mailchimp
filename:.bashrc password
filename:.cshrc
filename:.dockercfg auth
filename:.env DB_USERNAME NOT homestead
filename:.env MAIL_HOST=smtp.gmail.com
filename:.esmtprc password
filename:.ftpconfig
filename:.git-credentials
filename:.history
filename:.htpasswd
filename:.netrc password
filename:.npmrc _auth
filename:.pgpass
filename:.remote-sync.json
filename:.s3cfg
filename:.sh_history
filename:.tugboat NOT _tugboat
filename:_netrc password
filename:apikey
filename:bash_history
filename:bash_profile
filename:bashrc
filename:beanstalkd.yml
filename:CCCam.cfg
filename:composer.json
filename:config irc_pass
filename:config.json auths
filename:config.php dbpasswd
filename:configuration.php JConfig password
filename:connections.xml
filename:credentials aws_access_key_id
filename:database
filename:dbeaver-data-sources.xml
filename:deployment-config.json
filename:dhcpd.conf
filename:dockercfg
filename:filezilla.xml Pass
filename:git-credentials
filename:hub oauth_token
filename:id_dsa
filename:id_rsa
filename:idea14.key
filename:logins.json
filename:master.key path:config
filename:netrc
filename:npmrc
filename:passwd path:etc
filename:pgpass
filename:prod.exs
filename:prod.exs NOT prod.secret.exs
filename:prod.secret.exs
filename:proftpdpasswd
filename:recentservers.xml Pass
filename:robomongo.json
filename:s3cfg
filename:secrets.yml password
filename:server.cfg rcon password
filename:settings.py SECRET_KEY
filename:sftp-config.json password
filename:sftp.json path:.vscode
filename:shadow path:etc
filename:sshd_config
filename:ventrilo_srv.ini
filename:WebServers.xml
filename:wp-config.php
```

### GitHub Dorks — Extension Patterns

```
extension:avastlic "support.avast.com"
extension:bat
extension:cfg
extension:env
extension:exs
extension:ini
extension:json api.forecast.io
extension:json googleusercontent client_secret
extension:json mongolab.com
extension:pem
extension:pem private
extension:ppk
extension:ppk private
extension:properties
extension:sh
extension:sls
extension:sql
extension:sql mysql dump password
extension:yaml mongolab.com
extension:zsh
```

### GitHub Dorks — Language + Token Patterns

```
HEROKU_API_KEY language:json
HEROKU_API_KEY language:shell
HOMEBREW_GITHUB_API_TOKEN language:shell
PT_TOKEN language:bash
language:yaml -filename:travis
jsforce extension:js conn.login
shodan_api_key language:python
WORDPRESS_DB_PASSWORD=
SECRET_KEY_BASE=
```

### Modern Token Prefixes (search these verbatim)

```
# GitHub tokens
ghp_
gho_
ghu_
ghs_
ghr_
github_pat_

# Slack tokens
xoxb-
xoxp-
xoxa-
xoxs-
xoxc-
xoxe-
xoxb OR xoxp OR xoxa

# Cloud
AWS_ACCESS_KEY_ID
AWS_SECRET_ACCESS_KEY
aws_session_token
GOOGLE_API_KEY
AZURE_TENANT_ID
AZURE_CLIENT_SECRET
OPENAI_API_KEY
ANTHROPIC_API_KEY

# Generic high-signal strings
"private" extension:pgp
"private" extension:pem
"BEGIN RSA PRIVATE KEY"
"BEGIN OPENSSH PRIVATE KEY"
"pem private"
```

---

## Where Secrets Commonly Leak in GitHub

- **Repository files** in default and non-default branches (`repo:owner/name` in the UI; specify branch with `@branch`).
- **Full git history and other branches/tags** — clone and scan with gitleaks/trufflehog; GitHub search only indexes the default branch and may miss history.
- **Issues, pull requests, comments, and descriptions** — TruffleHog GitHub source supports these via `--issue-comments`, `--pr-comments`, `--gist-comments`.
- **Actions logs and artifacts** of public repositories — masking is best-effort; check logs/artifacts if visible.
- **Wikis and release assets**.
- **Gists** — search via UI or tooling.

> Warning: When running `git log -p` locally, remember other branches may have commits with secrets not visible on the default branch. Always run `git log -p --all`.

---

## Secret Scanning Tools

### Tool Reference

| Tool | Maintained | Best For |
|------|-----------|---------|
| [trufflehog](https://github.com/trufflesecurity/trufflehog) | Yes | Verified-live credential scanning, GitHub org scans |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Yes | Git history, CI/CD integration, SARIF output |
| [noseyparker](https://github.com/praetorian-inc/noseyparker) | Yes | High-throughput bulk scanning, Explorer UI triage |
| [ggshield](https://github.com/GitGuardian/ggshield) | Yes | Pre-commit hooks, CI, Docker image scanning |
| [detect-secrets](https://github.com/Yelp/detect-secrets) | Yes | Baseline diffing, audit workflow |
| [gitGraber](https://github.com/hisxo/gitGraber) | Yes | Real-time GitHub API monitoring for secrets |
| [GitDorker](https://github.com/obheda12/GitDorker) | Yes | Automating GitHub dork queries at scale |
| [git-secrets](https://github.com/awslabs/git-secrets) | Yes | Pre-commit prevention (AWS-focused) |
| [RExpository](https://github.com/JaimePolop/RExpository) | Yes | Regex-based scanning |

### TruffleHog v3

TruffleHog v3 verifies many credentials live (checks if the secret is still active against the provider's API).

```bash
# Scan a GitHub org — verified results only
export GITHUB_TOKEN=<token>
trufflehog github --org Target --results=verified \
  --include-wikis --issue-comments --pr-comments --gist-comments

# Scan a specific repo including full history
trufflehog git https://github.com/Target/repo.git --results=verified

# Scan a local directory
trufflehog filesystem /path/to/dir --results=verified

# Scan all org repos (org-wide, includes PRs/issues/wikis/gists)
trufflehog github --org Target --results=verified,unknown \
  --include-wikis --issue-comments --pr-comments
```

### Gitleaks v8

Gitleaks scans git history, working directories, and archives.

```bash
# Scan current working directory (staged + unstaged)
gitleaks detect -v --source .

# Scan full git history of a repo (all branches, all commits)
gitleaks detect --source . --log-opts="--all" -v

# Scan a cloned remote repo
gitleaks detect --source /path/to/repo -v

# Output as SARIF for CI upload
gitleaks detect --source . --report-format sarif --report-path gitleaks.sarif

# Org-wide shallow scan via gh CLI
gh repo list Target --limit 1000 --json nameWithOwner,url \
  | jq -r '.[].url' | while read -r r; do
    tmp=$(mktemp -d)
    git clone --depth 1 "$r" "$tmp" && \
    gitleaks detect --source "$tmp" -v || true
    rm -rf "$tmp"
  done
```

### Nosey Parker

Nosey Parker focuses on high-throughput scanning with curated rules and an Explorer UI for triage.

```bash
# Scan a local directory or cloned org
noseyparker scan --datastore np.db /path/to/org/

# Scan a remote git URL
noseyparker scan --datastore np.db https://github.com/Target/repo.git

# Generate a report
noseyparker report --datastore np.db

# Launch the Explorer UI
noseyparker explore --datastore np.db
```

### ggshield (GitGuardian CLI)

```bash
# Install
pip install ggshield
ggshield auth login

# Scan current working tree
ggshield secret scan path -r .

# Scan full git history of a repo
ggshield secret scan repo <path-or-url>

# Scan a Docker image
ggshield secret scan docker <image>

# Pre-commit hook setup
ggshield install -m pre-commit
```

---

## Shodan Dork Patterns

Use at https://shodan.io. Shodan indexes internet-facing service banners, certificates, and metadata.

### Basic Shodan Operators

| Operator | Purpose | Example |
|----------|---------|---------|
| `org:` | Filter by organization name | `org:"Target Corp"` |
| `net:` | Filter by CIDR range | `net:203.0.113.0/24` |
| `hostname:` | Filter by hostname/domain | `hostname:target.com` |
| `port:` | Filter by port | `port:22` |
| `product:` | Filter by product banner | `product:"Apache httpd"` |
| `version:` | Filter by version string | `version:"2.4.49"` |
| `os:` | Filter by OS | `os:"Windows Server 2008"` |
| `country:` | Filter by country code | `country:US` |
| `city:` | Filter by city | `city:"Miami"` |
| `ssl:` | Search SSL cert fields | `ssl:"target.com"` |
| `ssl.cert.subject.cn:` | Match cert common name | `ssl.cert.subject.cn:"target.com"` |
| `http.title:` | Match HTTP page title | `http.title:"admin"` |
| `http.html:` | Search page content | `http.html:"password"` |
| `http.status:` | Filter by HTTP status | `http.status:200` |
| `before:` / `after:` | Date range | `before:2024-01-01` |

### Shodan Bug Bounty Patterns

```
# Find org's exposed services
org:"Target Corp" port:22
org:"Target Corp" port:3389
org:"Target Corp" port:445
org:"Target Corp" http.title:"admin"

# Exposed databases
org:"Target Corp" port:3306
org:"Target Corp" port:5432
org:"Target Corp" port:27017
org:"Target Corp" port:6379

# Exposed dev/staging environments
hostname:dev.target.com
hostname:staging.target.com
hostname:test.target.com
ssl.cert.subject.cn:"*.target.com"

# Old/vulnerable software
product:"Apache httpd" version:"2.4.49"
product:"OpenSSH" version:"7.4"

# Default credentials / known vulns
http.html:"default password"
http.title:"RouterOS" port:80
http.title:"phpMyAdmin"
http.title:"Kibana"

# Industrial / SCADA
port:102 product:Siemens
port:502

# VPN / remote access panels
http.title:"GlobalProtect" org:"Target Corp"
http.title:"Pulse Secure" org:"Target Corp"
http.title:"Fortinet" org:"Target Corp"
```

---

## Censys Operators

Use at https://search.censys.io (hosts) or https://search.censys.io/certificates.

### Censys Search Syntax

```
# By organization name (ASN/company field)
autonomous_system.organization: "Target Corp"

# By IP range
ip: 203.0.113.0/24

# By open port
services.port: 22

# By service/product
services.software.product: "Apache"

# By certificate subject
parsed.names: "target.com"
parsed.subject_dn: "CN=target.com"

# By HTTP response title
services.http.response.html_title: "admin login"

# By HTTP response body content
services.http.response.body: "password"

# Combine conditions
services.port: 443 AND parsed.names: "*.target.com"
autonomous_system.organization: "Target Corp" AND services.port: 3389
```

### Censys Certificate Search

```
# Find all certs issued for a domain (including subdomains)
parsed.names: target.com

# Find wildcard certs
parsed.names: "*.target.com"

# Filter by cert issuer
parsed.issuer_dn: "Let's Encrypt"

# Find recently issued certs (good for new asset discovery)
parsed.names: target.com AND parsed.validity.start: [now-7d TO now]
```

---

## FOFA Operators

Use at https://fofa.info. FOFA is a Chinese internet asset search engine with broad coverage of Asian infrastructure.

### FOFA Basic Operators

| Operator | Purpose | Example |
|----------|---------|---------|
| `domain=` | Filter by domain | `domain="target.com"` |
| `host=` | Filter by hostname | `host="target.com"` |
| `ip=` | Filter by IP | `ip="203.0.113.1"` |
| `port=` | Filter by port | `port="8080"` |
| `title=` | Match page title | `title="admin"` |
| `body=` | Match response body | `body="password"` |
| `header=` | Match HTTP header | `header="X-Powered-By: PHP"` |
| `cert=` | Match SSL certificate | `cert="target.com"` |
| `org=` | Filter by org/AS | `org="Target Corp"` |
| `country=` | Filter by country | `country="US"` |
| `city=` | Filter by city | `city="Miami"` |
| `os=` | Filter by OS | `os="Windows 2008"` |
| `app=` | Filter by application | `app="Kibana"` |
| `&&` | AND | `title="login" && domain="target.com"` |
| `\|\|` | OR | `port="22" \|\| port="3389"` |
| `!=` | NOT | `port!="80"` |

### FOFA Bug Bounty Patterns

```
# All assets for a domain
domain="target.com"

# Find exposed admin panels
title="admin" && domain="target.com"

# Find specific apps
app="Kibana" && domain="target.com"
app="phpMyAdmin" && org="Target Corp"

# Exposed databases
port="3306" && domain="target.com"
port="6379" && org="Target Corp"

# Certificates for a domain (subdomain discovery)
cert="target.com"

# Default/exposed login pages
title="Manage Engine" && domain="target.com"
title="Jira" && domain="target.com"
title="GitLab" && domain="target.com"
```

---

## Wide Source Code Search Platforms

When GitHub search is insufficient (size limits, non-indexed history), use these cross-platform code search tools.

| Platform | URL | Notes |
|----------|-----|-------|
| **Sourcebot** | https://www.sourcebot.dev | Open source; index and search your own repos via web UI |
| **SourceGraph** | https://sourcegraph.com/search | Searches millions of public repos; regex supported; free tier available |
| **GitHub Search** | https://github.com/search | Regex supported in web UI; legacy REST API does not support regex |
| **GitHub Code Search** | https://cs.github.com | Enhanced code search; supports symbol, path, and content queries |
| **GitLab Advanced Search** | https://docs.gitlab.com/ee/user/search/advanced_search.html | Searches across GitLab projects; regex supported |
| **SearchCode** | https://searchcode.com | Searches millions of projects across multiple platforms |

### SourceGraph Query Syntax

```
# Find a literal string across all indexed repos
"AWS_SECRET_ACCESS_KEY" lang:python

# Regex search
/AWS_ACCESS_KEY_ID\s*=\s*[A-Z0-9]{20}/

# Scope to a specific org/repo
repo:^github\.com/Target/ "secret_key"

# Find config files with credentials
file:\.env$ "DB_PASSWORD"
file:config\.json "client_secret"

# Structural search (matches code structure, not just text)
:[_] = "AKIA[0-9A-Z]{16}"
```

---

## Comprehensive GitHub Dork Keyword List

Use these as search strings on github.com/search (prepend `org:Target` to scope):

```
".mlab.com password"
"access_key"
"access_token"
"amazonaws"
"api.googlemaps AIza"
"api_key"
"api_secret"
"apikey"
"apiSecret"
"app_key"
"app_secret"
"application_key"
"appsecret"
"auth_token"
"authorizationToken"
"aws_access_key_id"
"aws_secret"
"aws_token"
"AWSSecretKey"
"bashrc password"
"bucket_password"
"client_secret"
"codecov_token"
"conn.login"
"connectionstring"
"consumer_key"
"credentials"
"database_password"
"db_password"
"db_username"
"dbpasswd"
"dbpassword"
"encryption_key"
"fb_secret"
"firebase"
"FIREBASE_API_JSON="
"gh_token"
"github_key"
"github_token"
"gmail_password"
"irc_pass"
"JEKYLL_GITHUB_TOKEN"
"keyPassword"
"ldap_password"
"ldap_username"
"mailchimp"
"mailgun"
"master_key"
"mysql"
"npmrc _auth"
"oauth_token"
"pem private"
"private_key"
"redis_password"
"root_password"
"rds.amazonaws.com password"
"secret_access_key"
"secret_key"
"secret_token"
"security_credentials"
"SF_USERNAME salesforce"
"slack_api"
"slack_token"
"sql_password"
"ssh2_auth_password"
"sshpass"
"storePassword"
"stripe"
"x-api-key"
"xoxb "
"xoxp"
"HEROKU_API_KEY"
"HOMEBREW_GITHUB_API_TOKEN"
"AWS_SECRET_ACCESS_KEY"
"SECRET_KEY_BASE="
"WORDPRESS_DB_PASSWORD="
"[WFClient] Password=" extension:ica
"private" extension:pgp
"private" extension:pem
msg nickserv identify filename:config
path:sites databases password
private -language:java
```

---

## Related Skills

- The GitHub dork lists above are OSINT payloads to run through `github.com/search` (its code-search grammar and qualifier tables) or the `github-dorks` tool.
- Secret-scanning tools (trufflehog/gitleaks/noseyparker/ggshield) can be `git clone`/`pip install`/`go install`ed at runtime in this container to run against the hits the dorks surface.
- The Shodan section here is a quick cheatsheet only; a Shodan API key, if the engagement supplies one, unlocks the live API.
