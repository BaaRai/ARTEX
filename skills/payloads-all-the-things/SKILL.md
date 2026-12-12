---
name: payloads-all-the-things
description: Invoke this skill when you need a payload/technique reference for a specific vulnerability class (XXE, SSTI, SQLi, XSS, SSRF, deserialization, JWT/OAuth, LDAP injection, etc.) during testing. PayloadsAllTheThings (`swisskyrepo/PayloadsAllTheThings` on GitHub) is a real, actively maintained community cheat-sheet repo — not pre-staged in ARTEX's image, so clone it at runtime (git is installed) and pair it with ARTEX's actually-installed tool loadout (sqlmap, nuclei, ffuf, etc.).
trigger: payloadsallthethings, payloads all the things, patt, payload reference, xxe payload, ssti payload, sqli payload, xss payload, ssrf payload, ldap injection payload, ssrf bypass, deserialization payload, jwt attack reference, ssti cheat sheet, cheat sheet payloads, bypass payload reference
---

# PayloadsAllTheThings — Reference Repo

The community-maintained payload/technique cheat-sheet repo (`swisskyrepo/PayloadsAllTheThings` on GitHub,
confirmed real and actively maintained) used as an offline-first reference during pentest work.

## Location (ARTEX container)

Not pre-staged in ARTEX's image — this skill originally described a different machine's WSL/Kali setup
(`/opt/PayloadsAllTheThings` on three separate hacklab distros), and that layout does not exist in this
container. ARTEX does have `git` installed, though, so clone it at runtime into the persistent executor
home (`$HOME`, i.e. `/app/data/exec-home` — backed by the `/app/data` named volume, so it survives
container restarts) rather than `/opt` (root-owned, build-time-only in this image, not writable/persistent
for the executor user):

```bash
# Check it isn't already there before re-cloning:
[ -d "$HOME/PayloadsAllTheThings" ] || git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings "$HOME/PayloadsAllTheThings"

# Refresh to latest tip later in the same engagement:
cd "$HOME/PayloadsAllTheThings" && git pull
```

No `bat`/`batcat` confirmed installed in this container — use `cat`, `less`, or `rg` (ripgrep, confirmed
installed) instead of assuming a syntax-highlighted pager is available.

## Structure

Each top-level directory is a vulnerability class or technique, and each one follows the same internal pattern:

```
<Category>/
├── README.md          ← index: overview, detection, exploitation, remediation
├── <Sub-Topic>.md      ← e.g. SQL Injection/MySQL Injection.md
├── Intruder/           ← Burp Suite Intruder-ready wordlists for that category
└── Images/             ← diagrams referenced by the README
```

72 categories span the standard web/app attack surface — injection classes (SQL, NoSQL, LDAP, XPATH, XXE, SSTI, CRLF, LaTeX, SSI), auth/session issues (JWT, OAuth misconfiguration, SAML injection, insecure randomness), request-layer attacks (SSRF, request smuggling, CORS misconfig, HTTP parameter pollution, virtual hosts), client-side issues (XSS, DOM clobbering, prototype pollution, clickjacking, tabnabbing, XS-Leak), and broader categories (insecure deserialization, mass assignment, race conditions, zip slip, dependency confusion, CVE Exploits, Methodology and Resources).

## Fast Search

`rg` (ripgrep, confirmed installed in this container) across the whole tree beats browsing
category-by-category once you know roughly what you're looking for; plain `grep` works too:

```bash
# Find every payload file mentioning a specific keyword
rg -il "graphql" "$HOME/PayloadsAllTheThings" -g "*.md"

# Search within one category only
rg -n "UNION SELECT" "$HOME/PayloadsAllTheThings/SQL Injection/MySQL Injection.md"

# List every Intruder wordlist across all categories (these were written for Burp Intruder, which ARTEX
# doesn't have — feed the same wordlists to ffuf/hydra/hashcat instead)
find "$HOME/PayloadsAllTheThings" -type d -name Intruder

# Jump straight to a category's index
cat "$HOME/PayloadsAllTheThings/Server Side Request Forgery/README.md"
```

## Pairing With ARTEX's Actual Tool Loadout

The repo is a reference, not a runner — pair its payload lists with what's actually installed in this
container (not a generic pentest-distro toolset):

| Category | Companion tool(s) in ARTEX |
|---|---|
| SQL Injection | `sqlmap` (baked in at `/opt/sqlmap`, on PATH as `sqlmap`) — pair with the dedicated `SQLmap.md` cheat sheet in that category for tamper-script guidance |
| Server Side Request Forgery | `ffuf`/`katana` for parameter/endpoint discovery once you have a candidate payload (`feroxbuster` is not installed here) |
| XXE / SSTI / Insecure Deserialization | `nuclei` (10k+ templates baked in at `/opt/nuclei-templates`) — check for an existing template before hand-crafting from the cheat sheet |
| JSON Web Token | manual — `python3` one-liners for `alg:none`, key confusion, and weak-secret testing; the JWT category covers the same ground |
| LDAP Injection / SAML Injection | relevant when pivoting into on-prem AD-adjacent web front-ends; pairs with the Impacket suite (`GetUserSPNs.py`, `ntlmrelayx.py`, `smbclient.py`, etc. — already installed) and the **[active-directory-attacks](../active-directory-attacks/SKILL.md)** skill once past the web tier — `certipy`/`coercer` are not installed in this container |
| Directory Traversal / File Inclusion | cross-check against `ffuf`/`katana` findings before hand-testing traversal payloads (`gobuster`/`dirb` are not installed here) |

## Related Skills

- See [Pairing With ARTEX's Actual Tool Loadout](#pairing-with-artexs-actual-tool-loadout) above for what is actually runnable in this container.
- **[ssrf-url-bypass](../ssrf-url-bypass/SKILL.md)**, **[saml-attacks](../saml-attacks/SKILL.md)**, **[email-parser-attacks](../email-parser-attacks/SKILL.md)**, **[http-request-smuggling](../http-request-smuggling/SKILL.md)** — this repo's own dedicated categories overlap directly with these existing narrower skills; check the narrower skill first, fall back to the full repo for anything not yet distilled into one
