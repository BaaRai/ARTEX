---
name: dns-recon
description: Invoke this skill when enumerating a target domain's DNS posture — WHOIS registrant/nameserver lookups, nslookup/dig queries for A/MX/TXT/NS/SOA records, SPF/DMARC checks, and zone-transfer (AXFR) attempts against its nameservers.
trigger: dns recon, dns enumeration, dns lookup, dns records, whois, nslookup, dig, mx records, txt records, a records, dns reconnaissance, zone transfer, subdomain dns
---

# DNS Recon Cheatsheet

Source: https://rich-sec.github.io/secnotes/cheatsheets/dnsrecon.html

**Boundary**: this is DNS-record-level recon only — it enumerates what a domain's DNS says, it doesn't test or
exploit anything. `whois`, `dig`, and `nslookup` are confirmed installed in ARTEX's container; `host` (used below for
one AXFR variant) is a separate package (`bind9-host` / `dnsutils`) and is not on the confirmed-installed list — use
the `dig axfr` form if `host` isn't present. Feed discovered subdomains/hosts into **external-recon** for broader
asset enumeration, **active-recon** for reachability/banner checks on anything new, and hand any live service found
this way to **network-services-pentesting** (or **active-directory-attacks** if it's AD-related, e.g. an exposed
LDAP/Kerberos host turned up via a zone transfer) for actual exploitation.

## WHOIS

```bash
whois <domain_or_IP>
```
Retrieves registrar info, nameservers, registration dates, and contact data. Useful for identifying hosting providers and org structure.

## nslookup

| Purpose | Command |
|---------|---------|
| Query A records | `nslookup -type=A <domain>` |
| Query MX records via specific DNS | `nslookup -type=MX <domain> 1.1.1.1` |
| Query TXT records | `nslookup -type=TXT <domain>` |
| Query NS records | `nslookup -type=NS <domain>` |
| Query ANY records | `nslookup -type=ANY <domain>` |
| Reverse lookup | `nslookup <IP>` |

## dig

| Purpose | Command |
|---------|---------|
| Query A records | `dig <domain> A` |
| Query MX records via specific DNS | `dig @1.1.1.1 <domain> MX` |
| Query TXT records | `dig <domain> TXT` |
| Query NS records | `dig <domain> NS` |
| Query ALL records | `dig <domain> ANY` |
| Reverse lookup | `dig -x <IP>` |
| Short output | `dig <domain> +short` |
| Zone transfer attempt | `dig axfr <domain> @<nameserver>` |

## Zone Transfer (AXFR)

Zone transfers dump all DNS records — often misconfigured on internal/legacy DNS servers:

```bash
# Identify nameservers first
dig NS <domain>

# Attempt zone transfer against each NS
dig axfr <domain> @<nameserver1>
dig axfr <domain> @<nameserver2>

# Using host
host -t axfr <domain> <nameserver>
```

## Common Bug Bounty DNS Recon Workflow

```bash
# 1. WHOIS
whois target.com

# 2. Enumerate nameservers
dig NS target.com +short

# 3. Check SPF/DMARC (email security posture)
dig TXT target.com | grep -E "spf|dmarc|v=DKIM"
dig TXT _dmarc.target.com

# 4. Attempt zone transfer on all NS
for ns in $(dig NS target.com +short); do
  echo "=== $ns ==="; dig axfr target.com @$ns; done

# 5. Subdomain brute-force (external tools)
subfinder -d target.com
amass enum -d target.com
```

## DNS Record Types Reference

| Type | Purpose |
|------|---------|
| A | IPv4 address |
| AAAA | IPv6 address |
| MX | Mail server |
| TXT | Arbitrary text (SPF, DMARC, verification) |
| NS | Nameserver |
| CNAME | Canonical name / alias |
| SOA | Start of authority |
| PTR | Reverse DNS |
| SRV | Service location |
