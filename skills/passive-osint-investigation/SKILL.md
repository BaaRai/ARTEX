---
name: passive-osint-investigation
description: "Invoke this skill for passive, zero-touch OSINT and external attack-surface investigation on an authorized target: Certificate Transparency logs, DNS and email-auth posture, ASN/RDAP ownership correlation, archived URL inventory, and public documentation review."
---

# Passive OSINT Investigation (zero-touch asset and exposure mapping)

Use this skill during the initial investigation phase of an **authorized** security assessment when you need a complete inventory of external assets, historical endpoints, and configuration posture without sending intrusive traffic to target infrastructure.

## Boundaries and scope rules

- **Zero-touch constraint:** Do not port-scan, brute-force, or send high-rate active requests to target hosts in this phase. Query only public third-party datasets, DNS resolvers, RDAP/WHOIS registries, and Certificate Transparency logs.
- **Strict scope verification:** Before recording any discovered subdomain, IP range, or SaaS hostname as in-scope, verify ownership via authoritative DNS, TLS Subject Alternative Names (SANs), or RDAP/ASN records against the written engagement scope.
- **Data minimization:** Record asset metadata (hostnames, IPs, record types, timestamps, public docs). Never collect or store personal data of employees or customers unrelated to infrastructure inventory.

## Investigation workflow

### 1. Certificate Transparency and hostname inventory
- Query public Certificate Transparency logs (such as `crt.sh` JSON output) for the authorized apex domain(s).
- Deduplicate wildcard and historical certificates; separate active hostnames from expired or decommissioned staging/dev subdomains (`staging-*`, `dev-*`, `api-v1.*`, `beta.*`).
- Note certificate issuer patterns, SAN groupings (shared hosting vs dedicated tenant domains), and recently issued certificates that signal newly deployed services.

### 2. DNS and email-authentication posture
- Query `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, and `CAA` records for each in-scope domain and discovered subdomain.
- Check email security controls:
  - `SPF` record presence, lookup count (<= 10 DNS lookups), and policy (`-all` vs `~all` vs `+all`).
  - `DMARC` record (`_dmarc.<domain>`) presence, policy (`p=reject`/`quarantine`/`none`), and reporting tags.
  - `CAA` record presence restricting which Certificate Authorities may issue certificates.
- Flag potential dangling `CNAME` records pointing to unclaimed third-party SaaS or cloud hostnames for manual defensive verification (never register or claim third-party resources).

### 3. ASN, IP ownership, and edge topology
- Resolve in-scope hostnames to IPv4/IPv6 addresses and correlate via RDAP/WHOIS to distinguish CDN/WAF edges (Cloudflare, Fastly, CloudFront, Akamai) from origin cloud providers (AWS, GCP, Azure, Hetzner, DigitalOcean).
- Document hosting providers, reverse DNS (`PTR`), and shared-IP indicators so subsequent authorized testing respects WAF/CDN and rate-limit policies.

### 4. Historical URLs and shadow API inventory (OWASP API9)
- Query public web archives (Wayback Machine CDX API) for historical paths under in-scope hosts.
- Catalog legacy API prefixes (`/api/v1/`, `/v2/`, `/graphql`, `/swagger`, `/openapi.json`), retired admin paths, and public developer documentation (OpenAPI specs, public SDK packages on npm/PyPI, public status pages).

## Expected output artifacts

Produce a structured investigation summary containing:
1. **Verified Asset Table:** `hostname | IP/CNAME | CDN/Host | Scope Status | Discovery Source`.
2. **DNS & Email Posture Checklist:** `SPF`, `DMARC`, `CAA`, and any dangling `CNAME` candidates requiring owner review.
3. **API & Legacy Surface Lead List:** Prioritized endpoints and public documentation references to hand off to `api-recon` or `web-posture-hygiene`.
