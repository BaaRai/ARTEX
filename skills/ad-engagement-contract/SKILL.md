---
name: ad-engagement-contract
description: Read FIRST on any Active Directory / Windows domain engagement. Defines the authorization boundary, the lockout and state-change rules, the evidence contract (what counts as proof), and the NeuroSploit Finding JSON shape with the artifact tags that drive attack-path chaining. Use whenever a task involves a domain, a DC, a Windows host, Kerberos, NTLM, LDAP, SMB, ADCS, or Entra hybrid identity.
---

# AD engagement contract

This is the shared contract every other `ad-*` skill assumes. Read it once per engagement, before touching the domain. It is adapted from the `neurosploit-rs` AD skill library (MIT, Joas A Santos & Red Team Leaders) and wired to ARTEX's scope, evidence and finding tools.

## 1. Authorization boundary

Before the first packet, confirm in writing:

- **Targets**: DC IPs/FQDNs, domain name(s), forest root, member hosts, subnets. Anything outside is out of scope even if the domain trusts it.
- **Trusts**: a forest trust is a *different* scope. Crossing it needs its own authorization. Enumerate trusts; do not traverse without a yes.
- **Windows of operation**: lockout-risky and state-changing work usually needs a change window and a named contact who can unlock accounts.
- **Prohibited**: DoS of a DC, mass password resets, DCShadow in production, disabling security tooling, clearing logs, ransom simulation outside an agreed tabletop.

In ARTEX the boundary is enforced by the target gate, the task's scope constraints, intercept approvals and the worker egress proxy. A platform authorization denial is not a target defense or an HTTP error to bypass: never route around it through another spelling, alias, proxy, tool or entry point, and never widen scope from inside an agent.

Tool note: the ARTEX worker image bundles `impacket-*` (python3-impacket), `nmap`, `netcat`, `hashcat`, `hydra`, `john`, `ncrack`, `ssh-audit`, `sshpass`, `scapy` and `paramiko`. Tools such as `netexec`/`nxc`, `certipy`, `kerbrute`, `bloodhound-python` or `ldapsearch` may not be present: check with `command -v` first and use the bundled `impacket-*` / Python / LDAP equivalents when absent instead of failing or trying to download tools outside the allowed egress.

## 2. Risk tiers — classify every action before running it

| Tier | Meaning | Examples | Rule |
|---|---|---|---|
| **BENIGN** | read-only, no state change, no lockout | LDAP/SAMR enumeration, SPN listing, TGS request, offline cracking, BloodHound collection | run freely in scope |
| **LOCKOUT-RISKY** | can lock accounts | password spray, AS-REP brute, SMB auth loops | read the policy first (§3), pace, cap attempts |
| **STATE-CHANGING** | writes to AD or a host | adding an SPN, RBCD `msDS-AllowedToActOnBehalfOfOtherIdentity`, shadow credentials `msDS-KeyCredentialLink`, cert enrollment, GPO edit, adding a machine account, ACL writes | record the prior value, get explicit authorization, restore afterwards, log the change |
| **DESTRUCTIVE** | breaks or persists | golden/silver tickets in production, DSRM changes, skeleton key, DCShadow, NTDS extraction from a live DC via VSS | normally out of scope — demonstrate the *capability*, not the full exploit |

Every finding must state which tier was used and whether the change was reverted.

## 3. Always do this before any authentication attempt

```bash
# lockout policy — the single most important pre-flight
netexec smb <dc> -u '' -p '' --pass-pol
# or authenticated
netexec smb <dc> -u <user> -p <pass> --pass-pol
```

Compute: `attempts_per_window = lockoutThreshold - 1`, never exceed it, and leave a margin (threshold-2). Badpwdcount resets after `resetTime`. If the threshold is 0 (no lockout), say so in the finding — it is itself a weakness.

## 4. Evidence contract

A finding without a receipt is a hypothesis. For each finding capture:

1. **The command**, verbatim, as run.
2. **The raw output**, unedited (mask secret material: show first/last 4 chars of a hash, never a full plaintext password in the report body — the vault holds the real value).
3. **A confirming action** — proof the access works, not just that a tool printed something. A cracked password is proven by a successful authentication; a certificate is proven by a TGT; a hash is proven by a `Pwn3d!` or an LDAP bind.
4. **Timestamps** — epoch seconds for `observed_at`, so the attack path can be ordered in time.
5. **Identity used** — which account proved it, and whether it was pre-provided or recovered mid-run.

If you cannot produce a confirming action, the finding is `review_status: "needs-review"` with the reason. Do not promote it.

## 5. Recording findings in ARTEX

Do not emit a separate NeuroSploit JSON artifact. Use ARTEX's own workflow (see `finding-evidence`): record exploration results with `record_fact`; create findings only for confirmed vulnerabilities with `report_finding`; bind exact quoted evidence to captured traffic with `bind_finding_traffic` + `update_finding_report`; prove a goal only with `prove_goal` and verified provenance. The fields below are the content to carry into ARTEX finding fields (title, severity, affected asset/endpoint, reproduction, impact, remediation, evidence) — fields beyond the required ones make the report and attack path better:

```json
{
  "id": "AD-07",
  "agent": "ad_kerberoasting",
  "title": "Kerberoastable service account with crackable password (svc_sql)",
  "severity": "High",
  "cwe": "CWE-522",
  "mitre": "T1558.003",
  "stage": "privesc",
  "endpoint": "DC01.corp.local / MSSQLSvc/sql01.corp.local:1433 / CN=svc_sql,OU=Services,DC=corp,DC=local",
  "location": "servicePrincipalName on CN=svc_sql — RC4 (etype 23) TGS",
  "payload": "impacket-GetUserSPNs -request -dc-ip 10.0.0.10 'corp.local/jdoe:<pass>' -outputfile kerb.txt",
  "evidence": "$krb5tgs$23$*svc_sql$CORP.LOCAL$...<truncated>...  |  hashcat -m 13100 -> Sum****23!  |  nxc smb 10.0.0.20 -u svc_sql -p '...' => Pwn3d!",
  "impact": "svc_sql is local admin on SQL01 and member of SQLAdmins; gives code execution on a tier-1 host",
  "remediation": "gMSA or 25+ char random password; AES-only etypes; monitor 4769 RC4 bursts",
  "confidence": 0.95,
  "validated": true,
  "auth_context": "authenticated",
  "account": "jdoe@corp.local (provided)",
  "observed_at": 1763740800,
  "chains_from": ["AD-03"],
  "repro_steps": [
    "netexec smb 10.0.0.10 -u jdoe -p '<pass>' --pass-pol",
    "impacket-GetUserSPNs -request -dc-ip 10.0.0.10 'corp.local/jdoe:<pass>' -outputfile kerb.txt",
    "hashcat -m 13100 kerb.txt rockyou.txt -r best64.rule",
    "netexec smb 10.0.0.20 -u svc_sql -p '<cracked>'"
  ]
}
```

## 6. Artifact tagging — what makes the path chain

ARTEX's attack-path and evidence model also links steps by **what one produces and the next consumes**, not by CWE. Say plainly, in `impact` and `evidence`, which artifact you walked away with, using these words:

| Artifact | Say it like this | Reach |
|---|---|---|
| plaintext credential | "recovered credential", "cleartext password for <user>" | **portable** — usable anywhere |
| password hash | "NTLM hash for <user>", "NT hash" | portable |
| Kerberos ticket | "TGT for <user>", "TGS", "ccache" | realm — this domain only |
| machine account / keytab | "machine account", "keytab for <host>$" | realm |
| certificate or key | "enrolled certificate", "PFX for <user>" | portable |
| shell on host | "shell on <host>", "code execution on <host>" | host-local |
| local admin | "local admin on <host>", "Pwn3d!", "SYSTEM on <host>" | host-local |
| domain user | "authenticated as domain user <user>" | realm |
| domain admin | "Domain Admins", "DCSync rights", "domain compromise" | realm |
| database sysadmin | "sysadmin on <instance>", "xp_cmdshell" | host-local |
| cloud / session token | "access token", "PRT", "bearer token for <tenant>" | portable |
| tenant admin | "Global Administrator", "tenant compromise" | realm |
| internal reach | "network reach to <segment>", "can now route to" | realm |

Naming the host and the realm matters as much as naming the artifact: `host` and `realm` decide whether a pivot is legal. A host-local artifact never crosses to an unrelated host; a realm artifact stays inside its domain/tenant; a portable artifact goes anywhere. Write `CORP\user`, `corp.local`, `entra:<tenant-id>` consistently so the realm resolves.

Record the finding/evidence id that *produced the material you consumed* in the new finding's evidence/impact text (and `chains_from` when the reporting path accepts it). That is the edge the report draws.

## 7. OPSEC and detection notes

Every finding should carry one line on detectability — the blue-team value of the test is in it:

- 4768/4769 (Kerberos TGT/TGS, RC4 bursts), 4625 (failed logons / spray), 4662 (DCSync / DS-Replication-Get-Changes), 5136 (object modified — SPN, RBCD, shadow creds), 4886/4887 (certificate issued), 5145 (share access), 7045 (service installed — psexec-style exec).
- Prefer the quieter primitive that proves the same thing. Requesting AES tickets you cannot crack is pure noise.
- Note whether EDR, LDAP signing, SMB signing, channel binding, or Protected Users blocked a technique — a *failed* attack with a receipt is a real finding about posture.

## 8. Cleanup ledger

Keep a running list of every change made: object, attribute, prior value, new value, reverted (y/n), timestamp. Attach it to the report. Added machine accounts, SPNs, RBCD entries, shadow credentials, certificates and test users all belong on it.

## 9. Related skills

Built-in AD chain: `ad-recon-enum` → `ad-credential-access` → `ad-coercion-relay` · `ad-adcs-escalation` · `ad-acl-delegation-abuse`. For broader network engagements use `pentest-internal-network`; for evidence handling use `finding-evidence`; for web/API pivots after credentials are obtained use `api-security` and `api-recon`. Follow this contract's authorization, lockout, state-change and cleanup rules even when the referenced follow-on playbooks are not installed.

Attribution: adapted from the `neurosploit-rs` AD skills library (MIT License, Joas A Santos & Red Team Leaders).
