---
name: ad-recon-enum
description: Enumerate an Active Directory domain from zero, from an unauthenticated foothold or with valid credentials — DC and domain discovery, null/guest/anonymous LDAP and SMB, RID cycling, user/group/computer/GPO/OU/trust enumeration, password and Kerberos policy, ADIDNS, SCCM/Exchange/MSSQL discovery, and BloodHound collection. Use at the start of any domain test and whenever a new identity is obtained and the view of the domain must be rebuilt.
---

# AD recon and enumeration

Read `ad-engagement-contract` first. Everything here is **BENIGN** (read-only) unless marked.

Recon is not a phase, it is a loop: every new identity sees a different domain. Re-run collection after each credential you obtain.

## 1. Find the domain and the DCs

```bash
# from the network
nmap -Pn -n -p 53,88,135,139,389,445,464,636,3268,3269,5985,9389 <cidr> -oA ad-sweep
# DNS says who the DCs are
dig +short -t SRV _ldap._tcp.dc._msdcs.<domain>
dig +short -t SRV _kerberos._tcp.<domain>
nslookup -type=SRV _ldap._tcp.dc._msdcs.<domain> <dns-ip>
# SMB/LDAP banner: domain, FQDN, OS, signing, SMBv1
netexec smb <cidr>
netexec ldap <dc> -u '' -p '' --query '(objectClass=domain)' ''
ldapsearch -x -H ldap://<dc> -s base namingcontexts
```

Record for each DC: FQDN, IP, OS build, **SMB signing required?**, **LDAP signing / channel binding?**, whether it answers anonymously. Those three flags decide whether `ad-coercion-relay` is even possible.

Clock skew breaks Kerberos. Fix it early:
```bash
sudo ntpdate <dc>        # or: sudo timedatectl set-ntp false; sudo date -s "$(net time -S <dc> | ...)"
```

## 2. Unauthenticated / pre-credential surface

```bash
# null session and guest
netexec smb <dc> -u '' -p '' --shares --users --pass-pol
netexec smb <dc> -u 'guest' -p '' --shares
enum4linux-ng -A <dc>
# anonymous LDAP bind
ldapsearch -x -H ldap://<dc> -b "DC=corp,DC=local" "(objectClass=user)" sAMAccountName
# RID cycling — works even when user enumeration is blocked
netexec smb <dc> -u 'guest' -p '' --rid-brute 10000
impacket-lookupsid 'corp.local/guest:@<dc>' 20000
# Kerberos user enumeration without a password (no lockout: pre-auth probe only)
kerbrute userenum -d corp.local --dc <dc> users.txt
```

**DECISION POINT** — anonymous LDAP or null SMB answers → you already have a domain user's worth of visibility; build the full user list and go to `ad-credential-access`. Nothing answers → harvest names from OSINT/web/email formats and feed `kerbrute userenum`, which only needs a username list.

Other pre-credential wins:
- `netexec smb <cidr> --gen-relay-list targets.txt` — hosts **without** SMB signing (feeds `ad-coercion-relay`).
- MS-RPRN / MS-EFSR / MS-DFSNM reachable → coercion is possible (see `ad-coercion-relay`).
- `netexec smb <cidr> -u '' -p '' -M spider_plus` — readable shares anonymously.
- Pre-Windows-2000-compatible access group → anonymous read of the directory.

## 3. Authenticated enumeration (the real map)

```bash
U='corp.local/jdoe'; P='<pass>'; DC=10.0.0.10
netexec smb $DC -u jdoe -p "$P" --users --groups --computers --pass-pol --loggedon-users
netexec ldap $DC -u jdoe -p "$P" --trusted-for-delegation --admin-count --gmsa --bloodhound -c All
impacket-GetADUsers -all -dc-ip $DC "$U:$P"
ldapdomaindump -u "CORP\\jdoe" -p "$P" $DC -o ldapdump/
```

Pull these specifically — each is a lead:

| Query | Why |
|---|---|
| `userAccountControl` bit `DONT_REQ_PREAUTH` | AS-REP roastable → `ad-credential-access` |
| `servicePrincipalName` on user objects | Kerberoastable → `ad-credential-access` |
| `TRUSTED_FOR_DELEGATION` / `TRUSTED_TO_AUTH_FOR_DELEGATION` / `msDS-AllowedToDelegateTo` | delegation abuse → `ad-acl-delegation-abuse` |
| `msDS-AllowedToActOnBehalfOfOtherIdentity` | existing RBCD |
| `ms-Mcs-AdmPwd` / `msLAPS-*` readable | LAPS read → local admin |
| `msDS-ManagedPassword` on gMSA | gMSA read → service identity |
| `description`, `info`, `comment` fields | passwords are still parked there |
| `adminCount=1` | privileged objects and orphaned ACLs |
| `ms-DS-MachineAccountQuota` | can you add a computer? (RBCD, shadow creds) |
| `msDS-Behavior-Version`, `pwdProperties` | functional level, policy |
| GPOs, their links, and who can edit them | `ad-acl-delegation-abuse` |
| Trusts (`nltest /domain_trusts`, `impacket-GetADUsers`, BloodHound) | `ad-domain-dominance` |

```bash
# passwords in descriptions
netexec ldap $DC -u jdoe -p "$P" -M user-desc
# machine account quota
netexec ldap $DC -u jdoe -p "$P" -M maq
# ADIDNS, ADCS, Exchange, SCCM, MSSQL — each is its own attack surface
netexec ldap $DC -u jdoe -p "$P" -M adcs
certipy find -u jdoe@corp.local -p "$P" -dc-ip $DC -stdout -vulnerable
netexec smb <cidr> -u jdoe -p "$P" -M spider_plus --share SYSVOL
```

## 4. BloodHound — the graph is the point

```bash
# remote collection (no agent on hosts)
bloodhound-python -u jdoe -p "$P" -d corp.local -dc dc01.corp.local -c All,LoggedOn -ns $DC --zip
# or
netexec ldap $DC -u jdoe -p "$P" --bloodhound -c All --dns-server $DC
# CE / on Windows
SharpHound.exe -c All --zipfilename corp.zip
```

Then ask the graph the questions that matter, in order:

1. Shortest paths from **owned** to Domain Admins / Enterprise Admins / Tier-0.
2. Who has `GenericAll`/`GenericWrite`/`WriteDacl`/`WriteOwner`/`AddMember`/`ForceChangePassword`/`AllExtendedRights` over anything privileged.
3. Which computers are `unconstrained delegation` (non-DC ones are a prize).
4. Which users are kerberoastable *and* have a path.
5. Sessions: where do privileged users actually log on.
6. Certificate templates and the ADCS CA (`ad-adcs-escalation`).
7. Cross-domain / cross-forest edges.

Mark every node you own (`Mark as owned`) — the shortest-path answers change completely.

## 5. Host-level enumeration once you can authenticate somewhere

```bash
netexec smb <cidr> -u jdoe -p "$P"                 # where am I admin? ("Pwn3d!")
netexec smb <cidr> -u jdoe -p "$P" --shares --spider_plus
netexec winrm <cidr> -u jdoe -p "$P"
netexec mssql <cidr> -u jdoe -p "$P"               # MSSQL reachable as a domain user
```

`Pwn3d!` anywhere is the pivot: go to `ad-credential-dumping`.

## 6. Findings worth reporting from recon alone

These are real findings even with no exploitation:

- Anonymous/null LDAP or SMB enumeration allowed.
- SMB signing not required (relay-able) — list the hosts.
- LDAP signing / channel binding not enforced.
- `ms-DS-MachineAccountQuota > 0` for ordinary users.
- Password policy below baseline, or `lockoutThreshold = 0`.
- Credentials in object descriptions, SYSVOL scripts, or readable shares.
- Stale privileged accounts, `adminCount=1` orphans, service accounts with old `pwdLastSet`.
- Unconstrained delegation on non-DC hosts.
- Pre-2000 compatible access / overly broad group membership.

Each one: command + raw output + the exact object, per the evidence contract.

## 7. Output

Write the map into the run as structured notes: DCs, domain FQDN/NetBIOS/SID, functional level, trusts, privileged groups and members, delegation objects, ADCS CA + vulnerable templates, relay-able hosts, and the identities you hold. Every later skill reads this map. Tag what you obtained with the artifact words from `ad-engagement-contract` §6 — recon typically yields **valid identities** and **internal knowledge**, which is what unlocks the next step.
