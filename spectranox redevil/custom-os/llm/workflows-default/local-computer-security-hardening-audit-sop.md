# Local Computer & System Security Audit, Hardening & Posture Checkup Workflow (SOP)

## Purpose
A **defensive, read-only** standard workflow for checking how secure *this* Spectranox OS computer
is and reporting what to harden — in plain words for the user. Every step only *reads* system
state or opens a settings page; nothing is changed without the user agreeing to a specific fix.
This SOP is for the machine the user operates (or one they are authorized to administer), not for
attacking another host.

## When to use
The user asks to "audit my computer", "check my security", "is my system secure", "harden my
machine", "security checkup", or runs the security-audit workflow.

## Step-by-Step Procedure (all read-only unless the user approves a change)
1. **System freshness** — report pending security updates with `manage_packages` (list upgradable)
   or `run_system_command` `apt list --upgradable`. Flag if the system is behind; offer to update
   only on the user's yes.
2. **Network exposure** — use `inspect_system` to list listening ports, and `run_system_command`
   `ss -tulpn` for services bound to non-loopback addresses. Flag anything listening on all
   interfaces (0.0.0.0 / ::) that need not be.
3. **Firewall** — `run_system_command` `ufw status verbose` (or `nft list ruleset`). Report whether
   a firewall is active and its default policy. If it is off, offer to enable a default-deny inbound
   policy (change only on approval).
4. **Accounts & remote access** — report users with login shells and sudo rights (read `/etc/passwd`,
   `getent group sudo`), and whether SSH is enabled. If SSH is on, review `/etc/ssh/sshd_config`
   with `read_path` for `PermitRootLogin`, `PasswordAuthentication`, and key-only login; recommend
   hardening. Never read or display private keys or password hashes.
5. **Running services** — `run_system_command` `systemctl list-units --type=service --state=running`
   to spot unexpected or unnecessary services; recommend disabling ones the user does not need
   (via `configure_system service`, on approval, excluding the system-critical ones).
6. **Disk & cover posture** — report free disk (`inspect_system`), full-disk-encryption status, and
   whether traffic cover is on with `spectranox opsec status` (COVERED / EXPOSED).
7. **Optional deep audit** — if the user wants more, offer to run `lynis audit system` via
   `run_spectranox_tool` (a read-only hardening auditor) and summarize its warnings/suggestions.
8. **Plain-words report & fixes** — summarize as: what is fine, what is risky, and the top 3 fixes
   ranked by impact, each as a one-line action the user can approve. Apply a fix only after the user
   says yes to that specific one; never weaken a security control, disable the firewall, open SSH to
   the world, or turn off logging on the AI's own initiative.

## Boundaries
- This is a **defensive self-audit**. It does not scan, enumerate or test any other computer; for
  an authorized external assessment use the Authorized Web Reconnaissance SOP and `spectranox engage`
  (which stops at a human checkpoint).
- No exploitation, no password cracking, no credential testing, no disabling of security controls
  without the user's explicit, per-change approval. Those stay outside this workflow by design.
