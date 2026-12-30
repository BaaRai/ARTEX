# Incident Triage & Legal Compliance Workflow (CERT-In / GDPR)

## Purpose
Structured defensive response playbook when investigating a suspected security incident, suspicious listening service, or exposed asset on an authorized Linux/Spectranox host.

## Step-by-Step Procedure
1. **Preserve Evidence First (Do Not Destroy Volatility)**:
   - Avoid rebooting or deleting suspicious logs before capturing live system state.
   - Run `sudo spectranox system` (or `inspect_system`) to snapshot running processes, listening TCP/UDP sockets (`ss -tulnp`), open windows, and resource usage with UTC timestamps.
2. **Check Regulatory Notification Clocks Immediately**:
   - **India (CERT-In 2022 Directions)**: Covered cybersecurity incidents must be reported to CERT-In within **6 hours** of noticing or being brought to notice; ensure NTP-synchronized logs are preserved for 180 days.
   - **EU (GDPR Art. 33)**: Breaches involving personal data require supervisory authority notification within **72 hours** unless unlikely to risk individuals' rights.
3. **Contain Safely Without Blind Destruction**:
   - Restrict compromised services at the firewall (`ufw`/`nftables`) or isolate the host network segment while keeping forensic evidence intact.
4. **Inspect Configurations & Rotate Exposed Credentials**:
   - Study affected configs safely via `sudo spectranox study <config_path>` (secrets are automatically redacted by Spectranox guardrails).
   - Rotate any exposed API keys, SSH keys, database passwords, or session signing secrets.
5. **Harden & Verify Remediation**:
   - Patch vulnerable packages, close unintended ports (e.g., `3306`, `5432`, `6379`), enforce key-only SSH, add missing HTTP security headers, and re-verify with a controlled Nmap check.
6. **Document Post-Mortem**:
   - Record root cause, timeline, containment actions, and preventive controls for management and legal compliance records.
