---
name: cloud-and-infra-security
description: "Invoke this skill for authorized cloud, Linux, Windows and enterprise infrastructure testing: AWS, Azure, GCP identity and storage exposure, IAM privilege escalation, EOL services/frameworks, Linux/Windows privilege escalation, host and service enumeration. Reference playbooks live in references/."
---

# Cloud and infrastructure security

Authorized targets only. Follow the engagement scope and ARTEX gates; cloud control-plane actions and state changes require explicit authorization and a cleanup ledger.

## References

- `references/` — playbooks for AWS/Azure/GCP recon, IAM privilege escalation, storage/secret exposure, compute and serverless review, EOL OS/services/frameworks, Linux and Windows privilege escalation, SMB/WinRM access and related checks.
- `${SKILL_DIR}/references/` — resolved absolute path inside the worker. List or grep the directory, then read only the playbook that matches the asset.

## Workflow

1. Inventory identities, endpoints, exposed storage and metadata services; record accounts, regions, roles and scopes as facts.
2. Test least privilege from the outside in: public storage, anonymous access, metadata endpoints, then authenticated IAM paths and privilege escalation.
3. Treat cloud metadata (169.254.169.254, fd00:ec2::254, Alibaba/Azure endpoints) and internal services as high-value targets only inside authorized scope.
4. For Linux/Windows hosts, enumerate services, permissions, scheduled jobs, credentials and patch level; validate escalation paths with a confirming action rather than a banner.
5. Record every state change, secret exposure and cleanup action; mask secrets in report bodies and never exfiltrate real user data.
6. Use ARTEX `record_fact`/`report_finding` with verbatim evidence and bind captured traffic where applicable.
