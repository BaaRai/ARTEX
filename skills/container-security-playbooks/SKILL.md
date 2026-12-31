---
name: container-security-playbooks
description: "Invoke this skill for authorized container and image security review: image vulnerability scanning, SBOM generation, secret scanning in layers, misconfiguration checks and container escape assessment. Reference playbooks live in references/."
---

# Container security playbooks

Authorized container/image targets only.

## References

- `references/` — image vulnerability scan, SBOM generation, image secret scan, image misconfiguration scan and related container security notes.
- `${SKILL_DIR}/references/` — resolved absolute path inside the worker.

## Workflow

1. Obtain the image reference or archive and record its digest; never pull untrusted images on the panel host.
2. Run static scans (vulnerabilities, secrets, misconfigurations, SBOM) inside the authorized worker.
3. Verify suspected secrets or vulnerable packages against the actual running image and confirm reachability before reporting.
4. For escape assessment, work in a dedicated lab; demonstrate capability without affecting the host or other tenants.
5. Record commands, outputs and artifacts with ARTEX evidence gates.
