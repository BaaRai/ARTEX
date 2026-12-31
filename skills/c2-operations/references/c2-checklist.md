# C2 operations checklist

## Planning

- [ ] Written authorization for C2 infrastructure, listeners, protocols, implant OS/arch, target hosts and actions.
- [ ] Approved C2 frameworks (Sliver, Adaptix, Cobalt Strike, Mythic, Havoc, etc.), teamserver/redirector hosts and domains.
- [ ] Scope boundaries, forbidden techniques, kill dates, cleanup owner and emergency contact.
- [ ] Logging/audit plan for every listener, implant, session, command, upload/download and payload.

## Infrastructure and OPSEC

- [ ] Teamserver isolated from untrusted networks; strong auth, TLS, restricted management access.
- [ ] Redirectors/domain fronting/categorization configured as authorized; no direct teamserver exposure.
- [ ] Consistent client identity (User-Agent, host headers, TLS/JA3 profile) aligned with emulated threat.
- [ ] Sleep/jitter, working hours, kill date and process injection choices documented.
- [ ] Payload/artifact storage, hashes and delivery path recorded.

## Operations

- [ ] Listeners verified; implant generation parameters match scope and architecture.
- [ ] Session inventory tracked (host, user, privilege, PID, protocol, last check-in).
- [ ] Tasking minimal and authorized; destructive commands require explicit approval.
- [ ] Credentials/artifacts handled per vault policy; masked in reports.
- [ ] Lateral movement and persistence only inside approved scope and cleanup ledger.

## Detection and reporting

- [ ] Telemetry expected for each action (process creation, network connections, EDR/AV, auth events, logs).
- [ ] Findings record produced/consumed artifacts and C2 chain.
- [ ] Residual fingerprints, detection gaps and mitigations reported honestly.

## Cleanup

- [ ] Kill sessions/beacons; remove implants, listeners, payloads, redirectors and created artifacts.
- [ ] Revoke tokens/certificates/accounts used; verify no residual access.
- [ ] Archive audit logs and cleanup ledger with the engagement record.
