---
name: cloud-security
description: Invoke this skill when an authorized target has infrastructure on AWS, Azure, or GCP — exposed storage buckets, metadata-service credential theft, IAM/role privilege-escalation paths, misconfigured serverless functions, and exposed cloud management APIs/consoles.
trigger: cloud security, s3 bucket, blob storage, iam privilege escalation, aws pentest, azure pentest, gcp pentest, metadata service, imds, cloud misconfig, lambda, serverless security, bucket takeover
---

# Cloud Security Testing (AWS / Azure / GCP)

This skill assumes the engagement explicitly authorizes testing the target's cloud
accounts, not just its public-facing application. Cloud providers run their own abuse
detection independent of the target; unauthorized API calls against a provider account you
were not given permission to touch is attacking a third party, not the client.

## Boundaries

- **No destructive testing, ever.** Never write, modify, or delete a cloud resource:
  no bucket object writes/deletes, no IAM policy/role changes, no function code changes,
  no resource creation (including "claiming" an unclaimed bucket/subdomain for a
  takeover PoC). Read-only enumeration and observation only — if proving a finding would
  require changing state, stop and report the theoretical path instead of executing it.
- Only enumerate/access resources (buckets, roles, functions, secrets) that are confirmed
  to belong to the in-scope target. A bucket name guess that resolves to someone else's
  account is out of scope the moment ownership is unconfirmed.
- Credentials obtained from a metadata-service SSRF or a leaked key are proof-of-access
  evidence, not a pivot point: record the capability (e.g., "role X can read bucket Y")
  and stop — do not use the credentials to enumerate the broader account beyond what is
  needed to characterize the exposed role's permissions.
- Never exfiltrate real customer data from a bucket/table to prove exposure. Listing
  object keys, or reading one object's metadata, is sufficient evidence of an
  access-control gap.
- IAM privilege-escalation paths are mapped, never executed: calling a mutating IAM API
  (`CreatePolicyVersion`, `AttachUserPolicy`, `PassRole` into a new resource) to "prove"
  an escalation path is out of bounds even if the held credential permits it.

## Phase 1: Identify the provider and attack surface

- Response headers / DNS / ASN lookups to confirm the provider (AWS, Azure, GCP, or
  multi-cloud).
- Enumerate subdomains pointing at cloud-native services: `*.s3.amazonaws.com`,
  `*.blob.core.windows.net`, `*.storage.googleapis.com`, `*.cloudfront.net`,
  `*.azurewebsites.net`, `*.cloudfunctions.net` (reuse `dns-recon`/`bbot-recon` output).
- Google dorking / GitHub code search for leaked bucket names, access keys, or `.env`
  files referencing cloud resources (pairs with `google-dorking`).

## Phase 2: Storage misconfiguration (read-only)

| Provider | Check |
|---|---|
| AWS S3 | `aws s3 ls s3://<bucket>` (no creds = anonymous), ACL/bucket-policy `list`/`read` grants to `AllUsers` or `AuthenticatedUsers` |
| Azure Blob | `https://<account>.blob.core.windows.net/<container>?restype=container&comp=list` anonymous container listing |
| GCP Storage | `gsutil ls gs://<bucket>`, `https://storage.googleapis.com/<bucket>` anonymous access |

- Bucket/subdomain takeover: a CNAME pointing to an unclaimed bucket name — confirm with
  a DNS lookup plus a provider API response showing `NoSuchBucket`/404. Report the
  evidence of an unclaimed, dangling reference; do not register/claim the bucket to
  demonstrate the takeover, since that creates a resource.

## Phase 3: Metadata-service credential theft (SSRF chain)

Pairs directly with `ssrf-url-bypass` — this phase only applies once an SSRF primitive
already reaches an internal address.

- AWS IMDSv1: `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>`
- AWS IMDSv2 (session-token required, blocks naive SSRF): needs a PUT to
  `/latest/api/token` first — only reachable if the SSRF primitive controls the HTTP
  method and a custom header, not just the URL.
- Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01` with header
  `Metadata: true`.
- GCP: `http://169.254.169.254/computeMetadata/v1/` with header
  `Metadata-Flavor: Google`.
- Record the retrieved role/credential's *scope* (what it can read/do), not just that
  metadata was reachable — an IMDS hit with a role that can do nothing is a lower-severity
  finding than one with broad S3/IAM access.

## Phase 4: IAM privilege-escalation mapping (read-only)

- AWS: with any obtained credentials, `aws sts get-caller-identity`, then
  `aws iam get-user`/`list-attached-user-policies`/`simulate-principal-policy` to map what
  the identity can do. Stop at simulation/enumeration — do not call a mutating API to
  confirm the path works.
- Common escalation paths to check for (PMapper/Pacu-style, enumerate don't exploit):
  `iam:PassRole` + `lambda:CreateFunction`, `iam:CreatePolicyVersion` on self,
  `ec2:RunInstances` with an attached high-privilege instance profile.
- Azure: enumerate role assignments reachable from the held token for Owner/Contributor
  at subscription scope reachable from a low-privilege identity.
- GCP: enumerate IAM bindings reachable from the service-account token for
  `roles/owner` or `roles/iam.serviceAccountTokenCreator` chains.

## Phase 5: Serverless / managed-service exposure

- Exposed function URLs without auth (AWS Lambda function URLs, Azure Functions
  anonymous auth level, GCP Cloud Functions `allUsers` invoker) — invoking a read-only
  endpoint to confirm the missing auth check is fine; do not invoke an endpoint whose
  function performs a write/delete/state-changing action.
- Environment-variable leakage through a function's error output or debug endpoint —
  cloud functions commonly carry the same secrets as the app's `.env`.
- Exposed management consoles/APIs (unauthenticated Kubernetes dashboard on a cloud LB,
  exposed container registry, exposed CI/CD runner with cloud credentials baked in) —
  observe and screenshot/record access; do not use the console to change anything.

## Verification

A cloud misconfiguration finding needs the same evidentiary bar as any other: the exact
API call/URL, the exact unauthenticated response proving the gap, and — for IAM paths —
the policy document or `simulate-principal-policy` output proving the escalation chain is
real rather than theoretical, obtained without executing a single mutating call.
