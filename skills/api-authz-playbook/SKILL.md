---
name: api-authz-playbook
description: "Invoke when testing authorization on APIs: IDOR, BOLA, BFLA, tenant isolation, mass assignment, GraphQL field-level access. Requires two real identities and proves access with the response body from the wrong identity, not with a status code. Covers identity setup with task credentials, object and function enumeration order, the two-identity proof pattern, mass-assignment probes, GraphQL and batch-endpoint pitfalls, and the false positives that get authorization findings rejected."
---

# API authorization playbook

Broken authorization is the most common serious API flaw and the easiest to report
wrongly. A 200 from another user's object is proof; a 403 that should be a 200 is not.

## Set up two identities first

Use `save_task_credential` to store both accounts, and `list_task_credentials` to reuse
them across turns. You need:

- **Identity A** — the attacker: the lowest-privilege account that can reach the feature.
- **Identity B** — the victim: a *different* tenant or user with data that matters.

If the application has no second tenant, create a second account yourself and populate
it with recognisable data (`victim-marker-<random>`), so a leak is unmistakable. Never
use the operator's account as the victim.

## Order of work

1. **Map the object model.** From the UI and the API, collect the identifiers: numeric
   ids, UUIDs, slugs, composite keys. Note where they appear — path, query, body,
   header, JWT claim.
2. **Enumerate as A, then replay as B.** For every endpoint that takes an object
   identifier, send A's request with B's identifier. Compare the full body, not the
   status.
3. **Try the reverse.** Send B's identifier as A while A is authenticated — this is the
   actual attack; step 2 only tells you the endpoint exists.
4. **Check function-level access.** A low-privilege account calling an admin route:
   `/api/admin/…`, `PUT /users/{id}/role`, export and bulk endpoints.
5. **Check mass assignment.** Add fields the UI never sends: `role`, `is_admin`,
   `tenant_id`, `verified`, `balance`, `owner_id`. Success is the field changing in a
   subsequent read.

## The two-identity proof

The finding is one request from A that returns B's data. Capture:

- A's request (token included, but redact it in the write-up),
- the response containing B's marker,
- a second request as B showing the same object is genuinely B's.

That triple is what makes the finding undeniable. `bind_finding_traffic` with role
`proof`, and bind the B-side request as `baseline`.

## Where authorization bugs hide

- **Nested resources.** `/orgs/{org}/projects/{id}` checks the org but not the project.
- **Batch endpoints.** `POST /items/batch` with ids from several tenants.
- **Export and report jobs.** They often re-query without the caller's tenant filter.
- **GraphQL.** Query a field the UI never requests; check node-level access and
  introspection for mutations that bypass resolvers.
- **File and attachment ids.** Download endpoints frequently skip the owner check.
- **Soft-deleted objects.** Access to a deleted record is still a leak.
- **Search and autocomplete.** They leak names and emails without an id at all.

## False positives to avoid

- Accessing **your own** object with a different id format.
- Objects that are **intentionally public** (shared links, published content).
- **Unguessable ids alone** — a UUID you obtained legitimately is not a bypass; the
  finding needs the missing check, demonstrated.
- **Client-side hiding** with a server-side check behind it: verify the server, not the UI.
- **Error-message differences** that reveal existence but not data — that is an
  information leak, at most low, and only if the object is sensitive.

## Reporting

Name the object, the two identities, and what leaked. "GET /api/invoices/8842 as
tenant A returns tenant B's invoice with billing address and amount" is a finding.
"IDOR in invoices" is not. Severity follows the data and the breadth: one object on
request is lower than an enumerable range of every tenant's records.
