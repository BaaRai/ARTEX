# Insecure Direct Object Reference (IDOR / BOLA)

An IDOR — called **BOLA** (Broken Object Level Authorization) in the API world —
is a horizontal access-control flaw: the application exposes an object
identifier and authorizes the request on the identifier alone, without checking
that the caller owns the object. It is a specific case of
[Broken Access Control](broken-access-control.md), mapping to **WSTG-ATHZ-04**
and **CWE-639**.

## Where identifiers hide

- Path and query parameters: `/api/invoices/1043`, `?account=88`.
- Request bodies and JSON fields: `{"user_id": 88}`.
- Opaque-looking but guessable values: sequential ids, short UUIDs reused across
  tenants, base64 of a small integer.

## How to test

1. Authenticate as account A and record a request that returns one of A's
   objects.
2. Note the object identifier in the path, query, or body.
3. Replay the request as account B (B's session, A's identifier).
4. If B receives A's object, the object-level check is missing.

Increment, decrement, and swap identifiers. For sequential ids, a small range
sweep shows whether the flaw is systemic or one endpoint.

## Severity

Scope drives severity: a single record read is lower than an enumerable range
that exposes every tenant, and a writable IDOR (changing another user's object)
is higher than a readable one.
