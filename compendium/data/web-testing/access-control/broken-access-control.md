# Broken Access Control (BAC)

Broken access control covers any case where a user can act outside their
intended permissions: reading or changing another tenant's data, reaching an
admin-only function, or escalating role. It maps to **WSTG-ATHZ** and
**CWE-284 / CWE-285**.

## When to test it

Test authorization whenever the application has more than one role, more than
one tenant, or any object a user owns. Authorization is enforced per request, so
every endpoint is its own test — a UI that hides a button proves nothing.

## Classes to check

- **Vertical privilege escalation**: a low-privileged user reaching a
  higher-privileged function (admin panels, user management, feature flags).
- **Horizontal access**: one user reaching another user's objects of the same
  type — see [IDOR / BOLA](idor.md).
- **Missing function-level checks**: an endpoint that trusts the client to not
  call it (hidden menu items, disabled form fields).

## Evidence that proves it

Two accounts, same request, different subject: capture account A's authenticated
request, replay it with account B's session against A's object id, and show the
object returned. Record the request, the swapped identifier, and the
cross-account response body as the finding evidence.

## Boundaries

Only exercise accounts and objects that are in scope for the engagement. Do not
modify or destroy another tenant's data to prove access — a read is proof
enough.
