# SQL Injection (SQLi)

SQL injection is the classic injection flaw: untrusted input reaches a SQL query
as code rather than data, letting an attacker alter the query's meaning. It maps
to **WSTG-INPV-05** and **CWE-89**.

## Finding candidate parameters

Any value that could reach a query is a candidate: filters, search terms, sort
columns, identifiers, and headers the backend logs or looks up. Parameters that
feed list filtering and sorting are frequent sites because column and order
clauses are hard to parameterize.

## Detecting it safely

Prefer non-destructive signals under an authorized engagement:

- **Error-based**: a single quote changes the response or raises a database
  error that differs from a generic one.
- **Boolean-based**: `AND 1=1` versus `AND 1=2` produce a stable, repeatable
  difference in the response.
- **Time-based**: a conditional delay changes response timing by a set amount,
  confirming inference when there is no visible output.

Confirm with a benign, reversible payload. Do **not** run destructive or
mass-extraction payloads, and never `DROP`, `UPDATE`, or `DELETE` to prove a
point — a boolean or timing difference is proof enough.

## Related

An ORM or template layer can turn the same untrusted input into a different
class — see [Server-Side Template Injection](template-injection.md) when the
sink is a template rather than a query.
