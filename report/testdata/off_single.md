# [HIGH] SQL injection in /login

- **Class**: sqli
- **Severity**: high
- **Status**: confirmed
- **Ticket ID**: SEC-1
- **Task**: lab web
- **Found at**: 2026-11-03 10:00:00
- **Generated at**: 2026-11-04 09:30:00

## Summary

The id parameter is concatenated.

## Evidence

```
GET /login?id=1' -> 500
```

## Detailed Report

Detailed text.
