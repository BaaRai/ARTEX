# Vulnerability Findings Summary Report

- **Generated at**: 2026-11-04 09:30:00
- **Total findings**: 3

## Summary

| Severity | Count |
| --- | --- |
| Critical | 0 |
| High | 1 |
| Medium | 1 |
| Low | 0 |

## Vulnerability Details

### 1. [HIGH] SQL injection in /login

- **Class**: sqli
- **Status**: confirmed
- **Ticket ID**: SEC-1
- **Task**: lab web
- **Found at**: 2026-11-03 10:00:00

The id parameter is concatenated.

**Evidence:**

```
GET /login?id=1' -> 500
```

**Detailed report:**

Detailed text.

---

### 2. [MEDIUM] Reflected XSS

- **Class**: xss
- **Status**: pending
- **Found at**: 2026-11-03 11:00:00

q is reflected.

---

### 3. [INFO] info

- **Class**: info
- **Status**: pending
- **Found at**: 2026-11-03 12:00:00

---

