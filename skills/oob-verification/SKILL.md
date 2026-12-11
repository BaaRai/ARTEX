---
name: oob-verification
description: "Invoke when a vulnerability is blind: SSRF, blind XXE, blind SQL injection, blind command injection, or stored XSS that fires elsewhere. Uses an out-of-band listener, a unique per-attempt identifier, and correlation between the request you sent and the callback you received. Covers payload construction for each blind class, correlation discipline, what a callback does and does not prove, and how to capture the pair as evidence."
---

# Out-of-band verification

A blind vulnerability produces no visible effect in the response. The only honest proof is
a callback you can tie to a specific request. The listener is interactsh: every payload
gets its own unique subdomain from the client, and the client records what arrived and
when.

## The discipline

1. **One identifier per attempt.** A unique subdomain or path per payload:
   `http://<id>.oob.example/`. If two payloads share an identifier, the callback proves
   nothing about either.
2. **Log the request before you send it.** Record the payload, the parameter, and the
   timestamp with `record_fact`. When the callback arrives you need the pair.
3. **Correlate, then confirm.** A callback proves *reachability*. It becomes a finding
   when you can say what the target reached and why that matters.
4. **Retry once, deliberately.** If no callback arrives, change one variable — DNS only
   versus full HTTP, internal address versus external — and record both attempts.

## By vulnerability class

**SSRF.** Start with a plain HTTP callback to establish that the server makes outbound
requests. Then escalate to what matters: the cloud metadata endpoint
(`169.254.169.254`), an internal admin address, or a protocol handler. A callback from
metadata containing a credential is the finding; a callback to your listener is
reachability.

**Blind XXE.** An external entity pointing at your listener, then a parameter-entity
chain when the response never echoes. Success is the entity being fetched.

**Blind SQL injection.** Out-of-band exfiltration through a database function that makes
a network request, with the data encoded in the hostname. Prove extraction of a value
you did not already know, such as the database version or a table name.

**Blind command injection.** A payload that resolves a unique hostname. Prove command
execution by exfiltrating the output of a harmless command, not by opening a shell.

**Stored XSS.** The callback is the browser fetching a resource you control from the
victim context. Prove it fired in a context where the cookie or token was available.

## What a callback does not prove

- **That the impact is yours.** A shared egress proxy or a scanner may produce callbacks
  from unrelated traffic. The unique identifier is what rules this out.
- **That data was returned.** Reachability is not exfiltration.
- **That a user was affected.** For stored XSS, a callback from your own browser is
  self-XSS until you show a second, victim-side execution.

## Evidence

Bind both halves: the request containing the payload (`proof`) and the callback record
with its timestamp (`supporting`). In the write-up, state the exact payload, the exact
callback time, and the gap between them. If the callback arrived hours later from a
different source address, say so — that is a weaker finding and should be reported as
such.
