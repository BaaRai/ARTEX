---
name: oast
description: "Use an operator-approved Interactsh server to detect and correlate out-of-band callbacks during authorized API and web testing."
---

# Out-of-band callback testing

Use this skill only for an in-scope application and an Interactsh server approved
for the task. The OAST server is an independent destination: it must be explicitly
allowed by the task's egress policy. Prefer a task-dedicated self-hosted server;
do not silently use Interactsh's public default servers.

The standard worker image includes `interactsh-client` v1.4.1 and
`artex-oast-annotate`. Use a task-local directory for payloads and JSONL events:

```sh
mkdir -p .artex/oast
interactsh-client -disable-update-check -auth=false \
  -server "$ARTEX_OAST_SERVER" -json -number 3 \
  -payload-store -payload-store-file .artex/oast/payloads.txt \
  -poll-interval 3 -o .artex/oast/events.jsonl
```

The client remains active while it polls; stop it after the approved test window.
For a protected self-hosted service, supply its short-lived session token using
the client's `-token` option. Do not put tokens in source control or reports.
Only send inert, unique callback markers through test inputs that are in scope.
Do not use hosted payload files, SMB/FTP listeners, or metadata-service payloads
unless the operator specifically approved that technique and server configuration.

Record a `mapping.json` with opaque callback IDs and references to the exact
requests sent, for example:

```json
{
  "probes": [
    {"correlation_id": "replace-with-generated-id", "probe": "blind-ssrf", "request_ref": "req-17"}
  ]
}
```

Then produce a redacted JSONL correlation report:

```sh
artex-oast-annotate --events .artex/oast/events.jsonl \
  --mapping .artex/oast/mapping.json > .artex/oast/correlated.jsonl
```

The annotator retains only protocol, timestamp, optional DNS query type, and the
operator-supplied references. It drops raw requests/responses and source addresses.
It never joins on IP or time alone. A callback is evidence that an interaction
occurred; verify which request caused it and independently establish impact before
reporting a vulnerability.
