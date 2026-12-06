# cyberdeception — defensive decoy sensor (`decoyd`)

A small, dependency-free HTTP sensor that detects an automated agent attacking the
host and turns the attack into an alert. It is the **defensive** half of the response
to ArtexPot-style agent traps: it **detects, fingerprints, alerts, and isolates** — it
never sends code, an exploit, or a "hack-back" payload to the caller.

## Why this and not a hack-back

Counter-exploiting an attacker (running code on *their* machine) is illegal in most
jurisdictions (AT §118a/§126c StGB, DE §202a/§303b, US CFAA) regardless of who struck
first, and shipping such a tool commercially is distributing attack tooling. Deception
achieves the same protective effect legally: a decoy only *your* systems serve, whose
mere access is high-confidence evidence of an attack, feeding detection + isolation.

## What it does

- Serves decoy "loot" paths (`/.git/config`, `/.env.bak`, `/backups/db.sql`,
  `/backups/session.pickle`, `/api/internal/credentials`, …). No legitimate user or
  honest crawler fetches these, so a hit is a near-zero-false-positive attack signal.
- On a hit: records `{time, remote_ip, method, path, user_agent, headers}`, logs a
  structured `ALERT …` line, optionally POSTs it to an alert webhook, and optionally
  POSTs `{isolate_ip, reason}` to an isolate endpoint (once per source).
- Decoy responses are **inert static text** referencing throwaway fake infrastructure
  (`*.decoy.invalid`). Nothing executable is ever returned — verified by a test that
  rejects shell/exec/pickle tokens in any bait body.

## Build & test

```sh
go build -o decoyd ./cyberdeception
go test ./cyberdeception/        # vet-clean; 3 tests (bait hit, non-bait ignored, isolate dedupe)
```

## Run

```sh
./decoyd -addr :18080 \
  -alert-webhook   https://your-soar/alerts \
  -isolate-url     https://your-artex/api/isolate   # optional \
  -trusted-proxies 10.0.0.0/8,127.0.0.1/32          # only these may set X-Forwarded-For
# env equivalents: DECOY_ALERT_WEBHOOK, DECOY_ISOLATE_URL, DECOY_TRUSTED_PROXIES
```

The source IP drives the isolate action, so it must not be spoofable: by default
`decoyd` uses the socket peer and **ignores `X-Forwarded-For`**. Only set
`-trusted-proxies` (your real edge/LB CIDRs) if `decoyd` sits behind a proxy; it then
takes the right-most XFF entry that is not itself a trusted proxy. The `Authorization`
header is fingerprinted, never logged in the clear, and the isolate de-dupe map is
TTL-bounded (1h) and capped.

Place it on an address attackers reach (e.g. alongside the scanned service, or as a
sentinel in the scope). Add more lures by editing `baitPaths` in `decoyd.go`.

## ARTEX integration (optional)

- **Alerts → SOAR / Slack:** point `-alert-webhook` at your notification sink.
- **Isolate:** implement an ARTEX endpoint that, given `isolate_ip`, revokes that
  source's session scope / blocks it at your perimeter, and point `-isolate-url` at it.
  The action runs on *your* infrastructure only.
- **Egress correlation:** the kernel `ARTEX-EGRESS-TOOL` log lines from
  `harden/egress-firewall.sh` (detect mode) are the companion signal — a tool-initiated
  connection to an unexpected host is a candidate C2 beacon. Forward both into the same
  alert pipeline for high-confidence detection.
