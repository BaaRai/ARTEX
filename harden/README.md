# harden/ — ARTEX blast-radius + egress hardening

Opt-in, additive hardening against ArtexPot-style traps (a scanned honeypot that gets
code to run inside the agent/tool container and phones home to a C2). None of it
changes application code; all of it is reversible by dropping a `-f` flag.

See `../HARDENING.md` for the full threat assessment and the application-layer
(Go) patches that complement these.

## Files

| File | What |
|---|---|
| `../docker-compose.harden.yml` | Container blast-radius overlay: `cap_drop: [ALL]` (+`NET_RAW` for nmap), `read_only` root + tmpfs, `pids_limit`, ulimits. |
| `../docker-compose.harden-egress.yml` | Egress-firewall sidecar (shares artex's netns, `NET_ADMIN`). Runs `egress-firewall.sh`. |
| `egress-firewall.sh` | iptables egress policy for the tool UID. Modes: `detect` / `enforce-strict` / `enforce-allowlist`. |

## Quick start (safe, blocks nothing)

```sh
docker compose \
  -f docker-compose.yml \
  -f docker-compose.override.yml \
  -f docker-compose.harden.yml \
  -f docker-compose.harden-egress.yml \
  up -d
docker compose logs -f artex egress-firewall     # confirm startup; watch ARTEX-EGRESS-TOOL lines
```

`ARTEX_EGRESS_MODE` defaults to `detect` — it only **logs** tool-initiated outbound
connections (candidate C2 beacons), breaking nothing. Verify a normal scan still runs,
then tighten.

## Egress modes (the real C2 fix)

The `egress/` package is a rate-limiter and the `intercept/` target gate is advisory
(only wired into ARTEX's own HTTP clients) — a tool or injected loader opening a raw
socket to an arbitrary C2 is **not** blocked today. The sidecar closes that below the
Go process:

- **`detect`** (default): log, block nothing. Zero breakage. Start here; feed the logs
  to `cyberdeception/`.
- **`enforce-strict`**: tool UID reaches only loopback (the MITM proxy on `:8788`); all
  other tool-initiated outbound is dropped → the C2 handshake fails. **Requires all
  legitimate target traffic to go through the proxy** — direct-socket tools (e.g. plain
  `nmap` to a target IP) won't reach targets in this mode.
- **`enforce-allowlist`** (recommended end state): tool UID reaches loopback + any IP in
  the `artex_scope` ipset. Wire ARTEX to `ipset add artex_scope <ip>` when a target is
  pinned/approved and `ipset del` when the session ends. Direct-socket scanners still
  reach in-scope hosts; arbitrary C2 egress stays dropped.

Set the mode in `.env`: `ARTEX_EGRESS_MODE=enforce-allowlist`.

## Capability note

`docker-compose.harden.yml` keeps `NET_RAW` so `nmap -sS` works. If you only run
connect scans (`nmap -sT`), delete the `cap_add: [NET_RAW]` block too — then an injected
process cannot craft raw packets at all.

## Not changed on purpose

`docker-compose.bench.yml` uses `network_mode: host` deliberately, to reach a VPN target
network during the Tencent TSec benchmark. That is a benchmark-only config — do **not**
run it against untrusted/live targets, and do not layer these overlays onto it.
