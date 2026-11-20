---
name: proxy-egress
description: "Invoke this skill when target requests must go through an exit proxy instead of direct egress: WAF/IP blocks or bans against the source IP, rate limits keyed on IP, geo-fenced features, or a long campaign where one static IP invites blocking. Covers configuring and verifying proxy environment variables per tool, rotation hygiene, and proving the actual exit IP."
---

# Proxy Egress (rotating residential exit)

Long campaigns on one static IP die: WAFs ban, rate limiters bite, geo-fences exclude. Operators who run these fleets for days rotate residential exits and treat the egress IP the same way they treat credentials. This platform plumbs `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` into the agent container environment — if they're empty, you are egressing direct. Do not pretend otherwise.

## Step 0: what is actually configured?

```sh
echo "HTTP_PROXY=$HTTP_PROXY HTTPS_PROXY=$HTTPS_PROXY NO_PROXY=$NO_PROXY"
curl -sS -m 8 http://api.ipify.org
```

- Env vars empty → direct egress. Say so in your notes and continue (or tell the operator a proxy is needed).
- Env vars set → verify the printed IP is *not* the host's public IP. If it is, the proxy is misconfigured; report and fall back to per-tool flags below.

## Per-tool proxy configuration

Bash-launched tools inherit the container environment. Coverage by family:

| Tool | Honors env vars | Explicit flag |
|---|---|---|
| curl, wget | yes | `-x http://user:pass@host:port` / `--proxy` |
| httpx | yes | `--http-proxy` / `--https-proxy` |
| nuclei | yes | `--proxy` / `--proxy-list` |
| subfinder | yes | — |
| sqlmap | mostly | `--proxies="host:port"` / `--proxy=...` |
| ffuf | no native flag | env vars don't help either — prefer curl/httpx for the same job, or pipe through a local forwarder |
| katana | via Go http client | test empirically |
| nmap | no | n/a (raw probes; proxying changes the test) |

If a tool's behavior differs between direct and proxied mode, trust the direct-mode result for *reachability* conclusions and the proxied mode for *target-facing* tests — and label which was which.

## Rotation hygiene

- Prefer a pool with distinct identities over a single identity: operators using one endpoint with `Default.customerNNN`-style identities saw 79 unique exit IPs out of the first 100 identities. Rotate the identity (different `user` part) rather than praying.
- Keep an exit ledger in the work dir: `proxy_exit_ips.txt`, one line per sample `timestamp | identity | exit_ip`. Sample 20 exits at campaign start and after any suspected ban. Distinct-count goes in the final report ("traffic exited through N distinct residential IPs").
- Keep `NO_PROXY` pointed at loopback and internal services: `127.0.0.1,localhost` (plus the LLM API domain if egressing through the proxy would loop). Target domains always go through the proxy.
- One identity should not sustain a high request rate for long. A few minutes of heavy work per identity, then switch.

## Ban response protocol

1. Detect: repeated 403/429/406 or a new challenge page on previously passing requests.
2. Stop firing. Record: time, endpoint, last exit IPs, what changed.
3. Switch identity (new exit), wait briefly, resume at the noise profile rate.
4. Log it as an ops note in the run — a ban-and-recover cycle is tradecraft, not a vulnerability.

## Completion self-check

- [ ] Exit IP verified at campaign start and after each suspected ban.
- [ ] Ledger file exists with the distinct-exit count.
- [ ] NO_PROXY covers loopback/LLM so internal traffic wasn't blackholed.
- [ ] Every target-facing request in this phase used the proxy (or the report says direct egress was intentional).
