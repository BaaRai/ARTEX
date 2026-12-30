# Testing through an Akamai edge (Bot Manager / WAF)

When an in-scope target sits behind **Akamai** (CDN + WAF + **Bot Manager**), an
end-to-end test has to reach the application *through* that edge. This document
explains which ARTEX request path actually passes Akamai, which one does not and
why, and how to configure it.

> **Authorized use only.** Everything here assumes the target is yours or you
> have explicit written authorization to test it. The operator must approve the
> host in **Task Scope** (`approved_by_operator = true`) before any egress is
> granted — see [SANDBOX.md](SANDBOX.md).

## TL;DR

| Path | Reaches origin directly | Passes Akamai Bot Manager |
| --- | --- | --- |
| Recording/egress proxy (`WebFetch`, `http` tools, `curl` in workers) | ✅ | ❌ |
| `ARTEX_NOISE_PROFILE` + `ARTEX_TARGET_USER_AGENT` | n/a (cosmetic) | ❌ |
| **Shared browser MCP / capture extension (real Chromium)** | ✅ | ✅ |
| Non-browser tools via an impersonating upstream (`ARTEX_EGRESS_PROXY`) | ✅ | ⚠️ fingerprint only, no sensor |

**Use the real-browser path for a 100% end-to-end test through the Akamai edge.**

## Why the default request path does not pass Akamai

Worker tools (`WebFetch`, the built-in `http` tool, and `curl`/CLI tools in the
sandbox) egress through ARTEX's recording/egress proxy. The sandbox injects
`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and lowercase variants) pointing at it
(`sandbox/docker.go`, `agent/worker.go`), and the per-task egress proxy exposes
HTTP/CONNECT on `:3128` and SOCKS5 on `:1080` (`Dockerfile.egress-proxy`).

That proxy is an **MITM recorder** (`go-mitmproxy`): it terminates TLS and
**re-originates the connection using Go's TLS stack**. So what arrives at the
Akamai edge is:

- a **Go JA3/JA4 TLS fingerprint**, not a browser's;
- a **Go HTTP/2 fingerprint** (SETTINGS, frame order, pseudo-header order);
- **no Bot Manager sensor execution**, so the `_abck` / `bm_sz` cookies never
  become valid.

Akamai Bot Manager keys on exactly those signals. It **does not trust the
`User-Agent`**, so the noise profile is not a workaround:
`ARTEX_NOISE_PROFILE` + `ARTEX_TARGET_USER_AGENT` only set a request header and
add pacing/jitter (`egress/egress.go`, `docs/OPS.md`) — there is no JA3/uTLS/
HTTP-2 impersonation in that path. Setting a Chrome `User-Agent` there still
gets challenged or 403'd.

> If the target is **internal and you control the origin**, the simplest test is
> to skip the edge entirely: point the worker at the origin host/IP and send the
> public `Host:` header (replicate any origin secret — `True-Client-IP`,
> origin mTLS, allowlist). Use that when the WAF/Bot Manager is *not* the object
> of the test. The rest of this doc is for when you deliberately want to go
> **through** the Akamai edge.

## Recommended: the real-browser path

The **shared browser MCP** launches a real Chromium managed by ARTEX
(`server/sharedbrowser.go`), configured with ARTEX's proxy + CA so **traffic is
still captured** (findings keep their receipts). Because it is a genuine
browser it:

- presents a real **Chrome JA3/JA4 + HTTP/2 fingerprint**, and
- **executes the Bot Manager sensor JS**, producing valid `_abck` / `bm_sz`.

That is what clears the Akamai edge.

### Enable it

In `ARTEX_SANDBOX=required` mode (the default), the private browser MCP is
skipped, and the shared browser is attached **only** when `target_gate` is on or
an explicit egress proxy is configured (`server/assembly.go`, `docs/SANDBOX.md`).
So:

1. **Turn on `target_gate`** for the task (or configure an explicit egress
   proxy), so the shared browser MCP is attached to the panel.
2. **Approve the Akamai-fronted host in Task Scope** —
   `POST /api/tasks/{id}/scope` with operator approval
   (`approved_by_operator = true`). Without an approved scope row the per-task
   proxy denies egress with `HTTP 403`; target-gate approval alone only clears
   the tool-call gate, not egress (`docs/SANDBOX.md`).
3. **Run the web intents through the browser MCP**, not through `http`/
   `WebFetch`. The browser navigates the real page, the sensor runs, Akamai
   issues valid cookies, and ARTEX captures every exchange.

### Lowest-friction alternative: the capture extension

Install the ARTEX browser extension in your own logged-in Chrome, browse the
Akamai-fronted app, and the extension ships the traffic to
`POST /api/traffic/ingest`. Fingerprint and sensor are 100% real with zero
fingerprint configuration — ideal for authenticated flows you can drive by hand.

## Optional: impersonating upstream for non-browser tools

If you need non-browser tools (scanners, `curl`) to also traverse the edge, the
recording proxy cannot turn itself into Chrome. You need an **upstream hop that
speaks a Chrome TLS/HTTP-2 fingerprint** (e.g. a uTLS/`tls-client`-based proxy
or `curl-impersonate` behind a small proxy) and route ARTEX's egress through it.

ARTEX reads an explicit egress proxy from **`ARTEX_EGRESS_PROXY`** (and
`HTTP_PROXY`/`HTTPS_PROXY` on the browser/panel path — `server/assembly.go`), so
point that at the impersonating hop, which is what actually talks to Akamai. See
[`docker-compose.impersonate.yml`](../docker-compose.impersonate.yml) for a
scaffold overlay.

> ⚠️ This gets you a browser-like **fingerprint** but **not** a valid Bot
> Manager **sensor** (`_abck`). Against Bot Manager configs that require the
> sensor, only the real-browser path above works end to end. Treat the
> impersonator as a complement for fingerprint-gated (not sensor-gated)
> endpoints.

## Checklist

- [ ] Target is in scope and operator-approved (`approved_by_operator = true`).
- [ ] For edge traversal: `target_gate` on, shared browser MCP attached.
- [ ] Web intents routed through the browser MCP / extension, not `http`.
- [ ] (Optional) `ARTEX_EGRESS_PROXY` → impersonating upstream for CLI tools.
- [ ] Do **not** rely on `ARTEX_TARGET_USER_AGENT` to pass Akamai — it won't.
