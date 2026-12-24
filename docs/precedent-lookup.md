# Precedent lookup (optional)

`precedent_lookup` answers two questions an autonomous test run cannot answer
from ARTEX's own data:

- a test is being blocked (a WAF, a sanitiser, a CSP, an SSRF allow-list, a rate
  limit, an earlier fix): how did a real, publicly disclosed report get past it?
- a bug class is about to be tested: how has it been found before, on which
  features, with what requests?

The answers come from [HexBrain](https://hexbrainai.com), an AGPL-3.0 library of
publicly disclosed HackerOne reports, the protections each report got past, and
the reference payloads for 60+ classes. ARTEX's embedded knowledge pack carries
taxonomies only (ATT&CK, WSTG, CWE) and says so in `knowledge/README.md`: no
write-ups, no dynamic feeds. This is the optional layer for the part the pack
deliberately leaves out.

## Configure it

```sh
# a self-hosted instance, or the public one
ARTEX_HEXBRAIN_URL=https://hexbrainai.com
# only if the instance requires keys (it issues them on /account)
ARTEX_HEXBRAIN_KEY=
```

Unset `ARTEX_HEXBRAIN_URL` and the tool is removed from the planner and worker
tool sets, so no schema is carried and nothing changes. A local instance
(`pnpm dev --port 3210`) is reached over plain HTTP; any other host must be
HTTPS, and the URL must be the service root without a path, credentials, query
or fragment.

## What leaves ARTEX

Only three values, and none of them identifies the target:

| Field | Value |
| --- | --- |
| `protection` | one of the fixed ids below |
| `topic` | a bug class or weakness word, at most 64 bytes |
| `blocked_by` | the worker's description of the mechanism |

Before `blocked_by` is sent, URLs, hostnames, IPv4 and IPv6 addresses and e-mail
addresses are replaced with `[target]`, and the text is capped at 200 bytes. The
tool result says what was removed. No asset, host, URL, scope or traffic value is
ever sent, and the tool is on the target gate's no-target list
(`intercept/target_extract.go`), so its arguments are never read as targets.

Protection ids: `waf`, `csp`, `filter`, `ssrf`, `redirect`, `2fa`, `rate`,
`csrf`, `cors`, `access`, `login`, `verify`, `upload`, `path`, `token`,
`sandbox`, `fix`, `other`.

## What comes back

Third-party prose written by researchers about other people's programs. It is
framed for the model as data (the code-owned data envelope), bounded to 20 KB of
rendered output, and labelled as reference material for choosing the next test,
never as proof that this target is affected. Every report keeps its public
`hackerone.com/reports/<id>` URL so a human can read the original.

## Boundaries

- One POST to `<root>/api/v1/find_bypasses` or `<root>/api/v1/get_testing_playbook`.
- 8 second timeout, no redirects followed, 512 KB response cap, answers cached
  for 15 minutes (64 entries).
- The task's selected proxy and CA, its target pins and, when the sandbox is
  required, its egress policy apply to the request exactly as they do to
  `cve_lookup`; both use `policyHTTPClientForTool` in `agent/policyfetch.go`.
- A refused query (unknown class, unknown protection) reports the service's own
  message instead of a transport error; `401`/`403` names `ARTEX_HEXBRAIN_KEY`,
  `429` reports the rate limit.
