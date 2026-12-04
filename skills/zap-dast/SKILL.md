---
name: zap-dast
description: "Run bounded, authenticated web DAST with ZAP's Automation Framework against an explicitly authorized target."
---

# Authenticated ZAP DAST

The stock worker does not carry a Java runtime. The optional `security-tools`
worker image adds OWASP ZAP 2.17.1 and Prowler. Build/select it with
[`docker-compose.security-tools.yml`](../../docker-compose.security-tools.yml).

Start with the packaged passive plan. Copy it into the task workspace, replace
`example.test`, the login URL/body, the expected logged-in marker, and the exact
include/exclude path expressions. Keep the exact in-scope base URL and paths narrow.
The plan uses environment variables for test-user credentials; never save real
credentials in a committed plan or report. Set `ZAP_USERNAME` and `ZAP_PASSWORD`
for the `zap.sh` process from the task's approved test account. Verify that the
login succeeded (ZAP authentication statistics and an authenticated-only page)
before interpreting scan results.

```sh
mkdir -p .artex/zap
cp /opt/artex/authorized-passive.yaml .artex/zap/plan.yaml
# Edit the copied plan for the authorized host and its real authentication flow.
zap.sh -cmd -autocheck .artex/zap/plan.yaml
zap.sh -cmd -autorun .artex/zap/plan.yaml
```

The passive plan spiders with one thread, caps the crawl at five minutes / depth
four / forty children, waits for passive rules, and writes a JSON report under
`.artex/zap/`.

Active scanning sends attack payloads. Use it only when the rules of engagement
explicitly permit active checks and the operator approves the stated request rate.
The packaged active plan starts with a low-strength policy that enables only
reflected XSS and SQL injection rules, one thread per host, a 250 ms delay, a five
minute total scan cap, and a one minute per-rule cap. Review the target/path scope,
authentication, policy and rate before executing it:

```sh
cp /opt/artex/authorized-active-limited.yaml .artex/zap/active-plan.yaml
# Edit and verify the copy before any scan.
zap.sh -cmd -autocheck .artex/zap/active-plan.yaml
zap.sh -cmd -autorun .artex/zap/active-plan.yaml
```

ZAP traffic must pass through the task egress proxy and the egress policy must
allow the exact target. Avoid logout, account deletion, payment and other
state-changing paths. Treat ZAP alerts as leads; confirm a finding with a
reproducible request/response pair and impact evidence.
