---
name: cloud-assessment
description: "Review an operator-run Prowler cloud or Kubernetes posture assessment and map findings to ARTEX evidence."
---

# Prowler cloud posture assessment

Prowler 5.52.0 is packaged in the optional `security-tools` image. It supports
cloud and Kubernetes posture checks. A live assessment needs provider credentials.
ARTEX deliberately strips ambient AWS, GCP and Azure credentials from task worker
processes, so do not put cloud keys in task files, task credentials, prompts or
reports, and do not try to run a live provider scan from an ARTEX worker.

Have the operator run Prowler from a trusted workstation or CI runner using a
short-lived, read-only identity scoped to the approved account, subscription,
project, cluster and regions. The lock file in the project can provision the same
CLI version in a local Python 3.11 environment:

```sh
python3 -m venv .venv-prowler
. .venv-prowler/bin/activate
python -m pip install --require-hashes -r requirements-prowler.lock
prowler -v
```

The operator should choose the provider and explicit tenant/account/region scope,
then save the JSON/CSV report to a task upload. Review that report, preserve its
scan time and provider scope, and map each candidate to resource evidence and a
control owner. A failed check is a lead to verify against current provider state;
it is not by itself proof of exploitability or business impact. Do not request,
copy, or persist the provider credentials in ARTEX.

For AWS, verify the selected profile points at the approved account before
scanning, then constrain the scan to approved region(s):

```sh
aws sts get-caller-identity --profile "$PROWLER_PROFILE"
prowler aws --profile "$PROWLER_PROFILE" --region "$PROWLER_REGION" \
  --output-formats json-asff --output-directory ./prowler-output
```

The CLI also accepts provider-specific service and resource filters. See the
[Prowler AWS CLI guide](https://github.com/prowler-cloud/prowler/blob/master/docs/user-guide/providers/aws/getting-started-aws.mdx)
and check `prowler aws --help` for the installed version before adding them.

The optional image contains the CLI for operator-managed deployments that already
provide a secure provider identity outside ARTEX's task worker. The standard
worker never inherits such credentials.
