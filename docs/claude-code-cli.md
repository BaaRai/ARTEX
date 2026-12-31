# Claude Code CLI as an LLM backend (experimental)

The `claude-code-cli` profile format runs ARTEX's agents on a [Claude Code](https://code.claude.com/docs) CLI that is installed and logged in on the ARTEX server. It needs no `ANTHROPIC_API_KEY`, and ARTEX has no login flow of its own.

**Check your terms first.** You are responsible for whether your Anthropic plan allows this automated use. ARTEX uses the unmodified CLI, but that does not settle the question. Usage counts against the limits of your plan.

## How it works

ARTEX starts one CLI process for each model turn and gives it the conversation and the list of ARTEX's tools. The CLI's own tools are off, and so are your CLI settings, hooks, plugins and MCP servers. Settings that an administrator manages still apply.

The CLI only proposes tool calls. ARTEX stops the process when the reply ends and runs the calls in its own loop. Interception rules, approvals, scope checks, token budgets, compaction and transcripts therefore work as they do with an API key.

## Set up on a host

1. Install the CLI. This format is tested with version 2.1.353. It relies on the CLI's session file format, so test the connection again after a CLI update.
2. Run `claude auth login` as the user that runs ARTEX.
3. In **System → LLM**, create a profile with the format **Claude Code CLI**. Enter `sonnet`, `opus`, `haiku` or a full model ID.
4. Click **Test connection**.

Without a sandbox, worker commands run as the same user and can read that user's CLI login. Use the [sandbox](SANDBOX.md).

## Set up with Docker Compose

Released images do not contain the CLI, so build the image from a checkout.

1. On any machine with the CLI, run `claude setup-token`. It prints a long-lived token.
2. Add the token to `.env`:

   ```dotenv
   ARTEX_WITH_CLAUDE_CODE=1
   CLAUDE_CODE_OAUTH_TOKEN=<token>
   ```

3. Build and start the stack:

   ```bash
   docker compose build artex artex-runner
   docker compose --profile build-only build artex-worker artex-egress-proxy
   docker compose up -d
   ```

4. Create and test the profile as described above.

Only the `artex` container receives the token. ARTEX removes it from its environment at startup, like its other secrets, and passes it only to the CLI process.

## Environment-based setup

Set `ARTEX_LLM_PROVIDER=claude-code-cli` and, optionally, `ARTEX_LLM_MODEL`.

## Failover

The format works in task chains and in the failover pool. When the plan's usage limit is reached, a task moves to the next profile in its chain, for example one with an API key. A temporary rate limit follows the profile's retry settings.

## Limits

- The CLI does not use a profile's proxy or ARTEX's model URL guard. If the server needs a proxy, set `HTTPS_PROXY` in its environment.
- The CLI ignores temperature, stop sequences, session headers and the custom User-Agent.
- A profile that has a saved API key cannot be converted. Create a new one.
- An older ARTEX version does not start on a database that this version has upgraded, with or without a CLI profile. To downgrade, restore the dump taken before the upgrade, as [OPS.md](OPS.md) describes.
