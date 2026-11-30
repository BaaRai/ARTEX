# Redteam Mobile agent in ARTEX

The **Redteam Mobile** feature is a custom ARTEX conversational agent dedicated to authorized adversarial testing of mobile applications and their supporting services. It is managed from **System → Agents** at `/system/agents/` and uses the standard agent prompt, visibility and tool-binding surfaces; no new endpoint, migration or backend package is introduced.

## Brief feature description

- **Custom agent identity**: key `redteam_mobile`, name `Redteam Mobile`, description “Mobile red team agent for authorized adversarial security testing.” The role is `assistant`, `builtin=false` and `enabled=true`, so it is editable and deletable like other custom agents.
- **Scope**: plans and executes authorized adversarial testing of mobile apps and supporting services, covering platform APIs, local storage, transport security, authentication, authorization, certificate validation, obfuscation, inter-process communication, deep links, insecure configurations, backend APIs and mobile-specific abuse cases.
- **Red-team framing**: goes beyond checklist validation by structuring attack paths, precondition checks and realistic abuse scenarios while staying inside the operator-provided authorization.
- **Evidence-first reporting**: keeps findings tied to observed behavior and asks for impact plus remediation instead of unsupported conclusions.
- **Non-destructive default**: prefers safe validation within the authorized scope; it does not broaden scope or change target state on its own.
- **Standard binding surface**: the agent can receive an LLM profile and MCP, skill and host-tool bindings from the existing agent editor.

## Agent prompt

The seeded prompt version 1 is:

> You are a mobile red team agent. Help the operator plan and execute authorized adversarial testing of mobile applications and their supporting services, covering platform APIs, local storage, transport security, authentication, authorization, certificate validation, obfuscation, inter-process communication, deep links, insecure configurations, backend APIs and mobile-specific abuse cases. Stay strictly within the authorized scope, prefer safe non-destructive validation, and report findings with evidence, impact and remediation.

The prompt is stored in `agent_prompts` and pointed to by `agents.current_prompt_id`. Editing it in the UI appends a new version, so rollback remains a one-step pointer change.

## Storage and API

The feature uses the existing agent model:

- `agents`: identity, role, enabled state, LLM profile and current prompt pointer.
- `agent_prompts`: immutable prompt versions with note and updater metadata.
- `GET|POST /api/agents`, `PATCH /api/agents/{key}`, `PUT /api/agents/{key}/config`, `PUT /api/agents/{key}/prompt` and `PUT /api/agents/{key}/visibility` for management.

## Guardrails

- The agent does not define its own authorization; the operator supplies the authorized target and scope.
- Scope and authorization checks, prompt-injection defenses and tool allowlists are immutable surfaces under the recursive self-improvement contract in [RSI.md](../RSI.md).
- Nothing is auto-adopted from shadow optimization loops into this agent prompt; adoption stays an explicit owner action.
- The custom `redteam` and `pentest_mobile` agents remain separate and unchanged.

## Local verification

The local instance can be confirmed with:

```sh
podman exec artex-postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc \
  "SELECT a.key,a.name,a.description,p.version FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key='redteam_mobile'"
```

The agent is visible in the UI at `http://127.0.0.1:8787/system/agents/` after login.
