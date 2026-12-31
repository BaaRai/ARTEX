# AdaptixC2 adapter

AdaptixC2 (Adaptix-Framework) is a modular C2 framework with a teamserver and client. The kit adapter supports two modes:

- **http** (default): calls the teamserver/bridge REST endpoints configured in the adapter config.
- **cli**: runs configurable command templates against an installed Adaptix CLI/client binary.

## Adapter config (`c2/configs/adaptix.example.json`)

```json
{
  "adaptix": {
    "kind": "adaptix",
    "mode": "http",
    "base_url": "https://adaptix.internal.example:4321",
    "token_env": "ADAPTIX_API_TOKEN",
    "verify_tls": true,
    "timeout_seconds": 60,
    "endpoints": {
      "status": "/api/status",
      "sessions": "/api/sessions",
      "listeners": "/api/listeners",
      "execute": "/api/sessions/{session}/execute",
      "upload": "/api/sessions/{session}/upload",
      "download": "/api/sessions/{session}/download",
      "generate": "/api/generate",
      "kill": "/api/sessions/{session}/kill"
    },
    "audit_log": "/workspace/c2-audit.jsonl"
  }
}
```

Tokens are read from the environment variable named by `token_env` (never hard-coded in the file). Set `verify_tls: false` only in labs with self-signed certificates.

## CLI mode

```json
{
  "adaptix": {
    "kind": "adaptix",
    "mode": "cli",
    "cli_bin": "adaptix-client",
    "command_map": {
      "sessions": ["sessions"],
      "listeners": ["listeners"],
      "execute": ["exec", "{session}", "{command}"],
      "upload": ["upload", "{session}", "{local}", "{remote}"],
      "download": ["download", "{session}", "{remote}", "{local}"],
      "generate": ["generate", "--protocol", "{protocol}", "--host", "{host}", "--port", "{port}", "--os", "{os}", "--arch", "{arch}", "--save", "{save}"],
      "kill": ["kill", "{session}"]
    },
    "timeout_seconds": 60,
    "audit_log": "/workspace/c2-audit.jsonl"
  }
}
```

## Usage

```bash
python3 c2/c2_adapter.py --config c2-config.json --c2 adaptix status
python3 c2/c2_adapter.py --config c2-config.json --c2 adaptix sessions
python3 c2/c2_adapter.py --config c2-config.json --c2 adaptix execute --session <id> --command "whoami"
```

Adjust `endpoints` or `command_map` to match your Adaptix server version and deployment. All operations are logged to the audit JSONL file; use it as part of the cleanup ledger.

## OPSEC notes

- Restrict teamserver access with VPN/allowlist and TLS; rotate tokens.
- Keep listener profiles and agent builds consistent with the emulated threat.
- Record every generated agent hash and cleanup action.
