# Cobalt Strike adapter

Cobalt Strike is a commercial C2 framework. There is no official headless CLI, so the kit adapter supports two integration modes:

- **http**: a bridge exposing Cobalt Strike teamserver/beacon operations (for example a community Cobalt Strike MCP/REST bridge or an External C2 gateway) at a configured base URL.
- **cli**: configurable command templates against an installed client/aggressor wrapper (for example a headless Aggressor runner or teamserver automation script).

## Adapter config (`c2/configs/cobaltstrike.example.json`)

```json
{
  "cobaltstrike": {
    "kind": "cobaltstrike",
    "mode": "http",
    "base_url": "https://cs-bridge.internal.example:8443",
    "token_env": "CS_BRIDGE_TOKEN",
    "verify_tls": true,
    "timeout_seconds": 60,
    "endpoints": {
      "status": "/api/status",
      "sessions": "/api/beacons",
      "listeners": "/api/listeners",
      "execute": "/api/beacons/{session}/execute",
      "upload": "/api/beacons/{session}/upload",
      "download": "/api/beacons/{session}/download",
      "generate": "/api/payloads/generate",
      "kill": "/api/beacons/{session}/kill"
    },
    "audit_log": "/workspace/c2-audit.jsonl"
  }
}
```

CLI mode uses the same `command_map` template mechanism as the Adaptix adapter, for example `["aggressor", "--script", "task.cna"]` with placeholders `{session}`, `{command}`, `{local}`, `{remote}`, `{protocol}`, `{host}`, `{port}`, `{os}`, `{arch}`, `{save}`.

## Usage

```bash
python3 c2/c2_adapter.py --config c2-config.json --c2 cobaltstrike status
python3 c2/c2_adapter.py --config c2-config.json --c2 cobaltstrike sessions
python3 c2/c2_adapter.py --config c2-config.json --c2 cobaltstrike execute --session <beacon-id> --command "whoami"
```

## Profile and OPSEC

- Use a reviewed Malleable C2 profile aligned with the emulated threat; document profile name and hash.
- Configure redirectors, HTTPS/mTLS, domain categorization and teamserver access restrictions as authorized.
- Set sleep/jitter, kill dates and process injection choices per scope; record payload hashes and listener configs.
- Prefer least-privilege beacon commands; destructive or persistent actions require explicit approval and cleanup ledger entries.
