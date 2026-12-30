# Spectranox AI gateway

`spectranox_gateway.py` is the vendor-side server that sits in front of the
Spectranox models (vLLM or llama.cpp running on RunPod, or any other
OpenAI-compatible model server). Licensed Spectranox OS devices talk to it with
an OpenAI-compatible API. For every call it:

1. checks the license in the Firebase Realtime Database (`spectranox/licenses/<key_hash>`),
2. checks that the device is named and not blocked,
3. enforces the edition's model-size cap (by edition id: student 4b (Free Edition), security 24b,
   enterprise 92b (Ultimate Security Edition), or the
   license's own `max_tier` override),
4. refuses the call when the credit balance is not above zero or the license already has
   too many calls running,
5. forwards the chat request to the model server registered for the requested tier,
6. takes credits with the database's atomic increment and writes one usage record.

It is one Python file, standard library only, plus the `openssl` command (Ed25519 for the
identity proof, RS256 for the Google service-account token). It does not depend on any
other Spectranox file.

## Endpoints

| Method and path | Auth | Answer |
|---|---|---|
| `GET /healthz` | none | `{"ok": true, "version": "..."}` |
| `GET /v1/hello?nonce=<32 hex>` | none | `{"host", "nonce", "ts", "sig"}`: Ed25519 signature over `b"spectranox-gateway-v1\n" + host + b"\n" + nonce + b"\n" + str(ts)` (SPEC.md 1.5). Only for hosts listed in `public_hosts`. |
| `GET /v1/models` | license | the tiers this license may use and that have a registered model server, as `spectranox-<tier>` |
| `GET /v1/account` | license | `{"edition", "status", "credits", "max_tier"}` |
| `POST /v1/chat/completions` | license | OpenAI chat completions, streaming or not, passed through to the upstream |
| `POST /v1/downloads` | license | `{"artifact": "<id>"}` -> `{"urls": [...]}` from `spectranox/gateway/downloads/<id>` |

"license" means `Authorization: Bearer spx1.<key_hash>.<cloud_token>` plus
`X-Spectranox-Machine: <machine id>`. The device builds the token as
`hmac_sha256(license key, "spectranox-cloud-v1")`; the license record stores only
`cloud/auth = sha256(cloud_token)`, and the gateway compares the hashes in constant time.
The raw license key never reaches the gateway.

### Checks, in order, and their errors

Every refusal has the body `{"error": {"code": "...", "message": "..."}}`.

| Check | Status | Code |
|---|---|---|
| request body larger than `request_max_bytes` / no Content-Length | 413 / 400 | `bad_request` |
| bearer is not `spx1.<32 hex>.<64 hex>` | 401 | `license_inactive` |
| no license record | 401 | `license_inactive` |
| `cloud/auth` missing or not matching | 401 | `license_inactive` |
| revoked, expired, or `status: "suspended"` | 403 | `license_inactive` |
| no `X-Spectranox-Machine` header, or `devices/<machine>/blocked` | 403 | `device_not_allowed` |
| body is not a JSON object, `messages` empty | 400 | `bad_request` |
| (chat) model is not exactly `spectranox-<known tier>` | 400 | `bad_request` |
| (chat) tier above the license's cap | 403 | `tier_not_allowed` |
| (chat) `credits/balance` not above 0 | 402 | `insufficient_credits` |
| (chat) more than `max_concurrent_per_license` calls running | 429 | `rate_limited` (with `Retry-After: 2`) |
| no model server registered for the tier, upstream timeout, connection failure or 5xx | 502 | `upstream` |
| upstream refuses the request as invalid (400/413/422) | 400 | `bad_request` (with the upstream's reason) |
| upstream answers 429 | 429 | `rate_limited` |
| license database unreachable | 503 | `upstream` (fail closed: no chat without a license check) |

The edition and the cap always come from the license record. Anything the client sends
(`edition`, `max_tier`, extra headers) is ignored.

## What the chat call forwards

Only these request fields reach the model server: `messages`, `max_tokens`,
`max_completion_tokens`, `temperature`, `top_p`, `stop`, `stream`, `tools`, `tool_choice`,
`response_format`, `seed`, `frequency_penalty`, `presence_penalty`, `reasoning_effort`,
`parallel_tool_calls`. Everything else (`base_url`, `api_key`, `user`, ...) is dropped,
`model` is replaced with the upstream's model name, and the upstream's own API key is sent.
When streaming, `stream_options` is set to `{"include_usage": true}` so the server reports
token counts in its last chunk.

Streaming replies are forwarded line by line as they arrive (nothing is buffered). The
gateway reads the usage chunk on the way through and charges after the stream ends.

## Pricing and charging

Pricing is per tier: `{"in_per_1k": n, "out_per_1k": n}` (default 1 and 1). One call costs

    max(1, ceil((prompt_tokens * in_per_1k + completion_tokens * out_per_1k) / 1000))

credits. Token counts come from the upstream's `usage` object; when it has none, the
gateway estimates characters / 4 (prompt from the message texts, completion from the reply
text). The charge is applied with the Realtime Database server value
`{".sv": {"increment": -n}}` on `credits/balance` and `+n` on `credits/used`, so concurrent
calls never lose an update; `credits/updated` gets the time.

- Successful call: charged as above, at least 1 credit.
- Client disconnects during a stream: the upstream call is closed and the client is charged
  for what was produced up to that point (estimated, since the usage chunk never came).
- Upstream fails (error status, timeout, broken stream): no charge.

## What it stores

One record per chat call that reached a model server, at
`spectranox/usage/<key_hash>/<yyyymmdd>/<push id>`:

    {"ts", "machine", "edition", "tier", "model", "stream", "status",
     "prompt_tokens", "completion_tokens", "estimated", "credits", "duration_ms"}

`status` is `ok`, `client_disconnected` or `upstream_error`. No prompt or reply text is
ever stored. It writes nothing else besides the three `credits/` fields.

## Logs

One line per call on stderr:

    2026-12-22T10:00:00Z key=01234567 path=/v1/chat/completions tier=4b status=200 in=11 out=7 credits=1 ms=842

`key` is the first 8 characters of the key hash. Prompts, completions, bearer tokens and
upstream API keys are never logged.

## Configuration

`--config FILE` (or `SPECTRANOX_GATEWAY_CONFIG`) names a JSON file; see
`gateway.example.json`. Keys:

| Key | Default | Meaning |
|---|---|---|
| `listen` | `"0.0.0.0:8080"` | address and port |
| `db_url` | (required) | `https://<project>-default-rtdb.firebaseio.com` |
| `auth` | | path of a Google service-account JSON file (preferred; the gateway signs a JWT with RS256 and exchanges it for an access token, cached for its lifetime) |
| `db_secret_file` | | path of a file holding a legacy database secret (used only when `auth` is empty) |
| `allow_db_without_credentials_on_loopback` | `false` | tests only: start without `auth` or `db_secret_file` when `db_url` is on this machine (127.0.0.1, ::1, localhost). Otherwise the gateway refuses to start without one of them: it could read licenses but every credit charge would be refused |
| `identity_key` | | Ed25519 private key (PEM) for `/v1/hello` |
| `public_hosts` | `[]` | host names (with `:port` when not the default port) the gateway signs for, exactly as clients put them in the Host header |
| `upstreams` | `{}` | `{"<tier>": {"url": "https://.../v1", "model": "...", "api_key": "..." }}`; use `"api_key_env": "NAME"` instead of `api_key` to read the key from an environment variable |
| `upstreams_from_db` | `false` | read `spectranox/gateway/upstreams` and `spectranox/gateway/pricing` from the database instead, re-read every 60 s (database pricing overrides the file per tier) |
| `pricing` | `{}` | `{"<tier>": {"in_per_1k": n, "out_per_1k": n}}` |
| `license_cache_sec` | `30` | how long a license record is reused before it is read again |
| `max_concurrent_per_license` | `2` | chat calls running at once per license |
| `request_max_bytes` | `2097152` | largest request body |
| `upstream_timeout_sec` | `120` | connect and per-read timeout towards the model server |
| `editions` | student 4b, security 24b, enterprise 92b | max tier per edition |
| `default_edition` | `"student"` | edition of a license record without one |

Environment overrides: `SPECTRANOX_GATEWAY_LISTEN`, `SPECTRANOX_GATEWAY_DB_URL`,
`SPECTRANOX_GATEWAY_AUTH`, `SPECTRANOX_GATEWAY_DB_SECRET_FILE`,
`SPECTRANOX_GATEWAY_IDENTITY_KEY`, `SPECTRANOX_GATEWAY_PUBLIC_HOSTS` (comma separated).

Keep the service-account file, the database secret, the identity key and upstream API keys
readable only by the gateway's user (mode 0600). None of them belongs in the OS image.

### Making the identity key

    openssl genpkey -algorithm ed25519 -out identity-ed25519.pem
    openssl pkey -in identity-ed25519.pem -pubout -out identity-ed25519.pub.pem

Put the public key into the signed device config (`endpoints.cloud_keys`). Devices then accept
any gateway address published in the unsigned `links/gateway` list once it proves it holds this
key, so the gateway can move to a new host without re-signing anything.

## Registering upstreams

Each tier points to one OpenAI-compatible server base URL ending in `/v1`:

- vLLM: `vllm serve <model> --api-key <key> --served-model-name <name>`; use `<name>` as `model`.
- llama.cpp: `llama-server -m model.gguf --api-key <key> --alias <name> --port 8080`.
- RunPod: a pod exposes an HTTP port through RunPod's proxy URL (of the form
  `https://<pod id>-<port>.proxy.runpod.net`); a serverless vLLM endpoint has its own
  OpenAI-compatible base URL. Check RunPod's current documentation for the exact URL form
  and its request time limits before relying on long streams through the proxy.

To change a model server without restarting, set `upstreams_from_db: true` and write
`spectranox/gateway/upstreams/<tier>` (`{"url", "model", "api_key"}`) with the admin tool;
the gateway picks it up within 60 s. That path must be readable only by the gateway's
service account (it holds upstream keys).

## Downloads

`spectranox/gateway/downloads/<artifact id>` holds either a list of https URLs or
`{"urls": [...], "tier": "<tier>"}`. With a `tier`, only licenses whose cap includes that
tier get the URLs (403 `tier_not_allowed` otherwise). Plain http URLs are never returned.
An unknown artifact answers 404.

## Running it

Directly (Python 3.11 or newer, `openssl` on the PATH):

    python3 spectranox_gateway.py --config /etc/spectranox-gateway/gateway.json

In a container:

    docker build -t spectranox-gateway .
    docker run -d --name spectranox-gateway -p 127.0.0.1:8080:8080 \
      -v /etc/spectranox-gateway:/etc/spectranox-gateway:ro \
      -e SPECTRANOX_GATEWAY_CONFIG=/etc/spectranox-gateway/gateway.json spectranox-gateway

Where to run it:

- **On the RunPod pod next to the model**: point the upstream at `http://127.0.0.1:<port>/v1`
  so the model server is never exposed, and expose only the gateway's port.
- **On a small VPS**: the gateway needs little CPU or memory; it calls the RunPod URLs over
  https. This keeps the license database credentials off the GPU machine.
- **Anywhere with Docker**: use the Dockerfile in this folder (non-root user).

### TLS

The gateway speaks plain HTTP. Always put a TLS reverse proxy in front (Caddy, nginx,
Traefik) and listen on `127.0.0.1`. Turn off response buffering for streaming, for example
with nginx:

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_buffering off;
        proxy_read_timeout 300s;
        client_max_body_size 2m;
    }

Pass the original `Host` header through: `/v1/hello` signs the host name the client used,
and it must appear in `public_hosts`.

## Limits

- The credit balance is checked at the start of a call, not during a long stream, so a
  balance can go below zero by up to one call's cost per running call.
- License records are cached for `license_cache_sec`: a revocation, suspension, device block
  or credit top-up takes up to that long to take effect.
- The concurrency limit is per gateway process. With several gateway instances, each one
  allows `max_concurrent_per_license`.
- If the database is unreachable while charging (after the reply was produced), the charge
  is logged as failed and not retried.
- `/v1/hello` starts one `openssl` process per call; rate-limit it at the reverse proxy.
- One request per connection (HTTP/1.0 style); the reverse proxy keeps client connections
  alive.

## Tests

From Git Bash on the build PC:

    MSYS_NO_PATHCONV=1 docker exec -e PYTHONDONTWRITEBYTECODE=1 \
      -w /workspace/live-build/security/gateway spectranox-kali-builder \
      python3 -m unittest test_spectranox_gateway -v

They use only loopback servers (fake model server, fake Firebase REST and token endpoints),
an in-memory fake database and throwaway keys made with `openssl`.
