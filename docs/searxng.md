# SearXNG web search (self-hosted, no API key)

[SearXNG](https://github.com/searxng/searxng) is an open-source metasearch engine: it
forwards each query to several search engines and merges the results. Run your own and
the agent's `web_search` tool needs no Brave/Tavily/Keenable key and sends no query to a
third-party search API.

## Enable

1. Optional: set a long random secret in `.env`: `ARTEX_SEARXNG_SECRET=$(openssl rand -hex 32)`.
   Also optional: `ARTEX_SEARXNG_CONTACT_URL` (your own contact URL or `mailto:`), which the Wikipedia,
   Wikidata and OpenStreetMap engines require; it defaults to this project's URL.
2. Start the sidecar next to ARTEX (add the overlay to every compose command):

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.searxng.yml up -d
   ```

3. In **System → Settings → Web search**, switch search on, choose
   **SearXNG (self-hosted)**, set the base URL and press **Test**:

   | ARTEX runs | Base URL |
   | --- | --- |
   | in Docker (this compose file) | `http://searxng:8080` |
   | outside Docker | `http://127.0.0.1:8080` (host port: `ARTEX_SEARXNG_PORT`) |
   | elsewhere | the root URL of your own instance (a trailing `/search` is dropped) |

The host port is bound to `127.0.0.1` only. SearXNG has no authentication of its own: do
not publish it. To use an instance you already run, skip the overlay and enter its URL.

## Requirements of the instance

- The **json** result format must be enabled (`search.formats: [html, json]`); the bundled
  `searxng/settings.yml` does it. A `403` in the Test button means it is off.
- The bot limiter must not block ARTEX (`server.limiter: false` on a private instance, as
  bundled).
- The existing **Egress proxy** setting of the web search card applies to the request
  ARTEX sends to SearXNG. SearXNG's own requests to the engines leave from its container;
  configure outgoing proxies in its `settings.yml` (`outgoing.proxies`) if they must be
  proxied too.

## Upgrade

The overlay uses the upstream image, not a fork: bump the pinned
`docker.io/searxng/searxng:<tag>@sha256:<digest>` in `docker-compose.searxng.yml` (see the
comment there and `CONTRIBUTING.md`), then `up -d` again. `searxng/settings.yml` layers over
SearXNG's own defaults (`use_default_settings: true`), so only what ARTEX needs is pinned.

## How it works

ARTEX builds the `web_search` tool for this source itself (`agent/searxng.go`): a
`GET <base>/search?q=…&format=json`, parsed into the same `{title, url, description}`
results as the other sources. It returns metadata only; the agent reads a page with
`WebFetch`.
