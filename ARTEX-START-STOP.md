# ARTEX — start / stop cheat sheet

Console: **http://localhost:8787**
Recording proxy: `127.0.0.1:8788`

## Easiest: double-click `artex.bat`

`artex.bat` in this folder shows a menu: 1) Start · 2) Stop · 3) Status · 4) Logs · 5) Open console.
It starts Docker Desktop by itself if it isn't running yet.

It also takes a command if you prefer typing (PowerShell / cmd / Git Bash):

```
artex.bat start      (or: up)
artex.bat stop       (or: down)
artex.bat restart
artex.bat status
artex.bat logs
artex.bat open
```

## Or run Docker Compose yourself

All commands run from the checkout folder:

```
cd <path-to-ARTEX>
```

(Git Bash, PowerShell and cmd all work. `docker compose` reads `COMPOSE_FILE` and the
secrets from `.env` in this folder — always run the commands from here.)

## Everyday use

| What | Command |
|---|---|
| Start | `docker compose up -d` |
| Stop | `docker compose down` |
| Status | `docker compose ps` |
| Follow logs | `docker compose logs -f artex` |
| Quick health check | `curl http://127.0.0.1:8787/api/health` → `{"ok":true}` |
| Open console | http://localhost:8787 |

`docker compose up -d` brings up three containers: `artex` (console), `artex-runner`
(sandbox host) and `postgres`. Starting takes ~15–30 s; the health check above tells you
when it is ready. `down` keeps all data — it only stops the containers, so start again
anytime with `up -d`.

## After a reboot

Docker Desktop must be running first (tray icon / start menu → Docker Desktop), then:

```
cd <path-to-ARTEX>
docker compose up -d
```

## Updating

```
docker compose --profile build-only pull
docker compose up -d
```

(Re-pulls the four `ghcr.io/baarai/*:0.7.2` images, including the per-task worker and
egress-proxy images. To change version, set `ARTEX_IMAGE_TAG` in `.env`.)

## If something looks wrong

| Symptom | Fix |
|---|---|
| `up -d` says `required variable ARTEX_RUNNER_TOKEN is missing a value` | `.env` lost its token line, or the shell has an empty `ARTEX_RUNNER_TOKEN`. `unset ARTEX_RUNNER_TOKEN`, check `.env` line 30 |
| Page does not load | `docker compose ps` — all three should be `Up`. `docker compose logs --tail=120 artex` for the reason |
| `artex` restarts in a loop | Your `COMPOSE_FILE` is missing the Desktop overlay. `.env` must contain `COMPOSE_FILE='docker-compose.ghcr.yml;docker-compose.desktop.yml;docker-compose.desktop-data.yml'` |
| Ports 8787 / 8788 already in use | Something else is using them: `netstat -ano \| grep 8787` |
| Forgot the console password | `docker compose logs artex \| grep -i "setup token"` — only valid before first setup; afterwards it cannot be recovered |

## Notes

- First visit: open http://localhost:8787/setup and enter the one-time setup token from `docker compose logs artex | grep "Setup token"`; that page creates the console password.
- Add or change the LLM key in the console under **System → LLM**; without it agents stay idle.
- Data lives in Docker named volumes `artex_data`, `artex_keys`, `artex_skills` and `artex_pgdata`
  (not in the repo folder). Backups need both a Postgres dump and the `artex_keys` volume.
- Settings for the stack live in `.env` (port binding, `COMPOSE_FILE`, DB password, runner token,
  optional LLM key). `.env` is git-ignored.
