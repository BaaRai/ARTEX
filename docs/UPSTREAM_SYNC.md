# Syncing with upstream ARTEX

This checkout is the deployed TKO fork of `https://github.com/BaaRai/ARTEX.git`.
It keeps local patch commits (neutralized naming/branding, stealth defaults,
Global Proxy routing, cleanup and migration patches) on `main` and merges
upstream `main` into it. Do not rebase or force-push the local history.

## Remotes

- `artex-upstream` — `https://github.com/BaaRai/ARTEX.git` (default branch `main`)
- `origin` — `https://github.com/msl2246/ARTEX.git` (fork)

`msl2246` currently has read-only access to `BaaRai/ARTEX` (`push: false`), so
upstream pushes return `403`. Push a branch to `origin` and open a pull request
to `BaaRai/ARTEX` instead.

## Sync workflow

```bash
# fetch upstream, merge --no-ff, run tests, rebuild images, restart the stack
scripts/sync-upstream.sh

# resolve merge conflicts manually, commit, then test/deploy without merging again
scripts/sync-upstream.sh --skip-merge

# other options
scripts/sync-upstream.sh --skip-tests --skip-web --skip-deploy
```

The script:

1. Verifies `artex-upstream` exists (adds it if missing), fetches upstream
   branches/tags, and merges `artex-upstream/main` with `--no-ff`. It refuses to
   merge with a dirty working tree and leaves conflicts for manual resolution.
2. Checks `db/migrations` for duplicate versions and runs the Go tests for all
   main-module packages plus the web test suite (unless skipped).
3. Builds the four Docker images (`Dockerfile`, `Dockerfile.runner`,
   `Dockerfile.worker`, `Dockerfile.egress-proxy`) tagged `patched-<short sha>`,
   backs up `.env` into `backups/`, updates `ARTEX_IMAGE_TAG` and
   `ARTEX_EGRESS_PROXY_IMAGE`, stops `panel`/`runner`, removes runner-created
   task containers so they are recreated from the new images (set
   `ARTEX_SYNC_KEEP_TASKS=1` to keep them), and recreates the stack with
   `docker compose -f docker-compose.ghcr.yml up -d --force-recreate`.
4. Waits for panel `/api/health` and runner `/v1/health` to report `ok`.

Before restarting a busy deployment, record active task state and take a
database backup (for example with `scripts/backup.sh`). Restarting interrupts
in-flight agent commands; running intents are reset and re-claimed after the
panel comes back.

Environment overrides: `ARTEX_UPSTREAM_REMOTE`, `ARTEX_UPSTREAM_URL`,
`ARTEX_UPSTREAM_BRANCH`, `ARTEX_SYNC_COMPOSE_FILE`, `ARTEX_SYNC_IMAGE_TAG`,
`ARTEX_SYNC_HEALTH_URL`, `ARTEX_SYNC_KEEP_TASKS`. Tests need Go 1.26+, Node 22
and npm; the TKO host's `/tmp` tmpfs can make the Landlock test fail with
`ETXTBSY`, so the script defaults an unset `TMPDIR` to `/var/tmp`.

## Migration numbering rule

Applied migrations must never have their file name or checksum edited: the
panel records both in `schema_migrations` and fails closed on a mismatch.

- Local fork migration `0042_neutral_admin_username.sql` occupies version 42,
  and the deployed TKO database already has row 42 with its checksum.
- Upstream `0042_frontier_stagnation.sql` was therefore renumbered to
  `0050_frontier_stagnation.sql` in the fork; the deployed database now has
  rows 42 (`0042_neutral_admin_username.sql`) and 50
  (`0050_frontier_stagnation.sql`).
- When a future upstream merge adds a migration whose number collides with a
  local file (for example upstream later adds its own `0050_*.sql`), renumber
  the newly incoming upstream file to the next free number before starting the
  panel. Keep the local applied migration untouched, then run
  `go test ./db -run TestEmbeddedMigrationsContiguous` and
  `scripts/sync-upstream.sh --skip-merge` to verify the contiguous sequence.

Fresh installs apply versions 1..N in order; existing deployments keep their
recorded names/checksums and only run pending versions above their highest
applied row.
