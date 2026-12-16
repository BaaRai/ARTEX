-- Tool registry enrichment (spec P0.3): per-tool install/version/health,
-- license, capabilities, operator gating, resource limits, and execution
-- telemetry. All columns backfill existing rows with safe, behaviour-preserving
-- defaults (installed=true, health='unknown', operator_only=false). Health is
-- kept a plain TEXT (validated in Go) so the migration is re-run safe.
ALTER TABLE tools ADD COLUMN IF NOT EXISTS installed         BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE tools ADD COLUMN IF NOT EXISTS installed_version TEXT NOT NULL DEFAULT '';
ALTER TABLE tools ADD COLUMN IF NOT EXISTS available_version TEXT NOT NULL DEFAULT '';
ALTER TABLE tools ADD COLUMN IF NOT EXISTS health            TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE tools ADD COLUMN IF NOT EXISTS license           TEXT NOT NULL DEFAULT '';
ALTER TABLE tools ADD COLUMN IF NOT EXISTS capabilities      JSONB NOT NULL DEFAULT '[]'::jsonb
                                               CHECK (jsonb_typeof(capabilities) = 'array');
-- operator_only tools are intrusive/exploit-capable: never auto-chained, only
-- run after explicit operator action.
ALTER TABLE tools ADD COLUMN IF NOT EXISTS operator_only     BOOLEAN NOT NULL DEFAULT false;
-- activity_class ties a tool to an assessment-authorization activity class
-- (passive_discovery | active_noninvasive | authenticated_testing |
-- intrusive_verification); '' means derive from risk at call time.
ALTER TABLE tools ADD COLUMN IF NOT EXISTS activity_class    TEXT NOT NULL DEFAULT '';
-- resource_limits: {"cpu_millis":N,"memory_mb":N,"timeout_seconds":N}; 0 = default.
ALTER TABLE tools ADD COLUMN IF NOT EXISTS resource_limits   JSONB NOT NULL DEFAULT '{}'::jsonb
                                               CHECK (jsonb_typeof(resource_limits) = 'object');
ALTER TABLE tools ADD COLUMN IF NOT EXISTS exec_count        BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tools ADD COLUMN IF NOT EXISTS error_count       BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tools ADD COLUMN IF NOT EXISTS last_success_at   TIMESTAMPTZ;
ALTER TABLE tools ADD COLUMN IF NOT EXISTS last_error        TEXT NOT NULL DEFAULT '';
ALTER TABLE tools ADD COLUMN IF NOT EXISTS last_health_at    TIMESTAMPTZ;
