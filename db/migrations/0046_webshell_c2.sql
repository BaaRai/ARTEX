-- Web Shell Manager and C2 Manager.
--
-- web_shells: one row per deployed web shell (or staged shell artifact the
-- operator keeps on file). The file itself lives in the server data dir under
-- webshells/<id>/<filename> so the operator can download it, and payload keeps
-- the exact source that was uploaded or generated (it is small: a few KB).
--
-- c2_implants: one row per implant build (a generated artifact) or deployed
-- beacon. artifact_path points at the built file under c2/<id>/<filename>;
-- build_log keeps the last build command output.
--
-- c2_jobs: a command queued for an implant. state is 'queued' until the next
-- checkin hands it out, then 'sent', 'done' (result posted) or 'error'.
--
-- c2_events: checkins, results, builds and operator actions, so the manager
-- page can show a live activity feed per implant.
CREATE TABLE IF NOT EXISTS web_shells (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    name        TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL DEFAULT 'php',
    filename    TEXT NOT NULL DEFAULT '',
    localization TEXT NOT NULL DEFAULT '',
    shell_key   TEXT NOT NULL DEFAULT '',
    url         TEXT NOT NULL DEFAULT '',
    file_path   TEXT NOT NULL DEFAULT '',
    payload     TEXT NOT NULL DEFAULT '',
    payload_sha256 TEXT NOT NULL DEFAULT '',
    payload_bytes   BIGINT NOT NULL DEFAULT 0,
    owner       TEXT NOT NULL DEFAULT 'operator',
    status      TEXT NOT NULL DEFAULT 'deployed',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_web_shells_task ON web_shells(task_id);
DROP TRIGGER IF EXISTS trg_web_shells_upd ON web_shells;
CREATE TRIGGER trg_web_shells_upd BEFORE UPDATE ON web_shells
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS web_shell_commands (
    id          BIGSERIAL PRIMARY KEY,
    shell_id    BIGINT NOT NULL REFERENCES web_shells(id) ON DELETE CASCADE,
    command     TEXT NOT NULL DEFAULT '',
    output      TEXT NOT NULL DEFAULT '',
    http_status INTEGER NOT NULL DEFAULT 0,
    elapsed_ms  INTEGER NOT NULL DEFAULT 0,
    error       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_web_shell_commands_shell ON web_shell_commands(shell_id, id DESC);

CREATE TABLE IF NOT EXISTS c2_implants (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    name          TEXT NOT NULL DEFAULT '',
    kind          TEXT NOT NULL DEFAULT 'elf',
    os            TEXT NOT NULL DEFAULT 'linux',
    arch          TEXT NOT NULL DEFAULT 'amd64',
    callback_url  TEXT NOT NULL DEFAULT '',
    implant_id    TEXT NOT NULL DEFAULT '',
    implant_key   TEXT NOT NULL DEFAULT '',
    sleep_seconds INTEGER NOT NULL DEFAULT 60,
    filename      TEXT NOT NULL DEFAULT '',
    artifact_path TEXT NOT NULL DEFAULT '',
    artifact_sha256 TEXT NOT NULL DEFAULT '',
    artifact_bytes  BIGINT NOT NULL DEFAULT 0,
    build_command TEXT NOT NULL DEFAULT '',
    build_log     TEXT NOT NULL DEFAULT '',
    build_status  TEXT NOT NULL DEFAULT 'pending',
    hostname      TEXT NOT NULL DEFAULT '',
    username      TEXT NOT NULL DEFAULT '',
    remote_os     TEXT NOT NULL DEFAULT '',
    remote_arch   TEXT NOT NULL DEFAULT '',
    context       TEXT NOT NULL DEFAULT '',
    remote_ip     TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'built',
    owner         TEXT NOT NULL DEFAULT 'operator',
    last_checkin_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_c2_implants_task ON c2_implants(task_id);
CREATE INDEX IF NOT EXISTS idx_c2_implants_implant_id ON c2_implants(implant_id);
DROP TRIGGER IF EXISTS trg_c2_implants_upd ON c2_implants;
CREATE TRIGGER trg_c2_implants_upd BEFORE UPDATE ON c2_implants
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS c2_jobs (
    id          BIGSERIAL PRIMARY KEY,
    implant_id  BIGINT NOT NULL REFERENCES c2_implants(id) ON DELETE CASCADE,
    command     TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','sent','done','error')),
    output      TEXT NOT NULL DEFAULT '',
    error       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at     TIMESTAMPTZ,
    done_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_c2_jobs_implant ON c2_jobs(implant_id, state, id);
CREATE INDEX IF NOT EXISTS idx_c2_jobs_state ON c2_jobs(state, id);

CREATE TABLE IF NOT EXISTS c2_events (
    id          BIGSERIAL PRIMARY KEY,
    implant_id  BIGINT REFERENCES c2_implants(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_c2_events_implant ON c2_events(implant_id, id DESC);
