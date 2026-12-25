-- Program scope import (#519): a bug bounty program's pasted scope, kept so the
-- same program can be applied to the next task without pasting it again, and so
-- a task records which program it was created from.
--
-- The pasted text is kept as typed: that text is what the operator saw in the
-- preview. The parsed entries are the snapshot a task is built from, so a later
-- change to the text cannot silently re-scope a task that already ran.
CREATE TABLE IF NOT EXISTS program_scopes (
    id             BIGSERIAL PRIMARY KEY,
    company_id     BIGINT REFERENCES companies(id) ON DELETE CASCADE,  -- NULL = offered for every company
    name           TEXT NOT NULL,
    source_url     TEXT NOT NULL DEFAULT '',
    in_scope_text  TEXT NOT NULL DEFAULT '',
    out_scope_text TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- One name per company, compared case-insensitively: two saved programs called
-- "Acme" would be indistinguishable in the picker.
CREATE UNIQUE INDEX IF NOT EXISTS uq_program_scopes_name ON program_scopes(COALESCE(company_id, 0), lower(name));
CREATE INDEX IF NOT EXISTS idx_program_scopes_company ON program_scopes(company_id);

-- The parsed snapshot: one row per line the operator kept. kind is a task_scope
-- kind for direction='in' and a task_intercept_rules kind for direction='out'.
CREATE TABLE IF NOT EXISTS program_scope_entries (
    id         BIGSERIAL PRIMARY KEY,
    program_id BIGINT NOT NULL REFERENCES program_scopes(id) ON DELETE CASCADE,
    direction  TEXT NOT NULL CHECK (direction IN ('in','out')),
    line_no    INTEGER NOT NULL,
    raw        TEXT NOT NULL,
    kind       TEXT NOT NULL,
    value      TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    UNIQUE (program_id, direction, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_program_scope_entries_program ON program_scope_entries(program_id);

-- Which program a task was created from. The name is copied because deleting a
-- saved program must not erase what an already-finished task was scoped by.
CREATE TABLE IF NOT EXISTS task_program_scopes (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    program_id      BIGINT REFERENCES program_scopes(id) ON DELETE SET NULL,
    program_name    TEXT NOT NULL,
    in_scope_count  INTEGER NOT NULL DEFAULT 0,
    out_scope_count INTEGER NOT NULL DEFAULT 0,
    applied_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, program_name)
);
CREATE INDEX IF NOT EXISTS idx_task_program_scopes_task ON task_program_scopes(task_id);
