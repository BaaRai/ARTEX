-- Assessment authorization record (spec P0.1): the operator-declared permission
-- envelope for a task's testing. Scope domains stay in task_scope; this adds the
-- testing window, permitted/prohibited activity classes, and traffic limits.
-- A task with no row here is unrestricted by this feature (backward compatible).
CREATE TABLE IF NOT EXISTS assessment_authorization (
    task_id                 BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    -- Testing window; NULL bound = open-ended on that side.
    window_start            TIMESTAMPTZ,
    window_end              TIMESTAMPTZ,
    -- Activity classes the operator permits / forbids. Prohibited always wins.
    -- When permitted is a non-empty array, only listed classes are allowed.
    permitted_activities    JSONB NOT NULL DEFAULT '[]'::jsonb
                                CHECK (jsonb_typeof(permitted_activities) = 'array'),
    prohibited_activities   JSONB NOT NULL DEFAULT '[]'::jsonb
                                CHECK (jsonb_typeof(prohibited_activities) = 'array'),
    -- Traffic envelope; 0 = unset (no additional limit from this feature).
    max_requests_per_minute INTEGER NOT NULL DEFAULT 0 CHECK (max_requests_per_minute >= 0),
    max_concurrency         INTEGER NOT NULL DEFAULT 0 CHECK (max_concurrency >= 0),
    authorized_by           TEXT NOT NULL DEFAULT '',
    note                    TEXT NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_assessment_auth_upd ON assessment_authorization;
CREATE TRIGGER trg_assessment_auth_upd BEFORE UPDATE ON assessment_authorization
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
