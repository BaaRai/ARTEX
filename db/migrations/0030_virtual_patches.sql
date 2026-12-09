-- Virtual patching runs and per-iteration shadow/retest audit history (Track 2).

CREATE TABLE IF NOT EXISTS virtual_patch_runs (
    id                    BIGSERIAL PRIMARY KEY,
    task_id               BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_id            BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    status                TEXT NOT NULL DEFAULT 'running'
                          CONSTRAINT vpatch_runs_status_valid
                          CHECK (status IN ('running', 'verified', 'exhausted', 'failed', 'cancelled')),
    round                 INTEGER NOT NULL DEFAULT 0,
    max_rounds            INTEGER NOT NULL DEFAULT 5,
    corpus_operator_count INTEGER NOT NULL DEFAULT 0,
    corpus_captured_count INTEGER NOT NULL DEFAULT 0,
    corpus_warning        TEXT NOT NULL DEFAULT '',
    final_rules_conf      TEXT NOT NULL DEFAULT '',
    error_message         TEXT NOT NULL DEFAULT '',
    triggered_by          TEXT NOT NULL DEFAULT '',
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at          TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_virtual_patch_runs_finding
    ON virtual_patch_runs(finding_id, id DESC);

CREATE TABLE IF NOT EXISTS virtual_patch_iterations (
    id                     BIGSERIAL PRIMARY KEY,
    run_id                 BIGINT NOT NULL REFERENCES virtual_patch_runs(id) ON DELETE CASCADE,
    round                  INTEGER NOT NULL,
    rules_conf             TEXT NOT NULL DEFAULT '',
    shadow_tested          INTEGER NOT NULL DEFAULT 0,
    shadow_false_positives INTEGER NOT NULL DEFAULT 0,
    proof_tested           INTEGER NOT NULL DEFAULT 0,
    proof_blocked          INTEGER NOT NULL DEFAULT 0,
    retest_verdict         TEXT NOT NULL DEFAULT '',
    bypass_count           INTEGER NOT NULL DEFAULT 0,
    notes                  TEXT NOT NULL DEFAULT '',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (run_id, round)
);

CREATE INDEX IF NOT EXISTS idx_virtual_patch_iterations_run
    ON virtual_patch_iterations(run_id, round);
