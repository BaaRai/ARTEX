-- MITRE ATT&CK integration: user/planner mappings from ARTEX evidence to
-- techniques across Enterprise, Mobile and ICS. The STIX catalog itself is
-- embedded in the binary (mitreattack/data), so only mappings are persisted.
CREATE TABLE IF NOT EXISTS mitre_attack_mappings (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL,
    entity_type    TEXT NOT NULL,
    entity_id      BIGINT NOT NULL DEFAULT 0,
    technique_id   TEXT NOT NULL,
    technique_name TEXT NOT NULL DEFAULT '',
    domain         TEXT NOT NULL DEFAULT '',
    source         TEXT NOT NULL DEFAULT 'manual',
    confidence     DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence       TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'observed',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, entity_type, entity_id, technique_id, source)
);
CREATE INDEX IF NOT EXISTS idx_mitre_attack_mappings_task ON mitre_attack_mappings(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_mitre_attack_mappings_entity ON mitre_attack_mappings(task_id, entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_mitre_attack_mappings_technique ON mitre_attack_mappings(task_id, technique_id, status);
