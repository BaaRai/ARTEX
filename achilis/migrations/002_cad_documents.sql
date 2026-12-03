CREATE TABLE cad_documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    document_number TEXT NOT NULL CHECK (btrim(document_number) <> ''),
    revision TEXT NOT NULL CHECK (btrim(revision) <> ''),
    file_name TEXT NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    file_size BIGINT NOT NULL CHECK (file_size BETWEEN 1 AND 104857600),
    dwg_version TEXT NOT NULL CHECK (dwg_version IN (
        'AC1014', 'AC1015', 'AC1018', 'AC1021', 'AC1024', 'AC1027', 'AC1032'
    )),
    review_status TEXT NOT NULL DEFAULT 'not_inspected'
        CHECK (review_status IN ('not_inspected', 'needs_review')),
    inspection JSONB
        CHECK (inspection IS NULL OR jsonb_typeof(inspection) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX cad_documents_project_number_revision_idx
    ON cad_documents(project_id, lower(document_number), lower(revision));
CREATE INDEX cad_documents_project_created_idx
    ON cad_documents(project_id, created_at DESC);
