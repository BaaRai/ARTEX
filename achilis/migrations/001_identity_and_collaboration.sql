CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE organizations (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    code TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'archived')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    password_hash TEXT,
    status TEXT NOT NULL DEFAULT 'invited'
        CHECK (status IN ('invited', 'active', 'disabled')),
    email_verified_at TIMESTAMPTZ,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX users_org_email_nocase_idx ON users(organization_id, lower(email));

CREATE TABLE roles (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    key TEXT NOT NULL,
    is_system BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, key)
);

CREATE TABLE permissions (
    id BIGSERIAL PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE role_permissions (
    role_id BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id BIGINT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE projects (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    code TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('planning', 'active', 'on_hold', 'completed', 'archived')),
    location TEXT NOT NULL DEFAULT '',
    start_at TIMESTAMPTZ,
    target_at TIMESTAMPTZ,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, code)
);

ALTER TABLE projects ADD CONSTRAINT projects_dates_check
    CHECK (start_at IS NULL OR target_at IS NULL OR target_at >= start_at);

CREATE UNIQUE INDEX projects_org_code_nocase_idx ON projects(organization_id, lower(code));

CREATE TABLE groups (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    project_id BIGINT REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    code TEXT NOT NULL,
    kind TEXT NOT NULL
        CHECK (kind IN ('organization', 'project', 'discipline', 'work_package',
                        'review', 'contractor', 'field', 'custom')),
    visibility TEXT NOT NULL DEFAULT 'private'
        CHECK (visibility IN ('private', 'project', 'organization')),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'archived')),
    description TEXT NOT NULL DEFAULT '',
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, project_id, code)
);

CREATE UNIQUE INDEX groups_org_project_code_nocase_idx
    ON groups(organization_id, project_id, lower(code));

CREATE OR REPLACE FUNCTION validate_group_project_organization()
RETURNS trigger AS $$
BEGIN
    IF NEW.project_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1
            FROM projects
            WHERE id = NEW.project_id
              AND organization_id = NEW.organization_id
        ) THEN
            RAISE EXCEPTION 'project % does not belong to organization %',
                NEW.project_id, NEW.organization_id
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS validate_group_project_organization ON groups;
CREATE TRIGGER validate_group_project_organization
BEFORE INSERT OR UPDATE OF organization_id, project_id ON groups
FOR EACH ROW EXECUTE FUNCTION validate_group_project_organization();

CREATE TABLE organization_memberships (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id BIGINT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'removed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, user_id)
);

CREATE TABLE project_memberships (
    id BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id BIGINT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'removed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, user_id)
);

CREATE TABLE group_memberships (
    id BIGSERIAL PRIMARY KEY,
    group_id BIGINT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id BIGINT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'muted', 'suspended', 'removed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (group_id, user_id)
);

CREATE TABLE invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id BIGINT REFERENCES projects(id) ON DELETE CASCADE,
    group_id BIGINT REFERENCES groups(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role_id BIGINT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    invited_by UUID REFERENCES users(id) ON DELETE SET NULL,
    token_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'accepted', 'expired', 'revoked')),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_by UUID REFERENCES users(id) ON DELETE SET NULL,
    accepted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
        (project_id IS NULL AND group_id IS NULL)
        OR (project_id IS NOT NULL AND group_id IS NULL)
        OR (project_id IS NOT NULL AND group_id IS NOT NULL)
    )
);

CREATE TABLE audit_events (
    id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    project_id BIGINT REFERENCES projects(id) ON DELETE SET NULL,
    group_id BIGINT REFERENCES groups(id) ON DELETE SET NULL,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_agent_key TEXT,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    before JSONB,
    after JSONB,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    request_id TEXT,
    ip_address INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX audit_events_org_created_idx ON audit_events(organization_id, created_at DESC);
CREATE INDEX audit_events_project_created_idx ON audit_events(project_id, created_at DESC);
CREATE INDEX audit_events_group_created_idx ON audit_events(group_id, created_at DESC);
CREATE INDEX audit_events_actor_created_idx ON audit_events(actor_user_id, created_at DESC);

INSERT INTO permissions (key, description) VALUES
    ('organization.manage', 'Manage organization settings and memberships'),
    ('project.create', 'Create projects'),
    ('project.manage', 'Manage project settings and memberships'),
    ('group.create', 'Create groups'),
    ('group.manage', 'Manage groups and memberships'),
    ('document.upload', 'Upload documents'),
    ('document.manage', 'Manage document revisions and registers'),
    ('document.approve', 'Approve document releases'),
    ('cad.upload', 'Upload CAD packages'),
    ('cad.extract', 'Run CAD extraction jobs'),
    ('cad.review', 'Review and correct CAD extraction'),
    ('quantity.calculate', 'Calculate quantities and takeoff'),
    ('quantity.approve', 'Approve quantities and BOQ'),
    ('task.assign', 'Assign engineering tasks'),
    ('task.manage', 'Manage project tasks'),
    ('ai.configure', 'Configure AI profiles and agents'),
    ('ai.execute', 'Execute AI-assisted engineering jobs'),
    ('report.export', 'Export project reports');

INSERT INTO roles (organization_id, name, key, is_system) VALUES
    (NULL, 'Organization Administrator', 'organization_admin', true),
    (NULL, 'Project Administrator', 'project_admin', true),
    (NULL, 'Project Manager', 'project_manager', true),
    (NULL, 'Document Controller', 'document_controller', true),
    (NULL, 'Discipline Lead', 'discipline_lead', true),
    (NULL, 'Electrical Engineer', 'electrical_engineer', true),
    (NULL, 'CAD Engineer', 'cad_engineer', true),
    (NULL, 'Quantity Engineer', 'quantity_engineer', true),
    (NULL, 'Field Engineer', 'field_engineer', true),
    (NULL, 'External Reviewer', 'external_reviewer', true),
    (NULL, 'Read-only Stakeholder', 'stakeholder', true),
    (NULL, 'AI Service', 'ai_service', true);

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON (
    r.key = 'organization_admin'
    OR (r.key = 'project_admin' AND p.key IN (
        'project.manage', 'group.create', 'group.manage', 'document.manage',
        'document.approve', 'cad.upload', 'cad.extract', 'cad.review',
        'quantity.calculate', 'quantity.approve', 'task.assign', 'task.manage',
        'ai.configure', 'ai.execute', 'report.export'
    ))
    OR (r.key = 'project_manager' AND p.key IN (
        'project.manage', 'group.create', 'group.manage', 'document.manage',
        'document.approve', 'task.assign', 'task.manage', 'report.export'
    ))
    OR (r.key = 'document_controller' AND p.key IN (
        'document.upload', 'document.manage', 'document.approve', 'report.export'
    ))
    OR (r.key = 'discipline_lead' AND p.key IN (
        'group.create', 'document.upload', 'document.manage', 'document.approve',
        'cad.upload', 'cad.extract', 'cad.review', 'quantity.calculate',
        'quantity.approve', 'task.assign', 'task.manage', 'ai.execute', 'report.export'
    ))
    OR (r.key = 'electrical_engineer' AND p.key IN (
        'document.upload', 'document.manage', 'cad.upload', 'cad.extract',
        'cad.review', 'quantity.calculate', 'task.assign', 'task.manage',
        'ai.execute', 'report.export'
    ))
    OR (r.key = 'cad_engineer' AND p.key IN (
        'document.upload', 'document.manage', 'cad.upload', 'cad.extract',
        'cad.review', 'ai.execute', 'report.export'
    ))
    OR (r.key = 'quantity_engineer' AND p.key IN (
        'document.upload', 'cad.review', 'quantity.calculate',
        'quantity.approve', 'task.manage', 'report.export'
    ))
    OR (r.key = 'field_engineer' AND p.key IN (
        'document.upload', 'cad.review', 'task.manage'
    ))
    OR (r.key = 'external_reviewer' AND p.key IN (
        'document.upload', 'document.manage', 'cad.review', 'quantity.calculate'
    ))
    OR (r.key = 'ai_service' AND p.key IN (
        'ai.execute'
    ))
);

CREATE UNIQUE INDEX organizations_code_nocase_idx ON organizations(lower(code));
CREATE UNIQUE INDEX system_roles_key_idx ON roles(key) WHERE organization_id IS NULL;
