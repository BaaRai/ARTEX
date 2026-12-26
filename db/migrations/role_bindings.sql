-- depends-on: 0029_users
-- Groups and role bindings (#790, phase 3a).
--
-- A role binding gives one role to a user or to a group. A user's roles are
-- the union of its own bindings and those of every group it belongs to, and a
-- break-glass user is always admin (UserRoles). The roles and the permissions
-- they grant are defined in code (server/perm); role_bindings_role_valid
-- lists their names.
--
-- company_id is reserved for a binding that holds for one company only. Such
-- bindings are not enforced yet: the server reads only global bindings
-- (company_id IS NULL), so a per-company binding grants nothing for now.
--
-- Bindings and memberships go with their user or group (ON DELETE CASCADE):
-- they are access, not history. Every CHECK constraint is named.

CREATE TABLE IF NOT EXISTS groups (
    id          BIGSERIAL PRIMARY KEY,
    -- Unique in any letter case (uq_groups_name_lower), as user names are.
    name        TEXT NOT NULL
                CONSTRAINT groups_name_nonblank CHECK (btrim(name) <> '')
                CONSTRAINT groups_name_limits
                CHECK (length(name) <= 128 AND name !~ '[[:cntrl:]]'),
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_groups_name_lower ON groups (lower(name));

CREATE TABLE IF NOT EXISTS group_members (
    group_id   BIGINT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_group_members_user ON group_members (user_id);

CREATE TABLE IF NOT EXISTS role_bindings (
    id         BIGSERIAL PRIMARY KEY,
    -- The subject: exactly one of user_id and group_id.
    user_id    BIGINT REFERENCES users(id) ON DELETE CASCADE,
    group_id   BIGINT REFERENCES groups(id) ON DELETE CASCADE,
    role       TEXT NOT NULL
               CONSTRAINT role_bindings_role_valid
               CHECK (role IN ('viewer', 'operator', 'approver', 'admin')),
    -- NULL: the binding holds for every company (global).
    company_id BIGINT REFERENCES companies(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT role_bindings_one_subject CHECK (num_nonnulls(user_id, group_id) = 1)
);

-- One binding per subject, role and scope; 0 stands for "none" (ids start at 1).
CREATE UNIQUE INDEX IF NOT EXISTS uq_role_bindings_subject_role_scope
    ON role_bindings (COALESCE(user_id, 0), COALESCE(group_id, 0), role, COALESCE(company_id, 0));
CREATE INDEX IF NOT EXISTS idx_role_bindings_user ON role_bindings (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_role_bindings_group ON role_bindings (group_id) WHERE group_id IS NOT NULL;

-- Every existing user, ARTEX included, keeps the access it had before roles:
-- a global admin binding. A user created later gets only the roles its
-- creator binds (CreateUser).
INSERT INTO role_bindings (user_id, role)
SELECT id, 'admin' FROM users
ON CONFLICT DO NOTHING;
