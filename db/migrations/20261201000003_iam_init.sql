-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE iam_users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE iam_teams (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    created_by UUID NOT NULL REFERENCES iam_users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE iam_teams ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_teams FORCE ROW LEVEL SECURITY;

CREATE POLICY iam_teams_isolation ON iam_teams
    USING (id = NULLIF(current_setting('app.team_id', true), '')::uuid)
    WITH CHECK (id = NULLIF(current_setting('app.team_id', true), '')::uuid);

CREATE TABLE iam_team_members (
    team_id UUID NOT NULL REFERENCES iam_teams(id),
    user_id UUID NOT NULL REFERENCES iam_users(id),
    role TEXT NOT NULL,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);

ALTER TABLE iam_team_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_team_members FORCE ROW LEVEL SECURITY;

CREATE POLICY iam_team_members_isolation ON iam_team_members
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid)
    WITH CHECK (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        GRANT SELECT, INSERT, UPDATE ON iam_users TO role_app_tenant;
        GRANT SELECT, INSERT, UPDATE ON iam_teams TO role_app_tenant;
        GRANT SELECT, INSERT, UPDATE, DELETE ON iam_team_members TO role_app_tenant;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_worker') THEN
        GRANT SELECT, INSERT, UPDATE ON iam_users TO role_worker;
        GRANT SELECT, INSERT, UPDATE ON iam_teams TO role_worker;
        GRANT SELECT, INSERT, UPDATE, DELETE ON iam_team_members TO role_worker;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
        GRANT SELECT ON iam_users, iam_teams, iam_team_members TO role_admin_ro;
        CREATE POLICY iam_teams_admin_read ON iam_teams
            FOR SELECT TO role_admin_ro USING (true);
        CREATE POLICY iam_team_members_admin_read ON iam_team_members
            FOR SELECT TO role_admin_ro USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_system_ro') THEN
        GRANT SELECT ON iam_users, iam_teams, iam_team_members TO role_system_ro;
        CREATE POLICY iam_teams_system_read ON iam_teams
            FOR SELECT TO role_system_ro USING (true);
        CREATE POLICY iam_team_members_system_read ON iam_team_members
            FOR SELECT TO role_system_ro USING (true);
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DROP TABLE IF EXISTS iam_team_members;
DROP TABLE IF EXISTS iam_teams;
DROP TABLE IF EXISTS iam_users;
