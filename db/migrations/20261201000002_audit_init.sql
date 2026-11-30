-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE audit_team_events (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id UUID NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE audit_team_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_team_events FORCE ROW LEVEL SECURITY;

CREATE POLICY audit_team_isolation ON audit_team_events
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid)
    WITH CHECK (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_team_events is append-only and immutable'
        USING ERRCODE = '55000';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER trg_audit_team_events_immutable
    BEFORE UPDATE OR DELETE ON audit_team_events
    FOR EACH ROW EXECUTE FUNCTION audit_forbid_mutation();

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        GRANT SELECT, INSERT ON audit_team_events TO role_app_tenant;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_worker') THEN
        GRANT SELECT, INSERT ON audit_team_events TO role_worker;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
        GRANT SELECT ON audit_team_events TO role_admin_ro;
        CREATE POLICY audit_admin_read ON audit_team_events
            FOR SELECT TO role_admin_ro USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_system_ro') THEN
        GRANT SELECT ON audit_team_events TO role_system_ro;
        CREATE POLICY audit_system_read ON audit_team_events
            FOR SELECT TO role_system_ro USING (true);
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DROP TRIGGER IF EXISTS trg_audit_team_events_immutable ON audit_team_events;
DROP TABLE IF EXISTS audit_team_events;
DROP FUNCTION IF EXISTS audit_forbid_mutation();
