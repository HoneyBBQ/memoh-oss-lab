-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE bill_subscriptions (
    team_id UUID PRIMARY KEY,
    plan_code TEXT NOT NULL DEFAULT 'free',
    max_teams_per_owner INT NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE bill_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE bill_subscriptions FORCE ROW LEVEL SECURITY;

CREATE POLICY bill_subscriptions_isolation ON bill_subscriptions
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid)
    WITH CHECK (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        GRANT SELECT, INSERT, UPDATE ON bill_subscriptions TO role_app_tenant;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_worker') THEN
        GRANT SELECT, INSERT, UPDATE ON bill_subscriptions TO role_worker;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
        GRANT SELECT ON bill_subscriptions TO role_admin_ro;
        CREATE POLICY bill_subscriptions_admin_read ON bill_subscriptions
            FOR SELECT TO role_admin_ro USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_system_ro') THEN
        GRANT SELECT ON bill_subscriptions TO role_system_ro;
        CREATE POLICY bill_subscriptions_system_read ON bill_subscriptions
            FOR SELECT TO role_system_ro USING (true);
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DROP TABLE IF EXISTS bill_subscriptions;
