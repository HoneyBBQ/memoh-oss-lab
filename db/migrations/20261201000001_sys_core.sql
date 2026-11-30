-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE sys_feature_flags (
    key TEXT PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT false,
    allow_team_ids UUID[] NOT NULL DEFAULT '{}',
    rollout_basis_pt INT NOT NULL DEFAULT 0 CHECK (rollout_basis_pt BETWEEN 0 AND 10000),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sys_domain_events (
    id UUID PRIMARY KEY,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    team_id UUID NOT NULL,
    subject TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    traceparent TEXT NOT NULL DEFAULT '',
    payload JSONB NOT NULL
);

ALTER TABLE sys_domain_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE sys_domain_events FORCE ROW LEVEL SECURITY;

CREATE POLICY sys_domain_events_team_isolation ON sys_domain_events
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid)
    WITH CHECK (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);

CREATE TABLE event_inbox (
    consumer_name TEXT NOT NULL,
    event_id UUID NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer_name, event_id)
);

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        GRANT SELECT ON sys_feature_flags TO role_app_tenant;
        GRANT SELECT, INSERT ON sys_domain_events TO role_app_tenant;
        GRANT SELECT, INSERT ON event_inbox TO role_app_tenant;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_worker') THEN
        GRANT SELECT ON sys_feature_flags TO role_worker;
        GRANT SELECT, INSERT ON sys_domain_events TO role_worker;
        GRANT SELECT, INSERT ON event_inbox TO role_worker;
        CREATE POLICY sys_domain_events_worker_read ON sys_domain_events
            FOR SELECT TO role_worker USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
        GRANT SELECT ON sys_feature_flags, sys_domain_events, event_inbox TO role_admin_ro;
        CREATE POLICY sys_domain_events_admin_read ON sys_domain_events
            FOR SELECT TO role_admin_ro USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_system_ro') THEN
        GRANT SELECT ON sys_feature_flags, sys_domain_events, event_inbox TO role_system_ro;
        CREATE POLICY sys_domain_events_system_read ON sys_domain_events
            FOR SELECT TO role_system_ro USING (true);
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DROP TABLE IF EXISTS event_inbox;
DROP TABLE IF EXISTS sys_domain_events;
DROP TABLE IF EXISTS sys_feature_flags;
