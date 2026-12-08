-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE sys_domain_events (
    id UUID PRIMARY KEY,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    team_id UUID NOT NULL,
    subject TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    traceparent TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    payload JSONB NOT NULL
);

CREATE INDEX idx_sys_domain_events_team_occurred
    ON sys_domain_events (team_id, occurred_at DESC, id DESC);
CREATE INDEX idx_sys_domain_events_occurred
    ON sys_domain_events (occurred_at DESC, id DESC);

ALTER TABLE sys_domain_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE sys_domain_events FORCE ROW LEVEL SECURITY;

CREATE POLICY sys_domain_events_select ON sys_domain_events FOR SELECT
    USING (
        team_id = (
            SELECT CASE
                WHEN NULLIF(current_setting('app.team_id', true), '') IS NOT NULL
                    THEN NULLIF(NULLIF(current_setting('app.team_id', true), '')::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
                WHEN current_setting('app.global_tx', true) = 'on'
                    THEN '00000000-0000-0000-0000-000000000000'::uuid
                ELSE NULL::uuid
            END
        )
    );

CREATE POLICY sys_domain_events_team_insert ON sys_domain_events FOR INSERT
    WITH CHECK (
        team_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
    );

CREATE POLICY sys_domain_events_team_update ON sys_domain_events FOR UPDATE
    USING (
        team_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
    )
    WITH CHECK (
        team_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
    );

CREATE POLICY sys_domain_events_team_delete ON sys_domain_events FOR DELETE
    USING (
        team_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
    );

CREATE POLICY sys_domain_events_global_insert ON sys_domain_events
    FOR INSERT
    WITH CHECK (
        team_id = '00000000-0000-0000-0000-000000000000'::uuid
        AND (SELECT NULLIF(current_setting('app.team_id', true), '')) IS NULL
        AND (SELECT current_setting('app.global_tx', true)) = 'on'
    );

CREATE TABLE sys_event_inbox (
    consumer_name TEXT NOT NULL,
    event_id UUID NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer_name, event_id)
);

CREATE INDEX idx_sys_event_inbox_processed_at ON sys_event_inbox (processed_at);

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        GRANT SELECT, INSERT ON sys_domain_events TO role_app_tenant;
        GRANT SELECT, INSERT ON sys_event_inbox TO role_app_tenant;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_worker') THEN
        GRANT SELECT, INSERT ON sys_domain_events TO role_worker;
        GRANT SELECT, INSERT, DELETE ON sys_event_inbox TO role_worker;
        CREATE POLICY sys_domain_events_worker_read ON sys_domain_events
            FOR SELECT TO role_worker USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_rw') THEN
        GRANT SELECT, INSERT ON sys_domain_events TO role_admin_rw;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
        GRANT SELECT ON sys_domain_events, sys_event_inbox TO role_admin_ro;
        CREATE POLICY sys_domain_events_admin_read ON sys_domain_events
            FOR SELECT TO role_admin_ro USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_system_ro') THEN
        GRANT SELECT ON sys_domain_events, sys_event_inbox TO role_system_ro;
        CREATE POLICY sys_domain_events_system_read ON sys_domain_events
            FOR SELECT TO role_system_ro USING (true);
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DROP INDEX IF EXISTS idx_sys_event_inbox_processed_at;
DROP TABLE IF EXISTS sys_event_inbox;
DROP INDEX IF EXISTS idx_sys_domain_events_occurred;
DROP INDEX IF EXISTS idx_sys_domain_events_team_occurred;
DROP TABLE IF EXISTS sys_domain_events;
