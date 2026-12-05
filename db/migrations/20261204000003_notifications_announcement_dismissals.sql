-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE notif_announcement_dismissals (
    user_id UUID NOT NULL,
    announcement_id UUID NOT NULL REFERENCES notif_announcements(id) ON DELETE CASCADE,
    dismissed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, announcement_id)
);

CREATE INDEX idx_notif_announcement_dismissals_announcement
    ON notif_announcement_dismissals (announcement_id);

ALTER TABLE notif_announcement_dismissals ENABLE ROW LEVEL SECURITY;
ALTER TABLE notif_announcement_dismissals FORCE ROW LEVEL SECURITY;

CREATE POLICY notif_announcement_dismissals_actor_isolation ON notif_announcement_dismissals
    USING (user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid))
    WITH CHECK (user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid));

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        GRANT SELECT, INSERT, DELETE ON notif_announcement_dismissals TO role_app_tenant;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_rw') THEN
        GRANT SELECT, DELETE ON notif_announcement_dismissals TO role_admin_rw;
        CREATE POLICY notif_announcement_dismissals_admin_rw_select ON notif_announcement_dismissals
            FOR SELECT TO role_admin_rw USING (true);
        CREATE POLICY notif_announcement_dismissals_admin_rw_delete ON notif_announcement_dismissals
            FOR DELETE TO role_admin_rw USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_worker') THEN
        GRANT SELECT, DELETE ON notif_announcement_dismissals TO role_worker;
        CREATE POLICY notif_announcement_dismissals_worker_select ON notif_announcement_dismissals
            FOR SELECT TO role_worker USING (true);
        CREATE POLICY notif_announcement_dismissals_worker_delete ON notif_announcement_dismissals
            FOR DELETE TO role_worker USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
        GRANT SELECT ON notif_announcement_dismissals TO role_admin_ro;
        CREATE POLICY notif_announcement_dismissals_admin_read ON notif_announcement_dismissals
            FOR SELECT TO role_admin_ro USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_system_ro') THEN
        GRANT SELECT ON notif_announcement_dismissals TO role_system_ro;
        CREATE POLICY notif_announcement_dismissals_system_read ON notif_announcement_dismissals
            FOR SELECT TO role_system_ro USING (true);
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DROP TABLE IF EXISTS notif_announcement_dismissals;
