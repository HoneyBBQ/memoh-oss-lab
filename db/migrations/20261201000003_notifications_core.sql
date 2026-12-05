-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE notif_deliveries (
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    id UUID PRIMARY KEY,
    stream TEXT NOT NULL CHECK (stream ~ '^[a-z][a-z0-9_]{1,63}$'),
    recipient_hmac BYTEA NOT NULL,
    recipient_masked TEXT NOT NULL,
    template_id TEXT NOT NULL,
    template_meta JSONB NOT NULL DEFAULT '{}'::jsonb,
    provider_message_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('QUEUED', 'SENT', 'DELIVERED', 'SUPPRESSED', 'BOUNCED', 'COMPLAINED', 'FAILED')),
    error_code TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_notif_deliveries_created_at
    ON notif_deliveries (created_at DESC, id DESC);
CREATE INDEX idx_notif_deliveries_recipient_hmac
    ON notif_deliveries (recipient_hmac, created_at DESC);
CREATE INDEX idx_notif_deliveries_provider_msg_id
    ON notif_deliveries (provider_message_id)
    WHERE provider_message_id <> '';

CREATE TABLE notif_delivery_dedup (
    dedup_key TEXT PRIMARY KEY,
    delivery_id UUID NOT NULL,
    status TEXT NOT NULL DEFAULT 'SENDING' CHECK (status IN ('SENDING', 'SENT')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_notif_delivery_dedup_created
    ON notif_delivery_dedup (created_at);

CREATE TABLE notif_inbox_items (
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    id UUID PRIMARY KEY,
    recipient_user_id UUID NOT NULL,
    scope_team_id UUID,
    category TEXT NOT NULL CHECK (category ~ '^[A-Z][A-Z0-9_]{1,63}$'),
    severity TEXT NOT NULL DEFAULT 'INFO' CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL')),
    locale TEXT NOT NULL DEFAULT 'en-US',
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    action_path TEXT NOT NULL DEFAULT '',
    read_at TIMESTAMPTZ,
    dedup_key TEXT
);

CREATE INDEX idx_notif_inbox_items_unread
    ON notif_inbox_items (recipient_user_id, created_at DESC)
    WHERE read_at IS NULL;
CREATE INDEX idx_notif_inbox_items_user_active
    ON notif_inbox_items (recipient_user_id, created_at DESC, id DESC);
CREATE UNIQUE INDEX uq_notif_inbox_items_dedup_key
    ON notif_inbox_items (recipient_user_id, dedup_key)
    WHERE dedup_key IS NOT NULL;

ALTER TABLE notif_inbox_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE notif_inbox_items FORCE ROW LEVEL SECURITY;

CREATE POLICY notif_inbox_items_actor_isolation ON notif_inbox_items
    USING (recipient_user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid))
    WITH CHECK (recipient_user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid));

CREATE TABLE notif_preferences (
    user_id UUID NOT NULL,
    scope_team_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    category TEXT NOT NULL,
    channels JSONB NOT NULL DEFAULT '{"email": true, "in_app": true}'::jsonb CHECK (jsonb_typeof(channels) = 'object'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, scope_team_id, category)
);

ALTER TABLE notif_preferences ENABLE ROW LEVEL SECURITY;
ALTER TABLE notif_preferences FORCE ROW LEVEL SECURITY;

CREATE POLICY notif_preferences_actor_isolation ON notif_preferences
    USING (user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid))
    WITH CHECK (user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid));

CREATE TABLE notif_suppressions (
    recipient_hmac BYTEA PRIMARY KEY,
    reason TEXT NOT NULL CHECK (reason IN ('HARD_BOUNCE', 'SPAM_COMPLAINT', 'UNSUBSCRIBE')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_probe_at TIMESTAMPTZ
);

CREATE INDEX idx_notif_suppressions_created
    ON notif_suppressions (created_at DESC, recipient_hmac ASC);
CREATE INDEX idx_notif_suppressions_reason_created
    ON notif_suppressions (reason, created_at DESC, recipient_hmac ASC);

CREATE TABLE notif_cooldowns (
    cooldown_key TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_notif_cooldowns_expires
    ON notif_cooldowns (expires_at);

CREATE TABLE notif_announcements (
    id UUID PRIMARY KEY,
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL')),
    locales JSONB NOT NULL CHECK (jsonb_typeof(locales) = 'object'),
    action_path TEXT NOT NULL DEFAULT '',
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_by_staff_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at)
);

CREATE INDEX idx_notif_announcements_active
    ON notif_announcements (starts_at, ends_at)
    WHERE enabled = true;
CREATE INDEX idx_notif_announcements_created
    ON notif_announcements (created_at DESC, id DESC);

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        GRANT SELECT ON notif_announcements TO role_app_tenant;
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            notif_inbox_items,
            notif_preferences,
            notif_suppressions
        TO role_app_tenant;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            notif_announcements,
            notif_suppressions
        TO role_admin_rw;
        GRANT SELECT, UPDATE (status, error_code) ON
            notif_deliveries
        TO role_admin_rw;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_worker') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            notif_deliveries,
            notif_delivery_dedup,
            notif_inbox_items,
            notif_preferences,
            notif_suppressions,
            notif_cooldowns,
            notif_announcements
        TO role_worker;

        CREATE POLICY notif_inbox_items_worker_select ON notif_inbox_items
            FOR SELECT TO role_worker USING (true);
        CREATE POLICY notif_inbox_items_worker_insert ON notif_inbox_items
            FOR INSERT TO role_worker WITH CHECK (true);
        CREATE POLICY notif_inbox_items_worker_delete ON notif_inbox_items
            FOR DELETE TO role_worker USING (true);
        CREATE POLICY notif_preferences_worker_select ON notif_preferences
            FOR SELECT TO role_worker USING (true);
        CREATE POLICY notif_preferences_worker_delete ON notif_preferences
            FOR DELETE TO role_worker USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
        GRANT SELECT ON
            notif_deliveries,
            notif_delivery_dedup,
            notif_inbox_items,
            notif_preferences,
            notif_suppressions,
            notif_cooldowns,
            notif_announcements
        TO role_admin_ro;

        CREATE POLICY notif_inbox_items_admin_read ON notif_inbox_items
            FOR SELECT TO role_admin_ro USING (true);
        CREATE POLICY notif_preferences_admin_read ON notif_preferences
            FOR SELECT TO role_admin_ro USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_system_ro') THEN
        GRANT SELECT ON
            notif_deliveries,
            notif_delivery_dedup,
            notif_inbox_items,
            notif_preferences,
            notif_suppressions,
            notif_cooldowns,
            notif_announcements
        TO role_system_ro;

        CREATE POLICY notif_inbox_items_system_read ON notif_inbox_items
            FOR SELECT TO role_system_ro USING (true);
        CREATE POLICY notif_preferences_system_read ON notif_preferences
            FOR SELECT TO role_system_ro USING (true);
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DROP TABLE IF EXISTS notif_announcements;
DROP TABLE IF EXISTS notif_cooldowns;
DROP TABLE IF EXISTS notif_suppressions;
DROP TABLE IF EXISTS notif_preferences;
DROP TABLE IF EXISTS notif_inbox_items;
DROP TABLE IF EXISTS notif_delivery_dedup;
DROP TABLE IF EXISTS notif_deliveries;
