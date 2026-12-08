-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE iam_users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL,
    email_normalized TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETED_TOMBSTONE')),
    locale TEXT NOT NULL DEFAULT 'en-US',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (email_normalized = lower(btrim(email)))
);

CREATE INDEX idx_iam_users_created
    ON iam_users (created_at DESC, id DESC);
CREATE INDEX idx_iam_users_status_created
    ON iam_users (status, created_at DESC, id DESC);

CREATE TABLE iam_teams (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'SUSPENDED', 'PENDING_DELETION', 'DELETED')),
    delete_after TIMESTAMPTZ,
    created_by UUID NOT NULL REFERENCES iam_users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_iam_teams_updated
    ON iam_teams (updated_at DESC, id DESC);
CREATE INDEX idx_iam_teams_status_updated
    ON iam_teams (status, updated_at DESC, id DESC);

CREATE TABLE iam_team_members (
    team_id UUID NOT NULL REFERENCES iam_teams(id),
    user_id UUID NOT NULL REFERENCES iam_users(id),
    role TEXT NOT NULL CHECK (role ~ '^[A-Z][A-Z0-9_]{1,63}$'),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);

CREATE INDEX idx_iam_team_members_team_joined
    ON iam_team_members (team_id, joined_at ASC, user_id ASC);
CREATE INDEX idx_iam_team_members_user_joined
    ON iam_team_members (user_id, joined_at ASC, team_id ASC);

ALTER TABLE iam_teams ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_teams FORCE ROW LEVEL SECURITY;

CREATE POLICY iam_teams_read ON iam_teams FOR SELECT
    USING (
        id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
        OR (
            (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid) IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM iam_team_members AS m
                WHERE m.team_id = iam_teams.id
                  AND m.user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid)
            )
        )
    );
CREATE POLICY iam_teams_insert ON iam_teams FOR INSERT
    WITH CHECK (id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
CREATE POLICY iam_teams_update ON iam_teams FOR UPDATE
    USING (id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid))
    WITH CHECK (id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
CREATE POLICY iam_teams_delete ON iam_teams FOR DELETE
    USING (id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));

ALTER TABLE iam_team_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_team_members FORCE ROW LEVEL SECURITY;

CREATE POLICY iam_team_members_read ON iam_team_members FOR SELECT
    USING (
        CASE
            WHEN team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid) THEN true
            WHEN user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid) THEN true
            ELSE false
        END
    );
CREATE POLICY iam_team_members_insert ON iam_team_members FOR INSERT
    WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
CREATE POLICY iam_team_members_update ON iam_team_members FOR UPDATE
    USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid))
    WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
CREATE POLICY iam_team_members_delete ON iam_team_members FOR DELETE
    USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));

CREATE TABLE iam_otp_challenges (
    id UUID PRIMARY KEY,
    email_normalized TEXT NOT NULL,
    purpose TEXT NOT NULL DEFAULT 'LOGIN' CHECK (purpose IN ('LOGIN', 'STEP_UP')),
    code_hmac BYTEA NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    requester_ip_masked TEXT NOT NULL DEFAULT '',
    locale TEXT NOT NULL DEFAULT 'en-US',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (attempts >= 0 AND max_attempts >= 1)
);

CREATE INDEX idx_iam_otp_challenges_email_created
    ON iam_otp_challenges (email_normalized, created_at DESC);
CREATE INDEX idx_iam_otp_challenges_expires
    ON iam_otp_challenges (expires_at);

CREATE TABLE iam_waitlist_entries (
    id UUID PRIMARY KEY,
    email_normalized TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    use_case_note TEXT NOT NULL DEFAULT '',
    locale TEXT NOT NULL DEFAULT 'en-US',
    status TEXT NOT NULL CHECK (status IN ('WAITING', 'APPROVED', 'CONVERTED', 'REJECTED')),
    cooldown_until TIMESTAMPTZ,
    permanent_block BOOLEAN NOT NULL DEFAULT FALSE,
    decided_by_staff_id UUID,
    decision_reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_iam_waitlist_permanent_block CHECK (NOT permanent_block OR (status = 'REJECTED' AND cooldown_until IS NULL))
);

CREATE INDEX idx_iam_waitlist_created
    ON iam_waitlist_entries (created_at DESC, id DESC);
CREATE INDEX idx_iam_waitlist_status_created
    ON iam_waitlist_entries (status, created_at DESC, id DESC);

ALTER TABLE iam_waitlist_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_waitlist_entries FORCE ROW LEVEL SECURITY;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iam_waitlist_entries_enforce_transitions() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status = 'CONVERTED' THEN
        RAISE EXCEPTION 'converted waitlist entries are immutable'
            USING ERRCODE = '55000';
    END IF;
    IF current_user = 'role_app_tenant' THEN
        IF NEW.status = 'WAITING' THEN
            IF NOT (
                OLD.status = 'WAITING'
                OR (
                    OLD.status = 'REJECTED'
                    AND NOT OLD.permanent_block
                    AND (OLD.cooldown_until IS NULL OR OLD.cooldown_until <= NEW.updated_at)
                )
            ) THEN
                RAISE EXCEPTION 'role_app_tenant cannot reopen locked or permanently blocked waitlist entry'
                    USING ERRCODE = '42501';
            END IF;
        ELSIF NEW.status = 'CONVERTED' THEN
            IF NEW.decided_by_staff_id IS DISTINCT FROM OLD.decided_by_staff_id
               OR NEW.decision_reason IS DISTINCT FROM OLD.decision_reason
               OR NEW.email_normalized IS DISTINCT FROM OLD.email_normalized THEN
                RAISE EXCEPTION 'role_app_tenant cannot alter staff decision metadata during waitlist conversion'
                    USING ERRCODE = '42501';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER trg_iam_waitlist_entries_enforce_transitions
    BEFORE UPDATE ON iam_waitlist_entries
    FOR EACH ROW EXECUTE FUNCTION iam_waitlist_entries_enforce_transitions();

CREATE TABLE iam_team_invitations (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL REFERENCES iam_teams(id),
    email_normalized TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role ~ '^[A-Z][A-Z0-9_]{1,63}$' AND role <> 'OWNER'),
    token_sha256 BYTEA NOT NULL UNIQUE,
    invited_by_user_id UUID NOT NULL REFERENCES iam_users(id),
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'ACCEPTED', 'REVOKED', 'EXPIRED')),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_by_user_id UUID REFERENCES iam_users(id),
    accepted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_iam_team_invitations_team_id
    ON iam_team_invitations (team_id, created_at DESC, id DESC);
CREATE INDEX idx_iam_team_invitations_pending_expires
    ON iam_team_invitations (expires_at) WHERE status = 'PENDING';
CREATE INDEX idx_iam_team_invitations_email_normalized
    ON iam_team_invitations (email_normalized);

ALTER TABLE iam_team_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_team_invitations FORCE ROW LEVEL SECURITY;

CREATE TABLE iam_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES iam_users(id),
    token_sha256 BYTEA NOT NULL UNIQUE,
    user_agent_summary TEXT NOT NULL DEFAULT '',
    ip_masked TEXT NOT NULL DEFAULT '',
    aal TEXT NOT NULL DEFAULT 'AAL1' CHECK (aal IN ('AAL1', 'AAL2')),
    step_up_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX idx_iam_sessions_user_id
    ON iam_sessions (user_id, created_at DESC, id DESC);
CREATE INDEX idx_iam_sessions_expires
    ON iam_sessions (expires_at);

CREATE TABLE iam_team_api_keys (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL REFERENCES iam_teams(id),
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    token_sha256 BYTEA NOT NULL UNIQUE,
    scopes TEXT[] NOT NULL CHECK (cardinality(scopes) >= 1),
    environment TEXT NOT NULL DEFAULT 'live' CHECK (environment ~ '^[a-z][a-z0-9_-]{1,31}$'),
    created_by_user_id UUID NOT NULL REFERENCES iam_users(id),
    expires_at TIMESTAMPTZ,
    grace_ends_at TIMESTAMPTZ,
    rotated_from_id UUID REFERENCES iam_team_api_keys(id),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_iam_team_api_keys_team_id
    ON iam_team_api_keys (team_id, created_at DESC, id DESC);

ALTER TABLE iam_team_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_team_api_keys FORCE ROW LEVEL SECURITY;

CREATE TABLE iam_personal_access_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES iam_users(id),
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_sha256 BYTEA NOT NULL UNIQUE,
    scopes TEXT[] NOT NULL CHECK (cardinality(scopes) >= 1),
    scoped_team_id UUID,
    environment TEXT NOT NULL DEFAULT 'live' CHECK (environment ~ '^[a-z][a-z0-9_-]{1,31}$'),
    expires_at TIMESTAMPTZ NOT NULL,
    grace_ends_at TIMESTAMPTZ,
    rotated_from_id UUID REFERENCES iam_personal_access_tokens(id),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_iam_personal_access_tokens_user_id
    ON iam_personal_access_tokens (user_id, created_at DESC, id DESC);

CREATE TABLE iam_auth_security_events (
    id UUID PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_type TEXT NOT NULL,
    actor_id UUID,
    impersonator_staff_id UUID,
    context_team_id UUID,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    ip_masked TEXT NOT NULL DEFAULT '',
    user_agent_summary TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    trace_id TEXT NOT NULL DEFAULT '',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_iam_auth_security_events_occurred
    ON iam_auth_security_events (occurred_at DESC, id DESC);
CREATE INDEX idx_iam_auth_security_events_actor
    ON iam_auth_security_events (actor_id, occurred_at DESC, id DESC)
    WHERE actor_id IS NOT NULL;
CREATE INDEX idx_iam_auth_security_events_team
    ON iam_auth_security_events (context_team_id, occurred_at DESC, id DESC)
    WHERE context_team_id IS NOT NULL;
CREATE INDEX idx_iam_auth_security_events_action
    ON iam_auth_security_events (action, occurred_at DESC, id DESC);
CREATE INDEX idx_iam_auth_security_events_request_id
    ON iam_auth_security_events (request_id, occurred_at DESC, id DESC)
    WHERE request_id <> '';
CREATE INDEX idx_iam_auth_security_events_trace_id
    ON iam_auth_security_events (trace_id, occurred_at DESC, id DESC)
    WHERE trace_id <> '';

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iam_forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only and immutable', TG_TABLE_NAME
        USING ERRCODE = '55000';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER trg_iam_auth_security_events_immutable
    BEFORE UPDATE OR DELETE ON iam_auth_security_events
    FOR EACH ROW EXECUTE FUNCTION iam_forbid_mutation();

CREATE TABLE iam_passkey_credentials (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES iam_users(id),
    credential_id BYTEA NOT NULL UNIQUE,
    public_key BYTEA NOT NULL,
    attestation_type TEXT NOT NULL DEFAULT '',
    aaguid BYTEA NOT NULL DEFAULT '\x'::bytea,
    sign_count BIGINT NOT NULL DEFAULT 0,
    transports TEXT[] NOT NULL DEFAULT '{}'::text[],
    backup_eligible BOOLEAN NOT NULL DEFAULT false,
    backup_state BOOLEAN NOT NULL DEFAULT false,
    nickname TEXT NOT NULL DEFAULT 'Passkey',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ
);

CREATE INDEX idx_iam_passkey_credentials_user_id
    ON iam_passkey_credentials (user_id, created_at DESC, id DESC);

CREATE TABLE iam_webauthn_challenges (
    id UUID PRIMARY KEY,
    purpose TEXT NOT NULL CHECK (purpose IN ('REGISTER', 'LOGIN', 'MFA', 'STEP_UP')),
    user_id UUID REFERENCES iam_users(id),
    mfa_challenge_id UUID,
    session_data_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_iam_webauthn_challenges_user_id
    ON iam_webauthn_challenges (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX idx_iam_webauthn_challenges_expires
    ON iam_webauthn_challenges (expires_at);

CREATE TABLE iam_totp_factors (
    user_id UUID PRIMARY KEY REFERENCES iam_users(id),
    secret_ciphertext BYTEA NOT NULL,
    issuer TEXT NOT NULL,
    account_name TEXT NOT NULL,
    verified_at TIMESTAMPTZ,
    last_used_step BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE iam_recovery_codes (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES iam_users(id),
    code_hmac BYTEA NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_iam_recovery_codes_user_id
    ON iam_recovery_codes (user_id);

CREATE TABLE iam_mfa_challenges (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES iam_users(id),
    ticket_sha256 BYTEA NOT NULL UNIQUE,
    primary_method TEXT NOT NULL CHECK (primary_method ~ '^[A-Z][A-Z0-9_]{1,63}$'),
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    ip_masked TEXT NOT NULL DEFAULT '',
    user_agent_summary TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (attempts >= 0 AND max_attempts >= 1)
);

CREATE INDEX idx_iam_mfa_challenges_user_expires
    ON iam_mfa_challenges (user_id, expires_at);
CREATE INDEX idx_iam_mfa_challenges_expires
    ON iam_mfa_challenges (expires_at);

CREATE TABLE iam_oauth_identities (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES iam_users(id),
    provider TEXT NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_-]{1,31}$'),
    provider_subject TEXT NOT NULL,
    provider_email TEXT NOT NULL DEFAULT '',
    email_verified BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    UNIQUE (provider, provider_subject)
);

CREATE INDEX idx_iam_oauth_identities_user_id
    ON iam_oauth_identities (user_id);

CREATE TABLE iam_oauth_states (
    id UUID PRIMARY KEY,
    plane TEXT NOT NULL CHECK (plane IN ('CUSTOMER', 'STAFF')),
    provider TEXT NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_-]{1,31}$'),
    intent TEXT NOT NULL CHECK (intent IN ('LOGIN', 'LINK')),
    state_sha256 BYTEA NOT NULL UNIQUE,
    browser_binding_sha256 BYTEA NOT NULL,
    pkce_verifier TEXT NOT NULL,
    nonce TEXT NOT NULL,
    initiator_user_id UUID REFERENCES iam_users(id),
    initiator_session_id UUID REFERENCES iam_sessions(id),
    invite_token TEXT NOT NULL DEFAULT '',
    return_to TEXT NOT NULL DEFAULT '/',
    locale TEXT NOT NULL DEFAULT 'en-US',
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_iam_oauth_states_expires
    ON iam_oauth_states (expires_at);
CREATE INDEX idx_iam_oauth_states_initiator_session
    ON iam_oauth_states (initiator_session_id) WHERE initiator_session_id IS NOT NULL;
CREATE INDEX idx_iam_oauth_states_initiator_user
    ON iam_oauth_states (initiator_user_id) WHERE initiator_user_id IS NOT NULL;

ALTER TABLE iam_oauth_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_oauth_states FORCE ROW LEVEL SECURITY;

CREATE TABLE iam_staff_users (
    id UUID PRIMARY KEY,
    oidc_issuer TEXT NOT NULL,
    oidc_subject TEXT NOT NULL,
    email_normalized TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    staff_role TEXT NOT NULL CHECK (staff_role ~ '^[A-Z][A-Z0-9_]{1,63}$'),
    is_break_glass BOOLEAN NOT NULL DEFAULT false,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (oidc_issuer, oidc_subject)
);

CREATE INDEX idx_iam_staff_users_status_created
    ON iam_staff_users (status, created_at DESC, id DESC);

CREATE TABLE iam_staff_sessions (
    id UUID PRIMARY KEY,
    staff_user_id UUID NOT NULL REFERENCES iam_staff_users(id),
    token_sha256 BYTEA NOT NULL UNIQUE,
    is_break_glass BOOLEAN NOT NULL DEFAULT false,
    ip_masked TEXT NOT NULL DEFAULT '',
    user_agent_summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX idx_iam_staff_sessions_user_id
    ON iam_staff_sessions (staff_user_id, created_at DESC);
CREATE INDEX idx_iam_staff_sessions_expires
    ON iam_staff_sessions (expires_at);

CREATE TABLE iam_device_authorizations (
    id UUID PRIMARY KEY,
    device_code_sha256 BYTEA NOT NULL UNIQUE,
    user_code_normalized TEXT NOT NULL UNIQUE,
    client_name TEXT NOT NULL DEFAULT 'Memoh CLI',
    requested_scopes TEXT[] NOT NULL CHECK (cardinality(requested_scopes) >= 1),
    scoped_team_id UUID,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'CONSUMED', 'EXPIRED')),
    approved_by_user_id UUID REFERENCES iam_users(id),
    poll_interval_seconds INT NOT NULL DEFAULT 5,
    last_polled_at TIMESTAMPTZ,
    approved_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_iam_device_auth_expires
    ON iam_device_authorizations (expires_at);
CREATE INDEX idx_iam_device_auth_approved_by
    ON iam_device_authorizations (approved_by_user_id) WHERE approved_by_user_id IS NOT NULL;

CREATE TABLE iam_email_change_requests (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES iam_users(id),
    old_email_normalized TEXT NOT NULL,
    new_email_normalized TEXT NOT NULL,
    requires_old_email_confirm BOOLEAN NOT NULL,
    old_email_code_hmac BYTEA,
    old_email_confirmed_at TIMESTAMPTZ,
    new_email_code_hmac BYTEA NOT NULL,
    new_email_confirmed_at TIMESTAMPTZ,
    cancel_token_sha256 BYTEA NOT NULL UNIQUE,
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'CANCELED', 'EXPIRED')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    CHECK (attempts >= 0 AND max_attempts >= 1)
);

CREATE INDEX idx_iam_email_change_requests_user_id
    ON iam_email_change_requests (user_id, created_at DESC);
CREATE INDEX idx_iam_email_change_expires
    ON iam_email_change_requests (expires_at) WHERE status <> 'COMPLETED';
CREATE INDEX idx_iam_email_change_old_email
    ON iam_email_change_requests (old_email_normalized);
CREATE INDEX idx_iam_email_change_new_email
    ON iam_email_change_requests (new_email_normalized);

CREATE TABLE public.iam_instance_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    default_team_id UUID NOT NULL REFERENCES public.iam_teams(id) ON DELETE RESTRICT,
    initialized_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE public.iam_settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    admission_mode TEXT CHECK (admission_mode IS NULL OR admission_mode IN ('OPEN', 'INVITE_ONLY', 'WAITLIST')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision >= 1),
    updated_by_staff_id UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.iam_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.iam_settings FORCE ROW LEVEL SECURITY;

CREATE POLICY iam_settings_read ON public.iam_settings
    FOR SELECT USING (true);
CREATE POLICY iam_settings_global_insert ON public.iam_settings
    FOR INSERT WITH CHECK (
        (SELECT NULLIF(current_setting('app.team_id', true), '') IS NULL AND current_setting('app.global_tx', true) = 'on')
    );
CREATE POLICY iam_settings_global_update ON public.iam_settings
    FOR UPDATE USING (
        (SELECT NULLIF(current_setting('app.team_id', true), '') IS NULL AND current_setting('app.global_tx', true) = 'on')
    ) WITH CHECK (
        (SELECT NULLIF(current_setting('app.team_id', true), '') IS NULL AND current_setting('app.global_tx', true) = 'on')
    );

CREATE TABLE public.iam_user_passwords (
    user_id UUID PRIMARY KEY REFERENCES public.iam_users(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL CHECK (btrim(password_hash) <> ''),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.iam_user_passwords ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.iam_user_passwords FORCE ROW LEVEL SECURITY;

-- +goose StatementBegin
DO $$
DECLARE
    target_role TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        GRANT SELECT, INSERT, UPDATE ON iam_users, iam_teams TO role_app_tenant;
        GRANT SELECT, INSERT, UPDATE, DELETE ON iam_team_members TO role_app_tenant;
        GRANT SELECT, INSERT ON iam_otp_challenges, iam_waitlist_entries, iam_sessions,
            iam_team_invitations, iam_team_api_keys, iam_personal_access_tokens, iam_auth_security_events
            TO role_app_tenant;
        GRANT UPDATE (attempts, consumed_at, expires_at) ON iam_otp_challenges TO role_app_tenant;
        GRANT UPDATE (display_name, use_case_note, locale, status, cooldown_until, permanent_block, decided_by_staff_id, decision_reason, updated_at)
            ON iam_waitlist_entries TO role_app_tenant;
        GRANT UPDATE (token_sha256, aal, step_up_verified_at, last_seen_at, revoked_at) ON iam_sessions TO role_app_tenant;
        GRANT UPDATE (status, accepted_by_user_id, accepted_at) ON iam_team_invitations TO role_app_tenant;
        GRANT UPDATE (grace_ends_at, last_used_at, revoked_at) ON iam_team_api_keys, iam_personal_access_tokens TO role_app_tenant;
        GRANT DELETE ON iam_otp_challenges, iam_waitlist_entries, iam_team_invitations, iam_sessions, iam_personal_access_tokens
            TO role_app_tenant;
        GRANT SELECT, INSERT, UPDATE, DELETE ON iam_passkey_credentials, iam_webauthn_challenges,
            iam_totp_factors, iam_recovery_codes, iam_mfa_challenges, iam_oauth_identities, iam_oauth_states,
            iam_device_authorizations, iam_email_change_requests, public.iam_user_passwords TO role_app_tenant;
        GRANT SELECT, INSERT ON public.iam_instance_state TO role_app_tenant;
        GRANT SELECT ON public.iam_settings TO role_app_tenant;

        CREATE POLICY iam_user_passwords_tenant_all ON public.iam_user_passwords FOR ALL TO role_app_tenant
            USING (user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid))
            WITH CHECK (user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid));

        CREATE POLICY iam_waitlist_entries_tenant_read ON iam_waitlist_entries FOR SELECT TO role_app_tenant
            USING (true);
        CREATE POLICY iam_waitlist_entries_tenant_insert ON iam_waitlist_entries FOR INSERT TO role_app_tenant
            WITH CHECK (status = 'WAITING' AND decided_by_staff_id IS NULL AND decision_reason = '' AND cooldown_until IS NULL AND NOT permanent_block);
        CREATE POLICY iam_waitlist_entries_tenant_update ON iam_waitlist_entries FOR UPDATE TO role_app_tenant
            USING (true)
            WITH CHECK ((status = 'WAITING' AND decided_by_staff_id IS NULL AND decision_reason = '' AND cooldown_until IS NULL AND NOT permanent_block)
                        OR (status = 'CONVERTED' AND cooldown_until IS NULL AND NOT permanent_block));
        CREATE POLICY iam_waitlist_entries_tenant_erasure_delete ON iam_waitlist_entries FOR DELETE TO role_app_tenant
            USING (
                email_normalized = (
                    SELECT u.email_normalized
                    FROM iam_users AS u
                    WHERE u.id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid)
                      AND u.email_normalized = (SELECT NULLIF(current_setting('app.iam_erasure_email', true), ''))
                )
            );

        CREATE POLICY iam_oauth_states_tenant_customer ON iam_oauth_states FOR ALL TO role_app_tenant
            USING (plane = 'CUSTOMER')
            WITH CHECK (plane = 'CUSTOMER');

        -- Combine team-scoped, invite-token lookup, and customer account-erasure reads into
        -- a single SELECT policy so PostgreSQL avoids BitmapOr across permissive policies.
        CREATE POLICY iam_team_invitations_tenant_read ON iam_team_invitations FOR SELECT TO role_app_tenant
            USING (
                CASE
                    WHEN team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid) THEN true
                    WHEN token_sha256 = (
                        SELECT CASE
                            WHEN NULLIF(current_setting('app.team_id', true), '') IS NULL
                                THEN decode(NULLIF(current_setting('app.invite_token_sha256', true), ''), 'hex')
                            ELSE NULL::bytea
                        END
                    ) THEN true
                    WHEN email_normalized = (
                        SELECT u.email_normalized
                        FROM iam_users AS u
                        WHERE u.id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid)
                          AND u.email_normalized = (SELECT NULLIF(current_setting('app.iam_erasure_email', true), ''))
                    ) THEN true
                    ELSE false
                END
            );
        CREATE POLICY iam_team_invitations_insert ON iam_team_invitations FOR INSERT TO role_app_tenant
            WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
        CREATE POLICY iam_team_invitations_update ON iam_team_invitations FOR UPDATE TO role_app_tenant
            USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid))
            WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
        -- Account erasure may remove invitations addressed to the current customer
        -- without requiring membership in the inviting team.
        CREATE POLICY iam_team_invitations_tenant_delete ON iam_team_invitations FOR DELETE TO role_app_tenant
            USING (
                CASE
                    WHEN team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid) THEN true
                    WHEN email_normalized = (
                        SELECT u.email_normalized
                        FROM iam_users AS u
                        WHERE u.id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid)
                          AND u.email_normalized = (SELECT NULLIF(current_setting('app.iam_erasure_email', true), ''))
                    ) THEN true
                    ELSE false
                END
            );

        CREATE POLICY iam_team_api_keys_tenant_read ON iam_team_api_keys FOR SELECT TO role_app_tenant
            USING (
                CASE
                    WHEN (SELECT NULLIF(current_setting('app.team_id', true), '')) IS NOT NULL
                        THEN team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
                    ELSE token_sha256 = (SELECT decode(NULLIF(current_setting('app.api_key_sha256', true), ''), 'hex'))
                END
            );
        CREATE POLICY iam_team_api_keys_insert ON iam_team_api_keys FOR INSERT TO role_app_tenant
            WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
        CREATE POLICY iam_team_api_keys_update ON iam_team_api_keys FOR UPDATE TO role_app_tenant
            USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid))
            WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
        CREATE POLICY iam_team_api_keys_delete ON iam_team_api_keys FOR DELETE TO role_app_tenant
            USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON iam_staff_users, iam_staff_sessions, iam_oauth_states, iam_waitlist_entries
            TO role_admin_rw;
        GRANT SELECT, UPDATE ON iam_users, iam_teams TO role_admin_rw;
        GRANT SELECT ON iam_team_members TO role_admin_rw;
        GRANT SELECT, UPDATE (revoked_at) ON iam_sessions, iam_team_api_keys TO role_admin_rw;
        GRANT SELECT, INSERT ON iam_auth_security_events TO role_admin_rw;
        GRANT SELECT ON public.iam_instance_state TO role_admin_rw;
        GRANT SELECT, INSERT, UPDATE ON public.iam_settings TO role_admin_rw;

        CREATE POLICY iam_oauth_states_admin_rw_staff ON iam_oauth_states FOR ALL TO role_admin_rw
            USING (plane = 'STAFF')
            WITH CHECK (plane = 'STAFF');
        CREATE POLICY iam_waitlist_entries_admin_rw ON iam_waitlist_entries FOR ALL TO role_admin_rw
            USING ((SELECT NULLIF(current_setting('app.team_id', true), '') IS NULL
                           AND current_setting('app.global_tx', true) = 'on'))
            WITH CHECK ((SELECT NULLIF(current_setting('app.team_id', true), '') IS NULL
                                AND current_setting('app.global_tx', true) = 'on'));
        CREATE POLICY iam_team_api_keys_admin_rw_read ON iam_team_api_keys FOR SELECT TO role_admin_rw
            USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
        CREATE POLICY iam_team_api_keys_admin_rw_update ON iam_team_api_keys FOR UPDATE TO role_admin_rw
            USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid))
            WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_worker') THEN
        GRANT SELECT, INSERT, UPDATE ON iam_users, iam_teams TO role_worker;
        GRANT SELECT, INSERT, UPDATE, DELETE ON iam_team_members TO role_worker;
        GRANT SELECT, INSERT ON iam_auth_security_events TO role_worker;
        GRANT SELECT (id, expires_at, consumed_at) ON iam_otp_challenges TO role_worker;
        GRANT SELECT (id, expires_at, revoked_at) ON iam_sessions TO role_worker;
        GRANT SELECT (team_id, revoked_at, token_sha256) ON iam_team_api_keys TO role_worker;
        GRANT SELECT (id, team_id, status, expires_at) ON iam_team_invitations TO role_worker;
        GRANT UPDATE (revoked_at) ON iam_team_api_keys TO role_worker;
        GRANT UPDATE (status) ON iam_team_invitations TO role_worker;
        GRANT DELETE ON iam_sessions, iam_personal_access_tokens, iam_otp_challenges TO role_worker;
        GRANT SELECT, INSERT, UPDATE, DELETE ON iam_passkey_credentials, iam_webauthn_challenges,
            iam_totp_factors, iam_recovery_codes, iam_mfa_challenges, iam_oauth_identities, iam_oauth_states,
            iam_staff_users, iam_staff_sessions, iam_device_authorizations, iam_email_change_requests TO role_worker;
        GRANT SELECT ON public.iam_instance_state, public.iam_settings TO role_worker;
        GRANT SELECT (user_id, updated_at), DELETE ON public.iam_user_passwords TO role_worker;

        CREATE POLICY iam_user_passwords_worker_select ON public.iam_user_passwords FOR SELECT TO role_worker
            USING (true);
        CREATE POLICY iam_user_passwords_worker_delete ON public.iam_user_passwords FOR DELETE TO role_worker
            USING (true);

        CREATE POLICY iam_oauth_states_worker_all ON iam_oauth_states FOR ALL TO role_worker
            USING (true) WITH CHECK (true);
        CREATE POLICY iam_team_api_keys_worker_select ON iam_team_api_keys FOR SELECT TO role_worker
            USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
        CREATE POLICY iam_team_invitations_worker_select ON iam_team_invitations FOR SELECT TO role_worker
            USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
                   OR ((SELECT NULLIF(current_setting('app.team_id', true), '')) IS NULL
                       AND status IN ('PENDING', 'EXPIRED') AND expires_at <= now()));
        CREATE POLICY iam_team_api_keys_worker_purge ON iam_team_api_keys FOR UPDATE TO role_worker
            USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid))
            WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
        CREATE POLICY iam_team_invitations_worker_purge ON iam_team_invitations FOR UPDATE TO role_worker
            USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
                   OR ((SELECT NULLIF(current_setting('app.team_id', true), '')) IS NULL
                       AND status = 'PENDING' AND expires_at <= now()))
            WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
                        OR ((SELECT NULLIF(current_setting('app.team_id', true), '')) IS NULL AND status = 'EXPIRED'));
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
        GRANT SELECT ON iam_users, iam_teams, iam_team_members, iam_waitlist_entries, iam_auth_security_events,
            public.iam_instance_state, public.iam_settings TO role_admin_ro;
        GRANT SELECT (user_id, updated_at) ON public.iam_user_passwords TO role_admin_ro;
        GRANT SELECT (id, team_id, email_normalized, role, invited_by_user_id, status,
            expires_at, accepted_by_user_id, accepted_at, created_at) ON iam_team_invitations TO role_admin_ro;
        GRANT SELECT (id, team_id, name, key_prefix, scopes, environment, created_by_user_id,
            expires_at, grace_ends_at, rotated_from_id, last_used_at, revoked_at, created_at)
            ON iam_team_api_keys TO role_admin_ro;
        CREATE POLICY iam_teams_admin_read ON iam_teams FOR SELECT TO role_admin_ro USING (true);
        CREATE POLICY iam_team_members_admin_read ON iam_team_members FOR SELECT TO role_admin_ro USING (true);
        CREATE POLICY iam_waitlist_entries_admin_read ON iam_waitlist_entries FOR SELECT TO role_admin_ro USING (true);
        CREATE POLICY iam_team_invitations_admin_read ON iam_team_invitations FOR SELECT TO role_admin_ro USING (true);
        CREATE POLICY iam_team_api_keys_admin_read ON iam_team_api_keys FOR SELECT TO role_admin_ro USING (true);
        CREATE POLICY iam_user_passwords_admin_read ON public.iam_user_passwords FOR SELECT TO role_admin_ro USING (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_system_ro') THEN
        GRANT SELECT ON iam_users, iam_teams, iam_team_members, iam_waitlist_entries, iam_auth_security_events,
            public.iam_instance_state, public.iam_settings TO role_system_ro;
        GRANT SELECT (user_id, updated_at) ON public.iam_user_passwords TO role_system_ro;
        GRANT SELECT (id, team_id, email_normalized, role, invited_by_user_id, status,
            expires_at, accepted_by_user_id, accepted_at, created_at) ON iam_team_invitations TO role_system_ro;
        GRANT SELECT (id, team_id, name, key_prefix, scopes, environment, created_by_user_id,
            expires_at, grace_ends_at, rotated_from_id, last_used_at, revoked_at, created_at)
            ON iam_team_api_keys TO role_system_ro;
        CREATE POLICY iam_teams_system_read ON iam_teams FOR SELECT TO role_system_ro USING (true);
        CREATE POLICY iam_team_members_system_read ON iam_team_members FOR SELECT TO role_system_ro USING (true);
        CREATE POLICY iam_waitlist_entries_system_read ON iam_waitlist_entries FOR SELECT TO role_system_ro USING (true);
        CREATE POLICY iam_team_invitations_system_read ON iam_team_invitations FOR SELECT TO role_system_ro USING (true);
        CREATE POLICY iam_team_api_keys_system_read ON iam_team_api_keys FOR SELECT TO role_system_ro USING (true);
        CREATE POLICY iam_user_passwords_system_read ON public.iam_user_passwords FOR SELECT TO role_system_ro USING (true);
    END IF;

    FOR target_role IN SELECT rolname FROM pg_roles WHERE rolname IN ('role_admin_ro', 'role_system_ro') LOOP
        EXECUTE format('GRANT SELECT (id, user_id, credential_id, attestation_type, aaguid, sign_count, transports,
            backup_eligible, backup_state, nickname, created_at, last_used_at) ON iam_passkey_credentials TO %I', target_role);
        EXECUTE format('GRANT SELECT (id, user_id, provider, provider_subject, provider_email, email_verified,
            created_at, last_used_at) ON iam_oauth_identities TO %I', target_role);
        EXECUTE format('GRANT SELECT (id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role,
            is_break_glass, status, created_at, updated_at) ON iam_staff_users TO %I', target_role);
        EXECUTE format('GRANT SELECT (id, user_code_normalized, client_name, requested_scopes, scoped_team_id, status,
            approved_by_user_id, poll_interval_seconds, last_polled_at, approved_at, consumed_at,
            expires_at, created_at) ON iam_device_authorizations TO %I', target_role);
    END LOOP;
END
$$;
-- +goose StatementEnd

-- +goose Down
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DROP TABLE IF EXISTS public.iam_user_passwords;
DROP TABLE IF EXISTS public.iam_settings;
DROP TABLE IF EXISTS public.iam_instance_state;
DROP TABLE IF EXISTS iam_email_change_requests;
DROP TABLE IF EXISTS iam_device_authorizations;
DROP TABLE IF EXISTS iam_staff_sessions;
DROP TABLE IF EXISTS iam_staff_users;
DROP TABLE IF EXISTS iam_oauth_states;
DROP TABLE IF EXISTS iam_oauth_identities;
DROP TABLE IF EXISTS iam_mfa_challenges;
DROP TABLE IF EXISTS iam_recovery_codes;
DROP TABLE IF EXISTS iam_totp_factors;
DROP TABLE IF EXISTS iam_webauthn_challenges;
DROP TABLE IF EXISTS iam_passkey_credentials;
DROP TRIGGER IF EXISTS trg_iam_auth_security_events_immutable ON iam_auth_security_events;
DROP TABLE IF EXISTS iam_auth_security_events;
DROP FUNCTION IF EXISTS iam_forbid_mutation();
DROP TABLE IF EXISTS iam_personal_access_tokens;
DROP TABLE IF EXISTS iam_team_api_keys;
DROP TABLE IF EXISTS iam_sessions;
DROP TABLE IF EXISTS iam_team_invitations;
DROP TRIGGER IF EXISTS trg_iam_waitlist_entries_enforce_transitions ON iam_waitlist_entries;
DROP TABLE IF EXISTS iam_waitlist_entries;
DROP FUNCTION IF EXISTS iam_waitlist_entries_enforce_transitions();
DROP TABLE IF EXISTS iam_otp_challenges;
DROP POLICY IF EXISTS iam_teams_read ON iam_teams;
DROP TABLE IF EXISTS iam_team_members;
DROP TABLE IF EXISTS iam_teams;
DROP TABLE IF EXISTS iam_users;
