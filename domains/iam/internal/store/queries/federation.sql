-- name: CreateOAuthState :exec
INSERT INTO iam_oauth_states (id, plane, provider, intent, state_sha256, browser_binding_sha256, pkce_verifier, nonce,
    initiator_user_id, initiator_session_id, invite_token, return_to, locale, expires_at)
VALUES (sqlc.arg(id), sqlc.arg(plane), sqlc.arg(provider), sqlc.arg(intent), sqlc.arg(state_sha256),
    sqlc.arg(browser_binding_sha256), sqlc.arg(pkce_verifier), sqlc.arg(nonce),
    sqlc.narg(initiator_user_id), sqlc.narg(initiator_session_id), sqlc.arg(invite_token), sqlc.arg(return_to),
    coalesce(nullif(sqlc.arg(locale)::text, ''), 'en-US'), sqlc.arg(expires_at));

-- name: LockOAuthState :one
SELECT * FROM iam_oauth_states
WHERE state_sha256 = sqlc.arg(state_sha256)
  AND plane = sqlc.arg(plane)
  AND provider = sqlc.arg(provider)
  AND consumed_at IS NULL
  AND expires_at > sqlc.arg(now)::timestamptz
FOR UPDATE;

-- name: ConsumeOAuthState :exec
UPDATE iam_oauth_states
SET consumed_at = sqlc.arg(now)::timestamptz
WHERE id = sqlc.arg(id);

-- name: LockOAuthSubject :exec
SELECT pg_advisory_xact_lock(hashtextextended(sqlc.arg(identity)::text, 2602));

-- name: FindOAuthIdentity :one
SELECT * FROM iam_oauth_identities WHERE provider = $1 AND provider_subject = $2;

-- name: CreateOAuthIdentity :exec
INSERT INTO iam_oauth_identities (id, user_id, provider, provider_subject, provider_email, email_verified)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: ListOAuthIdentities :many
SELECT * FROM iam_oauth_identities WHERE user_id = $1 ORDER BY created_at DESC, id DESC;

-- name: RecordOAuthUse :execrows
UPDATE iam_oauth_identities
SET last_used_at = sqlc.arg(now)::timestamptz
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id);

-- name: DeleteOAuthIdentities :many
DELETE FROM iam_oauth_identities WHERE user_id = $1 AND provider = $2 RETURNING id;

-- name: UpsertStaffUser :one
INSERT INTO iam_staff_users (id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, created_at, updated_at)
VALUES (sqlc.arg(id), sqlc.arg(oidc_issuer), sqlc.arg(oidc_subject), sqlc.arg(email_normalized), sqlc.arg(display_name), sqlc.arg(staff_role), sqlc.arg(is_break_glass), sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz)
ON CONFLICT (oidc_issuer, oidc_subject) DO UPDATE SET
    email_normalized = excluded.email_normalized, display_name = excluded.display_name,
    staff_role = excluded.staff_role, updated_at = sqlc.arg(now)::timestamptz
RETURNING id, email_normalized, display_name, staff_role, status, is_break_glass, created_at, updated_at;

-- name: InsertStaffUser :one
INSERT INTO iam_staff_users (id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, status, created_at, updated_at)
VALUES (
    sqlc.arg(id),
    sqlc.arg(oidc_issuer),
    sqlc.arg(oidc_subject),
    sqlc.arg(email_normalized),
    sqlc.arg(display_name),
    sqlc.arg(staff_role),
    sqlc.arg(is_break_glass),
    sqlc.arg(status),
    sqlc.arg(created_at)::timestamptz,
    sqlc.arg(updated_at)::timestamptz
)
RETURNING id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, status, created_at, updated_at;

-- name: LockStaffGovernance :exec
SELECT pg_advisory_xact_lock(hashtextextended('memoh:staff_governance', 0));

-- name: LockStaffUserByID :one
SELECT id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, status, created_at, updated_at
FROM iam_staff_users
WHERE id = $1
FOR UPDATE;

-- name: CountActiveStaffByRole :one
SELECT count(*)
FROM iam_staff_users
WHERE staff_role = sqlc.arg(staff_role)
  AND status = 'ACTIVE';

-- name: CreateStaffSession :exec
INSERT INTO iam_staff_sessions (id, staff_user_id, token_sha256, is_break_glass, ip_masked, user_agent_summary, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ResolveStaffSession :one
SELECT s.id AS session_id, u.id AS staff_id, u.staff_role
FROM iam_staff_sessions s JOIN iam_staff_users u ON u.id = s.staff_user_id
WHERE s.token_sha256 = sqlc.arg(token_sha256)
  AND s.revoked_at IS NULL
  AND s.expires_at > sqlc.arg(now)::timestamptz
  AND u.status = 'ACTIVE';

-- name: GetLiveStaffUser :one
SELECT u.id, u.email_normalized, u.display_name, u.staff_role, u.status, s.is_break_glass, u.created_at, u.updated_at
FROM iam_staff_sessions s JOIN iam_staff_users u ON u.id = s.staff_user_id
WHERE s.id = sqlc.arg(session_id) AND u.id = sqlc.arg(staff_id)
    AND s.revoked_at IS NULL AND s.expires_at > sqlc.arg(now)::timestamptz AND u.status = 'ACTIVE';

-- name: GetStaffUserByID :one
SELECT id, email_normalized, display_name, staff_role, status, is_break_glass, created_at, updated_at
FROM iam_staff_users
WHERE id = $1;

-- name: ListStaffUsersByIDs :many
SELECT id, email_normalized, display_name, staff_role, status, is_break_glass, created_at, updated_at
FROM iam_staff_users
WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: RevokeStaffSession :exec
UPDATE iam_staff_sessions
SET revoked_at = sqlc.arg(now)::timestamptz
WHERE id = sqlc.arg(id) AND staff_user_id = sqlc.arg(staff_user_id) AND revoked_at IS NULL;

-- name: ListStaffUsers :many
SELECT id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, status, created_at, updated_at
FROM iam_staff_users
WHERE (COALESCE(cardinality(sqlc.arg(statuses)::text[]), 0) = 0 OR status = ANY(sqlc.arg(statuses)::text[]))
  AND (COALESCE(cardinality(sqlc.arg(roles)::text[]), 0) = 0 OR staff_role = ANY(sqlc.arg(roles)::text[]))
  AND (
    (sqlc.arg(query_like)::text = '' AND sqlc.narg(query_id)::uuid IS NULL)
    OR (sqlc.narg(query_id)::uuid IS NOT NULL AND id = sqlc.narg(query_id)::uuid)
    OR (
      sqlc.arg(query_like)::text <> ''
      AND (
        lower(email_normalized) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
        OR lower(display_name) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
      )
    )
  )
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: UpdateStaffUserStatus :one
UPDATE iam_staff_users
SET status = sqlc.arg(status),
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id)
RETURNING id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, status, created_at, updated_at;

-- name: UpdateStaffUserRole :one
UPDATE iam_staff_users
SET staff_role = sqlc.arg(staff_role),
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id)
RETURNING id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, status, created_at, updated_at;

-- name: RevokeAllStaffSessions :many
UPDATE iam_staff_sessions
SET revoked_at = sqlc.arg(at)::timestamptz
WHERE staff_user_id = sqlc.arg(staff_user_id) AND revoked_at IS NULL
RETURNING token_sha256;

-- name: CreateDeviceAuthorization :exec
INSERT INTO iam_device_authorizations (id, device_code_sha256, user_code_normalized, client_name, requested_scopes,
    scoped_team_id, status, poll_interval_seconds, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, 'PENDING', $7, $8);

-- name: GetPendingDeviceAuthorization :one
SELECT * FROM iam_device_authorizations
WHERE user_code_normalized = sqlc.arg(user_code_normalized)
  AND status = 'PENDING'
  AND expires_at > sqlc.arg(now)::timestamptz;

-- name: LockPendingDeviceAuthorization :one
SELECT * FROM iam_device_authorizations
WHERE user_code_normalized = sqlc.arg(user_code_normalized)
  AND status = 'PENDING'
  AND expires_at > sqlc.arg(now)::timestamptz
FOR UPDATE;

-- name: LockDeviceAuthorizationByHash :one
SELECT * FROM iam_device_authorizations WHERE device_code_sha256 = $1 FOR UPDATE;

-- name: ApproveDeviceAuthorization :exec
UPDATE iam_device_authorizations
SET status = 'APPROVED',
    approved_by_user_id = sqlc.narg(approved_by_user_id),
    scoped_team_id = sqlc.narg(scoped_team_id),
    approved_at = sqlc.arg(now)::timestamptz
WHERE id = sqlc.arg(id);

-- name: DenyDeviceAuthorization :exec
UPDATE iam_device_authorizations SET status = 'DENIED' WHERE id = $1;

-- name: RecordDevicePoll :exec
UPDATE iam_device_authorizations
SET last_polled_at = sqlc.arg(last_polled_at),
    poll_interval_seconds = poll_interval_seconds + sqlc.arg(interval_delta)::int
WHERE id = sqlc.arg(id);

-- name: ConsumeDeviceAuthorization :exec
UPDATE iam_device_authorizations SET status = 'CONSUMED', consumed_at = $2 WHERE id = $1;

-- name: PurgeExpiredOTPChallenges :execrows
DELETE FROM iam_otp_challenges
WHERE id IN (
    SELECT id FROM iam_otp_challenges
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: PurgeExpiredWebAuthnChallenges :execrows
DELETE FROM iam_webauthn_challenges
WHERE ctid IN (
    SELECT ctid FROM iam_webauthn_challenges
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: PurgeExpiredMFAChallenges :execrows
DELETE FROM iam_mfa_challenges
WHERE ctid IN (
    SELECT ctid FROM iam_mfa_challenges
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: PurgeExpiredOAuthStates :execrows
DELETE FROM iam_oauth_states
WHERE ctid IN (
    SELECT ctid FROM iam_oauth_states
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: PurgeExpiredDeviceAuthorizations :execrows
DELETE FROM iam_device_authorizations
WHERE ctid IN (
    SELECT ctid FROM iam_device_authorizations
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: PurgeExpiredEmailChanges :execrows
DELETE FROM iam_email_change_requests
WHERE ctid IN (
    SELECT ctid FROM iam_email_change_requests
    WHERE expires_at <= sqlc.arg(before)::timestamptz AND status <> 'COMPLETED'
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: PurgeExpiredCustomerSessions :execrows
DELETE FROM iam_sessions
WHERE id IN (
    SELECT s.id FROM iam_sessions AS s
    WHERE s.expires_at <= sqlc.arg(before)::timestamptz
      AND NOT EXISTS (SELECT 1 FROM iam_oauth_states AS o WHERE o.initiator_session_id = s.id)
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: PurgeExpiredStaffSessions :execrows
DELETE FROM iam_staff_sessions
WHERE ctid IN (
    SELECT ctid FROM iam_staff_sessions
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: ExpirePastDueInvitations :execrows
UPDATE iam_team_invitations
SET status = 'EXPIRED'
WHERE id IN (
    SELECT id FROM iam_team_invitations
    WHERE status = 'PENDING' AND expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);
