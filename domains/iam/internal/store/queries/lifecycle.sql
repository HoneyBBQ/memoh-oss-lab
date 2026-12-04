-- name: InsertEmailChange :exec
INSERT INTO iam_email_change_requests (id, user_id, old_email_normalized, new_email_normalized,
    requires_old_email_confirm, old_email_code_hmac, new_email_code_hmac, cancel_token_sha256, status, expires_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'PENDING', $9, $10);

-- name: CancelPendingEmailChanges :exec
UPDATE iam_email_change_requests SET status = 'CANCELED' WHERE user_id = $1 AND status = 'PENDING';

-- name: AbortPendingEmailChanges :many
UPDATE iam_email_change_requests
SET status = 'CANCELED'
WHERE user_id = $1 AND status = 'PENDING'
RETURNING id;

-- name: GetPendingEmailChangeByUser :one
SELECT id, user_id, old_email_normalized, new_email_normalized, requires_old_email_confirm,
       old_email_confirmed_at, new_email_confirmed_at, status, expires_at, created_at
FROM iam_email_change_requests
WHERE user_id = $1 AND status = 'PENDING' AND expires_at > $2
ORDER BY created_at DESC, id DESC
LIMIT 1;

-- name: LockEmailChange :one
SELECT * FROM iam_email_change_requests WHERE id = $1 AND user_id = $2 FOR UPDATE;

-- name: FindEmailChangeByCancelDigest :one
SELECT id, user_id FROM iam_email_change_requests WHERE cancel_token_sha256 = $1 AND status = 'PENDING';

-- name: IncrementEmailChangeAttempts :exec
UPDATE iam_email_change_requests SET attempts = attempts + 1 WHERE id = $1;

-- name: CompleteEmailChange :exec
UPDATE iam_email_change_requests SET status = 'COMPLETED', completed_at = sqlc.arg(completed_at),
    new_email_confirmed_at = sqlc.arg(completed_at),
    old_email_confirmed_at = CASE WHEN requires_old_email_confirm THEN sqlc.arg(completed_at)::timestamptz ELSE NULL END
WHERE id = $1;

-- name: CancelEmailChange :exec
UPDATE iam_email_change_requests SET status = 'CANCELED' WHERE id = $1;

-- name: UpdateCustomerEmail :exec
UPDATE iam_users SET email = $1, email_normalized = $2, updated_at = $3 WHERE id = $4;

-- name: LockSessionDigest :one
SELECT token_sha256 FROM iam_sessions WHERE id = $1 FOR UPDATE;

-- name: RotateSessionDigest :exec
UPDATE iam_sessions SET token_sha256 = $2 WHERE id = $1;

-- name: RevokeAllCustomerSessions :many
UPDATE iam_sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL RETURNING token_sha256;

-- name: ExpireEmailOTPChallenges :exec
UPDATE iam_otp_challenges SET expires_at = sqlc.arg(expired_at)
WHERE email_normalized = $1 AND consumed_at IS NULL AND expires_at > sqlc.arg(expired_at);

-- name: RevokeTeamKeysForDeletion :many
UPDATE iam_team_api_keys SET revoked_at = $2 WHERE team_id = $1 AND revoked_at IS NULL RETURNING token_sha256;

-- name: ListActiveTeamAPIKeyDigests :many
SELECT token_sha256 FROM iam_team_api_keys
WHERE team_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > sqlc.arg(now_at)::timestamptz);

-- name: RevokeTeamInvitationsForDeletion :exec
UPDATE iam_team_invitations SET status = 'REVOKED' WHERE team_id = $1 AND status = 'PENDING';

-- name: EraseCustomerOAuthStates :exec
DELETE FROM iam_oauth_states WHERE initiator_user_id = $1 OR initiator_session_id IN (
    SELECT id FROM iam_sessions WHERE user_id = $1
);

-- name: EraseCustomerWebAuthnChallenges :exec
DELETE FROM iam_webauthn_challenges WHERE user_id = $1;

-- name: EraseCustomerMFAChallenges :exec
DELETE FROM iam_mfa_challenges WHERE user_id = $1;

-- name: EraseCustomerDeviceAuthorizations :exec
DELETE FROM iam_device_authorizations WHERE approved_by_user_id = $1;

-- name: EraseCustomerPasskeys :exec
DELETE FROM iam_passkey_credentials WHERE user_id = $1;

-- name: EraseCustomerTOTP :exec
DELETE FROM iam_totp_factors WHERE user_id = $1;

-- name: EraseCustomerRecoveryCodes :exec
DELETE FROM iam_recovery_codes WHERE user_id = $1;

-- name: EraseCustomerOAuthIdentities :exec
DELETE FROM iam_oauth_identities WHERE user_id = $1;

-- name: EraseCustomerPATs :many
DELETE FROM iam_personal_access_tokens WHERE user_id = $1 RETURNING token_sha256;

-- name: EraseCustomerSessions :many
DELETE FROM iam_sessions WHERE user_id = $1 RETURNING token_sha256;

-- name: EraseCustomerEmailChanges :exec
DELETE FROM iam_email_change_requests WHERE user_id = $1 OR old_email_normalized = $2 OR new_email_normalized = $2;

-- name: EraseEmailOTPChallenges :exec
DELETE FROM iam_otp_challenges WHERE email_normalized = $1;

-- name: EraseEmailWaitlistEntry :exec
DELETE FROM iam_waitlist_entries WHERE email_normalized = $1;

-- name: SetErasureEmail :exec
SELECT set_config('app.iam_erasure_email', $1::text, true);

-- name: EraseEmailInvitations :exec
DELETE FROM iam_team_invitations WHERE email_normalized = $1;

-- name: TombstoneCustomer :exec
UPDATE iam_users SET email = $1, email_normalized = $2,
    display_name = 'Deleted User', status = 'DELETED_TOMBSTONE', updated_at = $3 WHERE id = $4;
