-- name: LockCustomer :one
SELECT * FROM iam_users WHERE id = $1 FOR UPDATE;

-- name: LockCustomerSession :one
SELECT id, user_id, user_agent_summary, ip_masked, created_at, last_seen_at, expires_at, revoked_at, aal, step_up_verified_at
FROM iam_sessions WHERE id = $1 FOR UPDATE;

-- name: VerifySessionStepUp :exec
UPDATE iam_sessions SET aal = $2, step_up_verified_at = $3 WHERE id = $1;

-- name: ClearOtherSessionsStepUp :exec
UPDATE iam_sessions
SET step_up_verified_at = NULL
WHERE user_id = sqlc.arg(user_id)::uuid
  AND id <> sqlc.arg(keep_id)::uuid
  AND revoked_at IS NULL
  AND step_up_verified_at IS NOT NULL;

-- name: ListPasskeys :many
SELECT * FROM iam_passkey_credentials WHERE user_id = $1 ORDER BY created_at DESC, id DESC;

-- name: InsertPasskey :one
INSERT INTO iam_passkey_credentials (id, user_id, credential_id, public_key, attestation_type,
    aaguid, sign_count, transports, backup_eligible, backup_state, nickname, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
RETURNING *;

-- name: FindPasskeyOwner :one
SELECT user_id FROM iam_passkey_credentials WHERE credential_id = $1;

-- name: UsePasskey :exec
UPDATE iam_passkey_credentials SET sign_count = $2, backup_state = $3, last_used_at = $4 WHERE id = $1;

-- name: RenamePasskey :one
UPDATE iam_passkey_credentials SET nickname = $3 WHERE user_id = $1 AND id = $2 RETURNING *;

-- name: DeletePasskey :execrows
DELETE FROM iam_passkey_credentials WHERE user_id = $1 AND id = $2;

-- name: HasOAuthIdentity :one
SELECT EXISTS (SELECT 1 FROM iam_oauth_identities WHERE user_id = $1);

-- name: CreateWebAuthnChallenge :exec
INSERT INTO iam_webauthn_challenges (id, purpose, user_id, mfa_challenge_id, session_data_json, expires_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: LockWebAuthnChallenge :one
SELECT * FROM iam_webauthn_challenges WHERE id = $1 AND purpose = $2 FOR UPDATE;

-- name: ConsumeWebAuthnChallenge :exec
UPDATE iam_webauthn_challenges SET consumed_at = $2 WHERE id = $1;

-- name: GetMFAStatus :one
SELECT EXISTS (SELECT 1 FROM iam_totp_factors AS t WHERE t.user_id = sqlc.arg(user_id) AND t.verified_at IS NOT NULL) AS totp_enabled,
    (SELECT count(*)::int FROM iam_passkey_credentials AS p WHERE p.user_id = sqlc.arg(user_id)) AS passkey_count,
    (SELECT count(*)::int FROM iam_recovery_codes AS r WHERE r.user_id = sqlc.arg(user_id) AND r.used_at IS NULL) AS recovery_codes_remaining,
    EXISTS (SELECT 1 FROM public.iam_user_passwords AS pw WHERE pw.user_id = sqlc.arg(user_id)) AS has_password;

-- name: GetTOTPFactor :one
SELECT * FROM iam_totp_factors WHERE user_id = $1;

-- name: UpsertPendingTOTP :execrows
INSERT INTO iam_totp_factors (user_id, secret_ciphertext, issuer, account_name, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $5)
ON CONFLICT (user_id) DO UPDATE SET secret_ciphertext = EXCLUDED.secret_ciphertext,
    issuer = EXCLUDED.issuer, account_name = EXCLUDED.account_name, updated_at = EXCLUDED.updated_at, last_used_step = 0
WHERE iam_totp_factors.verified_at IS NULL;

-- name: RecordTOTPStep :exec
UPDATE iam_totp_factors SET verified_at = coalesce(verified_at, sqlc.arg(at)::timestamptz),
    updated_at = sqlc.arg(at)::timestamptz, last_used_step = sqlc.arg(step) WHERE user_id = sqlc.arg(user_id);

-- name: DeleteTOTP :execrows
DELETE FROM iam_totp_factors WHERE user_id = $1;

-- name: ListUnusedRecoveryCodes :many
SELECT id, code_hmac FROM iam_recovery_codes WHERE user_id = $1 AND used_at IS NULL;

-- name: DeleteRecoveryCodes :exec
DELETE FROM iam_recovery_codes WHERE user_id = $1 AND (NOT sqlc.arg(unused_only)::bool OR used_at IS NULL);

-- name: InsertRecoveryCode :exec
INSERT INTO iam_recovery_codes (id, user_id, code_hmac, created_at) VALUES ($1, $2, $3, $4);

-- name: UseRecoveryCode :exec
UPDATE iam_recovery_codes SET used_at = $2 WHERE id = $1 AND used_at IS NULL;

-- name: CreateMFAChallenge :exec
INSERT INTO iam_mfa_challenges (id, user_id, ticket_sha256, primary_method, ip_masked, user_agent_summary, expires_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: LockMFAChallenge :one
SELECT * FROM iam_mfa_challenges WHERE ticket_sha256 = $1 FOR UPDATE;

-- name: AttemptOrConsumeMFAChallenge :exec
UPDATE iam_mfa_challenges SET attempts = attempts + CASE WHEN sqlc.arg(consume)::bool THEN 0 ELSE 1 END,
    consumed_at = CASE WHEN sqlc.arg(consume)::bool THEN sqlc.arg(at)::timestamptz ELSE consumed_at END
WHERE id = sqlc.arg(id);

-- name: LockStepUpOTP :one
SELECT * FROM iam_otp_challenges WHERE id = $1 AND purpose = 'STEP_UP' FOR UPDATE;

-- name: GetUserPasswordHash :one
SELECT user_id, password_hash, updated_at
FROM public.iam_user_passwords
WHERE user_id = sqlc.arg(user_id)::uuid;

-- name: HasUserPassword :one
SELECT EXISTS (
    SELECT 1
    FROM public.iam_user_passwords
    WHERE user_id = sqlc.arg(user_id)::uuid
);

-- name: UpsertUserPassword :exec
INSERT INTO public.iam_user_passwords (user_id, password_hash, updated_at)
VALUES (sqlc.arg(user_id)::uuid, sqlc.arg(password_hash)::text, sqlc.arg(updated_at)::timestamptz)
ON CONFLICT (user_id) DO UPDATE
SET password_hash = EXCLUDED.password_hash,
    updated_at = EXCLUDED.updated_at;

-- name: DeleteUserPassword :exec
DELETE FROM public.iam_user_passwords
WHERE user_id = sqlc.arg(user_id)::uuid;
