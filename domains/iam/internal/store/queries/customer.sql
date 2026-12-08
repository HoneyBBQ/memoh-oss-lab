-- name: CreateOTPChallenge :exec
INSERT INTO iam_otp_challenges (id, email_normalized, purpose, code_hmac, max_attempts,
                                expires_at, requester_ip_masked, locale, created_at)
VALUES (sqlc.arg(id), sqlc.arg(email_normalized), coalesce(nullif(sqlc.arg(purpose)::text, ''), 'LOGIN'),
        sqlc.arg(code_hmac), coalesce(nullif(sqlc.arg(max_attempts)::int, 0), 5),
        sqlc.arg(expires_at), sqlc.arg(requester_ip_masked),
        coalesce(nullif(sqlc.arg(locale)::text, ''), 'en-US'), sqlc.arg(created_at));

-- name: GetOTPChallengeForUpdate :one
SELECT * FROM iam_otp_challenges WHERE id = $1 FOR UPDATE;

-- name: AttemptOrConsumeOTPChallenge :execrows
UPDATE iam_otp_challenges
SET attempts = attempts + CASE WHEN sqlc.arg(consume)::bool THEN 0 ELSE 1 END,
    consumed_at = CASE WHEN sqlc.arg(consume)::bool THEN sqlc.arg(at)::timestamptz ELSE consumed_at END
WHERE id = sqlc.arg(id) AND consumed_at IS NULL AND attempts < max_attempts
  AND expires_at > sqlc.arg(at)::timestamptz;

-- name: GetWaitlistEntryByEmail :one
SELECT * FROM iam_waitlist_entries WHERE email_normalized = $1;

-- name: GetWaitlistEntryByEmailForUpdate :one
SELECT * FROM iam_waitlist_entries WHERE email_normalized = $1 FOR UPDATE;

-- name: UpsertWaitlistEntry :execrows
INSERT INTO iam_waitlist_entries (id, email_normalized, display_name, use_case_note, locale, status, created_at, updated_at)
VALUES (sqlc.arg(id), sqlc.arg(email_normalized), sqlc.arg(display_name), sqlc.arg(use_case_note),
        coalesce(nullif(sqlc.arg(locale)::text, ''), 'en-US'),
        'WAITING', sqlc.arg(at)::timestamptz, sqlc.arg(at)::timestamptz)
ON CONFLICT (email_normalized) DO UPDATE
SET display_name = EXCLUDED.display_name, use_case_note = EXCLUDED.use_case_note,
    locale = EXCLUDED.locale,
    status = 'WAITING', cooldown_until = NULL, permanent_block = FALSE, decided_by_staff_id = NULL,
    decision_reason = '', updated_at = EXCLUDED.updated_at
WHERE iam_waitlist_entries.status = 'WAITING'
   OR (iam_waitlist_entries.status = 'REJECTED'
       AND NOT iam_waitlist_entries.permanent_block
       AND (iam_waitlist_entries.cooldown_until IS NULL OR iam_waitlist_entries.cooldown_until <= EXCLUDED.updated_at));

-- name: DecideWaitlistEntry :one
UPDATE iam_waitlist_entries
SET status = sqlc.arg(status), cooldown_until = sqlc.narg(cooldown_until),
    permanent_block = sqlc.arg(permanent_block),
    decided_by_staff_id = sqlc.arg(staff_id)::uuid, decision_reason = sqlc.arg(reason), updated_at = sqlc.arg(at)
WHERE id = sqlc.arg(id) AND status <> 'CONVERTED'
  AND (status <> sqlc.arg(status) OR sqlc.arg(status) = 'REJECTED')
  AND sqlc.arg(status) IN ('APPROVED', 'REJECTED')
  AND btrim(sqlc.arg(reason)::text) <> ''
RETURNING *;

-- name: ListWaitlistEntries :many
SELECT * FROM iam_waitlist_entries
WHERE (COALESCE(cardinality(sqlc.arg(statuses)::text[]), 0) = 0 OR status = ANY(sqlc.arg(statuses)::text[]))
  AND (
    sqlc.arg(query_like)::text = ''
    OR lower(email_normalized) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
    OR lower(display_name) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
  )
  AND (sqlc.narg(created_from)::timestamptz IS NULL OR created_at >= sqlc.narg(created_from)::timestamptz)
  AND (sqlc.narg(created_to)::timestamptz IS NULL OR created_at < sqlc.narg(created_to)::timestamptz)
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: ConvertWaitlistEntry :execrows
UPDATE iam_waitlist_entries SET status = 'CONVERTED', cooldown_until = NULL, permanent_block = FALSE, updated_at = sqlc.arg(at)
WHERE email_normalized = sqlc.arg(email_normalized) AND status <> 'CONVERTED';

-- name: CreateSession :one
INSERT INTO iam_sessions (id, user_id, token_sha256, user_agent_summary, ip_masked, created_at, last_seen_at, expires_at,
                          aal, step_up_verified_at)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(token_sha256), sqlc.arg(user_agent_summary), sqlc.arg(ip_masked),
        sqlc.arg(created_at), sqlc.arg(created_at), sqlc.arg(expires_at),
        coalesce(nullif(sqlc.arg(aal)::text, ''), 'AAL1'), sqlc.narg(step_up_verified_at))
RETURNING id, user_id, user_agent_summary, ip_masked, created_at, last_seen_at, expires_at, revoked_at, aal, step_up_verified_at;

-- name: ResolveSession :one
SELECT s.id, s.user_id, s.last_seen_at, s.expires_at, s.revoked_at,
       u.status AS user_status
FROM iam_sessions AS s
JOIN iam_users AS u ON u.id = s.user_id
WHERE s.token_sha256 = $1;

-- name: ResolveSessionWithTeam :one
SELECT s.id, s.user_id, s.last_seen_at, s.expires_at, s.revoked_at,
       u.status AS user_status,
       coalesce(t.status, '')::text AS team_status,
       coalesce(m.role, '')::text AS team_role
FROM iam_sessions AS s
JOIN iam_users AS u ON u.id = s.user_id
LEFT JOIN iam_teams AS t ON t.id = sqlc.arg(team_id)
LEFT JOIN iam_team_members AS m ON m.team_id = sqlc.arg(team_id) AND m.user_id = s.user_id
WHERE s.token_sha256 = sqlc.arg(token_sha256);

-- name: ListSessions :many
SELECT id, user_id, user_agent_summary, ip_masked, created_at, last_seen_at, expires_at, revoked_at, aal, step_up_verified_at
FROM iam_sessions
WHERE user_id = sqlc.arg(user_id) AND revoked_at IS NULL AND expires_at > sqlc.arg(at)::timestamptz
ORDER BY created_at DESC, id DESC;

-- name: GetSessionByID :one
SELECT id, user_id, user_agent_summary, ip_masked, created_at, last_seen_at, expires_at, revoked_at, aal, step_up_verified_at
FROM iam_sessions
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id);

-- name: RevokeSession :one
UPDATE iam_sessions SET revoked_at = sqlc.arg(at)::timestamptz
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND revoked_at IS NULL
RETURNING token_sha256;

-- name: RevokeOtherSessions :many
UPDATE iam_sessions SET revoked_at = sqlc.arg(at)::timestamptz
WHERE user_id = sqlc.arg(user_id) AND id <> sqlc.arg(keep_id)::uuid AND revoked_at IS NULL
RETURNING token_sha256;

-- name: TouchSession :execrows
UPDATE iam_sessions SET last_seen_at = sqlc.arg(at)::timestamptz
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND revoked_at IS NULL
  AND expires_at > sqlc.arg(at)::timestamptz AND last_seen_at < sqlc.arg(at)::timestamptz
  AND last_seen_at <= sqlc.arg(cutoff)::timestamptz;

-- name: InsertAuthSecurityEvent :exec
INSERT INTO iam_auth_security_events (id, occurred_at, actor_type, actor_id, impersonator_staff_id, context_team_id,
                                      action, target_type, target_id, outcome, ip_masked, user_agent_summary, reason,
                                      request_id, trace_id, metadata)
VALUES (sqlc.arg(id), sqlc.arg(occurred_at), sqlc.arg(actor_type), sqlc.narg(actor_id), sqlc.narg(impersonator_staff_id),
        sqlc.narg(context_team_id), sqlc.arg(action), sqlc.arg(target_type), sqlc.arg(target_id), sqlc.arg(outcome),
        sqlc.arg(ip_masked), sqlc.arg(user_agent_summary), sqlc.arg(reason),
        sqlc.arg(request_id), sqlc.arg(trace_id), coalesce(sqlc.narg(metadata)::jsonb, '{}'::jsonb));

-- name: ListAuthSecurityEvents :many
SELECT id, occurred_at, actor_type, actor_id, impersonator_staff_id, context_team_id,
       action, target_type, target_id, outcome, ip_masked, user_agent_summary, reason,
       request_id, trace_id, metadata
FROM iam_auth_security_events
WHERE (sqlc.arg(actor_type)::text = '' OR actor_type = sqlc.arg(actor_type)::text)
  AND (sqlc.narg(actor_id)::uuid IS NULL OR actor_id = sqlc.narg(actor_id)::uuid)
  AND (sqlc.narg(context_team_id)::uuid IS NULL OR context_team_id = sqlc.narg(context_team_id)::uuid)
  AND (COALESCE(cardinality(sqlc.arg(actions)::text[]), 0) = 0 OR action = ANY(sqlc.arg(actions)::text[]))
  AND (COALESCE(cardinality(sqlc.arg(outcomes)::text[]), 0) = 0 OR outcome = ANY(sqlc.arg(outcomes)::text[]))
  AND (sqlc.arg(target_type)::text = '' OR lower(target_type) = lower(sqlc.arg(target_type)::text))
  AND (COALESCE(cardinality(sqlc.arg(target_ids)::text[]), 0) = 0 OR target_id = ANY(sqlc.arg(target_ids)::text[]))
  AND (sqlc.arg(request_id)::text = '' OR request_id = sqlc.arg(request_id)::text)
  AND (sqlc.arg(trace_id)::text = '' OR trace_id = sqlc.arg(trace_id)::text)
  AND (sqlc.narg(occurred_from)::timestamptz IS NULL OR occurred_at >= sqlc.narg(occurred_from)::timestamptz)
  AND (sqlc.narg(occurred_to)::timestamptz IS NULL OR occurred_at < sqlc.narg(occurred_to)::timestamptz)
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (occurred_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY occurred_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: LockAdmissionEmail :exec
SELECT pg_advisory_xact_lock(hashtextextended('iam.admission:' || sqlc.arg(email)::text, 0));
