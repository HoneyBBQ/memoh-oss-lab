-- name: SetActorID :exec
SELECT set_config('app.actor_id', sqlc.arg(actor_id)::text, true);

-- name: LockTeamOwner :exec
SELECT pg_advisory_xact_lock(hashtextextended('memoh:team_owner:' || sqlc.arg(owner_id)::text, 0));

-- name: LockTeamLifecycle :exec
SELECT pg_advisory_xact_lock(hashtextextended('memoh:team_lifecycle:' || sqlc.arg(team_id)::text, 0));

-- name: LockInstanceBootstrap :exec
SELECT pg_advisory_xact_lock(hashtextextended('memoh:iam:instance_bootstrap', 0));

-- name: GetInstanceState :one
SELECT singleton, default_team_id, initialized_at
FROM public.iam_instance_state
WHERE singleton = TRUE;

-- name: InsertInstanceState :one
INSERT INTO public.iam_instance_state (singleton, default_team_id, initialized_at)
VALUES (TRUE, sqlc.arg(default_team_id)::uuid, sqlc.arg(initialized_at)::timestamptz)
RETURNING singleton, default_team_id, initialized_at;

-- name: GetIAMSettings :one
SELECT singleton, admission_mode, revision, updated_by_staff_id, updated_at
FROM public.iam_settings
WHERE singleton = TRUE;

-- name: UpsertIAMSettingsAdmissionMode :one
INSERT INTO public.iam_settings (singleton, admission_mode, updated_by_staff_id, updated_at)
VALUES (TRUE, sqlc.narg(admission_mode)::text, sqlc.narg(updated_by_staff_id)::uuid, sqlc.arg(updated_at)::timestamptz)
ON CONFLICT (singleton) DO UPDATE SET
    admission_mode = EXCLUDED.admission_mode,
    revision = public.iam_settings.revision + 1,
    updated_by_staff_id = EXCLUDED.updated_by_staff_id,
    updated_at = EXCLUDED.updated_at
RETURNING singleton, admission_mode, revision, updated_by_staff_id, updated_at;

-- name: SetAPIKeySHA256 :exec
SELECT set_config('app.api_key_sha256', encode(sqlc.arg(token_sha256)::bytea, 'hex'), true);

-- name: SetInviteTokenSHA256 :exec
SELECT set_config('app.invite_token_sha256', encode(sqlc.arg(token_sha256)::bytea, 'hex'), true);

-- name: InsertUser :one
INSERT INTO iam_users (id, email, email_normalized, display_name, status, locale, created_at)
VALUES (sqlc.arg(id), sqlc.arg(email), lower(btrim(sqlc.arg(email)::text)), sqlc.arg(display_name),
        coalesce(nullif(sqlc.arg(status)::text, ''), 'ACTIVE'),
        coalesce(nullif(sqlc.arg(locale)::text, ''), 'en-US'), sqlc.arg(created_at))
RETURNING *;

-- name: UpdateUserProfile :one
UPDATE iam_users
SET display_name = $2,
    locale = $3,
    updated_at = $4
WHERE id = $1 AND status = 'ACTIVE'
RETURNING id, email, email_normalized, display_name, status, locale, created_at, updated_at;

-- name: UpdateUserStatus :one
UPDATE iam_users
SET status = sqlc.arg(status),
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id)
RETURNING id, email, email_normalized, display_name, status, locale, created_at, updated_at;

-- name: GetUserByID :one
SELECT * FROM iam_users WHERE id = $1;

-- name: ListUsersByIDs :many
SELECT * FROM iam_users WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: SearchTeamsAdmin :many
SELECT * FROM iam_teams
WHERE (
    (COALESCE(cardinality(sqlc.arg(statuses)::text[]), 0) = 0 AND status <> 'DELETED')
    OR status = ANY(sqlc.arg(statuses)::text[])
  )
  AND (
    (sqlc.arg(query_like)::text = '' AND sqlc.narg(query_id)::uuid IS NULL)
    OR (sqlc.narg(query_id)::uuid IS NOT NULL AND id = sqlc.narg(query_id)::uuid)
    OR (
      sqlc.arg(query_like)::text <> ''
      AND (
        lower(slug) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
        OR lower(display_name) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
      )
    )
  )
  AND (sqlc.narg(created_from)::timestamptz IS NULL OR created_at >= sqlc.narg(created_from)::timestamptz)
  AND (sqlc.narg(created_to)::timestamptz IS NULL OR created_at < sqlc.narg(created_to)::timestamptz)
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (updated_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY updated_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: GetUserByNormalizedEmail :one
SELECT * FROM iam_users WHERE email_normalized = $1;

-- name: AdminListUsers :many
SELECT * FROM iam_users
WHERE (COALESCE(cardinality(sqlc.arg(statuses)::text[]), 0) = 0 OR status = ANY(sqlc.arg(statuses)::text[]))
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
  AND (sqlc.narg(created_from)::timestamptz IS NULL OR created_at >= sqlc.narg(created_from)::timestamptz)
  AND (sqlc.narg(created_to)::timestamptz IS NULL OR created_at < sqlc.narg(created_to)::timestamptz)
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: InsertTeam :one
INSERT INTO iam_teams (id, slug, display_name, created_by, created_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: GetTeamByID :one
SELECT * FROM iam_teams
WHERE id = $1;

-- name: GetTeamForUpdate :one
SELECT * FROM iam_teams
WHERE id = $1
FOR UPDATE;

-- name: UpdateTeamStatus :one
UPDATE iam_teams
SET status = sqlc.arg(status), delete_after = sqlc.narg(delete_after), updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id)
RETURNING *;

-- name: UpdateTeamProfile :one
UPDATE iam_teams
SET display_name = sqlc.arg(display_name),
    slug = sqlc.arg(slug),
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id)
RETURNING *;

-- name: InsertTeamMember :one
WITH inserted AS (
    INSERT INTO iam_team_members (team_id, user_id, role, joined_at)
    VALUES ($1, $2, $3, $4)
    RETURNING team_id, user_id, role, joined_at
)
SELECT m.team_id, m.user_id, m.role, m.joined_at,
       u.email, u.display_name, u.status AS user_status
FROM inserted AS m
JOIN iam_users AS u ON u.id = m.user_id;

-- name: UpsertTeamMember :one
INSERT INTO iam_team_members (team_id, user_id, role, joined_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (team_id, user_id) DO UPDATE SET role = EXCLUDED.role
RETURNING *;

-- name: GetTeamMember :one
SELECT m.team_id, m.user_id, m.role, m.joined_at,
       u.email, u.display_name, u.status AS user_status
FROM iam_team_members AS m
JOIN iam_users AS u ON u.id = m.user_id
WHERE m.team_id = $1 AND m.user_id = $2;

-- name: ListTeamMembers :many
SELECT m.team_id, m.user_id, m.role, m.joined_at,
       u.email, u.display_name, u.status AS user_status
FROM iam_team_members AS m
JOIN iam_users AS u ON u.id = m.user_id
WHERE m.team_id = $1
ORDER BY m.joined_at ASC, m.user_id ASC;

-- name: ListTeamMembersPaginated :many
SELECT m.team_id, m.user_id, m.role, m.joined_at,
       u.email, u.display_name, u.status AS user_status
FROM iam_team_members AS m
JOIN iam_users AS u ON u.id = m.user_id
WHERE m.team_id = sqlc.arg(team_id)
  AND (COALESCE(cardinality(sqlc.arg(roles)::text[]), 0) = 0 OR m.role = ANY(sqlc.arg(roles)::text[]))
  AND (
    sqlc.arg(query_like)::text = ''
    OR lower(u.email_normalized) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
    OR lower(u.display_name) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
  )
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (m.joined_at, m.user_id) > (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_user_id)::uuid)
  )
ORDER BY m.joined_at ASC, m.user_id ASC
LIMIT sqlc.arg(page_limit);

-- name: ListUserMemberships :many
SELECT sqlc.embed(m), sqlc.embed(t),
       u.email AS user_email, u.display_name AS user_display_name, u.status AS user_status
FROM iam_team_members AS m
JOIN iam_teams AS t ON t.id = m.team_id
JOIN iam_users AS u ON u.id = m.user_id
WHERE m.user_id = sqlc.arg(user_id)
  AND m.user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid)
  AND (COALESCE(cardinality(sqlc.arg(statuses)::text[]), 0) = 0 OR t.status = ANY(sqlc.arg(statuses)::text[]))
ORDER BY m.joined_at ASC, m.team_id ASC;

-- name: ListUserMembershipsAdminPaginated :many
SELECT sqlc.embed(m), sqlc.embed(t),
       u.email AS user_email, u.display_name AS user_display_name, u.status AS user_status
FROM iam_team_members AS m
JOIN iam_teams AS t ON t.id = m.team_id
JOIN iam_users AS u ON u.id = m.user_id
WHERE m.user_id = sqlc.arg(user_id)
  AND (COALESCE(cardinality(sqlc.arg(statuses)::text[]), 0) = 0 OR t.status = ANY(sqlc.arg(statuses)::text[]))
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (m.joined_at, m.team_id) > (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_team_id)::uuid)
  )
ORDER BY m.joined_at ASC, m.team_id ASC
LIMIT sqlc.arg(page_limit);

-- name: ListOwnedActiveTeamIDsInTx :many
SELECT m.team_id
FROM iam_team_members AS m
JOIN iam_teams AS t ON t.id = m.team_id
WHERE m.user_id = sqlc.arg(user_id)
  AND m.user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid)
  AND m.role = ANY(sqlc.arg(owner_roles)::text[])
  AND t.status <> 'DELETED'
ORDER BY m.joined_at ASC, m.team_id ASC;

-- name: CountTeamMembersByRole :one
SELECT count(*) FROM iam_team_members
WHERE team_id = $1 AND role = $2;

-- name: UpdateTeamMemberRole :one
WITH updated AS (
    UPDATE iam_team_members SET role = sqlc.arg(role)
    WHERE team_id = sqlc.arg(team_id) AND user_id = sqlc.arg(user_id)
    RETURNING team_id, user_id, role, joined_at
)
SELECT m.team_id, m.user_id, m.role, m.joined_at,
       u.email, u.display_name, u.status AS user_status
FROM updated AS m
JOIN iam_users AS u ON u.id = m.user_id;

-- name: DeleteTeamMember :one
DELETE FROM iam_team_members
WHERE team_id = $1 AND user_id = $2
RETURNING *;

-- name: ListExpiredPendingDeletionTeams :many
SELECT id, delete_after
FROM iam_teams
WHERE status = 'PENDING_DELETION'
  AND delete_after IS NOT NULL
  AND delete_after <= sqlc.arg(now_at)::timestamptz
  AND (
    sqlc.narg(cursor_delete_after)::timestamptz IS NULL
    OR (delete_after, id) > (sqlc.narg(cursor_delete_after)::timestamptz, sqlc.narg(cursor_team_id)::uuid)
  )
ORDER BY delete_after ASC, id ASC
LIMIT sqlc.arg(page_limit);
