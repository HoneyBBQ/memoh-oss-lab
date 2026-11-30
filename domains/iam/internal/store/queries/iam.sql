-- name: InsertUser :one
INSERT INTO iam_users (
    id,
    email,
    display_name,
    created_at
) VALUES (
    $1, $2, $3, $4
)
RETURNING id, email, display_name, created_at;

-- name: UpsertUserByEmail :one
INSERT INTO iam_users (
    id,
    email,
    display_name,
    created_at
) VALUES (
    $1, $2, $3, $4
)
ON CONFLICT (email) DO UPDATE
    SET display_name = EXCLUDED.display_name
RETURNING id, email, display_name, created_at;

-- name: GetUserByID :one
SELECT id, email, display_name, created_at
FROM iam_users
WHERE id = $1;

-- name: GetUserByEmail :one
SELECT id, email, display_name, created_at
FROM iam_users
WHERE email = $1;

-- name: ListUsers :many
SELECT id, email, display_name, created_at
FROM iam_users
ORDER BY created_at DESC, id DESC
LIMIT $1;

-- name: InsertTeam :one
INSERT INTO iam_teams (
    id,
    slug,
    display_name,
    created_by,
    created_at
) VALUES (
    $1, $2, $3, $4, $5
)
RETURNING id, slug, display_name, created_by, created_at;

-- name: UpsertTeam :one
INSERT INTO iam_teams (
    id,
    slug,
    display_name,
    created_by,
    created_at
) VALUES (
    $1, $2, $3, $4, $5
)
ON CONFLICT (id) DO UPDATE
    SET display_name = EXCLUDED.display_name
RETURNING id, slug, display_name, created_by, created_at;

-- name: GetTeamByID :one
SELECT id, slug, display_name, created_by, created_at
FROM iam_teams
WHERE id = $1;

-- name: InsertTeamMember :one
INSERT INTO iam_team_members (
    team_id,
    user_id,
    role,
    joined_at
) VALUES (
    $1, $2, $3, $4
)
RETURNING team_id, user_id, role, joined_at;

-- name: UpsertTeamMember :one
INSERT INTO iam_team_members (
    team_id,
    user_id,
    role,
    joined_at
) VALUES (
    $1, $2, $3, $4
)
ON CONFLICT (team_id, user_id) DO UPDATE
    SET role = EXCLUDED.role
RETURNING team_id, user_id, role, joined_at;

-- name: ListTeamMembers :many
SELECT team_id, user_id, role, joined_at
FROM iam_team_members
WHERE team_id = $1
ORDER BY joined_at ASC, user_id ASC;
