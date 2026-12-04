-- Example sqlc queries for the template domain.
-- Register this directory in sqlc.yaml after adding a centralized DDL migration
-- in db/migrations/ for template_items (with FORCE ROW LEVEL SECURITY on team_id),
-- then run `sqlc generate` to produce internal/store/sqlcgen/.

-- name: InsertItem :one
INSERT INTO template_items (id, team_id, name, created_by, created_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING id, team_id, name, created_by, created_at;

-- name: CountItems :one
SELECT count(*)::bigint
FROM template_items
WHERE team_id = $1;

-- name: CountAllItems :one
SELECT count(*)::bigint
FROM template_items;

-- name: ListItems :many
SELECT id, team_id, name, created_by, created_at
FROM template_items
WHERE team_id = sqlc.arg(team_id)
  AND (
    sqlc.arg(query_like)::text = ''
    OR lower(name) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
  )
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: ListAdminItems :many
SELECT id, team_id, name, created_by, created_at
FROM template_items
WHERE (sqlc.narg(team_id)::uuid IS NULL OR team_id = sqlc.narg(team_id)::uuid)
  AND (
    sqlc.arg(query_like)::text = ''
    OR lower(name) LIKE '%' || lower(sqlc.arg(query_like)::text) || '%' ESCAPE '\'
  )
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);
