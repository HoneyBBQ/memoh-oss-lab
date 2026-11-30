-- name: InsertTeamEvent :one
INSERT INTO audit_team_events (
    id,
    team_id,
    actor_type,
    actor_id,
    action,
    target_type,
    target_id,
    metadata,
    occurred_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9
)
RETURNING id, team_id, actor_type, actor_id, action, target_type, target_id, metadata, occurred_at;

-- name: ListTeamEvents :many
SELECT id, team_id, actor_type, actor_id, action, target_type, target_id, metadata, occurred_at
FROM audit_team_events
WHERE team_id = @team_id
  AND (@action::text = '' OR action = @action)
ORDER BY occurred_at DESC, id DESC
LIMIT @page_limit;

-- name: ListAdminTeamEvents :many
SELECT id, team_id, actor_type, actor_id, action, target_type, target_id, metadata, occurred_at
FROM audit_team_events
WHERE (@team_id::uuid = '00000000-0000-0000-0000-000000000000'::uuid OR team_id = @team_id)
  AND (@action::text = '' OR action = @action)
ORDER BY occurred_at DESC, id DESC
LIMIT @page_limit;
