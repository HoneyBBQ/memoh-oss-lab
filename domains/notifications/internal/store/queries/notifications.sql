-- name: SetActorID :exec
SELECT set_config('app.actor_id', $1, true);

-- name: ClaimDeliveryDedup :one
INSERT INTO notif_delivery_dedup (dedup_key, delivery_id, status, created_at, updated_at)
VALUES ($1, $2, 'SENDING', $3, $3)
ON CONFLICT (dedup_key) DO UPDATE
SET delivery_id = EXCLUDED.delivery_id,
    status = 'SENDING',
    updated_at = EXCLUDED.updated_at
WHERE notif_delivery_dedup.status = 'SENDING'
  AND notif_delivery_dedup.updated_at <= $4
RETURNING dedup_key, delivery_id, status, created_at, updated_at;

-- name: MarkDeliveryDedupSent :exec
UPDATE notif_delivery_dedup
SET status = 'SENT',
    updated_at = $2
WHERE dedup_key = $1
  AND delivery_id = $3;

-- name: ReleaseDeliveryDedup :exec
DELETE FROM notif_delivery_dedup
WHERE dedup_key = $1
  AND delivery_id = $2
  AND status = 'SENDING';

-- name: PurgeExpiredCooldowns :execrows
DELETE FROM notif_cooldowns
WHERE ctid IN (
    SELECT ctid FROM notif_cooldowns
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: PurgeAgedDeliveryDedup :execrows
DELETE FROM notif_delivery_dedup
WHERE ctid IN (
    SELECT ctid FROM notif_delivery_dedup
    WHERE status = 'SENT'
      AND created_at < sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: PurgeAgedDeliveries :execrows
DELETE FROM notif_deliveries
WHERE ctid IN (
    SELECT ctid FROM notif_deliveries
    WHERE created_at < sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);

-- name: InsertDelivery :one
INSERT INTO notif_deliveries (
    created_at,
    id,
    stream,
    recipient_hmac,
    recipient_masked,
    template_id,
    template_meta,
    provider_message_id,
    status,
    error_code
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING
    created_at,
    id,
    stream,
    recipient_hmac,
    recipient_masked,
    template_id,
    template_meta,
    provider_message_id,
    status,
    error_code;

-- name: UpdateDeliveryStatusByProviderMessageID :execrows
-- Enforces monotonic delivery status transitions so late or out-of-order provider webhooks
-- never regress DELIVERED/FAILED/BOUNCED/COMPLAINED/SUPPRESSED rows back to earlier states.
-- Post-delivery transitions DELIVERED -> BOUNCED/COMPLAINED/FAILED and BOUNCED -> COMPLAINED
-- are intentionally permitted because async bounces and spam complaints may arrive after delivery.
UPDATE notif_deliveries
SET status = sqlc.arg(status)::text,
    error_code = CASE WHEN sqlc.arg(error_code)::text <> '' THEN sqlc.arg(error_code)::text ELSE error_code END
WHERE provider_message_id = sqlc.arg(provider_message_id)::text
  AND provider_message_id <> ''
  AND (
    CASE sqlc.arg(status)::text
      WHEN 'QUEUED' THEN 1
      WHEN 'SENT' THEN 2
      WHEN 'DELIVERED' THEN 3
      WHEN 'FAILED' THEN 4
      WHEN 'BOUNCED' THEN 4
      WHEN 'COMPLAINED' THEN 5
      ELSE 0
    END
    >
    CASE status
      WHEN 'QUEUED' THEN 1
      WHEN 'SENT' THEN 2
      WHEN 'DELIVERED' THEN 3
      WHEN 'FAILED' THEN 4
      WHEN 'BOUNCED' THEN 4
      WHEN 'COMPLAINED' THEN 5
      WHEN 'SUPPRESSED' THEN 6
      ELSE 0
    END
    OR (
      status = sqlc.arg(status)::text
      AND error_code = ''
      AND sqlc.arg(error_code)::text <> ''
    )
  );

-- name: GetSuppression :one
SELECT recipient_hmac, reason, created_at, last_probe_at
FROM notif_suppressions
WHERE recipient_hmac = $1;

-- name: UpsertSuppression :one
INSERT INTO notif_suppressions (recipient_hmac, reason, created_at, last_probe_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (recipient_hmac) DO UPDATE
SET reason = EXCLUDED.reason,
    last_probe_at = COALESCE(EXCLUDED.last_probe_at, notif_suppressions.last_probe_at)
RETURNING recipient_hmac, reason, created_at, last_probe_at;

-- name: TouchSuppressionProbe :one
UPDATE notif_suppressions
SET last_probe_at = $2
WHERE recipient_hmac = $1
  AND (last_probe_at IS NULL OR last_probe_at <= $3)
RETURNING recipient_hmac, reason, created_at, last_probe_at;

-- name: AcquireCooldown :one
INSERT INTO notif_cooldowns (cooldown_key, expires_at)
VALUES ($1, $2)
ON CONFLICT (cooldown_key) DO UPDATE
SET expires_at = EXCLUDED.expires_at
WHERE notif_cooldowns.expires_at <= $3
RETURNING cooldown_key, expires_at;

-- name: DeleteCooldown :exec
DELETE FROM notif_cooldowns
WHERE cooldown_key = $1;

-- name: EraseUserInbox :exec
DELETE FROM notif_inbox_items WHERE recipient_user_id = $1;

-- name: EraseUserPreferences :exec
DELETE FROM notif_preferences WHERE user_id = $1;

-- name: EraseUserAnnouncementDismissals :exec
DELETE FROM notif_announcement_dismissals WHERE user_id = $1;

-- name: InsertInboxItem :one
INSERT INTO notif_inbox_items (
    created_at,
    id,
    recipient_user_id,
    scope_team_id,
    category,
    severity,
    locale,
    title,
    body,
    action_path,
    read_at,
    dedup_key
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
ON CONFLICT (recipient_user_id, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
RETURNING
    created_at,
    id,
    recipient_user_id,
    scope_team_id,
    category,
    severity,
    locale,
    title,
    body,
    action_path,
    read_at,
    dedup_key;

-- name: GetInboxItemByDedupKey :one
SELECT
    created_at,
    id,
    recipient_user_id,
    scope_team_id,
    category,
    severity,
    locale,
    title,
    body,
    action_path,
    read_at,
    dedup_key
FROM notif_inbox_items
WHERE recipient_user_id = $1
  AND dedup_key = $2;

-- name: CountUnreadInboxItems :one
SELECT count(*)
FROM notif_inbox_items
WHERE recipient_user_id = sqlc.arg(recipient_user_id)
  AND read_at IS NULL
  AND (sqlc.narg(scope_team_id)::uuid IS NULL OR scope_team_id = sqlc.narg(scope_team_id)::uuid);

-- name: ListInboxItems :many
SELECT
    created_at,
    id,
    recipient_user_id,
    scope_team_id,
    category,
    severity,
    locale,
    title,
    body,
    action_path,
    read_at,
    dedup_key
FROM notif_inbox_items
WHERE recipient_user_id = sqlc.arg(recipient_user_id)
  AND (
    sqlc.narg(is_read)::boolean IS NULL
    OR (sqlc.narg(is_read)::boolean = true AND read_at IS NOT NULL)
    OR (sqlc.narg(is_read)::boolean = false AND read_at IS NULL)
  )
  AND (sqlc.narg(scope_team_id)::uuid IS NULL OR scope_team_id = sqlc.narg(scope_team_id)::uuid)
  AND (COALESCE(cardinality(sqlc.arg(categories)::text[]), 0) = 0 OR category = ANY(sqlc.arg(categories)::text[]))
  AND (COALESCE(cardinality(sqlc.arg(severities)::text[]), 0) = 0 OR severity = ANY(sqlc.arg(severities)::text[]))
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: MarkInboxItemRead :one
UPDATE notif_inbox_items
SET read_at = COALESCE(read_at, $3)
WHERE recipient_user_id = $1
  AND id = $2
RETURNING
    created_at,
    id,
    recipient_user_id,
    scope_team_id,
    category,
    severity,
    locale,
    title,
    body,
    action_path,
    read_at,
    dedup_key;

-- name: MarkAllInboxRead :execrows
UPDATE notif_inbox_items
SET read_at = sqlc.arg(read_at)
WHERE recipient_user_id = sqlc.arg(recipient_user_id)
  AND read_at IS NULL
  AND (sqlc.narg(scope_team_id)::uuid IS NULL OR scope_team_id = sqlc.narg(scope_team_id)::uuid);

-- name: DeleteInboxItem :execrows
DELETE FROM notif_inbox_items
WHERE recipient_user_id = $1
  AND id = $2;

-- name: ListPreferences :many
SELECT user_id, scope_team_id, category, channels, updated_at
FROM notif_preferences
WHERE user_id = $1
  AND scope_team_id = $2
ORDER BY category ASC;

-- name: GetPreference :one
SELECT user_id, scope_team_id, category, channels, updated_at
FROM notif_preferences
WHERE user_id = $1
  AND scope_team_id = $2
  AND category = $3;

-- name: GetEffectivePreference :one
SELECT user_id, scope_team_id, category, channels, updated_at
FROM notif_preferences
WHERE user_id = sqlc.arg(user_id)
  AND category = sqlc.arg(category)
  AND scope_team_id IN (sqlc.arg(scope_team_id)::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
ORDER BY (scope_team_id = sqlc.arg(scope_team_id)::uuid) DESC
LIMIT 1;

-- name: UpsertPreference :one
INSERT INTO notif_preferences (
    user_id,
    scope_team_id,
    category,
    channels,
    updated_at
)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (user_id, scope_team_id, category) DO UPDATE
SET channels = EXCLUDED.channels,
    updated_at = EXCLUDED.updated_at
RETURNING user_id, scope_team_id, category, channels, updated_at;

-- name: DeletePreference :execrows
DELETE FROM notif_preferences
WHERE user_id = $1
  AND scope_team_id = $2
  AND category = $3;

-- name: DeleteScopePreferences :execrows
DELETE FROM notif_preferences
WHERE user_id = $1
  AND scope_team_id = $2;

-- name: InsertAnnouncement :one
INSERT INTO notif_announcements (
    id,
    severity,
    locales,
    action_path,
    starts_at,
    ends_at,
    enabled,
    created_by_staff_id,
    created_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING
    id,
    severity,
    locales,
    action_path,
    starts_at,
    ends_at,
    enabled,
    created_by_staff_id,
    created_at;

-- name: ListActiveAnnouncements :many
SELECT
    id,
    severity,
    locales,
    action_path,
    starts_at,
    ends_at,
    enabled,
    created_by_staff_id,
    created_at
FROM notif_announcements
WHERE enabled = true
  AND starts_at <= $1
  AND ends_at > $1
ORDER BY starts_at DESC, id DESC
LIMIT $2;

-- name: AnnouncementExists :one
SELECT EXISTS (
    SELECT 1
    FROM notif_announcements
    WHERE id = $1
);

-- name: UpsertAnnouncementDismissal :exec
INSERT INTO notif_announcement_dismissals (user_id, announcement_id, dismissed_at)
VALUES ($1, $2, $3)
ON CONFLICT (user_id, announcement_id) DO NOTHING;

-- name: ListDismissedAnnouncementIDs :many
SELECT announcement_id
FROM notif_announcement_dismissals
WHERE user_id = sqlc.arg(user_id)
  AND announcement_id = ANY(sqlc.arg(announcement_ids)::uuid[]);

-- name: ListAnnouncements :many
SELECT
    id,
    severity,
    locales,
    action_path,
    starts_at,
    ends_at,
    enabled,
    created_by_staff_id,
    created_at
FROM notif_announcements
WHERE (COALESCE(cardinality(sqlc.arg(severities)::text[]), 0) = 0 OR severity = ANY(sqlc.arg(severities)::text[]))
  AND (sqlc.narg(enabled)::boolean IS NULL OR enabled = sqlc.narg(enabled)::boolean)
  AND (
    sqlc.arg(lifecycle_state)::text = ''
    OR (sqlc.arg(lifecycle_state)::text = 'SCHEDULED' AND enabled = true AND starts_at > sqlc.arg(now)::timestamptz)
    OR (sqlc.arg(lifecycle_state)::text = 'ACTIVE' AND enabled = true AND starts_at <= sqlc.arg(now)::timestamptz AND ends_at > sqlc.arg(now)::timestamptz)
    OR (sqlc.arg(lifecycle_state)::text = 'EXPIRED' AND enabled = true AND ends_at <= sqlc.arg(now)::timestamptz)
    OR (sqlc.arg(lifecycle_state)::text = 'DISABLED' AND enabled = false)
  )
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: DisableAnnouncement :one
UPDATE notif_announcements
SET enabled = false
WHERE id = $1
RETURNING
    id,
    severity,
    locales,
    action_path,
    starts_at,
    ends_at,
    enabled,
    created_by_staff_id,
    created_at;

-- name: UpdateAnnouncement :one
UPDATE notif_announcements
SET severity = $2,
    locales = $3,
    action_path = $4,
    starts_at = $5,
    ends_at = $6,
    enabled = $7
WHERE id = $1
RETURNING
    id,
    severity,
    locales,
    action_path,
    starts_at,
    ends_at,
    enabled,
    created_by_staff_id,
    created_at;

-- name: ListDeliveries :many
SELECT
    created_at,
    id,
    stream,
    recipient_hmac,
    recipient_masked,
    template_id,
    template_meta,
    provider_message_id,
    status,
    error_code
FROM notif_deliveries
WHERE (COALESCE(cardinality(sqlc.arg(streams)::text[]), 0) = 0 OR stream = ANY(sqlc.arg(streams)::text[]))
  AND (COALESCE(cardinality(sqlc.arg(statuses)::text[]), 0) = 0 OR status = ANY(sqlc.arg(statuses)::text[]))
  AND (COALESCE(octet_length(sqlc.arg(recipient_hmac)::bytea), 0) = 0 OR recipient_hmac = sqlc.arg(recipient_hmac)::bytea)
  AND (sqlc.arg(template_id)::text = '' OR template_id = sqlc.arg(template_id)::text)
  AND (sqlc.arg(error_code)::text = '' OR error_code = sqlc.arg(error_code)::text)
  AND (sqlc.narg(created_from)::timestamptz IS NULL OR created_at >= sqlc.narg(created_from)::timestamptz)
  AND (sqlc.narg(created_to)::timestamptz IS NULL OR created_at < sqlc.narg(created_to)::timestamptz)
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_ts)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: ListSuppressions :many
SELECT recipient_hmac, reason, created_at, last_probe_at
FROM notif_suppressions
WHERE (COALESCE(octet_length(sqlc.arg(recipient_hmac)::bytea), 0) = 0 OR recipient_hmac = sqlc.arg(recipient_hmac)::bytea)
  AND (COALESCE(cardinality(sqlc.arg(suppression_reasons)::text[]), 0) = 0 OR reason = ANY(sqlc.arg(suppression_reasons)::text[]))
  AND (sqlc.narg(created_from)::timestamptz IS NULL OR created_at >= sqlc.narg(created_from)::timestamptz)
  AND (sqlc.narg(created_to)::timestamptz IS NULL OR created_at < sqlc.narg(created_to)::timestamptz)
  AND (
    sqlc.narg(cursor_ts)::timestamptz IS NULL
    OR created_at < sqlc.narg(cursor_ts)::timestamptz
    OR (created_at = sqlc.narg(cursor_ts)::timestamptz AND recipient_hmac > sqlc.narg(cursor_recipient_hmac)::bytea)
  )
ORDER BY created_at DESC, recipient_hmac ASC
LIMIT sqlc.arg(page_limit);

-- name: DeleteSuppression :execrows
DELETE FROM notif_suppressions
WHERE recipient_hmac = $1;

-- name: DeleteUnsubscribeSuppression :execrows
DELETE FROM notif_suppressions
WHERE recipient_hmac = $1
  AND reason = 'UNSUBSCRIBE';

-- name: CountSuppressionsByReason :many
SELECT reason, COUNT(*)::bigint AS total
FROM notif_suppressions
GROUP BY reason;

-- name: CountActiveAnnouncementsBySeverity :many
SELECT severity, COUNT(*)::bigint AS total
FROM notif_announcements
WHERE enabled = true
  AND starts_at <= now()
  AND ends_at > now()
GROUP BY severity;
