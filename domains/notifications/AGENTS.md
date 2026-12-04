# Notifications Domain (`domains/notifications`)

## Orthogonal Package Architecture (Strict DAG)
- `public/`: Cross-domain contracts (`CriticalDispatcher`, `DefaultDispatcher`, `InAppWriter`, typed IDs, open `EmailPayload`/`InboxPayload`, paginated pages, `CriticalQueue`/`DefaultQueue`, staff permission `PermStaffWrite`).
- `spi/`: Neutral open-set extension registries (`EmailProviderRegistry`, `DeliveryFeedbackRecorder`, `TemplateRegistry`, `TemplatePack`, `CategoryRegistry`, `Extension`).
- `internal/domain/`: Pure domain aggregates, validators, and HMAC unsubscribe token sign/verify (zero SQL, HTTP, or Protobuf).
- `internal/ports/`: Pure dependency-inversion repository, template, metrics, and job payload contracts.
- `internal/metrics/`: Isolated OTel counters/histograms and advisory-lock leader-elected background gauge polling (`role_system_ro`).
- `internal/store/`: PostgreSQL persistence backed by `sqlcgen/` (batched `ctid` cleanup, keyset pagination, open `channels` JSONB, idempotent `dedup_key` inbox inserts).
- `internal/provider/`: Built-in pure RFC SMTP provider (`NewSMTPFactory`). External/commercial HTTP email providers plug in via `notifications/spi.EmailProviderRegistry`.
- `internal/templates/`: `TemplateRegistry`-backed localized email & inbox renderer with `OverrideDir` and `TemplatePack` support.
- `internal/service/{email,inbox,events,admin}/`: Four orthogonal service subpackages (zero root `internal/service/*.go`, zero `httpkit`/`otel/metric`/`river`).
- `internal/jobs/`: `kernel/jobs` facade registration (zero direct `river` imports) mounting `notifications_critical`, `notifications_default`, and Type 2 `notifications.cleanup` on `maintenance`.
- `internal/transport/`: 1 Service 1 File (`rpc.go`, `notification.go`, `notification_admin.go`) separating `PLANE_CUSTOMER` (`memoh.notifications.v1.NotificationService` + rate-limited RFC 8058 `/webhooks/v1/unsubscribe/{token}`) from `PLANE_STAFF` (`memoh.notifications.admin.v1.NotificationService`).

## Scope & Core Invariants
1. **Exclusive Table Prefix**: Owns `notif_*` tables in `public` schema (`notif_deliveries`, `notif_delivery_dedup`, `notif_inbox_items`, `notif_preferences`, `notif_suppressions`, `notif_cooldowns`, `notif_announcements`). Never query or join peer domain tables.
2. **Zero Plaintext PII / OTP Persistence**: `notif_deliveries` and `notif_suppressions` store irreversible `HMAC-SHA256(pepper, "email:" + normalizedEmail)` digests and masked recipient strings (`a***@example.com`). Zero-PII CloudEvents resolve recipient email/locale on demand via `iampub.DirectoryReader` / `iampub.WaitlistReader`.
3. **Physically Isolated Queues & Maintenance Cleanup**:
   - `notifications_critical`: `<1s` transactional auth/security delivery (`now < ExpiresAt`, bypasses `SPAM_COMPLAINT`/`UNSUBSCRIBE`, hard-bounce 14d/24h probe, terminal `FAILED` row on `OnDiscard`).
   - `notifications_default`: `transactional` (mandatory) and `operational_digest` (opt-outable with RFC 8058 unsubscribe on `PublicBaseURL` and CTA links on `FrontendBaseURL`), enforcing `team -> global -> category default` channel preferences and atomic dedup + cooldown with transient failure rollback.
   - `maintenance`: Bounded batched `notifications.cleanup` periodic task purging expired cooldowns, aged dedup records, and aged delivery logs.
4. **Open Preferences & Scope Semantics**: `notif_preferences.channels` is an open JSONB `map[string]bool` (`email`, `in_app`, and future channels). Empty `scope_team_id` (`uuid.Nil()`) targets the user's global defaults; non-empty `scope_team_id` verifies team membership and inherits unset keys from global defaults, then category defaults. Enforced for BOTH outbound email and non-mandatory in-app inbox delivery. Re-enabling email or verified account creation (`iam.user.created.v1`) clears `UNSUBSCRIBE` suppression while preserving `HARD_BOUNCE`/`SPAM_COMPLAINT`.
5. **Three-Tier Prompt Separation**: Site-wide banners live in `notif_announcements` (bounded read-cached table with `AnnouncementCacheTTL == 0` disabling cache, zero inbox fanout). Personal inbox items enforce actor-scoped `FORCE RLS` (`WithinActorRead` / `db.WithActorScope`) and relative `action_path`.
