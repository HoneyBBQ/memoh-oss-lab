# Personal Inbox, Preferences & Localization

Memoh ships with an orthogonal, self-hosted personal notification inbox and 4NF per-channel preference engine (`domains/notifications`). It stores personal in-app items and user preferences in PostgreSQL 18 under actor-scoped `FORCE ROW LEVEL SECURITY` with zero outbound email, SMTP, or site-wide banner coupling.

## Scope & Orthogonal Boundaries

- **Personal In-App Inbox (`public.notif_inbox_items`)**: Actor-isolated personal alerts and system notices (`InboxItemID` prefix `ntfi_`) using **Hybrid Server Render-at-Read + Snapshot Fallback** — templated items persist both a write-time localized snapshot (`locale`, `title`, `body`) and paired template metadata (`template_id`, `template_params` JSONB enforced by `chk_notif_inbox_items_template_pair`), with optional team scoping (`scope_team_id`), idempotent `dedup_key`, relative `action_path` validation, keyset pagination, and read-state filtering (`ALL`, `UNREAD`, `READ`).
- **4NF Per-Channel Preferences (`public.notif_preferences`)**: Atomic single-channel override rows keyed by `(user_id, scope_team_id, category, channel)` using PostgreSQL 18 `UNIQUE NULLS NOT DISTINCT`. Account-global defaults use `scope_team_id IS NULL` (zero magic sentinel UUIDs). Updating one channel never alters or pollutes sibling channels or their inheritance state.
- **No Staff Admin Plane or Outbound Mail in OSS**: `memoh-oss` exposes customer-plane `memoh.notifications.v1.NotificationService` only (8 account-scoped RPCs) and advertises `"notifications.in_app"` in `SiteService/GetSiteMeta` (`capabilities.features`) via `kernel/app.FeatureProvider`. Outbound transactional email delivery and site-wide announcements are cleanly decoupled via service-provider extension seams (`domains/iam/spi.OutboundMailer` and `domains/notifications/spi.Extension`).

## Customer ConnectRPC API (`memoh.notifications.v1`)

All 8 RPCs run on the public `:18080` listener with `PLANE_CUSTOMER` and `AUTH_SCOPE_ACCOUNT`:

| RPC | Purpose |
| --- | --- |
| `GetUnreadCount` | Returns the unread inbox badge count (account-wide or filtered by `scope_team_id`). |
| `ListInboxItems` | Keyset-paginated personal inbox query with `ReadStateFilter` (`UNREAD` / `READ` / unspecified for all), `categories`, `severities`, and `scope_team_id`. Re-renders templated rows on the fly into the caller's active locale with automatic snapshot fallback. |
| `MarkInboxItemRead` | Marks a single owned inbox item as read (`read_at = now()`). |
| `MarkAllInboxRead` | Marks all unread inbox items (globally or within a team scope) as read. |
| `DeleteInboxItem` | Deletes a single owned personal inbox item. |
| `GetPreferences` | Resolves effective per-channel toggles, category defaults, and inheritance flags (`team -> global -> category default`) across all registered categories and channels. |
| `UpdatePreferences` | Applies atomic `ChannelPreferencePatch` entries (`oneof action { bool enabled; bool reset_to_default; }`) to `CONFIGURABLE` categories. |
| `ResetPreferences` | Removes persisted preference overrides at the requested scope (all categories or a single category). |

## Preference Inheritance & Security Invariants

1. **Authoritative Opt-Out Policy (`spi.CategoryRegistry`)**: Every registered category declares either `OPT_OUT_POLICY_REQUIRED` (cannot be disabled on any channel; write attempts fail with `notifications.mandatory_category`) or `OPT_OUT_POLICY_CONFIGURABLE`. Built-in categories include required `SECURITY` and `SERVICE_MANDATORY` and configurable `ACCOUNT`, `TEAM`, `SYSTEM`, and `OPERATIONAL`.
2. **Independent Per-Channel Precedence**: For any `(user_id, scope_team_id, category, channel)`, resolution checks team override first, then global override (`scope_team_id IS NULL`), then the category/channel default. Each channel carries its own `inherited` flag independently.
3. **Fail-Closed Team Scope Verification**: Any read or write targeting a non-null `scope_team_id` verifies active membership in that team before accessing or mutating preferences; missing membership dependencies fail closed.
4. **GDPR User Erasure**: Consuming `iam.user.deleted.v1` idempotently erases the deleted user's rows in `public.notif_inbox_items` and `public.notif_preferences`.
5. **Security Alert Consumption**: Consuming `iam.security.alert.v1` writes localized personal inbox alerts independently of any external email transport.

## Plain-Text Inbox Templates, Hybrid Render-at-Read & Runtime Overrides

Built-in inbox templates use pure Go `text/template` plus `kernel/i18n` JSON message catalogs — zero HTML compilers, zero CSS inliners, and zero runtime Node.js dependencies.

### Hybrid Server Render-at-Read + Snapshot Fallback

Personal inbox items stay localized even when a user switches their UI language later, while never breaking reads if a template evolves or retires:

1. **Templated writes (`CreateTemplatedInboxItem`)**: Renders the initial localized `title`, `body`, and `locale` snapshot at write time **and** persists the validated `template_id` alongside the JSON object `template_params` (enforced atomically by `CHECK ((template_id IS NULL) = (template_params IS NULL))`).
2. **Free-text writes (`CreateInboxItem`)**: Persists `template_id = NULL` and `template_params = NULL`, storing only `locale`, `title`, and `body`.
3. **Read-time re-rendering (`ListInboxItems`, `MarkInboxItemRead`)**: For rows with non-null `template_id` and `template_params`, the server resolves the caller's active BCP 47 locale (`Accept-Language` request header -> persisted user profile locale -> `i18n.default_locale`) and re-renders via `InboxTemplateSpec.RenderFromJSON`. On success, the response overrides `title`, `body`, and `locale` (with zero changes to `memoh.notifications.v1.InboxItem`). If a template ID is retired/unregistered or parameters fail to decode/render, the server emits a structured zero-PII warning log (`inbox_item_id`, `template_id`, `requested_locale`, `error`) and falls back transparently to the persisted snapshot (`title`, `body`, `locale`) without failing the RPC.

| Template ID | Payload Type | Purpose |
| --- | --- | --- |
| `inbox.security_alert.v1` | `SecurityAlertInboxPayload` | Localized account security alerts (MFA, Passkeys, OAuth identity changes, email address changes). |
| `inbox.system_notice.v1` | `SystemNoticeInboxPayload` | Localized system and lifecycle inbox notices. |

### Configuration & Override Layout

Configure pagination, application brand name, and optional filesystem overrides under `notifications:` in YAML (or `MEMOH_NOTIFICATIONS__*` environment variables):

```yaml
notifications:
  default_page_size: 20
  max_page_size: 100
  app_name: "Memoh"
  templates_override_dir: "/etc/memoh/inbox-overrides"
  locale_override_dir: "/etc/memoh/locales"
```

Place override files under `templates_override_dir` using `<template_id>.{title,body}.tmpl` or `<locale>/<template_id>.{title,body}.tmpl`:

```text
/etc/memoh/inbox-overrides/
├── en-US/
│   ├── inbox.security_alert.v1.title.tmpl
│   └── inbox.security_alert.v1.body.tmpl
└── fr-FR/
    ├── inbox.security_alert.v1.title.tmpl
    └── inbox.security_alert.v1.body.tmpl
```

- Overrides are opened via `os.OpenRoot` to prevent path traversal and fall back cleanly to embedded defaults for any omitted template file.
- On startup, `memoh-oss` parses and smoke-renders every registered inbox template across all configured `i18n.supported_locales`; missing placeholders or invalid template syntax fail startup immediately.

## Adding New Locales

Memoh negotiates locales using **BCP 47 / RFC 4647** matching:

- **Write-time snapshot & general 4-step waterfall**:
  1. Explicit request/input locale
  2. Persisted user profile locale
  3. Request `Accept-Language` header
  4. Configured `i18n.default_locale` fallback (`en-US` by default)
- **Read-time inbox re-rendering (`ListInboxItems`, `MarkInboxItemRead`)**:
  1. Request `Accept-Language` header (active UI/request locale takes precedence so switching languages re-renders historical items immediately)
  2. Persisted user profile locale
  3. Configured `i18n.default_locale` fallback (`en-US` by default)

Memoh ships with 4 built-in locales (`en-US`, `zh-CN`, `zh-HK`, `ja-JP`). To add another language (for example, `fr-FR`) without recompiling:

1. Add the canonical BCP 47 tag to `i18n.supported_locales`:

   ```yaml
   i18n:
     default_locale: "en-US"
     supported_locales: ["en-US", "zh-CN", "zh-HK", "ja-JP", "fr-FR"]
   ```

2. Place `<bcp47>.json` message bundles under `notifications.locale_override_dir` (and optional per-locale `*.title.tmpl` / `*.body.tmpl` files under `notifications.templates_override_dir`).
3. Restart `memoh-oss` and verify startup smoke-rendering completes cleanly.

## Host Extension Seams (SPI)

External host compositions embedding `github.com/felinics/memoh/v2` can extend notifications and IAM without modifying OSS packages:

- **`domains/notifications/spi.Extension`**: Register additional plain-text `InboxTemplatePack` / `InboxTemplateSpec` bundles (supporting optional `DecodeJSON` or default `map[string]any` JSON decoding via `RenderFromJSON` for read-time re-rendering), extra `CategorySpec` entries, and additional 4NF `PreferenceChannel` definitions (with optional `PreferenceHook` callbacks invoked when users update or reset channel preferences). Host modules that register outbound channels also implement `kernel/app.FeatureProvider` to advertise their channel feature tags alongside `"notifications.in_app"`.
- **`domains/iam/spi.OutboundMailer`**: Inject an optional transactional mailer implementation via `iam/spi.Extension.Mailer` returning `kernel/jobs.BatchItem` values enqueued atomically inside IAM transactions.
