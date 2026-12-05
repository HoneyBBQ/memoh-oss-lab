package seedlib

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
)

const (
	inboxSeedCount    = 28
	deliverySeedCount = 18
)

// NotificationsOptions customizes notification fixture copy while keeping schema and IDs identical.
type NotificationsOptions struct {
	// SignInAccountLabel overrides the account label in the security sign-in inbox template.
	SignInAccountLabel string
	// PreviewAnnouncementLocales overrides the localized copy of the first active preview announcement.
	PreviewAnnouncementLocales map[string]notifpub.LocalizedText
}

// NotificationsSummary reports the row counts seeded across notifications tables.
type NotificationsSummary struct {
	// InboxItems is the count of seeded inbox notification items.
	InboxItems int
	// Announcements is the count of seeded announcements.
	Announcements int
	// Preferences is the count of seeded user notification preferences.
	Preferences int
	// Deliveries is the count of seeded delivery log records.
	Deliveries int
	// Suppressions is the count of seeded recipient suppression entries.
	Suppressions int
}

type announcementFixture struct {
	id         uuid.UUID
	severity   notifpub.Severity
	locales    map[string]notifpub.LocalizedText
	actionPath string
	startsAt   time.Time
	endsAt     time.Time
	enabled    bool
}

// SeedNotificationFixtures idempotently populates notifications inbox items, preferences, suppressions, announcements, and deliveries.
func SeedNotificationFixtures(
	ctx context.Context,
	conns Conns,
	pepper []byte,
	now time.Time,
	opts NotificationsOptions,
) (NotificationsSummary, error) {
	var summary NotificationsSummary
	if err := seedNotifAppRows(ctx, conns.App, pepper, opts.SignInAccountLabel, &summary); err != nil {
		return NotificationsSummary{}, err
	}
	if err := seedNotifAnnouncements(ctx, conns.AdminRW, now, opts.PreviewAnnouncementLocales, &summary); err != nil {
		return NotificationsSummary{}, err
	}
	if err := seedNotifDeliveries(ctx, conns.Worker, pepper, &summary); err != nil {
		return NotificationsSummary{}, err
	}
	return summary, nil
}

func seedNotifAppRows(ctx context.Context, appConn *pgx.Conn, pepper []byte, accountLabel string, summary *NotificationsSummary) error {
	tx, err := appConn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin notif app tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	if _, execErr := tx.Exec(ctx, `SELECT set_config('app.actor_id', $1, true)`, FounderUserID.String()); execErr != nil {
		return fmt.Errorf("set notif actor rls scope: %w", execErr)
	}
	inboxCount, err := insertInboxItems(ctx, tx, accountLabel)
	if err != nil {
		return err
	}
	prefCount, err := insertNotificationPreferences(ctx, tx)
	if err != nil {
		return err
	}
	suppCount, err := insertNotificationSuppressions(ctx, tx, pepper)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit notif app tx: %w", err)
	}
	summary.InboxItems = inboxCount
	summary.Preferences = prefCount
	summary.Suppressions = suppCount
	return nil
}

func insertInboxItems(ctx context.Context, tx pgx.Tx, accountLabel string) (int, error) {
	if accountLabel == "" {
		accountLabel = "Memoh developer"
	}
	templates := []struct {
		category notifpub.Category
		severity notifpub.Severity
		title    string
		body     string
		action   string
		scoped   bool
	}{
		{notifpub.CategorySecurity, notifpub.SeverityCritical, "New sign-in detected", "A new session authenticated on your " + accountLabel + " account.", "/settings/security", false},
		{notifpub.CategoryTeam, notifpub.SeverityInfo, "Team member joined", "Team Admin accepted the invitation to Memoh Dev Team.", "/teams/memoh-dev/members", true},
		{notifpub.CategorySystem, notifpub.SeverityWarning, "Scheduled maintenance window", "Planned PostgreSQL storage maintenance starts this Sunday at 02:00 UTC.", "/status", false},
		{notifpub.CategoryOperational, notifpub.SeverityInfo, "Weekly workspace digest", "Your team completed 42 sessions with 99.98% uptime this week.", "/teams/memoh-dev", true},
		{notifpub.CategoryAccount, notifpub.SeverityWarning, "Personal access token expiring soon", "Dev CLI Token should be rotated periodically per workspace hygiene.", "/settings/tokens", false},
	}

	for i := range inboxSeedCount {
		spec := templates[i%len(templates)]
		id := DeterministicUUIDv7(0x500, uint32(i+1))
		createdAt := SeedBaseTimestamp.Add(-time.Duration(inboxSeedCount-i) * 45 * time.Minute)
		var scopeTeam *uuid.UUID
		if spec.scoped {
			tid := DevTeamID
			scopeTeam = &tid
		}
		var readAt *time.Time
		if i%3 == 0 {
			rt := createdAt.Add(15 * time.Minute)
			readAt = &rt
		}
		title := fmt.Sprintf("%s (#%02d)", spec.title, i+1)
		dedupKey := fmt.Sprintf("seed-inbox-%02d", i+1)
		if _, err := tx.Exec(ctx, `
			INSERT INTO notif_inbox_items
				(id, created_at, recipient_user_id, scope_team_id, category, severity, locale, title, body, action_path, read_at, dedup_key)
			VALUES ($1, $2, $3, $4, $5, $6, 'en-US', $7, $8, $9, $10, $11)
			ON CONFLICT DO NOTHING`,
			id, createdAt, FounderUserID, scopeTeam, string(spec.category), string(spec.severity),
			title, spec.body, spec.action, readAt, dedupKey,
		); err != nil {
			return 0, fmt.Errorf("insert inbox item %d: %w", i+1, err)
		}
	}
	return inboxSeedCount, nil
}

func insertNotificationPreferences(ctx context.Context, tx pgx.Tx) (int, error) {
	prefs := []struct {
		scopeTeam uuid.UUID
		category  notifpub.Category
		channels  map[string]bool
	}{
		{uuid.Nil(), notifpub.CategoryTeam, map[string]bool{notifpub.ChannelEmail: true, notifpub.ChannelInApp: true}},
		{uuid.Nil(), notifpub.CategoryOperational, map[string]bool{notifpub.ChannelEmail: false, notifpub.ChannelInApp: true}},
		{DevTeamID, notifpub.CategoryTeam, map[string]bool{notifpub.ChannelEmail: true, notifpub.ChannelInApp: true}},
	}
	for _, p := range prefs {
		rawChannels, err := json.Marshal(p.channels)
		if err != nil {
			return 0, fmt.Errorf("marshal preference channels: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO notif_preferences (user_id, scope_team_id, category, channels, updated_at)
			VALUES ($1, $2, $3, $4::jsonb, $5)
			ON CONFLICT (user_id, scope_team_id, category) DO NOTHING`,
			FounderUserID, p.scopeTeam, string(p.category), string(rawChannels), SeedBaseTimestamp,
		); err != nil {
			return 0, fmt.Errorf("insert notification preference %s: %w", p.category, err)
		}
	}
	return len(prefs), nil
}

func insertNotificationSuppressions(ctx context.Context, tx pgx.Tx, pepper []byte) (int, error) {
	entries := []struct {
		email  string
		reason notifpub.SuppressionReason
		age    time.Duration
	}{
		{"bounced@dev.memoh.ai", notifpub.SuppressionHardBounce, 72 * time.Hour},
		{"complained@dev.memoh.ai", notifpub.SuppressionSpamComplaint, 48 * time.Hour},
		{"unsubscribed@dev.memoh.ai", notifpub.SuppressionUnsubscribe, 24 * time.Hour},
	}
	for _, e := range entries {
		hmacBytes := HashEmailWithPepper(pepper, e.email)
		if _, err := tx.Exec(ctx, `
			INSERT INTO notif_suppressions (recipient_hmac, reason, created_at)
			VALUES ($1, $2, $3)
			ON CONFLICT (recipient_hmac) DO NOTHING`,
			hmacBytes, string(e.reason), SeedBaseTimestamp.Add(-e.age),
		); err != nil {
			return 0, fmt.Errorf("insert suppression %s: %w", e.reason, err)
		}
	}
	return len(entries), nil
}

func seedNotifAnnouncements(
	ctx context.Context,
	adminConn *pgx.Conn,
	now time.Time,
	previewLocales map[string]notifpub.LocalizedText,
	summary *NotificationsSummary,
) error {
	tx, err := adminConn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin notif announcements tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	fixtures := buildAnnouncementFixtures(now, previewLocales)
	for _, ann := range fixtures {
		rawLocales, marshalErr := json.Marshal(ann.locales)
		if marshalErr != nil {
			return fmt.Errorf("marshal announcement locales: %w", marshalErr)
		}
		if _, execErr := tx.Exec(ctx, `
			INSERT INTO notif_announcements
				(id, severity, locales, action_path, starts_at, ends_at, enabled, created_by_staff_id, created_at)
			VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (id) DO NOTHING`,
			ann.id, string(ann.severity), string(rawLocales), ann.actionPath,
			ann.startsAt, ann.endsAt, ann.enabled, SuperadminStaffID, SeedBaseTimestamp,
		); execErr != nil {
			return fmt.Errorf("insert announcement %s: %w", ann.id, execErr)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit notif announcements tx: %w", err)
	}
	summary.Announcements = len(fixtures)
	return nil
}

func buildAnnouncementFixtures(now time.Time, previewLocales map[string]notifpub.LocalizedText) []announcementFixture {
	// Localized strings use ASCII \uXXXX escapes so OSS Go source files remain pure ASCII.
	if len(previewLocales) == 0 {
		previewLocales = map[string]notifpub.LocalizedText{
			LocaleEnUS: {
				Title: "Memoh 2.0 Developer Preview Active",
				Body:  "Local stack is online with Mailpit email inspection and real database-backed credentials.",
			},
			LocaleZhCN: {
				Title: "Memoh 2.0 \u5f00\u53d1\u73af\u5883\u5df2\u5c31\u7eea",
				Body:  "\u672c\u5730\u5f00\u53d1\u73af\u5883\u5df2\u542f\u52a8\uff0c\u652f\u6301 Mailpit \u90ae\u4ef6\u9884\u89c8\u4e0e\u771f\u5b9e\u6570\u636e\u5e93\u51ed\u8bc1\u3002",
			},
		}
	}
	return []announcementFixture{
		{
			id:         DeterministicUUIDv7(0x600, 1),
			severity:   notifpub.SeverityInfo,
			locales:    previewLocales,
			actionPath: "/docs/changelog",
			startsAt:   now.Add(-1 * time.Hour),
			endsAt:     now.Add(30 * 24 * time.Hour),
			enabled:    true,
		},
		{
			id:       DeterministicUUIDv7(0x600, 2),
			severity: notifpub.SeverityWarning,
			locales: map[string]notifpub.LocalizedText{
				LocaleEnUS: {
					Title: "Scheduled Database Maintenance",
					Body:  "PostgreSQL maintenance window is scheduled in 48 hours with zero expected data loss.",
				},
				LocaleZhCN: {
					Title: "\u8ba1\u5212\u5185\u6570\u636e\u5e93\u7ef4\u62a4",
					Body:  "\u7cfb\u7edf\u5c06\u4e8e 48 \u5c0f\u65f6\u540e\u8fdb\u884c\u4f8b\u884c\u7ef4\u62a4\uff0c\u9884\u8ba1\u4e0d\u5f71\u54cd\u6570\u636e\u5b89\u5168\u3002",
				},
			},
			actionPath: "/status",
			startsAt:   now.Add(48 * time.Hour),
			endsAt:     now.Add(72 * time.Hour),
			enabled:    true,
		},
		{
			id:       DeterministicUUIDv7(0x600, 3),
			severity: notifpub.SeverityInfo,
			locales: map[string]notifpub.LocalizedText{
				LocaleEnUS: {
					Title: "Previous Release Completed",
					Body:  "Platform upgrade completed smoothly across all local services.",
				},
				LocaleZhCN: {
					Title: "\u5386\u53f2\u7248\u672c\u5347\u7ea7\u5df2\u5b8c\u6210",
					Body:  "\u6240\u6709\u672c\u5730\u670d\u52a1\u5df2\u987a\u5229\u5b8c\u6210\u5347\u7ea7\u3002",
				},
			},
			actionPath: "/changelog",
			startsAt:   now.Add(-14 * 24 * time.Hour),
			endsAt:     now.Add(-7 * 24 * time.Hour),
			enabled:    true,
		},
	}
}

func seedNotifDeliveries(ctx context.Context, workerConn *pgx.Conn, pepper []byte, summary *NotificationsSummary) error {
	tx, err := workerConn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin notif deliveries tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	specs := []struct {
		stream   notifpub.Stream
		email    string
		masked   string
		template string
		status   notifpub.DeliveryStatus
		errCode  string
	}{
		{notifpub.StreamCriticalAuth, FounderEmail, "f***@dev.memoh.ai", notifpub.TemplateAuthOTPV1, notifpub.DeliveryDelivered, ""},
		{notifpub.StreamOperationalDigest, AdminUserEmail, "a***@dev.memoh.ai", notifpub.TemplateTeamInvitedV1, notifpub.DeliverySent, ""},
		{notifpub.StreamCriticalAuth, FounderEmail, "f***@dev.memoh.ai", notifpub.TemplateSecurityAlertV1, notifpub.DeliveryDelivered, ""},
		{notifpub.StreamTransactional, "waitlist-12@dev.memoh.ai", "w***@dev.memoh.ai", notifpub.TemplateWaitlistApprovedV1, notifpub.DeliverySent, ""},
		{notifpub.StreamOperationalDigest, "bounced@dev.memoh.ai", "b***@dev.memoh.ai", notifpub.TemplateOperationalNoticeV1, notifpub.DeliverySuppressed, "suppressed.hard_bounce"},
		{notifpub.StreamTransactional, MemberEmail, "m***@dev.memoh.ai", notifpub.TemplateOperationalNoticeV1, notifpub.DeliveryFailed, "smtp.temporary_failure"},
	}

	for i := range deliverySeedCount {
		spec := specs[i%len(specs)]
		id := DeterministicUUIDv7(0x700, uint32(i+1))
		createdAt := SeedBaseTimestamp.Add(-time.Duration(deliverySeedCount-i) * 30 * time.Minute)
		hmacBytes := HashEmailWithPepper(pepper, spec.email)
		providerMsgID := fmt.Sprintf("dev-seed-msg-%03d@mailpit.local", i+1)
		if spec.status == notifpub.DeliverySuppressed || spec.status == notifpub.DeliveryFailed {
			providerMsgID = ""
		}
		metaJSON := fmt.Sprintf(`{"locale":"en-US","seed_seq":"%02d"}`, i+1)
		if _, err := tx.Exec(ctx, `
			INSERT INTO notif_deliveries
				(created_at, id, stream, recipient_hmac, recipient_masked, template_id, template_meta, provider_message_id, status, error_code)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10)
			ON CONFLICT (id) DO NOTHING`,
			createdAt, id, string(spec.stream), hmacBytes, spec.masked, spec.template,
			metaJSON, providerMsgID, string(spec.status), spec.errCode,
		); err != nil {
			return fmt.Errorf("insert notif delivery %d: %w", i+1, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit notif deliveries tx: %w", err)
	}
	summary.Deliveries = deliverySeedCount
	return nil
}
