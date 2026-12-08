package seedlib

import (
	"context"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
)

const inboxSeedCount = 28

// NotificationsOptions customizes personal inbox fixture copy while keeping schema and IDs identical.
type NotificationsOptions struct {
	// SignInAccountLabel overrides the account label in the security sign-in inbox fixture.
	SignInAccountLabel string
}

// NotificationsSummary reports the row counts seeded across OSS personal inbox and 4NF preference tables.
type NotificationsSummary struct {
	// InboxItems is the count of seeded personal inbox notification items.
	InboxItems int
	// Preferences is the count of seeded 4NF user notification preference rows.
	Preferences int
}

// SeedNotificationFixtures idempotently populates OSS personal inbox items and 4NF preferences.
func SeedNotificationFixtures(
	ctx context.Context,
	conns Conns,
	opts NotificationsOptions,
) (NotificationsSummary, error) {
	var summary NotificationsSummary
	if err := seedNotifAppRows(ctx, conns.App, opts.SignInAccountLabel, &summary); err != nil {
		return NotificationsSummary{}, err
	}
	return summary, nil
}

func seedNotifAppRows(ctx context.Context, appConn *pgx.Conn, accountLabel string, summary *NotificationsSummary) error {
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
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit notif app tx: %w", err)
	}
	summary.InboxItems = inboxCount
	summary.Preferences = prefCount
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
			INSERT INTO public.notif_inbox_items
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
	devTeam := DevTeamID
	prefs := []struct {
		id        uuid.UUID
		scopeTeam *uuid.UUID
		category  notifpub.Category
		channel   notifpub.Channel
		enabled   bool
	}{
		{DeterministicUUIDv7(0x550, 1), nil, notifpub.CategoryTeam, notifpub.ChannelInApp, true},
		{DeterministicUUIDv7(0x550, 2), nil, notifpub.CategoryOperational, notifpub.ChannelInApp, false},
		{DeterministicUUIDv7(0x550, 3), &devTeam, notifpub.CategoryTeam, notifpub.ChannelInApp, true},
	}
	for _, p := range prefs {
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.notif_preferences (id, user_id, scope_team_id, category, channel, enabled, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (user_id, scope_team_id, category, channel) DO NOTHING`,
			p.id, FounderUserID, p.scopeTeam, string(p.category), string(p.channel), p.enabled, SeedBaseTimestamp,
		); err != nil {
			return 0, fmt.Errorf("insert notification preference %s/%s: %w", p.category, p.channel, err)
		}
	}
	return len(prefs), nil
}
