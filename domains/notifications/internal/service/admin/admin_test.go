package admin_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/admin"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

type recordingTx struct {
	calls int
}

type fakeBannerInvalidator struct {
	count int
}

type fakeAdminStore struct {
	announcements []public.Announcement
	deliveries    []public.DeliveryRecord
	suppressions  []public.SuppressionRecord
	lastAnnQ      ports.AnnouncementsListQuery
	lastDelivQ    ports.DeliveriesListQuery
	lastSupQ      ports.SuppressionsListQuery
}

type fakeBatchDispatcher struct {
	prepared []public.DefaultEmailMessage
	batches  [][]public.DefaultEmailMessage
	prepErr  error
}

type fakeAdminUsers struct {
	iampub.DirectoryReader
	byID map[iampub.UserID]iampub.User
}

type recordingAuditor struct {
	inputs []authctx.AdminAuditInput
}

func (r *recordingTx) WithinGlobalTx(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalTx) error) error {
	r.calls++
	return fn(ctx, db.GlobalTx{})
}

func (f *fakeBannerInvalidator) InvalidateBannerCache() { f.count++ }

func (f *fakeAdminStore) InsertAnnouncement(_ context.Context, _ db.GlobalExec, ann public.Announcement) (public.Announcement, error) {
	f.announcements = append(f.announcements, ann)
	return ann, nil
}

func (f *fakeAdminStore) ListAnnouncements(_ context.Context, _ db.GlobalReader, q ports.AnnouncementsListQuery) ([]public.Announcement, error) {
	f.lastAnnQ = q
	out := make([]public.Announcement, 0, len(f.announcements))
	for _, ann := range f.announcements {
		if q.Enabled != nil && ann.Enabled != *q.Enabled {
			continue
		}
		if !domain.MatchesLifecycleState(ann, q.LifecycleState, q.Now) {
			continue
		}
		out = append(out, ann)
		if len(out) >= int(q.PageLimit) {
			break
		}
	}
	return out, nil
}

func (f *fakeAdminStore) UpdateAnnouncement(_ context.Context, _ db.GlobalExec, ann public.Announcement) (public.Announcement, error) {
	return ann, nil
}

func (f *fakeAdminStore) DisableAnnouncement(_ context.Context, _ db.GlobalExec, id public.AnnouncementID) (public.Announcement, error) {
	return public.Announcement{ID: id, Enabled: false, Locales: map[string]public.LocalizedText{i18n.LocaleEnUS: {Title: "T", Body: "B"}}}, nil
}

func (f *fakeAdminStore) ListDeliveries(_ context.Context, _ db.GlobalReader, q ports.DeliveriesListQuery) ([]public.DeliveryRecord, error) {
	f.lastDelivQ = q
	if len(f.deliveries) > int(q.PageLimit) {
		return f.deliveries[:q.PageLimit], nil
	}
	return f.deliveries, nil
}

func (f *fakeAdminStore) ListSuppressions(_ context.Context, _ db.GlobalReader, q ports.SuppressionsListQuery) ([]public.SuppressionRecord, error) {
	f.lastSupQ = q
	if len(f.suppressions) > int(q.PageLimit) {
		return f.suppressions[:q.PageLimit], nil
	}
	return f.suppressions, nil
}

func (f *fakeAdminStore) DeleteSuppression(_ context.Context, _ db.GlobalExec, _ []byte) (bool, error) {
	return true, nil
}

func staffCtx(t *testing.T) context.Context {
	t.Helper()
	return authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:   authctx.PlaneStaff,
		ActorID: uuid.NewV7(),
	})
}

func TestAdminWriteUsesAdminWriterAndInvalidatesBannerCache(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := &fakeAdminStore{}
	adminTx := &recordingTx{}
	globalTx := &recordingTx{}
	invalidator := &fakeBannerInvalidator{}

	svc := admin.New(admin.Options{
		SuppressionPepper: []byte("0123456789abcdef0123456789abcdef"),
	}, admin.Dependencies{
		AdminRead:         db.GlobalTx{},
		AdminWrite:        adminTx,
		GlobalTx:          globalTx,
		Store:             st,
		BannerInvalidator: invalidator,
		LocaleMatcher:     i18n.DefaultMatcher(),
		Now:               func() time.Time { return now },
	})

	created, err := svc.CreateAnnouncement(staffCtx(t), public.CreateAnnouncementInput{
		StaffActorID: uuid.NewV7(),
		Severity:     public.SeverityWarning,
		Locales: map[string]public.LocalizedText{
			i18n.LocaleEnUS: {Title: "Maintenance", Body: "Scheduled window"},
		},
		StartsAt:    now,
		EndsAt:      now.Add(time.Hour),
		AuditReason: "scheduled maintenance banner",
	})
	if err != nil {
		t.Fatalf("CreateAnnouncement: %v", err)
	}
	if adminTx.calls != 1 || globalTx.calls != 0 {
		t.Fatalf("expected AdminWrite tx (calls=%d), not GlobalTx (calls=%d)", adminTx.calls, globalTx.calls)
	}
	if invalidator.count != 1 {
		t.Fatalf("expected banner cache invalidation, got %d", invalidator.count)
	}

	if _, err := svc.DisableAnnouncement(staffCtx(t), created.ID, "maintenance finished early"); err != nil {
		t.Fatalf("DisableAnnouncement: %v", err)
	}
	if adminTx.calls != 2 || invalidator.count != 2 {
		t.Fatalf("expected AdminWrite+invalidation on DisableAnnouncement: tx=%d inv=%d", adminTx.calls, invalidator.count)
	}
}

func TestAdminPaginatedListsAndTimeKeySuppressionCursor(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	pepper := []byte("0123456789abcdef0123456789abcdef")
	st := &fakeAdminStore{
		announcements: []public.Announcement{
			{ID: public.NewAnnouncementID(), Severity: public.SeverityInfo, Locales: map[string]public.LocalizedText{i18n.LocaleEnUS: {Title: "A1", Body: "B1"}}, StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour), Enabled: true, CreatedAt: now},
			{ID: public.NewAnnouncementID(), Severity: public.SeverityInfo, Locales: map[string]public.LocalizedText{i18n.LocaleEnUS: {Title: "A2", Body: "B2"}}, StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour), Enabled: true, CreatedAt: now.Add(-time.Minute)},
		},
		deliveries: []public.DeliveryRecord{
			{ID: public.NewDeliveryID(), Stream: public.StreamTransactional, Status: public.DeliverySent, CreatedAt: now},
			{ID: public.NewDeliveryID(), Stream: public.StreamTransactional, Status: public.DeliveryFailed, CreatedAt: now.Add(-time.Minute)},
		},
		suppressions: []public.SuppressionRecord{
			{RecipientHMAC: domain.RecipientHMAC(pepper, "a@example.com"), Reason: public.SuppressionHardBounce, CreatedAt: now},
			{RecipientHMAC: domain.RecipientHMAC(pepper, "b@example.com"), Reason: public.SuppressionUnsubscribe, CreatedAt: now.Add(-time.Minute)},
		},
	}

	svc := admin.New(admin.Options{SuppressionPepper: pepper}, admin.Dependencies{
		AdminRead:     db.GlobalTx{},
		Store:         st,
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})

	// 1. Announcements pagination & lifecycle filter.
	enabled := true
	annPage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{
		Severities:     []public.Severity{public.SeverityInfo},
		Enabled:        &enabled,
		LifecycleState: domain.LifecycleActive,
		Limit:          1,
		Reason:         "audit active announcements",
	})
	if err != nil || len(annPage.Items) != 1 || annPage.NextPageToken == "" {
		t.Fatalf("unexpected annPage: %+v err=%v", annPage, err)
	}
	if st.lastAnnQ.LifecycleState != domain.LifecycleActive || !st.lastAnnQ.Now.Equal(now) {
		t.Fatalf("unexpected announcements query: %+v", st.lastAnnQ)
	}

	// 2. Deliveries pagination & time range validation.
	from := now.Add(time.Hour)
	to := now
	if _, rangeErr := svc.ListDeliveries(staffCtx(t), public.ListDeliveriesParams{
		CreatedFrom: &from,
		CreatedTo:   &to,
		Reason:      "bad time range",
	}); rangeErr == nil {
		t.Fatal("expected error for invalid CreatedFrom >= CreatedTo")
	}

	delivPage, err := svc.ListDeliveries(staffCtx(t), public.ListDeliveriesParams{
		Streams:        []public.Stream{public.StreamTransactional},
		Statuses:       []public.DeliveryStatus{public.DeliverySent, public.DeliveryFailed},
		RecipientEmail: "a@example.com",
		ErrorCode:      "smtp.timeout",
		Limit:          1,
		Reason:         "inspect deliveries",
	})
	if err != nil || len(delivPage.Items) != 1 || delivPage.NextPageToken == "" {
		t.Fatalf("unexpected delivPage: %+v err=%v", delivPage, err)
	}
	if hex.EncodeToString(st.lastDelivQ.RecipientHMAC) != hex.EncodeToString(domain.RecipientHMAC(pepper, "a@example.com")) {
		t.Fatal("expected recipient_email converted to HMAC")
	}

	// 3. Suppressions TimeKey cursor round-trip & invalid hex rejection.
	supPage, err := svc.ListSuppressions(staffCtx(t), public.ListSuppressionsParams{
		SuppressionReasons: []public.SuppressionReason{public.SuppressionHardBounce},
		Limit:              1,
		Reason:             "inspect suppressions",
	})
	if err != nil || len(supPage.Items) != 1 || supPage.NextPageToken == "" {
		t.Fatalf("unexpected supPage: %+v err=%v", supPage, err)
	}
	// Passing the returned token decodes cursor timestamp + HMAC bytes.
	if _, p2Err := svc.ListSuppressions(staffCtx(t), public.ListSuppressionsParams{
		PageToken: supPage.NextPageToken,
		Limit:     1,
		Reason:    "page 2 suppressions",
	}); p2Err != nil {
		t.Fatalf("page 2 ListSuppressions: %v", p2Err)
	}
	if len(st.lastSupQ.CursorRecipientHMAC) == 0 || st.lastSupQ.CursorTS == nil {
		t.Fatalf("expected decoded TimeKey cursor on page 2, got %+v", st.lastSupQ)
	}

	// Non-hex key inside an otherwise valid TimeKey token MUST fail with CodeInvalidPageToken.
	badHexTok := pagination.EncodeTimeKey(now, "not-valid-hex!!")
	_, err = svc.ListSuppressions(staffCtx(t), public.ListSuppressionsParams{
		PageToken: badHexTok,
		Reason:    "bad cursor",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidPageToken)

	// Negative limits MUST fail with KindInvalidInput / pagination.CodeInvalidLimit on all admin list RPCs.
	_, err = svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{Limit: -1, Reason: "neg"})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListDeliveries(staffCtx(t), public.ListDeliveriesParams{Limit: -1, Reason: "neg"})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListSuppressions(staffCtx(t), public.ListSuppressionsParams{Limit: -1, Reason: "neg"})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
}

func TestListAnnouncementsLifecycleFiltersExcludeDisabledFromActiveAndSupportDisabled(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	en := func(title string) map[string]public.LocalizedText {
		return map[string]public.LocalizedText{i18n.LocaleEnUS: {Title: title, Body: "Body"}}
	}
	activeEnabled := public.Announcement{ID: public.NewAnnouncementID(), Severity: public.SeverityInfo, Locales: en("active-enabled"), StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour), Enabled: true, CreatedAt: now}
	activeDisabled := public.Announcement{ID: public.NewAnnouncementID(), Severity: public.SeverityInfo, Locales: en("active-disabled"), StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour), Enabled: false, CreatedAt: now.Add(-time.Minute)}
	scheduledEnabled := public.Announcement{ID: public.NewAnnouncementID(), Severity: public.SeverityInfo, Locales: en("scheduled-enabled"), StartsAt: now.Add(time.Hour), EndsAt: now.Add(2 * time.Hour), Enabled: true, CreatedAt: now.Add(-2 * time.Minute)}
	scheduledDisabled := public.Announcement{ID: public.NewAnnouncementID(), Severity: public.SeverityInfo, Locales: en("scheduled-disabled"), StartsAt: now.Add(time.Hour), EndsAt: now.Add(2 * time.Hour), Enabled: false, CreatedAt: now.Add(-3 * time.Minute)}
	expiredEnabled := public.Announcement{ID: public.NewAnnouncementID(), Severity: public.SeverityInfo, Locales: en("expired-enabled"), StartsAt: now.Add(-2 * time.Hour), EndsAt: now.Add(-time.Hour), Enabled: true, CreatedAt: now.Add(-4 * time.Minute)}

	st := &fakeAdminStore{
		announcements: []public.Announcement{activeEnabled, activeDisabled, scheduledEnabled, scheduledDisabled, expiredEnabled},
	}
	svc := admin.New(admin.Options{}, admin.Dependencies{
		AdminRead:     db.GlobalTx{},
		Store:         st,
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})

	activePage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{LifecycleState: domain.LifecycleActive, Reason: "check active"})
	if err != nil || len(activePage.Items) != 1 || activePage.Items[0].ID != activeEnabled.ID {
		t.Fatalf("ACTIVE page = (%+v, %v), want only activeEnabled", activePage.Items, err)
	}

	disabledPage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{LifecycleState: domain.LifecycleDisabled, Reason: "check disabled"})
	if err != nil || len(disabledPage.Items) != 2 || disabledPage.Items[0].ID != activeDisabled.ID || disabledPage.Items[1].ID != scheduledDisabled.ID {
		t.Fatalf("DISABLED page = (%+v, %v), want only disabled rows", disabledPage.Items, err)
	}

	scheduledPage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{LifecycleState: domain.LifecycleScheduled, Reason: "check scheduled"})
	if err != nil || len(scheduledPage.Items) != 1 || scheduledPage.Items[0].ID != scheduledEnabled.ID {
		t.Fatalf("SCHEDULED page = (%+v, %v), want only scheduledEnabled", scheduledPage.Items, err)
	}

	expiredPage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{LifecycleState: domain.LifecycleExpired, Reason: "check expired"})
	if err != nil || len(expiredPage.Items) != 1 || expiredPage.Items[0].ID != expiredEnabled.ID {
		t.Fatalf("EXPIRED page = (%+v, %v), want only expiredEnabled", expiredPage.Items, err)
	}
}

func (d *fakeBatchDispatcher) PrepareDefault(_ context.Context, msg public.DefaultEmailMessage) (jobs.BatchItem, error) {
	if d.prepErr != nil {
		return jobs.BatchItem{}, d.prepErr
	}
	d.prepared = append(d.prepared, msg)
	return jobs.BatchItem{}, nil
}

func (d *fakeBatchDispatcher) EnqueueDefault(_ context.Context, msg public.DefaultEmailMessage) error {
	d.batches = append(d.batches, []public.DefaultEmailMessage{msg})
	return nil
}

func (d *fakeBatchDispatcher) EnqueueDefaultBatch(_ context.Context, msgs []public.DefaultEmailMessage) error {
	d.batches = append(d.batches, msgs)
	return nil
}

func (u *fakeAdminUsers) ListUsersByIDsGlobal(_ context.Context, ids []iampub.UserID) (map[iampub.UserID]iampub.User, error) {
	out := make(map[iampub.UserID]iampub.User, len(ids))
	for _, id := range ids {
		if rec, ok := u.byID[id]; ok {
			out[id] = rec
		}
	}
	return out, nil
}

func (a *recordingAuditor) WithAdminAuditScope(ctx context.Context, in authctx.AdminAuditInput, fn func(context.Context) error) error {
	if strings.TrimSpace(in.Reason) == "" {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "audit reason required")
	}
	a.inputs = append(a.inputs, in)
	return fn(ctx)
}

func TestSendOperationalNoticeValidationResolutionBatchAndAudit(t *testing.T) {
	t.Parallel()

	matcher, err := i18n.NewMatcher(i18n.Config{
		DefaultLocale:    i18n.LocaleEnUS,
		SupportedLocales: []string{i18n.LocaleEnUS, i18n.LocaleZhCN, i18n.LocaleZhHK, i18n.LocaleJaJP},
	})
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	pepper := []byte("0123456789abcdef0123456789abcdef")
	disp := &fakeBatchDispatcher{}
	auditor := &recordingAuditor{}
	activeUserID := uuid.NewV7()
	deletedUserID := uuid.NewV7()
	missingUserID := uuid.NewV7()
	users := &fakeAdminUsers{byID: map[iampub.UserID]iampub.User{
		iampub.UserIDFromUUID(activeUserID): {
			ID:              iampub.UserIDFromUUID(activeUserID),
			EmailNormalized: "alice@example.com",
			Status:          iampub.UserActive,
			Locale:          i18n.LocaleJaJP,
		},
		iampub.UserIDFromUUID(deletedUserID): {
			ID:              iampub.UserIDFromUUID(deletedUserID),
			EmailNormalized: "deleted@example.com",
			Status:          iampub.UserDeletedTombstone,
		},
	}}

	svc := admin.New(admin.Options{SuppressionPepper: pepper}, admin.Dependencies{
		Dispatcher:    disp,
		Users:         users,
		StaffAuditor:  auditor,
		LocaleMatcher: matcher,
	})

	staffActor := uuid.NewV7()
	res, err := svc.SendOperationalNotice(staffCtx(t), public.SendOperationalNoticeInput{
		StaffActorID:    staffActor,
		Title:           "Scheduled Upgrade",
		MarkdownBody:    "Maintenance starts at **02:00 UTC**.",
		ActionPath:      "/status",
		ActionLabel:     "View status",
		UserIDs:         []uuid.UUID{activeUserID, deletedUserID, missingUserID},
		RecipientEmails: []string{"ALICE@example.com", "bob@example.com"},
		IdempotencyKey:  "chg-2026-1204-upgrade",
		Reason:          "CHG-2026-1204 planned maintenance notice",
	})
	if err != nil {
		t.Fatalf("SendOperationalNotice: %v", err)
	}
	if res.EnqueuedCount != 2 || res.SkippedCount != 3 {
		t.Fatalf("result = %+v, want enqueued=2 skipped=3", res)
	}
	if len(disp.batches) != 1 || len(disp.batches[0]) != 2 {
		t.Fatalf("expected 1 batch of 2 messages, got %+v", disp.batches)
	}
	msgAlice := disp.batches[0][0]
	msgBob := disp.batches[0][1]
	if msgAlice.ToEmail != "alice@example.com" || msgAlice.Locale != i18n.LocaleJaJP || msgAlice.RecipientUserID == nil || *msgAlice.RecipientUserID != activeUserID {
		t.Fatalf("unexpected alice message: %+v", msgAlice)
	}
	if msgBob.ToEmail != "bob@example.com" || msgBob.Locale != i18n.LocaleEnUS || msgBob.RecipientUserID != nil || msgBob.Category != public.CategoryOperational || msgBob.Mandatory {
		t.Fatalf("unexpected bob message: %+v", msgBob)
	}
	if strings.Contains(msgAlice.DedupKey, "alice@example.com") || !strings.HasPrefix(msgAlice.DedupKey, "admin:op_notice:chg-2026-1204-upgrade:") {
		t.Fatalf("dedup key must be deterministic and PII-free, got %q", msgAlice.DedupKey)
	}
	payload, ok := msgAlice.Payload.(public.OperationalNoticePayload)
	if !ok || payload.TemplateID() != public.TemplateOperationalNoticeV1 || payload.Title != "Scheduled Upgrade" || payload.ActionPath != "/status" {
		t.Fatalf("unexpected operational notice payload: %+v", msgAlice.Payload)
	}
	if len(auditor.inputs) != 1 || auditor.inputs[0].Action != "notifications.operational_notice.send" || auditor.inputs[0].TargetID != "chg-2026-1204-upgrade" {
		t.Fatalf("unexpected audit scope: %+v", auditor.inputs)
	}

	// Reject > 100 recipients.
	tooManyEmails := make([]string, admin.MaxOperationalNoticeRecipients+1)
	for i := range tooManyEmails {
		tooManyEmails[i] = fmt.Sprintf("u%d@example.com", i)
	}
	_, err = svc.SendOperationalNotice(staffCtx(t), public.SendOperationalNoticeInput{
		StaffActorID:    staffActor,
		Title:           "Too Many",
		MarkdownBody:    "Body",
		RecipientEmails: tooManyEmails,
		IdempotencyKey:  "too-many",
		Reason:          "test cap",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	// Reject open-redirect action_path, missing reason, invalid locale, and unconfigured user directory precondition.
	_, err = svc.SendOperationalNotice(staffCtx(t), public.SendOperationalNoticeInput{
		StaffActorID:    staffActor,
		Title:           "Phish",
		MarkdownBody:    "Body",
		ActionPath:      "https://evil.example/phish",
		RecipientEmails: []string{"bob@example.com"},
		IdempotencyKey:  "bad-path",
		Reason:          "test",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	_, err = svc.SendOperationalNotice(staffCtx(t), public.SendOperationalNoticeInput{
		StaffActorID:    staffActor,
		Title:           "No Reason",
		MarkdownBody:    "Body",
		RecipientEmails: []string{"bob@example.com"},
		IdempotencyKey:  "no-reason",
		Reason:          " ",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	svcNoUsers := admin.New(admin.Options{SuppressionPepper: pepper}, admin.Dependencies{
		Dispatcher:    disp,
		StaffAuditor:  auditor,
		LocaleMatcher: matcher,
	})
	_, err = svcNoUsers.SendOperationalNotice(staffCtx(t), public.SendOperationalNoticeInput{
		StaffActorID:   staffActor,
		Title:          "Needs Users",
		MarkdownBody:   "Body",
		UserIDs:        []uuid.UUID{activeUserID},
		IdempotencyKey: "no-users-dir",
		Reason:         "test precondition",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindPrecondition, public.CodePreconditionFailed)
}
