package admin_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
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
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

var (
	_ authctx.TxAdminAuditor = (*fakeTxAdminAuditor)(nil)
	_ authctx.TxAdminAuditor = (*failingAtomicAuditor)(nil)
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
	writeErr      error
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

type fakeTxAdminAuditor struct {
	withScopeCalls int
	txRecords      []authctx.AdminAuditInput
	failRecords    []authctx.AdminAuditInput
	failCauses     []error
	failTxErr      error
}

type rollbackRecordingTx struct {
	store     *fakeAdminStore
	calls     int
	commits   int
	rollbacks int
}

type recordingMetrics struct {
	ports.NopMetricsRecorder
	suppressionEvents int
}

type failingAtomicAuditor struct {
	err          error
	calls        int
	failureCalls int
}

type fakeTxBatchDispatcher struct {
	fakeBatchDispatcher
	txBatches [][]jobs.BatchItem
}

func (r *recordingTx) WithinGlobalTx(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalTx) error) error {
	r.calls++
	return fn(ctx, dbtest.FakeGlobalTx())
}

func (r *recordingTx) WithinGlobalRead(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalReader) error) error {
	return fn(ctx, dbtest.FakeGlobalReader())
}

func (f *fakeBannerInvalidator) InvalidateBannerCache() { f.count++ }

func (f *fakeAdminStore) InsertAnnouncement(_ context.Context, _ db.GlobalExec, ann public.Announcement) (public.Announcement, error) {
	if f.writeErr != nil {
		return public.Announcement{}, f.writeErr
	}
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
	if f.writeErr != nil {
		return public.Announcement{}, f.writeErr
	}
	for i := range f.announcements {
		if f.announcements[i].ID == ann.ID {
			f.announcements[i] = ann
			break
		}
	}
	return ann, nil
}

func (f *fakeAdminStore) DisableAnnouncement(_ context.Context, _ db.GlobalExec, id public.AnnouncementID) (public.Announcement, error) {
	if f.writeErr != nil {
		return public.Announcement{}, f.writeErr
	}
	for i := range f.announcements {
		if f.announcements[i].ID == id {
			f.announcements[i].Enabled = false
			return f.announcements[i], nil
		}
	}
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

func (f *fakeAdminStore) DeleteSuppression(_ context.Context, _ db.GlobalExec, hmacBytes []byte) (bool, error) {
	if f.writeErr != nil {
		return false, f.writeErr
	}
	for i, sup := range f.suppressions {
		if slices.Equal(sup.RecipientHMAC, hmacBytes) {
			f.suppressions = slices.Delete(f.suppressions, i, i+1)
			return true, nil
		}
	}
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
	invalidator := &fakeBannerInvalidator{}

	svc := admin.New(admin.Options{
		SuppressionPepper: []byte("0123456789abcdef0123456789abcdef"),
	}, admin.Dependencies{
		AdminRead:         db.GlobalTx{},
		AdminWrite:        adminTx,
		Store:             st,
		StaffAuditor:      authctx.NewDefaultAdminAuditor(),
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
	if adminTx.calls != 1 {
		t.Fatalf("expected AdminWrite tx (calls=%d)", adminTx.calls)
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
		StaffAuditor:  authctx.NewDefaultAdminAuditor(),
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
		StaffAuditor:  authctx.NewDefaultAdminAuditor(),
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
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, authctx.CodeInvalidAuditReason)

	for _, badReason := range []string{"abc", "bad\x00reason"} {
		_, err = svc.SendOperationalNotice(staffCtx(t), public.SendOperationalNoticeInput{
			StaffActorID:    staffActor,
			Title:           "Bad Reason",
			MarkdownBody:    "Body",
			RecipientEmails: []string{"bob@example.com"},
			IdempotencyKey:  "bad-reason",
			Reason:          badReason,
		})
		_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, authctx.CodeInvalidAuditReason)
	}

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

func (f *fakeTxAdminAuditor) WithAdminAuditScope(ctx context.Context, _ authctx.AdminAuditInput, fn func(context.Context) error) error {
	f.withScopeCalls++
	return fn(ctx)
}

func (f *fakeTxAdminAuditor) RecordStaffAuditGlobalTx(_ context.Context, _ db.GlobalTx, in authctx.AdminAuditInput) (authctx.AdminAuditReceipt, error) {
	f.txRecords = append(f.txRecords, in)
	if f.failTxErr != nil {
		return authctx.AdminAuditReceipt{}, f.failTxErr
	}
	return authctx.AdminAuditReceipt{
		EventID:    uuid.NewV7(),
		Action:     in.Action,
		OccurredAt: time.Now().UTC(),
		Durable:    true,
	}, nil
}

func (f *fakeTxAdminAuditor) RecordStaffAuditFailureBestEffort(_ context.Context, in authctx.AdminAuditInput, cause error) {
	f.failRecords = append(f.failRecords, in)
	f.failCauses = append(f.failCauses, cause)
}

func (r *rollbackRecordingTx) WithinGlobalRead(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalReader) error) error {
	return fn(ctx, dbtest.FakeGlobalReader())
}

func (r *rollbackRecordingTx) WithinGlobalTx(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalTx) error) error {
	r.calls++
	annSnap := slices.Clone(r.store.announcements)
	supSnap := slices.Clone(r.store.suppressions)
	if err := fn(ctx, dbtest.FakeGlobalTx()); err != nil {
		r.rollbacks++
		r.store.announcements = annSnap
		r.store.suppressions = supSnap
		return err
	}
	r.commits++
	return nil
}

func (m *recordingMetrics) RecordSuppression(_ context.Context, _, _ string) {
	m.suppressionEvents++
}

func (a *failingAtomicAuditor) WithAdminAuditScope(ctx context.Context, _ authctx.AdminAuditInput, fn func(context.Context) error) error {
	return fn(ctx)
}

func (a *failingAtomicAuditor) RecordStaffAuditGlobalTx(_ context.Context, _ db.GlobalTx, _ authctx.AdminAuditInput) (authctx.AdminAuditReceipt, error) {
	a.calls++
	if a.err != nil {
		return authctx.AdminAuditReceipt{}, a.err
	}
	return authctx.AdminAuditReceipt{EventID: uuid.NewV7(), Durable: true}, nil
}

func (a *failingAtomicAuditor) RecordStaffAuditFailureBestEffort(_ context.Context, _ authctx.AdminAuditInput, _ error) {
	a.failureCalls++
}

func (f *fakeTxBatchDispatcher) EnqueuePreparedDefaultBatchTx(_ context.Context, _ db.WriteTx, items []jobs.BatchItem) error {
	f.txBatches = append(f.txBatches, append([]jobs.BatchItem(nil), items...))
	return nil
}

func TestAdminMutationsUseAtomicWithinAuditedGlobalTxAndRollbackOnAuditFailure(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	pepper := []byte("0123456789abcdef0123456789abcdef")
	supHMAC := domain.RecipientHMAC(pepper, "bounced@example.com")
	st := &fakeAdminStore{
		suppressions: []public.SuppressionRecord{
			{RecipientHMAC: supHMAC, Reason: public.SuppressionHardBounce, CreatedAt: now},
		},
	}
	tx := &rollbackRecordingTx{store: st}
	txAud := &fakeTxAdminAuditor{}
	invalidator := &fakeBannerInvalidator{}
	metricsRec := &recordingMetrics{}
	disp := &fakeBatchDispatcher{}

	svc := admin.New(admin.Options{SuppressionPepper: pepper}, admin.Dependencies{
		AdminRead:         dbtest.FakeGlobalReader(),
		AdminWrite:        tx,
		Store:             st,
		Dispatcher:        disp,
		StaffAuditor:      txAud,
		Metrics:           metricsRec,
		BannerInvalidator: invalidator,
		LocaleMatcher:     i18n.DefaultMatcher(),
		Now:               func() time.Time { return now },
	})

	ctx := staffCtx(t)
	staffActor := uuid.NewV7()
	locales := map[string]public.LocalizedText{
		i18n.LocaleEnUS: {Title: "Maintenance", Body: "Scheduled window"},
	}

	// 1. All 4 DB mutations commit atomically via TxAdminAuditor without calling WithAdminAuditScope.
	created, err := svc.CreateAnnouncement(ctx, public.CreateAnnouncementInput{
		StaffActorID: staffActor,
		Severity:     public.SeverityWarning,
		Locales:      locales,
		StartsAt:     now,
		EndsAt:       now.Add(time.Hour),
		AuditReason:  "CHG-1001 create maintenance banner",
	})
	if err != nil {
		t.Fatalf("CreateAnnouncement: %v", err)
	}

	updated, err := svc.UpdateAnnouncement(ctx, public.UpdateAnnouncementInput{
		ID:       created.ID,
		Severity: public.SeverityCritical,
		Locales:  locales,
		StartsAt: now,
		EndsAt:   now.Add(2 * time.Hour),
		Enabled:  true,
		Reason:   "CHG-1002 escalate banner severity",
	})
	if err != nil {
		t.Fatalf("UpdateAnnouncement: %v", err)
	}

	if _, disErr := svc.DisableAnnouncement(ctx, updated.ID, "CHG-1003 end maintenance banner"); disErr != nil {
		t.Fatalf("DisableAnnouncement: %v", disErr)
	}

	deleted, err := svc.DeleteSuppression(ctx, "bounced@example.com", "", "CHG-1004 clear verified bounce")
	if err != nil || !deleted {
		t.Fatalf("DeleteSuppression = (%v, %v), want (true, nil)", deleted, err)
	}

	if txAud.withScopeCalls != 0 {
		t.Fatalf("DB mutations must not call WithAdminAuditScope, got %d", txAud.withScopeCalls)
	}
	wantActions := []string{
		"notifications.announcement.create",
		"notifications.announcement.update",
		"notifications.announcement.disable",
		"notifications.suppression.delete",
	}
	if len(txAud.txRecords) != len(wantActions) {
		t.Fatalf("txRecords len = %d, want %d (%+v)", len(txAud.txRecords), len(wantActions), txAud.txRecords)
	}
	for i, wantAction := range wantActions {
		if txAud.txRecords[i].Action != wantAction {
			t.Fatalf("txRecords[%d].Action = %q, want %q", i, txAud.txRecords[i].Action, wantAction)
		}
	}
	if tx.commits != 4 || tx.rollbacks != 0 || invalidator.count != 3 || metricsRec.suppressionEvents != 1 {
		t.Fatalf("unexpected commit/side-effect counts: commits=%d rollbacks=%d inv=%d supMetrics=%d",
			tx.commits, tx.rollbacks, invalidator.count, metricsRec.suppressionEvents)
	}

	// 2. When same-tx audit persistence fails, every mutation rolls back cleanly and skips post-commit side effects.
	st.suppressions = []public.SuppressionRecord{
		{RecipientHMAC: supHMAC, Reason: public.SuppressionHardBounce, CreatedAt: now},
	}
	auditFailErr := errors.New("audit insert failed")
	txAud.failTxErr = auditFailErr

	if _, err := svc.CreateAnnouncement(ctx, public.CreateAnnouncementInput{
		StaffActorID: staffActor,
		Severity:     public.SeverityInfo,
		Locales:      locales,
		StartsAt:     now,
		EndsAt:       now.Add(time.Hour),
		AuditReason:  "CHG-2001 rollback create",
	}); !errors.Is(err, auditFailErr) {
		t.Fatalf("CreateAnnouncement audit fail err = %v, want %v", err, auditFailErr)
	}
	if len(st.announcements) != 1 {
		t.Fatalf("expected CreateAnnouncement rollback to keep 1 announcement, got %d", len(st.announcements))
	}

	if _, err := svc.UpdateAnnouncement(ctx, public.UpdateAnnouncementInput{
		ID:       created.ID,
		Severity: public.SeverityInfo,
		Locales:  locales,
		StartsAt: now,
		EndsAt:   now.Add(3 * time.Hour),
		Enabled:  true,
		Reason:   "CHG-2002 rollback update",
	}); !errors.Is(err, auditFailErr) {
		t.Fatalf("UpdateAnnouncement audit fail err = %v, want %v", err, auditFailErr)
	}
	if st.announcements[0].Enabled {
		t.Fatal("expected UpdateAnnouncement rollback to preserve enabled=false")
	}

	st.announcements[0].Enabled = true
	if _, err := svc.DisableAnnouncement(ctx, created.ID, "CHG-2003 rollback disable"); !errors.Is(err, auditFailErr) {
		t.Fatalf("DisableAnnouncement audit fail err = %v, want %v", err, auditFailErr)
	}
	if !st.announcements[0].Enabled {
		t.Fatal("expected DisableAnnouncement rollback to preserve enabled=true")
	}

	if _, err := svc.DeleteSuppression(ctx, "bounced@example.com", "", "CHG-2004 rollback delete"); !errors.Is(err, auditFailErr) {
		t.Fatalf("DeleteSuppression audit fail err = %v, want %v", err, auditFailErr)
	}
	if len(st.suppressions) != 1 {
		t.Fatalf("expected DeleteSuppression rollback to preserve suppression row, got %d", len(st.suppressions))
	}
	if tx.rollbacks != 4 || invalidator.count != 3 || metricsRec.suppressionEvents != 1 || len(txAud.failRecords) != 0 {
		t.Fatalf("audit failure rollback violated invariants: rollbacks=%d inv=%d supMetrics=%d failRecords=%d",
			tx.rollbacks, invalidator.count, metricsRec.suppressionEvents, len(txAud.failRecords))
	}

	// 3. When the store write itself fails inside the tx, RecordStaffAuditGlobalTx is skipped and failure audit fires best-effort.
	txAud.failTxErr = nil
	txRecordsBeforeStoreErr := len(txAud.txRecords)
	st.writeErr = errors.New("db write error")
	if _, err := svc.DisableAnnouncement(ctx, created.ID, "CHG-3001 db write failure"); !errors.Is(err, st.writeErr) {
		t.Fatalf("expected store error %v, got %v", st.writeErr, err)
	}
	if len(txAud.txRecords) != txRecordsBeforeStoreErr || len(txAud.failRecords) != 1 || txAud.failRecords[0].Action != "notifications.announcement.disable" {
		t.Fatalf("expected best-effort failure audit without tx audit record, got txDelta=%d failRecords=%+v",
			len(txAud.txRecords)-txRecordsBeforeStoreErr, txAud.failRecords)
	}
	st.writeErr = nil

	// 4. SendOperationalNotice falls back to WithAdminAuditScope when dispatcher does not support tx batching.
	if _, err := svc.SendOperationalNotice(ctx, public.SendOperationalNoticeInput{
		StaffActorID:    staffActor,
		Title:           "Maintenance",
		MarkdownBody:    "Scheduled update.",
		RecipientEmails: []string{"ops@example.com"},
		IdempotencyKey:  "chg-4001",
		Reason:          "CHG-4001 send notice",
	}); err != nil {
		t.Fatalf("SendOperationalNotice: %v", err)
	}
	if txAud.withScopeCalls != 1 {
		t.Fatalf("expected SendOperationalNotice fallback to use WithAdminAuditScope (1 call), got %d", txAud.withScopeCalls)
	}
}

func TestSendOperationalNoticeUsesAtomicAuditedGlobalTxWhenTxDispatcherAvailable(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	auditErr := errors.New("audit insert failed")
	st := &fakeAdminStore{}
	adminTx := &recordingTx{}
	invalidator := &fakeBannerInvalidator{}
	auditor := &failingAtomicAuditor{err: auditErr}
	disp := &fakeTxBatchDispatcher{}

	svc := admin.New(admin.Options{
		SuppressionPepper: []byte("0123456789abcdef0123456789abcdef"),
	}, admin.Dependencies{
		AdminRead:         dbtest.FakeGlobalReader(),
		AdminWrite:        adminTx,
		Store:             st,
		Dispatcher:        disp,
		StaffAuditor:      auditor,
		BannerInvalidator: invalidator,
		LocaleMatcher:     i18n.DefaultMatcher(),
		Now:               func() time.Time { return now },
	})

	_, err := svc.SendOperationalNotice(staffCtx(t), public.SendOperationalNoticeInput{
		StaffActorID:    uuid.NewV7(),
		Title:           "Notice",
		MarkdownBody:    "Body",
		RecipientEmails: []string{"bob@example.com"},
		IdempotencyKey:  "atomic-op-notice-1",
		Reason:          "audit atomicity check",
	})
	if !errors.Is(err, auditErr) {
		t.Fatalf("SendOperationalNotice err = %v, want %v", err, auditErr)
	}
	if len(disp.txBatches) != 1 || len(disp.txBatches[0]) != 1 {
		t.Fatalf("expected SendOperationalNotice to enqueue inside atomic GlobalTx, got txBatches=%d legacyBatches=%d", len(disp.txBatches), len(disp.batches))
	}
	if auditor.calls != 1 || adminTx.calls != 1 {
		t.Fatalf("expected 1 atomic audited global tx, got auditor.calls=%d adminTx.calls=%d", auditor.calls, adminTx.calls)
	}
}

func TestAdminFailsClosedWhenStaffAuditorOrAdminPoolsUnconfigured(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	st := &fakeAdminStore{}
	adminTx := &recordingTx{}
	disp := &fakeBatchDispatcher{}
	ctx := staffCtx(t)
	staffActor := uuid.NewV7()
	locales := map[string]public.LocalizedText{
		i18n.LocaleEnUS: {Title: "Maintenance", Body: "Scheduled window"},
	}

	// 1. Nil StaffAuditor MUST fail closed on every staff read and mutation (never silently default).
	noAuditor := admin.New(admin.Options{
		SuppressionPepper: []byte("0123456789abcdef0123456789abcdef"),
	}, admin.Dependencies{
		AdminRead:     dbtest.FakeGlobalReader(),
		AdminWrite:    adminTx,
		Store:         st,
		Dispatcher:    disp,
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})

	_, err := noAuditor.CreateAnnouncement(ctx, public.CreateAnnouncementInput{
		StaffActorID: staffActor,
		Severity:     public.SeverityInfo,
		Locales:      locales,
		StartsAt:     now,
		EndsAt:       now.Add(time.Hour),
		AuditReason:  "audit missing test",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)

	_, err = noAuditor.UpdateAnnouncement(ctx, public.UpdateAnnouncementInput{
		ID:       public.NewAnnouncementID(),
		Severity: public.SeverityInfo,
		Locales:  locales,
		StartsAt: now,
		EndsAt:   now.Add(time.Hour),
		Enabled:  true,
		Reason:   "audit missing test",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)

	_, err = noAuditor.DisableAnnouncement(ctx, public.NewAnnouncementID(), "audit missing test")
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)

	_, err = noAuditor.ListAnnouncements(ctx, public.ListAnnouncementsParams{Reason: "audit missing test"})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)

	_, err = noAuditor.ListDeliveries(ctx, public.ListDeliveriesParams{Reason: "audit missing test"})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)

	_, err = noAuditor.ListSuppressions(ctx, public.ListSuppressionsParams{Reason: "audit missing test"})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)

	_, err = noAuditor.DeleteSuppression(ctx, "bounced@example.com", "", "audit missing test")
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)

	_, err = noAuditor.SendOperationalNotice(ctx, public.SendOperationalNoticeInput{
		StaffActorID:    staffActor,
		Title:           "Notice",
		MarkdownBody:    "Body",
		RecipientEmails: []string{"ops@example.com"},
		IdempotencyKey:  "no-auditor-1",
		Reason:          "audit missing test",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
	if adminTx.calls != 0 || len(st.announcements) != 0 || len(disp.batches) != 0 {
		t.Fatalf("nil StaffAuditor must not execute side effects: tx=%d anns=%d batches=%d", adminTx.calls, len(st.announcements), len(disp.batches))
	}

	// 2. Nil AdminRead/AdminWrite MUST fail closed without downgrading to any tenant pool.
	noPools := admin.New(admin.Options{
		SuppressionPepper: []byte("0123456789abcdef0123456789abcdef"),
	}, admin.Dependencies{
		Store:         st,
		StaffAuditor:  authctx.NewDefaultAdminAuditor(),
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})

	_, err = noPools.ListAnnouncements(ctx, public.ListAnnouncementsParams{Reason: "missing read pool"})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
	_, err = noPools.ListDeliveries(ctx, public.ListDeliveriesParams{Reason: "missing read pool"})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
	_, err = noPools.ListSuppressions(ctx, public.ListSuppressionsParams{Reason: "missing read pool"})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
	_, err = noPools.CreateAnnouncement(ctx, public.CreateAnnouncementInput{
		StaffActorID: staffActor,
		Severity:     public.SeverityInfo,
		Locales:      locales,
		StartsAt:     now,
		EndsAt:       now.Add(time.Hour),
		AuditReason:  "missing write pool",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
	_, err = noPools.DeleteSuppression(ctx, "bounced@example.com", "", "missing write pool")
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
}
