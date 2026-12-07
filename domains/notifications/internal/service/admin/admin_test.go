package admin_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/notiftest"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/admin"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

type fakeBatchDispatcher struct {
	prepared []public.DefaultEmailMessage
	batches  [][]public.DefaultEmailMessage
	prepErr  error
}

type fakeTxBatchDispatcher struct {
	fakeBatchDispatcher
	txBatches [][]jobs.BatchItem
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

func (f *fakeTxBatchDispatcher) EnqueuePreparedDefaultBatchTx(_ context.Context, _ db.WriteTx, items []jobs.BatchItem) error {
	f.txBatches = append(f.txBatches, append([]jobs.BatchItem(nil), items...))
	return nil
}

func staffCtx(t *testing.T) context.Context {
	t.Helper()
	return authctxtest.WithStaff(t.Context(), uuid.Nil(), "")
}

func TestAdminWriteUsesAdminWriterAndInvalidatesBannerCache(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	adminTx := &dbtest.FakeGlobalTransactor{}
	invalidator := &notiftest.FakeBannerInvalidator{}

	svc := admin.New(admin.Options{
		SuppressionPepper: notiftest.TestPepper(),
	}, admin.Dependencies{
		AdminRead:         dbtest.FakeGlobalReader(),
		AdminWrite:        adminTx,
		Store:             st,
		StaffAuditor:      authctx.NewDefaultAdminAuditor(),
		BannerInvalidator: invalidator,
		LocaleMatcher:     i18n.DefaultMatcher(),
		Now:               func() time.Time { return now },
	})

	created, err := svc.CreateAnnouncement(
		staffCtx(t),
		notiftest.TestCreateAnnouncementInput(
			uuid.NewV7(),
			public.SeverityWarning,
			"Maintenance",
			"Scheduled window",
			now,
			now.Add(time.Hour),
			"scheduled maintenance banner",
		),
	)
	if err != nil {
		t.Fatalf("CreateAnnouncement: %v", err)
	}
	if adminTx.GlobalCalls != 1 {
		t.Fatalf("expected AdminWrite tx (calls=%d)", adminTx.GlobalCalls)
	}
	if invalidator.Count() != 1 {
		t.Fatalf("expected banner cache invalidation, got %d", invalidator.Count())
	}

	if _, err := svc.DisableAnnouncement(staffCtx(t), created.ID, "maintenance finished early"); err != nil {
		t.Fatalf("DisableAnnouncement: %v", err)
	}
	if adminTx.GlobalCalls != 2 || invalidator.Count() != 2 {
		t.Fatalf("expected AdminWrite+invalidation on DisableAnnouncement: tx=%d inv=%d", adminTx.GlobalCalls, invalidator.Count())
	}
}

func TestAdminPaginatedListsAndTimeKeySuppressionCursor(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	pepper := notiftest.TestPepper()
	hmacA := domain.RecipientHMAC(pepper, "a@example.com")
	hmacB := domain.RecipientHMAC(pepper, "b@example.com")

	st := notiftest.NewMemStore()
	st.SeedAnnouncements(
		notiftest.TestAnnouncement(public.SeverityInfo, "A1", "B1", now.Add(-time.Hour), now.Add(time.Hour), now),
		notiftest.TestAnnouncement(public.SeverityInfo, "A2", "B2", now.Add(-time.Hour), now.Add(time.Hour), now.Add(-time.Minute)),
	)
	st.SeedDeliveries(
		public.DeliveryRecord{ID: public.NewDeliveryID(), Stream: public.StreamTransactional, RecipientHMAC: hmacA, Status: public.DeliverySent, ErrorCode: "smtp.timeout", CreatedAt: now},
		public.DeliveryRecord{ID: public.NewDeliveryID(), Stream: public.StreamTransactional, RecipientHMAC: hmacA, Status: public.DeliveryFailed, ErrorCode: "smtp.timeout", CreatedAt: now.Add(-time.Minute)},
	)
	st.SeedSuppressions(
		public.SuppressionRecord{RecipientHMAC: hmacA, Reason: public.SuppressionHardBounce, CreatedAt: now},
		public.SuppressionRecord{RecipientHMAC: hmacB, Reason: public.SuppressionHardBounce, CreatedAt: now.Add(-time.Minute)},
	)

	svc := admin.New(admin.Options{SuppressionPepper: pepper}, admin.Dependencies{
		AdminRead:     dbtest.FakeGlobalReader(),
		Store:         st,
		StaffAuditor:  authctx.NewDefaultAdminAuditor(),
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})

	// 1. Announcements pagination, staff guard & lifecycle filter.
	_, err := svc.ListAnnouncements(t.Context(), public.ListAnnouncementsParams{Limit: 1})
	_ = apperrtest.RequireCode(t, err, authctx.CodeUnauthenticated)
	_, err = svc.ListDeliveries(t.Context(), public.ListDeliveriesParams{Limit: 1})
	_ = apperrtest.RequireCode(t, err, authctx.CodeUnauthenticated)
	_, err = svc.ListSuppressions(t.Context(), public.ListSuppressionsParams{Limit: 1})
	_ = apperrtest.RequireCode(t, err, authctx.CodeUnauthenticated)

	enabled := true
	annPage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{
		Severities:     []public.Severity{public.SeverityInfo},
		Enabled:        &enabled,
		LifecycleState: domain.LifecycleActive,
		Limit:          1,
	})
	if err != nil || len(annPage.Items) != 1 || annPage.NextPageToken == "" {
		t.Fatalf("unexpected annPage: %+v err=%v", annPage, err)
	}
	if lastAnnQ := st.LastAnnouncementsQuery(); lastAnnQ.LifecycleState != domain.LifecycleActive || !lastAnnQ.Now.Equal(now) {
		t.Fatalf("unexpected announcements query: %+v", lastAnnQ)
	}

	// 2. Deliveries pagination & time range validation.
	from := now.Add(time.Hour)
	to := now
	if _, rangeErr := svc.ListDeliveries(staffCtx(t), public.ListDeliveriesParams{
		CreatedFrom: &from,
		CreatedTo:   &to,
	}); rangeErr == nil {
		t.Fatal("expected error for invalid CreatedFrom >= CreatedTo")
	}

	delivPage, err := svc.ListDeliveries(staffCtx(t), public.ListDeliveriesParams{
		Streams:        []public.Stream{public.StreamTransactional},
		Statuses:       []public.DeliveryStatus{public.DeliverySent, public.DeliveryFailed},
		RecipientEmail: "a@example.com",
		ErrorCode:      "smtp.timeout",
		Limit:          1,
	})
	if err != nil || len(delivPage.Items) != 1 || delivPage.NextPageToken == "" {
		t.Fatalf("unexpected delivPage: %+v err=%v", delivPage, err)
	}
	if hex.EncodeToString(st.LastDeliveriesQuery().RecipientHMAC) != hex.EncodeToString(hmacA) {
		t.Fatal("expected recipient_email converted to HMAC")
	}

	// 3. Suppressions TimeKey cursor round-trip & invalid hex rejection.
	supPage, err := svc.ListSuppressions(staffCtx(t), public.ListSuppressionsParams{
		SuppressionReasons: []public.SuppressionReason{public.SuppressionHardBounce},
		Limit:              1,
	})
	if err != nil || len(supPage.Items) != 1 || supPage.NextPageToken == "" {
		t.Fatalf("unexpected supPage: %+v err=%v", supPage, err)
	}
	// Passing the returned token decodes cursor timestamp + HMAC bytes.
	if _, p2Err := svc.ListSuppressions(staffCtx(t), public.ListSuppressionsParams{
		PageToken: supPage.NextPageToken,
		Limit:     1,
	}); p2Err != nil {
		t.Fatalf("page 2 ListSuppressions: %v", p2Err)
	}
	if lastSupQ := st.LastSuppressionsQuery(); len(lastSupQ.CursorRecipientHMAC) == 0 || lastSupQ.CursorTS == nil {
		t.Fatalf("expected decoded TimeKey cursor on page 2, got %+v", lastSupQ)
	}

	// Non-hex key inside an otherwise valid TimeKey token MUST fail with CodeInvalidPageToken.
	badHexTok := pagination.EncodeTimeKey(now, "not-valid-hex!!")
	_, err = svc.ListSuppressions(staffCtx(t), public.ListSuppressionsParams{
		PageToken: badHexTok,
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidPageToken)

	// Negative limits MUST fail with KindInvalidInput / pagination.CodeInvalidLimit on all admin list RPCs.
	_, err = svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{Limit: -1})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListDeliveries(staffCtx(t), public.ListDeliveriesParams{Limit: -1})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListSuppressions(staffCtx(t), public.ListSuppressionsParams{Limit: -1})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
}

func TestListAnnouncementsLifecycleFiltersExcludeDisabledFromActiveAndSupportDisabled(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	activeEnabled := notiftest.TestAnnouncement(public.SeverityInfo, "active-enabled", "Body", now.Add(-time.Hour), now.Add(time.Hour), now)
	activeDisabled := notiftest.TestAnnouncement(public.SeverityInfo, "active-disabled", "Body", now.Add(-time.Hour), now.Add(time.Hour), now.Add(-time.Minute))
	activeDisabled.Enabled = false
	scheduledEnabled := notiftest.TestAnnouncement(public.SeverityInfo, "scheduled-enabled", "Body", now.Add(time.Hour), now.Add(2*time.Hour), now.Add(-2*time.Minute))
	scheduledDisabled := notiftest.TestAnnouncement(public.SeverityInfo, "scheduled-disabled", "Body", now.Add(time.Hour), now.Add(2*time.Hour), now.Add(-3*time.Minute))
	scheduledDisabled.Enabled = false
	expiredEnabled := notiftest.TestAnnouncement(public.SeverityInfo, "expired-enabled", "Body", now.Add(-2*time.Hour), now.Add(-time.Hour), now.Add(-4*time.Minute))

	st := notiftest.NewMemStore()
	st.SeedAnnouncements(activeEnabled, activeDisabled, scheduledEnabled, scheduledDisabled, expiredEnabled)

	svc := admin.New(admin.Options{}, admin.Dependencies{
		AdminRead:     dbtest.FakeGlobalReader(),
		Store:         st,
		StaffAuditor:  authctx.NewDefaultAdminAuditor(),
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})

	activePage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{LifecycleState: domain.LifecycleActive})
	if err != nil || len(activePage.Items) != 1 || activePage.Items[0].ID != activeEnabled.ID {
		t.Fatalf("ACTIVE page = (%+v, %v), want only activeEnabled", activePage.Items, err)
	}

	disabledPage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{LifecycleState: domain.LifecycleDisabled})
	if err != nil || len(disabledPage.Items) != 2 || disabledPage.Items[0].ID != activeDisabled.ID || disabledPage.Items[1].ID != scheduledDisabled.ID {
		t.Fatalf("DISABLED page = (%+v, %v), want only disabled rows", disabledPage.Items, err)
	}

	scheduledPage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{LifecycleState: domain.LifecycleScheduled})
	if err != nil || len(scheduledPage.Items) != 1 || scheduledPage.Items[0].ID != scheduledEnabled.ID {
		t.Fatalf("SCHEDULED page = (%+v, %v), want only scheduledEnabled", scheduledPage.Items, err)
	}

	expiredPage, err := svc.ListAnnouncements(staffCtx(t), public.ListAnnouncementsParams{LifecycleState: domain.LifecycleExpired})
	if err != nil || len(expiredPage.Items) != 1 || expiredPage.Items[0].ID != expiredEnabled.ID {
		t.Fatalf("EXPIRED page = (%+v, %v), want only expiredEnabled", expiredPage.Items, err)
	}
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
	pepper := notiftest.TestPepper()
	disp := &fakeBatchDispatcher{}
	auditor := &authctxtest.FakeAdminAuditor{RequireReason: true}
	activeUserID := uuid.NewV7()
	deletedUserID := uuid.NewV7()
	missingUserID := uuid.NewV7()
	users := notiftest.NewFakeDirectoryReader(
		iampub.User{
			ID:              iampub.UserIDFromUUID(activeUserID),
			EmailNormalized: "alice@example.com",
			Status:          iampub.UserActive,
			Locale:          i18n.LocaleJaJP,
		},
		iampub.User{
			ID:              iampub.UserIDFromUUID(deletedUserID),
			EmailNormalized: "deleted@example.com",
			Status:          iampub.UserDeletedTombstone,
		},
	)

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
	auditInputs := auditor.Inputs()
	if len(auditInputs) != 1 || auditInputs[0].Action != "notifications.operational_notice.send" || auditInputs[0].TargetID != "chg-2026-1204-upgrade" {
		t.Fatalf("unexpected audit scope: %+v", auditInputs)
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

func TestAdminMutationsUseAtomicWithinAuditedGlobalTxAndRollbackOnAuditFailure(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	pepper := notiftest.TestPepper()
	supHMAC := domain.RecipientHMAC(pepper, "bounced@example.com")
	st := notiftest.NewMemStore()
	st.SeedSuppressions(public.SuppressionRecord{
		RecipientHMAC: supHMAC,
		Reason:        public.SuppressionHardBounce,
		CreatedAt:     now,
	})

	tx := st.NewRollbackTransactor()
	txAud := &authctxtest.FakeTxAdminAuditor{}
	invalidator := &notiftest.FakeBannerInvalidator{}
	metricsRec := &notiftest.RecordingMetrics{}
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
	locales := notiftest.TestAnnouncementLocales("Maintenance", "Scheduled window")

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

	if txAud.ScopeCalls() != 0 {
		t.Fatalf("DB mutations must not call WithAdminAuditScope, got %d", txAud.ScopeCalls())
	}
	wantActions := []string{
		"notifications.announcement.create",
		"notifications.announcement.update",
		"notifications.announcement.disable",
		"notifications.suppression.delete",
	}
	txRecords := txAud.TxInputs()
	if len(txRecords) != len(wantActions) {
		t.Fatalf("txRecords len = %d, want %d (%+v)", len(txRecords), len(wantActions), txRecords)
	}
	for i, wantAction := range wantActions {
		if txRecords[i].Action != wantAction {
			t.Fatalf("txRecords[%d].Action = %q, want %q", i, txRecords[i].Action, wantAction)
		}
	}
	if tx.Committed != 4 || tx.RolledBack != 0 || invalidator.Count() != 3 || metricsRec.SuppressionEvents() != 1 {
		t.Fatalf("unexpected commit/side-effect counts: commits=%d rollbacks=%d inv=%d supMetrics=%d",
			tx.Committed, tx.RolledBack, invalidator.Count(), metricsRec.SuppressionEvents())
	}

	// 2. When same-tx audit persistence fails, every mutation rolls back cleanly and skips post-commit side effects.
	st.SeedSuppressions(public.SuppressionRecord{
		RecipientHMAC: supHMAC,
		Reason:        public.SuppressionHardBounce,
		CreatedAt:     now,
	})
	auditFailErr := errors.New("audit insert failed")
	txAud.TxErr = auditFailErr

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
	if len(st.Announcements()) != 1 {
		t.Fatalf("expected CreateAnnouncement rollback to keep 1 announcement, got %d", len(st.Announcements()))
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
	if st.Announcements()[0].Enabled {
		t.Fatal("expected UpdateAnnouncement rollback to preserve enabled=false")
	}

	reEnabled := st.Announcements()[0]
	reEnabled.Enabled = true
	st.SeedAnnouncements(reEnabled)
	if _, err := svc.DisableAnnouncement(ctx, created.ID, "CHG-2003 rollback disable"); !errors.Is(err, auditFailErr) {
		t.Fatalf("DisableAnnouncement audit fail err = %v, want %v", err, auditFailErr)
	}
	if !st.Announcements()[0].Enabled {
		t.Fatal("expected DisableAnnouncement rollback to preserve enabled=true")
	}

	if _, err := svc.DeleteSuppression(ctx, "bounced@example.com", "", "CHG-2004 rollback delete"); !errors.Is(err, auditFailErr) {
		t.Fatalf("DeleteSuppression audit fail err = %v, want %v", err, auditFailErr)
	}
	if len(st.Suppressions()) != 1 {
		t.Fatalf("expected DeleteSuppression rollback to preserve suppression row, got %d", len(st.Suppressions()))
	}
	if tx.RolledBack != 4 || invalidator.Count() != 3 || metricsRec.SuppressionEvents() != 1 || txAud.FailureCalls() != 0 {
		t.Fatalf("audit failure rollback violated invariants: rollbacks=%d inv=%d supMetrics=%d failRecords=%d",
			tx.RolledBack, invalidator.Count(), metricsRec.SuppressionEvents(), txAud.FailureCalls())
	}

	// 3. When the store write itself fails inside the tx, RecordStaffAuditGlobalTx is skipped and failure audit fires best-effort.
	txAud.TxErr = nil
	txRecordsBeforeStoreErr := txAud.TxCalls()
	writeErr := errors.New("db write error")
	st.SetWriteErr(writeErr)
	if _, err := svc.DisableAnnouncement(ctx, created.ID, "CHG-3001 db write failure"); !errors.Is(err, writeErr) {
		t.Fatalf("expected store error %v, got %v", writeErr, err)
	}
	failRecords := txAud.FailureInputs()
	if txAud.TxCalls() != txRecordsBeforeStoreErr || len(failRecords) != 1 || failRecords[0].Action != "notifications.announcement.disable" {
		t.Fatalf("expected best-effort failure audit without tx audit record, got txDelta=%d failRecords=%+v",
			txAud.TxCalls()-txRecordsBeforeStoreErr, failRecords)
	}
	st.SetWriteErr(nil)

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
	if txAud.ScopeCalls() != 1 {
		t.Fatalf("expected SendOperationalNotice fallback to use WithAdminAuditScope (1 call), got %d", txAud.ScopeCalls())
	}
}

func TestSendOperationalNoticeUsesAtomicAuditedGlobalTxWhenTxDispatcherAvailable(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	auditErr := errors.New("audit insert failed")
	st := notiftest.NewMemStore()
	adminTx := &dbtest.FakeGlobalTransactor{}
	invalidator := &notiftest.FakeBannerInvalidator{}
	auditor := &authctxtest.FakeTxAdminAuditor{TxErr: auditErr}
	disp := &fakeTxBatchDispatcher{}

	svc := admin.New(admin.Options{
		SuppressionPepper: notiftest.TestPepper(),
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
	if auditor.TxCalls() != 1 || adminTx.GlobalCalls != 1 {
		t.Fatalf("expected 1 atomic audited global tx, got auditor.TxCalls=%d adminTx.GlobalCalls=%d", auditor.TxCalls(), adminTx.GlobalCalls)
	}
}

func TestAdminFailsClosedWhenStaffAuditorOrAdminPoolsUnconfigured(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	adminTx := &dbtest.FakeGlobalTransactor{}
	disp := &fakeBatchDispatcher{}
	ctx := staffCtx(t)
	staffActor := uuid.NewV7()
	locales := notiftest.TestAnnouncementLocales("Maintenance", "Scheduled window")

	// 1. Nil StaffAuditor MUST fail closed on every staff read and mutation (never silently default).
	noAuditor := admin.New(admin.Options{
		SuppressionPepper: notiftest.TestPepper(),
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

	// Routine staff reads succeed without StaffAuditor (audited via edge WideEvent rather than WORM DB writes).
	if _, listErr := noAuditor.ListAnnouncements(ctx, public.ListAnnouncementsParams{}); listErr != nil {
		t.Fatalf("ListAnnouncements should not require StaffAuditor: %v", listErr)
	}
	if _, listErr := noAuditor.ListDeliveries(ctx, public.ListDeliveriesParams{}); listErr != nil {
		t.Fatalf("ListDeliveries should not require StaffAuditor: %v", listErr)
	}
	if _, listErr := noAuditor.ListSuppressions(ctx, public.ListSuppressionsParams{}); listErr != nil {
		t.Fatalf("ListSuppressions should not require StaffAuditor: %v", listErr)
	}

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
	if adminTx.GlobalCalls != 0 || len(st.Announcements()) != 0 || len(disp.batches) != 0 {
		t.Fatalf("nil StaffAuditor must not execute side effects: tx=%d anns=%d batches=%d", adminTx.GlobalCalls, len(st.Announcements()), len(disp.batches))
	}

	// 2. Nil AdminRead/AdminWrite MUST fail closed without downgrading to any tenant pool.
	noPools := admin.New(admin.Options{
		SuppressionPepper: notiftest.TestPepper(),
	}, admin.Dependencies{
		Store:         st,
		StaffAuditor:  authctx.NewDefaultAdminAuditor(),
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})

	_, err = noPools.ListAnnouncements(ctx, public.ListAnnouncementsParams{})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
	_, err = noPools.ListDeliveries(ctx, public.ListDeliveriesParams{})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
	_, err = noPools.ListSuppressions(ctx, public.ListSuppressionsParams{})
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
