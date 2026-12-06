package email_test

import (
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/notiftest"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/email"
	"github.com/felinics/memoh/v2/domains/notifications/internal/templates"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type customPromoPayload struct {
	Code string `json:"code"`
}

func (customPromoPayload) TemplateID() string { return "custom.promo.v1" }

func newTestEmailService(
	t *testing.T,
	st *notiftest.MemStore,
	prov notifspi.EmailProvider,
	nowFn func() time.Time,
	extraTemplates []notifspi.TemplateSpec,
	extraCats []notifspi.CategorySpec,
	limiter redis.RateLimiter,
) (*email.Service, *jobstest.FakeEnqueuer) {
	t.Helper()
	rend, err := templates.NewRenderer(templates.Options{
		FrontendBaseURL: "https://app.example.com",
		ExtraTemplates:  extraTemplates,
	})
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}
	cats, err := domain.NewCategoryRegistry(extraCats...)
	if err != nil {
		t.Fatalf("NewCategoryRegistry: %v", err)
	}
	enq := &jobstest.FakeEnqueuer{}
	svc := email.New(email.Options{
		StreamSenders: map[string]string{
			string(public.StreamCriticalAuth):      "auth@example.com",
			string(public.StreamTransactional):     "noreply@example.com",
			string(public.StreamOperationalDigest): "updates@example.com",
		},
		PublicBaseURL:                "https://api.example.com",
		FrontendBaseURL:              "https://app.example.com",
		SuppressionPepper:            notiftest.TestPepper(),
		UnsubscribeSecret:            notiftest.TestUnsubscribeSecret(),
		UnsubscribeRateLimitPerIP:    2,
		UnsubscribeRateLimitPerToken: 2,
		UnsubscribeRateLimitWindow:   time.Minute,
		ProviderName:                 "smtp",
	}, email.Dependencies{
		GlobalTx:          &dbtest.FakeGlobalTransactor{},
		GlobalExec:        dbtest.FakeGlobalExec(),
		GlobalRead:        dbtest.FakeGlobalReader(),
		Store:             st,
		Enqueuer:          enq,
		Provider:          prov,
		Templates:         rend,
		Categories:        cats,
		Limiter:           limiter,
		LocaleMatcher:     i18n.DefaultMatcher(),
		JobPayloadKeyring: notiftest.TestKeyring(t),
		Now:               nowFn,
	})
	return svc, enq
}

func TestDefaultEmailCooldownRollbackAndFrontendVsPublicURL(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	prov := notiftest.NewFakeEmailProvider()
	prov.SetFailure(1, errors.New("smtp 421 temporary"))
	svc, enq := newTestEmailService(t, st, prov, func() time.Time { return now }, nil, nil, nil)

	if err := svc.EnqueueDefault(t.Context(), public.DefaultEmailMessage{
		DedupKey:    "invite:1",
		ToEmail:     "Alice@Example.com",
		Category:    public.CategoryTeam,
		Locale:      "en-US",
		CooldownKey: "cd:invite:alice",
		CooldownTTL: 10 * time.Minute,
		Payload:     notiftest.TestTeamInvitedPayload("Acme", "Bob", "/teams/invites/inv_1"),
	}); err != nil {
		t.Fatalf("EnqueueDefault: %v", err)
	}
	if len(enq.Items) != 1 {
		t.Fatalf("enqueued = %d, want 1", len(enq.Items))
	}
	args := notiftest.MustDefaultArgs(t, enq.Items[0].Args)

	// Attempt 1 fails transiently: MUST release dedup AND delete cooldown!
	if err := svc.ProcessDefaultEmailJob(t.Context(), args); err == nil {
		t.Fatal("expected transient provider error on attempt 1")
	}
	if deleted := st.DeletedCooldownKeys(); !slices.Contains(deleted, "cd:invite:alice") {
		t.Fatalf("expected DeleteCooldown rollback on transient failure, got %v", deleted)
	}

	// Attempt 2 succeeds because cooldown was rolled back!
	if err := svc.ProcessDefaultEmailJob(t.Context(), args); err != nil {
		t.Fatalf("retry attempt 2 failed: %v", err)
	}
	sent := prov.Sent()
	if len(sent) != 1 {
		t.Fatalf("sent = %d, want 1", len(sent))
	}
	msg := sent[0]
	if msg.From != "updates@example.com" {
		t.Fatalf("From = %q, want updates@example.com", msg.From)
	}
	if !strings.Contains(msg.HTMLBody, "https://app.example.com/teams/invites/inv_1") {
		t.Fatalf("expected FrontendBaseURL in CTA link, got HTML: %s", msg.HTMLBody)
	}
	if !strings.HasPrefix(msg.UnsubscribeURL, "https://api.example.com/webhooks/v1/unsubscribe/") {
		t.Fatalf("expected PublicBaseURL in UnsubscribeURL, got %q", msg.UnsubscribeURL)
	}

	// A distinct trigger sharing the same cooldown key MUST now be dropped.
	item2, err := svc.PrepareDefault(t.Context(), public.DefaultEmailMessage{
		DedupKey:    "invite:2",
		ToEmail:     "Alice@Example.com",
		Category:    public.CategoryTeam,
		Locale:      "en-US",
		CooldownKey: "cd:invite:alice",
		CooldownTTL: 10 * time.Minute,
		Payload:     notiftest.TestTeamInvitedPayload("Acme", "Bob", "/teams/invites/inv_2"),
	})
	if err != nil {
		t.Fatalf("PrepareDefault invite:2: %v", err)
	}
	args2 := notiftest.MustDefaultArgs(t, item2.Args)
	ctxWithTags, bag := telemetry.WithDiagnosticTags(t.Context())
	if err := svc.ProcessDefaultEmailJob(ctxWithTags, args2); err != nil {
		t.Fatalf("cooldown drop call errored: %v", err)
	}
	if len(prov.Sent()) != 1 {
		t.Fatalf("expected second distinct trigger to be dropped by cooldown, sent=%d", len(prov.Sent()))
	}
	if got := bag.Snapshot()["skip_reason"]; got != "cooldown_dropped" {
		t.Fatalf("diagnostic skip_reason = %q, want cooldown_dropped", got)
	}
}

func TestEffectivePreferenceInheritanceAndMandatoryStream(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	prov := notiftest.NewFakeEmailProvider()
	svc, enq := newTestEmailService(t, st, prov, func() time.Time { return now }, nil, nil, nil)

	userID := uuid.NewV7()
	teamID := uuid.NewV7()

	// Disable TEAM email globally.
	_, _ = st.UpsertPreference(t.Context(), dbtest.FakeGlobalExec(), userID, uuid.Nil(), public.CategoryTeam, map[string]bool{
		public.ChannelEmail: false,
		public.ChannelInApp: true,
	}, now)

	// Send with scopeTeamID (no team override yet) -> inherits global false -> skipped!
	if err := svc.EnqueueDefault(t.Context(), public.DefaultEmailMessage{
		DedupKey:        "pref:1",
		RecipientUserID: &userID,
		ScopeTeamID:     &teamID,
		ToEmail:         "user@example.com",
		Category:        public.CategoryTeam,
		Payload:         notiftest.TestTeamInvitedPayload("T", "I", "/teams/invites/1"),
	}); err != nil {
		t.Fatalf("EnqueueDefault: %v", err)
	}
	ctxWithTags, bag := telemetry.WithDiagnosticTags(t.Context())
	if err := svc.ProcessDefaultEmailJob(ctxWithTags, notiftest.MustDefaultArgs(t, enq.Items[0].Args)); err != nil {
		t.Fatalf("ProcessDefaultEmailJob: %v", err)
	}
	if len(prov.Sent()) != 0 {
		t.Fatalf("expected email suppressed by global pref inheritance, sent=%d", len(prov.Sent()))
	}
	if got := bag.Snapshot()["skip_reason"]; got != "preference_disabled" {
		t.Fatalf("skip_reason = %q, want preference_disabled", got)
	}

	// Team override re-enables email -> delivered!
	_, _ = st.UpsertPreference(t.Context(), dbtest.FakeGlobalExec(), userID, teamID, public.CategoryTeam, map[string]bool{
		public.ChannelEmail: true,
		public.ChannelInApp: true,
	}, now)
	if err := svc.ProcessDefaultEmailJob(t.Context(), notiftest.MustDefaultArgs(t, enq.Items[0].Args)); err != nil {
		t.Fatalf("ProcessDefaultEmailJob after team override: %v", err)
	}
	if len(prov.Sent()) != 1 {
		t.Fatalf("expected email delivered after team override, sent=%d", len(prov.Sent()))
	}

	// Mandatory email routes onto StreamTransactional and omits UnsubscribeURL.
	if err := svc.EnqueueDefault(t.Context(), public.DefaultEmailMessage{
		DedupKey:        "mandatory:1",
		RecipientUserID: &userID,
		ToEmail:         "user@example.com",
		Category:        public.CategoryServiceMandatory,
		Payload:         notiftest.TestOperationalNoticePayload("Mandatory Notice", "Important", "", ""),
	}); err != nil {
		t.Fatalf("EnqueueDefault mandatory: %v", err)
	}
	if err := svc.ProcessDefaultEmailJob(t.Context(), notiftest.MustDefaultArgs(t, enq.Items[1].Args)); err != nil {
		t.Fatalf("ProcessDefaultEmailJob mandatory: %v", err)
	}
	sent := prov.Sent()
	if len(sent) != 2 || sent[1].From != "noreply@example.com" || sent[1].UnsubscribeURL != "" {
		t.Fatalf("unexpected mandatory send: %+v", sent[1])
	}
	deliveries := st.Deliveries()
	if deliveries[len(deliveries)-1].Stream != public.StreamTransactional {
		t.Fatalf("stream = %q, want %q", deliveries[len(deliveries)-1].Stream, public.StreamTransactional)
	}
}

func TestTerminalDeliveryFailureAndCriticalHardBounceProbe(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	prov := notiftest.NewFakeEmailProvider()
	svc, _ := newTestEmailService(t, st, prov, func() time.Time { return now }, nil, nil, nil)

	kr := notiftest.TestKeyring(t)

	// Record terminal FAILED delivery for OnDiscard.
	if err := svc.RecordCriticalDeliveryFailed(t.Context(), ports.CriticalEmailJobArgs{
		DedupKey:   "otp:fail",
		Locale:     "en-US",
		TemplateID: public.TemplateAuthOTPV1,
		Envelope:   notiftest.SealEmailPayload(t, kr, public.TemplateAuthOTPV1, "otp:fail", "secret@example.com", []byte(`{"code":"123456","valid_minutes":10}`)),
	}, apperr.New(apperr.KindDependency, "smtp.timeout", "raw secret@example.com details")); err != nil {
		t.Fatalf("RecordCriticalDeliveryFailed: %v", err)
	}
	deliveries := st.Deliveries()
	if len(deliveries) != 1 || deliveries[0].Status != public.DeliveryFailed || deliveries[0].ErrorCode != "smtp.timeout" {
		t.Fatalf("unexpected failed delivery record: %+v", deliveries)
	}
	if deliveries[0].RecipientMasked != "s***@example.com" {
		t.Fatalf("RecipientMasked = %q, want s***@example.com", deliveries[0].RecipientMasked)
	}

	// OnDiscard MUST still record a terminal FAILED delivery row even if opening the sealed envelope fails.
	if err := svc.RecordCriticalDeliveryFailed(t.Context(), ports.CriticalEmailJobArgs{
		DedupKey:   "otp:unseal-fail",
		Locale:     "en-US",
		TemplateID: public.TemplateAuthOTPV1,
	}, errors.New("corrupt envelope")); err != nil {
		t.Fatalf("RecordCriticalDeliveryFailed with unopenable envelope: %v", err)
	}
	deliveries = st.Deliveries()
	if len(deliveries) != 2 || deliveries[1].Status != public.DeliveryFailed || len(deliveries[1].RecipientHMAC) == 0 || deliveries[1].RecipientMasked == "" {
		t.Fatalf("expected fallback FAILED delivery row when envelope cannot be opened, got %+v", deliveries)
	}

	// Expired critical email records expired skip_reason and does not send.
	ctxWithTags, bag := telemetry.WithDiagnosticTags(t.Context())
	if err := svc.ProcessCriticalEmailJob(ctxWithTags, ports.CriticalEmailJobArgs{
		DedupKey:   "otp:expired",
		Locale:     "en-US",
		ExpiresAt:  now.Add(-time.Second),
		TemplateID: public.TemplateAuthOTPV1,
		Envelope:   notiftest.SealEmailPayload(t, kr, public.TemplateAuthOTPV1, "otp:expired", "alice@example.com", []byte(`{"code":"123456","valid_minutes":10}`)),
	}); err != nil {
		t.Fatalf("ProcessCriticalEmailJob expired: %v", err)
	}
	if got := bag.Snapshot()["skip_reason"]; got != "expired" {
		t.Fatalf("skip_reason = %q, want expired", got)
	}

	// Invalid payload returns jobs.Cancel so River discards without pointless retries.
	err := svc.ProcessCriticalEmailJob(t.Context(), ports.CriticalEmailJobArgs{
		DedupKey:   "otp:bad",
		Locale:     "en-US",
		ExpiresAt:  now.Add(time.Minute),
		TemplateID: "unknown.template.v99",
		Envelope:   notiftest.SealEmailPayload(t, kr, "unknown.template.v99", "otp:bad", "alice@example.com", []byte(`{}`)),
	})
	if !jobs.IsCancel(err) {
		t.Fatalf("expected jobs.Cancel on unregistered template, got %v", err)
	}
}

func TestOneClickUnsubscribeRateLimitAndSuppressionClear(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	prov := notiftest.NewFakeEmailProvider()
	limiter := redis.NewMemoryRateLimiterWithClock(func() time.Time { return now })
	svc, _ := newTestEmailService(t, st, prov, func() time.Time { return now }, nil, nil, limiter)

	// External (non-account) unsubscribe inserts UNSUBSCRIBE suppression.
	tok, err := svc.MintUnsubscribeToken(nil, nil, public.CategoryOperational, "ext@example.com")
	if err != nil {
		t.Fatalf("MintUnsubscribeToken: %v", err)
	}
	if uErr := svc.HandleOneClickUnsubscribe(t.Context(), tok, "203.0.113.10"); uErr != nil {
		t.Fatalf("HandleOneClickUnsubscribe external: %v", uErr)
	}
	sup, ok, _ := st.GetSuppression(t.Context(), dbtest.FakeGlobalReader(), svc.RecipientHMAC("ext@example.com"))
	if !ok || sup.Reason != public.SuppressionUnsubscribe {
		t.Fatalf("expected UNSUBSCRIBE suppression, got ok=%v rec=%+v", ok, sup)
	}

	// ClearUnsubscribeSuppressionTx deletes UNSUBSCRIBE suppression cleanly.
	if cErr := svc.ClearUnsubscribeSuppressionTx(t.Context(), dbtest.FakeGlobalTx(), "ext@example.com"); cErr != nil {
		t.Fatalf("ClearUnsubscribeSuppressionTx: %v", cErr)
	}
	if _, stillExists, _ := st.GetSuppression(t.Context(), dbtest.FakeGlobalReader(), svc.RecipientHMAC("ext@example.com")); stillExists {
		t.Fatal("expected UNSUBSCRIBE suppression to be cleared")
	}

	// HARD_BOUNCE is NEVER cleared by ClearUnsubscribeSuppressionTx.
	if rErr := svc.RecordSuppression(t.Context(), "bounce@example.com", public.SuppressionHardBounce); rErr != nil {
		t.Fatalf("RecordSuppression: %v", rErr)
	}
	if cErr := svc.ClearUnsubscribeSuppressionTx(t.Context(), dbtest.FakeGlobalTx(), "bounce@example.com"); cErr != nil {
		t.Fatalf("ClearUnsubscribeSuppressionTx hard bounce: %v", cErr)
	}
	if _, stillExists, _ := st.GetSuppression(t.Context(), dbtest.FakeGlobalReader(), svc.RecipientHMAC("bounce@example.com")); !stillExists {
		t.Fatal("HARD_BOUNCE suppression must not be cleared by ClearUnsubscribeSuppressionTx")
	}

	// Account holder unsubscribe preserves in_app=true & custom channels while turning email=false.
	uid := uuid.NewV7()
	_, _ = st.UpsertPreference(t.Context(), dbtest.FakeGlobalExec(), uid, uuid.Nil(), public.CategoryTeam, map[string]bool{
		public.ChannelEmail: true,
		public.ChannelInApp: true,
		"slack":             true,
	}, now)
	acctTok, err := svc.MintUnsubscribeToken(&uid, nil, public.CategoryTeam, "acct@example.com")
	if err != nil {
		t.Fatalf("MintUnsubscribeToken account: %v", err)
	}
	if acctErr := svc.HandleOneClickUnsubscribe(t.Context(), acctTok, "203.0.113.10"); acctErr != nil {
		t.Fatalf("HandleOneClickUnsubscribe account: %v", acctErr)
	}
	pref, ok, _ := st.GetPreference(t.Context(), dbtest.FakeGlobalReader(), uid, uuid.Nil(), public.CategoryTeam)
	if !ok || pref.Channels[public.ChannelEmail] || !pref.Channels[public.ChannelInApp] || !pref.Channels["slack"] {
		t.Fatalf("unexpected account unsubscribe preference state: %+v", pref)
	}

	// 3rd call from same IP within window exceeds limit (2/min) -> KindRateLimited!
	err = svc.HandleOneClickUnsubscribe(t.Context(), acctTok, "203.0.113.10")
	_ = apperrtest.RequireError(t, err, apperr.KindRateLimited, "")

	// Split 3-step webhook flow (CheckUnsubscribeRateLimit -> VerifyUnsubscribeToken -> ApplyVerifiedUnsubscribe).
	splitTok, err := svc.MintUnsubscribeToken(nil, nil, public.CategoryOperational, "split@example.com")
	if err != nil {
		t.Fatalf("MintUnsubscribeToken split: %v", err)
	}
	if rlErr := svc.CheckUnsubscribeRateLimit(t.Context(), splitTok, "198.51.100.20"); rlErr != nil {
		t.Fatalf("CheckUnsubscribeRateLimit: %v", rlErr)
	}
	claims, err := svc.VerifyUnsubscribeToken(splitTok)
	if err != nil || claims.Email != "split@example.com" {
		t.Fatalf("VerifyUnsubscribeToken = (%+v, %v)", claims, err)
	}
	if applyErr := svc.ApplyVerifiedUnsubscribe(t.Context(), claims); applyErr != nil {
		t.Fatalf("ApplyVerifiedUnsubscribe: %v", applyErr)
	}
	if supRec, found, _ := st.GetSuppression(t.Context(), dbtest.FakeGlobalReader(), svc.RecipientHMAC("split@example.com")); !found || supRec.Reason != public.SuppressionUnsubscribe {
		t.Fatalf("expected UNSUBSCRIBE suppression from split flow, got found=%v rec=%+v", found, supRec)
	}
}

func TestProviderRateLimitAndCancelPreserveClassificationAfterRollback(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	rlErr := apperr.New(apperr.KindRateLimited, "provider.rate_limited", "rate limited").WithRetryAfter(15 * time.Second)
	prov := notiftest.NewFakeEmailProvider()
	prov.SetFailure(1, rlErr)
	svc, _ := newTestEmailService(t, st, prov, func() time.Time { return now }, nil, nil, nil)

	item, err := svc.PrepareDefault(t.Context(), public.DefaultEmailMessage{
		DedupKey:    "rl:1",
		ToEmail:     "alice@example.com",
		Category:    public.CategoryOperational,
		Locale:      public.LocaleEnUS,
		CooldownKey: "cd:rl:1",
		CooldownTTL: 5 * time.Minute,
		Payload:     notiftest.TestOperationalNoticePayload("Notice", "Body", "", ""),
	})
	if err != nil {
		t.Fatalf("PrepareDefault: %v", err)
	}

	sendErr := svc.ProcessDefaultEmailJob(t.Context(), notiftest.MustDefaultArgs(t, item.Args))
	ae := apperrtest.RequireError(t, sendErr, apperr.KindRateLimited, "provider.rate_limited")
	if ae.RetryAfter != 15*time.Second {
		t.Fatalf("expected RetryAfter=15s, got %v", ae.RetryAfter)
	}
	if deleted := st.DeletedCooldownKeys(); !slices.Contains(deleted, "cd:rl:1") {
		t.Fatalf("expected cooldown rolled back on rate-limited send, got %v", deleted)
	}

	// Permanent provider cancel error also rolls back claims and preserves jobs.IsCancel.
	prov.SetFailure(1, jobs.Cancel(errors.New("550 5.1.1 user unknown")))
	cancelErr := svc.ProcessDefaultEmailJob(t.Context(), notiftest.MustDefaultArgs(t, item.Args))
	if !jobs.IsCancel(cancelErr) {
		t.Fatalf("expected preserved jobs.Cancel from provider, got %v", cancelErr)
	}
}

func TestCustomSPITemplateAndCategoryAndBatchedCleanup(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	st.SetPurgeCounts(4, 5, 6)
	prov := notiftest.NewFakeEmailProvider()

	customSpec := notifspi.TemplateSpec{
		ID:      "custom.promo.v1",
		Channel: notifspi.TemplateChannelEmail,
		DecodeJSON: func(raw []byte) (any, error) {
			var p customPromoPayload
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			return p, nil
		},
		Render: func(_ string, raw any) (notifspi.RenderedTemplate, error) {
			p, ok := raw.(customPromoPayload)
			if !ok {
				return notifspi.RenderedTemplate{}, errors.New("unexpected payload type")
			}
			return notifspi.RenderedTemplate{
				Subject:  "Promo " + p.Code,
				TextBody: "Code " + p.Code,
				HTMLBody: "<table><tr><td>" + p.Code + "</td></tr></table>",
			}, nil
		},
	}
	customCat := notifspi.CategorySpec{
		Category:            public.Category("MARKETING_CUSTOM"),
		Mandatory:           false,
		DefaultEmailEnabled: true,
		DefaultInAppEnabled: false,
	}

	svc, enq := newTestEmailService(t, st, prov, func() time.Time { return now }, []notifspi.TemplateSpec{customSpec}, []notifspi.CategorySpec{customCat}, nil)
	if err := svc.EnqueueDefault(t.Context(), public.DefaultEmailMessage{
		DedupKey: "promo:1",
		ToEmail:  "vip@example.com",
		Category: public.Category("MARKETING_CUSTOM"),
		Payload:  customPromoPayload{Code: "SAVE20"},
	}); err != nil {
		t.Fatalf("EnqueueDefault custom SPI: %v", err)
	}
	if err := svc.ProcessDefaultEmailJob(t.Context(), notiftest.MustDefaultArgs(t, enq.Items[0].Args)); err != nil {
		t.Fatalf("ProcessDefaultEmailJob custom SPI: %v", err)
	}
	if sent := prov.Sent(); len(sent) != 1 || sent[0].Subject != "Promo SAVE20" {
		t.Fatalf("unexpected custom SPI delivery: %+v", sent)
	}

	// Batched cleanup respects batchLimit across all 3 tables.
	n1, err := svc.PurgeOperationalStateBatch(t.Context(), now, 10)
	if err != nil || n1 != 10 {
		t.Fatalf("first batch = (%d, %v), want (10, nil)", n1, err)
	}
	n2, err := svc.PurgeOperationalStateBatch(t.Context(), now, 10)
	if err != nil || n2 != 5 {
		t.Fatalf("second batch = (%d, %v), want (5, nil)", n2, err)
	}
	n3, err := svc.PurgeOperationalStateBatch(t.Context(), now, 10)
	if err != nil || n3 != 0 {
		t.Fatalf("third batch = (%d, %v), want (0, nil)", n3, err)
	}
}

func TestRecordDeliveryFeedbackUpdatesStatusAndSuppressesViaAdminWriter(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	st.SeedDeliveries(
		public.DeliveryRecord{ID: public.NewDeliveryID(), ProviderMessageID: "msg-delivered", Status: public.DeliverySent},
		public.DeliveryRecord{ID: public.NewDeliveryID(), ProviderMessageID: "msg-soft-bounce", Status: public.DeliverySent},
		public.DeliveryRecord{ID: public.NewDeliveryID(), ProviderMessageID: "msg-hard-bounce", Status: public.DeliverySent},
		public.DeliveryRecord{ID: public.NewDeliveryID(), ProviderMessageID: "msg-complaint", Status: public.DeliverySent},
	)

	adminWriter := dbtest.NewFakeTransactor()
	globalTx := dbtest.NewFakeTransactor()
	pepper := notiftest.TestPepper()
	svc := email.New(email.Options{
		SuppressionPepper: pepper,
	}, email.Dependencies{
		AdminWriter: adminWriter,
		GlobalTx:    globalTx,
		Store:       st,
		Now:         func() time.Time { return now },
	})

	// 1. DELIVERED updates status without creating suppression.
	if err := svc.RecordDeliveryFeedback(t.Context(), notifspi.DeliveryFeedback{
		Provider:          "webhook-provider",
		ProviderMessageID: "msg-delivered",
		RecipientEmail:    "ok@example.com",
		Status:            public.DeliveryDelivered,
		OccurredAt:        now,
	}); err != nil {
		t.Fatalf("DELIVERED feedback failed: %v", err)
	}
	deliveries := st.Deliveries()
	if deliveries[0].Status != public.DeliveryDelivered || len(st.Suppressions()) != 0 {
		t.Fatalf("unexpected DELIVERED state: deliv=%+v sups=%+v", deliveries[0], st.Suppressions())
	}

	// 2. Soft BOUNCED updates status and error_code without suppressing recipient.
	if err := svc.RecordDeliveryFeedback(t.Context(), notifspi.DeliveryFeedback{
		Provider:          "webhook-provider",
		ProviderMessageID: "msg-soft-bounce",
		RecipientEmail:    "soft@example.com",
		Status:            public.DeliveryBounced,
		HardBounce:        false,
		ErrorCode:         "mailbox_full",
		OccurredAt:        now,
	}); err != nil {
		t.Fatalf("soft BOUNCED feedback failed: %v", err)
	}
	deliveries = st.Deliveries()
	if deliveries[1].Status != public.DeliveryBounced || deliveries[1].ErrorCode != "mailbox_full" || len(st.Suppressions()) != 0 {
		t.Fatalf("unexpected soft bounce state: deliv=%+v sups=%+v", deliveries[1], st.Suppressions())
	}

	// 3. Hard BOUNCED updates status AND upserts HARD_BOUNCE suppression via RecipientHMAC.
	if err := svc.RecordDeliveryFeedback(t.Context(), notifspi.DeliveryFeedback{
		Provider:          "webhook-provider",
		ProviderMessageID: "msg-hard-bounce",
		RecipientEmail:    "Hard@Example.com",
		Status:            public.DeliveryBounced,
		HardBounce:        true,
		ErrorCode:         "user_unknown",
		OccurredAt:        now,
	}); err != nil {
		t.Fatalf("hard BOUNCED feedback failed: %v", err)
	}
	hardKey := hex.EncodeToString(domain.RecipientHMAC(pepper, "hard@example.com"))
	deliveries = st.Deliveries()
	sups := st.Suppressions()
	if deliveries[2].Status != public.DeliveryBounced || sups[hardKey].Reason != public.SuppressionHardBounce {
		t.Fatalf("unexpected hard bounce state: deliv=%+v sup=%+v", deliveries[2], sups[hardKey])
	}

	// 4. Hard BOUNCED with empty RecipientEmail updates delivery cleanly without creating a suppression row.
	if err := svc.RecordDeliveryFeedback(t.Context(), notifspi.DeliveryFeedback{
		Provider:          "webhook-provider",
		ProviderMessageID: "msg-hard-bounce",
		Status:            public.DeliveryBounced,
		HardBounce:        true,
		OccurredAt:        now,
	}); err != nil {
		t.Fatalf("hard BOUNCED without email failed: %v", err)
	}
	if len(st.Suppressions()) != 1 {
		t.Fatalf("expected 1 suppression after empty-email hard bounce, got %d", len(st.Suppressions()))
	}

	// 5. COMPLAINED updates status AND upserts SPAM_COMPLAINT suppression.
	if err := svc.RecordDeliveryFeedback(t.Context(), notifspi.DeliveryFeedback{
		Provider:          "webhook-provider",
		ProviderMessageID: "msg-complaint",
		RecipientEmail:    "spam@example.com",
		Status:            public.DeliveryComplained,
		OccurredAt:        now,
	}); err != nil {
		t.Fatalf("COMPLAINED feedback failed: %v", err)
	}
	spamKey := hex.EncodeToString(domain.RecipientHMAC(pepper, "spam@example.com"))
	deliveries = st.Deliveries()
	sups = st.Suppressions()
	if deliveries[3].Status != public.DeliveryComplained || sups[spamKey].Reason != public.SuppressionSpamComplaint {
		t.Fatalf("unexpected complaint state: deliv=%+v sup=%+v", deliveries[3], sups[spamKey])
	}

	// Verify all feedback writes ran on AdminWriter (role_admin_rw), NOT GlobalTx.
	if adminWriter.GlobalCalls != 5 || globalTx.GlobalCalls != 0 {
		t.Fatalf("expected all 5 feedback writes on AdminWriter (got admin=%d global=%d)", adminWriter.GlobalCalls, globalTx.GlobalCalls)
	}

	// 6. Invalid status and empty identifiers fail fast with KindInvalidInput.
	if err := svc.RecordDeliveryFeedback(t.Context(), notifspi.DeliveryFeedback{
		ProviderMessageID: "msg-delivered",
		Status:            public.DeliveryQueued,
	}); err == nil {
		t.Fatal("expected unsupported feedback status QUEUED to fail")
	}
	if err := svc.RecordDeliveryFeedback(t.Context(), notifspi.DeliveryFeedback{
		Status: public.DeliveryDelivered,
	}); err == nil {
		t.Fatal("expected feedback with neither provider_message_id nor recipient_email to fail")
	}

	// 7. Missing AdminWriter MUST fail closed and never silently fall back to GlobalTx (role_app_tenant).
	svcNoAdmin := email.New(email.Options{
		SuppressionPepper: pepper,
	}, email.Dependencies{
		GlobalTx: globalTx,
		Store:    st,
		Now:      func() time.Time { return now },
	})
	err := svcNoAdmin.RecordDeliveryFeedback(t.Context(), notifspi.DeliveryFeedback{
		Provider:          "webhook-provider",
		ProviderMessageID: "msg-delivered",
		Status:            public.DeliveryDelivered,
		OccurredAt:        now,
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
	if globalTx.GlobalCalls != 0 {
		t.Fatalf("RecordDeliveryFeedback must not fall back to GlobalTx, got %d calls", globalTx.GlobalCalls)
	}
}

func TestEnqueueDefaultBatchRendersOperationalNoticeAndEnqueuesAtomically(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	prov := notiftest.NewFakeEmailProvider()
	svc, enq := newTestEmailService(t, st, prov, func() time.Time { return now }, nil, nil, nil)

	notice := notiftest.TestOperationalNoticePayload("Planned Maintenance", "Routine **maintenance** at `02:00 UTC`.", "/status", "Check Status")
	msgs := []public.DefaultEmailMessage{
		{
			DedupKey: "admin:op_notice:k1:a",
			ToEmail:  "alice@example.com",
			Locale:   public.LocaleEnUS,
			Category: public.CategoryOperational,
			Payload:  notice,
		},
		{
			DedupKey:  "admin:op_notice:k1:b",
			ToEmail:   "bob@example.com",
			Locale:    public.LocaleZhCN,
			Category:  public.CategoryServiceMandatory,
			Mandatory: true,
			Payload:   notice,
		},
	}
	if err := svc.EnqueueDefaultBatch(t.Context(), msgs); err != nil {
		t.Fatalf("EnqueueDefaultBatch: %v", err)
	}
	if len(enq.Items) != 2 {
		t.Fatalf("enqueued batch len = %d, want 2", len(enq.Items))
	}
	for _, item := range enq.Items {
		if err := svc.ProcessDefaultEmailJob(t.Context(), notiftest.MustDefaultArgs(t, item.Args)); err != nil {
			t.Fatalf("ProcessDefaultEmailJob: %v", err)
		}
	}
	sent := prov.Sent()
	if len(sent) != 2 {
		t.Fatalf("sent = %d, want 2", len(sent))
	}
	if sent[0].UnsubscribeURL == "" || sent[1].UnsubscribeURL != "" {
		t.Fatalf("expected non-mandatory email to include UnsubscribeURL and mandatory to omit it: %+v", sent)
	}
}

func TestSealedJobArgsNeverLeakPlaintextPIIOrBearersAndEnforceAAD(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	prov := notiftest.NewFakeEmailProvider()
	svc, _ := newTestEmailService(t, st, prov, func() time.Time { return now }, nil, nil, nil)

	const (
		secretEmail = "victim.sensitive@example.com"
		otpCode     = "849201"
		verifyCode  = "731945"
		cancelURL   = "https://api.example.com/email-change/cancel#mc_ecc_super_secret_token"
		inviteToken = "mc_inv_super_secret_invite_token"
		invitePath  = "/teams/invites/" + inviteToken
	)

	// 1. Critical OTP job args must never contain plaintext email or OTP code in marshaled JSON.
	otpItem, err := svc.PrepareCritical(t.Context(), public.CriticalMessage{
		DedupKey:  "otp:seal:1",
		ToEmail:   secretEmail,
		Locale:    public.LocaleEnUS,
		ExpiresAt: now.Add(10 * time.Minute),
		Payload:   notiftest.TestOTPPayload(otpCode, 10),
	})
	if err != nil {
		t.Fatalf("PrepareCritical(OTP): %v", err)
	}
	otpRaw, err := json.Marshal(otpItem.Args)
	if err != nil {
		t.Fatalf("marshal CriticalEmailJobArgs(OTP): %v", err)
	}
	for _, secret := range []string{secretEmail, otpCode} {
		if strings.Contains(string(otpRaw), secret) {
			t.Fatalf("marshaled CriticalEmailJobArgs(OTP) leaked %q: %s", secret, string(otpRaw))
		}
	}

	// 2. Critical EmailChange job args must never contain plaintext email, verify code, or cancel URL.
	changeItem, err := svc.PrepareCritical(t.Context(), public.CriticalMessage{
		DedupKey:  "email-change:seal:1",
		ToEmail:   secretEmail,
		Locale:    public.LocaleEnUS,
		ExpiresAt: now.Add(15 * time.Minute),
		Payload: public.EmailChangeConfirmPayload{
			VerifyCode:     kcrypto.NewBearer(verifyCode),
			NewEmailMasked: "n***@example.com",
			ValidMinutes:   15,
			CancelURL:      kcrypto.NewBearer(cancelURL),
		},
	})
	if err != nil {
		t.Fatalf("PrepareCritical(EmailChange): %v", err)
	}
	changeRaw, err := json.Marshal(changeItem.Args)
	if err != nil {
		t.Fatalf("marshal CriticalEmailJobArgs(EmailChange): %v", err)
	}
	for _, secret := range []string{secretEmail, verifyCode, cancelURL, "mc_ecc_super_secret_token"} {
		if strings.Contains(string(changeRaw), secret) {
			t.Fatalf("marshaled CriticalEmailJobArgs(EmailChange) leaked %q: %s", secret, string(changeRaw))
		}
	}

	// 3. Critical SecurityAlert with CancelURL must never leak email or cancel URL.
	alertItem, err := svc.PrepareCritical(t.Context(), public.CriticalMessage{
		DedupKey:  "sec-alert:seal:1",
		ToEmail:   secretEmail,
		Locale:    public.LocaleEnUS,
		ExpiresAt: now.Add(time.Hour),
		Payload: public.SecurityAlertPayload{
			AlertKind:     public.SecurityAlertEmailChangeRequested,
			OccurredAtUTC: now.Format(time.RFC3339),
			CancelURL:     kcrypto.NewBearer(cancelURL),
		},
	})
	if err != nil {
		t.Fatalf("PrepareCritical(SecurityAlert): %v", err)
	}
	alertRaw, err := json.Marshal(alertItem.Args)
	if err != nil {
		t.Fatalf("marshal CriticalEmailJobArgs(SecurityAlert): %v", err)
	}
	for _, secret := range []string{secretEmail, cancelURL, "mc_ecc_super_secret_token"} {
		if strings.Contains(string(alertRaw), secret) {
			t.Fatalf("marshaled CriticalEmailJobArgs(SecurityAlert) leaked %q: %s", secret, string(alertRaw))
		}
	}

	// 4. Default TeamInvited job args must never leak email or invite token.
	invItem, err := svc.PrepareDefault(t.Context(), public.DefaultEmailMessage{
		DedupKey: "invite:seal:1",
		ToEmail:  secretEmail,
		Category: public.CategoryTeam,
		Locale:   public.LocaleEnUS,
		Payload:  notiftest.TestTeamInvitedPayload("Acme", "Alice", invitePath),
	})
	if err != nil {
		t.Fatalf("PrepareDefault(TeamInvited): %v", err)
	}
	invRaw, err := json.Marshal(invItem.Args)
	if err != nil {
		t.Fatalf("marshal DefaultEmailJobArgs(TeamInvited): %v", err)
	}
	for _, secret := range []string{secretEmail, inviteToken, invitePath} {
		if strings.Contains(string(invRaw), secret) {
			t.Fatalf("marshaled DefaultEmailJobArgs(TeamInvited) leaked %q: %s", secret, string(invRaw))
		}
	}

	// 5. Round-trip through JSON (simulating river_job.args storage) still delivers full rendered emails!
	var decodedOTP ports.CriticalEmailJobArgs
	if err := json.Unmarshal(otpRaw, &decodedOTP); err != nil {
		t.Fatalf("unmarshal CriticalEmailJobArgs(OTP): %v", err)
	}
	if err := svc.ProcessCriticalEmailJob(t.Context(), decodedOTP); err != nil {
		t.Fatalf("ProcessCriticalEmailJob(OTP): %v", err)
	}
	var decodedInv ports.DefaultEmailJobArgs
	if err := json.Unmarshal(invRaw, &decodedInv); err != nil {
		t.Fatalf("unmarshal DefaultEmailJobArgs(TeamInvited): %v", err)
	}
	if err := svc.ProcessDefaultEmailJob(t.Context(), decodedInv); err != nil {
		t.Fatalf("ProcessDefaultEmailJob(TeamInvited): %v", err)
	}
	sent := prov.Sent()
	if len(sent) != 2 {
		t.Fatalf("sent = %d, want 2", len(sent))
	}
	if sent[0].To != secretEmail || !strings.Contains(sent[0].TextBody, otpCode) {
		t.Fatalf("OTP delivery did not restore recipient/code: %+v", sent[0])
	}
	if sent[1].To != secretEmail || !strings.Contains(sent[1].HTMLBody, invitePath) {
		t.Fatalf("Invite delivery did not restore recipient/action path: %+v", sent[1])
	}

	// 6. Tampering AAD-bound DedupKey fails decryption with jobs.Cancel.
	tampered := decodedOTP
	tampered.DedupKey = "otp:seal:tampered"
	if err := svc.ProcessCriticalEmailJob(t.Context(), tampered); !jobs.IsCancel(err) {
		t.Fatalf("expected jobs.Cancel on AAD-tampered DedupKey, got %v", err)
	}
}

func TestDefaultEmailPreferenceCheckUsesActorReadAndFailsClosedWithoutRunner(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := notiftest.NewMemStore()
	prov := notiftest.NewFakeEmailProvider()
	renderer, err := templates.NewRenderer(templates.Options{FrontendBaseURL: "https://app.example.com"})
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}
	userID := uuid.NewV7()
	st.SeedPreference(public.Preference{
		UserID:   userID,
		Category: public.CategoryTeam,
		Channels: map[string]bool{public.ChannelEmail: false},
	})

	opts := email.Options{
		SuppressionPepper: notiftest.TestPepper(),
		UnsubscribeSecret: notiftest.TestUnsubscribeSecret(),
		FrontendBaseURL:   "https://app.example.com",
	}

	// 1. Fail closed when neither ActorRead nor GlobalTx is wired (must never silently bypass FORCE RLS via GlobalRead).
	svcNoActor := email.New(opts, email.Dependencies{
		GlobalExec:        dbtest.FakeGlobalExec(),
		GlobalRead:        dbtest.FakeGlobalReader(),
		Store:             st,
		Provider:          prov,
		Templates:         renderer,
		JobPayloadKeyring: notiftest.TestKeyring(t),
		Now:               func() time.Time { return now },
	})
	item1, err := svcNoActor.PrepareDefault(t.Context(), public.DefaultEmailMessage{
		DedupKey:        "pref-fail-closed-1",
		RecipientUserID: &userID,
		ToEmail:         "user@example.com",
		Locale:          i18n.LocaleEnUS,
		Category:        public.CategoryTeam,
		Payload:         notiftest.TestTeamInvitedPayload("Acme", "Alice", "/invite/tok"),
	})
	if err != nil {
		t.Fatalf("PrepareDefault: %v", err)
	}
	err = svcNoActor.ProcessDefaultEmailJob(t.Context(), notiftest.MustDefaultArgs(t, item1.Args))
	_ = apperrtest.RequireError(t, err, apperr.KindInternal, public.CodeStoreFailed)
	if len(prov.Sent()) != 0 {
		t.Fatalf("must not send email when actor preference reader is unconfigured, sent=%d", len(prov.Sent()))
	}

	// 2. When ActorRead is wired, reads opt-out preference via WithinActorRead without requiring GlobalTx.
	actorReader := &dbtest.FakeTransactor{}
	svcActorRead := email.New(opts, email.Dependencies{
		ActorRead:         actorReader,
		GlobalExec:        dbtest.FakeGlobalExec(),
		GlobalRead:        dbtest.FakeGlobalReader(),
		Store:             st,
		Provider:          prov,
		Templates:         renderer,
		JobPayloadKeyring: notiftest.TestKeyring(t),
		Now:               func() time.Time { return now },
	})
	item2, err := svcActorRead.PrepareDefault(t.Context(), public.DefaultEmailMessage{
		DedupKey:        "pref-actor-read-1",
		RecipientUserID: &userID,
		ToEmail:         "user@example.com",
		Locale:          i18n.LocaleEnUS,
		Category:        public.CategoryTeam,
		Payload:         notiftest.TestTeamInvitedPayload("Acme", "Alice", "/invite/tok"),
	})
	if err != nil {
		t.Fatalf("PrepareDefault: %v", err)
	}
	if err := svcActorRead.ProcessDefaultEmailJob(t.Context(), notiftest.MustDefaultArgs(t, item2.Args)); err != nil {
		t.Fatalf("ProcessDefaultEmailJob with ActorRead: %v", err)
	}
	if len(actorReader.ActorReadCalls) != 1 || actorReader.ActorReadCalls[0] != userID {
		t.Fatalf("expected WithinActorRead(%s), got %v", userID, actorReader.ActorReadCalls)
	}
	if len(prov.Sent()) != 0 {
		t.Fatalf("expected opted-out email to be suppressed, sent=%d", len(prov.Sent()))
	}
}
