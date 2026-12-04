package transport_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/transport"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	commonv1 "github.com/felinics/memoh/v2/gen/proto/memoh/common/v1"
	notificationsadminv1 "github.com/felinics/memoh/v2/gen/proto/memoh/notifications/admin/v1"
	notificationsv1 "github.com/felinics/memoh/v2/gen/proto/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

type fakeInbox struct {
	lastListParams public.ListInboxItemsParams
	lastPatches    []public.PreferencePatch
	resetCalls     int
	dismissedID    public.AnnouncementID
	lastLocale     string
}

type fakeAdmin struct {
	lastAnnParams    public.ListAnnouncementsParams
	lastDelivParams  public.ListDeliveriesParams
	lastSupParams    public.ListSuppressionsParams
	lastNoticeParams public.SendOperationalNoticeInput
}

type fakeUnsub struct {
	lastToken string
	lastIP    string
	err       error
}

func (f *fakeInbox) GetUnreadCount(context.Context, uuid.UUID, *uuid.UUID) (int64, error) {
	return 3, nil
}

func (f *fakeInbox) ListInboxItems(_ context.Context, params public.ListInboxItemsParams) (public.InboxItemPage, error) {
	f.lastListParams = params
	return public.InboxItemPage{
		Items: []public.InboxItem{{
			ID:              public.NewInboxItemID(),
			RecipientUserID: params.RecipientUserID,
			Category:        public.CategoryTeam,
			Severity:        public.SeverityInfo,
			Title:           "Hi",
			Body:            "Body",
			CreatedAt:       time.Now().UTC(),
		}},
		NextPageToken: "tok_next_inbox",
	}, nil
}

func (f *fakeInbox) MarkInboxItemRead(_ context.Context, userID uuid.UUID, itemID public.InboxItemID) (public.InboxItem, error) {
	return public.InboxItem{ID: itemID, RecipientUserID: userID, CreatedAt: time.Now().UTC()}, nil
}

func (f *fakeInbox) MarkAllInboxRead(context.Context, uuid.UUID, *uuid.UUID) (int64, error) {
	return 2, nil
}

func (f *fakeInbox) DeleteInboxItem(context.Context, uuid.UUID, public.InboxItemID) error {
	return nil
}

func (f *fakeInbox) GetPreferences(_ context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (public.PreferencesView, error) {
	return public.PreferencesView{
		Items: []public.Preference{{
			UserID:      userID,
			ScopeTeamID: scopeTeamID,
			Category:    public.CategoryTeam,
			Channels:    map[string]bool{public.ChannelEmail: true, public.ChannelInApp: false},
		}},
		Categories: []public.PreferenceCategoryMeta{
			{
				Category:          public.CategorySecurity,
				Mandatory:         true,
				SupportedChannels: public.SupportedChannels(),
				Inherited:         true,
				DefaultChannels:   map[string]bool{public.ChannelEmail: true, public.ChannelInApp: true},
			},
			{
				Category:          public.CategoryTeam,
				Mandatory:         false,
				SupportedChannels: public.SupportedChannels(),
				Inherited:         false,
				DefaultChannels:   map[string]bool{public.ChannelEmail: true, public.ChannelInApp: true},
			},
		},
	}, nil
}

func (f *fakeInbox) UpdatePreferences(_ context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID, patches []public.PreferencePatch) (public.PreferencesView, error) {
	f.lastPatches = patches
	return public.PreferencesView{
		Items: []public.Preference{{
			UserID:      userID,
			ScopeTeamID: scopeTeamID,
			Category:    public.CategoryTeam,
			Channels:    map[string]bool{public.ChannelEmail: false, public.ChannelInApp: true},
		}},
		Categories: []public.PreferenceCategoryMeta{{
			Category:          public.CategoryTeam,
			Mandatory:         false,
			SupportedChannels: public.SupportedChannels(),
			Inherited:         false,
			DefaultChannels:   map[string]bool{public.ChannelEmail: true, public.ChannelInApp: true},
		}},
	}, nil
}

func (f *fakeInbox) ResetPreferences(_ context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (public.PreferencesView, error) {
	f.resetCalls++
	return public.PreferencesView{
		Items: []public.Preference{{
			UserID:      userID,
			ScopeTeamID: scopeTeamID,
			Category:    public.CategoryTeam,
			Channels:    map[string]bool{public.ChannelEmail: true, public.ChannelInApp: true},
		}},
		Categories: []public.PreferenceCategoryMeta{{
			Category:          public.CategoryTeam,
			Mandatory:         false,
			SupportedChannels: public.SupportedChannels(),
			Inherited:         true,
			DefaultChannels:   map[string]bool{public.ChannelEmail: true, public.ChannelInApp: true},
		}},
	}, nil
}

func (f *fakeInbox) DismissAnnouncement(_ context.Context, _ uuid.UUID, announcementID public.AnnouncementID) error {
	f.dismissedID = announcementID
	return nil
}

func (f *fakeInbox) ListActiveAnnouncements(ctx context.Context) ([]public.Announcement, error) {
	f.lastLocale, _ = i18n.LocaleFromContext(ctx)
	return []public.Announcement{{
		ID:             public.NewAnnouncementID(),
		Severity:       public.SeverityInfo,
		Title:          "Banner",
		Body:           "Body",
		ResolvedLocale: f.lastLocale,
		Enabled:        true,
		StartsAt:       time.Now().UTC(),
		EndsAt:         time.Now().UTC().Add(time.Hour),
		CreatedAt:      time.Now().UTC(),
	}}, nil
}

func (f *fakeAdmin) CreateAnnouncement(_ context.Context, in public.CreateAnnouncementInput) (public.Announcement, error) {
	return public.Announcement{
		ID:        public.NewAnnouncementID(),
		Severity:  in.Severity,
		Locales:   in.Locales,
		Enabled:   true,
		StartsAt:  in.StartsAt,
		EndsAt:    in.EndsAt,
		CreatedAt: time.Now().UTC(),
	}, nil
}

func (f *fakeAdmin) ListAnnouncements(_ context.Context, params public.ListAnnouncementsParams) (public.AnnouncementPage, error) {
	f.lastAnnParams = params
	return public.AnnouncementPage{
		Items:         []public.Announcement{{ID: public.NewAnnouncementID(), Severity: public.SeverityWarning, Enabled: true, CreatedAt: time.Now().UTC()}},
		NextPageToken: "tok_next_ann",
	}, nil
}

func (f *fakeAdmin) UpdateAnnouncement(_ context.Context, in public.UpdateAnnouncementInput) (public.Announcement, error) {
	return public.Announcement{ID: in.ID, Severity: in.Severity, Enabled: in.Enabled, CreatedAt: time.Now().UTC()}, nil
}

func (f *fakeAdmin) DisableAnnouncement(_ context.Context, id public.AnnouncementID, _ string) (public.Announcement, error) {
	return public.Announcement{ID: id, Enabled: false, CreatedAt: time.Now().UTC()}, nil
}

func (f *fakeAdmin) ListDeliveries(_ context.Context, params public.ListDeliveriesParams) (public.DeliveryPage, error) {
	f.lastDelivParams = params
	return public.DeliveryPage{
		Items: []public.DeliveryRecord{{
			ID:        public.NewDeliveryID(),
			Stream:    public.StreamTransactional,
			Status:    public.DeliveryFailed,
			ErrorCode: "smtp.timeout",
			CreatedAt: time.Now().UTC(),
		}},
		NextPageToken: "tok_next_deliv",
	}, nil
}

func (f *fakeAdmin) ListSuppressions(_ context.Context, params public.ListSuppressionsParams) (public.SuppressionPage, error) {
	f.lastSupParams = params
	return public.SuppressionPage{
		Items: []public.SuppressionRecord{{
			RecipientHMAC: []byte{0xab, 0xcd},
			Reason:        public.SuppressionHardBounce,
			CreatedAt:     time.Now().UTC(),
		}},
		NextPageToken: "tok_next_sup",
	}, nil
}

func (f *fakeAdmin) DeleteSuppression(context.Context, string, string, string) (bool, error) {
	return true, nil
}

func (f *fakeAdmin) SendOperationalNotice(_ context.Context, in public.SendOperationalNoticeInput) (public.SendOperationalNoticeResult, error) {
	f.lastNoticeParams = in
	return public.SendOperationalNoticeResult{EnqueuedCount: 2, SkippedCount: 1}, nil
}

func (f *fakeUnsub) HandleOneClickUnsubscribe(_ context.Context, rawToken, clientIP string) error {
	f.lastToken = rawToken
	f.lastIP = clientIP
	return f.err
}

func TestRegisterPublicAndAdminPlaneAnnotations(t *testing.T) {
	t.Parallel()

	h := transport.NewHandler(&fakeInbox{}, &fakeAdmin{}, &fakeUnsub{}, i18n.DefaultMatcher())

	pubReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	pubRouter := httpkit.NewRouter()
	h.RegisterPublic(pubReg, pubRouter)
	if err := pubReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("public ValidateAllAnnotated failed: %v", err)
	}
	if _, ok := pubReg.RuleForProcedure("/memoh.notifications.v1.NotificationService/ListInboxItems"); !ok {
		t.Fatal("expected /memoh.notifications.v1.NotificationService/ListInboxItems to be registered on public registrar")
	}
	if _, ok := pubReg.RuleForProcedure("/memoh.notifications.v1.NotificationService/DismissAnnouncement"); !ok {
		t.Fatal("expected /memoh.notifications.v1.NotificationService/DismissAnnouncement to be registered on public registrar")
	}

	adminReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF)
	adminRouter := httpkit.NewRouter()
	h.RegisterAdmin(adminReg, adminRouter)
	if err := adminReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("admin ValidateAllAnnotated failed: %v", err)
	}
	if _, ok := adminReg.RuleForProcedure("/memoh.notifications.admin.v1.NotificationService/ListAnnouncements"); !ok {
		t.Fatal("expected /memoh.notifications.admin.v1.NotificationService/ListAnnouncements to be registered on admin registrar")
	}
	if _, ok := adminReg.RuleForProcedure("/memoh.notifications.admin.v1.NotificationService/SendOperationalNotice"); !ok {
		t.Fatal("expected /memoh.notifications.admin.v1.NotificationService/SendOperationalNotice to be registered on admin registrar")
	}

	// Cross-plane isolation: mounting admin service on customer registrar must fail validation.
	badReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	h.RegisterAdmin(badReg, httpkit.NewRouter())
	if err := badReg.ValidateAllAnnotated(); err == nil {
		t.Fatal("expected ValidateAllAnnotated to reject staff service mounted on customer plane")
	}
}

func TestPublicAndAdminPaginatedRPCsAndOpenChannels(t *testing.T) {
	t.Parallel()

	inboxStub := &fakeInbox{}
	adminStub := &fakeAdmin{}
	h := transport.NewHandler(inboxStub, adminStub, &fakeUnsub{}, i18n.DefaultMatcher())

	custCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:   authctx.PlaneCustomer,
		ActorID: uuid.NewV7(),
	})

	isRead := false
	inboxResp, err := h.ListInboxItems(custCtx, connect.NewRequest(&notificationsv1.ListInboxItemsRequest{
		IsRead:     &isRead,
		Categories: []string{"TEAM"},
		Severities: []string{"INFO"},
		Limit:      25,
		PageToken:  "cur_1",
	}))
	if err != nil {
		t.Fatalf("ListInboxItems: %v", err)
	}
	if inboxResp.Msg.GetNextPageToken() != "tok_next_inbox" || inboxStub.lastListParams.IsRead == nil || *inboxStub.lastListParams.IsRead {
		t.Fatalf("unexpected ListInboxItems wiring: resp=%+v params=%+v", inboxResp.Msg, inboxStub.lastListParams)
	}

	teamUUID := uuid.NewV7()
	getPrefResp, err := h.GetPreferences(custCtx, connect.NewRequest(&notificationsv1.GetPreferencesRequest{
		ScopeTeamId: teamUUID.String(),
	}))
	if err != nil {
		t.Fatalf("GetPreferences: %v", err)
	}
	if len(getPrefResp.Msg.GetItems()) != 1 || getPrefResp.Msg.GetItems()[0].GetScopeTeamId() != iampub.FormatTeamID(teamUUID) {
		t.Fatalf("expected canonical tm_ scope_team_id output, got %+v", getPrefResp.Msg.GetItems())
	}
	if len(getPrefResp.Msg.GetCategories()) != 2 || !getPrefResp.Msg.GetCategories()[0].GetMandatory() {
		t.Fatalf("expected enriched PreferenceCategoryMeta in GetPreferencesResponse, got %+v", getPrefResp.Msg.GetCategories())
	}

	// Mismatched TypeID prefix ("usr_...") in scope_team_id MUST be rejected.
	if _, badScopeErr := h.GetPreferences(custCtx, connect.NewRequest(&notificationsv1.GetPreferencesRequest{
		ScopeTeamId: iampub.FormatUserID(uuid.NewV7()),
	})); badScopeErr == nil {
		t.Fatal("expected mismatched usr_ prefix on scope_team_id to fail")
	}

	prefResp, err := h.UpdatePreferences(custCtx, connect.NewRequest(&notificationsv1.UpdatePreferencesRequest{
		ScopeTeamId: iampub.FormatTeamID(teamUUID),
		Patches: []*notificationsv1.PreferencePatch{{
			Category: "TEAM",
			Channels: map[string]bool{"email": false, "in_app": true},
		}},
	}))
	if err != nil {
		t.Fatalf("UpdatePreferences: %v", err)
	}
	if len(prefResp.Msg.GetItems()) != 1 || !prefResp.Msg.GetItems()[0].GetChannels()["in_app"] || len(prefResp.Msg.GetCategories()) != 1 {
		t.Fatalf("expected canonical channels and category metadata in response, got %+v", prefResp.Msg)
	}

	// Scope-wide reset_to_default calls ResetPreferences and rejects combining with patches.
	if _, badResetErr := h.UpdatePreferences(custCtx, connect.NewRequest(&notificationsv1.UpdatePreferencesRequest{
		ScopeTeamId:    iampub.FormatTeamID(teamUUID),
		ResetToDefault: true,
		Patches:        []*notificationsv1.PreferencePatch{{Category: "TEAM", Channels: map[string]bool{"email": true}}},
	})); badResetErr == nil {
		t.Fatal("expected combining reset_to_default with patches to fail")
	}
	resetResp, err := h.UpdatePreferences(custCtx, connect.NewRequest(&notificationsv1.UpdatePreferencesRequest{
		ScopeTeamId:    iampub.FormatTeamID(teamUUID),
		ResetToDefault: true,
	}))
	if err != nil || inboxStub.resetCalls != 1 || !resetResp.Msg.GetCategories()[0].GetInherited() {
		t.Fatalf("unexpected scope ResetPreferences result: resp=%+v calls=%d err=%v", resetResp, inboxStub.resetCalls, err)
	}

	// DismissAnnouncement accepts canonical ntfa_ ID and delegates cleanly.
	annID := public.NewAnnouncementID()
	if _, disErr := h.DismissAnnouncement(custCtx, connect.NewRequest(&notificationsv1.DismissAnnouncementRequest{
		AnnouncementId: annID.String(),
	})); disErr != nil || inboxStub.dismissedID != annID {
		t.Fatalf("DismissAnnouncement failed: dismissed=%s err=%v", inboxStub.dismissedID, disErr)
	}

	// Verify canonical usr_ output on InboxItem.
	if !strings.HasPrefix(inboxResp.Msg.GetItems()[0].GetRecipientUserId(), "usr_") {
		t.Fatalf("expected canonical usr_ recipient_user_id, got %q", inboxResp.Msg.GetItems()[0].GetRecipientUserId())
	}

	// Accept-Language from RequestMeta is propagated into i18n.WithLocale without importing httpkit in service.
	zhReqCtx := httpkit.WithRequestMeta(t.Context(), httpkit.RequestMeta{AcceptLanguage: "zh-CN,zh;q=0.9"})
	annResp, err := h.ListActiveAnnouncements(zhReqCtx, connect.NewRequest(&notificationsv1.ListActiveAnnouncementsRequest{}))
	if err != nil || len(annResp.Msg.GetItems()) != 1 || inboxStub.lastLocale != i18n.LocaleZhCN {
		t.Fatalf("expected zh-CN locale propagated to inbox service, got locale=%q err=%v", inboxStub.lastLocale, err)
	}

	// Admin paginated list RPCs.
	staffCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:   authctx.PlaneStaff,
		ActorID: uuid.NewV7(),
	})
	enabled := true
	now := time.Now().UTC()
	adminH := h.Admin()
	annAdminResp, err := adminH.ListAnnouncements(staffCtx, connect.NewRequest(&notificationsadminv1.ListAnnouncementsRequest{
		Severities:     []string{"WARNING"},
		Enabled:        &enabled,
		LifecycleState: "ACTIVE",
		Limit:          10,
		PageToken:      "ann_cur",
		Reason:         "audit",
	}))
	if err != nil || annAdminResp.Msg.GetNextPageToken() != "tok_next_ann" || adminStub.lastAnnParams.LifecycleState != "ACTIVE" {
		t.Fatalf("unexpected ListAnnouncements: resp=%+v params=%+v err=%v", annAdminResp.Msg, adminStub.lastAnnParams, err)
	}

	delivResp, err := adminH.ListDeliveries(staffCtx, connect.NewRequest(&notificationsadminv1.ListDeliveriesRequest{
		Streams:     []string{"transactional"},
		Statuses:    []string{"FAILED"},
		ErrorCode:   "smtp.timeout",
		CreatedFrom: timestamppb.New(now.Add(-time.Hour)),
		CreatedTo:   timestamppb.New(now),
		Limit:       20,
		PageToken:   "del_cur",
		Reason:      "audit",
	}))
	if err != nil || delivResp.Msg.GetNextPageToken() != "tok_next_deliv" || adminStub.lastDelivParams.ErrorCode != "smtp.timeout" {
		t.Fatalf("unexpected ListDeliveries: resp=%+v params=%+v err=%v", delivResp.Msg, adminStub.lastDelivParams, err)
	}

	supResp, err := adminH.ListSuppressions(staffCtx, connect.NewRequest(&notificationsadminv1.ListSuppressionsRequest{
		SuppressionReasons: []string{"HARD_BOUNCE"},
		CreatedFrom:        timestamppb.New(now.Add(-time.Hour)),
		CreatedTo:          timestamppb.New(now),
		Limit:              15,
		PageToken:          "sup_cur",
		Reason:             "audit",
	}))
	if err != nil || supResp.Msg.GetNextPageToken() != "tok_next_sup" || len(supResp.Msg.GetItems()) != 1 {
		t.Fatalf("unexpected ListSuppressions: resp=%+v params=%+v err=%v", supResp.Msg, adminStub.lastSupParams, err)
	}

	targetUID := uuid.NewV7()
	noticeResp, err := adminH.SendOperationalNotice(staffCtx, connect.NewRequest(&notificationsadminv1.SendOperationalNoticeRequest{
		Title:           "Planned Maintenance",
		MarkdownBody:    "Scheduled window tonight.",
		ActionPath:      "/status",
		ActionLabel:     "Status",
		RecipientEmails: []string{"ops@example.com"},
		UserIds:         []string{iampub.FormatUserID(targetUID)},
		IdempotencyKey:  "maint-2026-1204",
		Reason:          "CHG-1204",
	}))
	if err != nil || noticeResp.Msg.GetEnqueuedCount() != 2 || noticeResp.Msg.GetSkippedCount() != 1 || len(adminStub.lastNoticeParams.UserIDs) != 1 || adminStub.lastNoticeParams.UserIDs[0] != targetUID {
		t.Fatalf("unexpected SendOperationalNotice: resp=%+v params=%+v err=%v", noticeResp, adminStub.lastNoticeParams, err)
	}
	// Mismatched tm_ prefix on SendOperationalNotice.user_ids MUST be rejected.
	if _, badUIDErr := adminH.SendOperationalNotice(staffCtx, connect.NewRequest(&notificationsadminv1.SendOperationalNoticeRequest{
		Title:          "Bad Target",
		MarkdownBody:   "Body",
		UserIds:        []string{iampub.FormatTeamID(uuid.NewV7())},
		IdempotencyKey: "bad-uid",
		Reason:         "CHG-1204",
	})); badUIDErr == nil {
		t.Fatal("expected mismatched tm_ prefix on SendOperationalNotice.user_ids to fail")
	}
}

func TestOneClickUnsubscribeHTTPStatusesAndClientIP(t *testing.T) {
	t.Parallel()

	unsubStub := &fakeUnsub{}
	h := transport.NewHandler(&fakeInbox{}, &fakeAdmin{}, unsubStub, i18n.DefaultMatcher())
	router := httpkit.NewRouter()
	h.RegisterPublic(nil, router)

	// 1. Valid RFC 8058 POST succeeds and forwards ClientIP.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/v1/unsubscribe/tok_123", strings.NewReader("List-Unsubscribe=One-Click"))
	req = req.WithContext(httpkit.WithRequestMeta(req.Context(), httpkit.RequestMeta{ClientIP: "198.51.100.7"}))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || unsubStub.lastToken != "tok_123" || unsubStub.lastIP != "198.51.100.7" {
		t.Fatalf("unexpected 200 unsubscribe: status=%d token=%q ip=%q", rec.Code, unsubStub.lastToken, unsubStub.lastIP)
	}

	// 2. Invalid form body returns 400.
	badReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/v1/unsubscribe/tok_123", strings.NewReader("bad=body"))
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid RFC 8058 body, got %d", badRec.Code)
	}

	// 3. Oversized body returns 413.
	bigReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/v1/unsubscribe/tok_123", strings.NewReader(strings.Repeat("x", 5000)))
	bigRec := httptest.NewRecorder()
	router.ServeHTTP(bigRec, bigReq)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized body, got %d", bigRec.Code)
	}

	// 4. Rate limited returns 429 with Retry-After.
	unsubStub.err = apperr.New(apperr.KindRateLimited, "notifications.rate_limited", "rate limited").WithRetryAfter(30 * time.Second)
	rlReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/v1/unsubscribe/tok_123", nil)
	rlRec := httptest.NewRecorder()
	router.ServeHTTP(rlRec, rlReq)
	if rlRec.Code != http.StatusTooManyRequests || rlRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got status=%d header=%q", rlRec.Code, rlRec.Header().Get("Retry-After"))
	}
}
