package transport_test

import (
	"context"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	notificationsv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/notiftest"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/inbox"
	"github.com/felinics/memoh/v2/domains/notifications/internal/templates"
	"github.com/felinics/memoh/v2/domains/notifications/internal/transport"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

func customerCtx(ctx context.Context, userID uuid.UUID) context.Context {
	return authctx.WithContext(ctx, authctx.AuthContext{
		Plane:   authctx.PlaneCustomer,
		ActorID: userID,
	})
}

func newTestHandler(t *testing.T, userID, teamID uuid.UUID) (*transport.Handler, *inbox.Service) {
	t.Helper()
	st := notiftest.NewMemStore()
	eng, err := templates.NewEngine(templates.Options{AppName: "Memoh"})
	if err != nil {
		t.Fatalf("templates.NewEngine: %v", err)
	}
	channels, err := domain.NewChannelRegistry(notifspi.PreferenceChannel{
		Channel:        "push",
		DefaultEnabled: true,
	})
	if err != nil {
		t.Fatalf("NewChannelRegistry: %v", err)
	}
	teams := notiftest.NewFakeTeamReader(iampub.TeamSummary{
		Team:         iampub.Team{ID: iampub.TeamIDFromUUID(teamID), Status: iampub.TeamActive},
		PrimaryOwner: iampub.UserIDFromUUID(userID),
	})
	teams.SetMember(iampub.TeamIDFromUUID(teamID), iampub.UserIDFromUUID(userID), true)

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	svc := inbox.New(inbox.Options{DefaultPageSize: 10, MaxPageSize: 50}, inbox.Dependencies{
		GlobalTx:   st.NewRollbackTransactor(),
		Store:      st,
		Templates:  eng,
		Categories: domain.MustDefaultCategoryRegistry(),
		Channels:   channels,
		Teams:      teams,
		Now:        func() time.Time { return now },
	})
	return transport.NewHandler(svc, nil), svc
}

func TestNotificationServiceRPCsEndToEnd(t *testing.T) {
	t.Parallel()

	baseCtx := t.Context()
	userID := uuid.NewV7()
	teamID := uuid.NewV7()
	teamIDStr := iampub.FormatTeamID(teamID)
	ctx := customerCtx(baseCtx, userID)

	h, svc := newTestHandler(t, userID, teamID)

	// Unauthenticated request rejected.
	_, unauthErr := h.GetUnreadCount(baseCtx, connect.NewRequest(&notificationsv1.GetUnreadCountRequest{}))
	_ = apperrtest.RequireError(t, unauthErr, apperr.KindUnauthenticated, authctx.CodeUnauthenticated)

	// Seed 2 inbox items (1 global CRITICAL, 1 team WARNING).
	r1, err := svc.CreateInboxItem(ctx, public.CreateInboxItemInput{
		RecipientUserID: userID,
		Category:        public.CategorySecurity,
		Severity:        public.SeverityCritical,
		Title:           "Security alert",
		Body:            "Passkey added",
		ActionPath:      "/settings/security",
	})
	if err != nil {
		t.Fatalf("seed item 1: %v", err)
	}
	r2, err := svc.CreateInboxItem(ctx, public.CreateInboxItemInput{
		RecipientUserID: userID,
		ScopeTeamID:     &teamID,
		Category:        public.CategoryTeam,
		Severity:        public.SeverityWarning,
		Title:           "Team notice",
		Body:            "Seat limit near capacity",
	})
	if err != nil {
		t.Fatalf("seed item 2: %v", err)
	}

	// GetUnreadCount (all vs team scoped).
	cntResp, err := h.GetUnreadCount(ctx, connect.NewRequest(&notificationsv1.GetUnreadCountRequest{}))
	if err != nil || cntResp.Msg.GetUnreadCount() != 2 {
		t.Fatalf("GetUnreadCount(all) = (%d, %v), want (2, nil)", cntResp.Msg.GetUnreadCount(), err)
	}
	teamCntResp, err := h.GetUnreadCount(ctx, connect.NewRequest(&notificationsv1.GetUnreadCountRequest{
		ScopeTeamId: &teamIDStr,
	}))
	if err != nil || teamCntResp.Msg.GetUnreadCount() != 1 {
		t.Fatalf("GetUnreadCount(team) = (%d, %v), want (1, nil)", teamCntResp.Msg.GetUnreadCount(), err)
	}

	// ListInboxItems with severity filter & unspecified rejection.
	_, badSevErr := h.ListInboxItems(ctx, connect.NewRequest(&notificationsv1.ListInboxItemsRequest{
		Severities: []notificationsv1.Severity{notificationsv1.Severity_SEVERITY_UNSPECIFIED},
	}))
	_ = apperrtest.RequireError(t, badSevErr, apperr.KindInvalidInput, public.CodeInvalidInput)

	listResp, err := h.ListInboxItems(ctx, connect.NewRequest(&notificationsv1.ListInboxItemsRequest{
		ReadState:  notificationsv1.ReadStateFilter_READ_STATE_FILTER_UNREAD,
		Severities: []notificationsv1.Severity{notificationsv1.Severity_SEVERITY_CRITICAL},
	}))
	if err != nil || len(listResp.Msg.GetItems()) != 1 {
		t.Fatalf("ListInboxItems(CRITICAL) = (%d, %v), want (1, nil)", len(listResp.Msg.GetItems()), err)
	}
	gotItem := listResp.Msg.GetItems()[0]
	if gotItem.GetId() != r1.Item.ID.String() || gotItem.GetSeverity() != notificationsv1.Severity_SEVERITY_CRITICAL {
		t.Fatalf("unexpected proto InboxItem: %+v", gotItem)
	}
	if gotItem.GetScopeTeamId() != "" || gotItem.GetActionPath() != "/settings/security" {
		t.Fatalf("unexpected optional fields on item 1: scope=%q action=%q", gotItem.GetScopeTeamId(), gotItem.GetActionPath())
	}

	// MarkInboxItemRead, MarkAllInboxRead, DeleteInboxItem.
	markResp, err := h.MarkInboxItemRead(ctx, connect.NewRequest(&notificationsv1.MarkInboxItemReadRequest{
		ItemId: r1.Item.ID.String(),
	}))
	if err != nil || markResp.Msg.GetItem().GetReadAt() == nil {
		t.Fatalf("MarkInboxItemRead failed: resp=%+v err=%v", markResp, err)
	}
	markAllResp, err := h.MarkAllInboxRead(ctx, connect.NewRequest(&notificationsv1.MarkAllInboxReadRequest{
		ScopeTeamId: &teamIDStr,
	}))
	if err != nil || markAllResp.Msg.GetMarkedCount() != 1 {
		t.Fatalf("MarkAllInboxRead = (%d, %v), want (1, nil)", markAllResp.Msg.GetMarkedCount(), err)
	}
	if _, delErr := h.DeleteInboxItem(ctx, connect.NewRequest(&notificationsv1.DeleteInboxItemRequest{
		ItemId: r2.Item.ID.String(),
	})); delErr != nil {
		t.Fatalf("DeleteInboxItem failed: %v", delErr)
	}

	// GetPreferences / UpdatePreferences / ResetPreferences (4NF oneof action).
	getPrefResp, err := h.GetPreferences(ctx, connect.NewRequest(&notificationsv1.GetPreferencesRequest{
		ScopeTeamId: &teamIDStr,
	}))
	if err != nil || len(getPrefResp.Msg.GetPreferences()) == 0 {
		t.Fatalf("GetPreferences failed: resp=%+v err=%v", getPrefResp, err)
	}

	// Missing oneof action or reset_to_default=false rejected.
	_, badPatchErr := h.UpdatePreferences(ctx, connect.NewRequest(&notificationsv1.UpdatePreferencesRequest{
		Patches: []*notificationsv1.ChannelPreferencePatch{{
			Category: string(public.CategoryAccount),
			Channel:  string(public.ChannelInApp),
		}},
	}))
	_ = apperrtest.RequireError(t, badPatchErr, apperr.KindInvalidInput, public.CodeInvalidInput)

	_, badResetFlagErr := h.UpdatePreferences(ctx, connect.NewRequest(&notificationsv1.UpdatePreferencesRequest{
		Patches: []*notificationsv1.ChannelPreferencePatch{{
			Category: string(public.CategoryAccount),
			Channel:  string(public.ChannelInApp),
			Action:   &notificationsv1.ChannelPreferencePatch_ResetToDefault{ResetToDefault: false},
		}},
	}))
	_ = apperrtest.RequireError(t, badResetFlagErr, apperr.KindInvalidInput, public.CodeInvalidInput)

	// Valid single-channel update leaves sibling channel inherited.
	updResp, err := h.UpdatePreferences(ctx, connect.NewRequest(&notificationsv1.UpdatePreferencesRequest{
		ScopeTeamId: &teamIDStr,
		Patches: []*notificationsv1.ChannelPreferencePatch{{
			Category: string(public.CategoryAccount),
			Channel:  string(public.ChannelInApp),
			Action:   &notificationsv1.ChannelPreferencePatch_Enabled{Enabled: false},
		}},
	}))
	if err != nil {
		t.Fatalf("UpdatePreferences failed: %v", err)
	}
	assertProtoChannelPref(t, updResp.Msg.GetPreferences(), string(public.CategoryAccount), string(public.ChannelInApp), false, false)
	assertProtoChannelPref(t, updResp.Msg.GetPreferences(), string(public.CategoryAccount), "push", true, true)

	// ResetPreferences for single category ACCOUNT restores inheritance.
	resetResp, err := h.ResetPreferences(ctx, connect.NewRequest(&notificationsv1.ResetPreferencesRequest{
		ScopeTeamId: &teamIDStr,
		Category:    new(string(public.CategoryAccount)),
	}))
	if err != nil {
		t.Fatalf("ResetPreferences(ACCOUNT) failed: %v", err)
	}
	assertProtoChannelPref(t, resetResp.Msg.GetPreferences(), string(public.CategoryAccount), string(public.ChannelInApp), true, true)
}

func TestNotificationServiceRenderAtReadAcceptLanguage(t *testing.T) {
	t.Parallel()

	userID := uuid.NewV7()
	teamID := uuid.NewV7()
	ctx := customerCtx(t.Context(), userID)
	h, svc := newTestHandler(t, userID, teamID)

	created, err := svc.CreateTemplatedInboxItem(ctx, public.CreateTemplatedInboxItemInput{
		RecipientUserID: userID,
		Category:        public.CategorySecurity,
		Severity:        public.SeverityWarning,
		Locale:          public.LocaleEnUS,
		Payload: public.SecurityAlertInboxPayload{
			AlertKind:     public.SecurityAlertPasskeyAdded,
			OccurredAtUTC: "2026-12-07T12:00:00Z",
		},
	})
	if err != nil || created.Item == nil {
		t.Fatalf("CreateTemplatedInboxItem: res=%+v err=%v", created, err)
	}

	reqZh := connect.NewRequest(&notificationsv1.ListInboxItemsRequest{Limit: 10})
	reqZh.Header().Set(httpkit.HeaderAcceptLanguage, "zh-CN,zh;q=0.9")
	respZh, err := h.ListInboxItems(ctx, reqZh)
	if err != nil || len(respZh.Msg.GetItems()) != 1 {
		t.Fatalf("ListInboxItems(zh-CN): resp=%+v err=%v", respZh, err)
	}
	itemZh := respZh.Msg.GetItems()[0]
	if itemZh.GetLocale() != public.LocaleZhCN || itemZh.GetTitle() == created.Item.Title {
		t.Fatalf("expected zh-CN re-render distinct from en-US (%q), got %+v", created.Item.Title, itemZh)
	}

	markReqJa := connect.NewRequest(&notificationsv1.MarkInboxItemReadRequest{ItemId: created.Item.ID.String()})
	markReqJa.Header().Set(httpkit.HeaderAcceptLanguage, "ja-JP,ja;q=0.9")
	markRespJa, err := h.MarkInboxItemRead(ctx, markReqJa)
	if err != nil {
		t.Fatalf("MarkInboxItemRead(ja-JP): %v", err)
	}
	itemJa := markRespJa.Msg.GetItem()
	if itemJa.GetLocale() != public.LocaleJaJP || itemJa.GetTitle() == itemZh.GetTitle() || itemJa.GetTitle() == created.Item.Title {
		t.Fatalf("expected ja-JP re-render distinct from en-US/zh-CN, got %+v", itemJa)
	}
}

func assertProtoChannelPref(
	t *testing.T,
	prefs []*notificationsv1.CategoryPreference,
	category, channel string,
	wantEnabled, wantInherited bool,
) {
	t.Helper()
	for _, cat := range prefs {
		if cat.GetCategory() != category {
			continue
		}
		for _, ch := range cat.GetChannels() {
			if ch.GetChannel() == channel {
				if ch.GetEnabled() != wantEnabled || ch.GetInherited() != wantInherited {
					t.Fatalf("proto (%s, %s) = (enabled=%v, inherited=%v), want (%v, %v)",
						category, channel, ch.GetEnabled(), ch.GetInherited(), wantEnabled, wantInherited)
				}
				return
			}
		}
	}
	t.Fatalf("proto preference (%s, %s) not found", category, channel)
}
