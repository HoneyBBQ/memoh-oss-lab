package events_test

import (
	"encoding/json/v2"
	"testing"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/notiftest"
	notifevents "github.com/felinics/memoh/v2/domains/notifications/internal/service/events"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/inbox"
	"github.com/felinics/memoh/v2/domains/notifications/internal/templates"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	kernelevents "github.com/felinics/memoh/v2/kernel/events"
)

func TestHandleUserDeletedTxErasesInboxAndPreferences(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st := notiftest.NewMemStore()
	userID := uuid.NewV7()
	otherUserID := uuid.NewV7()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	st.SeedInboxItems(
		public.InboxItem{ID: public.NewInboxItemID(), RecipientUserID: userID, Category: public.CategoryAccount, Severity: public.SeverityInfo, Title: "A", Body: "B", CreatedAt: now},
		public.InboxItem{ID: public.NewInboxItemID(), RecipientUserID: otherUserID, Category: public.CategoryAccount, Severity: public.SeverityInfo, Title: "C", Body: "D", CreatedAt: now},
	)
	st.SeedPreference(public.ChannelPreferenceEntry{ID: uuid.NewV7(), UserID: userID, Category: public.CategoryAccount, Channel: public.ChannelInApp, Enabled: false, UpdatedAt: now})
	st.SeedPreference(public.ChannelPreferenceEntry{ID: uuid.NewV7(), UserID: otherUserID, Category: public.CategoryAccount, Channel: public.ChannelInApp, Enabled: false, UpdatedAt: now})

	svc := notifevents.New(notifevents.Dependencies{Store: st})
	rawPayload, err := json.Marshal(iampub.UserDeletedV1{UserID: userID})
	if err != nil {
		t.Fatalf("marshal UserDeletedV1: %v", err)
	}
	if err := svc.HandleUserDeletedTx(ctx, dbtest.FakeGlobalTx(), kernelevents.StoredEvent{
		ID:      uuid.NewV7(),
		Type:    iampub.EventUserDeletedV1,
		Payload: rawPayload,
	}); err != nil {
		t.Fatalf("HandleUserDeletedTx: %v", err)
	}

	if items := st.InboxItems(); len(items) != 1 || items[0].RecipientUserID != otherUserID {
		t.Fatalf("expected only otherUserID inbox item remaining, got %+v", items)
	}
	if prefs := st.Preferences(); len(prefs) != 1 || prefs[0].UserID != otherUserID {
		t.Fatalf("expected only otherUserID preference remaining, got %+v", prefs)
	}
}

func TestHandleSecurityAlertWritesLocalizedInboxOutsideNestedSystemRead(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st := notiftest.NewMemStore()
	tx := st.NewRollbackTransactor()
	sysReader := &dbtest.FakeSystemReadRunner{}

	userID := uuid.NewV7()
	alertID := uuid.NewV7()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	users := notiftest.NewFakeDirectoryReader(iampub.User{
		ID:     iampub.UserIDFromUUID(userID),
		Locale: public.LocaleJaJP,
	}).WithSystemReader(sysReader)

	eng, err := templates.NewEngine(templates.Options{AppName: "Memoh"})
	if err != nil {
		t.Fatalf("templates.NewEngine: %v", err)
	}
	inboxSvc := inbox.New(inbox.Options{}, inbox.Dependencies{
		GlobalTx:   tx,
		Store:      st,
		Templates:  eng,
		Categories: domain.MustDefaultCategoryRegistry(),
		Channels:   domain.MustDefaultChannelRegistry(),
		Now:        func() time.Time { return now },
	})
	svc := notifevents.New(notifevents.Dependencies{
		GlobalTx: tx,
		Store:    st,
		Inbox:    inboxSvc,
		Users:    users,
		Now:      func() time.Time { return now },
	})

	rawPayload, err := json.Marshal(iampub.SecurityAlertV1{
		AlertID:    alertID,
		UserID:     userID,
		AlertKind:  iampub.SecurityAlertPasskeyAdded,
		OccurredAt: now,
	})
	if err != nil {
		t.Fatalf("marshal SecurityAlertV1: %v", err)
	}
	evt := kernelevents.StoredEvent{
		ID:         uuid.NewV7(),
		Type:       iampub.EventSecurityAlertV1,
		OccurredAt: now,
		Payload:    rawPayload,
	}

	if err := svc.HandleSecurityAlert(ctx, evt); err != nil {
		t.Fatalf("HandleSecurityAlert(1): %v", err)
	}
	// Duplicate event delivery is idempotent via AlertID dedup key.
	if err := svc.HandleSecurityAlert(ctx, evt); err != nil {
		t.Fatalf("HandleSecurityAlert(duplicate): %v", err)
	}

	items := st.InboxItems()
	if len(items) != 1 {
		t.Fatalf("expected exactly 1 deduplicated inbox item, got %d", len(items))
	}
	if items[0].RecipientUserID != userID || items[0].Category != public.CategorySecurity || items[0].Locale != public.LocaleJaJP {
		t.Fatalf("unexpected inbox item: %+v", items[0])
	}
	if sysReader.ReadCalls != 2 {
		t.Fatalf("expected 2 non-nested system reads (1 per delivery), got %d", sysReader.ReadCalls)
	}
}
