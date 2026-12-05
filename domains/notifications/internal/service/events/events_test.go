package events_test

import (
	"context"
	"encoding/json/v2"
	"testing"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/notiftest"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/events"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	kernelevents "github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

type fakeEmailSender struct {
	critical []public.CriticalMessage
	defaults []public.DefaultEmailMessage
	cleared  []string
}

type fakeInboxCreator struct {
	created []public.CreateTemplatedInboxItemInput
}

func (f *fakeEmailSender) EnqueueCriticalInGlobalTx(_ context.Context, _ db.GlobalTx, msg public.CriticalMessage) error {
	f.critical = append(f.critical, msg)
	return nil
}

func (f *fakeEmailSender) EnqueueDefaultInGlobalTx(_ context.Context, _ db.GlobalTx, msg public.DefaultEmailMessage) error {
	f.defaults = append(f.defaults, msg)
	return nil
}

func (f *fakeEmailSender) ClearUnsubscribeSuppressionTx(_ context.Context, _ db.GlobalExec, rawEmail string) error {
	f.cleared = append(f.cleared, rawEmail)
	return nil
}

func (f *fakeInboxCreator) CreateTemplatedInboxItemInTx(_ context.Context, _ db.GlobalTx, in public.CreateTemplatedInboxItemInput) (public.InboxItem, error) {
	f.created = append(f.created, in)
	return public.InboxItem{ID: public.NewInboxItemID()}, nil
}

func TestEventHandlersZeroPIIAndExplicitSetActorID(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	userID := uuid.NewV7()
	entryID := uuid.NewV7()
	alertID := uuid.NewV7()

	globalTx := &dbtest.FakeGlobalTransactor{}
	sysReader := &dbtest.FakeSystemReadRunner{}
	st := notiftest.NewMemStore()
	emailStub := &fakeEmailSender{}
	inboxStub := &fakeInboxCreator{}
	usersStub := notiftest.NewFakeDirectoryReader(iampub.User{
		ID:              iampub.UserIDFromUUID(userID),
		EmailNormalized: "alice@example.com",
		Locale:          i18n.LocaleZhCN,
	}).WithSystemReader(sysReader)
	waitlistStub := notiftest.NewFakeWaitlistReader(iampub.WaitlistEntry{
		ID:              entryID,
		EmailNormalized: "applicant@example.com",
		Locale:          i18n.LocaleEnUS,
	}).WithSystemReader(sysReader)

	svc := events.New(events.Options{SecurityAlertTTL: time.Hour}, events.Dependencies{
		GlobalTx:      globalTx,
		Store:         st,
		Email:         emailStub,
		Inbox:         inboxStub,
		Users:         usersStub,
		Waitlist:      waitlistStub,
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})

	// 1. UserCreatedV1 resolves user outside DB tx (preventing nested WithinSystemRead) and clears UNSUBSCRIBE suppression.
	createdBytes, _ := json.Marshal(iampub.UserCreatedV1{UserID: userID, CreatedAt: now})
	if err := svc.HandleUserCreated(t.Context(), kernelevents.StoredEvent{Payload: createdBytes}); err != nil {
		t.Fatalf("HandleUserCreated: %v", err)
	}
	if len(emailStub.cleared) != 1 || emailStub.cleared[0] != "alice@example.com" {
		t.Fatalf("expected ClearUnsubscribeSuppressionTx for alice@example.com, got %v", emailStub.cleared)
	}

	// 2. WaitlistApprovedV1 resolves applicant email via WaitlistReader outside DB tx (no email in event payload).
	wlBytes, _ := json.Marshal(iampub.WaitlistApprovedV1{EntryID: entryID, ApprovedAt: now})
	if err := svc.HandleWaitlistApproved(t.Context(), kernelevents.StoredEvent{Payload: wlBytes}); err != nil {
		t.Fatalf("HandleWaitlistApproved: %v", err)
	}
	if len(emailStub.defaults) != 1 || emailStub.defaults[0].ToEmail != "applicant@example.com" {
		t.Fatalf("unexpected waitlist email dispatch: %+v", emailStub.defaults)
	}

	// 3. SecurityAlertV1 resolves email via DirectoryReader outside DB tx AND sets SetActorID inside its own tx.
	secBytes, _ := json.Marshal(iampub.SecurityAlertV1{
		AlertID:   alertID,
		UserID:    userID,
		AlertKind: iampub.SecurityAlertPasskeyAdded,
	})
	if err := svc.HandleSecurityAlert(t.Context(), kernelevents.StoredEvent{Payload: secBytes}); err != nil {
		t.Fatalf("HandleSecurityAlert: %v", err)
	}
	if len(emailStub.critical) != 1 || emailStub.critical[0].ToEmail != "alice@example.com" || emailStub.critical[0].Locale != i18n.LocaleZhCN {
		t.Fatalf("unexpected critical security alert email: %+v", emailStub.critical)
	}
	if len(inboxStub.created) != 1 || !inboxStub.created[0].Mandatory || inboxStub.created[0].DedupKey != "iam.security.alert:"+alertID.String() {
		t.Fatalf("unexpected security alert inbox item: %+v", inboxStub.created)
	}
	if globalTx.GlobalCalls != 3 {
		t.Fatalf("expected 3 isolated WithinGlobalTx write commits, got %d", globalTx.GlobalCalls)
	}

	// 4. UserDeletedV1 sets actor scope via db.WithActorScope before EraseUserNotifications inside HandleGlobalTx.
	delBytes, _ := json.Marshal(iampub.UserDeletedV1{UserID: userID, DeletedAt: now})
	if err := svc.HandleUserDeletedTx(t.Context(), dbtest.FakeGlobalTx(), kernelevents.StoredEvent{Payload: delBytes}); err != nil {
		t.Fatalf("HandleUserDeletedTx: %v", err)
	}
	if erased := st.ErasedUserIDs(); len(erased) != 1 || erased[0] != userID {
		t.Fatalf("expected EraseUserNotifications(%s), erased=%v", userID, erased)
	}
}
