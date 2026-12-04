package events_test

import (
	"context"
	"encoding/json/v2"
	"testing"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/events"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	kernelevents "github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

type fakeGlobalTx struct {
	inTx  bool
	calls int
}

type fakeEventsStore struct {
	actorSet []uuid.UUID
	erased   []uuid.UUID
}

type fakeEmailSender struct {
	critical []public.CriticalMessage
	defaults []public.DefaultEmailMessage
	cleared  []string
}

type fakeInboxCreator struct {
	created []public.CreateTemplatedInboxItemInput
}

type fakeUsers struct {
	iampub.DirectoryReader
	tx    *fakeGlobalTx
	users map[iampub.UserID]iampub.User
}

type fakeWaitlist struct {
	tx      *fakeGlobalTx
	entries map[uuid.UUID]iampub.WaitlistEntry
}

func (f *fakeGlobalTx) WithinGlobalTx(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalTx) error) error {
	if f.inTx {
		return db.ErrNestedTx
	}
	f.inTx = true
	f.calls++
	defer func() { f.inTx = false }()
	return fn(ctx, db.GlobalTx{})
}

func (f *fakeEventsStore) SetActorID(_ context.Context, _ db.GlobalTx, userID uuid.UUID) error {
	f.actorSet = append(f.actorSet, userID)
	return nil
}

func (f *fakeEventsStore) EraseUserNotifications(_ context.Context, _ db.GlobalTx, userID uuid.UUID) error {
	f.erased = append(f.erased, userID)
	return nil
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

func (f *fakeUsers) GetUserByIDGlobal(_ context.Context, id iampub.UserID) (iampub.User, error) {
	if f.tx != nil && f.tx.inTx {
		return iampub.User{}, db.ErrNestedTx
	}
	if u, ok := f.users[id]; ok {
		return u, nil
	}
	return iampub.User{}, apperr.New(apperr.KindNotFound, "iam.not_found", "not found")
}

func (f *fakeWaitlist) GetWaitlistEntryByIDGlobal(_ context.Context, id uuid.UUID) (iampub.WaitlistEntry, error) {
	if f.tx != nil && f.tx.inTx {
		return iampub.WaitlistEntry{}, db.ErrNestedTx
	}
	if e, ok := f.entries[id]; ok {
		return e, nil
	}
	return iampub.WaitlistEntry{}, apperr.New(apperr.KindNotFound, "iam.not_found", "not found")
}

func TestEventHandlersZeroPIIAndExplicitSetActorID(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	userID := uuid.NewV7()
	entryID := uuid.NewV7()
	alertID := uuid.NewV7()

	globalTx := &fakeGlobalTx{}
	st := &fakeEventsStore{}
	emailStub := &fakeEmailSender{}
	inboxStub := &fakeInboxCreator{}
	usersStub := &fakeUsers{
		tx: globalTx,
		users: map[iampub.UserID]iampub.User{
			iampub.UserIDFromUUID(userID): {
				ID:              iampub.UserIDFromUUID(userID),
				EmailNormalized: "alice@example.com",
				Locale:          i18n.LocaleZhCN,
			},
		},
	}
	waitlistStub := &fakeWaitlist{
		tx: globalTx,
		entries: map[uuid.UUID]iampub.WaitlistEntry{
			entryID: {
				ID:              entryID,
				EmailNormalized: "applicant@example.com",
				Locale:          i18n.LocaleEnUS,
			},
		},
	}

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
	if len(st.actorSet) != 1 || st.actorSet[0] != userID {
		t.Fatalf("expected explicit SetActorID(%s) on HandleSecurityAlert, got %v", userID, st.actorSet)
	}
	if globalTx.calls != 3 {
		t.Fatalf("expected 3 isolated WithinGlobalTx write commits, got %d", globalTx.calls)
	}

	// 4. UserDeletedV1 sets explicit SetActorID before EraseUserNotifications inside HandleGlobalTx.
	delBytes, _ := json.Marshal(iampub.UserDeletedV1{UserID: userID, DeletedAt: now})
	if err := svc.HandleUserDeletedTx(t.Context(), db.GlobalTx{}, kernelevents.StoredEvent{Payload: delBytes}); err != nil {
		t.Fatalf("HandleUserDeletedTx: %v", err)
	}
	if len(st.actorSet) != 2 || st.actorSet[1] != userID || len(st.erased) != 1 || st.erased[0] != userID {
		t.Fatalf("expected explicit SetActorID + EraseUserNotifications, actorSet=%v erased=%v", st.actorSet, st.erased)
	}
}
