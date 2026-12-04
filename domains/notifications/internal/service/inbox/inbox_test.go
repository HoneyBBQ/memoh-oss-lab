package inbox_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/inbox"
	"github.com/felinics/memoh/v2/domains/notifications/internal/templates"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type fakeGlobalTx struct{}

type fakeInboxStore struct {
	items             []public.InboxItem
	byDedup           map[string]public.InboxItem
	prefs             map[string]public.Preference
	unsubSuppressed   map[string]bool
	activeAnn         []public.Announcement
	dismissals        map[string]map[public.AnnouncementID]time.Time
	activeAnnCalls    int
	lastInboxListArgs ports.InboxListQuery
}

type fakeUsers struct {
	iampub.DirectoryReader
	byID map[iampub.UserID]iampub.User
}

type fakeTeams struct {
	summaries map[iampub.TeamID]iampub.TeamSummary
}

func (fakeGlobalTx) WithinGlobalTx(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalTx) error) error {
	return fn(ctx, dbtest.FakeGlobalTx())
}

func (fakeGlobalTx) WithinGlobalRead(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalReader) error) error {
	return fn(ctx, dbtest.FakeGlobalReader())
}

func newFakeInboxStore() *fakeInboxStore {
	return &fakeInboxStore{
		byDedup:         make(map[string]public.InboxItem),
		prefs:           make(map[string]public.Preference),
		unsubSuppressed: make(map[string]bool),
		dismissals:      make(map[string]map[public.AnnouncementID]time.Time),
	}
}

func (f *fakeInboxStore) InsertInboxItem(_ context.Context, _ db.GlobalExec, item public.InboxItem, dedupKey string) (public.InboxItem, error) {
	if dedupKey != "" {
		k := item.RecipientUserID.String() + "|" + dedupKey
		if existing, ok := f.byDedup[k]; ok {
			return existing, nil
		}
		f.byDedup[k] = item
	}
	f.items = append(f.items, item)
	return item, nil
}

func (f *fakeInboxStore) CountUnreadInboxItems(_ context.Context, _ db.GlobalReader, userID uuid.UUID, _ *uuid.UUID) (int64, error) {
	var c int64
	for _, it := range f.items {
		if it.RecipientUserID == userID && it.ReadAt == nil {
			c++
		}
	}
	return c, nil
}

func (f *fakeInboxStore) ListInboxItems(_ context.Context, _ db.GlobalReader, q ports.InboxListQuery) ([]public.InboxItem, error) {
	f.lastInboxListArgs = q
	var out []public.InboxItem
	for _, it := range f.items {
		if it.RecipientUserID != q.RecipientUserID {
			continue
		}
		if q.IsRead != nil {
			isRead := it.ReadAt != nil
			if isRead != *q.IsRead {
				continue
			}
		}
		if q.CursorTS != nil && q.CursorID != nil {
			if it.CreatedAt.After(*q.CursorTS) || (it.CreatedAt.Equal(*q.CursorTS) && it.ID.UUID().String() >= q.CursorID.String()) {
				continue
			}
		}
		out = append(out, it)
		if len(out) >= int(q.PageLimit) {
			break
		}
	}
	return out, nil
}

func (f *fakeInboxStore) MarkInboxItemRead(context.Context, db.GlobalExec, uuid.UUID, public.InboxItemID, time.Time) (public.InboxItem, error) {
	return public.InboxItem{}, nil
}

func (f *fakeInboxStore) MarkAllInboxRead(context.Context, db.GlobalExec, uuid.UUID, *uuid.UUID, time.Time) (int64, error) {
	return 0, nil
}

func (f *fakeInboxStore) DeleteInboxItem(context.Context, db.GlobalExec, uuid.UUID, public.InboxItemID) (bool, error) {
	return true, nil
}

func pk(userID, scopeID uuid.UUID, cat public.Category) string {
	return userID.String() + "|" + scopeID.String() + "|" + string(cat)
}

func (f *fakeInboxStore) ListPreferences(_ context.Context, _ db.GlobalReader, userID, scopeTeamID uuid.UUID) ([]public.Preference, error) {
	var out []public.Preference
	for _, p := range f.prefs {
		if p.UserID != userID {
			continue
		}
		if domain.ScopeTeamUUID(p.ScopeTeamID) != scopeTeamID {
			continue
		}
		cp := p
		cp.Channels = maps.Clone(p.Channels)
		out = append(out, cp)
	}
	return out, nil
}

func (f *fakeInboxStore) GetPreference(_ context.Context, _ db.GlobalReader, userID, scopeTeamID uuid.UUID, cat public.Category) (public.Preference, bool, error) {
	p, ok := f.prefs[pk(userID, scopeTeamID, cat)]
	if ok {
		p.Channels = maps.Clone(p.Channels)
	}
	return p, ok, nil
}

func (f *fakeInboxStore) GetEffectivePreference(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID, cat public.Category) (public.Preference, bool, error) {
	if scopeTeamID != uuid.Nil() {
		if p, ok, err := f.GetPreference(ctx, r, userID, scopeTeamID, cat); ok || err != nil {
			return p, ok, err
		}
	}
	return f.GetPreference(ctx, r, userID, uuid.Nil(), cat)
}

func (f *fakeInboxStore) UpsertPreference(_ context.Context, _ db.GlobalExec, userID, scopeTeamID uuid.UUID, cat public.Category, channels map[string]bool, now time.Time) (public.Preference, error) {
	var scopePtr *uuid.UUID
	if scopeTeamID != uuid.Nil() {
		cp := scopeTeamID
		scopePtr = &cp
	}
	p := public.Preference{
		UserID:      userID,
		ScopeTeamID: scopePtr,
		Category:    cat,
		Channels:    maps.Clone(channels),
		UpdatedAt:   now,
	}
	f.prefs[pk(userID, scopeTeamID, cat)] = p
	return p, nil
}

func (f *fakeInboxStore) DeletePreference(_ context.Context, _ db.GlobalExec, userID, scopeTeamID uuid.UUID, cat public.Category) (bool, error) {
	key := pk(userID, scopeTeamID, cat)
	if _, exists := f.prefs[key]; !exists {
		return false, nil
	}
	delete(f.prefs, key)
	return true, nil
}

func (f *fakeInboxStore) DeleteScopePreferences(_ context.Context, _ db.GlobalExec, userID, scopeTeamID uuid.UUID) (int64, error) {
	var deleted int64
	for k, p := range f.prefs {
		if p.UserID == userID && domain.ScopeTeamUUID(p.ScopeTeamID) == scopeTeamID {
			delete(f.prefs, k)
			deleted++
		}
	}
	return deleted, nil
}

func (f *fakeInboxStore) DeleteUnsubscribeSuppression(_ context.Context, _ db.GlobalExec, recipientHMAC []byte) (bool, error) {
	k := hex.EncodeToString(recipientHMAC)
	if !f.unsubSuppressed[k] {
		return false, nil
	}
	delete(f.unsubSuppressed, k)
	return true, nil
}

func (f *fakeInboxStore) ListActiveAnnouncements(_ context.Context, _ db.GlobalReader, _ time.Time, _ int32) ([]public.Announcement, error) {
	f.activeAnnCalls++
	return f.activeAnn, nil
}

func (f *fakeInboxStore) AnnouncementExists(_ context.Context, _ db.GlobalReader, id public.AnnouncementID) (bool, error) {
	for _, ann := range f.activeAnn {
		if ann.ID == id {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeInboxStore) UpsertAnnouncementDismissal(_ context.Context, _ db.GlobalExec, userID uuid.UUID, id public.AnnouncementID, dismissedAt time.Time) error {
	uKey := userID.String()
	if f.dismissals[uKey] == nil {
		f.dismissals[uKey] = make(map[public.AnnouncementID]time.Time)
	}
	if _, exists := f.dismissals[uKey][id]; !exists {
		f.dismissals[uKey][id] = dismissedAt
	}
	return nil
}

func (f *fakeInboxStore) ListDismissedAnnouncementIDs(_ context.Context, _ db.GlobalReader, userID uuid.UUID, ids []public.AnnouncementID) ([]public.AnnouncementID, error) {
	userMap := f.dismissals[userID.String()]
	out := make([]public.AnnouncementID, 0, len(ids))
	for _, id := range ids {
		if _, ok := userMap[id]; ok {
			out = append(out, id)
		}
	}
	return out, nil
}

func (u *fakeUsers) GetUserByIDGlobal(_ context.Context, id iampub.UserID) (iampub.User, error) {
	if rec, ok := u.byID[id]; ok {
		return rec, nil
	}
	return iampub.User{}, apperr.New(apperr.KindNotFound, "iam.not_found", "not found")
}

func (t *fakeTeams) GetTeamSummary(_ context.Context, teamID iampub.TeamID) (iampub.TeamSummary, error) {
	if s, ok := t.summaries[teamID]; ok {
		return s, nil
	}
	return iampub.TeamSummary{}, apperr.New(apperr.KindNotFound, "iam.team_not_found", "not found")
}

func (t *fakeTeams) GetTeamByIDGlobal(context.Context, iampub.TeamID) (iampub.Team, error) {
	return iampub.Team{}, nil
}

func (t *fakeTeams) ListTeamsByIDsGlobal(context.Context, []iampub.TeamID) (map[iampub.TeamID]iampub.Team, error) {
	return map[iampub.TeamID]iampub.Team{}, nil
}

func (t *fakeTeams) GetTeamPrimaryOwner(context.Context, iampub.TeamID) (iampub.UserID, error) {
	return iampub.UserID{}, nil
}

func (t *fakeTeams) ListOwnedActiveTeams(context.Context, iampub.UserID) ([]iampub.Team, error) {
	return nil, nil
}

func TestInAppPreferenceEnforcementAndDedupKeyIdempotency(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := newFakeInboxStore()
	rend, err := templates.NewRenderer(templates.Options{})
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}
	svc := inbox.New(inbox.Options{}, inbox.Dependencies{
		GlobalTx:   fakeGlobalTx{},
		GlobalRead: db.GlobalTx{},
		Store:      st,
		Templates:  rend,
		Now:        func() time.Time { return now },
	})

	userID := uuid.NewV7()
	// Turn off in_app for TEAM category.
	_, err = svc.UpdatePreferences(t.Context(), userID, nil, []public.PreferencePatch{{
		Category: public.CategoryTeam,
		Channels: map[string]bool{public.ChannelInApp: false},
	}})
	if err != nil {
		t.Fatalf("UpdatePreferences: %v", err)
	}

	// Non-mandatory TEAM inbox item MUST be skipped!
	ctxWithTags, bag := telemetry.WithDiagnosticTags(t.Context())
	skipped, err := svc.CreateInboxItem(ctxWithTags, public.CreateInboxItemInput{
		RecipientUserID: userID,
		Category:        public.CategoryTeam,
		Title:           "Team notice",
		Body:            "Should be skipped",
	})
	if err != nil {
		t.Fatalf("CreateInboxItem skipped: %v", err)
	}
	if !skipped.ID.IsZero() || len(st.items) != 0 {
		t.Fatalf("expected inbox item to be skipped when in_app=false, got %+v items=%d", skipped, len(st.items))
	}
	if got := bag.Snapshot()["skip_reason"]; got != "in_app_preference_disabled" {
		t.Fatalf("skip_reason = %q, want in_app_preference_disabled", got)
	}

	// Mandatory flag bypasses in_app opt-out, and DedupKey ensures idempotency.
	first, err := svc.CreateInboxItem(t.Context(), public.CreateInboxItemInput{
		RecipientUserID: userID,
		Category:        public.CategoryTeam,
		Title:           "Mandatory team alert",
		Body:            "Must deliver",
		Mandatory:       true,
		DedupKey:        "alert:dedup:1",
	})
	if err != nil || first.ID.IsZero() {
		t.Fatalf("mandatory CreateInboxItem failed: %+v err=%v", first, err)
	}
	second, err := svc.CreateInboxItem(t.Context(), public.CreateInboxItemInput{
		RecipientUserID: userID,
		Category:        public.CategoryTeam,
		Title:           "Mandatory team alert",
		Body:            "Must deliver",
		Mandatory:       true,
		DedupKey:        "alert:dedup:1",
	})
	if err != nil || second.ID != first.ID || len(st.items) != 1 {
		t.Fatalf("expected DedupKey idempotency returning same ID %s, got %s count=%d err=%v", first.ID, second.ID, len(st.items), err)
	}
}

func TestPreferencesTeamMembershipInheritanceAndUnsubscribeClear(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	pepper := []byte("0123456789abcdef0123456789abcdef")
	st := newFakeInboxStore()
	userID := uuid.NewV7()
	memberTeamID := uuid.NewV7()
	foreignTeamID := uuid.NewV7()
	otherOwnerID := uuid.NewV7()

	emailHMAC := domain.RecipientHMAC(pepper, "alice@example.com")
	st.unsubSuppressed[hex.EncodeToString(emailHMAC)] = true

	users := &fakeUsers{byID: map[iampub.UserID]iampub.User{
		iampub.UserIDFromUUID(userID): {
			ID:              iampub.UserIDFromUUID(userID),
			EmailNormalized: "alice@example.com",
		},
	}}
	teams := &fakeTeams{summaries: map[iampub.TeamID]iampub.TeamSummary{
		iampub.TeamIDFromUUID(memberTeamID): {
			Team:         iampub.Team{ID: iampub.TeamIDFromUUID(memberTeamID), Status: iampub.TeamActive},
			PrimaryOwner: iampub.UserIDFromUUID(userID),
		},
		iampub.TeamIDFromUUID(foreignTeamID): {
			Team:         iampub.Team{ID: iampub.TeamIDFromUUID(foreignTeamID), Status: iampub.TeamActive},
			PrimaryOwner: iampub.UserIDFromUUID(otherOwnerID),
		},
	}}

	svc := inbox.New(inbox.Options{SuppressionPepper: pepper}, inbox.Dependencies{
		GlobalTx:   fakeGlobalTx{},
		GlobalRead: db.GlobalTx{},
		Store:      st,
		Users:      users,
		Teams:      teams,
		Now:        func() time.Time { return now },
	})

	// Non-member team scope MUST be rejected with PermissionDenied/Forbidden.
	_, err := svc.GetPreferences(t.Context(), userID, &foreignTeamID)
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, authctx.CodeForbidden)

	// Global update disables email for TEAM; team-scoped GetPreferences inherits email=false!
	if _, upErr := svc.UpdatePreferences(t.Context(), userID, nil, []public.PreferencePatch{{
		Category: public.CategoryTeam,
		Channels: map[string]bool{public.ChannelEmail: false},
	}}); upErr != nil {
		t.Fatalf("global UpdatePreferences: %v", upErr)
	}
	teamView, err := svc.GetPreferences(t.Context(), userID, &memberTeamID)
	if err != nil {
		t.Fatalf("team GetPreferences: %v", err)
	}
	var foundTeam bool
	for _, p := range teamView.Items {
		if p.Category == public.CategoryTeam {
			foundTeam = true
			if p.Channels[public.ChannelEmail] {
				t.Fatalf("expected team scope to inherit global email=false, got %+v", p.Channels)
			}
		}
	}
	if !foundTeam {
		t.Fatal("TEAM category missing from effective preferences")
	}
	// Metadata catalog includes mandatory categories and marks un-overridden TEAM as Inherited=true.
	metaByCat := make(map[public.Category]public.PreferenceCategoryMeta, len(teamView.Categories))
	for _, c := range teamView.Categories {
		metaByCat[c.Category] = c
	}
	if !metaByCat[public.CategorySecurity].Mandatory || !metaByCat[public.CategoryTeam].Inherited {
		t.Fatalf("unexpected category metadata before team override: %+v", metaByCat)
	}

	// Re-enabling email via canonical channel allowlist clears UNSUBSCRIBE suppression and flips TEAM Inherited=false!
	updatedView, err := svc.UpdatePreferences(t.Context(), userID, &memberTeamID, []public.PreferencePatch{{
		Category: public.CategoryTeam,
		Channels: map[string]bool{public.ChannelEmail: true, public.ChannelInApp: true},
	}})
	if err != nil {
		t.Fatalf("team UpdatePreferences re-enable email: %v", err)
	}
	if st.unsubSuppressed[hex.EncodeToString(emailHMAC)] {
		t.Fatal("expected UNSUBSCRIBE suppression to be cleared when user re-enables email")
	}
	for _, c := range updatedView.Categories {
		if c.Category == public.CategoryTeam && c.Inherited {
			t.Fatalf("expected TEAM Inherited=false after explicit team override, got %+v", c)
		}
	}

	// Resetting team override restores Inherited=true and falls back to global email=false!
	resetView, err := svc.ResetPreferences(t.Context(), userID, &memberTeamID)
	if err != nil {
		t.Fatalf("ResetPreferences: %v", err)
	}
	for _, p := range resetView.Items {
		if p.Category == public.CategoryTeam && p.Channels[public.ChannelEmail] {
			t.Fatalf("expected TEAM email=false inherited from global after reset, got %+v", p.Channels)
		}
	}
	for _, c := range resetView.Categories {
		if c.Category == public.CategoryTeam && !c.Inherited {
			t.Fatalf("expected TEAM Inherited=true after reset, got %+v", c)
		}
	}
}

func TestUpdatePreferencesRejectsFabricatedKeysAndSupportsPerCategoryReset(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := newFakeInboxStore()
	userID := uuid.NewV7()
	teamID := uuid.NewV7()
	svc := inbox.New(inbox.Options{}, inbox.Dependencies{
		GlobalTx:   fakeGlobalTx{},
		GlobalRead: db.GlobalTx{},
		Store:      st,
		Now:        func() time.Time { return now },
	})

	// Fabricated channel keys ("evil_key_1".."evil_key_150") MUST be rejected with KindInvalidInput (400).
	evilChannels := make(map[string]bool, 150)
	for i := 1; i <= 150; i++ {
		evilChannels[fmt.Sprintf("evil_key_%d", i)] = true
	}
	_, err := svc.UpdatePreferences(t.Context(), userID, nil, []public.PreferencePatch{{
		Category: public.CategoryTeam,
		Channels: evilChannels,
	}})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	// Single fabricated channel key MUST be rejected with KindInvalidInput (400).
	_, err = svc.UpdatePreferences(t.Context(), userID, nil, []public.PreferencePatch{{
		Category: public.CategoryTeam,
		Channels: map[string]bool{"evil_key_1": true},
	}})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	// Set global TEAM email=false, override team TEAM email=true, then reset ONLY TEAM via per-patch ResetToDefault.
	if _, gErr := svc.UpdatePreferences(t.Context(), userID, nil, []public.PreferencePatch{{
		Category: public.CategoryTeam,
		Channels: map[string]bool{public.ChannelEmail: false},
	}}); gErr != nil {
		t.Fatalf("global UpdatePreferences: %v", gErr)
	}
	if _, tErr := svc.UpdatePreferences(t.Context(), userID, &teamID, []public.PreferencePatch{{
		Category: public.CategoryTeam,
		Channels: map[string]bool{public.ChannelEmail: true},
	}}); tErr != nil {
		t.Fatalf("team UpdatePreferences: %v", tErr)
	}
	afterReset, err := svc.UpdatePreferences(t.Context(), userID, &teamID, []public.PreferencePatch{{
		Category:       public.CategoryTeam,
		ResetToDefault: true,
	}})
	if err != nil {
		t.Fatalf("per-category ResetToDefault failed: %v", err)
	}
	for _, p := range afterReset.Items {
		if p.Category == public.CategoryTeam && p.Channels[public.ChannelEmail] {
			t.Fatalf("expected TEAM email=false inherited after per-category reset, got %+v", p.Channels)
		}
	}
	for _, c := range afterReset.Categories {
		if c.Category == public.CategoryTeam && (!c.Inherited || !slices.Equal(c.SupportedChannels, []string{public.ChannelEmail, public.ChannelInApp})) {
			t.Fatalf("unexpected TEAM metadata after reset: %+v", c)
		}
	}
}

func TestDismissAnnouncementIdempotencyAndCachedActiveFiltering(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := newFakeInboxStore()
	ann1 := public.Announcement{
		ID:       public.NewAnnouncementID(),
		Severity: public.SeverityWarning,
		Locales:  map[string]public.LocalizedText{i18n.LocaleEnUS: {Title: "Banner 1", Body: "Body 1"}},
		Enabled:  true,
	}
	ann2 := public.Announcement{
		ID:       public.NewAnnouncementID(),
		Severity: public.SeverityInfo,
		Locales:  map[string]public.LocalizedText{i18n.LocaleEnUS: {Title: "Banner 2", Body: "Body 2"}},
		Enabled:  true,
	}
	st.activeAnn = []public.Announcement{ann1, ann2}

	// Enable banner cache (5s TTL) to verify per-user dismissal filtering never leaks across users or gets stale!
	svc := inbox.New(inbox.Options{AnnouncementCacheTTL: 5 * time.Second}, inbox.Dependencies{
		GlobalTx:      fakeGlobalTx{},
		GlobalRead:    db.GlobalTx{},
		Store:         st,
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})

	userA := uuid.NewV7()
	userB := uuid.NewV7()
	ctxA := authctx.WithContext(t.Context(), authctx.AuthContext{Plane: authctx.PlaneCustomer, ActorID: userA})
	ctxB := authctx.WithContext(t.Context(), authctx.AuthContext{Plane: authctx.PlaneCustomer, ActorID: userB})

	// Dismissing unknown announcement returns KindNotFound.
	err := svc.DismissAnnouncement(ctxA, userA, public.NewAnnouncementID())
	_ = apperrtest.RequireError(t, err, apperr.KindNotFound, public.CodeAnnouncementNotFound)

	// Warm site-wide cache with anonymous call.
	anonItems, err := svc.ListActiveAnnouncements(t.Context())
	if err != nil || len(anonItems) != 2 {
		t.Fatalf("anonymous ListActiveAnnouncements = (%d, %v), want 2", len(anonItems), err)
	}

	// User A dismisses ann1 twice (idempotent).
	if disErr := svc.DismissAnnouncement(ctxA, userA, ann1.ID); disErr != nil {
		t.Fatalf("first DismissAnnouncement: %v", disErr)
	}
	if disErr := svc.DismissAnnouncement(ctxA, userA, ann1.ID); disErr != nil {
		t.Fatalf("second idempotent DismissAnnouncement: %v", disErr)
	}

	// User A immediately sees ONLY ann2 (even while banner cache is warm!), while User B and anonymous still see both!
	itemsA, err := svc.ListActiveAnnouncements(ctxA)
	if err != nil || len(itemsA) != 1 || itemsA[0].ID != ann2.ID {
		t.Fatalf("user A ListActiveAnnouncements = (%+v, %v), want only ann2", itemsA, err)
	}
	itemsB, err := svc.ListActiveAnnouncements(ctxB)
	if err != nil || len(itemsB) != 2 {
		t.Fatalf("user B ListActiveAnnouncements = (%d, %v), want 2", len(itemsB), err)
	}
	anonAfter, err := svc.ListActiveAnnouncements(t.Context())
	if err != nil || len(anonAfter) != 2 {
		t.Fatalf("anonymous ListActiveAnnouncements after dismissal = (%d, %v), want 2", len(anonAfter), err)
	}
	if st.activeAnnCalls != 1 {
		t.Fatalf("expected site-wide banner cache to serve all 4 calls from 1 DB fetch, got %d", st.activeAnnCalls)
	}
}

func TestAnnouncementCacheDisabledAtZeroAndPagination(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st := newFakeInboxStore()
	st.activeAnn = []public.Announcement{{
		ID:       public.NewAnnouncementID(),
		Severity: public.SeverityInfo,
		Locales: map[string]public.LocalizedText{
			i18n.LocaleEnUS: {Title: "Hello", Body: "World"},
			i18n.LocaleZhCN: {Title: "你好", Body: "世界"},
		},
		Enabled: true,
	}}

	// AnnouncementCacheTTL == 0 MUST disable caching (never silently overwritten to 5s).
	svc := inbox.New(inbox.Options{AnnouncementCacheTTL: 0}, inbox.Dependencies{
		GlobalTx:      fakeGlobalTx{},
		GlobalRead:    db.GlobalTx{},
		Store:         st,
		LocaleMatcher: i18n.DefaultMatcher(),
		Now:           func() time.Time { return now },
	})
	zhCtx := i18n.WithLocale(t.Context(), i18n.LocaleZhCN)
	out1, err := svc.ListActiveAnnouncements(zhCtx)
	if err != nil || len(out1) != 1 || out1[0].Title != "你好" {
		t.Fatalf("unexpected localized announcement: %+v err=%v", out1, err)
	}
	if _, secErr := svc.ListActiveAnnouncements(zhCtx); secErr != nil {
		t.Fatalf("second ListActiveAnnouncements: %v", secErr)
	}
	if st.activeAnnCalls != 2 {
		t.Fatalf("activeAnnCalls = %d, want 2 when AnnouncementCacheTTL == 0", st.activeAnnCalls)
	}

	// Paginated ListInboxItems with tri-state is_read and cursor.
	uid := uuid.NewV7()
	t1 := now
	t2 := now.Add(-time.Minute)
	t3 := now.Add(-2 * time.Minute)
	st.items = []public.InboxItem{
		{ID: public.NewInboxItemID(), RecipientUserID: uid, Category: public.CategoryTeam, Severity: public.SeverityInfo, CreatedAt: t1},
		{ID: public.NewInboxItemID(), RecipientUserID: uid, Category: public.CategoryTeam, Severity: public.SeverityInfo, CreatedAt: t2},
		{ID: public.NewInboxItemID(), RecipientUserID: uid, Category: public.CategoryTeam, Severity: public.SeverityInfo, CreatedAt: t3},
	}
	isUnread := false
	page1, err := svc.ListInboxItems(t.Context(), public.ListInboxItemsParams{
		RecipientUserID: uid,
		IsRead:          &isUnread,
		Categories:      []public.Category{public.CategoryTeam},
		Severities:      []public.Severity{public.SeverityInfo},
		Limit:           2,
	})
	if err != nil || len(page1.Items) != 2 || page1.NextPageToken == "" {
		t.Fatalf("unexpected page1: %+v err=%v", page1, err)
	}
	page2, err := svc.ListInboxItems(t.Context(), public.ListInboxItemsParams{
		RecipientUserID: uid,
		IsRead:          &isUnread,
		PageToken:       page1.NextPageToken,
		Limit:           2,
	})
	if err != nil || len(page2.Items) != 1 || page2.NextPageToken != "" {
		t.Fatalf("unexpected page2: %+v err=%v", page2, err)
	}

	// Negative limit MUST return KindInvalidInput (400).
	_, negErr := svc.ListInboxItems(t.Context(), public.ListInboxItemsParams{
		RecipientUserID: uid,
		Limit:           -5,
	})
	_ = apperrtest.RequireError(t, negErr, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
}
