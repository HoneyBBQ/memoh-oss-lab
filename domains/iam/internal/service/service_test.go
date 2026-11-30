package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/felinics/memoh/v2/domains/iam/internal/service"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/quota"
)

type fakeIAMStore struct {
	users   map[public.UserID]public.User
	byEmail map[string]public.UserID
	teams   map[public.TeamID]public.Team
	bySlug  map[string]public.TeamID
	members map[[2][16]byte]public.TeamMember
}

func newFakeIAMStore() *fakeIAMStore {
	return &fakeIAMStore{
		users:   make(map[public.UserID]public.User),
		byEmail: make(map[string]public.UserID),
		teams:   make(map[public.TeamID]public.Team),
		bySlug:  make(map[string]public.TeamID),
		members: make(map[[2][16]byte]public.TeamMember),
	}
}

func (f *fakeIAMStore) InsertUser(_ context.Context, _ db.Tx, user public.User) (public.User, error) {
	if _, exists := f.byEmail[user.Email]; exists {
		return public.User{}, apperr.New(apperr.KindConflict, public.CodeEmailTaken, "email address is already registered")
	}
	f.users[user.ID] = user
	f.byEmail[user.Email] = user.ID
	return user, nil
}

func (f *fakeIAMStore) UpsertUserByEmail(_ context.Context, _ db.Tx, user public.User) (public.User, error) {
	if existingID, ok := f.byEmail[user.Email]; ok {
		existing := f.users[existingID]
		existing.DisplayName = user.DisplayName
		f.users[existingID] = existing
		return existing, nil
	}
	f.users[user.ID] = user
	f.byEmail[user.Email] = user.ID
	return user, nil
}

func (f *fakeIAMStore) GetUserByID(_ context.Context, _ db.GlobalReader, id public.UserID) (public.User, error) {
	u, ok := f.users[id]
	if !ok {
		return public.User{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "user not found")
	}
	return u, nil
}

func (f *fakeIAMStore) ListUsers(_ context.Context, _ db.GlobalReader, limit int32) ([]public.User, error) {
	out := make([]public.User, 0, len(f.users))
	for _, u := range f.users {
		out = append(out, u)
		if int32(len(out)) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeIAMStore) InsertTeam(_ context.Context, _ db.Tx, team public.Team) (public.Team, error) {
	if _, exists := f.bySlug[team.Slug]; exists {
		return public.Team{}, apperr.New(apperr.KindConflict, public.CodeTeamSlugTaken, "team slug is already taken")
	}
	f.teams[team.ID] = team
	f.bySlug[team.Slug] = team.ID
	return team, nil
}

func (f *fakeIAMStore) UpsertTeam(_ context.Context, _ db.Tx, team public.Team) (public.Team, error) {
	f.teams[team.ID] = team
	f.bySlug[team.Slug] = team.ID
	return team, nil
}

func (f *fakeIAMStore) GetTeamByID(_ context.Context, _ db.Reader, id public.TeamID) (public.Team, error) {
	tm, ok := f.teams[id]
	if !ok {
		return public.Team{}, apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
	}
	return tm, nil
}

func (f *fakeIAMStore) InsertTeamMember(_ context.Context, _ db.Tx, member public.TeamMember) (public.TeamMember, error) {
	key := [2][16]byte{member.TeamID, member.UserID}
	if _, exists := f.members[key]; exists {
		return public.TeamMember{}, apperr.New(apperr.KindConflict, public.CodeMemberAlreadyExists, "user is already a member of this team")
	}
	f.members[key] = member
	return member, nil
}

func (f *fakeIAMStore) UpsertTeamMember(_ context.Context, _ db.Tx, member public.TeamMember) (public.TeamMember, error) {
	key := [2][16]byte{member.TeamID, member.UserID}
	f.members[key] = member
	return member, nil
}

func (f *fakeIAMStore) ListTeamMembers(_ context.Context, _ db.Reader, teamID public.TeamID) ([]public.TeamMember, error) {
	var out []public.TeamMember
	for _, m := range f.members {
		if m.TeamID == teamID {
			out = append(out, m)
		}
	}
	return out, nil
}

func TestCreateUserAndTeamGetCurrentTeamAndAddMember(t *testing.T) {
	t.Parallel()

	tx := &dbtest.FakeTeamTransactor{}
	pub := &eventstest.FakePublisher{}
	flagStore := flags.NewStore([]flags.Rule{
		{Key: service.FlagAllowTeamBootstrap, Enabled: true, RolloutBasisPt: 10000},
	})
	st := newFakeIAMStore()

	adminReader, ok := dbtest.FakeGlobalExec().(db.GlobalReader)
	if !ok {
		t.Fatalf("expected FakeGlobalExec handle to satisfy GlobalReader")
	}
	svc := service.New(service.Options{MaxFreeTeamsPerUser: 1}, tx, adminReader, st, pub, flagStore, nil)

	res, err := svc.CreateUserAndTeam(t.Context(), public.CreateUserAndTeamInput{
		Email:           "  Founder@Memoh.AI ",
		UserDisplayName: "Ada Lovelace",
		TeamSlug:        "Acme-Labs",
		TeamDisplayName: "Acme Labs",
	})
	if err != nil {
		t.Fatalf("CreateUserAndTeam failed: %v", err)
	}
	if res.User.Email != "founder@memoh.ai" || res.Team.Slug != "acme-labs" {
		t.Fatalf("expected normalized email & slug, got user=%+v team=%+v", res.User, res.Team)
	}
	if res.Membership.Role != public.RoleOwner {
		t.Fatalf("expected OWNER membership, got %s", res.Membership.Role)
	}
	if len(tx.WriteCalls) != 1 || tx.WriteCalls[0].TeamID != res.Team.ID.UUID() {
		t.Fatalf("expected WithinTeamTx bound to created team ID %s, got %+v", res.Team.ID, tx.WriteCalls)
	}
	if len(pub.Events) != 1 || pub.Events[0].Type != public.EventTeamCreatedV1 {
		t.Fatalf("expected %s event, got %+v", public.EventTeamCreatedV1, pub.Events)
	}

	// GetCurrentTeam scopes read to the active team ID.
	gotTeam, err := svc.GetCurrentTeam(t.Context(), res.Team.ID)
	if err != nil {
		t.Fatalf("GetCurrentTeam failed: %v", err)
	}
	if gotTeam.ID != res.Team.ID || gotTeam.DisplayName != "Acme Labs" {
		t.Fatalf("unexpected team from GetCurrentTeam: %+v", gotTeam)
	}
	if len(tx.ReadCalls) != 1 || tx.ReadCalls[0] != res.Team.ID.UUID() {
		t.Fatalf("expected WithinTeamRead bound to %s, got %+v", res.Team.ID, tx.ReadCalls)
	}

	// AddMember appends membership and emits iam.team.member.added.v1.
	colleagueID := public.NewUserID()
	member, err := svc.AddMember(t.Context(), public.AddMemberInput{
		TeamID: res.Team.ID,
		UserID: colleagueID,
		Role:   public.RoleMember,
	})
	if err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}
	if member.Role != public.RoleMember || member.UserID != colleagueID {
		t.Fatalf("unexpected member: %+v", member)
	}
	if len(pub.Events) != 2 || pub.Events[1].Type != public.EventTeamMemberAddedV1 {
		t.Fatalf("expected second event %s, got %+v", public.EventTeamMemberAddedV1, pub.Events)
	}
}

func TestCreateUserAndTeamKillSwitchBlocksRegistration(t *testing.T) {
	t.Parallel()

	tx := &dbtest.FakeTeamTransactor{}
	pub := &eventstest.FakePublisher{}
	flagStore := flags.NewStore([]flags.Rule{
		{Key: service.FlagAllowTeamBootstrap, Enabled: false},
	})
	svc := service.New(service.Options{MaxFreeTeamsPerUser: 1}, tx, nil, newFakeIAMStore(), pub, flagStore, nil)

	_, err := svc.CreateUserAndTeam(t.Context(), public.CreateUserAndTeamInput{
		Email:           "blocked@memoh.ai",
		UserDisplayName: "Blocked User",
		TeamSlug:        "blocked-team",
		TeamDisplayName: "Blocked Team",
	})
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok || ae.Kind != apperr.KindPermissionDenied || ae.Code != public.CodeRegistrationDisabled {
		t.Fatalf("expected KindPermissionDenied/%s, got %v", public.CodeRegistrationDisabled, err)
	}
	if len(tx.WriteCalls) != 0 {
		t.Fatalf("expected zero DB transactions when kill-switch is active, got %d", len(tx.WriteCalls))
	}
}

func TestCreateUserAndTeamEnforcesQuotaGuardBeforeTransaction(t *testing.T) {
	t.Parallel()

	tx := &dbtest.FakeTeamTransactor{}
	pub := &eventstest.FakePublisher{}
	var gotInput quota.AllowanceInput
	guard := quota.GuardFunc(func(_ context.Context, in quota.AllowanceInput) error {
		gotInput = in
		return apperr.New(apperr.KindPermissionDenied, public.CodeFreeTeamLimitReached, "commercial team limit reached")
	})

	svc := service.New(service.Options{MaxFreeTeamsPerUser: 1}, tx, nil, newFakeIAMStore(), pub, nil, guard)

	_, err := svc.CreateUserAndTeam(t.Context(), public.CreateUserAndTeamInput{
		Email:           "limit@memoh.ai",
		UserDisplayName: "Limit User",
		TeamSlug:        "limit-team",
		TeamDisplayName: "Limit Team",
	})
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok || ae.Kind != apperr.KindPermissionDenied || ae.Code != public.CodeFreeTeamLimitReached {
		t.Fatalf("expected KindPermissionDenied/%s, got %v", public.CodeFreeTeamLimitReached, err)
	}
	if gotInput.Resource != "team.create" || gotInput.Quantity != 1 {
		t.Fatalf("unexpected quota AllowanceInput: %+v", gotInput)
	}
	if len(tx.WriteCalls) != 0 {
		t.Fatalf("expected zero DB transactions when quota guard rejects, got %d", len(tx.WriteCalls))
	}
}
