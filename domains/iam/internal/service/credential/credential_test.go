package credential_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/credential"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

type fakeNegCache struct {
	missing map[string]bool
	hits    int
}

type fakeCredRepo struct {
	ports.CredentialRepository
	sessions    map[[32]byte]ports.ResolvedUserCredential
	pats        map[[32]byte]ports.ResolvedUserCredential
	patList     []public.PersonalAccessToken
	resolveHits int
}

type fakeCredUsers struct {
	ports.UserRepository
	user public.User
}

func (f *fakeNegCache) IsMissing(_ context.Context, key string) bool {
	if f.missing[key] {
		f.hits++
		return true
	}
	return false
}

func (f *fakeNegCache) MarkMissing(_ context.Context, key string, _ time.Duration) {
	if f.missing == nil {
		f.missing = make(map[string]bool)
	}
	f.missing[key] = true
}

func (f *fakeCredRepo) ResolveSession(_ context.Context, _ db.GlobalReader, digest []byte) (ports.ResolvedUserCredential, error) {
	f.resolveHits++
	if v, ok := f.sessions[[32]byte(digest)]; ok {
		return v, nil
	}
	return ports.ResolvedUserCredential{}, apperr.New(apperr.KindNotFound, public.CodeSessionNotFound, "not found")
}

func (f *fakeCredRepo) ResolveSessionWithTeam(ctx context.Context, _ db.Reader, _ public.TeamID, digest []byte) (ports.ResolvedUserCredential, error) {
	return f.ResolveSession(ctx, nil, digest)
}

func (f *fakeCredRepo) ResolvePAT(_ context.Context, _ db.GlobalReader, digest []byte) (ports.ResolvedUserCredential, error) {
	f.resolveHits++
	if v, ok := f.pats[[32]byte(digest)]; ok {
		return v, nil
	}
	return ports.ResolvedUserCredential{}, apperr.New(apperr.KindNotFound, public.CodeKeyNotFound, "not found")
}

func (f *fakeCredRepo) ResolvePATWithTeam(ctx context.Context, _ db.Reader, _ public.TeamID, digest []byte) (ports.ResolvedUserCredential, error) {
	return f.ResolvePAT(ctx, nil, digest)
}

func (f *fakeCredRepo) TouchSession(context.Context, db.GlobalExec, public.UserID, uuid.UUID, time.Time, time.Time) (bool, error) {
	return false, nil
}

func (f *fakeCredRepo) TouchPAT(context.Context, db.GlobalExec, public.UserID, uuid.UUID, time.Time, time.Time) (bool, error) {
	return false, nil
}

func (f *fakeCredRepo) ListPATs(_ context.Context, _ db.GlobalReader, filter ports.ListPATsFilter) ([]public.PersonalAccessToken, error) {
	var out []public.PersonalAccessToken
	for _, p := range f.patList {
		if filter.CursorTs != nil && !p.CreatedAt.Before(*filter.CursorTs) {
			continue
		}
		out = append(out, p)
		if int32(len(out)) >= filter.Limit {
			break
		}
	}
	return out, nil
}

func (f *fakeCredUsers) GetUserByID(context.Context, db.GlobalReader, public.UserID) (public.User, error) {
	return f.user, nil
}

func (f *fakeCredUsers) LockCustomer(context.Context, db.GlobalExec, public.UserID) (public.User, error) {
	return f.user, nil
}

func TestCredentialResolutionEnvironmentScopingNegativeCacheAndPagination(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	userID := public.NewUserID()
	teamID := public.NewTeamID()

	sessionToken, err := crypto.RandomBase62(public.SessionTokenLength)
	if err != nil {
		t.Fatal(err)
	}
	sessionDigest := crypto.SHA256Sum(sessionToken)

	livePAT, _, liveDigest, err := crypto.GenerateStructuredToken("mc_pat_live", 0)
	if err != nil {
		t.Fatal(err)
	}
	testPAT, _, _, err := crypto.GenerateStructuredToken("mc_pat_test", 0)
	if err != nil {
		t.Fatal(err)
	}
	unknownPAT, _, _, err := crypto.GenerateStructuredToken("mc_pat_live", 0)
	if err != nil {
		t.Fatal(err)
	}

	credRepo := &fakeCredRepo{
		sessions: map[[32]byte]ports.ResolvedUserCredential{
			sessionDigest: {
				ID:         uuid.NewV4(),
				UserID:     userID,
				UserStatus: public.UserActive,
				ExpiresAt:  now.Add(time.Hour),
				TeamStatus: public.TeamPendingDeletion,
				TeamRole:   public.RoleOwner,
			},
		},
		pats: map[[32]byte]ports.ResolvedUserCredential{
			liveDigest: {
				ID:         uuid.NewV7(),
				UserID:     userID,
				UserStatus: public.UserActive,
				Scopes:     []string{string(authctx.SelfRead), "notifications:inbox:read", string(public.PermTeamRead)},
				ExpiresAt:  now.Add(time.Hour),
				TeamStatus: public.TeamActive,
				TeamRole:   public.RoleMember,
			},
		},
		patList: []public.PersonalAccessToken{
			{ID: uuid.NewV7(), UserID: userID, Name: "pat-2", Environment: public.EnvLive, CreatedAt: now.Add(-time.Minute)},
			{ID: uuid.NewV7(), UserID: userID, Name: "pat-1", Environment: public.EnvLive, CreatedAt: now.Add(-2 * time.Minute)},
		},
	}
	negCache := &fakeNegCache{}
	users := &fakeCredUsers{user: public.User{ID: userID, Status: public.UserActive}}
	clock := shared.NewClock(func() time.Time { return now })

	// Register ExtraAccountPermissions via SPI PermissionContributor.
	extPerm := authctx.Permission("notifications:inbox:read")
	contrib := iamspi.FromRolePermissionSet(app.RolePermissionSet{
		AccountPerms: []authctx.Permission{extPerm},
	})
	policy := shared.NewPolicy([]iamspi.PermissionContributor{contrib}, public.EnvLive)
	tx := &dbtest.FakeTeamTransactor{}
	globalTx := &dbtest.FakeGlobalTransactor{}
	sessions := shared.NewSessionHelper(globalTx, ports.Repositories{Users: users, Credentials: credRepo}, nil, nil, nil, clock, shared.CustomerSettings{})

	svc := credential.New(credential.Deps{
		Tx:          tx,
		GlobalTx:    globalTx,
		Credentials: credRepo,
		NegCache:    negCache,
		Sessions:    sessions,
		Policy:      policy,
		Clock:       clock,
		Settings: shared.CustomerSettings{
			PATDefaultTTL: 24 * time.Hour,
			PATMaxTTL:     30 * 24 * time.Hour,
		},
	})

	// 1. Account-level session carries SelfRead + ExtraAccountPermissions (SPI).
	ac, err := svc.ResolveCredential(t.Context(), public.CredentialRequest{
		Token: sessionToken,
		Kind:  authctx.CredentialSession,
	})
	if err != nil {
		t.Fatalf("ResolveCredential(session) failed: %v", err)
	}
	if !slices.Contains(ac.Permissions, authctx.SelfRead) || !slices.Contains(ac.Permissions, extPerm) {
		t.Fatalf("expected account session permissions to include SelfRead + %s, got %v", extPerm, ac.Permissions)
	}

	// 2. RestoreTeam: true grants PermTeamDelete for OWNER of PENDING_DELETION team (P0-12).
	restoreAC, err := svc.ResolveCredential(t.Context(), public.CredentialRequest{
		Token:        sessionToken,
		Kind:         authctx.CredentialSession,
		TeamID:       teamID.UUID(),
		TeamSupplied: true,
		RestoreTeam:  true,
	})
	if err != nil {
		t.Fatalf("ResolveCredential(RestoreTeam) failed: %v", err)
	}
	if !slices.Contains(restoreAC.Permissions, public.PermTeamDelete) {
		t.Fatalf("P0-12: expected RestoreTeam to grant PermTeamDelete, got %v", restoreAC.Permissions)
	}

	// 3. Account-level PAT intersects scopes with AccountPerms (SelfRead + ExtraAccountPermissions).
	patAC, err := svc.ResolveCredential(t.Context(), public.CredentialRequest{
		Token: livePAT,
		Kind:  authctx.CredentialPAT,
	})
	if err != nil {
		t.Fatalf("ResolveCredential(account PAT) failed: %v", err)
	}
	if !slices.Contains(patAC.Permissions, authctx.SelfRead) || !slices.Contains(patAC.Permissions, extPerm) || slices.Contains(patAC.Permissions, public.PermTeamRead) {
		t.Fatalf("unexpected account PAT intersected permissions: %v", patAC.Permissions)
	}

	// 4. P1-03: test PAT rejected on live deployment without querying DB!
	hitsBefore := credRepo.resolveHits
	_, err = svc.ResolveCredential(t.Context(), public.CredentialRequest{
		Token: testPAT,
		Kind:  authctx.CredentialPAT,
	})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindUnauthenticated {
		t.Fatalf("P1-03: expected test PAT to be rejected on live deployment, got %v", err)
	}
	if credRepo.resolveHits != hitsBefore {
		t.Fatal("P1-03: test PAT should fail fast before DB lookup")
	}

	// 5. P1-03: CreatePersonalAccessToken rejects "test" environment on live deployment.
	_, err = svc.CreatePersonalAccessToken(t.Context(), public.CreatePersonalAccessTokenInput{
		UserID:      userID,
		Name:        "bad-env",
		Environment: "test",
		Scopes:      []string{string(authctx.SelfRead)},
	})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindInvalidInput {
		t.Fatalf("P1-03: expected test PAT creation on live deployment to fail, got %v", err)
	}

	// 6. NegativeCache sheds repeat invalid PAT DB lookups.
	hitsBefore = credRepo.resolveHits
	_, _ = svc.ResolveCredential(t.Context(), public.CredentialRequest{Token: unknownPAT, Kind: authctx.CredentialPAT})
	_, _ = svc.ResolveCredential(t.Context(), public.CredentialRequest{Token: unknownPAT, Kind: authctx.CredentialPAT})
	if credRepo.resolveHits != hitsBefore+1 || negCache.hits != 1 {
		t.Fatalf("expected 1 DB lookup + 1 negative cache hit, got dbHits=%d negHits=%d", credRepo.resolveHits-hitsBefore, negCache.hits)
	}

	// 7. Keyset pagination on ListPersonalAccessTokens.
	p1, err := svc.ListPersonalAccessTokens(t.Context(), public.ListPersonalAccessTokensInput{UserID: userID, Limit: 1})
	if err != nil || len(p1.Items) != 1 || p1.NextPageToken == "" {
		t.Fatalf("ListPersonalAccessTokens page1 = (%d items, token=%q, err=%v)", len(p1.Items), p1.NextPageToken, err)
	}
	p2, err := svc.ListPersonalAccessTokens(t.Context(), public.ListPersonalAccessTokensInput{UserID: userID, Limit: 1, PageToken: p1.NextPageToken})
	if err != nil || len(p2.Items) != 1 || p2.NextPageToken != "" {
		t.Fatalf("ListPersonalAccessTokens page2 = (%d items, token=%q, err=%v)", len(p2.Items), p2.NextPageToken, err)
	}

	// 8. Negative limit returns 400 (KindInvalidInput / pagination.invalid_limit) on credential list APIs.
	_, err = svc.ListPersonalAccessTokens(t.Context(), public.ListPersonalAccessTokensInput{UserID: userID, Limit: -1})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindInvalidInput || ae.Code != pagination.CodeInvalidLimit {
		t.Fatalf("ListPersonalAccessTokens(-1) = %v, want InvalidInput/%s", err, pagination.CodeInvalidLimit)
	}
	_, err = svc.ListTeamAPIKeys(t.Context(), public.ListTeamAPIKeysInput{TeamID: teamID, ActorID: userID, Limit: -1})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindInvalidInput || ae.Code != pagination.CodeInvalidLimit {
		t.Fatalf("ListTeamAPIKeys(-1) = %v, want InvalidInput/%s", err, pagination.CodeInvalidLimit)
	}
}
