package credential_test

import (
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/credential"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

func TestCredentialResolutionEnvironmentScopingNegativeCacheAndPagination(t *testing.T) {
	t.Parallel()

	now := iamtest.DefaultNow()
	user := iamtest.NewTestUser()
	userID := user.ID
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

	st := iamtest.NewMemStore()
	st.Users.Seed(user)
	st.Sessions.SeedResolved(sessionDigest, ports.ResolvedUserCredential{
		ID:         uuid.NewV4(),
		UserID:     userID,
		UserStatus: public.UserActive,
		ExpiresAt:  now.Add(time.Hour),
		TeamStatus: public.TeamPendingDeletion,
		TeamRole:   public.RoleOwner,
	})
	st.PATs.SeedResolved(liveDigest, ports.ResolvedUserCredential{
		ID:         uuid.NewV7(),
		UserID:     userID,
		UserStatus: public.UserActive,
		Scopes:     []string{string(authctx.SelfRead), "notifications:inbox:read", string(public.PermTeamRead)},
		ExpiresAt:  now.Add(time.Hour),
		TeamStatus: public.TeamActive,
		TeamRole:   public.RoleMember,
	})
	st.PATs.Seed(
		iamtest.NewTestPAT(userID, func(p *public.PersonalAccessToken) {
			p.Name = "pat-2"
			p.CreatedAt = now.Add(-time.Minute)
		}),
		iamtest.NewTestPAT(userID, func(p *public.PersonalAccessToken) {
			p.Name = "pat-1"
			p.CreatedAt = now.Add(-2 * time.Minute)
		}),
	)

	negCache := iamtest.NewFakeNegativeCache()
	clock := shared.NewClock(func() time.Time { return now })

	// Register ExtraAccountPermissions via SPI PermissionContributor.
	extPerm := authctx.Permission("notifications:inbox:read")
	contrib := iamspi.FromRolePermissionSet(app.RolePermissionSet{
		AccountPerms: []authctx.Permission{extPerm},
	})
	policy := shared.NewPolicy([]iamspi.PermissionContributor{contrib}, public.EnvLive)
	tx := &dbtest.FakeTeamTransactor{}
	globalTx := &dbtest.FakeGlobalTransactor{}
	sessions := shared.NewSessionHelper(globalTx, st.Repositories(), nil, nil, nil, clock, shared.CustomerSettings{})

	svc := credential.New(credential.Deps{
		Tx:          tx,
		GlobalTx:    globalTx,
		SessionRepo: st.Sessions,
		TeamAPIKeys: st.TeamAPIKeys,
		PATs:        st.PATs,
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
	hitsBefore := st.PATs.ResolveHits()
	_, err = svc.ResolveCredential(t.Context(), public.CredentialRequest{
		Token: testPAT,
		Kind:  authctx.CredentialPAT,
	})
	_ = apperrtest.RequireKind(t, err, apperr.KindUnauthenticated)
	if st.PATs.ResolveHits() != hitsBefore {
		t.Fatal("P1-03: test PAT should fail fast before DB lookup")
	}

	// 5. P1-03: CreatePersonalAccessToken rejects "test" environment on live deployment.
	_, err = svc.CreatePersonalAccessToken(t.Context(), public.CreatePersonalAccessTokenInput{
		UserID:      userID,
		Name:        "bad-env",
		Environment: "test",
		Scopes:      []string{string(authctx.SelfRead)},
	})
	_ = apperrtest.RequireKind(t, err, apperr.KindInvalidInput)

	// 6. NegativeCache sheds repeat invalid PAT DB lookups.
	hitsBefore = st.PATs.ResolveHits()
	_, _ = svc.ResolveCredential(t.Context(), public.CredentialRequest{Token: unknownPAT, Kind: authctx.CredentialPAT})
	_, _ = svc.ResolveCredential(t.Context(), public.CredentialRequest{Token: unknownPAT, Kind: authctx.CredentialPAT})
	if st.PATs.ResolveHits() != hitsBefore+1 || negCache.Hits() != 1 {
		t.Fatalf("expected 1 DB lookup + 1 negative cache hit, got dbHits=%d negHits=%d", st.PATs.ResolveHits()-hitsBefore, negCache.Hits())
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
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListTeamAPIKeys(t.Context(), public.ListTeamAPIKeysInput{TeamID: teamID, ActorID: userID, Limit: -1})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
}
