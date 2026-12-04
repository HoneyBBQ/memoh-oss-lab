package integration_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/db/migrations"
	"github.com/felinics/memoh/v2/domains/iam"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/admin"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/factor"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/identity"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/team"
	"github.com/felinics/memoh/v2/domains/iam/internal/store"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	notif "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
	"github.com/felinics/memoh/v2/kernel/redis"
)

const hoursPerDay = 24

type lifecycleHarness struct {
	mod      *iam.Module
	team     *team.Service
	identity *identity.Service
	admin    *admin.Service
}

type waitlistEventRecorder struct {
	inner        *events.TxPublisher
	failWaitlist error
	lastWaitlist *public.WaitlistApprovedV1
}

type lifecycleMailRecorder struct {
	criticalCalls int
	code          string
	inviteToken   string
}

type lifecycleAdminAuditor struct {
	calls int
}

func newLifecycleHarness(t *testing.T, cfg iam.Config, deps iam.Dependencies) *lifecycleHarness {
	t.Helper()

	mod := iam.New(cfg, deps)
	t.Cleanup(func() { _ = mod.Close() })

	adminWriter := deps.AdminWriter
	if adminWriter == nil {
		adminWriter = deps.Pool
	}
	globalEvents := deps.GlobalEvents
	if globalEvents == nil && deps.Events != nil {
		globalEvents, _ = deps.Events.(events.GlobalPublisher)
	}
	auditor := deps.StaffAuditor
	if auditor == nil {
		auditor = deps.Extension.StaffAuditor
	}

	var patRotationGrace time.Duration
	if cfg.PATRotationGraceMinutes != nil {
		patRotationGrace = time.Duration(*cfg.PATRotationGraceMinutes) * time.Minute
	}
	custSettings := shared.CustomerSettings{
		PublicBaseURL:           cfg.PublicBaseURL,
		AdmissionMode:           cfg.AdmissionMode,
		OTPPepper:               cfg.OTPPepper,
		OTPTTL:                  time.Duration(cfg.OTPTTLMinutes) * time.Minute,
		OTPMaxAttempts:          cfg.OTPMaxAttempts,
		SessionTTL:              time.Duration(cfg.SessionTTLHours) * time.Hour,
		TeamDeletionGrace:       time.Duration(cfg.TeamDeleteGraceDays) * hoursPerDay * time.Hour,
		PATDefaultTTL:           time.Duration(cfg.DefaultPATExpiryDays) * hoursPerDay * time.Hour,
		PATMaxTTL:               time.Duration(cfg.MaxPATExpiryDays) * hoursPerDay * time.Hour,
		PATRotationGrace:        patRotationGrace,
		PATRotationGraceSet:     cfg.PATRotationGraceMinutes != nil,
		PATMaxRotationGrace:     time.Duration(cfg.PATMaxRotationGraceHours) * time.Hour,
		TOTPIssuer:              cfg.TOTPIssuer,
		StepUpWindow:            time.Duration(cfg.StepUpWindowMinutes) * time.Minute,
		DefaultPersonalTeamName: cfg.DefaultPersonalTeamName,
		DefaultPasskeyNickname:  cfg.DefaultPasskeyNickname,
		WaitlistCooldown:        time.Duration(cfg.WaitlistCooldownHours) * time.Hour,
		InvitationTTL:           time.Duration(cfg.InvitationTTLHours) * time.Hour,
		EmailChangeTTL:          time.Duration(cfg.EmailChangeTTLMinutes) * time.Minute,
		FactorChallengeTTL:      time.Duration(cfg.FactorChallengeTTLMinutes) * time.Minute,
		FirstFactorWindow:       time.Duration(cfg.FirstFactorWindowMinutes) * time.Minute,
		FactorAlertTTL:          time.Duration(cfg.FactorAlertTTLHours) * time.Hour,
		LoginPath:               cfg.Routes.LoginPath,
		TeamInvitePathPrefix:    cfg.Routes.TeamInvitePathPrefix,
		EmailChangeCancelPath:   cfg.Routes.EmailChangeCancelPath,
		MaxTeamsPerUser:         cfg.MaxTeamsPerUser,
	}
	rateSettings := shared.RateLimitSettings{
		PublicPerIP:    cfg.PublicRateLimitPerIP,
		PublicPerEmail: cfg.PublicRateLimitPerEmail,
		AuthAction:     cfg.AuthActionRateLimit,
		Invite:         cfg.InviteRateLimit,
	}

	repos := store.New().Repositories()
	clock := shared.NewClock(deps.Now)
	policy := shared.NewPolicy(deps.Extension.PermissionContributors, strings.TrimSpace(cfg.CredentialEnvironment))
	rates := shared.NewRateGuard(deps.Limiter, nil, rateSettings)
	mailer := shared.NewCriticalMailer(deps.Critical, deps.Jobs)
	security := shared.NewSecurityRecorder(repos.Users, deps.Events, globalEvents, deps.LocaleMatcher, nil, clock)
	sessions := shared.NewSessionHelper(deps.Pool, repos, security, mailer, rates, clock, custSettings)

	teamSvc := team.New(team.Deps{
		Tx: deps.Pool, SystemReader: deps.SystemReader, AdminReader: deps.AdminReader,
		Users: repos.Users, Teams: repos.Teams, Invitations: repos.Invitations,
		Events: deps.Events, Jobs: deps.Jobs, Flags: deps.Flags, DefaultMail: deps.Default,
		Middlewares: deps.Extension.TeamMiddlewares, Sessions: sessions, Security: security,
		Rates: rates, Policy: policy, Locale: deps.LocaleMatcher, Clock: clock, Settings: custSettings,
	})
	factorSvc := factor.New(factor.Deps{
		Users: repos.Users, Credentials: repos.Credentials, Ceremonies: repos.Ceremonies,
		Sessions: sessions, Security: security, Mailer: mailer, Rates: rates,
		Locale: deps.LocaleMatcher, Clock: clock, Settings: custSettings,
	})
	identitySvc := identity.New(identity.Deps{
		Tx: deps.Pool, GlobalRead: deps.Pool, GlobalExec: deps.Pool,
		SystemReader: deps.SystemReader, AdminReader: deps.AdminReader,
		Users: repos.Users, Teams: repos.Teams, Waitlist: repos.Waitlist, Credentials: repos.Credentials, Ceremonies: repos.Ceremonies,
		Events: deps.Events, GlobalEvents: globalEvents, Flags: deps.Flags, Middlewares: deps.Extension.TeamMiddlewares,
		TeamSvc: teamSvc, FactorSvc: factorSvc, Sessions: sessions, Security: security,
		Mailer: mailer, Rates: rates, Policy: policy, Locale: deps.LocaleMatcher, Clock: clock, Settings: custSettings,
	})
	adminSvc := admin.New(admin.Deps{
		AdminReader: deps.AdminReader, AdminWriter: adminWriter, SystemReader: deps.SystemReader,
		Users: repos.Users, Teams: repos.Teams, Waitlist: repos.Waitlist, Credentials: repos.Credentials, Ceremonies: repos.Ceremonies,
		GlobalEvents: globalEvents, Auditor: auditor, Security: security,
		Policy: policy, Locale: deps.LocaleMatcher, Clock: clock, Settings: custSettings,
	})

	return &lifecycleHarness{
		mod:      mod,
		team:     teamSvc,
		identity: identitySvc,
		admin:    adminSvc,
	}
}

func (a *lifecycleAdminAuditor) WithAdminAuditScope(ctx context.Context, _ authctx.AdminAuditInput, fn func(context.Context) error) error {
	a.calls++
	return fn(ctx)
}

func migrateIAMOSSSchema(ctx context.Context, cfg db.MigrateConfig) error {
	if err := db.MigrateUp(ctx, cfg, migrations.FS, "."); err != nil {
		return err
	}
	poolCfg := db.DefaultPoolConfig()
	poolCfg.DSN = cfg.DSN
	poolCfg.MinConns, poolCfg.MaxConns = 0, 2
	poolCfg.PoolName = "migrator"
	poolCfg.DisablePoolStats = true
	migPool, err := db.Open(ctx, poolCfg)
	if err != nil {
		return err
	}
	defer migPool.Close()
	return jobs.MigrateSchema(ctx, migPool.RawPool())
}

func openLifecyclePool(t *testing.T, dsn string, maxConns int32) *db.Pool {
	t.Helper()
	poolCfg := db.DefaultPoolConfig()
	poolCfg.DSN = config.NewSecret(dsn)
	poolCfg.MinConns, poolCfg.MaxConns = 0, maxConns
	pool, err := db.Open(t.Context(), poolCfg)
	okResult(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func TestCustomerLifecycleOnTenantPostgres(t *testing.T) {
	dsn := os.Getenv("MEMOH_IAM_STORE_TEST_DSN")
	adminRWDSN := os.Getenv("MEMOH_IAM_ADMIN_RW_TEST_DSN")
	adminRODSN := os.Getenv("MEMOH_IAM_ADMIN_RO_TEST_DSN")
	workerDSN := os.Getenv("MEMOH_IAM_WORKER_TEST_DSN")

	var (
		pool        *db.Pool
		adminWriter *db.Pool
		adminReader *db.Pool
		workerPool  *db.Pool
	)
	if dsn == "" {
		dbtest.RequirePostgres(t)
		cluster, err := dbtest.StartTemplatePostgres(t.Context(), dbtest.ClusterSpec{
			Migrate: migrateIAMOSSSchema,
		})
		okResult(t, err)
		t.Cleanup(func() {
			if closeErr := cluster.Close(context.WithoutCancel(t.Context())); closeErr != nil {
				t.Errorf("cluster.Close: %v", closeErr)
			}
		})
		testDB := cluster.NewDatabase(t)
		pools := testDB.OpenRolePools(t)
		// Single-connection pool on tenant role proves P0-11 SPI middlewares run on the same tx without pool deadlock.
		pool = openLifecyclePool(t, testDB.App, 1)
		adminWriter = pools.AdminRW
		adminReader = pools.AdminRO
		workerPool = pools.Worker
	} else {
		pool = openLifecyclePool(t, dsn, 1)
		if adminRWDSN != "" {
			adminWriter = openLifecyclePool(t, adminRWDSN, 2)
		}
		if adminRODSN != "" {
			adminReader = openLifecyclePool(t, adminRODSN, 2)
		}
		if workerDSN != "" {
			workerPool = openLifecyclePool(t, workerDSN, 2)
		}
	}

	// Single-tx SPI admission middleware: proves CreateTeam, TransferOwnership, and DeleteTeam
	// pre-fetch owned team IDs on the same tx and run read-only checks on MaxConns=1 without
	// ErrNestedTx or connection-pool deadlock.
	var (
		spiCreateTeamQueries int
		spiLastOwnedTeamIDs  []public.TeamID
		spiTransferChecks    int
		spiDeleteChecks      int
	)
	spiMiddleware := iamspi.TeamAdmissionMiddlewares{
		CreateTeam: []iamspi.CreateTeamMiddleware{
			func(ctx context.Context, scope db.ScopedReader, ownerUserID public.UserID, ownedTeamIDs []public.TeamID, next func(context.Context) error) error {
				spiLastOwnedTeamIDs = ownedTeamIDs
				if len(ownedTeamIDs) > 0 {
					// Prove db.WithTeamReadScope switches FORCE RLS team scope read-only on the same tx!
					if scopeErr := db.WithTeamReadScope(ctx, scope, ownedTeamIDs[0].UUID(), func(rCtx context.Context, r db.Reader) error {
						_, teamErr := store.New().GetTeamByID(rCtx, r, ownedTeamIDs[0])
						return teamErr
					}); scopeErr != nil {
						return fmt.Errorf("SPI middleware WithTeamReadScope failed: %w", scopeErr)
					}
				}
				if err := next(ctx); err != nil {
					return err
				}
				// Querying the newly inserted owner inside the same tx on MaxConns=1 proves both
				// single-transaction visibility and zero connection-pool deadlock.
				if _, qErr := store.New().GetUserByID(ctx, scope, ownerUserID); qErr != nil {
					return fmt.Errorf("SPI middleware query on tx db.ScopedReader failed: %w", qErr)
				}
				spiCreateTeamQueries++
				return nil
			},
		},
		TransferOwnership: []iamspi.TransferOwnershipMiddleware{
			func(ctx context.Context, scope db.ScopedReader, _ public.TeamID, _, toOwnerID public.UserID, _ []public.TeamID, next func(context.Context) error) error {
				if _, qErr := store.New().GetUserByID(ctx, scope, toOwnerID); qErr != nil {
					return fmt.Errorf("SPI transfer middleware query failed: %w", qErr)
				}
				spiTransferChecks++
				return next(ctx)
			},
		},
		DeleteTeam: []iamspi.DeleteTeamMiddleware{
			func(ctx context.Context, r db.Reader, teamID public.TeamID, _ public.UserID, next func(context.Context) error) error {
				if _, qErr := store.New().GetTeamByID(ctx, r, teamID); qErr != nil {
					return fmt.Errorf("SPI delete middleware query failed: %w", qErr)
				}
				spiDeleteChecks++
				return next(ctx)
			},
		},
	}

	cfg := iam.DefaultConfig()
	cfg.OTPPepper = config.NewSecret(uuid.NewV4().String())
	gate := flags.NewStore([]flags.Rule{{Key: public.FlagRegistrationMode, StringValue: new(string(public.AdmissionWaitlist))}})
	mail := &lifecycleMailRecorder{}
	jobEnq := &jobstest.FakeEnqueuer{}
	pub := &waitlistEventRecorder{inner: events.NewTxPublisher(jobEnq, events.NewSubscriberRegistry())}
	auditor := &lifecycleAdminAuditor{}

	deps := iam.Dependencies{
		Pool:         pool,
		AdminReader:  adminReader,
		AdminWriter:  adminWriter,
		SystemReader: workerPool,
		Events:       pub,
		Flags:        gate,
		Jobs:         jobEnq,
		StaffAuditor: auditor,
		Limiter:      redis.NewMemoryRateLimiter(),
		Critical:     mail,
		Default:      mail,
		Extension:    iamspi.Extension{TeamMiddlewares: spiMiddleware},
	}
	h := newLifecycleHarness(t, cfg, deps)

	ctx := t.Context()
	staffID := uuid.NewV4()
	staffCtx := authctx.WithContext(ctx, authctx.AuthContext{
		Plane:       authctx.PlaneStaff,
		ActorID:     staffID,
		StaffRole:   public.StaffOps,
		Permissions: []authctx.Permission{authctx.StaffReadOnly, public.PermStaffWrite},
	})

	email := uuid.NewV4().String() + "@example.test"
	pending, err := h.identity.SendEmailOTP(ctx, public.SendEmailOTPInput{Email: email}, "")
	okResult(t, err)
	queued, err := h.identity.VerifyEmailOTP(ctx, public.VerifyEmailOTPInput{ChallengeID: pending.ChallengeID, Code: mail.code, UserDisplayName: "Member A"})
	okResult(t, err)
	if queued.Outcome != public.LoginWaitlistRequired || !queued.User.ID.IsZero() || queued.SessionToken != "" {
		t.Fatal("verified waitlist email was provisioned")
	}
	entry, err := store.New().GetWaitlistEntryByEmail(ctx, pool, email)
	okResult(t, err)
	_, decideErr := h.admin.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{EntryID: entry.ID, StaffID: staffID, Approved: true})
	_ = apperrtest.RequireError(t, decideErr, apperr.KindInvalidInput, authctx.CodeInvalidAuditReason)
	rejected, err := h.admin.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{EntryID: entry.ID, StaffID: staffID, Reason: "Capacity unavailable"})
	okResult(t, err)
	if rejected.Status != public.WaitlistRejected || rejected.CooldownUntil == nil || !rejected.CooldownUntil.After(time.Now()) {
		t.Fatalf("rejection did not start a reapplication cooldown: %+v", rejected)
	}
	okResult(t, h.identity.SubmitWaitlist(ctx, public.SubmitWaitlistInput{Email: email, DisplayName: "This should not be saved"}, ""))
	stillRejected, err := store.New().GetWaitlistEntryByEmail(ctx, pool, email)
	okResult(t, err)
	if stillRejected.Status != public.WaitlistRejected || stillRejected.DisplayName != entry.DisplayName {
		t.Fatal("resubmission during cooldown modified the entry")
	}

	// Opening admission rejects SubmitWaitlist (P1-13) and converts any pre-existing queue entry on signup.
	gate.Replace([]flags.Rule{{Key: public.FlagRegistrationMode, StringValue: new(string(public.AdmissionOpen))}})
	_ = apperrtest.RequireError(t, h.identity.SubmitWaitlist(ctx, public.SubmitWaitlistInput{Email: uuid.NewV4().String() + "@example.test"}, ""), apperr.KindPrecondition, public.CodeAdmissionDenied)
	login := sendAndVerify(t, h.identity, mail, email, "")
	if login.User.EmailNormalized != email || login.Membership == nil || login.Membership.Member.Role != public.RoleOwner {
		t.Fatal("approved signup did not create an owner and personal team")
	}
	if spiCreateTeamQueries < 1 {
		t.Fatalf("expected P0-11 single-tx SPI CreateTeam middleware to run on signup, got %d calls", spiCreateTeamQueries)
	}
	converted, err := store.New().GetWaitlistEntryByEmail(ctx, pool, email)
	okResult(t, err)
	if converted.Status != public.WaitlistConverted {
		t.Fatalf("verified signup did not convert the waitlist entry: %+v", converted)
	}
	mine, err := h.team.ListMyTeams(ctx, login.User.ID, nil)
	okResult(t, err)
	if len(mine) != 1 || mine[0].Team.ID != login.Membership.Team.ID {
		t.Fatalf("ListMyTeams returned unexpected memberships: %+v", mine)
	}
	owner := public.TeamActor{TeamID: mine[0].Team.ID, ActorID: login.User.ID}
	_ = apperrtest.RequireError(t, h.team.LeaveTeam(ctx, owner), apperr.KindPrecondition, public.CodeLastOwner)

	// Switch back to WAITLIST to submit an applicant, then approve via role_admin_rw and verify zero-PII event (P1-09).
	gate.Replace([]flags.Rule{{Key: public.FlagRegistrationMode, StringValue: new(string(public.AdmissionWaitlist))}})
	approvedEmail := uuid.NewV4().String() + "@example.test"
	okResult(t, h.identity.SubmitWaitlist(ctx, public.SubmitWaitlistInput{Email: approvedEmail, DisplayName: "Approved"}, ""))
	approvedEntry, err := store.New().GetWaitlistEntryByEmail(ctx, pool, approvedEmail)
	okResult(t, err)
	pub.failWaitlist = errors.New("waitlist event outbox failed")
	if _, decideErr := h.admin.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{EntryID: approvedEntry.ID, StaffID: staffID, Reason: "Admitted", Approved: true}); !errors.Is(decideErr, pub.failWaitlist) {
		t.Fatalf("approval did not fail when the outbox write failed: %v", decideErr)
	}
	stillWaiting, err := store.New().GetWaitlistEntryByEmail(ctx, pool, approvedEmail)
	okResult(t, err)
	if stillWaiting.Status != public.WaitlistWaiting {
		t.Fatal("approval survived the outbox transaction failure")
	}
	pub.failWaitlist = nil
	_, err = h.admin.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{EntryID: approvedEntry.ID, StaffID: staffID, Reason: "Admitted", Approved: true})
	okResult(t, err)
	if pub.lastWaitlist == nil || pub.lastWaitlist.EntryID != approvedEntry.ID {
		t.Fatalf("expected WaitlistApprovedV1 event with EntryID=%s, got %+v", approvedEntry.ID, pub.lastWaitlist)
	}
	if adminReader != nil || workerPool != nil {
		wlRead, wlErr := h.mod.GetWaitlistEntryByIDGlobal(ctx, approvedEntry.ID)
		okResult(t, wlErr)
		if wlRead.EmailNormalized != approvedEmail {
			t.Fatalf("GetWaitlistEntryByIDGlobal returned unexpected email %q", wlRead.EmailNormalized)
		}
	}

	modeSwitchEmail := uuid.NewV4().String() + "@example.test"
	modeSwitchChallenge, err := h.identity.SendEmailOTP(ctx, public.SendEmailOTPInput{Email: modeSwitchEmail}, "")
	okResult(t, err)
	gate.Replace([]flags.Rule{{Key: public.FlagRegistrationMode, StringValue: new(string(public.AdmissionInviteOnly))}})
	modeSwitchIn := public.VerifyEmailOTPInput{Email: modeSwitchEmail, ChallengeID: modeSwitchChallenge.ChallengeID, Code: mail.code}
	inviteRequired, err := h.identity.VerifyEmailOTP(ctx, modeSwitchIn)
	okResult(t, err)
	if inviteRequired.Outcome != public.LoginInviteRequired || !inviteRequired.User.ID.IsZero() || inviteRequired.SessionToken != "" {
		t.Fatal("verified email bypassed closed admission")
	}
	_, verifyErr := h.identity.VerifyEmailOTP(ctx, modeSwitchIn)
	_ = apperrtest.RequireError(t, verifyErr, apperr.KindUnauthenticated, public.CodeOTPInvalid)
	_ = apperrtest.RequireError(t, h.identity.SubmitWaitlist(ctx, public.SubmitWaitlistInput{Email: modeSwitchEmail}, ""), apperr.KindPermissionDenied, public.CodeAdmissionDenied)

	approvedLogin := sendAndVerify(t, h.identity, mail, approvedEmail, "")
	if approvedLogin.Membership == nil || approvedLogin.Membership.Member.Role != public.RoleOwner {
		t.Fatal("a staff-approved email could not create a personal team in INVITE_ONLY")
	}
	inviteEmail := uuid.NewV4().String() + "@example.test"
	before := mail.criticalCalls
	suppressed, err := h.identity.SendEmailOTP(ctx, public.SendEmailOTPInput{Email: inviteEmail}, "")
	okResult(t, err)
	if suppressed.ChallengeID == uuid.Nil() || !suppressed.ExpiresAt.After(time.Now()) || mail.criticalCalls != before {
		t.Fatalf("suppressed branch sent a message or returned a distinguishable shape: %+v", suppressed)
	}
	_, err = h.team.CreateInvitation(ctx, public.CreateInvitationInput{TeamActor: owner, Email: inviteEmail, Role: public.RoleMember})
	okResult(t, err)
	if mail.inviteToken == "" {
		t.Fatal("missing invitation delivery token")
	}
	invited := sendAndVerify(t, h.identity, mail, inviteEmail, mail.inviteToken)
	invitedTeams, err := h.team.ListMyTeams(ctx, invited.User.ID, nil)
	okResult(t, err)
	if len(invitedTeams) != 1 || invitedTeams[0].Team.ID != owner.TeamID || invitedTeams[0].Member.Role != public.RoleMember {
		t.Fatalf("invited signup did not join exactly the target team: %+v", invitedTeams)
	}
	_, delErr := h.team.ScheduleTeamDeletion(ctx, public.TeamActor{TeamID: owner.TeamID, ActorID: invited.User.ID})
	_ = apperrtest.RequireError(t, delErr, apperr.KindPermissionDenied, public.CodeTeamForbidden)
	if _, transferErr := h.team.TransferOwnership(ctx, public.TeamMemberInput{TeamActor: owner, UserID: invited.User.ID}); transferErr != nil {
		t.Fatalf("transfer ownership: %v", transferErr)
	}
	if spiTransferChecks < 1 {
		t.Fatalf("expected single-tx SPI TransferOwnership middleware to run, got %d", spiTransferChecks)
	}
	_, delErr = h.team.ScheduleTeamDeletion(ctx, owner)
	_ = apperrtest.RequireError(t, delErr, apperr.KindPermissionDenied, public.CodeTeamForbidden)
	scheduled, err := h.team.ScheduleTeamDeletion(ctx, public.TeamActor{TeamID: owner.TeamID, ActorID: invited.User.ID})
	okResult(t, err)
	if spiDeleteChecks < 1 {
		t.Fatalf("expected single-tx SPI DeleteTeam middleware to run, got %d", spiDeleteChecks)
	}
	if scheduled.Status != public.TeamPendingDeletion || scheduled.DeleteAfter == nil {
		t.Fatalf("unexpected scheduled team deletion state: %+v", scheduled)
	}
	_, _, teamErr := h.team.GetCurrentTeam(ctx, owner.TeamID)
	_ = apperrtest.RequireError(t, teamErr, apperr.KindNotFound, public.CodeTeamNotFound)

	// P0-10 & P0-13: Admin SuspendTeam on role_admin_rw + GDPR account erasure under FORCE RLS & WithTeamScope!
	// User `approvedLogin` owns 1 ACTIVE team (`approvedTeamID`). Create a second team (`suspendedTeamID`),
	// schedule `approvedTeamID` for deletion, suspend `suspendedTeamID` via AdminWriter, and verify DeleteMyAccount
	// succeeds without GDPR deadlock (expedites PENDING_DELETION to DELETED and detaches SUSPENDED team).
	if adminWriter != nil {
		approvedTeamID := approvedLogin.Membership.Team.ID
		secondTeam, teamCreateErr := h.team.CreateTeam(ctx, public.CreateTeamInput{
			OwnerID:     approvedLogin.User.ID,
			Slug:        "gdpr-susp-" + uuid.NewV4().String()[:8],
			DisplayName: "Suspended Team",
		})
		okResult(t, teamCreateErr)
		if len(spiLastOwnedTeamIDs) != 1 || spiLastOwnedTeamIDs[0] != approvedTeamID {
			t.Fatalf("expected CreateTeamMiddleware ownedTeamIDs=[%s], got %v", approvedTeamID, spiLastOwnedTeamIDs)
		}
		suspendedTeamID := secondTeam.Team.ID

		// Verify ListTeamsByIDsGlobal batch loader works on live PG18.
		teamMap, listErr := h.mod.ListTeamsByIDsGlobal(ctx, []public.TeamID{approvedTeamID, suspendedTeamID})
		okResult(t, listErr)
		if len(teamMap) != 2 {
			t.Fatalf("ListTeamsByIDsGlobal returned %d teams, want 2", len(teamMap))
		}

		// Suspend second team on role_admin_rw (proves P0-10 + WithTeamScope on AdminWriter).
		suspTeam, suspErr := h.admin.SuspendTeam(staffCtx, suspendedTeamID, "billing dispute")
		okResult(t, suspErr)
		if suspTeam.Status != public.TeamSuspended {
			t.Fatalf("SuspendTeam status = %s, want SUSPENDED", suspTeam.Status)
		}

		// Refresh step-up on approvedLogin session so DeleteMyAccount passes step-up check.
		okResult(t, pool.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
			return store.New().VerifySessionStepUp(txCtx, tx, approvedLogin.Session.ID, "AAL2", time.Now().UTC())
		}))

		// While approvedTeamID is still ACTIVE, DeleteMyAccount MUST still fail with CodeSoleOwnerMustTransferOrDeleteTeam.
		actor := public.SessionActor{UserID: approvedLogin.User.ID, SessionID: approvedLogin.Session.ID}
		_ = apperrtest.RequireError(t, h.identity.DeleteMyAccount(ctx, actor), apperr.KindPrecondition, public.CodeSoleOwnerMustTransferOrDeleteTeam)

		// Schedule approvedTeamID for deletion; now the user owns only PENDING_DELETION + SUSPENDED teams.
		schedTeam, schedErr := h.team.ScheduleTeamDeletion(ctx, public.TeamActor{TeamID: approvedTeamID, ActorID: approvedLogin.User.ID})
		okResult(t, schedErr)
		if schedTeam.DeleteAfter == nil {
			t.Fatal("ScheduleTeamDeletion returned nil DeleteAfter")
		}
		// Verify periodic recovery sweeper query on real PG18 via role_system_ro: excluded before deadline,
		// keyset-paginated in (delete_after ASC, id ASC) order after deadline.
		beforeDue, _, _, scanBeforeErr := h.team.ScanExpiredPendingDeletionTeams(ctx, time.Now().UTC(), ports.TeamPurgeCursor{}, 10)
		okResult(t, scanBeforeErr)
		if len(beforeDue) != 0 {
			t.Fatalf("ScanExpiredPendingDeletionTeams before DeleteAfter = %v, want empty", beforeDue)
		}
		scanNow := schedTeam.DeleteAfter.Add(time.Minute)
		var scanned []public.TeamID
		var cursor ports.TeamPurgeCursor
		for range 10 {
			page, nextCursor, hasMore, scanPageErr := h.team.ScanExpiredPendingDeletionTeams(ctx, scanNow, cursor, 1)
			okResult(t, scanPageErr)
			scanned = append(scanned, page...)
			cursor = nextCursor
			if !hasMore {
				break
			}
		}
		if len(scanned) < 2 || scanned[len(scanned)-1] != approvedTeamID {
			t.Fatalf("keyset-paginated ScanExpiredPendingDeletionTeams = %v, want >=2 entries ending with %s", scanned, approvedTeamID)
		}
		afterCursor, _, _, scanNextErr := h.team.ScanExpiredPendingDeletionTeams(ctx, scanNow, cursor, 10)
		okResult(t, scanNextErr)
		if len(afterCursor) != 0 {
			t.Fatalf("ScanExpiredPendingDeletionTeams after final cursor = %v, want empty", afterCursor)
		}

		// P0-13: DeleteMyAccount MUST succeed cleanly under real FORCE RLS without deadlocking!
		okResult(t, h.identity.DeleteMyAccount(ctx, actor))

		// Verify user is tombstoned, PENDING_DELETION team was expedited to DELETED, and SUSPENDED team remains SUSPENDED with owner detached.
		tombstoned, userReadErr := h.mod.GetUserByIDGlobal(ctx, approvedLogin.User.ID)
		okResult(t, userReadErr)
		if tombstoned.Status != public.UserDeletedTombstone {
			t.Fatalf("erased user status = %s, want DELETED_TOMBSTONE", tombstoned.Status)
		}
		expedited, expReadErr := h.mod.GetTeamByIDGlobal(ctx, approvedTeamID)
		okResult(t, expReadErr)
		if expedited.Status != public.TeamDeleted {
			t.Fatalf("PENDING_DELETION team status after account erasure = %s, want DELETED", expedited.Status)
		}
		stillSuspended, suspReadErr := h.mod.GetTeamByIDGlobal(ctx, suspendedTeamID)
		okResult(t, suspReadErr)
		if stillSuspended.Status != public.TeamSuspended {
			t.Fatalf("SUSPENDED team status after account erasure = %s, want SUSPENDED", stillSuspended.Status)
		}
	}

	// Existing ACTIVE accounts can still log in when admission is closed, and revocation invalidates resolution immediately.
	second := sendAndVerify(t, h.identity, mail, email, "")
	sessions, err := h.identity.ListSessions(ctx, login.User.ID, second.Session.ID)
	okResult(t, err)
	if len(sessions) != 2 || !sessions[0].Current || sessions[1].Current {
		t.Fatalf("unexpected session list: %+v", sessions)
	}
	okResult(t, h.identity.RevokeOtherSessions(ctx, login.User.ID, second.Session.ID))
	_, resolveErr := h.mod.CredentialResolver().ResolveCredential(ctx, public.CredentialRequest{
		Kind:  authctx.CredentialSession,
		Token: login.SessionToken,
	})
	_ = apperrtest.RequireError(t, resolveErr, apperr.KindUnauthenticated, "auth.invalid_token")
	okResult(t, h.identity.Logout(ctx, login.User.ID, second.Session.ID))
	_, resolveErr = h.mod.CredentialResolver().ResolveCredential(ctx, public.CredentialRequest{
		Kind:  authctx.CredentialSession,
		Token: second.SessionToken,
	})
	_ = apperrtest.RequireError(t, resolveErr, apperr.KindUnauthenticated, "auth.invalid_token")
}

func (w *waitlistEventRecorder) PublishTx(ctx context.Context, tx db.Tx, evt events.Envelope) error {
	return w.inner.PublishTx(ctx, tx, evt)
}

func (w *waitlistEventRecorder) PublishGlobalTx(ctx context.Context, tx db.GlobalTx, evt events.Envelope) error {
	if evt.Type == public.EventWaitlistApprovedV1 {
		if w.failWaitlist != nil {
			return w.failWaitlist
		}
		if payload, ok := evt.Data.(public.WaitlistApprovedV1); ok {
			w.lastWaitlist = &payload
		}
	}
	return w.inner.PublishGlobalTx(ctx, tx, evt)
}

func (m *lifecycleMailRecorder) EnqueueCritical(_ context.Context, msg notif.CriticalMessage) error {
	m.criticalCalls++
	payload, ok := msg.Payload.(notif.AuthOTPPayload)
	if !ok {
		return fmt.Errorf("unexpected critical payload type %T", msg.Payload)
	}
	m.code = payload.Code.Reveal()
	return nil
}

func (m *lifecycleMailRecorder) PrepareCritical(ctx context.Context, msg notif.CriticalMessage) (jobs.BatchItem, error) {
	return jobs.BatchItem{}, m.EnqueueCritical(ctx, msg)
}

func (m *lifecycleMailRecorder) EnqueueDefault(_ context.Context, msg notif.DefaultEmailMessage) error {
	payload, ok := msg.Payload.(notif.TeamInvitedPayload)
	if !ok {
		return fmt.Errorf("unexpected default email payload type %T", msg.Payload)
	}
	m.inviteToken = strings.TrimPrefix(payload.ActionPath.Reveal(), iam.DefaultConfig().Routes.TeamInvitePathPrefix)
	return nil
}

func (m *lifecycleMailRecorder) PrepareDefault(ctx context.Context, msg notif.DefaultEmailMessage) (jobs.BatchItem, error) {
	return jobs.BatchItem{}, m.EnqueueDefault(ctx, msg)
}

func sendAndVerify(t *testing.T, idSvc *identity.Service, mail *lifecycleMailRecorder, email, invite string) public.LoginResult {
	t.Helper()
	challenge, err := idSvc.SendEmailOTP(t.Context(), public.SendEmailOTPInput{Email: email, InvitationToken: invite}, "")
	okResult(t, err)
	login, err := idSvc.VerifyEmailOTP(t.Context(), public.VerifyEmailOTPInput{
		ChallengeID: challenge.ChallengeID, Code: mail.code, InvitationToken: invite,
	})
	okResult(t, err)
	if login.SessionToken == "" {
		t.Fatal("login did not issue a token")
	}
	return login
}

func okResult(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
