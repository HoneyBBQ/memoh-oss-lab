package integration_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/db/migrations"
	"github.com/felinics/memoh/v2/domains/iam"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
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
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const staffAuthHeader = "Bearer lifecycle-staff-ops"

type lifecycleBrowser struct {
	auth    iamv1connect.AuthServiceClient
	account iamv1connect.AccountServiceClient
	team    iamv1connect.TeamServiceClient
	origin  *url.URL
}

type waitlistEventRecorder struct {
	mu                  sync.Mutex
	inner               *events.TxPublisher
	failWaitlist        error
	failedWaitlistCalls int
	lastWaitlist        *public.WaitlistApprovedV1
}

type lifecycleMailRecorder struct {
	mu            sync.Mutex
	criticalCalls int
	code          string
	inviteToken   string
}

type lifecycleAdminAuditor struct {
	calls atomic.Int32
}

type spiStats struct {
	createTeamQueries int
	transferChecks    int
	deleteChecks      int
	lastOwnedTeamIDs  []public.TeamID
}

type spiProbe struct {
	mu                sync.Mutex
	createTeamQueries int
	lastOwnedTeamIDs  []public.TeamID
	transferChecks    int
	deleteChecks      int
}

func newLifecycleBrowser(t *testing.T, srv *httptest.Server) lifecycleBrowser {
	t.Helper()
	origin, err := url.Parse(srv.URL)
	okResult(t, err)
	jar, err := cookiejar.New(nil)
	okResult(t, err)
	client := *srv.Client()
	client.Jar = jar
	return lifecycleBrowser{
		auth:    iamv1connect.NewAuthServiceClient(&client, srv.URL),
		account: iamv1connect.NewAccountServiceClient(&client, srv.URL),
		team:    iamv1connect.NewTeamServiceClient(&client, srv.URL),
		origin:  origin,
	}
}

func (w *waitlistEventRecorder) PublishTx(ctx context.Context, tx db.Tx, evt events.Envelope) error {
	return w.inner.PublishTx(ctx, tx, evt)
}

func (w *waitlistEventRecorder) PublishGlobalTx(ctx context.Context, tx db.GlobalTx, evt events.Envelope) error {
	if evt.Type == public.EventWaitlistApprovedV1 {
		w.mu.Lock()
		failErr := w.failWaitlist
		if failErr != nil {
			w.failedWaitlistCalls++
			w.mu.Unlock()
			return failErr
		}
		if payload, ok := evt.Data.(public.WaitlistApprovedV1); ok {
			cp := payload
			w.lastWaitlist = &cp
		}
		w.mu.Unlock()
	}
	return w.inner.PublishGlobalTx(ctx, tx, evt)
}

func (w *waitlistEventRecorder) setFailWaitlist(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.failWaitlist = err
}

func (w *waitlistEventRecorder) failedCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.failedWaitlistCalls
}

func (w *waitlistEventRecorder) lastApproved() *public.WaitlistApprovedV1 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lastWaitlist == nil {
		return nil
	}
	cp := *w.lastWaitlist
	return &cp
}

func (m *lifecycleMailRecorder) EnqueueCritical(_ context.Context, msg notif.CriticalMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	m.mu.Lock()
	defer m.mu.Unlock()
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

func (m *lifecycleMailRecorder) lastCode() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.code
}

func (m *lifecycleMailRecorder) criticalCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.criticalCalls
}

func (m *lifecycleMailRecorder) lastInviteToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inviteToken
}

func (a *lifecycleAdminAuditor) WithAdminAuditScope(ctx context.Context, _ authctx.AdminAuditInput, fn func(context.Context) error) error {
	a.calls.Add(1)
	return fn(ctx)
}

func (p *spiProbe) middlewares() iamspi.TeamAdmissionMiddlewares {
	return iamspi.TeamAdmissionMiddlewares{
		CreateTeam: []iamspi.CreateTeamMiddleware{
			func(ctx context.Context, scope db.ScopedReader, ownerUserID public.UserID, ownedTeamIDs []public.TeamID, next func(context.Context) error) error {
				p.mu.Lock()
				p.lastOwnedTeamIDs = slices.Clone(ownedTeamIDs)
				p.mu.Unlock()
				if len(ownedTeamIDs) > 0 {
					// Prove db.WithTeamReadScope switches FORCE RLS team scope read-only on the same tx.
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
				p.mu.Lock()
				p.createTeamQueries++
				p.mu.Unlock()
				return nil
			},
		},
		TransferOwnership: []iamspi.TransferOwnershipMiddleware{
			func(ctx context.Context, scope db.ScopedReader, _ public.TeamID, _, toOwnerID public.UserID, _ []public.TeamID, next func(context.Context) error) error {
				if _, qErr := store.New().GetUserByID(ctx, scope, toOwnerID); qErr != nil {
					return fmt.Errorf("SPI transfer middleware query failed: %w", qErr)
				}
				p.mu.Lock()
				p.transferChecks++
				p.mu.Unlock()
				return next(ctx)
			},
		},
		DeleteTeam: []iamspi.DeleteTeamMiddleware{
			func(ctx context.Context, r db.Reader, teamID public.TeamID, _ public.UserID, next func(context.Context) error) error {
				if _, qErr := store.New().GetTeamByID(ctx, r, teamID); qErr != nil {
					return fmt.Errorf("SPI delete middleware query failed: %w", qErr)
				}
				p.mu.Lock()
				p.deleteChecks++
				p.mu.Unlock()
				return next(ctx)
			},
		},
	}
}

func (p *spiProbe) snapshot() spiStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return spiStats{
		createTeamQueries: p.createTeamQueries,
		transferChecks:    p.transferChecks,
		deleteChecks:      p.deleteChecks,
		lastOwnedTeamIDs:  slices.Clone(p.lastOwnedTeamIDs),
	}
}

func TestCustomerLifecycleOnTenantPostgres(t *testing.T) {
	pool, adminWriter, adminReader, workerPool := openLifecycleRolePools(t)

	// Single-tx SPI admission middleware proves CreateTeam, TransferOwnership, and DeleteTeam
	// pre-fetch owned team IDs on the same tx and run read-only checks on MaxConns=1 without
	// ErrNestedTx or connection-pool deadlock.
	probe := &spiProbe{}
	cfg := iam.DefaultConfig()
	cfg.OTPPepper = config.NewSecret(uuid.NewV4().String())
	gate := flags.NewStore([]flags.Rule{{Key: public.FlagRegistrationMode, StringValue: new(string(public.AdmissionWaitlist))}})
	mail := &lifecycleMailRecorder{}
	jobEnq := &jobstest.FakeEnqueuer{}
	pub := &waitlistEventRecorder{inner: events.NewTxPublisher(jobEnq, events.NewSubscriberRegistry())}
	auditor := &lifecycleAdminAuditor{}

	mod := iam.New(cfg, iam.Dependencies{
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
		Extension:    iamspi.Extension{TeamMiddlewares: probe.middlewares()},
	})
	t.Cleanup(func() { _ = mod.Close() })

	sessionCookieName := public.SessionCookieName(cfg.SessionCookieName, false)
	staffID := uuid.NewV4()
	pubSrv, adminSrv := mountIAMTestServers(t, mod, sessionCookieName, staffID)
	adminAuth := iamadminv1connect.NewAuthServiceClient(adminSrv.Client(), adminSrv.URL)
	adminTeam := iamadminv1connect.NewTeamServiceClient(adminSrv.Client(), adminSrv.URL)

	ctx := t.Context()
	ownerBrowser := newLifecycleBrowser(t, pubSrv)

	email := uuid.NewV4().String() + "@example.test"
	pendingResp, err := ownerBrowser.auth.SendEmailOTP(ctx, connect.NewRequest(&iamv1.SendEmailOTPRequest{Email: email}))
	okResult(t, err)
	queuedResp, err := ownerBrowser.auth.VerifyEmailOTP(ctx, connect.NewRequest(&iamv1.VerifyEmailOTPRequest{
		ChallengeId:     pendingResp.Msg.GetChallengeId(),
		Code:            mail.lastCode(),
		UserDisplayName: "Member A",
	}))
	okResult(t, err)
	if queuedResp.Msg.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_WAITLIST_REQUIRED ||
		queuedResp.Msg.GetUser() != nil ||
		extractCookieToken(queuedResp.Header(), sessionCookieName) != "" {
		t.Fatalf("verified waitlist email was provisioned: %+v", queuedResp.Msg)
	}
	entry, err := store.New().GetWaitlistEntryByEmail(ctx, pool, email)
	okResult(t, err)
	_, decideErr := adminAuth.ApproveWaitlistEntry(ctx, staffReq(&iamadminv1.ApproveWaitlistEntryRequest{EntryId: entry.ID.String()}))
	assertConnectError(t, decideErr, connect.CodeInvalidArgument, authctx.CodeInvalidAuditReason)
	rejectedResp, err := adminAuth.RejectWaitlistEntry(ctx, staffReq(&iamadminv1.RejectWaitlistEntryRequest{
		EntryId: entry.ID.String(),
		Reason:  "Capacity unavailable",
	}))
	okResult(t, err)
	rejected := rejectedResp.Msg.GetEntry()
	if rejected.GetStatus() != string(public.WaitlistRejected) || rejected.GetCooldownUntil() == nil || !rejected.GetCooldownUntil().AsTime().After(time.Now()) {
		t.Fatalf("rejection did not start a reapplication cooldown: %+v", rejected)
	}
	_, err = ownerBrowser.auth.SubmitWaitlist(ctx, connect.NewRequest(&iamv1.SubmitWaitlistRequest{
		Email:       email,
		DisplayName: "This should not be saved",
	}))
	okResult(t, err)
	stillRejected, err := store.New().GetWaitlistEntryByEmail(ctx, pool, email)
	okResult(t, err)
	if stillRejected.Status != public.WaitlistRejected || stillRejected.DisplayName != entry.DisplayName {
		t.Fatal("resubmission during cooldown modified the entry")
	}

	// Opening admission rejects SubmitWaitlist and converts any pre-existing queue entry on signup.
	gate.Replace([]flags.Rule{{Key: public.FlagRegistrationMode, StringValue: new(string(public.AdmissionOpen))}})
	_, openWlErr := ownerBrowser.auth.SubmitWaitlist(ctx, connect.NewRequest(&iamv1.SubmitWaitlistRequest{
		Email: uuid.NewV4().String() + "@example.test",
	}))
	assertConnectError(t, openWlErr, connect.CodeFailedPrecondition, public.CodeAdmissionDenied)
	login, firstSessionToken := sendAndVerify(t, ownerBrowser, mail, email, "", sessionCookieName)
	if login.GetUser().GetEmail() != email || len(login.GetTeams()) != 1 || login.GetTeams()[0].GetMember().GetRole() != string(public.RoleOwner) {
		t.Fatalf("approved signup did not create an owner and personal team: %+v", login)
	}
	if stats := probe.snapshot(); stats.createTeamQueries < 1 {
		t.Fatalf("expected single-tx SPI CreateTeam middleware to run on signup, got %d calls", stats.createTeamQueries)
	}
	converted, err := store.New().GetWaitlistEntryByEmail(ctx, pool, email)
	okResult(t, err)
	if converted.Status != public.WaitlistConverted {
		t.Fatalf("verified signup did not convert the waitlist entry: %+v", converted)
	}
	mineResp, err := ownerBrowser.team.ListMyTeams(ctx, connect.NewRequest(&iamv1.ListMyTeamsRequest{}))
	okResult(t, err)
	mine := mineResp.Msg.GetItems()
	if len(mine) != 1 || mine[0].GetTeam().GetId() != login.GetActiveTeamId() {
		t.Fatalf("ListMyTeams returned unexpected memberships: %+v", mine)
	}
	ownerTeamIDStr := mine[0].GetTeam().GetId()
	_, leaveErr := ownerBrowser.team.LeaveTeam(ctx, teamReq(ownerTeamIDStr, &iamv1.LeaveTeamRequest{}))
	assertConnectError(t, leaveErr, connect.CodeFailedPrecondition, public.CodeLastOwner)

	// Switch back to WAITLIST to submit an applicant, then approve via role_admin_rw and verify zero-PII event emission.
	gate.Replace([]flags.Rule{{Key: public.FlagRegistrationMode, StringValue: new(string(public.AdmissionWaitlist))}})
	approvedEmail := uuid.NewV4().String() + "@example.test"
	_, err = ownerBrowser.auth.SubmitWaitlist(ctx, connect.NewRequest(&iamv1.SubmitWaitlistRequest{
		Email:       approvedEmail,
		DisplayName: "Approved",
	}))
	okResult(t, err)
	approvedEntry, err := store.New().GetWaitlistEntryByEmail(ctx, pool, approvedEmail)
	okResult(t, err)
	pub.setFailWaitlist(errors.New("waitlist event outbox failed"))
	_, decideErr = adminAuth.ApproveWaitlistEntry(ctx, staffReq(&iamadminv1.ApproveWaitlistEntryRequest{
		EntryId: approvedEntry.ID.String(),
		Reason:  "Admitted",
	}))
	assertConnectError(t, decideErr, connect.CodeInternal, "")
	if pub.failedCount() != 1 {
		t.Fatalf("expected waitlist outbox failure hook to trigger once, got %d", pub.failedCount())
	}
	stillWaiting, err := store.New().GetWaitlistEntryByEmail(ctx, pool, approvedEmail)
	okResult(t, err)
	if stillWaiting.Status != public.WaitlistWaiting {
		t.Fatal("approval survived the outbox transaction failure")
	}
	pub.setFailWaitlist(nil)
	_, err = adminAuth.ApproveWaitlistEntry(ctx, staffReq(&iamadminv1.ApproveWaitlistEntryRequest{
		EntryId: approvedEntry.ID.String(),
		Reason:  "Admitted",
	}))
	okResult(t, err)
	lastWaitlist := pub.lastApproved()
	if lastWaitlist == nil || lastWaitlist.EntryID != approvedEntry.ID {
		t.Fatalf("expected WaitlistApprovedV1 event with EntryID=%s, got %+v", approvedEntry.ID, lastWaitlist)
	}
	if adminReader != nil || workerPool != nil {
		wlRead, wlErr := mod.GetWaitlistEntryByIDGlobal(ctx, approvedEntry.ID)
		okResult(t, wlErr)
		if wlRead.EmailNormalized != approvedEmail {
			t.Fatalf("GetWaitlistEntryByIDGlobal returned unexpected email %q", wlRead.EmailNormalized)
		}
	}

	modeSwitchBrowser := newLifecycleBrowser(t, pubSrv)
	modeSwitchEmail := uuid.NewV4().String() + "@example.test"
	modeSwitchChallenge, err := modeSwitchBrowser.auth.SendEmailOTP(ctx, connect.NewRequest(&iamv1.SendEmailOTPRequest{Email: modeSwitchEmail}))
	okResult(t, err)
	gate.Replace([]flags.Rule{{Key: public.FlagRegistrationMode, StringValue: new(string(public.AdmissionInviteOnly))}})
	modeSwitchIn := &iamv1.VerifyEmailOTPRequest{
		Email:       modeSwitchEmail,
		ChallengeId: modeSwitchChallenge.Msg.GetChallengeId(),
		Code:        mail.lastCode(),
	}
	inviteRequiredResp, err := modeSwitchBrowser.auth.VerifyEmailOTP(ctx, connect.NewRequest(modeSwitchIn))
	okResult(t, err)
	if inviteRequiredResp.Msg.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_INVITE_REQUIRED ||
		inviteRequiredResp.Msg.GetUser() != nil ||
		extractCookieToken(inviteRequiredResp.Header(), sessionCookieName) != "" {
		t.Fatalf("verified email bypassed closed admission: %+v", inviteRequiredResp.Msg)
	}
	_, verifyErr := modeSwitchBrowser.auth.VerifyEmailOTP(ctx, connect.NewRequest(modeSwitchIn))
	assertConnectError(t, verifyErr, connect.CodeUnauthenticated, public.CodeOTPInvalid)
	_, closedWlErr := modeSwitchBrowser.auth.SubmitWaitlist(ctx, connect.NewRequest(&iamv1.SubmitWaitlistRequest{Email: modeSwitchEmail}))
	assertConnectError(t, closedWlErr, connect.CodePermissionDenied, public.CodeAdmissionDenied)

	approvedBrowser := newLifecycleBrowser(t, pubSrv)
	approvedLogin, _ := sendAndVerify(t, approvedBrowser, mail, approvedEmail, "", sessionCookieName)
	if len(approvedLogin.GetTeams()) != 1 || approvedLogin.GetTeams()[0].GetMember().GetRole() != string(public.RoleOwner) {
		t.Fatalf("a staff-approved email could not create a personal team in INVITE_ONLY: %+v", approvedLogin)
	}
	inviteEmail := uuid.NewV4().String() + "@example.test"
	before := mail.criticalCount()
	suppressedResp, err := modeSwitchBrowser.auth.SendEmailOTP(ctx, connect.NewRequest(&iamv1.SendEmailOTPRequest{Email: inviteEmail}))
	okResult(t, err)
	suppressedID, parseErr := uuid.Parse(suppressedResp.Msg.GetChallengeId())
	okResult(t, parseErr)
	if suppressedID == uuid.Nil() || !suppressedResp.Msg.GetExpiresAt().AsTime().After(time.Now()) || mail.criticalCount() != before {
		t.Fatalf("suppressed branch sent a message or returned a distinguishable shape: %+v", suppressedResp.Msg)
	}
	_, err = ownerBrowser.team.CreateTeamInvitation(ctx, teamReq(ownerTeamIDStr, &iamv1.CreateTeamInvitationRequest{
		Email: inviteEmail,
		Role:  string(public.RoleMember),
	}))
	okResult(t, err)
	inviteToken := mail.lastInviteToken()
	if inviteToken == "" {
		t.Fatal("missing invitation delivery token")
	}
	invitedBrowser := newLifecycleBrowser(t, pubSrv)
	invitedLogin, _ := sendAndVerify(t, invitedBrowser, mail, inviteEmail, inviteToken, sessionCookieName)
	invitedTeamsResp, err := invitedBrowser.team.ListMyTeams(ctx, connect.NewRequest(&iamv1.ListMyTeamsRequest{}))
	okResult(t, err)
	invitedTeams := invitedTeamsResp.Msg.GetItems()
	if len(invitedTeams) != 1 || invitedTeams[0].GetTeam().GetId() != ownerTeamIDStr || invitedTeams[0].GetMember().GetRole() != string(public.RoleMember) {
		t.Fatalf("invited signup did not join exactly the target team: %+v", invitedTeams)
	}
	_, delErr := invitedBrowser.team.ScheduleTeamDeletion(ctx, teamReq(ownerTeamIDStr, &iamv1.ScheduleTeamDeletionRequest{}))
	assertConnectError(t, delErr, connect.CodePermissionDenied, authctx.CodeForbidden)
	completeStepUp(t, ownerBrowser, mail)
	_, transferErr := ownerBrowser.team.TransferTeamOwnership(ctx, teamReq(ownerTeamIDStr, &iamv1.TransferTeamOwnershipRequest{
		UserId: invitedLogin.GetUser().GetId(),
	}))
	okResult(t, transferErr)
	if stats := probe.snapshot(); stats.transferChecks < 1 {
		t.Fatalf("expected single-tx SPI TransferOwnership middleware to run, got %d", stats.transferChecks)
	}
	_, delErr = ownerBrowser.team.ScheduleTeamDeletion(ctx, teamReq(ownerTeamIDStr, &iamv1.ScheduleTeamDeletionRequest{}))
	assertConnectError(t, delErr, connect.CodePermissionDenied, authctx.CodeForbidden)
	completeStepUp(t, invitedBrowser, mail)
	scheduledResp, err := invitedBrowser.team.ScheduleTeamDeletion(ctx, teamReq(ownerTeamIDStr, &iamv1.ScheduleTeamDeletionRequest{}))
	okResult(t, err)
	if stats := probe.snapshot(); stats.deleteChecks < 1 {
		t.Fatalf("expected single-tx SPI DeleteTeam middleware to run, got %d", stats.deleteChecks)
	}
	scheduled := scheduledResp.Msg.GetTeam()
	if scheduled.GetStatus() != string(public.TeamPendingDeletion) || scheduled.GetDeleteAfter() == nil {
		t.Fatalf("unexpected scheduled team deletion state: %+v", scheduled)
	}
	_, teamErr := invitedBrowser.team.GetCurrentTeam(ctx, teamReq(ownerTeamIDStr, &iamv1.GetCurrentTeamRequest{}))
	assertConnectError(t, teamErr, connect.CodePermissionDenied, authctx.CodeTeamRequired)

	// Admin SuspendTeam on role_admin_rw + GDPR account erasure under FORCE RLS and WithTeamScope:
	// approvedLogin owns 1 ACTIVE team (approvedTeamID). Create a second team (suspendedTeamID),
	// schedule approvedTeamID for deletion, suspend suspendedTeamID via AdminWriter, and verify
	// DeleteMyAccount succeeds without GDPR deadlock (expedites PENDING_DELETION to DELETED and
	// detaches SUSPENDED team).
	if adminWriter != nil {
		approvedTeamIDStr := approvedLogin.GetActiveTeamId()
		approvedTeamID, parseTeamErr := public.ParseTeamID(approvedTeamIDStr)
		okResult(t, parseTeamErr)
		approvedUserID, parseUserErr := public.ParseUserID(approvedLogin.GetUser().GetId())
		okResult(t, parseUserErr)

		secondTeamResp, teamCreateErr := approvedBrowser.team.CreateTeam(ctx, connect.NewRequest(&iamv1.CreateTeamRequest{
			Slug:        "gdpr-susp-" + uuid.NewV4().String()[:8],
			DisplayName: "Suspended Team",
		}))
		okResult(t, teamCreateErr)
		lastOwnedTeamIDs := probe.snapshot().lastOwnedTeamIDs
		if len(lastOwnedTeamIDs) != 1 || lastOwnedTeamIDs[0] != approvedTeamID {
			t.Fatalf("expected CreateTeamMiddleware ownedTeamIDs=[%s], got %v", approvedTeamID, lastOwnedTeamIDs)
		}
		suspendedTeamIDStr := secondTeamResp.Msg.GetMembership().GetTeam().GetId()
		suspendedTeamID, parseSuspErr := public.ParseTeamID(suspendedTeamIDStr)
		okResult(t, parseSuspErr)

		// Verify ListTeamsByIDsGlobal batch loader works on live PG18.
		teamMap, listErr := mod.ListTeamsByIDsGlobal(ctx, []public.TeamID{approvedTeamID, suspendedTeamID})
		okResult(t, listErr)
		if len(teamMap) != 2 {
			t.Fatalf("ListTeamsByIDsGlobal returned %d teams, want 2", len(teamMap))
		}

		// Suspend second team on role_admin_rw (proves WithTeamScope on AdminWriter).
		suspTeamResp, suspErr := adminTeam.SuspendTeam(ctx, staffReq(&iamadminv1.SuspendTeamRequest{
			TeamId: suspendedTeamIDStr,
			Reason: "billing dispute",
		}))
		okResult(t, suspErr)
		if suspTeamResp.Msg.GetTeam().GetStatus() != string(public.TeamSuspended) {
			t.Fatalf("SuspendTeam status = %s, want SUSPENDED", suspTeamResp.Msg.GetTeam().GetStatus())
		}

		// Complete step-up verification on approvedBrowser so DeleteMyAccount and ScheduleTeamDeletion pass step-up check.
		completeStepUp(t, approvedBrowser, mail)

		// While approvedTeamID is still ACTIVE, DeleteMyAccount must fail with CodeSoleOwnerMustTransferOrDeleteTeam.
		_, activeDelErr := approvedBrowser.account.DeleteMyAccount(ctx, connect.NewRequest(&iamv1.DeleteMyAccountRequest{}))
		assertConnectError(t, activeDelErr, connect.CodeFailedPrecondition, public.CodeSoleOwnerMustTransferOrDeleteTeam)

		// Schedule approvedTeamID for deletion; now the user owns only PENDING_DELETION + SUSPENDED teams.
		schedTeamResp, schedErr := approvedBrowser.team.ScheduleTeamDeletion(ctx, teamReq(approvedTeamIDStr, &iamv1.ScheduleTeamDeletionRequest{}))
		okResult(t, schedErr)
		deleteAfter := schedTeamResp.Msg.GetTeam().GetDeleteAfter()
		if deleteAfter == nil {
			t.Fatal("ScheduleTeamDeletion returned nil DeleteAfter")
		}

		// Verify periodic recovery sweeper query on real PG18 via role_system_ro: excluded before deadline,
		// keyset-paginated in (delete_after ASC, id ASC) order after deadline.
		sweeper := team.New(team.Deps{
			SystemReader: workerPool,
			AdminReader:  adminReader,
			Teams:        store.New().Repositories().Teams,
		})
		beforeDue, _, _, scanBeforeErr := sweeper.ScanExpiredPendingDeletionTeams(ctx, time.Now().UTC(), ports.TeamPurgeCursor{}, 10)
		okResult(t, scanBeforeErr)
		if len(beforeDue) != 0 {
			t.Fatalf("ScanExpiredPendingDeletionTeams before DeleteAfter = %v, want empty", beforeDue)
		}
		scanNow := deleteAfter.AsTime().Add(time.Minute)
		var scanned []public.TeamID
		var cursor ports.TeamPurgeCursor
		for range 10 {
			page, nextCursor, hasMore, scanPageErr := sweeper.ScanExpiredPendingDeletionTeams(ctx, scanNow, cursor, 1)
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
		afterCursor, _, _, scanNextErr := sweeper.ScanExpiredPendingDeletionTeams(ctx, scanNow, cursor, 10)
		okResult(t, scanNextErr)
		if len(afterCursor) != 0 {
			t.Fatalf("ScanExpiredPendingDeletionTeams after final cursor = %v, want empty", afterCursor)
		}

		// DeleteMyAccount must succeed cleanly under real FORCE RLS without deadlocking.
		_, eraseErr := approvedBrowser.account.DeleteMyAccount(ctx, connect.NewRequest(&iamv1.DeleteMyAccountRequest{}))
		okResult(t, eraseErr)

		// Verify user is tombstoned, PENDING_DELETION team was expedited to DELETED, and SUSPENDED team remains SUSPENDED.
		tombstoned, userReadErr := mod.GetUserByIDGlobal(ctx, approvedUserID)
		okResult(t, userReadErr)
		if tombstoned.Status != public.UserDeletedTombstone {
			t.Fatalf("erased user status = %s, want DELETED_TOMBSTONE", tombstoned.Status)
		}
		expedited, expReadErr := mod.GetTeamByIDGlobal(ctx, approvedTeamID)
		okResult(t, expReadErr)
		if expedited.Status != public.TeamDeleted {
			t.Fatalf("PENDING_DELETION team status after account erasure = %s, want DELETED", expedited.Status)
		}
		stillSuspended, suspReadErr := mod.GetTeamByIDGlobal(ctx, suspendedTeamID)
		okResult(t, suspReadErr)
		if stillSuspended.Status != public.TeamSuspended {
			t.Fatalf("SUSPENDED team status after account erasure = %s, want SUSPENDED", stillSuspended.Status)
		}
	}

	// Existing ACTIVE accounts can still log in when admission is closed, and revocation invalidates resolution immediately.
	secondBrowser := newLifecycleBrowser(t, pubSrv)
	_, secondSessionToken := sendAndVerify(t, secondBrowser, mail, email, "", sessionCookieName)
	sessionsResp, err := secondBrowser.account.ListSessions(ctx, connect.NewRequest(&iamv1.ListSessionsRequest{}))
	okResult(t, err)
	sessions := sessionsResp.Msg.GetItems()
	if len(sessions) != 2 || !sessions[0].GetIsCurrent() || sessions[1].GetIsCurrent() {
		t.Fatalf("unexpected session list: %+v", sessions)
	}
	_, err = secondBrowser.account.RevokeOtherSessions(ctx, connect.NewRequest(&iamv1.RevokeOtherSessionsRequest{}))
	okResult(t, err)
	_, resolveErr := mod.CredentialResolver().ResolveCredential(ctx, public.CredentialRequest{
		Kind:  authctx.CredentialSession,
		Token: firstSessionToken,
	})
	_ = apperrtest.RequireError(t, resolveErr, apperr.KindUnauthenticated, "auth.invalid_token")
	_, err = secondBrowser.auth.Logout(ctx, connect.NewRequest(&iamv1.LogoutRequest{}))
	okResult(t, err)
	_, resolveErr = mod.CredentialResolver().ResolveCredential(ctx, public.CredentialRequest{
		Kind:  authctx.CredentialSession,
		Token: secondSessionToken,
	})
	_ = apperrtest.RequireError(t, resolveErr, apperr.KindUnauthenticated, "auth.invalid_token")

	if auditor.calls.Load() == 0 {
		t.Fatal("expected StaffAuditor to record admin audit scopes")
	}
}

func mountIAMTestServers(
	t *testing.T,
	mod *iam.Module,
	sessionCookieName string,
	staffID uuid.UUID,
) (*httptest.Server, *httptest.Server) {
	t.Helper()

	pubReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	pubReg.Use(rpckit.NewAuthInterceptor(pubReg))
	adminReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF)
	adminReg.Use(rpckit.NewAuthInterceptor(adminReg))

	pubRouter := httpkit.NewRouter()
	adminRouter := httpkit.NewRouter()
	mod.RegisterPublic(pubReg, pubRouter)
	mod.RegisterAdmin(adminReg, adminRouter)
	okResult(t, pubReg.ValidateAllAnnotated())
	okResult(t, adminReg.ValidateAllAnnotated())

	pubSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		pubRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			cookie, err := r.Cookie(sessionCookieName)
			if errors.Is(err, http.ErrNoCookie) || strings.TrimSpace(cookie.Value) == "" {
				return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
			}
			var (
				teamID       uuid.UUID
				teamSupplied bool
			)
			if rawTeam := strings.TrimSpace(r.Header.Get(httpkit.DefaultTeamHeader)); rawTeam != "" {
				parsed, parseErr := public.ParseTeamID(rawTeam)
				if parseErr != nil {
					return authctx.AuthContext{}, apperr.New(apperr.KindInvalidInput, "auth.invalid_team_header", "invalid team header")
				}
				teamID, teamSupplied = parsed.UUID(), true
			}
			return mod.CredentialResolver().ResolveCredential(r.Context(), public.CredentialRequest{
				Token:        cookie.Value,
				Kind:         authctx.CredentialSession,
				TeamID:       teamID,
				TeamSupplied: teamSupplied,
			})
		}),
		nil,
	))
	pubSrv.StartTLS()

	staffSessionID := uuid.NewV7().String()
	adminSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		adminRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get(httpkit.HeaderAuthorization) == staffAuthHeader {
				return authctx.AuthContext{
					Plane:          authctx.PlaneStaff,
					CredentialKind: authctx.CredentialStaffSession,
					ActorID:        staffID,
					SessionID:      staffSessionID,
					StaffRole:      public.StaffOps,
					Permissions:    []authctx.Permission{authctx.StaffReadOnly, public.PermStaffWrite},
				}, nil
			}
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		}),
		nil,
	))
	adminSrv.StartTLS()

	return pubSrv, adminSrv
}

func openLifecycleRolePools(t *testing.T) (*db.Pool, *db.Pool, *db.Pool, *db.Pool) {
	t.Helper()
	dsn := os.Getenv("MEMOH_IAM_STORE_TEST_DSN")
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
		// Single-connection pool on tenant role proves SPI middlewares run on the same tx without pool deadlock.
		return openLifecyclePool(t, testDB.App, 1), pools.AdminRW, pools.AdminRO, pools.Worker
	}

	pool := openLifecyclePool(t, dsn, 1)
	var adminWriter, adminReader, workerPool *db.Pool
	if adminRWDSN := os.Getenv("MEMOH_IAM_ADMIN_RW_TEST_DSN"); adminRWDSN != "" {
		adminWriter = openLifecyclePool(t, adminRWDSN, 2)
	}
	if adminRODSN := os.Getenv("MEMOH_IAM_ADMIN_RO_TEST_DSN"); adminRODSN != "" {
		adminReader = openLifecyclePool(t, adminRODSN, 2)
	}
	if workerDSN := os.Getenv("MEMOH_IAM_WORKER_TEST_DSN"); workerDSN != "" {
		workerPool = openLifecyclePool(t, workerDSN, 2)
	}
	return pool, adminWriter, adminReader, workerPool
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

func sendAndVerify(
	t *testing.T,
	browser lifecycleBrowser,
	mail *lifecycleMailRecorder,
	email, invite, cookieName string,
) (*iamv1.VerifyEmailOTPResponse, string) {
	t.Helper()
	challengeResp, err := browser.auth.SendEmailOTP(t.Context(), connect.NewRequest(&iamv1.SendEmailOTPRequest{
		Email:       email,
		InviteToken: invite,
	}))
	okResult(t, err)
	verifyResp, err := browser.auth.VerifyEmailOTP(t.Context(), connect.NewRequest(&iamv1.VerifyEmailOTPRequest{
		ChallengeId: challengeResp.Msg.GetChallengeId(),
		Code:        mail.lastCode(),
		InviteToken: invite,
	}))
	okResult(t, err)
	if verifyResp.Msg.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED {
		t.Fatalf("expected authenticated OTP outcome, got %v", verifyResp.Msg.GetOutcome())
	}
	token := extractCookieToken(verifyResp.Header(), cookieName)
	if token == "" {
		t.Fatal("login did not issue a session cookie")
	}
	return verifyResp.Msg, token
}

func completeStepUp(t *testing.T, browser lifecycleBrowser, mail *lifecycleMailRecorder) {
	t.Helper()
	beginResp, err := browser.account.BeginStepUp(t.Context(), connect.NewRequest(&iamv1.BeginStepUpRequest{}))
	okResult(t, err)
	_, err = browser.account.VerifyStepUp(t.Context(), connect.NewRequest(&iamv1.VerifyStepUpRequest{
		ChallengeId: beginResp.Msg.GetChallengeId(),
		OtpCode:     mail.lastCode(),
	}))
	okResult(t, err)
}

func extractCookieToken(headers http.Header, name string) string {
	for _, c := range (&http.Response{Header: headers}).Cookies() {
		if c.Name == name && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func teamReq[T any](teamID string, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	if teamID != "" {
		req.Header().Set(httpkit.DefaultTeamHeader, teamID)
	}
	return req
}

func staffReq[T any](msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set(httpkit.HeaderAuthorization, staffAuthHeader)
	return req
}

func assertConnectError(t *testing.T, err error, wantCode connect.Code, wantDetail string) {
	t.Helper()
	if connect.CodeOf(err) != wantCode {
		t.Fatalf("Connect code = %v, want %v: %v", connect.CodeOf(err), wantCode, err)
	}
	if wantDetail == "" {
		return
	}
	ed, ok := rpckit.ExtractErrorDetail(err)
	if !ok || ed.GetCode() != wantDetail {
		t.Fatalf("RPC error detail = %q (ok=%v), want %q: %v", ed.GetCode(), ok, wantDetail, err)
	}
}

func okResult(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
