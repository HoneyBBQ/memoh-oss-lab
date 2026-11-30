package iam

import (
	"context"

	"github.com/felinics/memoh/v2/domains/iam/internal/service"
	"github.com/felinics/memoh/v2/domains/iam/internal/store"
	"github.com/felinics/memoh/v2/domains/iam/internal/transport"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/quota"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

// Module wires IAM persistence, business orchestration, and ConnectRPC transport explicitly without reflection.
type Module struct {
	svc     *service.Service
	handler *transport.Handler
}

// New constructs the IAM domain Module with explicit compile-time dependencies.
// Passing nil pools, publishers, or quotaGuard is safe; nil quotaGuard defaults to quota.UnlimitedGuard().
func New(
	cfg Config,
	pool *db.Pool,
	adminReader db.GlobalReader,
	pub events.Publisher,
	flagEval flags.Evaluator,
	quotaGuard quota.Guard,
) *Module {
	var tx db.TeamTransactor
	if pool != nil {
		tx = pool
	}
	if quotaGuard == nil {
		quotaGuard = quota.UnlimitedGuard()
	}
	st := store.New()
	svc := service.New(
		service.Options{
			MaxFreeTeamsPerUser: cfg.MaxFreeTeamsPerUser,
		},
		tx,
		adminReader,
		st,
		pub,
		flagEval,
		quotaGuard,
	)
	return &Module{
		svc:     svc,
		handler: transport.NewHandler(svc),
	}
}

// Directory returns the narrow TeamDirectory capability interface for peer domains.
func (m *Module) Directory() public.TeamDirectory {
	return m.svc
}

// CreateUserAndTeam exposes programmatic onboarding for integration tests and internal bootstrap flows.
func (m *Module) CreateUserAndTeam(ctx context.Context, in public.CreateUserAndTeamInput) (public.CreateUserAndTeamResult, error) {
	return m.svc.CreateUserAndTeam(ctx, in)
}

// GetCurrentTeam retrieves a Team inside its FORCE RLS read sandbox.
func (m *Module) GetCurrentTeam(ctx context.Context, teamID public.TeamID) (public.Team, error) {
	return m.svc.GetCurrentTeam(ctx, teamID)
}

// AddMember grants a User membership in an existing Team.
func (m *Module) AddMember(ctx context.Context, in public.AddMemberInput) (public.TeamMember, error) {
	return m.svc.AddMember(ctx, in)
}

// RegisterPublic mounts customer-plane IAM ConnectRPC procedures onto reg and router.
func (m *Module) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handler.RegisterPublic(reg, router)
}

// RegisterAdmin mounts staff read-only IAM ConnectRPC procedures onto reg and router.
func (m *Module) RegisterAdmin(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handler.RegisterAdmin(reg, router)
}

// RegisterWorkers is a no-op hook satisfying the standard domain module contract.
func (m *Module) RegisterWorkers(*jobs.Registry) {}
