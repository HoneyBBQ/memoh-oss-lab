package audit

import (
	"context"

	"github.com/felinics/memoh/v2/domains/audit/internal/service"
	"github.com/felinics/memoh/v2/domains/audit/internal/store"
	"github.com/felinics/memoh/v2/domains/audit/internal/transport"
	"github.com/felinics/memoh/v2/domains/audit/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

// Module assembles the audit domain's store, service, and ConnectRPC transport explicitly.
type Module struct {
	svc     *service.Service
	handler *transport.Handler
}

// New constructs the audit domain Module.
// Passing nil pools is safe for offline RPC contract verification.
func New(cfg Config, pool *db.Pool, adminReader db.GlobalReader) *Module {
	var tx db.TeamTransactor
	if pool != nil {
		tx = pool
	}
	st := store.New()
	svc := service.New(
		service.Options{
			DefaultPageSize: cfg.DefaultPageSize,
			MaxPageSize:     cfg.MaxPageSize,
		},
		tx,
		adminReader,
		st,
	)
	return &Module{
		svc:     svc,
		handler: transport.NewHandler(svc),
	}
}

// Recorder returns the pure Go TeamRecorder contract for peer domains.
func (m *Module) Recorder() public.TeamRecorder {
	return m.svc
}

// RecordTeamEventTx appends an immutable team audit event inside the caller's existing db.Tx.
func (m *Module) RecordTeamEventTx(ctx context.Context, tx db.Tx, evt public.TeamEventInput) (public.TeamEvent, error) {
	return m.svc.RecordTeamEventTx(ctx, tx, evt)
}

// RegisterPublic mounts customer-plane audit ConnectRPC procedures onto reg and router.
func (m *Module) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handler.RegisterPublic(reg, router)
}

// RegisterAdmin mounts staff read-only audit ConnectRPC procedures onto reg and router.
func (m *Module) RegisterAdmin(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handler.RegisterAdmin(reg, router)
}

// RegisterWorkers is a no-op hook satisfying the standard domain module contract.
func (m *Module) RegisterWorkers(*jobs.Registry) {}
