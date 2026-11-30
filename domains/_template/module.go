package template

import (
	"github.com/felinics/memoh/v2/domains/_template/internal/consumer"
	domainjobs "github.com/felinics/memoh/v2/domains/_template/internal/jobs"
	"github.com/felinics/memoh/v2/domains/_template/internal/service"
	"github.com/felinics/memoh/v2/domains/_template/internal/store"
	"github.com/felinics/memoh/v2/domains/_template/internal/transport"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

// Module wires the template domain's store, service, ConnectRPC handlers, consumers, and background workers explicitly without reflection.
type Module struct {
	svc      *service.Service
	handler  *transport.Handler
	consumer *consumer.Consumer
}

// New constructs the template domain Module with explicit compile-time dependencies.
// Passing nil infrastructure handles is safe for offline RPC procedure contract tests.
func New(
	cfg Config,
	pool *db.Pool,
	adminReader db.GlobalReader,
	pub events.Publisher,
	enq jobs.Enqueuer,
	flagEval flags.Evaluator,
) *Module {
	var tx db.TeamTransactor
	if pool != nil {
		tx = pool
	}
	st := store.New()
	svc := service.New(
		service.Options{MaxItemsPerTeam: cfg.MaxItemsPerTeam},
		tx,
		adminReader,
		st,
		pub,
		enq,
		flagEval,
	)
	return &Module{
		svc:      svc,
		handler:  transport.NewHandler(svc),
		consumer: consumer.New(svc),
	}
}

// API returns the narrow synchronous capability contract exposed to peer domains.
func (m *Module) API() public.API {
	return m.svc
}

// RegisterPublic mounts customer-plane ConnectRPC services and optional edge routes onto reg and router.
func (m *Module) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handler.RegisterRPC(reg, router)
}

// RegisterAdmin mounts staff read-only ConnectRPC services onto reg and router.
func (m *Module) RegisterAdmin(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handler.RegisterAdminRPC(reg, router)
}

// RegisterWorkers mounts River queues and background workers onto reg.
func (m *Module) RegisterWorkers(reg *jobs.Registry) {
	domainjobs.Register(reg, m.svc)
}
