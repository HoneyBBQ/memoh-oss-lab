package app_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

type stubModule struct {
	name      string
	features  []string
	rolePerms app.RolePermissionSet
	flagDefs  []flags.Definition
	flagErr   error
	metricErr error
	bgErr     error
	panicBg   bool
	closeErr  error
	logMu     *sync.Mutex
	eventsLog *[]string
}

func (m *stubModule) RegisterPublic(*rpckit.ServiceRegistrar, *httpkit.Router) {
	m.record("public")
}

func (m *stubModule) RegisterAdmin(*rpckit.ServiceRegistrar, *httpkit.Router) {
	m.record("admin")
}

func (m *stubModule) RegisterInternal(*rpckit.ServiceRegistrar, *httpkit.Router) {
	m.record("internal")
}

func (m *stubModule) RegisterWorkers(*jobs.Registry) {
	m.record("workers")
}

func (m *stubModule) RegisterEventSubscribers(*events.SubscriberRegistry) {
	m.record("events")
}

func (m *stubModule) RegisterFlags(reg *flags.Registry) error {
	m.record("flags")
	if m.flagErr != nil {
		return m.flagErr
	}
	if len(m.flagDefs) > 0 {
		return reg.Register(m.flagDefs...)
	}
	return nil
}

func (m *stubModule) SiteFeatures() []string {
	return m.features
}

func (m *stubModule) RolePermissions() app.RolePermissionSet {
	return m.rolePerms
}

func (m *stubModule) RunMetrics(context.Context) error {
	m.record("metrics")
	return m.metricErr
}

func (m *stubModule) RunBackground(context.Context) error {
	m.record("background")
	if m.panicBg {
		panic("background boom")
	}
	return m.bgErr
}

func (m *stubModule) Close() error {
	m.record("close")
	return m.closeErr
}

func (m *stubModule) record(step string) {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	*m.eventsLog = append(*m.eventsLog, m.name+":"+step)
}

func TestContainerMountFeaturesRolesLIFOCloseAndConcurrency(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var trace []string

	errCloseA := errors.New("close a failed")
	errMetricB := errors.New("metric b failed")

	modA := &stubModule{
		name:     "a",
		features: []string{"zeta", "alpha", " ", "alpha"},
		rolePerms: app.RolePermissionSet{
			TenantRoles: map[string][]authctx.Permission{
				"OWNER":  {"res:read", "res:write"},
				"MEMBER": {"res:read"},
			},
			StaffRoles: map[string][]authctx.Permission{
				"OPS": {"staff:read", "staff:res:write"},
			},
			AccountPerms:      []authctx.Permission{"acct:read", "acct:read"},
			SuspendedLifeline: []authctx.Permission{"res:read"},
		},
		flagDefs: []flags.Definition{
			{Key: "demo.alpha.enabled", Kind: flags.KindKillSwitch, Scope: flags.ScopeGlobal},
		},
		closeErr:  errCloseA,
		logMu:     &mu,
		eventsLog: &trace,
	}
	modB := &stubModule{
		name:     "b",
		features: []string{"beta", "alpha"},
		rolePerms: app.RolePermissionSet{
			TenantRoles: map[string][]authctx.Permission{
				"OWNER": {"res:write", "res:delete"},
			},
			StaffRoles: map[string][]authctx.Permission{
				"OPS":        {"staff:res:write", "staff:extra:write"},
				"SUPERADMIN": {"staff:read"},
			},
			AccountPerms:      []authctx.Permission{"acct:read", "acct:extra"},
			SuspendedLifeline: []authctx.Permission{"res:read", "res:lifeline"},
		},
		metricErr: errMetricB,
		panicBg:   true,
		logMu:     &mu,
		eventsLog: &trace,
	}

	c := app.NewContainer()
	c.Add(nil, modA, modB)

	pubReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	adminReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF)
	intReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL)
	rt := httpkit.NewRouter()

	c.MountPublic(pubReg, rt)
	c.MountAdmin(adminReg, rt)
	c.MountInternal(intReg, rt)
	c.RegisterWorkers(jobs.NewRegistry())
	c.RegisterEventSubscribers(events.NewSubscriberRegistry())

	flagReg := flags.NewRegistry()
	if err := c.RegisterFlags(flagReg); err != nil {
		t.Fatalf("RegisterFlags failed: %v", err)
	}
	if _, ok := flagReg.Lookup("demo.alpha.enabled"); !ok {
		t.Fatal("expected demo.alpha.enabled to be registered")
	}

	// SiteFeatures deduplicated & sorted.
	wantFeatures := []string{"alpha", "beta", "zeta"}
	if got := c.SiteFeatures(); !slices.Equal(got, wantFeatures) {
		t.Fatalf("SiteFeatures() = %v, want %v", got, wantFeatures)
	}

	// RolePermissions merged & deduplicated.
	perms := c.RolePermissions()
	if !slices.Equal(perms.TenantRoles["OWNER"], []authctx.Permission{"res:read", "res:write", "res:delete"}) {
		t.Fatalf("OWNER perms = %v", perms.TenantRoles["OWNER"])
	}
	if !slices.Equal(perms.TenantRoles["MEMBER"], []authctx.Permission{"res:read"}) {
		t.Fatalf("MEMBER perms = %v", perms.TenantRoles["MEMBER"])
	}
	if !slices.Equal(perms.StaffRoles["OPS"], []authctx.Permission{"staff:read", "staff:res:write", "staff:extra:write"}) {
		t.Fatalf("OPS perms = %v", perms.StaffRoles["OPS"])
	}
	if !slices.Equal(perms.StaffRoles["SUPERADMIN"], []authctx.Permission{"staff:read"}) {
		t.Fatalf("SUPERADMIN perms = %v", perms.StaffRoles["SUPERADMIN"])
	}
	if !slices.Equal(perms.AccountPerms, []authctx.Permission{"acct:read", "acct:extra"}) {
		t.Fatalf("AccountPerms = %v", perms.AccountPerms)
	}
	if !slices.Equal(perms.SuspendedLifeline, []authctx.Permission{"res:read", "res:lifeline"}) {
		t.Fatalf("SuspendedLifeline = %v", perms.SuspendedLifeline)
	}

	// RunMetrics joins runner errors.
	if err := c.RunMetrics(t.Context()); !errors.Is(err, errMetricB) {
		t.Fatalf("RunMetrics err = %v, want errMetricB", err)
	}

	// RunBackground recovers goroutine panics and surfaces an error.
	if err := c.RunBackground(t.Context()); err == nil {
		t.Fatal("expected RunBackground to surface recovered panic error")
	}

	// Close executes in LIFO reverse order and joins errors.
	trace = nil
	closeErr := c.Close()
	if !errors.Is(closeErr, errCloseA) {
		t.Fatalf("Close err = %v, want errCloseA", closeErr)
	}
	wantCloseOrder := []string{"b:close", "a:close"}
	if !slices.Equal(trace, wantCloseOrder) {
		t.Fatalf("Close order = %v, want %v", trace, wantCloseOrder)
	}

	// Empty container and nil container are safe no-ops.
	var nilC *app.Container
	if err := nilC.RunMetrics(t.Context()); err != nil {
		t.Fatalf("nil Container.RunMetrics = %v", err)
	}
	if err := nilC.RunBackground(t.Context()); err != nil {
		t.Fatalf("nil Container.RunBackground = %v", err)
	}
	if err := nilC.Close(); err != nil {
		t.Fatalf("nil Container.Close = %v", err)
	}
}
