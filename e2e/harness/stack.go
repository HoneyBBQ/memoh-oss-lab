// Package harness supplies live PostgreSQL 18 and Redis 8 infrastructure for Memoh and host-module E2E tests
// using a shared pre-migrated template database and per-test Redis key prefixes.
package harness

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/redis/redistest"
)

// RequireIntegrationEnv forces integration test execution (failing instead of skipping when Docker is absent or -short is set).
const RequireIntegrationEnv = "MEMOH_REQUIRE_INTEGRATION"

const (
	infraStartTimeout    = 2 * time.Minute
	infraCloseTimeout    = 30 * time.Second
	testRolePoolMaxConns = int32(8)
)

var sharedInfra = &sharedInfraState{}

// Stack holds isolated per-test API, migrator, and worker connection settings backed by PostgreSQL 18 and Redis 8.
type Stack struct {
	// API holds the customer/staff API process configuration for this isolated test stack.
	API bootstrap.APIConfig
	// Migrator holds the role_migrator configuration for applying schema migrations.
	Migrator db.MigrateConfig
	// WorkerDB holds the role_worker pool configuration for background River workers.
	WorkerDB db.PoolConfig
	// DB is the isolated cloned PostgreSQL 18 TestDatabase backing this stack.
	DB *dbtest.TestDatabase
	// PreMigrated reports whether DB was cloned from a pre-migrated template database.
	PreMigrated bool
}

// OSSApp bundles a live PostgreSQL 18 and Redis 8 OSS application stack with running HTTP test servers.
type OSSApp struct {
	// Stack holds the isolated database, migrator, worker, and API configuration.
	Stack Stack
	// Deps holds the opened PostgreSQL 18 role pools, Redis client, River enqueuer, and optional overrides.
	Deps bootstrap.InfraDeps
	// Assembly holds the wired OSS bootstrap domain modules and routers.
	Assembly *bootstrap.Assembly
	// Servers holds the constructed Public, Admin, and InternalRPC http.Server instances.
	Servers bootstrap.HTTPServers
	// Public is the running customer-plane httptest.Server (TLS by default, or plain HTTP with WithPlainHTTP).
	Public *httptest.Server
	// Admin is the running staff-plane httptest.Server (TLS by default, or plain HTTP with WithPlainHTTP).
	Admin *httptest.Server
	// Staff bundles staff-plane IAM admin ConnectRPC clients targeting Admin.
	Staff StaffClients
	// Flags is the mutable in-memory feature flag store wired into Deps.Flags.
	Flags *flags.Store
	// Mail returns a snapshot of raw SMTP messages received by the loopback SMTP server when WithSMTP is enabled.
	Mail func() []string
}

// OSSAppOption customizes StartOSSApp boot behavior.
type OSSAppOption func(*ossAppOptions)

type ossAppOptions struct {
	withSMTP               bool
	withWorker             bool
	plainHTTP              bool
	liveNotifPublicBaseURL bool
	configMutators         []func(*bootstrap.APIConfig)
	meterProvider          metric.MeterProvider
	tracerProvider         trace.TracerProvider
}

type sharedInfraState struct {
	mu          sync.Mutex
	managed     bool
	migrateFn   func(context.Context, db.MigrateConfig) error
	pg          *dbtest.TemplateCluster
	rd          *redistest.TestRedis
	initErr     error
	initialized bool
	preMigrated bool
}

// WithSMTP starts a loopback SMTP server, configures Notifications.SMTP.Host/Port, and populates OSSApp.Mail.
func WithSMTP() OSSAppOption {
	return func(o *ossAppOptions) {
		o.withSMTP = true
	}
}

// WithWorker starts the OSS River worker against the isolated stack using bootstrap.AssembleWorkers.
func WithWorker() OSSAppOption {
	return func(o *ossAppOptions) {
		o.withWorker = true
	}
}

// WithConfigMutator registers a callback to customize bootstrap.APIConfig before assembly and server startup.
func WithConfigMutator(fn func(*bootstrap.APIConfig)) OSSAppOption {
	return func(o *ossAppOptions) {
		if fn != nil {
			o.configMutators = append(o.configMutators, fn)
		}
	}
}

// WithMeterProvider wires a custom OpenTelemetry MeterProvider into API and worker bootstrap assembly.
func WithMeterProvider(mp metric.MeterProvider) OSSAppOption {
	return func(o *ossAppOptions) {
		o.meterProvider = mp
	}
}

// WithTracerProvider wires a custom OpenTelemetry TracerProvider into API and worker bootstrap assembly.
func WithTracerProvider(tp trace.TracerProvider) OSSAppOption {
	return func(o *ossAppOptions) {
		o.tracerProvider = tp
	}
}

// WithPlainHTTP starts Public and Admin test servers over plain HTTP with AllowLocalPlainHTTP enabled.
func WithPlainHTTP() OSSAppOption {
	return func(o *ossAppOptions) {
		o.plainHTTP = true
	}
}

// WithLiveNotificationsPublicBaseURL binds Notifications.PublicBaseURL to the running Public test server URL before assembly.
func WithLiveNotificationsPublicBaseURL() OSSAppOption {
	return func(o *ossAppOptions) {
		o.liveNotifPublicBaseURL = true
	}
}

// RunWithSharedInfra runs m with lazily initialized, process-wide shared PostgreSQL 18 (pre-migrated once
// via migrate when non-nil) and Redis 8 containers, cleaning both up automatically when m finishes.
// Pure unit-test runs that never invoke Start or StartEmpty start zero Docker containers.
func RunWithSharedInfra(m *testing.M, migrate func(context.Context, db.MigrateConfig) error) int {
	flag.Parse()

	sharedInfra.mu.Lock()
	sharedInfra.managed = true
	sharedInfra.migrateFn = migrate
	sharedInfra.pg = nil
	sharedInfra.rd = nil
	sharedInfra.initErr = nil
	sharedInfra.initialized = false
	sharedInfra.preMigrated = migrate != nil
	sharedInfra.mu.Unlock()

	defer teardownSharedInfra()
	return m.Run()
}

// Start clones an isolated database from the shared pre-migrated PostgreSQL 18 template cluster and allocates
// an isolated Redis 8 key prefix. When RunWithSharedInfra is not active, Start falls back to launching
// ephemeral per-test PostgreSQL 18 and Redis 8 containers cleaned up via t.Cleanup.
func Start(t *testing.T) Stack {
	t.Helper()
	return startStack(t, true)
}

// StartEmpty creates an isolated unmigrated database with the canonical 6-role PostgreSQL 18 topology
// and an isolated Redis 8 key prefix, suitable for tests exercising RunMigrations from scratch.
func StartEmpty(t *testing.T) Stack {
	t.Helper()
	return startStack(t, false)
}

// StartOSSApp boots a complete live OSS API stack (migrated database, role pools, Redis, flags store,
// assembled modules, Public and Admin HTTP test servers, plus optional loopback SMTP and River worker)
// and registers all shutdown hooks on t.Cleanup.
func StartOSSApp(t *testing.T, opts ...OSSAppOption) *OSSApp {
	t.Helper()

	cfg := parseOSSAppOptions(opts)
	stack := Start(t)
	mail, pubSrv, setPubHandler := configureOSSAppStack(t, &stack, cfg)

	deps := OpenAPI(t, stack.API)
	modes := flags.NewStore(nil)
	deps.Flags = modes
	deps.MeterProvider = cfg.meterProvider
	deps.TracerProvider = cfg.tracerProvider

	asm, err := bootstrap.Assemble(stack.API, deps)
	if err != nil {
		t.Fatalf("harness: bootstrap.Assemble: %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })

	servers := bootstrap.NewHTTPServers(stack.API, asm, nil)
	pubSrv, adminSrv := startOSSAppServers(t, servers, pubSrv, setPubHandler, cfg.plainHTTP)
	if cfg.withWorker {
		startWorkerWithTelemetry(t, stack, bootstrap.AssembleWorkers, cfg.meterProvider, cfg.tracerProvider)
	}

	return &OSSApp{
		Stack:    stack,
		Deps:     deps,
		Assembly: asm,
		Servers:  servers,
		Public:   pubSrv,
		Admin:    adminSrv,
		Staff:    NewStaffClients(adminSrv.Client(), adminSrv.URL),
		Flags:    modes,
		Mail:     mail,
	}
}

func parseOSSAppOptions(opts []OSSAppOption) ossAppOptions {
	var cfg ossAppOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

func configureOSSAppStack(
	t *testing.T,
	stack *Stack,
	cfg ossAppOptions,
) (func() []string, *httptest.Server, func(http.Handler)) {
	t.Helper()

	var mail func() []string
	if cfg.withSMTP {
		host, port, snapshot := StartSMTP(t)
		stack.API.Notifications.SMTP.Host = host
		stack.API.Notifications.SMTP.Port = port
		mail = snapshot
	}
	if cfg.plainHTTP {
		stack.API.Edge.AllowLocalPlainHTTP = true
	}

	var (
		pubSrv     *httptest.Server
		pubHandler http.Handler
	)
	if cfg.liveNotifPublicBaseURL {
		pubSrv = httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pubHandler.ServeHTTP(w, r)
		}))
		startTestServer(pubSrv, cfg.plainHTTP)
		stack.API.Notifications.PublicBaseURL = pubSrv.URL
	}

	for _, mutate := range cfg.configMutators {
		mutate(&stack.API)
	}
	if !stack.PreMigrated {
		if err := bootstrap.RunMigrations(t.Context(), stack.Migrator); err != nil {
			t.Fatalf("harness: run migrations: %v", err)
		}
	}
	return mail, pubSrv, func(h http.Handler) { pubHandler = h }
}

func startOSSAppServers(
	t *testing.T,
	servers bootstrap.HTTPServers,
	pubSrv *httptest.Server,
	setPubHandler func(http.Handler),
	plainHTTP bool,
) (*httptest.Server, *httptest.Server) {
	t.Helper()
	if pubSrv != nil {
		setPubHandler(servers.Public.Handler)
	} else {
		pubSrv = httptest.NewTestServer(t, servers.Public.Handler)
		startTestServer(pubSrv, plainHTTP)
	}
	adminSrv := httptest.NewTestServer(t, servers.Admin.Handler)
	startTestServer(adminSrv, plainHTTP)
	return pubSrv, adminSrv
}

// NewBrowser returns an independent browser session targeting a.Public.
func (a *OSSApp) NewBrowser(t *testing.T) Browser {
	t.Helper()
	return NewBrowser(t, a.Public)
}

// OpenMigrator opens a verified role_migrator connection targeting a.Stack.Migrator.
func (a *OSSApp) OpenMigrator(t *testing.T) *pgx.Conn {
	t.Helper()
	return OpenMigrator(t, a.Stack.Migrator)
}

// OpenAPI opens real tenant, admin RO/RW pools plus Redis for bootstrap assembly.
func OpenAPI(t *testing.T, cfg bootstrap.APIConfig) bootstrap.InfraDeps {
	t.Helper()
	testDB := &dbtest.TestDatabase{
		App:     cfg.DB.DSN.ExposeSecret(),
		AdminRO: cfg.AdminDB.DSN.ExposeSecret(),
		AdminRW: cfg.AdminRWDB.DSN.ExposeSecret(),
	}
	pool := testDB.OpenRolePool(t, dbtest.RoleAppTenant, cfg.DB.MaxConns)
	adminRO := testDB.OpenRolePool(t, dbtest.RoleAdminRO, cfg.AdminDB.MaxConns)
	adminRW := testDB.OpenRolePool(t, dbtest.RoleAdminRW, cfg.AdminRWDB.MaxConns)
	client, err := redis.Open(cfg.Redis)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if pingErr := client.Ping(t.Context()); pingErr != nil {
		t.Fatalf("ping Redis: %v", pingErr)
	}
	enq, err := jobs.NewEnqueuer(pool)
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap.InfraDeps{
		Pool:          pool,
		AdminROPool:   adminRO,
		AdminRWPool:   adminRW,
		Redis:         client,
		Enqueuer:      enq,
		Env:           cfg.Env,
		I18N:          &cfg.I18N,
		IAM:           &cfg.IAM,
		Notifications: &cfg.Notifications,
	}
}

// StartWorker starts River with the real role_worker role and the supplied production worker assembly builder.
func StartWorker(t *testing.T, cfg Stack, assemble func(bootstrap.InfraDeps) (*bootstrap.WorkerAssembly, error)) {
	t.Helper()
	startWorkerWithTelemetry(t, cfg, assemble, nil, nil)
}

func startWorkerWithTelemetry(
	t *testing.T,
	cfg Stack,
	assemble func(bootstrap.InfraDeps) (*bootstrap.WorkerAssembly, error),
	mp metric.MeterProvider,
	tp trace.TracerProvider,
) {
	t.Helper()
	testDB := cfg.DB
	if testDB == nil {
		testDB = &dbtest.TestDatabase{Worker: cfg.WorkerDB.DSN.ExposeSecret()}
	}
	pool := testDB.OpenRolePool(t, dbtest.RoleWorker, cfg.WorkerDB.MaxConns)
	enq, err := jobs.NewEnqueuer(pool)
	if err != nil {
		t.Fatal(err)
	}
	workerCfg := jobs.DefaultWorkerConfig()
	workerCfg.FetchPollInterval = 50 * time.Millisecond
	workerCfg.FetchCooldown = 25 * time.Millisecond
	workerCfg.DrainTimeout = 5 * time.Second
	workerCfg.MeterProvider = mp
	workerCfg.TracerProvider = tp
	client, err := redis.Open(cfg.API.Redis)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	wa, err := assemble(bootstrap.InfraDeps{
		Pool:           pool,
		WorkerPool:     pool,
		SystemReader:   pool,
		Enqueuer:       enq,
		Redis:          client,
		Env:            cfg.API.Env,
		Worker:         &workerCfg,
		I18N:           &cfg.API.I18N,
		IAM:            &cfg.API.IAM,
		Notifications:  &cfg.API.Notifications,
		MeterProvider:  mp,
		TracerProvider: tp,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wa.Close() })
	worker, err := jobs.NewWorkerClient(pool, wa.Registry, workerCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 10*time.Second)
		defer cancel()
		if err := worker.Stop(ctx); err != nil {
			t.Errorf("stop River worker: %v", err)
		}
	})
}

// OpenMigrator returns the non-bypass schema owner connection for test setup and FORCE RLS assertions.
func OpenMigrator(t *testing.T, cfg db.MigrateConfig) *pgx.Conn {
	t.Helper()
	return (&dbtest.TestDatabase{Name: "migrator", Migrator: cfg.DSN.ExposeSecret()}).OpenMigrator(t)
}

func startTestServer(srv *httptest.Server, plainHTTP bool) {
	if plainHTTP {
		srv.Start()
	} else {
		srv.StartTLS()
	}
}

func startStack(t *testing.T, fromTemplate bool) Stack {
	t.Helper()
	dbtest.RequirePostgresWithEnv(t, RequireIntegrationEnv)

	cluster, rd, preMigrated := acquireInfra(t)
	var testDB *dbtest.TestDatabase
	if fromTemplate {
		testDB = cluster.NewDatabase(t)
	} else {
		testDB = cluster.NewEmptyDatabase(t)
		preMigrated = false
	}
	return buildStackConfig(t, testDB, rd.NewConfig(), preMigrated)
}

func acquireInfra(t *testing.T) (*dbtest.TemplateCluster, *redistest.TestRedis, bool) {
	t.Helper()

	sharedInfra.mu.Lock()
	if sharedInfra.pg != nil && sharedInfra.rd != nil {
		pg, rd, preMig := sharedInfra.pg, sharedInfra.rd, sharedInfra.preMigrated
		sharedInfra.mu.Unlock()
		return pg, rd, preMig
	}
	if sharedInfra.managed {
		if !sharedInfra.initialized {
			sharedInfra.pg, sharedInfra.rd, sharedInfra.initErr = startInfraPair(context.WithoutCancel(t.Context()), sharedInfra.migrateFn)
			sharedInfra.initialized = true
		}
		pg, rd, err, preMig := sharedInfra.pg, sharedInfra.rd, sharedInfra.initErr, sharedInfra.preMigrated
		sharedInfra.mu.Unlock()
		if err != nil {
			t.Fatalf("harness: start shared PostgreSQL 18 + Redis 8 infrastructure: %v", err)
		}
		return pg, rd, preMig
	}
	sharedInfra.mu.Unlock()

	pg, rd, err := startInfraPair(t.Context(), nil)
	if err != nil {
		t.Fatalf("harness: start ephemeral PostgreSQL 18 + Redis 8 infrastructure: %v", err)
	}
	t.Cleanup(func() {
		closeInfraPair(context.WithoutCancel(t.Context()), pg, rd)
	})
	return pg, rd, false
}

func startInfraPair(
	ctx context.Context,
	migrateFn func(context.Context, db.MigrateConfig) error,
) (*dbtest.TemplateCluster, *redistest.TestRedis, error) {
	startCtx, cancel := context.WithTimeout(ctx, infraStartTimeout)
	defer cancel()

	var (
		pg    *dbtest.TemplateCluster
		rd    *redistest.TestRedis
		pgErr error
		rdErr error
		wg    sync.WaitGroup
	)
	wg.Go(func() {
		pg, pgErr = dbtest.StartTemplatePostgres(startCtx, dbtest.ClusterSpec{Migrate: migrateFn})
	})
	wg.Go(func() {
		rd, rdErr = redistest.StartRedis(startCtx)
	})
	wg.Wait()

	if pgErr != nil || rdErr != nil {
		closeInfraPair(context.WithoutCancel(ctx), pg, rd)
		if pgErr != nil {
			return nil, nil, fmt.Errorf("postgres: %w", pgErr)
		}
		return nil, nil, fmt.Errorf("redis: %w", rdErr)
	}
	return pg, rd, nil
}

func teardownSharedInfra() {
	sharedInfra.mu.Lock()
	pg, rd := sharedInfra.pg, sharedInfra.rd
	sharedInfra.pg = nil
	sharedInfra.rd = nil
	sharedInfra.managed = false
	sharedInfra.initialized = false
	sharedInfra.mu.Unlock()

	closeInfraPair(context.Background(), pg, rd)
}

func closeInfraPair(ctx context.Context, pg *dbtest.TemplateCluster, rd *redistest.TestRedis) {
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), infraCloseTimeout)
	defer cancel()

	var wg sync.WaitGroup
	if pg != nil {
		wg.Go(func() {
			if err := pg.Close(closeCtx); err != nil {
				fmt.Fprintf(os.Stderr, "harness: close shared postgres: %v\n", err)
			}
		})
	}
	if rd != nil {
		wg.Go(func() {
			if err := rd.Close(closeCtx); err != nil {
				fmt.Fprintf(os.Stderr, "harness: close shared redis: %v\n", err)
			}
		})
	}
	wg.Wait()
}

func resolveOSSConfigsDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve harness source directory")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "deploy", "configs"))
}

func buildStackConfig(t *testing.T, testDB *dbtest.TestDatabase, redisCfg redis.Config, preMigrated bool) Stack {
	t.Helper()
	configsDir := resolveOSSConfigsDir(t)
	all, err := config.Load(bootstrap.DefaultAllInOneConfig(), []string{filepath.Join(configsDir, "oss.yaml")}, "")
	if err != nil {
		t.Fatal(err)
	}
	all.DB = testDB.PoolConfig(dbtest.RoleAppTenant, testRolePoolMaxConns)
	all.AdminDB = testDB.PoolConfig(dbtest.RoleAdminRO, testRolePoolMaxConns)
	all.AdminRWDB = testDB.PoolConfig(dbtest.RoleAdminRW, testRolePoolMaxConns)
	all.WorkerDB = testDB.PoolConfig(dbtest.RoleWorker, testRolePoolMaxConns)
	all.Migrator.DSN = config.NewSecret(testDB.Migrator)
	all.Redis = redisCfg
	all.Env = "test"
	all.IAM.OTPPepper = config.NewSecret(uuid.NewV4().String())
	all.InternalRPC.SharedSecret = config.NewSecret(uuid.NewV4().String())
	return Stack{
		API:         all.ToAPIConfig(),
		Migrator:    all.Migrator,
		WorkerDB:    all.WorkerDB,
		DB:          testDB,
		PreMigrated: preMigrated,
	}
}
