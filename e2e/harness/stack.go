// Package harness supplies live PostgreSQL 18 and Redis 8 infrastructure for Memoh and host-module E2E tests
// using a shared pre-migrated template database and per-test Redis key prefixes.
package harness

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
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
	API         bootstrap.APIConfig
	Migrator    db.MigrateConfig
	WorkerDB    db.PoolConfig
	DB          *dbtest.TestDatabase
	PreMigrated bool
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

// UseSharedInfra registers externally managed PostgreSQL 18 template cluster and Redis 8 instances
// for subsequent Start and StartEmpty calls within the test binary.
func UseSharedInfra(pg *dbtest.TemplateCluster, rd *redistest.TestRedis, preMigrated bool) {
	sharedInfra.mu.Lock()
	defer sharedInfra.mu.Unlock()
	sharedInfra.managed = false
	sharedInfra.migrateFn = nil
	sharedInfra.pg = pg
	sharedInfra.rd = rd
	sharedInfra.initErr = nil
	sharedInfra.initialized = pg != nil || rd != nil
	sharedInfra.preMigrated = preMigrated
}

// SharedCluster returns the active process-wide TemplateCluster if initialized, or nil otherwise.
func SharedCluster() *dbtest.TemplateCluster {
	sharedInfra.mu.Lock()
	defer sharedInfra.mu.Unlock()
	return sharedInfra.pg
}

// SharedRedis returns the active process-wide TestRedis if initialized, or nil otherwise.
func SharedRedis() *redistest.TestRedis {
	sharedInfra.mu.Lock()
	defer sharedInfra.mu.Unlock()
	return sharedInfra.rd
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
// an isolated Redis 8 key prefix. When RunWithSharedInfra or UseSharedInfra is not active, Start falls back
// to launching ephemeral per-test PostgreSQL 18 and Redis 8 containers cleaned up via t.Cleanup.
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

// OpenAPI opens real tenant, admin RO/RW pools plus Redis for bootstrap assembly.
func OpenAPI(t *testing.T, cfg bootstrap.APIConfig) bootstrap.InfraDeps {
	t.Helper()
	pool := openRole(t, cfg.DB, dbtest.RoleAppTenant)
	adminRO := openRole(t, cfg.AdminDB, dbtest.RoleAdminRO)
	adminRW := openRole(t, cfg.AdminRWDB, dbtest.RoleAdminRW)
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
	pool := openRole(t, cfg.WorkerDB, dbtest.RoleWorker)
	enq, err := jobs.NewEnqueuer(pool)
	if err != nil {
		t.Fatal(err)
	}
	workerCfg := jobs.DefaultWorkerConfig()
	workerCfg.FetchPollInterval = 50 * time.Millisecond
	workerCfg.FetchCooldown = 25 * time.Millisecond
	workerCfg.DrainTimeout = 5 * time.Second
	client, err := redis.Open(cfg.API.Redis)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	wa, err := assemble(bootstrap.InfraDeps{
		Pool:          pool,
		WorkerPool:    pool,
		SystemReader:  pool,
		Enqueuer:      enq,
		Redis:         client,
		Env:           cfg.API.Env,
		Worker:        &workerCfg,
		I18N:          &cfg.API.I18N,
		IAM:           &cfg.API.IAM,
		Notifications: &cfg.API.Notifications,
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
			t.Errorf("stop IAM River worker: %v", err)
		}
	})
}

// OpenMigrator returns the non-bypass schema owner connection for test setup and FORCE RLS assertions.
func OpenMigrator(t *testing.T, cfg db.MigrateConfig) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), cfg.DSN.ExposeSecret())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(t.Context())) })
	assertRole(t, conn, dbtest.RoleMigrator)
	return conn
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
	applyTestPoolConfig(&all.DB, testDB.App, dbtest.RoleAppTenant)
	applyTestPoolConfig(&all.AdminDB, testDB.AdminRO, dbtest.RoleAdminRO)
	applyTestPoolConfig(&all.AdminRWDB, testDB.AdminRW, dbtest.RoleAdminRW)
	applyTestPoolConfig(&all.WorkerDB, testDB.Worker, dbtest.RoleWorker)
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

func applyTestPoolConfig(cfg *db.PoolConfig, dsn, role string) {
	cfg.DSN = config.NewSecret(dsn)
	cfg.PoolName = role
	cfg.MaxConns = testRolePoolMaxConns
	cfg.MinConns = 0
	cfg.DisablePoolStats = true
}

func openRole(t *testing.T, cfg db.PoolConfig, role string) *db.Pool {
	t.Helper()
	pool, err := db.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	assertRole(t, pool.RawPool(), role)
	return pool
}

func assertRole(t *testing.T, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, role string,
) {
	t.Helper()
	var name string
	var super, bypass bool
	var version int
	if err := q.QueryRow(t.Context(), `SELECT rolname, rolsuper, rolbypassrls, current_setting('server_version_num')::int FROM pg_roles WHERE rolname = current_user`).Scan(&name, &super, &bypass, &version); err != nil {
		t.Fatal(err)
	}
	if name != role || super || bypass || version/10000 != 18 {
		t.Fatalf("expected PostgreSQL 18 role %s without SUPERUSER or BYPASSRLS, got %s super=%t bypass=%t version=%d", role, name, super, bypass, version)
	}
}
