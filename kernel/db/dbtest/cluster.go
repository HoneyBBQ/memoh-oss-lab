package dbtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/internal/dockertest"
)

// Standard PostgreSQL 18 runtime and migration role identifiers.
const (
	// RoleMigrator owns schema DDL migrations and never bypasses RLS.
	RoleMigrator = "role_migrator"
	// RoleAppTenant is the customer-plane runtime role subject to tenant RLS policies.
	RoleAppTenant = "role_app_tenant"
	// RoleAdminRO is the staff read-only runtime role.
	RoleAdminRO = "role_admin_ro"
	// RoleAdminRW is the staff read-write runtime role.
	RoleAdminRW = "role_admin_rw"
	// RoleSystemRO is the NOLOGIN system reader role granted to role_worker with INHERIT FALSE.
	RoleSystemRO = "role_system_ro"
	// RoleWorker is the background worker runtime role that assumes role_system_ro via SET LOCAL ROLE.
	RoleWorker = "role_worker"
)

const (
	defaultPostgresImage     = "postgres:18-alpine"
	defaultTemplateDBName    = "template_db"
	defaultRequireIntEnv     = "REQUIRE_INTEGRATION"
	defaultClusterMaxConns   = "300"
	defaultTestRolePoolMax   = int32(4)
	postgresMajorVersion     = 18
	postgresVersionDivisor   = 10000
	randomPasswordByteLen    = 16
	randomDBSuffixByteLen    = 8
	postgresReadyTimeout     = 30 * time.Second
	postgresPingTimeout      = 1500 * time.Millisecond
	postgresPollInterval     = 200 * time.Millisecond
	dockerCleanupTimeout     = 15 * time.Second
	clusterStartTimeout      = 2 * time.Minute
	clusterCloseTimeout      = 30 * time.Second
	terminateWaitTimeout     = 5 * time.Second
	terminatePollInterval    = 10 * time.Millisecond
	databaseOperationTimeout = 15 * time.Second
	databaseCleanupOpTimeout = 15 * time.Second
)

var rePGIdentifier = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// RoleMembershipGrant describes a PostgreSQL GRANT <Role> TO <grantee> membership clause.
type RoleMembershipGrant struct {
	// Role is the parent role granted to the member role.
	Role string
	// InheritFalse enforces WITH INHERIT FALSE on the role grant.
	InheritFalse bool
}

// RoleSpec declares a PostgreSQL role, its least-privilege attributes, memberships, and grants.
type RoleSpec struct {
	// Name is the PostgreSQL role identifier.
	Name string
	// Login indicates whether the role is created with LOGIN (true) or NOLOGIN (false).
	Login bool
	// NoSuperuser enforces NOSUPERUSER on the role.
	NoSuperuser bool
	// NoBypassRLS enforces NOBYPASSRLS on the role so Row-Level Security policies always apply.
	NoBypassRLS bool
	// NoCreateDB enforces NOCREATEDB on the role.
	NoCreateDB bool
	// NoCreateRole enforces NOCREATEROLE on the role.
	NoCreateRole bool
	// GrantMemberships lists role memberships granted to this role.
	GrantMemberships []RoleMembershipGrant
	// DatabaseCreate grants CREATE ON DATABASE on the target database to this role.
	DatabaseCreate bool
	// SchemaPublicAll grants ALL ON SCHEMA public on the target database to this role.
	SchemaPublicAll bool
	// SchemaPublicUsage grants USAGE ON SCHEMA public on the target database to this role.
	SchemaPublicUsage bool
}

// ClusterSpec configures a shared ephemeral PostgreSQL 18 template container.
type ClusterSpec struct {
	// Image overrides the PostgreSQL Docker image (defaults to postgres:18-alpine).
	Image string
	// TemplateDBName overrides the migrated template database name (defaults to template_db).
	TemplateDBName string
	// Migrate optionally applies schema migrations once against the template database as role_migrator.
	Migrate func(ctx context.Context, cfg db.MigrateConfig) error
}

// TemplateCluster owns a single ephemeral PostgreSQL 18 container with a pre-migrated template database
// for millisecond per-test database cloning.
type TemplateCluster struct {
	containerID       string
	hostPort          string
	superuserPassword string
	templateDB        string
	rolePasswords     map[string]string
	cloneMu           sync.Mutex
	closeOnce         sync.Once
	closeErr          error
}

// ManagedCluster coordinates lazy, process-wide TemplateCluster sharing across a TestMain lifecycle.
// Zero Docker containers are started when a test run executes only unit tests or skips integration tests in -short mode.
type ManagedCluster struct {
	spec        ClusterSpec
	mu          sync.Mutex
	cluster     *TemplateCluster
	initErr     error
	initialized bool
}

// TestDatabase holds per-test connection DSNs for an isolated cloned PostgreSQL 18 database.
type TestDatabase struct {
	// Name is the isolated PostgreSQL database name dropped on test cleanup.
	Name string
	// HostPort is the loopback host:port endpoint of the backing PostgreSQL 18 container.
	HostPort string
	// Migrator is the role_migrator DSN targeting this database.
	Migrator string
	// App is the role_app_tenant DSN targeting this database.
	App string
	// AdminRO is the role_admin_ro DSN targeting this database.
	AdminRO string
	// AdminRW is the role_admin_rw DSN targeting this database.
	AdminRW string
	// Worker is the role_worker DSN targeting this database.
	Worker string
	// Superuser is the postgres superuser DSN targeting this database.
	Superuser string
}

// RolePools bundles verified PostgreSQL 18 non-superuser, non-bypass-RLS runtime pools for a TestDatabase.
type RolePools struct {
	// App is the role_app_tenant pool.
	App *db.Pool
	// AdminRO is the role_admin_ro pool.
	AdminRO *db.Pool
	// AdminRW is the role_admin_rw pool.
	AdminRW *db.Pool
	// Worker is the role_worker pool.
	Worker *db.Pool
}

// DockerAvailable reports whether the local Docker daemon is reachable for launching test containers.
func DockerAvailable() bool {
	return dockertest.Available()
}

// DefaultRoleSpecs returns the canonical declarative 6-role PostgreSQL 18 topology
// enforcing NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE across all roles.
func DefaultRoleSpecs() []RoleSpec {
	return []RoleSpec{
		{
			Name:            RoleMigrator,
			Login:           true,
			NoSuperuser:     true,
			NoBypassRLS:     true,
			NoCreateDB:      true,
			NoCreateRole:    true,
			DatabaseCreate:  true,
			SchemaPublicAll: true,
		},
		{
			Name:              RoleAppTenant,
			Login:             true,
			NoSuperuser:       true,
			NoBypassRLS:       true,
			NoCreateDB:        true,
			NoCreateRole:      true,
			SchemaPublicUsage: true,
		},
		{
			Name:              RoleAdminRO,
			Login:             true,
			NoSuperuser:       true,
			NoBypassRLS:       true,
			NoCreateDB:        true,
			NoCreateRole:      true,
			SchemaPublicUsage: true,
		},
		{
			Name:              RoleAdminRW,
			Login:             true,
			NoSuperuser:       true,
			NoBypassRLS:       true,
			NoCreateDB:        true,
			NoCreateRole:      true,
			SchemaPublicUsage: true,
		},
		{
			Name:              RoleSystemRO,
			Login:             false,
			NoSuperuser:       true,
			NoBypassRLS:       true,
			NoCreateDB:        true,
			NoCreateRole:      true,
			SchemaPublicUsage: true,
		},
		{
			Name:         RoleWorker,
			Login:        true,
			NoSuperuser:  true,
			NoBypassRLS:  true,
			NoCreateDB:   true,
			NoCreateRole: true,
			GrantMemberships: []RoleMembershipGrant{
				{Role: RoleSystemRO, InheritFalse: true},
			},
			SchemaPublicUsage: true,
		},
	}
}

// RequirePostgres skips the current test in -short mode unless REQUIRE_INTEGRATION=1 is set,
// and verifies that the local Docker daemon is reachable.
func RequirePostgres(tb testing.TB) {
	tb.Helper()
	RequirePostgresWithEnv(tb, "")
}

// RequirePostgresWithEnv behaves like RequirePostgres and additionally honors forceEnvVar=1
// to fail instead of skipping when integration execution is required.
func RequirePostgresWithEnv(tb testing.TB, forceEnvVar string) {
	tb.Helper()
	forced := os.Getenv(defaultRequireIntEnv) == "1" || (forceEnvVar != "" && os.Getenv(forceEnvVar) == "1")
	if testing.Short() && !forced {
		tb.Skip("skipping postgres integration test in -short mode")
	}
	if !DockerAvailable() {
		if forced {
			tb.Fatal("docker daemon is not reachable while postgres integration tests are required")
		}
		tb.Skip("docker daemon is not reachable")
	}
}

// StartTemplatePostgres launches one disposable PostgreSQL 18 container with fsync/synchronous_commit disabled,
// creates the canonical 6-role topology with random per-process passwords, prepares and optionally migrates
// a template database once, and terminates template sessions so NewDatabase can clone it cleanly.
func StartTemplatePostgres(ctx context.Context, spec ClusterSpec) (*TemplateCluster, error) {
	image := strings.TrimSpace(spec.Image)
	if image == "" {
		image = defaultPostgresImage
	}
	templateDB := strings.TrimSpace(spec.TemplateDBName)
	if templateDB == "" {
		templateDB = defaultTemplateDBName
	}
	if !rePGIdentifier.MatchString(templateDB) {
		return nil, fmt.Errorf("dbtest: invalid template database name %q", templateDB)
	}

	superPW, rolePWs, err := generateClusterPasswords()
	if err != nil {
		return nil, err
	}
	cid, err := startFastPostgresContainer(ctx, image, superPW)
	if err != nil {
		return nil, err
	}
	cluster := &TemplateCluster{
		containerID:       cid,
		superuserPassword: superPW,
		templateDB:        templateDB,
		rolePasswords:     rolePWs,
	}
	if err := cluster.bootstrap(ctx, spec.Migrate); err != nil {
		_ = cluster.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	return cluster, nil
}

// StartCluster launches an ephemeral TemplateCluster with a bounded startup timeout and registers
// tb.Cleanup to close it with context.WithoutCancel(tb.Context()).
// Callers should gate integration tests with RequirePostgres or RequirePostgresWithEnv beforehand.
func StartCluster(tb testing.TB, spec ClusterSpec) *TemplateCluster {
	tb.Helper()

	startCtx, cancel := context.WithTimeout(tb.Context(), clusterStartTimeout)
	defer cancel()

	cluster, err := StartTemplatePostgres(startCtx, spec)
	if err != nil {
		tb.Fatalf("dbtest: start postgres cluster: %v", err)
	}
	tb.Cleanup(func() {
		closeCtx, closeCancel := context.WithTimeout(context.WithoutCancel(tb.Context()), clusterCloseTimeout)
		defer closeCancel()
		if closeErr := cluster.Close(closeCtx); closeErr != nil {
			tb.Errorf("dbtest: close postgres cluster: %v", closeErr)
		}
	})
	return cluster
}

// NewManagedCluster constructs a lazy process-wide ManagedCluster configured by spec without starting Docker.
func NewManagedCluster(spec ClusterSpec) *ManagedCluster {
	return &ManagedCluster{spec: spec}
}

// AssertSQLState asserts that err wraps a *pgconn.PgError whose SQLSTATE code equals wantSQLState.
func AssertSQLState(tb testing.TB, err error, wantSQLState string) {
	tb.Helper()
	if err == nil {
		tb.Fatalf("expected PostgreSQL SQLSTATE %s, got nil error", wantSQLState)
	}
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		tb.Fatalf("expected *pgconn.PgError with SQLSTATE %s, got %T (%v)", wantSQLState, err, err)
	}
	if pgErr.Code != wantSQLState {
		tb.Fatalf("PostgreSQL SQLSTATE = %s (%s), want %s", pgErr.Code, pgErr.Message, wantSQLState)
	}
}

// HostPort returns the loopback host:port endpoint of the backing PostgreSQL container.
func (c *TemplateCluster) HostPort() string {
	return c.hostPort
}

// TemplateDBName returns the name of the pre-migrated template database.
func (c *TemplateCluster) TemplateDBName() string {
	return c.templateDB
}

// RolePassword returns the generated per-process password for role, or empty string for NOLOGIN roles.
func (c *TemplateCluster) RolePassword(role string) string {
	return c.rolePasswords[role]
}

// NewDatabase clones the pre-migrated template database into a fresh isolated database, grants CREATE ON DATABASE
// to role_migrator, and registers tb.Cleanup to terminate active backends and drop the cloned database.
func (c *TemplateCluster) NewDatabase(tb testing.TB) *TestDatabase {
	tb.Helper()
	return c.createIsolatedDatabase(tb, true)
}

// NewEmptyDatabase creates a fresh unmigrated database with the canonical 6-role database and public-schema grants
// and registers tb.Cleanup to terminate active backends and drop it.
func (c *TemplateCluster) NewEmptyDatabase(tb testing.TB) *TestDatabase {
	tb.Helper()
	return c.createIsolatedDatabase(tb, false)
}

// Close force-removes the backing PostgreSQL container. Safe to call multiple times.
func (c *TemplateCluster) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerCleanupTimeout)
		defer cancel()
		out, err := exec.CommandContext(cleanCtx, "docker", "rm", "-f", c.containerID).CombinedOutput() //nolint:gosec // G204: validated hex container ID from docker run.
		if err != nil {
			c.closeErr = fmt.Errorf("dbtest: remove postgres container %s: %w (%s)", c.containerID, err, strings.TrimSpace(string(out)))
		}
	})
	return c.closeErr
}

// RunMain parses test flags, executes m, and closes any lazily started cluster before returning the exit code.
// Zero containers are launched if tests never call Acquire, NewDatabase, or NewEmptyDatabase.
func (mc *ManagedCluster) RunMain(m *testing.M) int {
	if !flag.Parsed() {
		flag.Parse()
	}
	defer func() {
		if err := mc.Close(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "dbtest: close managed postgres cluster: %v\n", err)
		}
	}()
	return m.Run()
}

// Acquire returns the shared TemplateCluster, starting it lazily on first use with a bounded timeout.
// Callers should gate integration tests with RequirePostgres or RequirePostgresWithEnv beforehand.
func (mc *ManagedCluster) Acquire(tb testing.TB) *TemplateCluster {
	tb.Helper()
	if mc == nil {
		tb.Fatal("dbtest: ManagedCluster must not be nil")
	}

	mc.mu.Lock()
	if !mc.initialized {
		startCtx, cancel := context.WithTimeout(context.WithoutCancel(tb.Context()), clusterStartTimeout)
		mc.cluster, mc.initErr = StartTemplatePostgres(startCtx, mc.spec)
		cancel()
		mc.initialized = true
	}
	cluster, err := mc.cluster, mc.initErr
	mc.mu.Unlock()

	if err != nil {
		tb.Fatalf("dbtest: start managed postgres cluster: %v", err)
	}
	return cluster
}

// NewDatabase acquires the shared cluster and clones an isolated pre-migrated database for tb.
func (mc *ManagedCluster) NewDatabase(tb testing.TB) *TestDatabase {
	tb.Helper()
	return mc.Acquire(tb).NewDatabase(tb)
}

// NewEmptyDatabase acquires the shared cluster and creates an isolated unmigrated database for tb.
func (mc *ManagedCluster) NewEmptyDatabase(tb testing.TB) *TestDatabase {
	tb.Helper()
	return mc.Acquire(tb).NewEmptyDatabase(tb)
}

// Close tears down any lazily started PostgreSQL container. Safe to call multiple times or when never started.
func (mc *ManagedCluster) Close() error {
	if mc == nil {
		return nil
	}
	mc.mu.Lock()
	cluster := mc.cluster
	mc.cluster = nil
	mc.initErr = nil
	mc.initialized = false
	mc.mu.Unlock()

	if cluster == nil {
		return nil
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), clusterCloseTimeout)
	defer cancel()
	return cluster.Close(closeCtx)
}

// PoolConfig builds a test-tuned db.PoolConfig targeting role on this database with maxConns
// (defaulting to 4 when maxConns <= 0), MinConns=0, and DisablePoolStats=true.
func (d *TestDatabase) PoolConfig(role string, maxConns int32) db.PoolConfig {
	if maxConns <= 0 {
		maxConns = defaultTestRolePoolMax
	}
	cfg := db.DefaultPoolConfig()
	cfg.PoolName = role
	cfg.MaxConns = maxConns
	cfg.MinConns = 0
	cfg.DisablePoolStats = true
	if d != nil {
		if dsn, ok := d.roleDSN(role); ok {
			cfg.DSN = config.NewSecret(dsn)
		}
	}
	return cfg
}

// OpenRolePool opens a verified PostgreSQL 18 NOSUPERUSER NOBYPASSRLS pool for role with maxConns
// (defaulting to 4 when <= 0) and registers tb.Cleanup(pool.Close).
func (d *TestDatabase) OpenRolePool(tb testing.TB, role string, maxConns int32) *db.Pool {
	tb.Helper()
	if d == nil {
		tb.Fatal("dbtest: TestDatabase must not be nil")
	}
	if dsn, ok := d.roleDSN(role); !ok || dsn == "" {
		tb.Fatalf("dbtest: unsupported or unconfigured login role %q", role)
	}
	pool, err := db.Open(tb.Context(), d.PoolConfig(role, maxConns))
	if err != nil {
		tb.Fatalf("dbtest: open %s pool: %v", role, err)
	}
	tb.Cleanup(pool.Close)
	verifyPG18Role(tb, pool.RawPool(), role)
	return pool
}

// OpenRolePools opens verified PostgreSQL 18 NOSUPERUSER NOBYPASSRLS runtime pools for App, AdminRO, AdminRW, and Worker
// and registers tb.Cleanup to close each pool before the test database is dropped.
func (d *TestDatabase) OpenRolePools(tb testing.TB) RolePools {
	tb.Helper()
	return RolePools{
		App:     d.OpenRolePool(tb, RoleAppTenant, defaultTestRolePoolMax),
		AdminRO: d.OpenRolePool(tb, RoleAdminRO, defaultTestRolePoolMax),
		AdminRW: d.OpenRolePool(tb, RoleAdminRW, defaultTestRolePoolMax),
		Worker:  d.OpenRolePool(tb, RoleWorker, defaultTestRolePoolMax),
	}
}

// OpenMigrator opens a verified PostgreSQL 18 role_migrator connection and registers tb.Cleanup to close it.
func (d *TestDatabase) OpenMigrator(tb testing.TB) *pgx.Conn {
	tb.Helper()
	conn, err := pgx.Connect(tb.Context(), d.Migrator)
	if err != nil {
		tb.Fatalf("dbtest: connect role_migrator to %s: %v", d.Name, err)
	}
	tb.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(tb.Context()), databaseCleanupOpTimeout)
		defer cancel()
		_ = conn.Close(cleanCtx)
	})
	verifyPG18Role(tb, conn, RoleMigrator)
	return conn
}

func (d *TestDatabase) roleDSN(role string) (string, bool) {
	switch role {
	case RoleMigrator:
		return d.Migrator, true
	case RoleAppTenant:
		return d.App, true
	case RoleAdminRO:
		return d.AdminRO, true
	case RoleAdminRW:
		return d.AdminRW, true
	case RoleWorker:
		return d.Worker, true
	default:
		return "", false
	}
}

func (c *TemplateCluster) bootstrap(ctx context.Context, migrateFn func(context.Context, db.MigrateConfig) error) error {
	hostPort, err := dockertest.DiscoverPublishedPort(ctx, c.containerID, "5432/tcp")
	if err != nil {
		return fmt.Errorf("dbtest: %w", err)
	}
	c.hostPort = hostPort

	if err := waitForPostgresReadyErr(ctx, c.dsn("postgres", c.superuserPassword, "postgres")); err != nil {
		return err
	}
	if err := c.provisionRolesAndTemplate(ctx); err != nil {
		return err
	}
	if migrateFn != nil {
		mCfg := db.DefaultMigrateConfig()
		mCfg.DSN = config.NewSecret(c.roleDSN(RoleMigrator, c.templateDB))
		if err := migrateFn(ctx, mCfg); err != nil {
			return fmt.Errorf("dbtest: migrate template database %q: %w", c.templateDB, err)
		}
	}
	return c.terminateDatabaseBackends(ctx, c.templateDB)
}

func (c *TemplateCluster) provisionRolesAndTemplate(ctx context.Context) error {
	conn, err := pgx.Connect(ctx, c.dsn("postgres", c.superuserPassword, "postgres"))
	if err != nil {
		return fmt.Errorf("dbtest: connect postgres superuser: %w", err)
	}
	if err := applyRoleDefinitions(ctx, conn, c.rolePasswords); err != nil {
		_ = conn.Close(ctx)
		return err
	}
	if err := createDBWithGrants(ctx, conn, c.templateDB, ""); err != nil {
		_ = conn.Close(ctx)
		return err
	}
	if err := conn.Close(ctx); err != nil {
		return fmt.Errorf("dbtest: close postgres bootstrap conn: %w", err)
	}
	return c.applyPublicSchemaGrants(ctx, c.templateDB)
}

func (c *TemplateCluster) applyPublicSchemaGrants(ctx context.Context, dbName string) error {
	conn, err := pgx.Connect(ctx, c.dsn("postgres", c.superuserPassword, dbName))
	if err != nil {
		return fmt.Errorf("dbtest: connect superuser to %q for schema grants: %w", dbName, err)
	}
	defer func() { _ = conn.Close(ctx) }()

	var usageRoles []string
	for _, role := range DefaultRoleSpecs() {
		if role.SchemaPublicAll {
			sql := "GRANT ALL ON SCHEMA public TO " + pgx.Identifier{role.Name}.Sanitize()
			if _, execErr := conn.Exec(ctx, sql); execErr != nil {
				return fmt.Errorf("dbtest: grant public all to %s: %w", role.Name, execErr)
			}
		}
		if role.SchemaPublicUsage {
			usageRoles = append(usageRoles, pgx.Identifier{role.Name}.Sanitize())
		}
	}
	if len(usageRoles) > 0 {
		sql := "GRANT USAGE ON SCHEMA public TO " + strings.Join(usageRoles, ", ")
		if _, execErr := conn.Exec(ctx, sql); execErr != nil {
			return fmt.Errorf("dbtest: grant public usage: %w", execErr)
		}
	}
	return nil
}

func (c *TemplateCluster) createIsolatedDatabase(tb testing.TB, fromTemplate bool) *TestDatabase {
	tb.Helper()
	suffix, err := randomHex(randomDBSuffixByteLen)
	if err != nil {
		tb.Fatalf("dbtest: generate random database suffix: %v", err)
	}
	dbName := "test_db_" + suffix

	opCtx, cancel := context.WithTimeout(tb.Context(), databaseOperationTimeout)
	defer cancel()

	templateName := ""
	if fromTemplate {
		templateName = c.templateDB
	}

	c.cloneMu.Lock()
	createErr := c.createDatabaseLocked(opCtx, dbName, templateName)
	c.cloneMu.Unlock()
	if createErr != nil {
		tb.Fatalf("dbtest: create database %s: %v", dbName, createErr)
	}

	if !fromTemplate {
		if err := c.applyPublicSchemaGrants(opCtx, dbName); err != nil {
			tb.Fatalf("dbtest: apply schema grants to %s: %v", dbName, err)
		}
	}

	tb.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.WithoutCancel(tb.Context()), databaseCleanupOpTimeout)
		defer cleanCancel()
		if dropErr := c.dropDatabase(cleanCtx, dbName); dropErr != nil {
			tb.Errorf("dbtest: cleanup drop database %s: %v", dbName, dropErr)
		}
	})

	return &TestDatabase{
		Name:      dbName,
		HostPort:  c.hostPort,
		Migrator:  c.roleDSN(RoleMigrator, dbName),
		App:       c.roleDSN(RoleAppTenant, dbName),
		AdminRO:   c.roleDSN(RoleAdminRO, dbName),
		AdminRW:   c.roleDSN(RoleAdminRW, dbName),
		Worker:    c.roleDSN(RoleWorker, dbName),
		Superuser: c.dsn("postgres", c.superuserPassword, dbName),
	}
}

func (c *TemplateCluster) createDatabaseLocked(ctx context.Context, dbName, templateName string) error {
	conn, err := pgx.Connect(ctx, c.dsn("postgres", c.superuserPassword, "postgres"))
	if err != nil {
		return fmt.Errorf("connect superuser: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	return createDBWithGrants(ctx, conn, dbName, templateName)
}

func (c *TemplateCluster) dropDatabase(ctx context.Context, dbName string) error {
	if err := c.terminateDatabaseBackends(ctx, dbName); err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, c.dsn("postgres", c.superuserPassword, "postgres"))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()

	_, err = conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize())
	return err
}

func (c *TemplateCluster) terminateDatabaseBackends(ctx context.Context, dbName string) error {
	conn, err := pgx.Connect(ctx, c.dsn("postgres", c.superuserPassword, "postgres"))
	if err != nil {
		return fmt.Errorf("dbtest: connect superuser to terminate backends on %q: %w", dbName, err)
	}
	defer func() { _ = conn.Close(ctx) }()

	deadline := time.Now().Add(terminateWaitTimeout)
	for {
		if _, err := conn.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, dbName); err != nil {
			return fmt.Errorf("dbtest: terminate backends on %q: %w", dbName, err)
		}
		var active int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, dbName).Scan(&active); err != nil {
			return fmt.Errorf("dbtest: count active backends on %q: %w", dbName, err)
		}
		if active == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("dbtest: %d backend(s) still connected to %q after %s", active, dbName, terminateWaitTimeout)
		}
		timer := time.NewTimer(terminatePollInterval)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}

func (c *TemplateCluster) roleDSN(role, dbName string) string {
	return c.dsn(role, c.rolePasswords[role], dbName)
}

func (c *TemplateCluster) dsn(user, password, dbName string) string {
	return fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable", user, password, c.hostPort, dbName)
}

func generateClusterPasswords() (string, map[string]string, error) {
	superPW, err := randomHex(randomPasswordByteLen)
	if err != nil {
		return "", nil, fmt.Errorf("dbtest: generate superuser password: %w", err)
	}
	specs := DefaultRoleSpecs()
	rolePWs := make(map[string]string, len(specs))
	for _, spec := range specs {
		if !spec.Login {
			continue
		}
		pw, err := randomHex(randomPasswordByteLen)
		if err != nil {
			return "", nil, fmt.Errorf("dbtest: generate password for %s: %w", spec.Name, err)
		}
		rolePWs[spec.Name] = pw
	}
	return superPW, rolePWs, nil
}

func startFastPostgresContainer(ctx context.Context, image, superPW string) (string, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext( //nolint:gosec // G204: fixed docker binary and validated test container flags.
		ctx,
		"docker", "run", "-d", "--rm",
		"-e", "POSTGRES_PASSWORD="+superPW,
		"-p", "127.0.0.1::5432",
		image,
		"-c", "fsync=off",
		"-c", "synchronous_commit=off",
		"-c", "full_page_writes=off",
		"-c", "max_connections="+defaultClusterMaxConns,
	)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("dbtest: docker run %s failed: %w\n%s", image, err, strings.TrimSpace(stderr.String()))
	}
	cid := strings.TrimSpace(string(out))
	if !dockertest.IsHexContainerID(cid) {
		return "", fmt.Errorf("dbtest: unexpected docker container ID %q", cid)
	}
	return cid, nil
}

func waitForPostgresReadyErr(ctx context.Context, superDSN string) error {
	deadline := time.Now().Add(postgresReadyTimeout)
	for {
		pingCtx, cancel := context.WithTimeout(ctx, postgresPingTimeout)
		conn, connErr := pgx.Connect(pingCtx, superDSN)
		if connErr == nil {
			_ = conn.Close(pingCtx)
			cancel()
			return nil
		}
		cancel()
		if time.Now().After(deadline) {
			return fmt.Errorf("dbtest: postgres container did not become ready within %s: %w", postgresReadyTimeout, connErr)
		}
		timer := time.NewTimer(postgresPollInterval)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("dbtest: context canceled waiting for postgres container: %w", ctx.Err())
		}
	}
}

func applyRoleDefinitions(ctx context.Context, conn *pgx.Conn, rolePasswords map[string]string) error {
	specs := DefaultRoleSpecs()
	for _, spec := range specs {
		sql := buildCreateRoleSQL(spec, rolePasswords[spec.Name])
		if _, err := conn.Exec(ctx, sql); err != nil {
			return fmt.Errorf("dbtest: create role %s: %w", spec.Name, err)
		}
	}
	for _, spec := range specs {
		for _, grant := range spec.GrantMemberships {
			sql := fmt.Sprintf("GRANT %s TO %s", pgx.Identifier{grant.Role}.Sanitize(), pgx.Identifier{spec.Name}.Sanitize())
			if grant.InheritFalse {
				sql += " WITH INHERIT FALSE"
			}
			if _, err := conn.Exec(ctx, sql); err != nil {
				return fmt.Errorf("dbtest: grant %s to %s: %w", grant.Role, spec.Name, err)
			}
		}
	}
	return nil
}

func buildCreateRoleSQL(spec RoleSpec, password string) string {
	var parts []string
	parts = append(parts, "CREATE ROLE", pgx.Identifier{spec.Name}.Sanitize())
	if spec.Login {
		parts = append(parts, "LOGIN", "PASSWORD", "'"+password+"'")
	} else {
		parts = append(parts, "NOLOGIN")
	}
	if spec.NoSuperuser {
		parts = append(parts, "NOSUPERUSER")
	}
	if spec.NoBypassRLS {
		parts = append(parts, "NOBYPASSRLS")
	}
	if spec.NoCreateDB {
		parts = append(parts, "NOCREATEDB")
	}
	if spec.NoCreateRole {
		parts = append(parts, "NOCREATEROLE")
	}
	return strings.Join(parts, " ")
}

func createDBWithGrants(ctx context.Context, conn *pgx.Conn, dbName, templateName string) error {
	createSQL := "CREATE DATABASE " + pgx.Identifier{dbName}.Sanitize()
	if templateName != "" {
		createSQL += " TEMPLATE " + pgx.Identifier{templateName}.Sanitize()
	}
	if _, err := conn.Exec(ctx, createSQL); err != nil {
		return fmt.Errorf("create database %q: %w", dbName, err)
	}
	for _, spec := range DefaultRoleSpecs() {
		if !spec.DatabaseCreate {
			continue
		}
		grantSQL := fmt.Sprintf("GRANT CREATE ON DATABASE %s TO %s", pgx.Identifier{dbName}.Sanitize(), pgx.Identifier{spec.Name}.Sanitize())
		if _, err := conn.Exec(ctx, grantSQL); err != nil {
			return fmt.Errorf("grant create on %q to %s: %w", dbName, spec.Name, err)
		}
	}
	return nil
}

func verifyPG18Role(tb testing.TB, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, wantRole string,
) {
	tb.Helper()
	var (
		name    string
		super   bool
		bypass  bool
		version int
	)
	const query = `SELECT rolname, rolsuper, rolbypassrls, current_setting('server_version_num')::int FROM pg_roles WHERE rolname = current_user`
	if err := q.QueryRow(tb.Context(), query).Scan(&name, &super, &bypass, &version); err != nil {
		tb.Fatalf("dbtest: verify role %s: %v", wantRole, err)
	}
	if name != wantRole || super || bypass || version/postgresVersionDivisor != postgresMajorVersion {
		tb.Fatalf("dbtest: expected PostgreSQL %d role %s (NOSUPERUSER NOBYPASSRLS), got %s super=%t bypass=%t version=%d",
			postgresMajorVersion, wantRole, name, super, bypass, version)
	}
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
