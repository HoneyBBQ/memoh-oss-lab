package dbtest

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	defaultPostgresImage    = "postgres:18-alpine"
	defaultPostgresPassword = "testpw"
	postgresReadyTimeout    = 30 * time.Second
	postgresPingTimeout     = 1500 * time.Millisecond
	postgresPollInterval    = 200 * time.Millisecond
	dockerCleanupTimeout    = 15 * time.Second
	dockerInfoTimeout       = 5 * time.Second
)

// PostgresInstance describes an ephemeral PostgreSQL 18 Docker container started for integration tests.
type PostgresInstance struct {
	// ContainerID is the validated hex Docker container identifier scheduled for removal on cleanup.
	ContainerID string
	// HostPort is the loopback host:port endpoint mapped to PostgreSQL port 5432.
	HostPort string
	// SuperuserPassword is the postgres superuser password configured on the container.
	SuperuserPassword string
}

// StartPostgres starts a disposable postgres:18-alpine Docker container bound to an ephemeral 127.0.0.1 port,
// polls with context-aware readiness checks until PostgreSQL accepts connections, optionally runs initSQL
// via psql (with ON_ERROR_STOP=1), and registers tb.Cleanup to force-remove the container.
func StartPostgres(tb testing.TB, initSQL string) PostgresInstance {
	tb.Helper()
	ctx := tb.Context()

	cid := runPostgresContainer(ctx, tb)
	tb.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerCleanupTimeout)
		defer cancel()
		_ = exec.CommandContext(cleanCtx, "docker", "rm", "-f", cid).Run() //nolint:gosec // G204: validated hex container ID from docker run
	})

	hostPort := discoverPostgresHostPort(ctx, tb, cid)
	inst := PostgresInstance{
		ContainerID:       cid,
		HostPort:          hostPort,
		SuperuserPassword: defaultPostgresPassword,
	}
	waitForPostgresReady(ctx, tb, inst)
	if strings.TrimSpace(initSQL) != "" {
		applyPostgresInitSQL(ctx, tb, cid, initSQL)
	}
	return inst
}

// DSN builds a loopback PostgreSQL connection URL targeting this container with sslmode=disable.
func (p PostgresInstance) DSN(user, password, database string) string {
	return fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable", user, password, p.HostPort, database)
}

// SuperuserDSN returns a postgres superuser connection URL for database on this container.
func (p PostgresInstance) SuperuserDSN(database string) string {
	return p.DSN("postgres", p.SuperuserPassword, database)
}

// DockerAvailable reports whether the local Docker daemon is reachable for launching test containers.
func DockerAvailable(ctx context.Context) bool {
	checkCtx, cancel := context.WithTimeout(ctx, dockerInfoTimeout)
	defer cancel()
	return exec.CommandContext(checkCtx, "docker", "info").Run() == nil
}

func runPostgresContainer(ctx context.Context, tb testing.TB) string {
	tb.Helper()

	var stderr bytes.Buffer
	runCmd := exec.CommandContext(
		ctx,
		"docker", "run", "-d", "--rm",
		"-e", "POSTGRES_PASSWORD="+defaultPostgresPassword,
		"-p", "127.0.0.1::5432",
		defaultPostgresImage,
	)
	runCmd.Stderr = &stderr
	out, err := runCmd.Output()
	if err != nil {
		tb.Fatalf("docker run %s failed: %v\n%s", defaultPostgresImage, err, stderr.String())
	}
	cid := strings.TrimSpace(string(out))
	if !isHexContainerID(cid) {
		tb.Fatalf("unexpected docker container ID %q", cid)
	}
	return cid
}

func discoverPostgresHostPort(ctx context.Context, tb testing.TB, cid string) string {
	tb.Helper()

	portCmd := exec.CommandContext(ctx, "docker", "port", cid, "5432/tcp") //nolint:gosec // G204: validated hex container ID from docker run
	portOut, err := portCmd.CombinedOutput()
	if err != nil {
		tb.Fatalf("docker port %s failed: %v\n%s", cid, err, string(portOut))
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(portOut)), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "127.0.0.1:") {
			return trimmed
		}
	}
	tb.Fatalf("could not parse 127.0.0.1 host:port from docker port output: %q", string(portOut))
	return ""
}

func waitForPostgresReady(ctx context.Context, tb testing.TB, inst PostgresInstance) {
	tb.Helper()

	superDSN := inst.SuperuserDSN("postgres")
	deadline := time.Now().Add(postgresReadyTimeout)
	for {
		pingCtx, cancel := context.WithTimeout(ctx, postgresPingTimeout)
		conn, connErr := pgx.Connect(pingCtx, superDSN)
		if connErr == nil {
			_ = conn.Close(pingCtx)
			cancel()
			return
		}
		cancel()
		if time.Now().After(deadline) {
			tb.Fatalf("postgres container %s (%s) did not become ready within %s: %v", inst.ContainerID, inst.HostPort, postgresReadyTimeout, connErr)
		}
		timer := time.NewTimer(postgresPollInterval)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			tb.Fatalf("context canceled waiting for postgres container: %v", ctx.Err())
		}
	}
}

func applyPostgresInitSQL(ctx context.Context, tb testing.TB, cid, initSQL string) {
	tb.Helper()

	cmd := exec.CommandContext( //nolint:gosec // G204: validated hex container ID from docker run
		ctx,
		"docker", "exec", "-i", cid,
		"psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres",
	)
	cmd.Stdin = strings.NewReader(initSQL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		tb.Fatalf("apply postgres init SQL failed: %v\n%s", err, string(out))
	}
}

func isHexContainerID(cid string) bool {
	if cid == "" {
		return false
	}
	for _, r := range cid {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
