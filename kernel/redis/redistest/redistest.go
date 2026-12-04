// Package redistest launches ephemeral Redis 8 Docker containers with per-test KeyPrefix isolation.
package redistest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/felinics/memoh/v2/kernel/redis"
)

const (
	defaultRedisImage     = "redis:8-alpine"
	defaultRequireIntEnv  = "REQUIRE_INTEGRATION"
	redisReadyTimeout     = 20 * time.Second
	redisPingTimeout      = 1500 * time.Millisecond
	redisPollInterval     = 100 * time.Millisecond
	dockerInfoTimeout     = 5 * time.Second
	dockerCleanupTimeout  = 15 * time.Second
	randomPrefixByteCount = 8
)

// TestRedis owns one ephemeral Redis 8 Docker container shared across tests using unique random key prefixes.
type TestRedis struct {
	containerID string
	addr        string
	closeOnce   sync.Once
	closeErr    error
}

// RequireRedis skips the current test in -short mode unless REQUIRE_INTEGRATION=1 is set,
// and verifies that the local Docker daemon is reachable.
func RequireRedis(tb testing.TB) {
	tb.Helper()
	RequireRedisWithEnv(tb, "")
}

// RequireRedisWithEnv behaves like RequireRedis and additionally honors forceEnvVar=1
// to fail instead of skipping when integration execution is required.
func RequireRedisWithEnv(tb testing.TB, forceEnvVar string) {
	tb.Helper()
	forced := os.Getenv(defaultRequireIntEnv) == "1" || (forceEnvVar != "" && os.Getenv(forceEnvVar) == "1")
	if testing.Short() && !forced {
		tb.Skip("skipping redis integration test in -short mode")
	}
	if !dockerAvailable(tb.Context()) {
		if forced {
			tb.Fatal("docker daemon is not reachable while redis integration tests are required")
		}
		tb.Skip("docker daemon is not reachable")
	}
}

// StartRedis launches a single disposable redis:8-alpine container with persistence disabled
// and polls PING until Redis accepts connections on its mapped 127.0.0.1 port.
func StartRedis(ctx context.Context) (*TestRedis, error) {
	cid, err := runRedisContainer(ctx)
	if err != nil {
		return nil, err
	}
	tr := &TestRedis{containerID: cid}
	addr, err := discoverRedisAddr(ctx, cid)
	if err != nil {
		_ = tr.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	tr.addr = addr
	if err := waitForRedisReady(ctx, addr); err != nil {
		_ = tr.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	return tr, nil
}

// Addr returns the loopback host:port endpoint of the backing Redis container.
func (r *TestRedis) Addr() string {
	return r.addr
}

// NewConfig returns a redis.Config targeting this container with a unique random KeyPrefix for test isolation.
func (r *TestRedis) NewConfig() redis.Config {
	cfg := redis.DefaultConfig()
	cfg.Addrs = []string{r.addr}
	cfg.KeyPrefix = "test:" + randomHexPrefix() + ":"
	return cfg
}

// NewClient opens a *redis.Client with a unique random KeyPrefix, verifies PING, and registers tb.Cleanup to close it.
func (r *TestRedis) NewClient(tb testing.TB) *redis.Client {
	tb.Helper()
	client, err := redis.Open(r.NewConfig())
	if err != nil {
		tb.Fatalf("redistest: open redis client: %v", err)
	}
	tb.Cleanup(func() { _ = client.Close() })
	if err := client.Ping(tb.Context()); err != nil {
		tb.Fatalf("redistest: ping redis at %s: %v", r.addr, err)
	}
	return client
}

// Close force-removes the backing Redis container. Safe to call multiple times.
func (r *TestRedis) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerCleanupTimeout)
		defer cancel()
		out, err := exec.CommandContext(cleanCtx, "docker", "rm", "-f", r.containerID).CombinedOutput() //nolint:gosec // G204: validated hex container ID from docker run.
		if err != nil {
			r.closeErr = fmt.Errorf("redistest: remove redis container %s: %w (%s)", r.containerID, err, strings.TrimSpace(string(out)))
		}
	})
	return r.closeErr
}

func dockerAvailable(ctx context.Context) bool {
	checkCtx, cancel := context.WithTimeout(ctx, dockerInfoTimeout)
	defer cancel()
	return exec.CommandContext(checkCtx, "docker", "info").Run() == nil
}

func runRedisContainer(ctx context.Context) (string, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(
		ctx,
		"docker", "run", "-d", "--rm",
		"-p", "127.0.0.1::6379",
		defaultRedisImage,
		"--save", "",
		"--appendonly", "no",
	)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("redistest: docker run %s failed: %w\n%s", defaultRedisImage, err, strings.TrimSpace(stderr.String()))
	}
	cid := strings.TrimSpace(string(out))
	if !isHexContainerID(cid) {
		return "", fmt.Errorf("redistest: unexpected docker container ID %q", cid)
	}
	return cid, nil
}

func discoverRedisAddr(ctx context.Context, cid string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "port", cid, "6379/tcp").CombinedOutput() //nolint:gosec // G204: validated hex container ID.
	if err != nil {
		return "", fmt.Errorf("redistest: docker port %s failed: %w (%s)", cid, err, strings.TrimSpace(string(out)))
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "127.0.0.1:") {
			return trimmed, nil
		}
	}
	return "", fmt.Errorf("redistest: could not parse 127.0.0.1 host:port from docker port output %q", string(out))
}

func waitForRedisReady(ctx context.Context, addr string) error {
	cfg := redis.DefaultConfig()
	cfg.Addrs = []string{addr}
	client, err := redis.Open(cfg)
	if err != nil {
		return fmt.Errorf("redistest: open readiness client: %w", err)
	}
	defer func() { _ = client.Close() }()

	deadline := time.Now().Add(redisReadyTimeout)
	for {
		pingCtx, cancel := context.WithTimeout(ctx, redisPingTimeout)
		pingErr := client.Ping(pingCtx)
		cancel()
		if pingErr == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("redistest: redis container at %s did not become ready within %s: %w", addr, redisReadyTimeout, pingErr)
		}
		timer := time.NewTimer(redisPollInterval)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("redistest: context canceled waiting for redis container: %w", ctx.Err())
		}
	}
}

func randomHexPrefix() string {
	buf := make([]byte, randomPrefixByteCount)
	if _, err := rand.Read(buf); err != nil {
		panic("redistest: crypto/rand read failed: " + err.Error())
	}
	return hex.EncodeToString(buf)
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
