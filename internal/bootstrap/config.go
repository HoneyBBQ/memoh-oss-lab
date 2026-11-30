// Package bootstrap explicitly wires kernel components and domain modules without reflection.
package bootstrap

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/felinics/memoh/v2/domains/audit"
	"github.com/felinics/memoh/v2/domains/iam"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpclient"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

// IsDevEnv reports whether env permits local development convenience tokens and devseed fixtures.
func IsDevEnv(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "local", "dev", "test":
		return true
	default:
		return false
	}
}

func validateEnvAndCell(env, cellID string) error {
	var errs []error
	if strings.TrimSpace(env) == "" {
		errs = append(errs, errors.New("env is required"))
	}
	if strings.TrimSpace(cellID) == "" {
		errs = append(errs, errors.New("cell_id is required"))
	}
	return errors.Join(errs...)
}

func validateDistinctAddrs(named map[string]string) error {
	seen := make(map[string]string, len(named))
	var errs []error
	for label, addr := range named {
		trimmed := strings.TrimSpace(addr)
		if trimmed == "" || strings.HasSuffix(trimmed, ":0") {
			continue
		}
		if prev, dup := seen[trimmed]; dup {
			errs = append(errs, fmt.Errorf("listener addr %q is shared by %s and %s", trimmed, prev, label))
			continue
		}
		seen[trimmed] = label
	}
	return errors.Join(errs...)
}

// APIConfig is the least-privilege startup configuration for cmd/api (zero migrator or worker credentials).
type APIConfig struct {
	Env         string               `json:"env" doc:"Deployment environment (local, dev, test, ci, staging, prod)"`
	CellID      string               `json:"cell_id" doc:"Share-nothing deployment cell identifier"`
	Telemetry   telemetry.Config     `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	PublicHTTP  httpkit.ServerConfig `json:"public_http" doc:"Public customer HTTP/SSE listener configuration (:18080)"`
	Edge        httpkit.EdgeConfig   `json:"edge,omitzero" doc:"CSRF and CORS trusted browser origin configuration"`
	AdminHTTP   httpkit.ServerConfig `json:"admin_http" doc:"Staff read-only admin HTTP listener configuration (:18081)"`
	InternalRPC rpckit.ServerConfig  `json:"internal_rpc" doc:"Internal ConnectRPC H2C server configuration (:19090)"`
	DB          db.PoolConfig        `json:"db" doc:"Primary OLTP PostgreSQL tenant connection pool"`
	AdminDB     db.PoolConfig        `json:"admin_db,omitzero" doc:"Optional read-only PostgreSQL pool for staff admin plane"`
	Redis       redis.Config         `json:"redis" doc:"Redis/Valkey connection pool and namespace configuration"`
	IAM         iam.Config           `json:"iam" doc:"IAM domain configuration"`
	Audit       audit.Config         `json:"audit" doc:"Audit domain pagination configuration"`
}

// DefaultAPIConfig returns production-grade defaults for cmd/api and offline RPC/config contract verification.
func DefaultAPIConfig() APIConfig {
	adminPool := db.DefaultPoolConfig()
	adminPool.MaxConns = 8
	adminPool.MinConns = 1

	redisCfg := redis.DefaultConfig()
	redisCfg.KeyPrefix = "ragdoll:api:"

	return APIConfig{
		Env:         "local",
		CellID:      "local-dev",
		Telemetry:   telemetry.DefaultConfig("memoh-api"),
		PublicHTTP:  httpkit.DefaultServerConfig(":18080"),
		Edge:        httpkit.DefaultEdgeConfig(),
		AdminHTTP:   httpkit.DefaultServerConfig(":18081"),
		InternalRPC: rpckit.DefaultServerConfig(":19090"),
		DB:          db.DefaultPoolConfig(),
		AdminDB:     adminPool,
		Redis:       redisCfg,
		IAM:         iam.DefaultConfig(),
		Audit:       audit.DefaultConfig(),
	}
}

// IsDevEnv reports whether c.Env permits local development convenience tokens.
func (c APIConfig) IsDevEnv() bool {
	return IsDevEnv(c.Env)
}

// Validate enforces all APIConfig startup invariants.
func (c APIConfig) Validate() error {
	errs := []error{
		validateEnvAndCell(c.Env, c.CellID),
		c.Telemetry.Validate(),
		c.PublicHTTP.Validate(),
		c.Edge.Validate(),
		c.AdminHTTP.Validate(),
		c.InternalRPC.Validate(),
		validateDistinctAddrs(map[string]string{
			"public_http.addr":       c.PublicHTTP.Addr,
			"admin_http.addr":        c.AdminHTTP.Addr,
			"internal_rpc.http.addr": c.InternalRPC.HTTP.Addr,
		}),
		c.DB.Validate(),
		c.Redis.Validate(),
		c.IAM.Validate(),
		c.Audit.Validate(),
	}
	if !c.AdminDB.DSN.IsEmpty() {
		errs = append(errs, c.AdminDB.Validate())
	}
	return errors.Join(errs...)
}

// WorkerProcessConfig is the least-privilege configuration for cmd/worker (zero public/admin HTTP or migrator credentials).
type WorkerProcessConfig struct {
	Env       string               `json:"env" doc:"Deployment environment (local, dev, test, ci, staging, prod)"`
	CellID    string               `json:"cell_id" doc:"Share-nothing deployment cell identifier"`
	Telemetry telemetry.Config     `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	ProbeHTTP httpkit.ServerConfig `json:"probe_http" doc:"Kubernetes /healthz and /readyz HTTP probe listener (:18090)"`
	DB        db.PoolConfig        `json:"db" doc:"Primary OLTP PostgreSQL worker connection pool"`
	Redis     redis.Config         `json:"redis" doc:"Redis/Valkey connection pool and namespace configuration"`
	Worker    jobs.WorkerConfig    `json:"worker" doc:"River worker polling and queue concurrency settings"`
}

// DefaultWorkerProcessConfig returns production-safe defaults for cmd/worker.
func DefaultWorkerProcessConfig() WorkerProcessConfig {
	redisCfg := redis.DefaultConfig()
	redisCfg.KeyPrefix = "ragdoll:worker:"

	return WorkerProcessConfig{
		Env:       "local",
		CellID:    "local-dev",
		Telemetry: telemetry.DefaultConfig("memoh-worker"),
		ProbeHTTP: httpkit.DefaultServerConfig(":18090"),
		DB:        db.DefaultPoolConfig(),
		Redis:     redisCfg,
		Worker:    jobs.DefaultWorkerConfig(),
	}
}

// Validate enforces all WorkerProcessConfig startup invariants.
func (c WorkerProcessConfig) Validate() error {
	return errors.Join(
		validateEnvAndCell(c.Env, c.CellID),
		c.Telemetry.Validate(),
		c.ProbeHTTP.Validate(),
		c.DB.Validate(),
		c.Redis.Validate(),
		c.Worker.Validate(),
	)
}

// AllInOneConfig composes API, migrator, and River worker configurations for cmd/memoh-oss, cmd/local-allinone, and cmd/seed.
type AllInOneConfig struct {
	Env         string               `json:"env" doc:"Deployment environment (local, dev, test)"`
	CellID      string               `json:"cell_id" doc:"Share-nothing deployment cell identifier"`
	Telemetry   telemetry.Config     `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	PublicHTTP  httpkit.ServerConfig `json:"public_http" doc:"Public customer HTTP/SSE listener configuration (:18080)"`
	Edge        httpkit.EdgeConfig   `json:"edge,omitzero" doc:"CSRF and CORS trusted browser origin configuration"`
	AdminHTTP   httpkit.ServerConfig `json:"admin_http" doc:"Staff read-only admin HTTP listener configuration (:18081)"`
	InternalRPC rpckit.ServerConfig  `json:"internal_rpc" doc:"Internal ConnectRPC H2C server configuration (:19090)"`
	DB          db.PoolConfig        `json:"db" doc:"Primary OLTP PostgreSQL tenant connection pool"`
	AdminDB     db.PoolConfig        `json:"admin_db,omitzero" doc:"Optional read-only PostgreSQL pool for staff admin plane"`
	Migrator    db.MigrateConfig     `json:"migrator" doc:"Primary OLTP PostgreSQL Goose and River schema migration configuration"`
	Redis       redis.Config         `json:"redis" doc:"Redis/Valkey connection pool and namespace configuration"`
	Worker      jobs.WorkerConfig    `json:"worker" doc:"River worker polling and queue concurrency settings"`
	IAM         iam.Config           `json:"iam" doc:"IAM domain configuration"`
	Audit       audit.Config         `json:"audit" doc:"Audit domain pagination configuration"`
}

// DefaultAllInOneConfig returns local all-in-one defaults aligned with deploy/dev/compose.yaml.
func DefaultAllInOneConfig() AllInOneConfig {
	api := DefaultAPIConfig()
	api.Telemetry = telemetry.DefaultConfig("memoh-local-allinone")
	return AllInOneConfig{
		Env:         api.Env,
		CellID:      api.CellID,
		Telemetry:   api.Telemetry,
		PublicHTTP:  api.PublicHTTP,
		Edge:        api.Edge,
		AdminHTTP:   api.AdminHTTP,
		InternalRPC: api.InternalRPC,
		DB:          api.DB,
		AdminDB:     api.AdminDB,
		Migrator:    db.DefaultMigrateConfig(),
		Redis:       api.Redis,
		Worker:      jobs.DefaultWorkerConfig(),
		IAM:         api.IAM,
		Audit:       api.Audit,
	}
}

// ToAPIConfig projects the API subset of AllInOneConfig for router and server assembly.
func (c AllInOneConfig) ToAPIConfig() APIConfig {
	return APIConfig{
		Env:         c.Env,
		CellID:      c.CellID,
		Telemetry:   c.Telemetry,
		PublicHTTP:  c.PublicHTTP,
		Edge:        c.Edge,
		AdminHTTP:   c.AdminHTTP,
		InternalRPC: c.InternalRPC,
		DB:          c.DB,
		AdminDB:     c.AdminDB,
		Redis:       c.Redis,
		IAM:         c.IAM,
		Audit:       c.Audit,
	}
}

// IsDevEnv reports whether c.Env permits local development convenience tokens and devseed fixtures.
func (c AllInOneConfig) IsDevEnv() bool {
	return IsDevEnv(c.Env)
}

// Validate enforces API, migration, and River worker invariants on AllInOneConfig.
func (c AllInOneConfig) Validate() error {
	return errors.Join(
		c.ToAPIConfig().Validate(),
		c.Migrator.Validate(),
		c.Worker.Validate(),
	)
}

// RelayConfig is the zero-DB startup configuration for cmd/llm-relay.
type RelayConfig struct {
	Env                  string               `json:"env" doc:"Deployment environment (local, dev, test, ci, staging, prod)"`
	CellID               string               `json:"cell_id" doc:"Share-nothing deployment cell identifier"`
	Telemetry            telemetry.Config     `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	HTTP                 httpkit.ServerConfig `json:"http" doc:"LLM relay HTTP/SSE listener configuration (write_timeout must be 0)"`
	ControlPlaneRPC      rpckit.ClientConfig  `json:"control_plane_rpc" doc:"Internal ConnectRPC client dialing api (:19090)"`
	UpstreamHTTP         httpclient.Config    `json:"upstream_http" doc:"SSRF-hardened outbound HTTP client configuration for LLM providers"`
	MaxConcurrentStreams int                  `json:"max_concurrent_streams" doc:"Maximum concurrent in-flight LLM stream requests"`
}

// DefaultRelayConfig returns production-safe defaults for cmd/llm-relay with WriteTimeout=0 for SSE safety.
func DefaultRelayConfig() RelayConfig {
	upstream := httpclient.DefaultUntrustedConfig()
	upstream.Timeout = 5 * time.Minute
	upstream.ResponseHeaderTimeout = 30 * time.Second

	return RelayConfig{
		Env:                  "local",
		CellID:               "local-dev",
		Telemetry:            telemetry.DefaultConfig("memoh-llm-relay"),
		HTTP:                 httpkit.DefaultServerConfig(":18091"),
		ControlPlaneRPC:      rpckit.DefaultClientConfig("http://127.0.0.1:19090"),
		UpstreamHTTP:         upstream,
		MaxConcurrentStreams: 256,
	}
}

// Validate enforces zero-DB LLM relay invariants including WriteTimeout==0 so SSE streams never truncate.
func (c RelayConfig) Validate() error {
	errs := []error{
		validateEnvAndCell(c.Env, c.CellID),
		c.Telemetry.Validate(),
		c.HTTP.Validate(),
		c.ControlPlaneRPC.Validate(),
		c.UpstreamHTTP.Validate(),
	}
	if c.HTTP.WriteTimeout != 0 {
		errs = append(errs, errors.New("http.write_timeout must be 0 on llm-relay so SSE streams never truncate"))
	}
	if c.MaxConcurrentStreams < 1 {
		errs = append(errs, errors.New("max_concurrent_streams must be >= 1"))
	}
	return errors.Join(errs...)
}

// SandboxGatewayConfig is the zero-DB startup configuration for cmd/sandbox-gateway.
type SandboxGatewayConfig struct {
	Env                  string               `json:"env" doc:"Deployment environment (local, dev, test, ci, staging, prod)"`
	CellID               string               `json:"cell_id" doc:"Share-nothing deployment cell identifier"`
	Telemetry            telemetry.Config     `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	HTTP                 httpkit.ServerConfig `json:"http" doc:"Sandbox preview HTTP listener configuration (:18092)"`
	ControlPlaneRPC      rpckit.ClientConfig  `json:"control_plane_rpc" doc:"Internal ConnectRPC client dialing api (:19090)"`
	UpstreamHTTP         httpclient.Config    `json:"upstream_http" doc:"Outbound HTTP client configuration for isolated sandbox runtimes"`
	PreviewRootDomain    string               `json:"preview_root_domain" doc:"Wildcard preview root suffix starting with '.' (e.g. .sandbox.local)"`
	MaxConcurrentProxies int                  `json:"max_concurrent_proxies" doc:"Maximum concurrent in-flight sandbox preview proxy requests"`
}

// DefaultSandboxGatewayConfig returns production-safe defaults for cmd/sandbox-gateway.
func DefaultSandboxGatewayConfig() SandboxGatewayConfig {
	return SandboxGatewayConfig{
		Env:                  "local",
		CellID:               "local-dev",
		Telemetry:            telemetry.DefaultConfig("memoh-sandbox-gateway"),
		HTTP:                 httpkit.DefaultServerConfig(":18092"),
		ControlPlaneRPC:      rpckit.DefaultClientConfig("http://127.0.0.1:19090"),
		UpstreamHTTP:         httpclient.DefaultTrustedConfig(),
		PreviewRootDomain:    ".sandbox.local",
		MaxConcurrentProxies: 512,
	}
}

// Validate enforces sandbox preview subdomain suffix and proxy concurrency invariants.
func (c SandboxGatewayConfig) Validate() error {
	errs := []error{
		validateEnvAndCell(c.Env, c.CellID),
		c.Telemetry.Validate(),
		c.HTTP.Validate(),
		c.ControlPlaneRPC.Validate(),
		c.UpstreamHTTP.Validate(),
	}
	domain := strings.TrimSpace(c.PreviewRootDomain)
	if !strings.HasPrefix(domain, ".") || len(domain) < 2 || strings.ContainsAny(domain, " /\t\r\n:") {
		errs = append(errs, errors.New("preview_root_domain must start with '.' followed by a valid domain suffix (e.g. .sandbox.local)"))
	}
	if c.MaxConcurrentProxies < 1 {
		errs = append(errs, errors.New("max_concurrent_proxies must be >= 1"))
	}
	return errors.Join(errs...)
}

// TunnelGatewayConfig is the zero-DB startup configuration for cmd/tunnel-gateway.
type TunnelGatewayConfig struct {
	Env                  string               `json:"env" doc:"Deployment environment (local, dev, test, ci, staging, prod)"`
	CellID               string               `json:"cell_id" doc:"Share-nothing deployment cell identifier"`
	Telemetry            telemetry.Config     `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	PublicHTTP           httpkit.ServerConfig `json:"public_http" doc:"Public WebSocket/yamux listener configuration (write_timeout must be 0)"`
	InternalRPC          rpckit.ServerConfig  `json:"internal_rpc" doc:"Internal ConnectRPC H2C server for api dialing device streams (:19093)"`
	ControlPlaneRPC      rpckit.ClientConfig  `json:"control_plane_rpc" doc:"Internal ConnectRPC client dialing api (:19090)"`
	Redis                redis.Config         `json:"redis" doc:"Redis/Valkey connection pool for device tunnel presence"`
	MaxConnections       int                  `json:"max_connections" doc:"Maximum concurrent active device tunnel connections"`
	StaggeredDrainWindow time.Duration        `json:"staggered_drain_window" doc:"Total staggered disconnect window during graceful pod drain"`
}

// DefaultTunnelGatewayConfig returns production-safe defaults for cmd/tunnel-gateway.
func DefaultTunnelGatewayConfig() TunnelGatewayConfig {
	redisCfg := redis.DefaultConfig()
	redisCfg.KeyPrefix = "ragdoll:tunnel:"

	return TunnelGatewayConfig{
		Env:                  "local",
		CellID:               "local-dev",
		Telemetry:            telemetry.DefaultConfig("memoh-tunnel-gateway"),
		PublicHTTP:           httpkit.DefaultServerConfig(":18093"),
		InternalRPC:          rpckit.DefaultServerConfig(":19093"),
		ControlPlaneRPC:      rpckit.DefaultClientConfig("http://127.0.0.1:19090"),
		Redis:                redisCfg,
		MaxConnections:       4096,
		StaggeredDrainWindow: 15 * time.Second,
	}
}

// Validate enforces long-lived tunnel stream invariants including PublicHTTP.WriteTimeout==0.
func (c TunnelGatewayConfig) Validate() error {
	errs := []error{
		validateEnvAndCell(c.Env, c.CellID),
		c.Telemetry.Validate(),
		c.PublicHTTP.Validate(),
		c.InternalRPC.Validate(),
		validateDistinctAddrs(map[string]string{
			"public_http.addr":       c.PublicHTTP.Addr,
			"internal_rpc.http.addr": c.InternalRPC.HTTP.Addr,
		}),
		c.ControlPlaneRPC.Validate(),
		c.Redis.Validate(),
	}
	if c.PublicHTTP.WriteTimeout != 0 {
		errs = append(errs, errors.New("public_http.write_timeout must be 0 on tunnel-gateway for long-lived WebSocket/yamux streams"))
	}
	if c.MaxConnections < 1 {
		errs = append(errs, errors.New("max_connections must be >= 1"))
	}
	if c.StaggeredDrainWindow <= 0 {
		errs = append(errs, errors.New("staggered_drain_window must be positive"))
	}
	return errors.Join(errs...)
}
