// Package bootstrap explicitly wires kernel components and domain modules without reflection.
package bootstrap

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/felinics/memoh/v2/domains/iam"
	"github.com/felinics/memoh/v2/domains/notifications"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/storage"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	// DevInternalRPCSharedSecret is the local-development sentinel shared secret for :19090 internal RPCs.
	// Non-dev environments reject this sentinel and any dev/placeholder secret in APIConfig.Validate().
	//
	//nolint:gosec // G101: deterministic local-dev sentinel explicitly rejected outside dev environments.
	DevInternalRPCSharedSecret = "dev-internal-rpc-shared-secret-change-me"
)

var (
	envNamePattern               = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	errInternalRPCSecretRequired = errors.New("internal_rpc.shared_secret is required")
	errPublicReflectionNonDev    = errors.New("public_http.grpc_reflection_enabled must be false in non-dev environments")
)

type defaultInternalRPCSecretError struct {
	env string
}

// APIConfig is the least-privilege startup configuration for API processes (zero migrator or worker credentials).
type APIConfig struct {
	Env           string                    `json:"env" doc:"Lowercase deployment environment name (^[a-z][a-z0-9_-]{1,31}$); dev modes: dev, development, local, test"`
	CellID        string                    `json:"cell_id,omitzero" doc:"Optional share-nothing deployment cell identifier (empty for standalone OSS)"`
	Telemetry     telemetry.Config          `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	Diagnostics   httpkit.DiagnosticsConfig `json:"diagnostics,omitzero" doc:"Optional fail-closed runtime diagnostics listener configuration (loopback-only pprof)"`
	PublicHTTP    httpkit.ServerConfig      `json:"public_http" doc:"Public customer HTTP/SSE listener configuration (:18080)"`
	Edge          httpkit.EdgeConfig        `json:"edge,omitzero" doc:"CSRF, CORS, reverse-proxy CIDR, and edge request metadata configuration"`
	AdminHTTP     httpkit.ServerConfig      `json:"admin_http" doc:"Isolated staff admin HTTP listener configuration (:18081)"`
	InternalRPC   rpckit.ServerConfig       `json:"internal_rpc" doc:"Internal ConnectRPC H2C server configuration (:19090)"`
	DB            db.PoolConfig             `json:"db" doc:"Primary OLTP PostgreSQL tenant connection pool (role_app_tenant)"`
	AdminDB       db.PoolConfig             `json:"admin_db,omitzero" doc:"Optional read-only PostgreSQL pool (role_admin_ro) for staff admin reads"`
	AdminRWDB     db.PoolConfig             `json:"admin_rw_db,omitzero" doc:"Optional read-write PostgreSQL pool (role_admin_rw) for staff admin mutations"`
	Redis         redis.Config              `json:"redis" doc:"Redis/Valkey connection pool and namespace configuration"`
	Storage       storage.Config            `json:"storage,omitzero" doc:"Optional S3/R2/MinIO object storage configuration"`
	I18N          i18n.Config               `json:"i18n" doc:"Platform BCP 47 locale negotiation and default fallback configuration"`
	IAM           iam.Config                `json:"iam" doc:"IAM domain configuration"`
	Notifications notifications.Config      `json:"notifications" doc:"Notifications email delivery, inbox, and suppression configuration"`
}

// WorkerProcessConfig is the least-privilege configuration for dedicated worker processes (zero HTTP or migrator credentials).
type WorkerProcessConfig struct {
	Env           string                    `json:"env" doc:"Lowercase deployment environment name (^[a-z][a-z0-9_-]{1,31}$); dev modes: dev, development, local, test"`
	CellID        string                    `json:"cell_id,omitzero" doc:"Optional share-nothing deployment cell identifier (empty for standalone OSS)"`
	Telemetry     telemetry.Config          `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	Diagnostics   httpkit.DiagnosticsConfig `json:"diagnostics,omitzero" doc:"Optional fail-closed runtime diagnostics listener configuration (loopback-only pprof)"`
	ProbeHTTP     httpkit.ServerConfig      `json:"probe_http" doc:"Kubernetes /healthz and /readyz HTTP probe listener (:18090)"`
	DB            db.PoolConfig             `json:"db" doc:"Primary OLTP PostgreSQL worker connection pool (role_worker)"`
	Redis         redis.Config              `json:"redis" doc:"Redis/Valkey connection pool and namespace configuration"`
	Storage       storage.Config            `json:"storage,omitzero" doc:"Optional S3/R2/MinIO object storage configuration"`
	Worker        jobs.WorkerConfig         `json:"worker" doc:"River worker polling and queue concurrency settings"`
	I18N          i18n.Config               `json:"i18n" doc:"Platform BCP 47 locale negotiation and default fallback configuration"`
	IAM           iam.Config                `json:"iam" doc:"IAM domain configuration"`
	Notifications notifications.Config      `json:"notifications" doc:"Notifications email delivery, inbox, and suppression configuration"`
}

// AllInOneConfig composes API, migrator, and least-privilege River worker configurations for single-binary deployments.
type AllInOneConfig struct {
	Env           string                    `json:"env" doc:"Lowercase deployment environment name (^[a-z][a-z0-9_-]{1,31}$); dev modes: dev, development, local, test"`
	CellID        string                    `json:"cell_id,omitzero" doc:"Optional share-nothing deployment cell identifier (empty for standalone OSS)"`
	Telemetry     telemetry.Config          `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	Diagnostics   httpkit.DiagnosticsConfig `json:"diagnostics,omitzero" doc:"Optional fail-closed runtime diagnostics listener configuration (loopback-only pprof)"`
	PublicHTTP    httpkit.ServerConfig      `json:"public_http" doc:"Public customer HTTP/SSE listener configuration (:18080)"`
	Edge          httpkit.EdgeConfig        `json:"edge,omitzero" doc:"CSRF, CORS, reverse-proxy CIDR, and edge request metadata configuration"`
	AdminHTTP     httpkit.ServerConfig      `json:"admin_http" doc:"Isolated staff admin HTTP listener configuration (:18081)"`
	InternalRPC   rpckit.ServerConfig       `json:"internal_rpc" doc:"Internal ConnectRPC H2C server configuration (:19090)"`
	DB            db.PoolConfig             `json:"db" doc:"Primary OLTP PostgreSQL tenant connection pool (role_app_tenant)"`
	AdminDB       db.PoolConfig             `json:"admin_db,omitzero" doc:"Optional read-only PostgreSQL pool (role_admin_ro) for staff admin reads"`
	AdminRWDB     db.PoolConfig             `json:"admin_rw_db,omitzero" doc:"Optional read-write PostgreSQL pool (role_admin_rw) for staff admin mutations"`
	WorkerDB      db.PoolConfig             `json:"worker_db,omitzero" doc:"Optional PostgreSQL pool (role_worker) for River workers and system reads"`
	Migrator      db.MigrateConfig          `json:"migrator" doc:"Primary OLTP PostgreSQL Goose and River schema migration configuration"`
	Redis         redis.Config              `json:"redis" doc:"Redis/Valkey connection pool and namespace configuration"`
	Storage       storage.Config            `json:"storage,omitzero" doc:"Optional S3/R2/MinIO object storage configuration"`
	Worker        jobs.WorkerConfig         `json:"worker" doc:"River worker polling and queue concurrency settings"`
	I18N          i18n.Config               `json:"i18n" doc:"Platform BCP 47 locale negotiation and default fallback configuration"`
	IAM           iam.Config                `json:"iam" doc:"IAM domain configuration"`
	Notifications notifications.Config      `json:"notifications" doc:"Notifications email delivery, inbox, and suppression configuration"`
}

// DefaultAPIConfig returns fail-closed defaults for API processes and offline contract verification.
func DefaultAPIConfig() APIConfig {
	adminPool := db.DefaultPoolConfig()
	adminPool.MaxConns = 8
	adminPool.MinConns = 1

	redisCfg := redis.DefaultConfig()
	redisCfg.KeyPrefix = "memoh:"

	return APIConfig{
		Env:           "",
		CellID:        "",
		Telemetry:     telemetry.DefaultConfig("memoh-api"),
		Diagnostics:   httpkit.DefaultDiagnosticsConfig(),
		PublicHTTP:    httpkit.DefaultServerConfig(":18080"),
		Edge:          httpkit.DefaultEdgeConfig(),
		AdminHTTP:     httpkit.DefaultServerConfig(":18081"),
		InternalRPC:   rpckit.DefaultServerConfig(":19090"),
		DB:            db.DefaultPoolConfig(),
		AdminDB:       adminPool,
		AdminRWDB:     adminPool,
		Redis:         redisCfg,
		Storage:       storage.DefaultConfig(),
		I18N:          i18n.DefaultConfig(),
		IAM:           iam.DefaultConfig(),
		Notifications: notifications.DefaultConfig(),
	}
}

// DefaultWorkerProcessConfig returns fail-closed defaults for dedicated worker processes.
func DefaultWorkerProcessConfig() WorkerProcessConfig {
	redisCfg := redis.DefaultConfig()
	redisCfg.KeyPrefix = "memoh:"

	return WorkerProcessConfig{
		Env:           "",
		CellID:        "",
		Telemetry:     telemetry.DefaultConfig("memoh-worker"),
		Diagnostics:   httpkit.DefaultDiagnosticsConfig(),
		ProbeHTTP:     httpkit.DefaultServerConfig(":18090"),
		DB:            db.DefaultPoolConfig(),
		Redis:         redisCfg,
		Storage:       storage.DefaultConfig(),
		Worker:        jobs.DefaultWorkerConfig(),
		I18N:          i18n.DefaultConfig(),
		IAM:           iam.DefaultConfig(),
		Notifications: notifications.DefaultConfig(),
	}
}

// DefaultAllInOneConfig returns fail-closed defaults for single-binary deployments.
func DefaultAllInOneConfig() AllInOneConfig {
	api := DefaultAPIConfig()
	api.Telemetry = telemetry.DefaultConfig("memoh-local-allinone")
	return AllInOneConfig{
		Env:           api.Env,
		CellID:        api.CellID,
		Telemetry:     api.Telemetry,
		Diagnostics:   api.Diagnostics,
		PublicHTTP:    api.PublicHTTP,
		Edge:          api.Edge,
		AdminHTTP:     api.AdminHTTP,
		InternalRPC:   api.InternalRPC,
		DB:            api.DB,
		AdminDB:       api.AdminDB,
		AdminRWDB:     api.AdminRWDB,
		WorkerDB:      db.DefaultPoolConfig(),
		Migrator:      db.DefaultMigrateConfig(),
		Redis:         api.Redis,
		Storage:       api.Storage,
		Worker:        jobs.DefaultWorkerConfig(),
		I18N:          api.I18N,
		IAM:           api.IAM,
		Notifications: api.Notifications,
	}
}

// IsDevEnv reports whether env is an explicit local development or test environment.
func IsDevEnv(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "dev", "development", "local", "test":
		return true
	default:
		return false
	}
}

// ResolveI18NConfig returns cfg normalized to platform defaults when unset.
func ResolveI18NConfig(cfg i18n.Config) i18n.Config {
	if cfg.DefaultLocale == "" && len(cfg.SupportedLocales) == 0 {
		return i18n.DefaultConfig()
	}
	return cfg
}

// BuildLocaleMatcher constructs an i18n.Matcher from cfg, falling back to i18n.DefaultMatcher when cfg is unset or invalid.
func BuildLocaleMatcher(cfg i18n.Config) *i18n.Matcher {
	m, err := i18n.NewMatcher(ResolveI18NConfig(cfg))
	if err != nil {
		return i18n.DefaultMatcher()
	}
	return m
}

// IsDevEnv reports whether c.Env is an explicit local development or test environment.
func (c APIConfig) IsDevEnv() bool {
	return IsDevEnv(c.Env)
}

// Validate enforces all APIConfig startup invariants, including fail-closed non-dev security checks.
func (c APIConfig) Validate() error {
	isDev := c.IsDevEnv()
	i18nCfg := ResolveI18NConfig(c.I18N)
	errs := []error{
		validateEnvAndCell(c.Env, c.CellID),
		c.Telemetry.Validate(),
		c.Diagnostics.ValidateEnv(isDev),
		c.PublicHTTP.Validate(),
		c.Edge.ValidateEnv(isDev),
		c.AdminHTTP.Validate(),
		c.InternalRPC.Validate(),
		validateDistinctAddrs(map[string]string{
			"public_http.addr":       c.PublicHTTP.Addr,
			"admin_http.addr":        c.AdminHTTP.Addr,
			"internal_rpc.http.addr": c.InternalRPC.HTTP.Addr,
		}),
		c.DB.Validate(),
		c.Redis.ValidateEnv(isDev),
		c.Storage.ValidateEnv(isDev),
		i18nCfg.Validate(),
		c.IAM.ValidateEnv(isDev),
		c.Notifications.ValidateEnv(isDev),
		c.Notifications.Brand.Validate(),
		validateAdminFrontendOrigin(c.IAM.AdminFrontendBaseURL),
		validateInternalRPCSecret(c.Env, isDev, c.InternalRPC.SharedSecret),
	}
	errs = append(errs, validateOptionalPool(c.Env, isDev, "admin_db", c.AdminDB)...)
	errs = append(errs, validateOptionalPool(c.Env, isDev, "admin_rw_db", c.AdminRWDB)...)
	if !isDev {
		if c.PublicHTTP.GRPCReflectionEnabled {
			errs = append(errs, errPublicReflectionNonDev)
		}
		errs = append(errs, validateNonDevIAMURLs(c.Env, &c.IAM)...)
		errs = append(errs, validateNonDevPostgresDSN(c.Env, "db.dsn", c.DB.DSN)...)
	}
	return errors.Join(errs...)
}

// Validate enforces all WorkerProcessConfig startup invariants, including fail-closed non-dev security checks.
func (c WorkerProcessConfig) Validate() error {
	isDev := IsDevEnv(c.Env)
	i18nCfg := ResolveI18NConfig(c.I18N)
	errs := []error{
		validateEnvAndCell(c.Env, c.CellID),
		c.Telemetry.Validate(),
		c.Diagnostics.ValidateEnv(isDev),
		c.ProbeHTTP.Validate(),
		c.DB.Validate(),
		c.Redis.ValidateEnv(isDev),
		c.Storage.ValidateEnv(isDev),
		c.Worker.Validate(),
		i18nCfg.Validate(),
		c.IAM.ValidateEnv(isDev),
		c.Notifications.ValidateEnv(isDev),
		c.Notifications.Brand.Validate(),
	}
	if !isDev {
		errs = append(errs, validateNonDevIAMURLs(c.Env, &c.IAM)...)
		errs = append(errs, validateNonDevPostgresDSN(c.Env, "db.dsn", c.DB.DSN)...)
	}
	return errors.Join(errs...)
}

// ToAPIConfig projects the API subset of AllInOneConfig for router and server assembly.
func (c AllInOneConfig) ToAPIConfig() APIConfig {
	return APIConfig{
		Env:           c.Env,
		CellID:        c.CellID,
		Telemetry:     c.Telemetry,
		Diagnostics:   c.Diagnostics,
		PublicHTTP:    c.PublicHTTP,
		Edge:          c.Edge,
		AdminHTTP:     c.AdminHTTP,
		InternalRPC:   c.InternalRPC,
		DB:            c.DB,
		AdminDB:       c.AdminDB,
		AdminRWDB:     c.AdminRWDB,
		Redis:         c.Redis,
		Storage:       c.Storage,
		I18N:          c.I18N,
		IAM:           c.IAM,
		Notifications: c.Notifications,
	}
}

// ToWorkerProcessConfig projects the River worker subset of AllInOneConfig using WorkerDB when configured.
func (c AllInOneConfig) ToWorkerProcessConfig() WorkerProcessConfig {
	workerDB := c.WorkerDB
	if workerDB.DSN.IsEmpty() {
		workerDB = c.DB
	}
	return WorkerProcessConfig{
		Env:           c.Env,
		CellID:        c.CellID,
		Telemetry:     c.Telemetry,
		Diagnostics:   c.Diagnostics,
		ProbeHTTP:     httpkit.DefaultServerConfig(":18090"),
		DB:            workerDB,
		Redis:         c.Redis,
		Storage:       c.Storage,
		Worker:        c.Worker,
		I18N:          c.I18N,
		IAM:           c.IAM,
		Notifications: c.Notifications,
	}
}

// IsDevEnv reports whether c.Env is an explicit local development or test environment.
func (c AllInOneConfig) IsDevEnv() bool {
	return IsDevEnv(c.Env)
}

// Validate enforces API, migration, worker pool, and River worker invariants on AllInOneConfig.
func (c AllInOneConfig) Validate() error {
	isDev := c.IsDevEnv()
	errs := []error{
		c.ToAPIConfig().Validate(),
		c.Migrator.Validate(),
		c.Worker.Validate(),
	}
	errs = append(errs, validateOptionalPool(c.Env, isDev, "worker_db", c.WorkerDB)...)
	if !isDev {
		errs = append(errs, validateNonDevPostgresDSN(c.Env, "migrator.dsn", c.Migrator.DSN)...)
	}
	return errors.Join(errs...)
}

func (e defaultInternalRPCSecretError) Error() string {
	return fmt.Sprintf("internal_rpc.shared_secret must not use a dev or placeholder secret in %q environment", e.env)
}

func validateEnvAndCell(env, cellID string) error {
	var errs []error
	trimmedEnv := strings.TrimSpace(env)
	if trimmedEnv == "" {
		errs = append(errs, errors.New("env is required"))
	} else if !envNamePattern.MatchString(trimmedEnv) {
		errs = append(errs, fmt.Errorf("env %q must match ^[a-z][a-z0-9_-]{1,31}$", env))
	}
	if trimmedCell := strings.TrimSpace(cellID); trimmedCell != "" && hasWhitespaceOrControl(trimmedCell) {
		errs = append(errs, fmt.Errorf("cell_id %q must not contain whitespace or control characters", cellID))
	}
	return errors.Join(errs...)
}

func validateAdminFrontendOrigin(raw string) error {
	if _, err := parseOrigin(raw); err != nil {
		return fmt.Errorf("iam.admin_frontend_base_url origin is invalid: %w", err)
	}
	return nil
}

func validateInternalRPCSecret(env string, isDev bool, secret config.Secret) error {
	if secret.IsEmpty() {
		return errInternalRPCSecretRequired
	}
	if isDev {
		return nil
	}
	raw := secret.ExposeSecret()
	if raw == DevInternalRPCSharedSecret || isWeakOrDevSecret(raw) {
		return defaultInternalRPCSecretError{env: env}
	}
	return nil
}

func validateOptionalPool(env string, isDev bool, label string, cfg db.PoolConfig) []error {
	if cfg.DSN.IsEmpty() {
		return nil
	}
	var errs []error
	if err := cfg.Validate(); err != nil {
		errs = append(errs, err)
	}
	if !isDev {
		errs = append(errs, validateNonDevPostgresDSN(env, label+".dsn", cfg.DSN)...)
	}
	return errs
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

func validateNonDevIAMURLs(env string, iamCfg *iam.Config) []error {
	if iamCfg == nil {
		return nil
	}
	var errs []error
	if isLoopbackHost(iamCfg.WebAuthn.RPID) {
		errs = append(errs, fmt.Errorf("iam.webauthn.rp_id must not be localhost/loopback in %q environment", env))
	}
	for _, origin := range iamCfg.WebAuthn.RPOrigins {
		if err := validateNonDevURL(env, "iam.webauthn.rp_origins", origin); err != nil {
			errs = append(errs, err)
		}
	}
	for label, rawURL := range map[string]string{
		"iam.public_base_url":         iamCfg.PublicBaseURL,
		"iam.admin_base_url":          iamCfg.AdminBaseURL,
		"iam.frontend_base_url":       iamCfg.FrontendBaseURL,
		"iam.admin_frontend_base_url": iamCfg.AdminFrontendBaseURL,
	} {
		if err := validateNonDevURL(env, label, rawURL); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func validateNonDevURL(env, label, rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%s is not a valid URL in %q environment: %w", label, env, err)
	}
	if isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%s must not use localhost/loopback in %q environment", label, env)
	}
	if strings.EqualFold(u.Scheme, httpkit.SchemeHTTP) {
		return fmt.Errorf("%s must use https:// in %q environment", label, env)
	}
	return nil
}

func validateNonDevPostgresDSN(env, label string, dsn config.Secret) []error {
	raw := strings.TrimSpace(dsn.ExposeSecret())
	if raw == "" {
		return nil
	}
	sslMode, pw := inspectPostgresDSN(raw)
	var errs []error
	if isWeakSSLMode(sslMode) {
		errs = append(errs, fmt.Errorf("%s must require TLS (sslmode=require, verify-ca, or verify-full) in %q environment", label, env))
	}
	if isDevDBPassword(pw) {
		errs = append(errs, fmt.Errorf("%s must not use a local dev database password in %q environment", label, env))
	}
	return errs
}

func inspectPostgresDSN(raw string) (string, string) {
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", ""
		}
		var pw string
		if u.User != nil {
			pw, _ = u.User.Password()
		}
		return strings.TrimSpace(u.Query().Get("sslmode")), pw
	}
	var sslMode, pw string
	for field := range strings.FieldsSeq(raw) {
		key, val, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		val = strings.Trim(val, `"'`)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "sslmode":
			sslMode = strings.TrimSpace(val)
		case "password":
			pw = val
		}
	}
	return sslMode, pw
}

func isWeakSSLMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "require", "verify-ca", "verify-full":
		return false
	default:
		return true
	}
}

func isDevDBPassword(pw string) bool {
	lower := strings.ToLower(strings.TrimSpace(pw))
	if lower == "" {
		return false
	}
	switch lower {
	case "app_tenant_dev", "worker_dev", "admin_ro_dev", "admin_rw_dev", "migrator_dev", "postgres_dev":
		return true
	default:
		return strings.HasSuffix(lower, "_dev") || strings.HasPrefix(lower, "dev-") || strings.Contains(lower, "change-me")
	}
}

func isWeakOrDevSecret(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return true
	}
	return strings.HasPrefix(lower, "dev-") || strings.Contains(lower, "change-me") || strings.Contains(lower, "placeholder")
}

func parseOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != httpkit.SchemeHTTP && u.Scheme != httpkit.SchemeHTTPS) || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("invalid origin %q", raw)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("origin %q must not include path, query, or fragment", raw)
	}
	return strings.ToLower(u.Scheme + "://" + u.Host), nil
}

func isLoopbackHost(host string) bool {
	trimmed := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if trimmed == "localhost" || strings.HasSuffix(trimmed, ".localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}
