// Package bootstrap explicitly wires kernel components and domain modules without reflection.
package bootstrap

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpclient"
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
	errWaitlistRequiresAdminHTTP = errors.New("iam.admission_mode=WAITLIST requires admin_http.enabled=true")
)

type defaultInternalRPCSecretError struct {
	env string
}

// AdminServerConfig configures the optional isolated staff admin HTTP listener (:18081).
type AdminServerConfig struct {
	// Enabled controls whether the isolated staff admin HTTP listener (:18081) is mounted and started.
	Enabled bool `json:"enabled,omitzero" doc:"Enable the isolated staff admin HTTP listener (:18081); defaults to false in standalone OSS"`
	httpkit.ServerConfig
}

// ValidateOptions customizes host-level startup validation invariants (such as whether an outbound mailer enables email OTP).
type ValidateOptions struct {
	// EmailOTPEnabled indicates that the host injects an iam/spi.OutboundMailer enabling email OTP delivery.
	EmailOTPEnabled bool
}

// APIConfig is the least-privilege startup configuration for API processes (zero migrator or worker credentials).
type APIConfig struct {
	Env           string                    `json:"env" doc:"Lowercase deployment environment name (^[a-z][a-z0-9_-]{1,31}$); dev modes: dev, development, local, test"`
	CellID        string                    `json:"cell_id,omitzero" doc:"Optional share-nothing deployment cell identifier (empty for standalone OSS)"`
	Security      SecurityConfig            `json:"security,omitzero" doc:"Master secret HKDF derivation and transport TLS policy configuration"`
	Telemetry     telemetry.Config          `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	Diagnostics   httpkit.DiagnosticsConfig `json:"diagnostics,omitzero" doc:"Optional fail-closed runtime diagnostics listener configuration (loopback-only pprof)"`
	PublicHTTP    httpkit.ServerConfig      `json:"public_http" doc:"Public customer HTTP/SSE listener configuration (:18080)"`
	Edge          httpkit.EdgeConfig        `json:"edge,omitzero" doc:"CSRF, CORS, reverse-proxy CIDR, and edge request metadata configuration"`
	AdminHTTP     AdminServerConfig         `json:"admin_http" doc:"Optional isolated staff admin HTTP listener configuration (:18081)"`
	InternalRPC   rpckit.ServerConfig       `json:"internal_rpc" doc:"Optional internal ConnectRPC H2C server configuration (:19090)"`
	DB            db.PoolConfig             `json:"db" doc:"Primary OLTP PostgreSQL tenant connection pool (role_app_tenant)"`
	AdminDB       db.PoolConfig             `json:"admin_db,omitzero" doc:"Optional read-only PostgreSQL pool (role_admin_ro) for staff admin reads"`
	AdminRWDB     db.PoolConfig             `json:"admin_rw_db,omitzero" doc:"Optional read-write PostgreSQL pool (role_admin_rw) for staff admin mutations"`
	Redis         redis.Config              `json:"redis" doc:"Optional Redis/Valkey connection pool and namespace configuration (omit addrs for single-node in-memory fallback)"`
	Storage       storage.Config            `json:"storage,omitzero" doc:"Optional S3/R2/MinIO object storage configuration"`
	I18N          i18n.Config               `json:"i18n" doc:"Platform BCP 47 locale negotiation and default fallback configuration"`
	IAM           iam.Config                `json:"iam" doc:"IAM domain configuration"`
	Notifications notifications.Config      `json:"notifications" doc:"Personal in-app inbox and 4NF notification preference configuration"`
}

// WorkerProcessConfig is the least-privilege configuration for dedicated worker processes (zero HTTP or migrator credentials).
type WorkerProcessConfig struct {
	Env           string                    `json:"env" doc:"Lowercase deployment environment name (^[a-z][a-z0-9_-]{1,31}$); dev modes: dev, development, local, test"`
	CellID        string                    `json:"cell_id,omitzero" doc:"Optional share-nothing deployment cell identifier (empty for standalone OSS)"`
	Security      SecurityConfig            `json:"security,omitzero" doc:"Master secret HKDF derivation and transport TLS policy configuration"`
	Telemetry     telemetry.Config          `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	Diagnostics   httpkit.DiagnosticsConfig `json:"diagnostics,omitzero" doc:"Optional fail-closed runtime diagnostics listener configuration (loopback-only pprof)"`
	ProbeHTTP     httpkit.ServerConfig      `json:"probe_http" doc:"Kubernetes /healthz and /readyz HTTP probe listener (:18090)"`
	DB            db.PoolConfig             `json:"db" doc:"Primary OLTP PostgreSQL worker connection pool (role_worker)"`
	Redis         redis.Config              `json:"redis" doc:"Optional Redis/Valkey connection pool and namespace configuration (omit addrs for single-node in-memory fallback)"`
	Storage       storage.Config            `json:"storage,omitzero" doc:"Optional S3/R2/MinIO object storage configuration"`
	Worker        jobs.WorkerConfig         `json:"worker" doc:"River worker polling and queue concurrency settings"`
	I18N          i18n.Config               `json:"i18n" doc:"Platform BCP 47 locale negotiation and default fallback configuration"`
	IAM           iam.Config                `json:"iam" doc:"IAM domain configuration"`
	Notifications notifications.Config      `json:"notifications" doc:"Personal in-app inbox and 4NF notification preference configuration"`
}

// AllInOneConfig composes API, migrator, and least-privilege River worker configurations for single-binary deployments.
type AllInOneConfig struct {
	Env           string                    `json:"env" doc:"Lowercase deployment environment name (^[a-z][a-z0-9_-]{1,31}$); dev modes: dev, development, local, test"`
	CellID        string                    `json:"cell_id,omitzero" doc:"Optional share-nothing deployment cell identifier (empty for standalone OSS)"`
	Security      SecurityConfig            `json:"security,omitzero" doc:"Master secret HKDF derivation and transport TLS policy configuration"`
	Telemetry     telemetry.Config          `json:"telemetry" doc:"Structured logging and OpenTelemetry tracing configuration"`
	Diagnostics   httpkit.DiagnosticsConfig `json:"diagnostics,omitzero" doc:"Optional fail-closed runtime diagnostics listener configuration (loopback-only pprof)"`
	PublicHTTP    httpkit.ServerConfig      `json:"public_http" doc:"Public customer HTTP/SSE listener configuration (:18080)"`
	Edge          httpkit.EdgeConfig        `json:"edge,omitzero" doc:"CSRF, CORS, reverse-proxy CIDR, and edge request metadata configuration"`
	AdminHTTP     AdminServerConfig         `json:"admin_http" doc:"Optional isolated staff admin HTTP listener configuration (:18081)"`
	InternalRPC   rpckit.ServerConfig       `json:"internal_rpc" doc:"Optional internal ConnectRPC H2C server configuration (:19090)"`
	DB            db.PoolConfig             `json:"db" doc:"Primary OLTP PostgreSQL tenant connection pool (role_app_tenant)"`
	AdminDB       db.PoolConfig             `json:"admin_db,omitzero" doc:"Optional read-only PostgreSQL pool (role_admin_ro) for staff admin reads"`
	AdminRWDB     db.PoolConfig             `json:"admin_rw_db,omitzero" doc:"Optional read-write PostgreSQL pool (role_admin_rw) for staff admin mutations"`
	WorkerDB      db.PoolConfig             `json:"worker_db,omitzero" doc:"Optional PostgreSQL pool (role_worker) for River workers and system reads"`
	Migrator      db.MigrateConfig          `json:"migrator" doc:"Primary OLTP PostgreSQL Goose and River schema migration configuration (falls back to db.dsn when omitted)"`
	Redis         redis.Config              `json:"redis" doc:"Optional Redis/Valkey connection pool and namespace configuration (omit addrs for single-node in-memory fallback)"`
	Storage       storage.Config            `json:"storage,omitzero" doc:"Optional S3/R2/MinIO object storage configuration"`
	Worker        jobs.WorkerConfig         `json:"worker" doc:"River worker polling and queue concurrency settings"`
	I18N          i18n.Config               `json:"i18n" doc:"Platform BCP 47 locale negotiation and default fallback configuration"`
	IAM           iam.Config                `json:"iam" doc:"IAM domain configuration"`
	Notifications notifications.Config      `json:"notifications" doc:"Personal in-app inbox and 4NF notification preference configuration"`
}

// DefaultAdminServerConfig returns fail-closed defaults for the optional staff admin listener (disabled by default).
func DefaultAdminServerConfig(addr string) AdminServerConfig {
	return AdminServerConfig{
		Enabled:      false,
		ServerConfig: httpkit.DefaultServerConfig(addr),
	}
}

// DefaultAPIConfig returns fail-closed defaults for API processes and offline contract verification.
func DefaultAPIConfig() APIConfig {
	adminPool := db.DefaultPoolConfig()
	adminPool.MaxConns = 8
	adminPool.MinConns = 1

	redisCfg := redis.DefaultConfig()
	redisCfg.Addrs = nil
	redisCfg.KeyPrefix = "memoh:"

	return APIConfig{
		Env:           "",
		CellID:        "",
		Security:      DefaultSecurityConfig(),
		Telemetry:     telemetry.DefaultConfig("memoh-api"),
		Diagnostics:   httpkit.DefaultDiagnosticsConfig(),
		PublicHTTP:    httpkit.DefaultServerConfig(":18080"),
		Edge:          httpkit.DefaultEdgeConfig(),
		AdminHTTP:     DefaultAdminServerConfig(":18081"),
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
	redisCfg.Addrs = nil
	redisCfg.KeyPrefix = "memoh:"

	return WorkerProcessConfig{
		Env:           "",
		CellID:        "",
		Security:      DefaultSecurityConfig(),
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
		Security:      api.Security,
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

// Validate enforces listener bounds when the isolated staff admin HTTP plane is enabled.
func (c AdminServerConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	return c.ServerConfig.Validate()
}

// IsDevEnv reports whether c.Env is an explicit local development or test environment.
func (c APIConfig) IsDevEnv() bool {
	return IsDevEnv(c.Env)
}

// ResolveSecurityDefaults returns a copy of c with omitted domain sub-keys derived via HKDF-SHA256 from Security.SecretKey.
// Explicitly configured sub-keys always take precedence.
func (c APIConfig) ResolveSecurityDefaults() (APIConfig, error) {
	resolved, _, err := c.resolveSecurityDefaultsWithDerived()
	return resolved, err
}

// Validate enforces all APIConfig startup invariants with default OSS options (EmailOTPEnabled=false).
func (c APIConfig) Validate() error {
	return c.ValidateWithOptions(ValidateOptions{})
}

// ValidateWithOptions enforces all APIConfig startup invariants using host-supplied ValidateOptions.
func (c APIConfig) ValidateWithOptions(opts ValidateOptions) error {
	isDev := c.IsDevEnv()
	allowPrivate := c.Security.IsPrivateNetwork()
	strictTLS := !isDev && !allowPrivate
	i18nCfg := ResolveI18NConfig(c.I18N)
	resolved, resolveErr := c.ResolveSecurityDefaults()

	errs := make([]error, 0, 20)
	errs = append(errs,
		validateEnvAndCell(c.Env, c.CellID),
		c.Security.ValidateEnv(c.Env, isDev),
		resolveErr,
		c.Telemetry.Validate(),
		c.Diagnostics.ValidateEnv(isDev),
		c.PublicHTTP.Validate(),
		c.Edge.ValidateEnvWithTransport(isDev, allowPrivate),
		c.AdminHTTP.Validate(),
		c.InternalRPC.Validate(),
		validateEnabledListenerAddrs(c),
		c.DB.Validate(),
		c.Redis.ValidateOptionalEnv(isDev, strictTLS),
		c.Storage.ValidateEnvWithTransport(isDev, allowPrivate),
		i18nCfg.Validate(),
		resolved.IAM.ValidateWithOptions(iam.ValidateOptions{
			IsDev:            isDev,
			AllowPrivateHTTP: allowPrivate,
			AdminEnabled:     c.AdminHTTP.Enabled,
			EmailOTPEnabled:  opts.EmailOTPEnabled,
		}),
		c.Notifications.Validate(),
	)
	errs = append(errs, validateOptionalPlanes(c, isDev, strictTLS)...)
	errs = append(errs, validateAPINonDevRules(c, &resolved.IAM, isDev, strictTLS)...)
	return errors.Join(errs...)
}

func (c APIConfig) resolveSecurityDefaultsWithDerived() (APIConfig, []string, error) {
	iamCfg, derivedKeys, err := deriveIAMSecretsFromSecurity(c.Security, c.IAM)
	if err != nil {
		return c, nil, err
	}
	c.IAM = iamCfg
	return c, derivedKeys, nil
}

// ResolveSecurityDefaults returns a copy of c with omitted domain sub-keys derived via HKDF-SHA256 from Security.SecretKey.
func (c WorkerProcessConfig) ResolveSecurityDefaults() (WorkerProcessConfig, error) {
	iamCfg, _, err := deriveIAMSecretsFromSecurity(c.Security, c.IAM)
	if err != nil {
		return c, err
	}
	c.IAM = iamCfg
	return c, nil
}

// Validate enforces all WorkerProcessConfig startup invariants with default OSS options.
func (c WorkerProcessConfig) Validate() error {
	return c.ValidateWithOptions(ValidateOptions{})
}

// ValidateWithOptions enforces all WorkerProcessConfig startup invariants using host-supplied ValidateOptions.
func (c WorkerProcessConfig) ValidateWithOptions(opts ValidateOptions) error {
	isDev := IsDevEnv(c.Env)
	allowPrivate := c.Security.IsPrivateNetwork()
	strictTLS := !isDev && !allowPrivate
	i18nCfg := ResolveI18NConfig(c.I18N)
	resolved, resolveErr := c.ResolveSecurityDefaults()

	errs := []error{
		validateEnvAndCell(c.Env, c.CellID),
		c.Security.ValidateEnv(c.Env, isDev),
		resolveErr,
		c.Telemetry.Validate(),
		c.Diagnostics.ValidateEnv(isDev),
		c.ProbeHTTP.Validate(),
		c.DB.Validate(),
		c.Redis.ValidateOptionalEnv(isDev, strictTLS),
		c.Storage.ValidateEnvWithTransport(isDev, allowPrivate),
		c.Worker.Validate(),
		i18nCfg.Validate(),
		resolved.IAM.ValidateWithOptions(iam.ValidateOptions{
			IsDev:            isDev,
			AllowPrivateHTTP: allowPrivate,
			AdminEnabled:     false,
			EmailOTPEnabled:  opts.EmailOTPEnabled,
		}),
		c.Notifications.Validate(),
	}
	if !isDev {
		if strictTLS {
			errs = append(errs, validateNonDevIAMURLs(c.Env, false, &resolved.IAM)...)
		}
		errs = append(errs, validateNonDevPostgresDSN(c.Env, strictTLS, "db.dsn", c.DB.DSN)...)
	}
	return errors.Join(errs...)
}

// ToAPIConfig projects the API subset of AllInOneConfig for router and server assembly.
func (c AllInOneConfig) ToAPIConfig() APIConfig {
	return APIConfig{
		Env:           c.Env,
		CellID:        c.CellID,
		Security:      c.Security,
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
		Security:      c.Security,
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

// EffectiveMigratorConfig returns Migrator with its DSN falling back to DB.DSN when migrator.dsn is omitted.
func (c AllInOneConfig) EffectiveMigratorConfig() db.MigrateConfig {
	mig := c.Migrator
	if mig.DSN.IsEmpty() && !c.DB.DSN.IsEmpty() {
		mig.DSN = c.DB.DSN
	}
	return mig
}

// ResolveSecurityDefaults returns a copy of c with omitted domain sub-keys derived via HKDF-SHA256 from Security.SecretKey.
func (c AllInOneConfig) ResolveSecurityDefaults() (AllInOneConfig, error) {
	iamCfg, _, err := deriveIAMSecretsFromSecurity(c.Security, c.IAM)
	if err != nil {
		return c, err
	}
	c.IAM = iamCfg
	return c, nil
}

// IsDevEnv reports whether c.Env is an explicit local development or test environment.
func (c AllInOneConfig) IsDevEnv() bool {
	return IsDevEnv(c.Env)
}

// Validate enforces API, migration, worker pool, and River worker invariants with default OSS options.
func (c AllInOneConfig) Validate() error {
	return c.ValidateWithOptions(ValidateOptions{})
}

// ValidateWithOptions enforces API, migration, worker pool, and River worker invariants using host-supplied ValidateOptions.
func (c AllInOneConfig) ValidateWithOptions(opts ValidateOptions) error {
	isDev := c.IsDevEnv()
	strictTLS := !isDev && !c.Security.IsPrivateNetwork()
	effMigrator := c.EffectiveMigratorConfig()
	errs := []error{
		c.ToAPIConfig().ValidateWithOptions(opts),
		effMigrator.Validate(),
		c.Worker.Validate(),
	}
	errs = append(errs, validateOptionalPool(c.Env, isDev, strictTLS, "worker_db", c.WorkerDB)...)
	if !isDev && !c.Migrator.DSN.IsEmpty() {
		errs = append(errs, validateNonDevPostgresDSN(c.Env, strictTLS, "migrator.dsn", c.Migrator.DSN)...)
	}
	return errors.Join(errs...)
}

func (e defaultInternalRPCSecretError) Error() string {
	return fmt.Sprintf("internal_rpc.shared_secret must not use a dev or placeholder secret in %q environment", e.env)
}

func validateOptionalPlanes(c APIConfig, isDev, strictTLS bool) []error {
	var errs []error
	if !c.AdminHTTP.Enabled && c.IAM.AdmissionMode == iampub.AdmissionWaitlist {
		errs = append(errs, errWaitlistRequiresAdminHTTP)
	}
	if c.AdminHTTP.Enabled {
		errs = append(errs, validateAdminFrontendOrigin(c.IAM.AdminFrontendBaseURL))
		errs = append(errs, validateOptionalPool(c.Env, isDev, strictTLS, "admin_db", c.AdminDB)...)
		errs = append(errs, validateOptionalPool(c.Env, isDev, strictTLS, "admin_rw_db", c.AdminRWDB)...)
	}
	if c.InternalRPC.Enabled {
		errs = append(errs, validateInternalRPCSecret(c.Env, isDev, c.InternalRPC.SharedSecret))
	}
	return errs
}

func validateAPINonDevRules(c APIConfig, resolvedIAM *iam.Config, isDev, strictTLS bool) []error {
	if isDev {
		return nil
	}
	var errs []error
	if c.PublicHTTP.GRPCReflectionEnabled {
		errs = append(errs, errPublicReflectionNonDev)
	}
	if strictTLS {
		errs = append(errs, validateNonDevIAMURLs(c.Env, c.AdminHTTP.Enabled, resolvedIAM)...)
	}
	errs = append(errs, validateNonDevPostgresDSN(c.Env, strictTLS, "db.dsn", c.DB.DSN)...)
	return errs
}

func validateEnabledListenerAddrs(c APIConfig) error {
	named := map[string]string{
		"public_http.addr": c.PublicHTTP.Addr,
	}
	if c.AdminHTTP.Enabled {
		named["admin_http.addr"] = c.AdminHTTP.Addr
	}
	if c.InternalRPC.Enabled {
		named["internal_rpc.http.addr"] = c.InternalRPC.HTTP.Addr
	}
	return validateDistinctAddrs(named)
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
	if _, err := httpkit.ParseOrigin(raw); err != nil {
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
	if raw == DevInternalRPCSharedSecret || config.IsWeakDevSecret(raw) {
		return defaultInternalRPCSecretError{env: env}
	}
	return nil
}

func validateOptionalPool(env string, isDev, strictTLS bool, label string, cfg db.PoolConfig) []error {
	if cfg.DSN.IsEmpty() {
		return nil
	}
	var errs []error
	if err := cfg.Validate(); err != nil {
		errs = append(errs, err)
	}
	if !isDev {
		errs = append(errs, validateNonDevPostgresDSN(env, strictTLS, label+".dsn", cfg.DSN)...)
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

func validateNonDevIAMURLs(env string, adminEnabled bool, iamCfg *iam.Config) []error {
	if iamCfg == nil {
		return nil
	}
	var errs []error
	if httpclient.IsLoopbackHost(iamCfg.WebAuthn.RPID) {
		errs = append(errs, fmt.Errorf("iam.webauthn.rp_id must not be localhost/loopback in %q environment", env))
	}
	for _, origin := range iamCfg.WebAuthn.RPOrigins {
		if err := validateNonDevURL(env, "iam.webauthn.rp_origins", origin); err != nil {
			errs = append(errs, err)
		}
	}
	urls := map[string]string{
		"iam.public_base_url":   iamCfg.PublicBaseURL,
		"iam.frontend_base_url": iamCfg.FrontendBaseURL,
	}
	if adminEnabled {
		urls["iam.admin_base_url"] = iamCfg.AdminBaseURL
		urls["iam.admin_frontend_base_url"] = iamCfg.AdminFrontendBaseURL
	}
	for label, rawURL := range urls {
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
	if httpclient.IsLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%s must not use localhost/loopback in %q environment", label, env)
	}
	if strings.EqualFold(u.Scheme, httpkit.SchemeHTTP) {
		return fmt.Errorf("%s must use https:// in %q environment", label, env)
	}
	return nil
}

func validateNonDevPostgresDSN(env string, strictTLS bool, label string, dsn config.Secret) []error {
	raw := strings.TrimSpace(dsn.ExposeSecret())
	if raw == "" {
		return nil
	}
	sslMode, pw := inspectPostgresDSN(raw)
	var errs []error
	if strictTLS && isWeakSSLMode(sslMode) {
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
	if strings.TrimSpace(pw) == "" {
		return false
	}
	return config.IsWeakDevSecret(pw)
}

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}
