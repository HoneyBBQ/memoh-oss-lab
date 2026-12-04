package iam

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	iamjobs "github.com/felinics/memoh/v2/domains/iam/internal/jobs"
	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/admin"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/credential"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/factor"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/federation"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/identity"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/team"
	"github.com/felinics/memoh/v2/domains/iam/internal/store"
	"github.com/felinics/memoh/v2/domains/iam/internal/transport"
	"github.com/felinics/memoh/v2/domains/iam/internal/webauthn"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	notif "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const hoursPerDay = 24

var (
	scopedGUCsOnce sync.Once

	_ app.PublicMounter      = (*Module)(nil)
	_ app.AdminMounter       = (*Module)(nil)
	_ app.InternalMounter    = (*Module)(nil)
	_ app.WorkerRegistrar    = (*Module)(nil)
	_ app.EventRegistrar     = (*Module)(nil)
	_ app.FlagRegistrar      = (*Module)(nil)
	_ app.MetricRunner       = (*Module)(nil)
	_ app.Closer             = (*Module)(nil)
	_ public.TeamReader      = (*Module)(nil)
	_ public.DirectoryReader = (*Module)(nil)
	_ public.WaitlistReader  = (*Module)(nil)
)

type resolvedInfra struct {
	teamTx       db.TeamTransactor
	globalTx     db.GlobalTransactor
	globalRead   db.GlobalReader
	globalExec   db.GlobalExec
	adminWriter  db.Transactor
	sysReader    db.SystemReadRunner
	limiter      redis.RateLimiter
	negCache     NegativeCache
	globalEvents events.GlobalPublisher
	auditor      authctx.AdminAuditor
}

// NegativeCache is a minimal short-lived negative-lookup cache for shedding invalid-credential DB traffic.
type NegativeCache interface {
	IsMissing(ctx context.Context, key string) bool
	MarkMissing(ctx context.Context, key string, ttl time.Duration)
}

// Dependencies supplies explicit runtime collaborators for constructing the IAM module.
type Dependencies struct {
	// Pool is the tenant-scoped runtime PostgreSQL connection pool (role_app_tenant).
	Pool *db.Pool
	// AdminReader is the isolated read-only PostgreSQL handle (role_admin_ro) for staff read endpoints.
	AdminReader db.GlobalReader
	// AdminWriter is the isolated read-write PostgreSQL transactor (role_admin_rw) for staff auth and admin mutations.
	// When nil, defaults to Pool.
	AdminWriter db.Transactor
	// SystemReader executes cross-tenant read-only queries under role_system_ro for background consumers.
	// When nil, defaults to Pool.
	SystemReader db.SystemReadRunner
	// Events publishes team-scoped transactional CloudEvents inside db.Tx.
	Events events.Publisher
	// GlobalEvents publishes global transactional CloudEvents inside db.GlobalTx.
	// When nil, automatically resolved by type-asserting Events.(events.GlobalPublisher).
	GlobalEvents events.GlobalPublisher
	// Jobs enqueues transactional River background jobs via kernel/jobs.
	Jobs jobs.Enqueuer
	// Flags evaluates runtime feature flags and admission-mode overrides.
	Flags flags.Evaluator
	// StaffAuditor enforces fail-closed staff audit scopes on all admin RPCs.
	StaffAuditor authctx.AdminAuditor
	// Redis supplies shared Redis connectivity for rate limiting, negative caching, and deferred OAuth MFA links.
	Redis *redis.Client
	// Limiter optionally overrides the Redis-backed rate limiter for public and auth-action buckets.
	Limiter redis.RateLimiter
	// NegativeCache optionally overrides the Redis negative cache for invalid credential lookups.
	NegativeCache NegativeCache
	// LocaleMatcher resolves BCP-47 locales for transactional mail and user onboarding.
	LocaleMatcher *i18n.Matcher
	// MeterProvider optionally overrides the OpenTelemetry MeterProvider used for IAM metrics.
	MeterProvider metric.MeterProvider
	// TracerProvider optionally overrides the OpenTelemetry TracerProvider used for IAM spans.
	TracerProvider trace.TracerProvider
	// Logger optionally supplies a structured logger for IAM diagnostics and security warnings.
	Logger *slog.Logger
	// Now optionally overrides the UTC clock (defaults to time.Now().UTC()).
	Now func() time.Time
	// Extension injects SPI team admission middlewares, extra identity providers, permission contributors, and staff auditor.
	Extension iamspi.Extension
	// Critical dispatches critical transactional auth emails (OTP, step-up, email change).
	Critical notif.CriticalDispatcher
	// Default dispatches standard transactional emails (team invitations).
	Default notif.DefaultDispatcher
}

// Module wires IAM persistence, orthogonal domain services, metrics, workers, and ConnectRPC transport.
type Module struct {
	admissionMode      public.AdmissionMode
	webAuthnEnabled    bool
	clock              shared.Clock
	policy             *shared.Policy
	providers          *iamspi.IdentityProviderRegistry
	staffAuth          StaffAuthConfig
	baseStaffRoles     map[public.StaffRole]struct{}
	staffAuthMu        sync.Mutex
	customRolesApplied bool
	teamSvc            *team.Service
	credSvc            *credential.Service
	identitySvc        *identity.Service
	federationSvc      *federation.Service
	adminSvc           *admin.Service
	metricsRec         *metrics.Recorder
	handlers           *transport.Handlers
	jobOpts            iamjobs.Options
}

// New constructs IAM with explicit dependencies and an orthogonal, acyclic service graph (Rules A–G).
func New(cfg Config, deps Dependencies) *Module {
	registerScopedGUCs()
	cfg = cfg.withOperationalDefaults().withFederationDefaults()
	infra := resolveInfra(deps)
	repos := store.New().Repositories()
	clock := shared.NewClock(deps.Now)
	rec := initMetricsRecorder(deps, repos.StateMetrics)
	policy := shared.NewPolicy(deps.Extension.PermissionContributors, strings.TrimSpace(cfg.CredentialEnvironment))
	custSettings, rateSettings := buildSettings(cfg)
	rates := shared.NewRateGuard(infra.limiter, rec, rateSettings)
	mailer := shared.NewCriticalMailer(deps.Critical, deps.Jobs)
	security := shared.NewSecurityRecorder(repos.Users, deps.Events, infra.globalEvents, deps.LocaleMatcher, rec, clock)
	sessions := shared.NewSessionHelper(infra.globalTx, repos, security, mailer, rates, clock, custSettings)
	providers, fedSettings, transportOpts := buildFederationWiring(
		cfg, deps.Extension.IdentityProviders, deps.MeterProvider, deps.TracerProvider, deps.Logger, deps.Now,
	)

	teamSvc, factorSvc, credSvc, identitySvc, fedSvc, adminSvc := wireServices(
		cfg, deps, infra, repos, rec, policy, custSettings, fedSettings, rates, mailer, security, sessions, providers, clock,
	)
	handlers := transport.New(transport.Services{
		AuthIdentity: identitySvc, AuthFactor: factorSvc, AuthFederation: fedSvc,
		AccountIdentity: identitySvc, AccountFactor: factorSvc, AccountFederation: fedSvc,
		Team: teamSvc, Credential: credSvc,
		AdminAccount: adminSvc, AdminAuth: adminSvc, AdminStaff: adminSvc, StaffAuth: fedSvc, AdminTeam: adminSvc,
		Authz: credSvc, Providers: providers,
	}, transportOpts)

	return &Module{
		admissionMode:   cfg.AdmissionMode,
		webAuthnEnabled: cfg.WebAuthn.enabled(),
		clock:           clock,
		policy:          policy,
		providers:       providers,
		staffAuth:       cloneStaffAuthConfig(cfg.StaffAuth),
		baseStaffRoles:  snapshotStaffRoleNames(policy.StaffRoles),
		teamSvc:         teamSvc,
		credSvc:         credSvc,
		identitySvc:     identitySvc,
		federationSvc:   fedSvc,
		adminSvc:        adminSvc,
		metricsRec:      rec,
		handlers:        handlers,
		jobOpts: iamjobs.Options{
			Enqueuer:        deps.Jobs,
			CleanupInterval: cfg.CleanupInterval,
			CleanupTimeout:  cfg.CleanupTimeout,
			Now:             deps.Now,
		},
	}
}

func registerScopedGUCs() {
	scopedGUCsOnce.Do(func() {
		db.MustRegisterScopedGUC("app.iam_erasure_email")
		db.MustRegisterScopedGUC("app.api_key_sha256")
		db.MustRegisterScopedGUC("app.invite_token_sha256")
	})
}

func resolveInfra(deps Dependencies) resolvedInfra {
	out := resolvedInfra{
		adminWriter:  deps.AdminWriter,
		sysReader:    deps.SystemReader,
		limiter:      deps.Limiter,
		negCache:     deps.NegativeCache,
		globalEvents: deps.GlobalEvents,
		auditor:      deps.StaffAuditor,
	}
	if deps.Pool != nil {
		out.teamTx = deps.Pool
		out.globalTx = deps.Pool
		out.globalRead = deps.Pool
		out.globalExec = deps.Pool
		if out.adminWriter == nil {
			out.adminWriter = deps.Pool
		}
		if out.sysReader == nil && deps.AdminReader == nil {
			out.sysReader = deps.Pool
		}
	}
	if out.limiter == nil && deps.Redis != nil && deps.Redis.Raw() != nil {
		out.limiter = redis.NewRateLimiter(deps.Redis)
	}
	if out.negCache == nil {
		out.negCache = store.NewRedisNegativeCache(deps.Redis)
	}
	if out.globalEvents == nil && deps.Events != nil {
		out.globalEvents, _ = deps.Events.(events.GlobalPublisher)
	}
	if out.auditor == nil {
		out.auditor = deps.Extension.StaffAuditor
	}
	return out
}

func initMetricsRecorder(deps Dependencies, reader ports.StateMetricsReader) *metrics.Recorder {
	var sampler metrics.Sampler
	if reader != nil {
		switch {
		case deps.SystemReader != nil:
			sampler = func(ctx context.Context) (ports.StateMetricsSnapshot, error) {
				var snap ports.StateMetricsSnapshot
				err := deps.SystemReader.WithinSystemRead(ctx, func(readCtx context.Context, r db.GlobalReader) error {
					var sampleErr error
					snap, sampleErr = reader.SampleStateMetrics(readCtx, r)
					return sampleErr
				})
				return snap, err
			}
		case deps.AdminReader != nil:
			sampler = func(ctx context.Context) (ports.StateMetricsSnapshot, error) {
				return reader.SampleStateMetrics(ctx, deps.AdminReader)
			}
		}
	}
	return metrics.New(deps.MeterProvider, deps.Logger, deps.Pool, sampler)
}

func wireServices(
	cfg Config,
	deps Dependencies,
	infra resolvedInfra,
	repos ports.Repositories,
	rec *metrics.Recorder,
	policy *shared.Policy,
	custSettings shared.CustomerSettings,
	fedSettings shared.FederationSettings,
	rates *shared.RateGuard,
	mailer *shared.CriticalMailer,
	security *shared.SecurityRecorder,
	sessions *shared.SessionHelper,
	providers *iamspi.IdentityProviderRegistry,
	clock shared.Clock,
) (*team.Service, *factor.Service, *credential.Service, *identity.Service, *federation.Service, *admin.Service) {
	wa := initWebAuthn(cfg.WebAuthn, cfg.FactorChallengeTTLMinutes)
	pendingLinks := store.NewPendingOAuthLinkStore(deps.Redis, clock.Now)

	teamSvc := team.New(team.Deps{
		Tx: infra.teamTx, SystemReader: infra.sysReader, AdminReader: deps.AdminReader,
		Users: repos.Users, Teams: repos.Teams, Invitations: repos.Invitations,
		Events: deps.Events, Jobs: deps.Jobs, Flags: deps.Flags, DefaultMail: deps.Default,
		Middlewares: deps.Extension.TeamMiddlewares, Sessions: sessions, Security: security,
		Rates: rates, Policy: policy, Metrics: rec, Locale: deps.LocaleMatcher, Clock: clock, Settings: custSettings,
	})
	factorSvc := factor.New(factor.Deps{
		Users: repos.Users, Credentials: repos.Credentials, Ceremonies: repos.Ceremonies,
		WebAuthn: wa, PendingOAuthLinks: pendingLinks, Sessions: sessions, Security: security,
		Mailer: mailer, Rates: rates, Metrics: rec, Locale: deps.LocaleMatcher, Clock: clock, Settings: custSettings,
	})
	credSvc := credential.New(credential.Deps{
		Tx: infra.teamTx, GlobalTx: infra.globalTx, GlobalRead: infra.globalRead, GlobalExec: infra.globalExec,
		Teams: repos.Teams, Credentials: repos.Credentials, NegCache: infra.negCache,
		Sessions: sessions, Security: security, Policy: policy, Metrics: rec, Clock: clock, Settings: custSettings,
	})
	identitySvc := identity.New(identity.Deps{
		Tx: infra.teamTx, GlobalRead: infra.globalRead, GlobalExec: infra.globalExec,
		SystemReader: infra.sysReader, AdminReader: deps.AdminReader,
		Users: repos.Users, Teams: repos.Teams, Waitlist: repos.Waitlist, Credentials: repos.Credentials, Ceremonies: repos.Ceremonies,
		Events: deps.Events, GlobalEvents: infra.globalEvents, Flags: deps.Flags, Middlewares: deps.Extension.TeamMiddlewares,
		TeamSvc: teamSvc, FactorSvc: factorSvc, Sessions: sessions, Security: security,
		Mailer: mailer, Rates: rates, Policy: policy, Metrics: rec, Locale: deps.LocaleMatcher, Clock: clock, Settings: custSettings,
	})
	fedSvc := federation.New(federation.Deps{
		AdminWriter: infra.adminWriter, Teams: repos.Teams, Waitlist: repos.Waitlist, Ceremonies: repos.Ceremonies,
		Providers: providers, FactorSvc: factorSvc, CredSvc: credSvc, IdentitySvc: identitySvc,
		Sessions: sessions, Security: security, Rates: rates, Policy: policy, Metrics: rec,
		Locale: deps.LocaleMatcher, Logger: deps.Logger, Clock: clock, CustomerSettings: custSettings, Settings: fedSettings,
	})
	adminSvc := admin.New(admin.Deps{
		AdminReader: deps.AdminReader, AdminWriter: infra.adminWriter, SystemReader: infra.sysReader,
		Users: repos.Users, Teams: repos.Teams, Waitlist: repos.Waitlist, Credentials: repos.Credentials, Ceremonies: repos.Ceremonies,
		GlobalEvents: infra.globalEvents, Auditor: infra.auditor, Security: security,
		Policy: policy, Metrics: rec, Locale: deps.LocaleMatcher, Clock: clock, Settings: custSettings,
	})
	return teamSvc, factorSvc, credSvc, identitySvc, fedSvc, adminSvc
}

func initWebAuthn(cfg WebAuthnConfig, challengeTTLMinutes int) ports.WebAuthnProvider {
	// Surface non-empty invalid relying-party configuration immediately at startup; empty config leaves passkeys disabled.
	if !cfg.enabled() {
		return nil
	}
	wa, err := webauthn.New(webauthn.Config{
		RPID:             cfg.RPID,
		RPDisplayName:    cfg.RPDisplayName,
		RPOrigins:        cfg.RPOrigins,
		ChallengeTimeout: time.Duration(challengeTTLMinutes) * time.Minute,
		AllowLegacyES256: cfg.allowLegacyES256(),
	})
	if err != nil {
		panic(fmt.Sprintf("iam: invalid webauthn config: %v", err))
	}
	return wa
}

func buildSettings(cfg Config) (shared.CustomerSettings, shared.RateLimitSettings) {
	totpKeyring, legacyTOTPKeys := buildTOTPKeyring(cfg)
	cust := shared.CustomerSettings{
		PublicBaseURL:           cfg.PublicBaseURL,
		AdmissionMode:           cfg.AdmissionMode,
		OTPPepper:               cfg.OTPPepper,
		OTPTTL:                  time.Duration(cfg.OTPTTLMinutes) * time.Minute,
		OTPMaxAttempts:          cfg.OTPMaxAttempts,
		SessionTTL:              time.Duration(cfg.SessionTTLHours) * time.Hour,
		TeamDeletionGrace:       time.Duration(cfg.TeamDeleteGraceDays) * hoursPerDay * time.Hour,
		PATDefaultTTL:           time.Duration(cfg.DefaultPATExpiryDays) * hoursPerDay * time.Hour,
		PATMaxTTL:               time.Duration(cfg.MaxPATExpiryDays) * hoursPerDay * time.Hour,
		PATRotationGrace:        time.Duration(cfg.patRotationGraceMinutes()) * time.Minute,
		PATRotationGraceSet:     cfg.PATRotationGraceMinutes != nil,
		PATMaxRotationGrace:     time.Duration(cfg.PATMaxRotationGraceHours) * time.Hour,
		TOTPIssuer:              cfg.TOTPIssuer,
		TOTPKeyring:             totpKeyring,
		LegacyTOTPKeys:          legacyTOTPKeys,
		StepUpWindow:            time.Duration(cfg.StepUpWindowMinutes) * time.Minute,
		DefaultPersonalTeamName: cfg.DefaultPersonalTeamName,
		DefaultPasskeyNickname:  cfg.DefaultPasskeyNickname,
		WaitlistCooldown:        time.Duration(cfg.WaitlistCooldownHours) * time.Hour,
		InvitationTTL:           time.Duration(cfg.InvitationTTLHours) * time.Hour,
		EmailChangeTTL:          time.Duration(cfg.EmailChangeTTLMinutes) * time.Minute,
		FactorChallengeTTL:      time.Duration(cfg.FactorChallengeTTLMinutes) * time.Minute,
		FirstFactorWindow:       time.Duration(cfg.FirstFactorWindowMinutes) * time.Minute,
		FactorAlertTTL:          time.Duration(cfg.FactorAlertTTLHours) * time.Hour,
		LoginPath:               cfg.Routes.LoginPath,
		TeamInvitePathPrefix:    cfg.Routes.TeamInvitePathPrefix,
		EmailChangeCancelPath:   cfg.Routes.EmailChangeCancelPath,
		MaxTeamsPerUser:         cfg.MaxTeamsPerUser,
	}
	rates := shared.RateLimitSettings{
		PublicPerIP:    cfg.PublicRateLimitPerIP,
		PublicPerEmail: cfg.PublicRateLimitPerEmail,
		AuthAction:     cfg.AuthActionRateLimit,
		Invite:         cfg.InviteRateLimit,
	}
	return cust, rates
}

func buildTOTPKeyring(cfg Config) (*kcrypto.Keyring, []config.Secret) {
	secret := cfg.TOTPEncryptionKey.ExposeSecret()
	if strings.TrimSpace(secret) == "" {
		return nil, nil
	}
	if len(strings.TrimSpace(secret)) < minTOTPEncryptionKeyLen {
		panic("iam: totp_encryption_key must be at least 32 characters")
	}
	kid := strings.TrimSpace(cfg.TOTPKeyID)
	if kid == "" {
		kid = defaultTOTPKeyID
	}
	legacy := make([]config.Secret, 0, 1+len(cfg.PreviousTOTPKeys))
	legacy = append(legacy, cfg.TOTPEncryptionKey)
	var prev map[string]string
	if len(cfg.PreviousTOTPKeys) > 0 {
		prev = make(map[string]string, len(cfg.PreviousTOTPKeys))
		for _, prevKID := range slices.Sorted(maps.Keys(cfg.PreviousTOTPKeys)) {
			prevSecret := cfg.PreviousTOTPKeys[prevKID]
			prev[strings.TrimSpace(prevKID)] = prevSecret.ExposeSecret()
			legacy = append(legacy, prevSecret)
		}
	}
	kr, err := kcrypto.NewKeyringFromSecret(kid, secret, prev)
	if err != nil {
		panic(fmt.Sprintf("iam: build TOTP keyring: %v", err))
	}
	return kr, legacy
}

// CredentialResolver returns the public listener's inbound credential authenticator.
func (m *Module) CredentialResolver() public.CredentialResolver {
	return m.credSvc
}

// StaffSessionResolver returns the isolated admin listener's session authenticator.
func (m *Module) StaffSessionResolver() public.StaffSessionResolver {
	return m.federationSvc
}

// RegisteredOAuthProviders returns the sorted lowercase names of all customer-plane
// external identity providers registered in IAM's IdentityProviderRegistry.
func (m *Module) RegisteredOAuthProviders() []string {
	if m == nil || m.providers == nil {
		return nil
	}
	return m.providers.Names(iamspi.IdentityPlaneCustomer)
}

// CustomerAuthMethods returns the deterministic list of customer sign-in methods
// advertised by this IAM module (email_otp, optional passkey, and oauth_<provider>
// for every registered customer-plane IdentityProvider).
func (m *Module) CustomerAuthMethods() []string {
	methods := []string{metrics.AuthnMethodEmailOTP}
	if m == nil {
		return methods
	}
	if m.webAuthnEnabled {
		methods = append(methods, metrics.AuthnMethodPasskey)
	}
	for _, name := range m.RegisteredOAuthProviders() {
		methods = append(methods, metrics.AuthnMethodOAuthPrefix+name)
	}
	return methods
}

// GetTeamSummary retrieves both the Team record and its primary OWNER inside a single team-scoped FORCE RLS read transaction.
func (m *Module) GetTeamSummary(ctx context.Context, teamID public.TeamID) (public.TeamSummary, error) {
	return m.teamSvc.GetTeamSummary(ctx, teamID)
}

// TeamActiveChecker returns a read-only same-transaction SPI guard for peer domains to verify
// team active status after acquiring the shared team lifecycle advisory lock.
func (m *Module) TeamActiveChecker() iamspi.TeamActiveChecker {
	return m.teamSvc
}

// GetTeamByIDGlobal retrieves any Team by ID.
func (m *Module) GetTeamByIDGlobal(ctx context.Context, teamID public.TeamID) (public.Team, error) {
	return m.teamSvc.GetTeamByIDGlobal(ctx, teamID)
}

// ListTeamsByIDsGlobal batch-fetches teams by ID without N+1 queries.
func (m *Module) ListTeamsByIDsGlobal(ctx context.Context, teamIDs []public.TeamID) (map[public.TeamID]public.Team, error) {
	return m.teamSvc.ListTeamsByIDsGlobal(ctx, teamIDs)
}

// GetTeamPrimaryOwner returns the primary OWNER UserID for teamID.
func (m *Module) GetTeamPrimaryOwner(ctx context.Context, teamID public.TeamID) (public.UserID, error) {
	return m.teamSvc.GetTeamPrimaryOwner(ctx, teamID)
}

// ListOwnedActiveTeams returns all non-deleted teams owned by ownerUserID using actor-scoped RLS.
func (m *Module) ListOwnedActiveTeams(ctx context.Context, ownerUserID public.UserID) ([]public.Team, error) {
	return m.teamSvc.ListOwnedActiveTeams(ctx, ownerUserID)
}

// GetWaitlistEntryByIDGlobal retrieves a waitlist entry by ID for zero-PII event consumers (P1-09).
func (m *Module) GetWaitlistEntryByIDGlobal(ctx context.Context, entryID uuid.UUID) (public.WaitlistEntry, error) {
	return m.identitySvc.GetWaitlistEntryByIDGlobal(ctx, entryID)
}

// GetUserByIDGlobal fetches a customer profile by UserID using the system/admin read handle.
func (m *Module) GetUserByIDGlobal(ctx context.Context, userID public.UserID) (public.User, error) {
	return m.adminSvc.GetUserByIDGlobal(ctx, userID)
}

// ListUsersByIDsGlobal batch-fetches customer profiles by UserID using the system/admin read handle.
func (m *Module) ListUsersByIDsGlobal(ctx context.Context, userIDs []public.UserID) (map[public.UserID]public.User, error) {
	return m.adminSvc.ListUsersByIDsGlobal(ctx, userIDs)
}

// GetStaffUserByIDGlobal fetches a workforce staff profile by ID using the system/admin read handle.
func (m *Module) GetStaffUserByIDGlobal(ctx context.Context, staffID uuid.UUID) (public.StaffUser, error) {
	return m.adminSvc.GetStaffUserByIDGlobal(ctx, staffID)
}

// ListStaffUsersByIDsGlobal batch-fetches workforce staff profiles by ID using the system/admin read handle.
func (m *Module) ListStaffUsersByIDsGlobal(ctx context.Context, staffIDs []uuid.UUID) (map[uuid.UUID]public.StaffUser, error) {
	return m.adminSvc.ListStaffUsersByIDsGlobal(ctx, staffIDs)
}

// SearchTeamsAdmin searches non-deleted teams by slug or display name on the system/admin read handle.
func (m *Module) SearchTeamsAdmin(ctx context.Context, query string, limit int32) ([]public.Team, error) {
	return m.adminSvc.SearchTeamsAdmin(ctx, query, limit)
}

// RegisterPublic mounts customer-plane memoh.iam.v1 AuthService, AccountService, TeamService, and CredentialService procedures.
func (m *Module) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handlers.RegisterPublic(reg, router)
}

// RegisterAdmin mounts workforce OIDC routes and the 4 staff-plane memoh.iam.admin.v1 services (AccountService, AuthService, StaffService, TeamService).
func (m *Module) RegisterAdmin(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handlers.RegisterAdmin(reg, router)
}

// RegisterInternal mounts H2C memoh.iam.authz.v1.AuthzService procedures onto reg and router.
func (m *Module) RegisterInternal(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handlers.RegisterInternal(reg, router)
}

// RegisterWorkers registers IAM's deferred team purge task and Type 2 periodic maintenance cleanup.
func (m *Module) RegisterWorkers(reg *jobs.Registry) {
	iamjobs.Register(reg, m.teamSvc, m.identitySvc, m.jobOpts)
}

// RegisterEventSubscribers registers domain event consumers onto reg.
func (m *Module) RegisterEventSubscribers(*events.SubscriberRegistry) {}

// RegisterFlags registers IAM feature flag definitions and applies the configured AdmissionMode default (P0-07).
func (m *Module) RegisterFlags(reg *flags.Registry) error {
	if reg == nil {
		return nil
	}
	if err := reg.Register(public.FlagDefinitions()...); err != nil {
		return err
	}
	if m.admissionMode.Valid() {
		mode := string(m.admissionMode)
		if err := reg.SetDefault(public.FlagRegistrationMode, true, &mode); err != nil {
			return err
		}
	}
	return nil
}

// RunMetrics starts leader-elected periodic background sampling for IAM waitlist and team state gauges until ctx is canceled.
func (m *Module) RunMetrics(ctx context.Context) error {
	if m == nil || m.metricsRec == nil {
		return nil
	}
	return m.metricsRec.RunStatePoller(ctx)
}

// SampleMetricsOnce performs a single synchronous snapshot sample for IAM waitlist and team state gauges.
func (m *Module) SampleMetricsOnce(ctx context.Context) error {
	if m == nil || m.metricsRec == nil {
		return nil
	}
	return m.metricsRec.SampleOnce(ctx)
}

// Close idempotently unregisters background OpenTelemetry callbacks owned by the IAM module.
func (m *Module) Close() error {
	if m == nil || m.metricsRec == nil {
		return nil
	}
	return m.metricsRec.Close()
}
