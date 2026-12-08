package iam

import (
	"context"
	"errors"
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

var (
	_ app.PublicMounter      = (*Module)(nil)
	_ app.AdminMounter       = (*Module)(nil)
	_ app.InternalMounter    = (*Module)(nil)
	_ app.WorkerRegistrar    = (*Module)(nil)
	_ app.FlagRegistrar      = (*Module)(nil)
	_ app.FeatureProvider    = (*Module)(nil)
	_ app.BackgroundRunner   = (*Module)(nil)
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

type serviceWiringDeps struct {
	cfg          Config
	deps         Dependencies
	infra        resolvedInfra
	repos        ports.Repositories
	metrics      *metrics.Recorder
	policy       *shared.Policy
	custSettings shared.CustomerSettings
	fedSettings  shared.FederationSettings
	rates        *shared.RateGuard
	mailer       *shared.OutboundMailer
	security     *shared.SecurityRecorder
	sessions     *shared.SessionHelper
	admission    *shared.AdmissionResolver
	providers    *iamspi.IdentityProviderRegistry
	clock        shared.Clock
}

type wiredServices struct {
	team       *team.Service
	factor     *factor.Service
	credential *credential.Service
	identity   *identity.Service
	federation *federation.Service
	admin      *admin.Service
}

// NegativeCache is a minimal short-lived negative-lookup cache for shedding invalid-credential DB traffic.
type NegativeCache = public.NegativeCache

// Dependencies supplies explicit runtime collaborators for constructing the IAM module.
type Dependencies struct {
	// Pool is the tenant-scoped runtime PostgreSQL connection pool (role_app_tenant).
	Pool *db.Pool
	// AdminReader is the isolated read-only PostgreSQL handle (role_admin_ro) for staff read endpoints.
	AdminReader db.GlobalReader
	// AdminWriter is the isolated read-write PostgreSQL transactor (role_admin_rw) for staff auth and admin mutations.
	// When nil, staff auth and admin mutations fail closed instead of falling back to Pool.
	AdminWriter db.Transactor
	// SystemReader executes cross-tenant read-only queries under role_system_ro for background consumers.
	// Must be backed by a worker pool holding role_system_ro; nil leaves role_system_ro reads disabled.
	SystemReader db.SystemReadRunner
	// Events publishes team-scoped transactional CloudEvents inside db.Tx.
	Events events.Publisher
	// GlobalEvents publishes global transactional CloudEvents inside db.GlobalTx.
	// When nil, automatically resolved by type-asserting Events.(events.GlobalPublisher).
	GlobalEvents events.GlobalPublisher
	// Jobs enqueues transactional River background jobs via kernel/jobs.
	Jobs jobs.Enqueuer
	// Flags evaluates runtime feature flags (such as emergency kill switches).
	Flags flags.Evaluator
	// StaffAuditor enforces fail-closed staff audit scopes on Tier-1 staff mutations.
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
	// DisableStateMetrics skips observable DB state gauge callback registration while preserving synchronous counters and histograms.
	DisableStateMetrics bool
	// TracerProvider optionally overrides the OpenTelemetry TracerProvider used for IAM spans.
	TracerProvider trace.TracerProvider
	// Logger optionally supplies a structured logger for IAM diagnostics and security warnings.
	Logger *slog.Logger
	// Now optionally overrides the UTC clock (defaults to time.Now().UTC()).
	Now func() time.Time
	// Extension injects SPI team admission middlewares, extra identity providers, permission contributors,
	// outbound transactional mailer, and staff auditor.
	Extension iamspi.Extension
}

// Module wires IAM persistence, orthogonal domain services, metrics, workers, and ConnectRPC transport.
type Module struct {
	tenancyMode          public.TenancyMode
	admissionMode        public.AdmissionMode
	emailOTPEnabled      bool
	localPasswordEnabled bool
	webAuthnEnabled      bool
	clock                shared.Clock
	policy               *shared.Policy
	providers            *iamspi.IdentityProviderRegistry
	staffAuth            StaffAuthConfig
	baseStaffRoles       map[public.StaffRole]struct{}
	staffAuthMu          sync.Mutex
	customRolesApplied   bool
	teamSvc              *team.Service
	credSvc              *credential.Service
	identitySvc          *identity.Service
	federationSvc        *federation.Service
	adminSvc             *admin.Service
	admission            *shared.AdmissionResolver
	metricsRec           *metrics.Recorder
	handlers             *transport.Handlers
	jobOpts              iamjobs.Options
}

// New constructs IAM with explicit dependencies and an orthogonal, acyclic service graph (Rules A–G).
func New(cfg Config, deps Dependencies) *Module {
	cfg = cfg.withOperationalDefaults().withFederationDefaults()
	infra := resolveInfra(deps)
	repos := store.New().Repositories()
	clock := shared.NewClock(deps.Now)
	rec := initMetricsRecorder(deps, repos.StateMetrics)
	policy := shared.NewPolicy(deps.Extension.PermissionContributors, strings.TrimSpace(cfg.CredentialEnvironment))
	custSettings, rateSettings := buildSettings(cfg)
	rates := shared.NewRateGuard(infra.limiter, rec, rateSettings)
	mailer := shared.NewOutboundMailer(deps.Extension.Mailer, deps.Jobs, deps.Logger)
	security := shared.NewSecurityRecorder(repos.SecurityEvents, deps.Events, infra.globalEvents, deps.LocaleMatcher, rec, clock)
	sessions := shared.NewSessionHelper(infra.globalTx, repos, security, mailer, rates, clock, custSettings)
	admission := buildAdmissionResolver(cfg, deps, infra, repos.Settings, clock)
	providers, fedSettings, transportOpts := buildFederationWiring(
		cfg, deps.Extension.IdentityProviders, deps.MeterProvider, deps.TracerProvider, deps.Logger, deps.Now,
	)
	transportOpts.EmailChangeEnabled = mailer.Configured()

	svcs := wireServices(serviceWiringDeps{
		cfg: cfg, deps: deps, infra: infra, repos: repos, metrics: rec, policy: policy,
		custSettings: custSettings, fedSettings: fedSettings, rates: rates, mailer: mailer,
		security: security, sessions: sessions, admission: admission, providers: providers, clock: clock,
	})
	handlers := transport.New(transport.Services{
		AuthIdentity: svcs.identity, AuthFactor: svcs.factor, AuthFederation: svcs.federation,
		AccountIdentity: svcs.identity, AccountFactor: svcs.factor, AccountFederation: svcs.federation,
		Team: svcs.team, Credential: svcs.credential,
		AdminAccount: svcs.admin, AdminAuth: svcs.admin, AdminStaff: svcs.admin, StaffAuth: svcs.federation, AdminTeam: svcs.admin,
		Authz: svcs.credential, Providers: providers,
	}, transportOpts)

	return &Module{
		tenancyMode:          cfg.Tenancy.Mode,
		admissionMode:        cfg.AdmissionMode,
		emailOTPEnabled:      mailer.Configured(),
		localPasswordEnabled: cfg.LocalPassword.Enabled,
		webAuthnEnabled:      cfg.WebAuthn.Enabled(),
		clock:                clock,
		policy:               policy,
		providers:            providers,
		staffAuth:            cloneStaffAuthConfig(cfg.StaffAuth),
		baseStaffRoles:       snapshotStaffRoleNames(policy.StaffRoles),
		teamSvc:              svcs.team,
		credSvc:              svcs.credential,
		identitySvc:          svcs.identity,
		federationSvc:        svcs.federation,
		adminSvc:             svcs.admin,
		admission:            admission,
		metricsRec:           rec,
		handlers:             handlers,
		jobOpts: iamjobs.Options{
			Enqueuer:        deps.Jobs,
			CleanupInterval: cfg.CleanupInterval,
			CleanupTimeout:  cfg.CleanupTimeout,
			Now:             deps.Now,
		},
	}
}

func buildAdmissionResolver(
	cfg Config,
	deps Dependencies,
	infra resolvedInfra,
	repo ports.SettingsRepository,
	clock shared.Clock,
) *shared.AdmissionResolver {
	reader := infra.globalRead
	if reader == nil {
		reader = deps.AdminReader
	}
	return shared.NewAdmissionResolver(shared.AdmissionResolverDeps{
		Configured: cfg.AdmissionMode,
		Repo:       repo,
		Reader:     reader,
		CrossRead:  shared.NewCrossTenantReader(infra.sysReader, deps.AdminReader),
		Redis:      deps.Redis,
		Clock:      clock,
		Logger:     deps.Logger,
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
	if reader != nil && !deps.DisableStateMetrics {
		if crossRead := shared.NewCrossTenantReader(deps.SystemReader, deps.AdminReader); crossRead != nil {
			sampler = func(ctx context.Context) (ports.StateMetricsSnapshot, error) {
				var snap ports.StateMetricsSnapshot
				err := crossRead.WithinCrossTenantRead(ctx, func(readCtx context.Context, r db.GlobalReader) error {
					var sampleErr error
					snap, sampleErr = reader.SampleStateMetrics(readCtx, r)
					return sampleErr
				})
				return snap, err
			}
		}
	}
	return metrics.New(deps.MeterProvider, deps.Logger, deps.Pool, sampler)
}

func wireServices(w serviceWiringDeps) wiredServices {
	wa := initWebAuthn(w.cfg.WebAuthn, w.cfg.FactorChallengeTTLMinutes)
	pendingLinks := store.NewPendingOAuthLinkStore(w.deps.Redis, w.clock.Now)

	teamSvc := team.New(team.Deps{
		Tx: w.infra.teamTx, SystemReader: w.infra.sysReader, AdminReader: w.deps.AdminReader,
		Teams: w.repos.Teams, TeamMembers: w.repos.TeamMembers, TeamPurge: w.repos.TeamPurge, Invitations: w.repos.Invitations,
		Events: w.deps.Events, Jobs: w.deps.Jobs, Flags: w.deps.Flags, Mailer: w.mailer,
		Middlewares: w.deps.Extension.TeamMiddlewares, Sessions: w.sessions, Security: w.security,
		Rates: w.rates, Policy: w.policy, Metrics: w.metrics, Locale: w.deps.LocaleMatcher, Logger: w.deps.Logger, Clock: w.clock, Settings: w.custSettings,
	})
	factorSvc := factor.New(factor.Deps{
		Passkeys: w.repos.Passkeys, MFA: w.repos.MFA, Passwords: w.repos.Passwords, SessionRepo: w.repos.Sessions,
		OTP: w.repos.OTP, WebAuthnChallenges: w.repos.WebAuthnChallenges, MFAChallenges: w.repos.MFAChallenges, OAuth: w.repos.OAuth,
		WebAuthn: wa, PendingOAuthLinks: pendingLinks, Sessions: w.sessions, Security: w.security,
		Mailer: w.mailer, Rates: w.rates, Metrics: w.metrics, Locale: w.deps.LocaleMatcher, Logger: w.deps.Logger, Clock: w.clock, Settings: w.custSettings,
	})
	credSvc := credential.New(credential.Deps{
		Tx: w.infra.teamTx, GlobalTx: w.infra.globalTx, GlobalRead: w.infra.globalRead, GlobalExec: w.infra.globalExec,
		Teams: w.repos.Teams, TeamMembers: w.repos.TeamMembers,
		SessionRepo: w.repos.Sessions, TeamAPIKeys: w.repos.TeamAPIKeys, PATs: w.repos.PATs, NegCache: w.infra.negCache,
		Sessions: w.sessions, Security: w.security, Policy: w.policy, Metrics: w.metrics, Logger: w.deps.Logger, Clock: w.clock, Settings: w.custSettings,
	})
	identitySvc := identity.New(identity.Deps{
		Tx: w.infra.teamTx, GlobalRead: w.infra.globalRead, GlobalExec: w.infra.globalExec,
		SystemReader: w.infra.sysReader, AdminReader: w.deps.AdminReader,
		Users: w.repos.Users, Passwords: w.repos.Passwords, InstanceState: w.repos.InstanceState,
		Teams: w.repos.Teams, TeamMembers: w.repos.TeamMembers, Waitlist: w.repos.Waitlist,
		SessionRepo: w.repos.Sessions, OTP: w.repos.OTP, EmailChanges: w.repos.EmailChanges, Maintenance: w.repos.Maintenance,
		Events: w.deps.Events, GlobalEvents: w.infra.globalEvents, Admission: w.admission, Middlewares: w.deps.Extension.TeamMiddlewares,
		TeamSvc: teamSvc, FactorSvc: factorSvc, Sessions: w.sessions, Security: w.security,
		Mailer: w.mailer, Rates: w.rates, Policy: w.policy, Metrics: w.metrics, Locale: w.deps.LocaleMatcher, Logger: w.deps.Logger, Clock: w.clock, Settings: w.custSettings,
	})
	fedSvc := federation.New(federation.Deps{
		AdminWriter: w.infra.adminWriter, Teams: w.repos.Teams, TeamMembers: w.repos.TeamMembers, Waitlist: w.repos.Waitlist,
		OAuth: w.repos.OAuth, Staff: w.repos.Staff, DeviceAuth: w.repos.DeviceAuth,
		Providers: w.providers, FactorSvc: factorSvc, CredSvc: credSvc, IdentitySvc: identitySvc,
		Sessions: w.sessions, Security: w.security, Mailer: w.mailer, Rates: w.rates, Policy: w.policy, Metrics: w.metrics,
		Locale: w.deps.LocaleMatcher, Logger: w.deps.Logger, Clock: w.clock, CustomerSettings: w.custSettings, Settings: w.fedSettings,
	})
	adminSvc := admin.New(admin.Deps{
		AdminReader: w.deps.AdminReader, AdminWriter: w.infra.adminWriter, SystemReader: w.infra.sysReader, GlobalTx: w.infra.globalTx,
		Users: w.repos.Users, SecurityEvents: w.repos.SecurityEvents, Teams: w.repos.Teams, TeamMembers: w.repos.TeamMembers,
		Waitlist: w.repos.Waitlist, SessionRepo: w.repos.Sessions, Staff: w.repos.Staff,
		SettingsRepo: w.repos.Settings, Admission: w.admission,
		GlobalEvents: w.infra.globalEvents, Auditor: w.infra.auditor, Security: w.security,
		Policy: w.policy, Metrics: w.metrics, Locale: w.deps.LocaleMatcher, Clock: w.clock, Settings: w.custSettings,
	})
	return wiredServices{
		team: teamSvc, factor: factorSvc, credential: credSvc,
		identity: identitySvc, federation: fedSvc, admin: adminSvc,
	}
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
		TenancyMode:             cfg.Tenancy.Mode,
		SingleTenantTeamName:    cfg.Tenancy.SingleTenant.DefaultTeamName,
		SingleTenantTeamSlug:    cfg.Tenancy.SingleTenant.DefaultTeamSlug,
		AdmissionMode:           cfg.AdmissionMode,
		LocalPasswordEnabled:    cfg.LocalPassword.Enabled,
		PasswordMinLength:       cfg.LocalPassword.MinLength,
		PasswordMaxLength:       cfg.LocalPassword.MaxLength,
		OTPPepper:               cfg.OTPPepper,
		OTPTTL:                  time.Duration(cfg.OTPTTLMinutes) * time.Minute,
		OTPMaxAttempts:          cfg.OTPMaxAttempts,
		SessionTTL:              time.Duration(cfg.SessionTTLHours) * time.Hour,
		TeamDeletionGrace:       time.Duration(cfg.TeamDeleteGraceDays) * shared.HoursPerDay * time.Hour,
		PATDefaultTTL:           time.Duration(cfg.DefaultPATExpiryDays) * shared.HoursPerDay * time.Hour,
		PATMaxTTL:               time.Duration(cfg.MaxPATExpiryDays) * shared.HoursPerDay * time.Hour,
		PATRotationGrace:        time.Duration(cfg.patRotationGraceMinutes()) * time.Minute,
		PATRotationGraceSet:     cfg.PATRotationGraceMinutes != nil,
		PATMaxRotationGrace:     time.Duration(cfg.PATMaxRotationGraceHours) * time.Hour,
		TOTPIssuer:              cfg.TOTPIssuer,
		TOTPEncryptionKey:       cfg.TOTPEncryptionKey,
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
// advertised by this IAM module (optional email_otp when an outbound mailer is wired,
// optional password, optional passkey, and oauth_<provider> for every registered customer-plane IdentityProvider).
func (m *Module) CustomerAuthMethods() []string {
	if m == nil {
		return nil
	}
	methods := make([]string, 0, 3+len(m.RegisteredOAuthProviders()))
	if m.emailOTPEnabled {
		methods = append(methods, metrics.AuthnMethodEmailOTP)
	}
	if m.localPasswordEnabled {
		methods = append(methods, metrics.AuthnMethodPassword)
	}
	if m.webAuthnEnabled {
		methods = append(methods, metrics.AuthnMethodPasskey)
	}
	for _, name := range m.RegisteredOAuthProviders() {
		methods = append(methods, metrics.AuthnMethodOAuthPrefix+name)
	}
	return methods
}

// ValidatePrimaryAuth enforces the fail-fast invariant that at least one primary
// registration/login method (email_otp, local_password, or a customer OAuth/OIDC provider)
// is active. Passkey-only deployments cannot register user #1 and therefore fail fast.
func (m *Module) ValidatePrimaryAuth() error {
	if m == nil {
		return errors.New("iam: module is nil")
	}
	if m.emailOTPEnabled || m.localPasswordEnabled || len(m.RegisteredOAuthProviders()) > 0 {
		return nil
	}
	return errors.New("iam: at least one primary customer authentication method must be enabled (configure an outbound mailer for email_otp, enable iam.local_password, or configure a customer OAuth/OIDC provider)")
}

// NeedsInitialSetup reports whether a single_tenant deployment has not yet bootstrapped its initial owner and default workspace.
func (m *Module) NeedsInitialSetup(ctx context.Context) (bool, error) {
	if m == nil || m.identitySvc == nil {
		return false, nil
	}
	return m.identitySvc.NeedsInitialSetup(ctx)
}

// DefaultTeamID returns the unique default workspace UUID in single_tenant mode once initialized.
func (m *Module) DefaultTeamID(ctx context.Context) (uuid.UUID, bool, error) {
	if m == nil || m.identitySvc == nil {
		return uuid.Nil(), false, nil
	}
	return m.identitySvc.DefaultTeamID(ctx)
}

// ResetPasswordByEmail replaces a customer's local password and revokes all active browser sessions.
// Intended for operator CLI recovery workflows such as `memoh-oss reset-password`.
func (m *Module) ResetPasswordByEmail(ctx context.Context, email, newPassword string) error {
	if m == nil || m.identitySvc == nil {
		return shared.NotConfigured("identity service")
	}
	return m.identitySvc.ResetPasswordByEmail(ctx, email, newPassword)
}

// SiteFeatures implements app.FeatureProvider and reports the active customer-discoverable IAM capability identifiers.
func (m *Module) SiteFeatures() []string {
	if m == nil {
		return nil
	}
	features := make([]string, 0, 6)
	if m.emailOTPEnabled {
		features = append(features, "iam.email_change", "iam.invite_email")
	} else {
		features = append(features, "iam.invite_link")
	}
	if m.tenancyMode == public.TenancyModeMulti {
		features = append(features, "iam.multi_team")
	}
	if m.webAuthnEnabled {
		features = append(features, "iam.passkey")
	}
	features = append(features, "iam.totp")
	if m.admissionMode == public.AdmissionWaitlist {
		features = append(features, "iam.waitlist")
	}
	slices.Sort(features)
	return features
}

// TenancyMode returns the effective IAM tenancy topology (single_tenant or multi_tenant).
func (m *Module) TenancyMode() public.TenancyMode {
	if m == nil {
		return ""
	}
	return m.tenancyMode
}

// AdmissionMode returns the configured IAM signup admission mode (OPEN, WAITLIST, or INVITE_ONLY).
func (m *Module) AdmissionMode() public.AdmissionMode {
	if m == nil {
		return ""
	}
	return m.admissionMode
}

// ResolveAdmissionMode returns the effective runtime IAM signup admission mode,
// honoring any persisted public.iam_settings override above the configured default.
func (m *Module) ResolveAdmissionMode(ctx context.Context) public.AdmissionMode {
	if m == nil {
		return public.AdmissionOpen
	}
	if m.admission != nil {
		return m.admission.EffectiveMode(ctx)
	}
	if m.admissionMode.Valid() {
		return m.admissionMode
	}
	return public.AdmissionOpen
}

// RefreshAdmissionSettings forces an immediate reload of public.iam_settings into the local cache.
func (m *Module) RefreshAdmissionSettings(ctx context.Context) error {
	if m == nil || m.admission == nil {
		return nil
	}
	return m.admission.Refresh(ctx)
}

// GetAdmissionSettings reads the authoritative admission settings and override provenance.
func (m *Module) GetAdmissionSettings(ctx context.Context) (public.AdmissionSettings, error) {
	return m.adminSvc.GetAdmissionSettings(ctx)
}

// UpdateAdmissionSettings persists or clears the runtime admission mode override with staff audit trail.
func (m *Module) UpdateAdmissionSettings(ctx context.Context, in public.UpdateAdmissionSettingsInput) (public.AdmissionSettings, error) {
	return m.adminSvc.UpdateAdmissionSettings(ctx, in)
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

// IsTeamMember reports whether userID is an active member of an ACTIVE teamID.
func (m *Module) IsTeamMember(ctx context.Context, teamID public.TeamID, userID public.UserID) (bool, error) {
	return m.teamSvc.IsTeamMember(ctx, teamID, userID)
}

// ListOwnedActiveTeams returns all non-deleted teams owned by ownerUserID using actor-scoped RLS.
func (m *Module) ListOwnedActiveTeams(ctx context.Context, ownerUserID public.UserID) ([]public.Team, error) {
	return m.teamSvc.ListOwnedActiveTeams(ctx, ownerUserID)
}

// GetWaitlistEntryByIDGlobal retrieves a waitlist entry by ID for zero-PII event consumers.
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

// RegisterFlags registers IAM feature flag definitions.
func (m *Module) RegisterFlags(reg *flags.Registry) error {
	if reg == nil {
		return nil
	}
	return reg.Register(public.FlagDefinitions()...)
}

// RunBackground keeps the local IAM admission settings cache synchronized via Redis Pub/Sub and periodic polling.
func (m *Module) RunBackground(ctx context.Context) error {
	if m == nil || m.admission == nil {
		return nil
	}
	return m.admission.RunBackground(ctx)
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
