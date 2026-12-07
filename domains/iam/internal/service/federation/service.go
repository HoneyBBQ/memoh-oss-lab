// Package federation implements external OAuth/OIDC federation, isolated staff workforce
// authentication, and RFC 8628 CLI device authorization grants.
package federation

import (
	"context"
	"log/slog"

	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/credential"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/factor"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/identity"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

// StaffOIDCProviderName is the neutral provider identifier used on the isolated staff plane.
const StaffOIDCProviderName = "oidc"

// Deps bundles the narrow dependencies required by the federation service.
type Deps struct {
	AdminWriter      db.Transactor
	Teams            ports.TeamCoreRepository
	TeamMembers      ports.TeamMemberRepository
	Waitlist         ports.WaitlistRepository
	OAuth            ports.OAuthRepository
	Staff            ports.StaffRepository
	DeviceAuth       ports.DeviceAuthRepository
	Providers        *iamspi.IdentityProviderRegistry
	FactorSvc        *factor.Service
	CredSvc          *credential.Service
	IdentitySvc      *identity.Service
	Sessions         *shared.SessionHelper
	Security         *shared.SecurityRecorder
	Mailer           *shared.CriticalMailer
	Rates            *shared.RateGuard
	Policy           *shared.Policy
	Metrics          *metrics.Recorder
	Locale           *i18n.Matcher
	Logger           *slog.Logger
	Clock            shared.Clock
	CustomerSettings shared.CustomerSettings
	Settings         shared.FederationSettings
}

// Service orchestrates customer OAuth/OIDC login and linking, staff OIDC/break-glass auth,
// and RFC 8628 CLI device authorization.
type Service struct {
	adminWriter      db.Transactor
	teams            ports.TeamCoreRepository
	teamMembers      ports.TeamMemberRepository
	waitlist         ports.WaitlistRepository
	oauth            ports.OAuthRepository
	staff            ports.StaffRepository
	deviceAuth       ports.DeviceAuthRepository
	providers        *iamspi.IdentityProviderRegistry
	factorSvc        *factor.Service
	credSvc          *credential.Service
	identitySvc      *identity.Service
	sessions         *shared.SessionHelper
	security         *shared.SecurityRecorder
	mailer           *shared.CriticalMailer
	rates            *shared.RateGuard
	policy           *shared.Policy
	metrics          *metrics.Recorder
	locale           *i18n.Matcher
	logger           *slog.Logger
	clock            shared.Clock
	customerSettings shared.CustomerSettings
	settings         shared.FederationSettings
}

// New constructs a federation Service.
func New(d Deps) *Service {
	loc := d.Locale
	if loc == nil {
		loc = i18n.DefaultMatcher()
	}
	logger := d.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Service{
		adminWriter:      d.AdminWriter,
		teams:            d.Teams,
		teamMembers:      d.TeamMembers,
		waitlist:         d.Waitlist,
		oauth:            d.OAuth,
		staff:            d.Staff,
		deviceAuth:       d.DeviceAuth,
		providers:        d.Providers,
		factorSvc:        d.FactorSvc,
		credSvc:          d.CredSvc,
		identitySvc:      d.IdentitySvc,
		sessions:         d.Sessions,
		security:         d.Security,
		mailer:           d.Mailer,
		rates:            d.Rates,
		policy:           d.Policy,
		metrics:          d.Metrics,
		locale:           loc,
		logger:           logger,
		clock:            d.Clock,
		customerSettings: d.CustomerSettings,
		settings:         d.Settings,
	}
}

func (s *Service) withinAdminWrite(ctx context.Context, fn func(context.Context, db.GlobalTx) error) error {
	if s.adminWriter == nil || s.staff == nil {
		return shared.NotConfigured("staff database ports")
	}
	return s.adminWriter.WithinGlobalTx(ctx, nil, fn)
}

func (s *Service) readStaff(ctx context.Context, fn func(context.Context, db.GlobalReader) error) error {
	if s.adminWriter == nil || s.staff == nil {
		return shared.NotConfigured("staff database ports")
	}
	return fn(ctx, s.adminWriter)
}
