// Package identity implements customer OTP authentication, admission waitlist,
// profile management, browser sessions, email change, GDPR erasure, and operational cleanup.
package identity

import (
	"context"
	"time"

	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/factor"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/team"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

// Deps bundles the narrow dependencies required by the identity service.
type Deps struct {
	Tx           db.TeamTransactor
	GlobalRead   db.GlobalReader
	GlobalExec   db.GlobalExec
	SystemReader db.SystemReadRunner
	AdminReader  db.GlobalReader
	Users        ports.UserRepository
	Teams        ports.TeamRepository
	Waitlist     ports.WaitlistRepository
	Credentials  ports.CredentialRepository
	Ceremonies   ports.CeremonyRepository
	Events       events.Publisher
	GlobalEvents events.GlobalPublisher
	Flags        flags.Evaluator
	Middlewares  iamspi.TeamAdmissionMiddlewares
	TeamSvc      *team.Service
	FactorSvc    *factor.Service
	Sessions     *shared.SessionHelper
	Security     *shared.SecurityRecorder
	Mailer       *shared.CriticalMailer
	Rates        *shared.RateGuard
	Policy       *shared.Policy
	Metrics      *metrics.Recorder
	Locale       *i18n.Matcher
	Clock        shared.Clock
	Settings     shared.CustomerSettings
}

// Service orchestrates customer OTP, waitlist, profile, email change, sessions, erasure, and cleanup.
type Service struct {
	tx           db.TeamTransactor
	globalRead   db.GlobalReader
	globalExec   db.GlobalExec
	crossRead    db.CrossTenantReader
	users        ports.UserRepository
	teams        ports.TeamRepository
	waitlist     ports.WaitlistRepository
	credentials  ports.CredentialRepository
	ceremonies   ports.CeremonyRepository
	events       events.Publisher
	globalEvents events.GlobalPublisher
	flags        flags.Evaluator
	middlewares  iamspi.TeamAdmissionMiddlewares
	teamSvc      *team.Service
	factorSvc    *factor.Service
	sessions     *shared.SessionHelper
	security     *shared.SecurityRecorder
	mailer       *shared.CriticalMailer
	rates        *shared.RateGuard
	policy       *shared.Policy
	metrics      *metrics.Recorder
	locale       *i18n.Matcher
	clock        shared.Clock
	settings     shared.CustomerSettings
}

// New constructs an identity Service.
func New(d Deps) *Service {
	loc := d.Locale
	if loc == nil {
		loc = i18n.DefaultMatcher()
	}
	var crossRead db.CrossTenantReader
	switch {
	case d.SystemReader != nil:
		crossRead = db.SystemCrossTenantReader(d.SystemReader)
	case d.AdminReader != nil:
		crossRead = db.DirectCrossTenantReader(d.AdminReader)
	}
	return &Service{
		tx:           d.Tx,
		globalRead:   d.GlobalRead,
		globalExec:   d.GlobalExec,
		crossRead:    crossRead,
		users:        d.Users,
		teams:        d.Teams,
		waitlist:     d.Waitlist,
		credentials:  d.Credentials,
		ceremonies:   d.Ceremonies,
		events:       d.Events,
		globalEvents: d.GlobalEvents,
		flags:        d.Flags,
		middlewares:  d.Middlewares,
		teamSvc:      d.TeamSvc,
		factorSvc:    d.FactorSvc,
		sessions:     d.Sessions,
		security:     d.Security,
		mailer:       d.Mailer,
		rates:        d.Rates,
		policy:       d.Policy,
		metrics:      d.Metrics,
		locale:       loc,
		clock:        d.Clock,
		settings:     d.Settings,
	}
}

// PurgeExpiredOperationalStateBatch deletes one bounded batch of expired ephemeral IAM auth artifacts.
// Matches kernel/jobs.CleanupSpec.DeleteBatch for Type 2 periodic maintenance cleanup.
func (s *Service) PurgeExpiredOperationalStateBatch(ctx context.Context, now time.Time, limit int) (int64, error) {
	if s.ceremonies == nil {
		return 0, shared.NotConfigured("ceremony repository")
	}
	if limit <= 0 {
		return 0, nil
	}
	batchLimit := clampInt32(limit)
	if s.globalExec != nil {
		return s.ceremonies.PurgeExpiredOperationalStateBatch(ctx, s.globalExec, now.UTC(), batchLimit)
	}
	var deleted int64
	err := s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		var purgeErr error
		deleted, purgeErr = s.ceremonies.PurgeExpiredOperationalStateBatch(txCtx, tx, now.UTC(), batchLimit)
		return purgeErr
	})
	return deleted, err
}

func (s *Service) readGlobal(ctx context.Context, fn func(context.Context, db.GlobalReader) error) error {
	if s.globalRead != nil {
		return fn(ctx, s.globalRead)
	}
	return s.sessions.WithinGlobalRead(ctx, fn)
}

func clampInt32(n int) int32 {
	const maxBatch = 100000
	if n > maxBatch {
		return maxBatch
	}
	// #nosec G115 -- n is bounded to [0, maxBatch], well within int32.
	return int32(n)
}
