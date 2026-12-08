package meta

import (
	"context"

	"github.com/felinics/memoh/v2/domains/site/internal/domain"
	"github.com/felinics/memoh/v2/domains/site/internal/ports"
	sitepub "github.com/felinics/memoh/v2/domains/site/public"
)

var _ ports.MetaService = (*Service)(nil)

// Options supplies optional dynamic resolvers and metrics for constructing Service.
type Options struct {
	ExtraFeatures     []string
	ResolveFeatures   func(context.Context, sitepub.AdmissionMode, []string) []string
	WaitlistEnabled   func(context.Context) bool
	AdmissionMode     func(context.Context) sitepub.AdmissionMode
	NeedsInitialSetup func(context.Context) (bool, error)
	Metrics           ports.Metrics
}

// Service resolves public deployment capability metadata with optional dynamic capability resolvers.
type Service struct {
	base              sitepub.Meta
	resolveFeatures   func(context.Context, sitepub.AdmissionMode, []string) []string
	waitlistEnabled   func(context.Context) bool
	admissionMode     func(context.Context) sitepub.AdmissionMode
	needsInitialSetup func(context.Context) (bool, error)
	metrics           ports.Metrics
}

// NewService constructs a normalized site metadata Service.
func NewService(base sitepub.Meta, opts Options) *Service {
	normalized := domain.NormalizeMeta(base)
	normalized.Capabilities.Features = domain.MergeFeatures(normalized.Capabilities.Features, opts.ExtraFeatures)
	return &Service{
		base:              normalized,
		resolveFeatures:   opts.ResolveFeatures,
		waitlistEnabled:   opts.WaitlistEnabled,
		admissionMode:     opts.AdmissionMode,
		needsInitialSetup: opts.NeedsInitialSetup,
		metrics:           opts.Metrics,
	}
}

// GetSiteMeta returns a defensive snapshot of deployment capabilities, applying any dynamic resolvers.
func (s *Service) GetSiteMeta(ctx context.Context) (sitepub.Meta, error) {
	if s.metrics != nil {
		s.metrics.RecordGetMeta(ctx)
	}
	out := domain.CloneMeta(s.base)
	if s.admissionMode != nil {
		if mode := s.admissionMode(ctx); mode.Valid() {
			out.Capabilities.AdmissionMode = mode
		}
	}
	if s.waitlistEnabled != nil {
		out.Capabilities.WaitlistEnabled = s.waitlistEnabled(ctx)
	} else if s.admissionMode != nil {
		out.Capabilities.WaitlistEnabled = out.Capabilities.AdmissionMode == sitepub.AdmissionModeWaitlist
	}
	if s.resolveFeatures != nil {
		out.Capabilities.Features = domain.MergeFeatures(s.resolveFeatures(ctx, out.Capabilities.AdmissionMode, out.Capabilities.Features), nil)
	}
	if s.needsInitialSetup != nil {
		needsSetup, err := s.needsInitialSetup(ctx)
		if err != nil {
			return sitepub.Meta{}, err
		}
		out.Capabilities.NeedsInitialSetup = needsSetup
	}
	return out, nil
}
