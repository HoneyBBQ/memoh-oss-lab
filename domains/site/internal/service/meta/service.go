package meta

import (
	"context"

	"github.com/felinics/memoh/v2/domains/site/internal/domain"
	"github.com/felinics/memoh/v2/domains/site/internal/ports"
	sitepub "github.com/felinics/memoh/v2/domains/site/public"
)

var _ ports.MetaService = (*Service)(nil)

// Service resolves public deployment capability metadata with optional dynamic waitlist override.
type Service struct {
	base            sitepub.Meta
	waitlistEnabled func(context.Context) bool
	metrics         ports.Metrics
}

// NewService constructs a normalized site metadata Service.
func NewService(base sitepub.Meta, extraFeatures []string, waitlistEnabled func(context.Context) bool, m ports.Metrics) *Service {
	normalized := domain.NormalizeMeta(base)
	normalized.Capabilities.Features = domain.MergeFeatures(normalized.Capabilities.Features, extraFeatures)
	return &Service{
		base:            normalized,
		waitlistEnabled: waitlistEnabled,
		metrics:         m,
	}
}

// GetSiteMeta returns a defensive snapshot of deployment capabilities, applying any dynamic waitlist resolver.
func (s *Service) GetSiteMeta(ctx context.Context) (sitepub.Meta, error) {
	if s.metrics != nil {
		s.metrics.RecordGetMeta(ctx)
	}
	out := domain.CloneMeta(s.base)
	if s.waitlistEnabled != nil {
		out.Capabilities.WaitlistEnabled = s.waitlistEnabled(ctx)
	}
	return out, nil
}
