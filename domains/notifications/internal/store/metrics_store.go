package store

import (
	"context"

	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

// SampleStateMetrics queries aggregate suppression and active announcement counts for OpenTelemetry state gauges.
func (s *Store) SampleStateMetrics(ctx context.Context, r db.GlobalReader) (ports.StateMetricsSnapshot, error) {
	dbtx := raw.UnwrapGlobalReader(r)

	suppRows, err := s.q.CountSuppressionsByReason(ctx, dbtx)
	if err != nil {
		return ports.StateMetricsSnapshot{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to sample suppression metrics")
	}
	suppressions := map[public.SuppressionReason]int64{
		public.SuppressionHardBounce:    0,
		public.SuppressionSpamComplaint: 0,
		public.SuppressionUnsubscribe:   0,
	}
	for _, row := range suppRows {
		suppressions[public.SuppressionReason(row.Reason)] = row.Total
	}

	annRows, err := s.q.CountActiveAnnouncementsBySeverity(ctx, dbtx)
	if err != nil {
		return ports.StateMetricsSnapshot{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to sample announcement metrics")
	}
	announcements := map[public.Severity]int64{
		public.SeverityInfo:     0,
		public.SeverityWarning:  0,
		public.SeverityCritical: 0,
	}
	for _, row := range annRows {
		announcements[public.Severity(row.Severity)] = row.Total
	}

	return ports.StateMetricsSnapshot{
		SuppressionsByReason:    suppressions,
		AnnouncementsBySeverity: announcements,
	}, nil
}
