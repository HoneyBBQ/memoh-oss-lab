package ports

import (
	"context"
	"time"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
)

// Canonical notification telemetry outcome and suppression mutation labels.
const (
	MetricCategoryCritical            = "critical"
	DeliveryOutcomeSuppressed         = "suppressed"
	DeliveryOutcomeDedupDropped       = "dedup_dropped"
	DeliveryOutcomeFailed             = "failed"
	DeliveryOutcomeSent               = "sent"
	DeliveryOutcomeExpired            = "expired"
	DeliveryOutcomePreferenceDisabled = "preference_disabled"
	DeliveryOutcomeCooldownDropped    = "cooldown_dropped"

	SuppressionActionCreated = "created"
	SuppressionActionDeleted = "deleted"
)

// StateMetricsSnapshot captures live suppression and active announcement counts for background OTel gauges.
type StateMetricsSnapshot struct {
	SuppressionsByReason    map[public.SuppressionReason]int64
	AnnouncementsBySeverity map[public.Severity]int64
}

// StateMetricsReader samples notification suppression and announcement counts on a global read handle.
type StateMetricsReader interface {
	SampleStateMetrics(ctx context.Context, r db.GlobalReader) (StateMetricsSnapshot, error)
}

// MetricsRecorder records notifications counters and histograms without exposing OTel SDK types to services.
type MetricsRecorder interface {
	RecordEmail(ctx context.Context, stream public.Stream, category, outcome string)
	RecordSuppression(ctx context.Context, action, reason string)
	RecordSuppressionProbe(ctx context.Context, allowed bool)
	RecordProviderSendDuration(ctx context.Context, providerName string, err error, dur time.Duration)
	RecordEmailE2EDuration(ctx context.Context, stream public.Stream, dur time.Duration)
}

// NopMetricsRecorder discards all metric observations when telemetry is unwired.
type NopMetricsRecorder struct{}

// RecordEmail is a no-op.
func (NopMetricsRecorder) RecordEmail(context.Context, public.Stream, string, string) {}

// RecordSuppression is a no-op.
func (NopMetricsRecorder) RecordSuppression(context.Context, string, string) {}

// RecordSuppressionProbe is a no-op.
func (NopMetricsRecorder) RecordSuppressionProbe(context.Context, bool) {}

// RecordProviderSendDuration is a no-op.
func (NopMetricsRecorder) RecordProviderSendDuration(context.Context, string, error, time.Duration) {}

// RecordEmailE2EDuration is a no-op.
func (NopMetricsRecorder) RecordEmailE2EDuration(context.Context, public.Stream, time.Duration) {}
