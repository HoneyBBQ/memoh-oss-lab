// Package metrics registers notifications OpenTelemetry instruments and runs leader-elected
// background state metric sampling for suppression and announcement gauges.
package metrics

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	notifMeterName               = "github.com/felinics/memoh/v2/domains/notifications"
	metricNotifEmails            = "notifications.emails"
	metricNotifSuppressions      = "notifications.suppressions"
	metricNotifSuppressionProbes = "notifications.suppression.probes"
	metricNotifProviderDuration  = "notifications.provider.send.duration"
	metricNotifEmailE2EDuration  = "notifications.email.e2e.duration"
	metricNotifSuppressActive    = "notifications.suppressions.active"
	metricNotifAnnounceActive    = "notifications.announcements.active"
	metricAttrStream             = "stream"
	metricAttrCategory           = "category"
	metricAttrOutcome            = "outcome"
	metricAttrAction             = "action"
	metricAttrReason             = "reason"
	metricAttrProvider           = "provider"
	metricAttrSeverity           = "severity"
	metricProbeAllowed           = "allowed"
	metricProbeThrottled         = "throttled"
	metricOutcomeOK              = "ok"
	metricOutcomeError           = "error"
	metricLabelUnspecified       = "unspecified"
	metricLabelUnknown           = "unknown"
	defaultStatePollInterval     = 15 * time.Second
	defaultStatePollQueryTimeout = 2 * time.Second
	stateMetricsAdvisoryLockName = "memoh.metrics.notifications"
)

var _ ports.MetricsRecorder = (*Recorder)(nil)

// Options configures OpenTelemetry instrumentation and optional leader-elected DB state polling.
type Options struct {
	MeterProvider      metric.MeterProvider
	Logger             *slog.Logger
	StateReader        ports.StateMetricsReader
	SystemReader       db.SystemReadRunner
	GlobalReader       db.GlobalReader
	LeaderPool         *db.Pool
	PollInterval       time.Duration
	QueryTimeout       time.Duration
	DisableStateGauges bool
}

// Recorder implements ports.MetricsRecorder and owns notifications OTel instruments and state gauge polling.
type Recorder struct {
	emails            metric.Int64Counter
	suppressions      metric.Int64Counter
	suppressionProbes metric.Int64Counter
	providerDuration  metric.Float64Histogram
	emailE2EDuration  metric.Float64Histogram

	stateReader  ports.StateMetricsReader
	crossRead    db.CrossTenantReader
	leaderPool   *db.Pool
	statePoller  *telemetry.PolledSnapshot[ports.StateMetricsSnapshot]
	activeLeader atomic.Bool

	mu       sync.Mutex
	stateReg metric.Registration
}

// New constructs a notifications metrics Recorder and registers OTel counters, histograms, and state gauges.
func New(opts Options) *Recorder {
	mp := opts.MeterProvider
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	meter := mp.Meter(notifMeterName)
	var crossRead db.CrossTenantReader
	switch {
	case opts.SystemReader != nil:
		crossRead = db.SystemCrossTenantReader(opts.SystemReader)
	case opts.GlobalReader != nil:
		crossRead = db.DirectCrossTenantReader(opts.GlobalReader)
	}
	r := &Recorder{
		stateReader: opts.StateReader,
		crossRead:   crossRead,
		leaderPool:  opts.LeaderPool,
	}
	r.initInstruments(meter, opts.Logger)

	if !opts.DisableStateGauges {
		pollInterval := opts.PollInterval
		if pollInterval <= 0 {
			pollInterval = defaultStatePollInterval
		}
		queryTimeout := opts.QueryTimeout
		if queryTimeout <= 0 {
			queryTimeout = defaultStatePollQueryTimeout
		}
		r.statePoller = telemetry.NewPolledSnapshot(
			pollInterval,
			queryTimeout,
			opts.Logger,
			r.sampleStateMetrics,
		)
		r.stateReg = r.registerStateGauges(meter, opts.Logger)
	}
	return r
}

// RunMetrics runs periodic leader-elected state metric sampling until ctx is canceled.
func (r *Recorder) RunMetrics(ctx context.Context) error {
	if r == nil || r.statePoller == nil {
		return nil
	}
	return r.statePoller.Run(ctx, "notifications")
}

// SampleMetricsOnce executes a single synchronous state metric sample.
func (r *Recorder) SampleMetricsOnce(ctx context.Context) error {
	if r == nil || r.statePoller == nil {
		return nil
	}
	return r.statePoller.SampleOnce(ctx)
}

// Close unregisters observable OpenTelemetry state gauge callbacks idempotently.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stateReg == nil {
		return nil
	}
	err := r.stateReg.Unregister()
	r.stateReg = nil
	return err
}

// RecordEmail increments notifications.emails by stream, category, and outcome.
func (r *Recorder) RecordEmail(ctx context.Context, stream public.Stream, category, outcome string) {
	if r == nil || r.emails == nil {
		return
	}
	cat := strings.TrimSpace(category)
	if cat == "" {
		cat = metricLabelUnspecified
	}
	r.emails.Add(ctx, 1, metric.WithAttributes(
		attribute.String(metricAttrStream, string(stream)),
		attribute.String(metricAttrCategory, cat),
		attribute.String(metricAttrOutcome, outcome),
	))
}

// RecordSuppression increments notifications.suppressions by action and reason.
func (r *Recorder) RecordSuppression(ctx context.Context, action, reason string) {
	if r == nil || r.suppressions == nil {
		return
	}
	reasonLabel := strings.ToLower(strings.TrimSpace(reason))
	if reasonLabel == "" {
		reasonLabel = metricLabelUnspecified
	}
	r.suppressions.Add(ctx, 1, metric.WithAttributes(
		attribute.String(metricAttrAction, action),
		attribute.String(metricAttrReason, reasonLabel),
	))
}

// RecordSuppressionProbe increments notifications.suppression.probes by allowed/throttled outcome.
func (r *Recorder) RecordSuppressionProbe(ctx context.Context, allowed bool) {
	if r == nil || r.suppressionProbes == nil {
		return
	}
	outcome := metricProbeThrottled
	if allowed {
		outcome = metricProbeAllowed
	}
	r.suppressionProbes.Add(ctx, 1, metric.WithAttributes(
		attribute.String(metricAttrOutcome, outcome),
	))
}

// RecordProviderSendDuration records outbound email provider latency in seconds.
func (r *Recorder) RecordProviderSendDuration(ctx context.Context, providerName string, err error, dur time.Duration) {
	if r == nil || r.providerDuration == nil {
		return
	}
	p := strings.TrimSpace(providerName)
	if p == "" {
		p = metricLabelUnknown
	}
	outcome := metricOutcomeOK
	if err != nil {
		outcome = metricOutcomeError
	}
	r.providerDuration.Record(ctx, dur.Seconds(), metric.WithAttributes(
		attribute.String(metricAttrProvider, p),
		attribute.String(metricAttrOutcome, outcome),
	))
}

// RecordEmailE2EDuration records end-to-end latency from enqueue to provider acceptance by stream.
func (r *Recorder) RecordEmailE2EDuration(ctx context.Context, stream public.Stream, dur time.Duration) {
	if r == nil || r.emailE2EDuration == nil {
		return
	}
	sec := max(dur.Seconds(), 0)
	r.emailE2EDuration.Record(ctx, sec, metric.WithAttributes(
		attribute.String(metricAttrStream, string(stream)),
	))
}

func (r *Recorder) initInstruments(meter metric.Meter, logger *slog.Logger) {
	var err error
	r.emails, err = meter.Int64Counter(
		metricNotifEmails,
		metric.WithUnit("{email}"),
		metric.WithDescription("Count of notification email processing outcomes by stream, category, and outcome."),
	)
	logMetricErr(logger, metricNotifEmails, err)

	r.suppressions, err = meter.Int64Counter(
		metricNotifSuppressions,
		metric.WithUnit("{event}"),
		metric.WithDescription("Count of notification recipient suppression mutations by action and reason."),
	)
	logMetricErr(logger, metricNotifSuppressions, err)

	r.suppressionProbes, err = meter.Int64Counter(
		metricNotifSuppressionProbes,
		metric.WithUnit("{probe}"),
		metric.WithDescription("Count of critical-stream hard-bounce probe evaluations by outcome."),
	)
	logMetricErr(logger, metricNotifSuppressionProbes, err)

	r.providerDuration, err = meter.Float64Histogram(
		metricNotifProviderDuration,
		metric.WithUnit("s"),
		metric.WithDescription("Duration of outbound email provider Send calls by provider and outcome."),
	)
	logMetricErr(logger, metricNotifProviderDuration, err)

	r.emailE2EDuration, err = meter.Float64Histogram(
		metricNotifEmailE2EDuration,
		metric.WithUnit("s"),
		metric.WithDescription("End-to-end latency from email job enqueue to provider acceptance by stream."),
	)
	logMetricErr(logger, metricNotifEmailE2EDuration, err)
}

func (r *Recorder) registerStateGauges(meter metric.Meter, logger *slog.Logger) metric.Registration {
	if r.statePoller == nil {
		return nil
	}
	supActiveGauge, err := meter.Int64ObservableGauge(
		metricNotifSuppressActive,
		metric.WithUnit("{recipient}"),
		metric.WithDescription("Current number of suppressed email recipients by reason."),
	)
	logMetricErr(logger, metricNotifSuppressActive, err)

	annActiveGauge, annErr := meter.Int64ObservableGauge(
		metricNotifAnnounceActive,
		metric.WithUnit("{announcement}"),
		metric.WithDescription("Current number of active site-wide announcements by severity."),
	)
	logMetricErr(logger, metricNotifAnnounceActive, annErr)

	if supActiveGauge == nil || annActiveGauge == nil {
		return nil
	}
	reg, regErr := meter.RegisterCallback(func(_ context.Context, obs metric.Observer) error {
		if !r.activeLeader.Load() {
			return nil
		}
		snap, ok := r.statePoller.Load()
		if !ok {
			return nil
		}
		for _, reason := range []public.SuppressionReason{
			public.SuppressionHardBounce,
			public.SuppressionSpamComplaint,
			public.SuppressionUnsubscribe,
		} {
			obs.ObserveInt64(supActiveGauge, snap.SuppressionsByReason[reason], metric.WithAttributes(
				attribute.String(metricAttrReason, string(reason)),
			))
		}
		for _, sev := range []public.Severity{
			public.SeverityInfo,
			public.SeverityWarning,
			public.SeverityCritical,
		} {
			obs.ObserveInt64(annActiveGauge, snap.AnnouncementsBySeverity[sev], metric.WithAttributes(
				attribute.String(metricAttrSeverity, string(sev)),
			))
		}
		return nil
	}, supActiveGauge, annActiveGauge)
	logMetricErr(logger, "notifications.state_gauges.callback", regErr)
	if regErr != nil {
		return nil
	}
	return reg
}

func (r *Recorder) sampleStateMetrics(ctx context.Context) (ports.StateMetricsSnapshot, error) {
	if r.stateReader == nil {
		return ports.StateMetricsSnapshot{}, nil
	}
	if r.leaderPool == nil {
		snap, err := r.readSnapshot(ctx)
		if err == nil {
			r.activeLeader.Store(true)
		}
		return snap, err
	}

	var snap ports.StateMetricsSnapshot
	acquired, err := db.TryAdvisoryLock(ctx, r.leaderPool, stateMetricsAdvisoryLockName, func(lockCtx context.Context) error {
		var readErr error
		snap, readErr = r.readSnapshot(lockCtx)
		return readErr
	})
	if err != nil {
		return ports.StateMetricsSnapshot{}, err
	}
	r.activeLeader.Store(acquired)
	return snap, nil
}

func (r *Recorder) readSnapshot(ctx context.Context) (ports.StateMetricsSnapshot, error) {
	if r.crossRead == nil {
		return ports.StateMetricsSnapshot{}, nil
	}
	var snap ports.StateMetricsSnapshot
	err := r.crossRead.WithinCrossTenantRead(ctx, func(readCtx context.Context, rd db.GlobalReader) error {
		var sampleErr error
		snap, sampleErr = r.stateReader.SampleStateMetrics(readCtx, rd)
		return sampleErr
	})
	return snap, err
}

func logMetricErr(logger *slog.Logger, instrument string, err error) {
	if err != nil && logger != nil {
		logger.Warn("notifications_metric_init_failed", slog.String("instrument", instrument), slog.String("error", err.Error()))
	}
}
