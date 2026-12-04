package telemetry

import "github.com/getsentry/sentry-go"

// WithSentryTransport injects a custom sentry.Transport for white-box error-tracking unit tests.
func WithSentryTransport(tr sentry.Transport) SetupOption {
	return func(o *setupOptions) {
		if tr != nil {
			o.sentryTransport = tr
		}
	}
}
