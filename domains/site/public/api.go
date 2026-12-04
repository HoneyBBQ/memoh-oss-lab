// Package public defines the public contracts and capability metadata types exposed by the site domain.
package public

import "context"

// Capabilities describes edition-level and runtime capabilities advertised to clients for discovery.
type Capabilities struct {
	// WaitlistEnabled reports whether customer self-registration is currently gated behind a waitlist.
	WaitlistEnabled bool
	// AuthMethods lists enabled authentication methods advertised to clients (e.g. email_otp, passkey, oauth_google).
	AuthMethods []string
	// Features lists deduplicated, sorted runtime capability feature identifiers contributed by active modules.
	Features []string
}

// ErrorTrackingConfig advertises optional public client-side error tracking settings.
type ErrorTrackingConfig struct {
	// DSN is the public client-side error tracking ingestion DSN.
	DSN string `json:"dsn,omitzero"`
	// Environment is the deployment environment label reported by clients.
	Environment string `json:"environment,omitzero"`
	// Release is the optional client release identifier.
	Release string `json:"release,omitzero"`
	// SampleRate is the client error sample rate in [0, 1].
	SampleRate float64 `json:"sample_rate,omitzero"`
}

// Meta holds deployment edition, optional cell identifier, capability flags, locale configuration,
// and optional public client-side error tracking settings served by SiteService.GetSiteMeta.
type Meta struct {
	// Edition identifies the active distribution edition (e.g. "oss" or "cloud").
	Edition string
	// CellID optionally identifies the regional deployment cell (empty in standalone OSS mode).
	CellID string
	// Capabilities holds registration, authentication, and module feature discovery flags.
	Capabilities Capabilities
	// DefaultLocale is the canonical default BCP-47 locale tag.
	DefaultLocale string
	// SupportedLocales lists all supported BCP-47 locale tags.
	SupportedLocales []string
	// ErrorTracking holds optional public client-side error tracking configuration.
	ErrorTracking *ErrorTrackingConfig
}

// MetaProvider resolves the current public deployment capability metadata.
type MetaProvider interface {
	// GetSiteMeta returns the current public deployment capability metadata snapshot.
	GetSiteMeta(ctx context.Context) (Meta, error)
}
