// Package ports defines pure dependency-inversion repository, telemetry, template, and job contracts
// shared across notifications services, store, metrics, and jobs without introducing import cycles.
package ports

import (
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

// Canonical River job kinds and attempt budgets owned by the notifications domain.
const (
	CriticalEmailJobKind     = "notifications.send_critical_email"
	DefaultEmailJobKind      = "notifications.send_default_email"
	PeriodicCleanupID        = "notifications.cleanup"
	CriticalEmailMaxAttempts = 3
	DefaultEmailMaxAttempts  = 5
)

var (
	_ jobs.JobArgs = CriticalEmailJobArgs{}
	_ jobs.JobArgs = DefaultEmailJobArgs{}
)

// SealedEmailPayload holds the recipient email address and serialized template payload
// encrypted inside an authenticated AEAD envelope so neither PII nor bearer credentials
// appear in plaintext inside river_job.args.
type SealedEmailPayload struct {
	ToEmail     string `json:"to_email"`
	PayloadJSON []byte `json:"payload_json"`
}

// CriticalEmailJobArgs is the pure JSON job payload consumed by notifications_critical workers.
// Trace context propagation is handled automatically via kernel/jobs metadata.
type CriticalEmailJobArgs struct {
	DedupKey   string                          `json:"dedup_key"`
	Locale     string                          `json:"locale"`
	ExpiresAt  time.Time                       `json:"expires_at"`
	TemplateID string                          `json:"template_id"`
	Envelope   jobs.Sealed[SealedEmailPayload] `json:"envelope"`
	EnqueuedAt time.Time                       `json:"enqueued_at,omitzero"`
}

// DefaultEmailJobArgs is the pure JSON job payload consumed by notifications_default workers.
// Trace context propagation is handled automatically via kernel/jobs metadata.
type DefaultEmailJobArgs struct {
	DedupKey           string                          `json:"dedup_key"`
	RecipientUserID    *uuid.UUID                      `json:"recipient_user_id,omitzero"`
	ScopeTeamID        *uuid.UUID                      `json:"scope_team_id,omitzero"`
	Locale             string                          `json:"locale"`
	Category           public.Category                 `json:"category"`
	Mandatory          bool                            `json:"mandatory,omitzero"`
	CooldownKey        string                          `json:"cooldown_key,omitzero"`
	CooldownTTLSeconds int64                           `json:"cooldown_ttl_seconds,omitzero"`
	TemplateID         string                          `json:"template_id"`
	Envelope           jobs.Sealed[SealedEmailPayload] `json:"envelope"`
	EnqueuedAt         time.Time                       `json:"enqueued_at,omitzero"`
}

// Kind returns the canonical River job kind for critical auth/security emails.
func (CriticalEmailJobArgs) Kind() string { return CriticalEmailJobKind }

// InsertPolicy returns the canonical River queue and retry policy for critical auth/security emails.
func (CriticalEmailJobArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{
		Queue:       public.CriticalQueue,
		MaxAttempts: CriticalEmailMaxAttempts,
	}
}

// Kind returns the canonical River job kind for standard transactional and operational emails.
func (DefaultEmailJobArgs) Kind() string { return DefaultEmailJobKind }

// InsertPolicy returns the canonical River queue and retry policy for standard transactional and operational emails.
func (DefaultEmailJobArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{
		Queue:       public.DefaultQueue,
		MaxAttempts: DefaultEmailMaxAttempts,
	}
}
