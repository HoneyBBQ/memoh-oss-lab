package public

import "github.com/felinics/memoh/v2/kernel/apperr"

// Stable machine-readable error codes owned by the template domain.
const (
	CodeInvalidInput   = "template.invalid_input"
	CodeNotFound       = "template.not_found"
	CodeConflict       = "template.conflict"
	CodeQuotaExceeded  = "template.quota_exceeded"
	CodeFeatureBlocked = "template.feature_disabled"
	CodeStoreFailed    = "template.store_failed"
)

// ErrNotFound constructs a safe domain NotFound error.
func ErrNotFound() *apperr.Error {
	return apperr.New(apperr.KindNotFound, CodeNotFound, "template item not found")
}
