package public

import "github.com/felinics/memoh/v2/kernel/authctx"

// Audit domain permissions enforced at route boundaries.
const (
	PermRead   authctx.Permission = "audit:read"
	PermExport authctx.Permission = "audit:export"
)
