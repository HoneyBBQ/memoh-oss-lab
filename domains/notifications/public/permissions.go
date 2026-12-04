package public

import "github.com/felinics/memoh/v2/kernel/authctx"

// Staff capabilities enforced on the isolated admin (:8081) plane.
const (
	// PermStaffWrite authorizes workforce announcement and notification suppression mutations.
	PermStaffWrite authctx.Permission = "staff:notifications:write"
)
