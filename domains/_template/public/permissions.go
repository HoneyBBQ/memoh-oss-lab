package public

import "github.com/felinics/memoh/v2/kernel/authctx"

// Domain route permissions registered with kernel/httpkit.
const (
	PermRead  authctx.Permission = "template:read"
	PermWrite authctx.Permission = "template:write"
)

// DefaultOwnerPermissions lists the template capabilities granted to a team OWNER or ADMIN.
func DefaultOwnerPermissions() []authctx.Permission {
	return []authctx.Permission{PermRead, PermWrite}
}
