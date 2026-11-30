package public

import "github.com/felinics/memoh/v2/kernel/authctx"

// Role represents a user's membership tier within a Team.
type Role string

// Built-in team membership roles.
const (
	RoleOwner  Role = "OWNER"
	RoleAdmin  Role = "ADMIN"
	RoleMember Role = "MEMBER"
)

// Valid reports whether r is one of the canonical team membership roles.
func (r Role) Valid() bool {
	switch r {
	case RoleOwner, RoleAdmin, RoleMember:
		return true
	default:
		return false
	}
}

// IAM capability permissions enforced at RPC boundaries via kernel/rpckit.
const (
	PermTeamRead     authctx.Permission = "iam:team:read"
	PermTeamWrite    authctx.Permission = "iam:team:write"
	PermMemberRead   authctx.Permission = "iam:member:read"
	PermMemberWrite  authctx.Permission = "iam:member:write"
	PermMemberManage authctx.Permission = "iam:member:manage"
)

// PermissionsForRole resolves abstract capabilities granted to a built-in team Role.
func PermissionsForRole(role Role) []authctx.Permission {
	switch role {
	case RoleOwner, RoleAdmin:
		return []authctx.Permission{
			PermTeamRead,
			PermTeamWrite,
			PermMemberRead,
			PermMemberWrite,
			PermMemberManage,
		}
	case RoleMember:
		return []authctx.Permission{
			PermTeamRead,
			PermMemberRead,
		}
	default:
		return nil
	}
}
