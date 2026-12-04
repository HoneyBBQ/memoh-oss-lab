package shared

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

// Policy wraps IAM's SPI-driven open-set team/staff role registries, account permissions,
// suspended-team lifeline permissions, and active credential environment.
type Policy struct {
	TeamRoles             *iamspi.TeamRolePolicy
	StaffRoles            *iamspi.StaffRoleRegistry
	AccountPermissions    []authctx.Permission
	SuspendedLifeline     []authctx.Permission
	CredentialEnvironment string
}

// NewPolicy builds an IAM authorization Policy from built-in OSS defaults merged with optional SPI PermissionContributors.
func NewPolicy(contributors []iamspi.PermissionContributor, credEnv string) *Policy {
	if credEnv == "" {
		credEnv = public.EnvLive
	}
	merged := iamspi.MergePermissionContributors(contributors...)
	teamPolicy := buildTeamRolePolicy(merged)
	staffRegistry := buildStaffRoleRegistry(contributors, merged)
	var extraAccount, extraLifeline []authctx.Permission
	if merged != nil {
		extraAccount = merged.ExtraAccountPermissions()
		extraLifeline = merged.SuspendedLifelinePermissions()
	}
	return &Policy{
		TeamRoles:             teamPolicy,
		StaffRoles:            staffRegistry,
		AccountPermissions:    appendUniquePermissions([]authctx.Permission{authctx.SelfRead}, extraAccount),
		SuspendedLifeline:     appendUniquePermissions([]authctx.Permission{public.PermTeamRead, authctx.SelfRead}, extraLifeline),
		CredentialEnvironment: credEnv,
	}
}

func buildTeamRolePolicy(merged iamspi.PermissionContributor) *iamspi.TeamRolePolicy {
	teamPolicy, err := iamspi.NewTeamRolePolicy(
		iamspi.TeamRoleSpec{Role: public.RoleOwner, Permissions: public.PermissionsForRole(public.RoleOwner), IsOwner: true},
		iamspi.TeamRoleSpec{Role: public.RoleAdmin, Permissions: public.PermissionsForRole(public.RoleAdmin)},
		iamspi.TeamRoleSpec{Role: public.RoleMember, Permissions: public.PermissionsForRole(public.RoleMember)},
	)
	if err != nil {
		panic(fmt.Sprintf("iam: init built-in team role policy: %v", err))
	}
	if merged == nil {
		return teamPolicy
	}
	for _, role := range []public.Role{public.RoleOwner, public.RoleAdmin, public.RoleMember} {
		if extra := merged.ExtraTeamPermissions(role); len(extra) > 0 {
			if grantErr := teamPolicy.GrantPermissions(role, extra...); grantErr != nil {
				panic(fmt.Sprintf("iam: grant extra team permissions for role %q: %v", role, grantErr))
			}
		}
	}
	return teamPolicy
}

func buildStaffRoleRegistry(contributors []iamspi.PermissionContributor, merged iamspi.PermissionContributor) *iamspi.StaffRoleRegistry {
	staffRegistry, err := iamspi.NewStaffRoleRegistry(
		iamspi.StaffRoleSpec{Name: public.StaffSuperadmin, Priority: 100, Permissions: public.StaffPermissions(public.StaffSuperadmin)},
		iamspi.StaffRoleSpec{Name: public.StaffOps, Priority: 50, Permissions: public.StaffPermissions(public.StaffOps)},
		iamspi.StaffRoleSpec{Name: public.StaffReadOnly, Priority: 10, Permissions: public.StaffPermissions(public.StaffReadOnly)},
	)
	if err != nil {
		panic(fmt.Sprintf("iam: init built-in staff role registry: %v", err))
	}
	for _, c := range contributors {
		if c == nil {
			continue
		}
		for _, spec := range c.ExtraStaffRoles() {
			name := strings.ToUpper(strings.TrimSpace(spec.Name))
			if !public.ValidStaffRole(name) {
				panic(fmt.Sprintf("iam: invalid SPI staff role name %q", spec.Name))
			}
		}
	}
	if merged == nil {
		return staffRegistry
	}
	for _, spec := range merged.ExtraStaffRoles() {
		if regErr := staffRegistry.Register(spec); regErr != nil {
			panic(fmt.Sprintf("iam: register SPI staff role %q: %v", spec.Name, regErr))
		}
	}
	for _, spec := range staffRegistry.List() {
		if extra := merged.ExtraStaffPermissions(spec.Name); len(extra) > 0 {
			if grantErr := staffRegistry.GrantPermissions(spec.Name, extra...); grantErr != nil {
				panic(fmt.Sprintf("iam: grant extra staff permissions for role %q: %v", spec.Name, grantErr))
			}
		}
	}
	return staffRegistry
}

func appendUniquePermissions(base, extra []authctx.Permission) []authctx.Permission {
	out := slices.Clone(base)
	for _, p := range extra {
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// RolePermissions returns all permissions granted to team role (OSS + SPI extensions).
func (p *Policy) RolePermissions(role public.Role) []authctx.Permission {
	if p != nil && p.TeamRoles != nil {
		return p.TeamRoles.Permissions(role)
	}
	return public.PermissionsForRole(role)
}

// ValidTeamRole reports whether role is registered in the team role policy.
func (p *Policy) ValidTeamRole(role public.Role) bool {
	if p != nil && p.TeamRoles != nil {
		return p.TeamRoles.Valid(role)
	}
	return role.Valid()
}

// IsOwnerRole reports whether role holds ownership semantics.
func (p *Policy) IsOwnerRole(role public.Role) bool {
	if p != nil && p.TeamRoles != nil {
		return p.TeamRoles.IsOwnerRole(role)
	}
	return role == public.RoleOwner
}

// OwnerRoles returns all registered team roles that hold ownership semantics (always including OWNER).
func (p *Policy) OwnerRoles() []string {
	if p == nil || p.TeamRoles == nil {
		return []string{string(public.RoleOwner)}
	}
	var out []string
	for _, spec := range p.TeamRoles.List() {
		if spec.IsOwner {
			out = append(out, string(spec.Role))
		}
	}
	if len(out) == 0 {
		return []string{string(public.RoleOwner)}
	}
	return out
}

// ValidOrdinaryTeamRole reports whether role is assignable via normal membership/invitation flows.
func (p *Policy) ValidOrdinaryTeamRole(role public.Role) bool {
	return p.ValidTeamRole(role) && !p.IsOwnerRole(role)
}

// StaffPermissions returns all permissions granted to staff role (OSS + SPI extensions).
func (p *Policy) StaffPermissions(role public.StaffRole) []authctx.Permission {
	if p != nil && p.StaffRoles != nil {
		return p.StaffRoles.Permissions(role)
	}
	return public.StaffPermissions(role)
}

// ValidStaffRole reports whether role is registered in the staff role registry.
func (p *Policy) ValidStaffRole(role public.StaffRole) bool {
	if p != nil && p.StaffRoles != nil {
		return p.StaffRoles.Valid(role)
	}
	return public.ValidStaffRole(role)
}

// StaffRoleRank returns the priority rank of a registered staff role for role-dominance checks.
func (p *Policy) StaffRoleRank(role public.StaffRole) (int, bool) {
	if p != nil && p.StaffRoles != nil {
		spec, ok := p.StaffRoles.Lookup(role)
		if !ok {
			return 0, false
		}
		return spec.Priority, true
	}
	switch strings.ToUpper(strings.TrimSpace(role)) {
	case public.StaffSuperadmin:
		return 100, true
	case public.StaffOps:
		return 50, true
	case public.StaffReadOnly:
		return 10, true
	default:
		return 0, false
	}
}

// ResolveHighestStaffRole selects the highest-priority registered staff role from candidate role names.
func (p *Policy) ResolveHighestStaffRole(candidates []string) public.StaffRole {
	if p != nil && p.StaffRoles != nil {
		role, _ := p.StaffRoles.ResolveHighest(candidates)
		return role
	}
	for _, role := range []public.StaffRole{public.StaffSuperadmin, public.StaffOps, public.StaffReadOnly} {
		if slices.Contains(candidates, role) {
			return role
		}
	}
	return ""
}

// AccountPerms returns a cloned slice of baseline account-scoped permissions (SelfRead + extensions).
func (p *Policy) AccountPerms() []authctx.Permission {
	if p == nil || len(p.AccountPermissions) == 0 {
		return []authctx.Permission{authctx.SelfRead}
	}
	return slices.Clone(p.AccountPermissions)
}

// FilterSuspendedLifeline keeps only permissions permitted while a team is SUSPENDED.
func (p *Policy) FilterSuspendedLifeline(perms []authctx.Permission) []authctx.Permission {
	var out []authctx.Permission
	for _, perm := range perms {
		if p.isLifeline(perm) {
			out = append(out, perm)
		}
	}
	return out
}

// CheckMachinePermUpperBound enforces that machine credentials (PAT / TeamAPIKey) never exceed
// the scoped permissions embedded in their AuthContext (P0-12 defense-in-depth).
func (p *Policy) CheckMachinePermUpperBound(ctx context.Context, perm authctx.Permission) error {
	ac, ok := authctx.FromContext(ctx)
	if !ok {
		return nil
	}
	if ac.CredentialKind == authctx.CredentialPAT || ac.CredentialKind == authctx.CredentialTeamAPIKey {
		if !slices.Contains(ac.Permissions, perm) {
			return domain.TeamForbidden()
		}
	}
	return nil
}

// ActiveCredentialEnvironment returns the deployment's enforced credential environment (default "live").
func (p *Policy) ActiveCredentialEnvironment() string {
	if p == nil || p.CredentialEnvironment == "" {
		return public.EnvLive
	}
	return p.CredentialEnvironment
}

func (p *Policy) isLifeline(perm authctx.Permission) bool {
	if perm == public.PermTeamRead || perm == authctx.SelfRead {
		return true
	}
	if p == nil {
		return false
	}
	return slices.Contains(p.SuspendedLifeline, perm)
}
