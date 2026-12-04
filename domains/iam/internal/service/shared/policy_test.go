package shared_test

import (
	"testing"

	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

type stubStaffRolesContributor struct {
	roles []iamspi.StaffRoleSpec
}

func (stubStaffRolesContributor) ExtraTeamPermissions(public.Role) []authctx.Permission { return nil }

func (stubStaffRolesContributor) ExtraStaffPermissions(public.StaffRole) []authctx.Permission {
	return nil
}

func (stubStaffRolesContributor) ExtraAccountPermissions() []authctx.Permission      { return nil }
func (stubStaffRolesContributor) SuspendedLifelinePermissions() []authctx.Permission { return nil }
func (c stubStaffRolesContributor) ExtraStaffRoles() []iamspi.StaffRoleSpec          { return c.roles }

func assertPanics(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("%s: expected panic, got nil", label)
		}
	}()
	fn()
}

func TestNewPolicyPanicsOnDuplicateOrInvalidSPIStaffRole(t *testing.T) {
	t.Parallel()

	// Valid SPI custom role registers cleanly.
	p := shared.NewPolicy([]iamspi.PermissionContributor{
		stubStaffRolesContributor{roles: []iamspi.StaffRoleSpec{
			{Name: "SUPPORT", Priority: 30, Permissions: []authctx.Permission{authctx.StaffReadOnly, "staff:support:write"}},
		}},
	}, public.EnvLive)
	if !p.ValidStaffRole("SUPPORT") {
		t.Fatal("expected valid SPI role SUPPORT to be registered")
	}

	// Duplicate colliding with built-in staff role MUST fail fast.
	assertPanics(t, "duplicate built-in OPS role", func() {
		_ = shared.NewPolicy([]iamspi.PermissionContributor{
			stubStaffRolesContributor{roles: []iamspi.StaffRoleSpec{
				{Name: public.StaffOps, Priority: 99, Permissions: []authctx.Permission{authctx.StaffReadOnly}},
			}},
		}, public.EnvLive)
	})

	// Empty or whitespace SPI staff role name MUST fail fast.
	assertPanics(t, "empty SPI staff role", func() {
		_ = shared.NewPolicy([]iamspi.PermissionContributor{
			stubStaffRolesContributor{roles: []iamspi.StaffRoleSpec{
				{Name: "   ", Priority: 20, Permissions: []authctx.Permission{authctx.StaffReadOnly}},
			}},
		}, public.EnvLive)
	})

	// Malformed SPI staff role name MUST fail fast.
	assertPanics(t, "malformed SPI staff role", func() {
		_ = shared.NewPolicy([]iamspi.PermissionContributor{
			stubStaffRolesContributor{roles: []iamspi.StaffRoleSpec{
				{Name: "bad role!", Priority: 20, Permissions: []authctx.Permission{authctx.StaffReadOnly}},
			}},
		}, public.EnvLive)
	})
}
