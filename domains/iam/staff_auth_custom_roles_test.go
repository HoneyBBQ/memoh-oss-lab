package iam

import (
	"slices"
	"testing"

	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
)

func TestCustomStaffRolesOIDCResolutionAndAtomicity(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	cfg.StaffAuth.OIDC = StaffOIDCConfig{
		Enabled:      true,
		IssuerURL:    "https://idp.example.com",
		ClientID:     "staff-client",
		ClientSecret: config.NewSecret("super-secret-oidc-value"),
		GroupRoleMapping: map[string]string{
			"grp-ro":     public.StaffReadOnly,
			"grp-triage": "CUSTOM_TRIAGE",
			"grp-ops":    public.StaffOps,
		},
	}
	cfg.StaffAuth.CustomRoles = []StaffRoleConfig{
		{
			Name:        "CUSTOM_TRIAGE",
			Priority:    40,
			Permissions: []string{string(authctx.StaffReadOnly), "staff:audit:read"},
		},
	}

	mod := New(cfg, Dependencies{})
	t.Cleanup(func() { _ = mod.Close() })

	// Before ValidateStaffAuthConfig runs, unvalidated custom roles are not active.
	if mod.policy.ValidStaffRole("CUSTOM_TRIAGE") {
		t.Fatal("expected CUSTOM_TRIAGE to remain unregistered before ValidateStaffAuthConfig")
	}

	if err := mod.ValidateStaffAuthConfig([]authctx.Permission{"staff:audit:read"}); err != nil {
		t.Fatalf("ValidateStaffAuthConfig failed: %v", err)
	}

	// Verify OIDC precedence resolution: READONLY (10) < CUSTOM_TRIAGE (40) < OPS (50).
	if got := mod.policy.ResolveHighestStaffRole([]string{public.StaffReadOnly, "CUSTOM_TRIAGE"}); got != "CUSTOM_TRIAGE" {
		t.Fatalf("ResolveHighestStaffRole(READONLY, CUSTOM_TRIAGE) = %q, want CUSTOM_TRIAGE", got)
	}
	if got := mod.policy.ResolveHighestStaffRole([]string{"CUSTOM_TRIAGE", public.StaffOps}); got != public.StaffOps {
		t.Fatalf("ResolveHighestStaffRole(CUSTOM_TRIAGE, OPS) = %q, want OPS", got)
	}
	wantPerms := []authctx.Permission{authctx.StaffReadOnly, "staff:audit:read"}
	if got := mod.policy.StaffPermissions("CUSTOM_TRIAGE"); !slices.Equal(got, wantPerms) {
		t.Fatalf("StaffPermissions(CUSTOM_TRIAGE) = %v, want %v", got, wantPerms)
	}

	// Guardrail failure must be atomic: if Guardrail 3 fails, custom roles must not be partially registered.
	badCfg := cfg
	badCfg.StaffAuth.OIDC.GroupRoleMapping = map[string]string{
		"grp-triage": "CUSTOM_TRIAGE",
		"grp-ghost":  "UNKNOWN_ROLE",
	}
	badMod := New(badCfg, Dependencies{})
	t.Cleanup(func() { _ = badMod.Close() })
	if err := badMod.ValidateStaffAuthConfig([]authctx.Permission{"staff:audit:read"}); err == nil {
		t.Fatal("expected Guardrail 3 rejection")
	}
	if badMod.policy.ValidStaffRole("CUSTOM_TRIAGE") {
		t.Fatal("expected failed ValidateStaffAuthConfig to leave StaffRoleRegistry untouched")
	}
}
