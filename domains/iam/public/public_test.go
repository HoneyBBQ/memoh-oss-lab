package public_test

import (
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

func TestOpenSetStaffRolesAndPermissions(t *testing.T) {
	t.Parallel()

	for _, valid := range []string{iampub.StaffReadOnly, iampub.StaffOps, iampub.StaffSuperadmin, "FINANCE", "SUPPORT", "CUSTOM_ROLE_1", "AB"} {
		if !iampub.ValidStaffRole(valid) {
			t.Errorf("ValidStaffRole(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "A", "readonly", "1OPS", "BAD-ROLE", "BAD ROLE", strings.Repeat("A", 65)} {
		if iampub.ValidStaffRole(invalid) {
			t.Errorf("ValidStaffRole(%q) = true, want false", invalid)
		}
	}

	if got := iampub.StaffPermissions(iampub.StaffReadOnly); !slices.Equal(got, []authctx.Permission{authctx.StaffReadOnly}) {
		t.Fatalf("StaffPermissions(READONLY) = %v", got)
	}
	if got := iampub.StaffPermissions(iampub.StaffOps); !slices.Equal(got, []authctx.Permission{authctx.StaffReadOnly, iampub.PermStaffWrite}) {
		t.Fatalf("StaffPermissions(OPS) = %v", got)
	}
	if slices.Contains(iampub.StaffPermissions(iampub.StaffOps), iampub.PermStaffGovernanceWrite) {
		t.Fatal("StaffPermissions(OPS) must never grant staff:governance:write")
	}
	if got := iampub.StaffPermissions(iampub.StaffSuperadmin); !slices.Equal(got, []authctx.Permission{authctx.StaffReadOnly, iampub.PermStaffWrite, iampub.PermStaffGovernanceWrite}) {
		t.Fatalf("StaffPermissions(SUPERADMIN) = %v", got)
	}
	for _, nonOSS := range []string{"FINANCE", "SUPPORT", "CUSTOM_ROLE"} {
		if got := iampub.StaffPermissions(nonOSS); len(got) != 0 {
			t.Fatalf("StaffPermissions(%s) = %v, want nil for non-OSS role", nonOSS, got)
		}
	}
}

func TestOpenSetTeamRolesAndPermissions(t *testing.T) {
	t.Parallel()

	for _, valid := range []iampub.Role{iampub.RoleOwner, iampub.RoleAdmin, iampub.RoleMember, "BILLING_ADMIN", "AUDITOR_2"} {
		if !valid.Valid() {
			t.Errorf("Role(%q).Valid() = false, want true", valid)
		}
	}
	for _, invalid := range []iampub.Role{"", "A", "owner", "9ADMIN", "BAD-ROLE", iampub.Role(strings.Repeat("R", 65))} {
		if invalid.Valid() {
			t.Errorf("Role(%q).Valid() = true, want false", invalid)
		}
	}

	if iampub.PermSelfRead != "iam:self:read" ||
		iampub.PermTeamRead != "iam:team:read" ||
		iampub.PermTeamWrite != "iam:team:write" ||
		iampub.PermTeamDelete != "iam:team:delete" ||
		iampub.PermTeamTransfer != "iam:team:transfer" ||
		iampub.PermMemberWrite != "iam:member:write" ||
		iampub.PermInvitationManage != "iam:invitation:manage" ||
		iampub.PermTeamKeyManage != "iam:team_key:manage" {
		t.Fatal("IAM permission constants drifted from proto contract")
	}
}

func TestOpenSetEnvironmentAndMachineCredentialKind(t *testing.T) {
	t.Parallel()

	for _, valid := range []string{iampub.EnvLive, iampub.EnvTest, "staging", "dev-1", "qa_2", "ab"} {
		if !iampub.ValidEnvironment(valid) {
			t.Errorf("ValidEnvironment(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "a", "LIVE", "1live", "bad env", strings.Repeat("a", 33)} {
		if iampub.ValidEnvironment(invalid) {
			t.Errorf("ValidEnvironment(%q) = true, want false", invalid)
		}
	}

	tkToken, _, _, err := crypto.GenerateStructuredToken("mc_tk_staging", 0)
	if err != nil {
		t.Fatalf("GenerateStructuredToken team key: %v", err)
	}
	if got := iampub.MachineCredentialKind(tkToken); got != authctx.CredentialTeamAPIKey {
		t.Fatalf("MachineCredentialKind(mc_tk_staging) = %q, want %q", got, authctx.CredentialTeamAPIKey)
	}

	patToken, _, _, err := crypto.GenerateStructuredToken("mc_pat_sandbox", 0)
	if err != nil {
		t.Fatalf("GenerateStructuredToken pat: %v", err)
	}
	if got := iampub.MachineCredentialKind(patToken); got != authctx.CredentialPAT {
		t.Fatalf("MachineCredentialKind(mc_pat_sandbox) = %q, want %q", got, authctx.CredentialPAT)
	}
}

func TestZeroPIIEventPayloads(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	wlRaw, err := json.Marshal(iampub.WaitlistApprovedV1{
		EntryID:    uuid.NewV7(),
		Locale:     "en-US",
		ActionPath: "/login",
		ApprovedAt: now,
	})
	if err != nil {
		t.Fatalf("marshal WaitlistApprovedV1: %v", err)
	}
	if strings.Contains(string(wlRaw), "to_email") {
		t.Fatalf("WaitlistApprovedV1 unexpectedly contains to_email: %s", wlRaw)
	}

	alertRaw, err := json.Marshal(iampub.SecurityAlertV1{
		AlertID:    uuid.NewV7(),
		UserID:     uuid.NewV7(),
		Locale:     "en-US",
		AlertKind:  iampub.SecurityAlertTOTPEnabled,
		OccurredAt: now,
	})
	if err != nil {
		t.Fatalf("marshal SecurityAlertV1: %v", err)
	}
	if strings.Contains(string(alertRaw), "to_email") {
		t.Fatalf("SecurityAlertV1 unexpectedly contains to_email: %s", alertRaw)
	}
}
