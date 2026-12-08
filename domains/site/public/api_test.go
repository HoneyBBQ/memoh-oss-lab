package public_test

import (
	"testing"

	sitepub "github.com/felinics/memoh/v2/domains/site/public"
)

func TestSiteModeValidation(t *testing.T) {
	t.Parallel()

	for _, valid := range []sitepub.TenancyMode{sitepub.TenancyModeSingle, sitepub.TenancyModeMulti} {
		if !valid.Valid() {
			t.Errorf("TenancyMode(%q).Valid() = false, want true", valid)
		}
	}
	for _, invalid := range []sitepub.TenancyMode{"", "SINGLE_TENANT", "single"} {
		if invalid.Valid() {
			t.Errorf("TenancyMode(%q).Valid() = true, want false", invalid)
		}
	}

	for _, valid := range []sitepub.AdmissionMode{sitepub.AdmissionModeOpen, sitepub.AdmissionModeInviteOnly, sitepub.AdmissionModeWaitlist} {
		if !valid.Valid() {
			t.Errorf("AdmissionMode(%q).Valid() = false, want true", valid)
		}
	}
	for _, invalid := range []sitepub.AdmissionMode{"", "open", "CLOSED"} {
		if invalid.Valid() {
			t.Errorf("AdmissionMode(%q).Valid() = true, want false", invalid)
		}
	}
}
