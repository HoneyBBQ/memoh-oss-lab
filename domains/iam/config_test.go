package iam_test

import (
	"testing"

	"github.com/felinics/memoh/v2/domains/iam"
)

func TestConfigValidate(t *testing.T) {
	t.Parallel()

	cfg := iam.DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() failed: %v", err)
	}

	badCookie := cfg
	badCookie.SessionCookieName = " "
	if err := badCookie.Validate(); err == nil {
		t.Fatalf("expected empty SessionCookieName to fail validation")
	}

	badTTL := cfg
	badTTL.SessionTTLHours = 0
	if err := badTTL.Validate(); err == nil {
		t.Fatalf("expected zero SessionTTLHours to fail validation")
	}

	badMax := cfg
	badMax.MaxFreeTeamsPerUser = 0
	if err := badMax.Validate(); err == nil {
		t.Fatalf("expected zero MaxFreeTeamsPerUser to fail validation")
	}
}
