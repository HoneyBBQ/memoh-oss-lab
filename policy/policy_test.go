package policy_test

import (
	"path/filepath"
	"testing"

	"github.com/felinics/memoh/v2/archpolicy"
)

func TestOSSPurity(t *testing.T) {
	t.Parallel()

	ossRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	violations := archpolicy.CheckNoForbiddenTerms(ossRoot, []string{"ragdoll", "billing", "stripe", "airwallex"})
	if len(violations) > 0 {
		t.Fatalf("OSS purity violations:\n%v", violations)
	}
}
