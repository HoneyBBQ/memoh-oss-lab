//go:build devseed

package bootstrap_test

import (
	"testing"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/internal/bootstrap"
)

func verifyDevSeedIdempotency(t *testing.T, asm *bootstrap.Assembly) {
	t.Helper()
	ctx := t.Context()

	first, err := asm.IAM.Seed(ctx)
	if err != nil {
		t.Fatalf("first IAM.Seed failed: %v", err)
	}
	second, err := asm.IAM.Seed(ctx)
	if err != nil {
		t.Fatalf("second IAM.Seed failed: %v", err)
	}

	if first.User.ID != second.User.ID || first.User.Email != second.User.Email {
		t.Fatalf("IAM.Seed user mismatch across runs: first=%+v second=%+v", first.User, second.User)
	}
	if first.Team.ID != second.Team.ID || first.Team.Slug != second.Team.Slug {
		t.Fatalf("IAM.Seed team mismatch across runs: first=%+v second=%+v", first.Team, second.Team)
	}
	if second.Membership.Role != iampub.RoleOwner {
		t.Fatalf("expected seeded membership role OWNER, got %q", second.Membership.Role)
	}

	evtFirst, err := asm.Audit.SeedDemoEvent(ctx, first.Team.ID.UUID(), first.User.ID.UUID(), first.Team.Slug)
	if err != nil {
		t.Fatalf("first Audit.SeedDemoEvent failed: %v", err)
	}
	evtSecond, err := asm.Audit.SeedDemoEvent(ctx, second.Team.ID.UUID(), second.User.ID.UUID(), second.Team.Slug)
	if err != nil {
		t.Fatalf("second Audit.SeedDemoEvent failed: %v", err)
	}
	if evtFirst.ID != evtSecond.ID {
		t.Fatalf("Audit.SeedDemoEvent event ID mismatch across runs: first=%s second=%s", evtFirst.ID, evtSecond.ID)
	}
}
