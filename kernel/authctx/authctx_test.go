package authctx_test

import (
	"testing"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/authctx"
)

func TestAuthorizeFailClosedAndPlaneSeparation(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	// Empty permission fails closed even if caller forgot to specify one.
	if err := authctx.Authorize(ctx, ""); err == nil {
		t.Fatalf("expected empty permission to fail closed")
	}

	// Public succeeds anonymously.
	if err := authctx.Authorize(ctx, authctx.Public); err != nil {
		t.Fatalf("expected Public to succeed: %v", err)
	}

	// Staff cannot call Customer tenant endpoints.
	staffCtx := authctx.WithContext(ctx, authctx.AuthContext{
		Plane:     authctx.PlaneStaff,
		ActorID:   uuid.NewV7(),
		StaffRole: "SUPPORT",
	})
	if err := authctx.Authorize(staffCtx, "iam:team:read"); err == nil {
		t.Fatalf("expected Staff plane to be rejected on tenant permission")
	}
	if err := authctx.Authorize(staffCtx, authctx.StaffReadOnly); err != nil {
		t.Fatalf("expected StaffReadOnly to pass for Staff plane: %v", err)
	}

	// Customer with matching team + permission succeeds.
	custCtx := authctx.WithContext(ctx, authctx.AuthContext{
		Plane:       authctx.PlaneCustomer,
		ActorID:     uuid.NewV7(),
		TeamID:      uuid.NewV7(),
		Permissions: []authctx.Permission{"iam:team:read"},
	})
	if err := authctx.Authorize(custCtx, "iam:team:read"); err != nil {
		t.Fatalf("expected authorized customer to pass: %v", err)
	}
	if err := authctx.Authorize(custCtx, "iam:team:delete"); err == nil {
		t.Fatalf("expected missing permission to be rejected")
	}
}
