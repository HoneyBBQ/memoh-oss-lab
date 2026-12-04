package transport_test

import (
	"context"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	templateadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1"
	"github.com/felinics/memoh/v2/domains/_template/internal/ports"
	"github.com/felinics/memoh/v2/domains/_template/internal/transport"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

type fakeService struct {
	items         []public.Item
	nextPageToken string
	gotTeamID     uuid.UUID
	gotLimit      int32
	gotAdminInput ports.AdminListItemsInput
	listItemsErr  error
	listAdminErr  error
}

func (f *fakeService) ListItems(_ context.Context, teamID uuid.UUID, limit int32) ([]public.Item, error) {
	f.gotTeamID = teamID
	f.gotLimit = limit
	if f.listItemsErr != nil {
		return nil, f.listItemsErr
	}
	return f.items, nil
}

func (f *fakeService) ListAdminItems(_ context.Context, in ports.AdminListItemsInput) (ports.AdminListItemsPage, error) {
	f.gotAdminInput = in
	if f.listAdminErr != nil {
		return ports.AdminListItemsPage{}, f.listAdminErr
	}
	return ports.AdminListItemsPage{
		Items:         f.items,
		NextPageToken: f.nextPageToken,
	}, nil
}

func TestHandlerListItemsForwardsPaginationFiltersAndReason(t *testing.T) {
	t.Parallel()

	itemID := public.NewItemID()
	teamID := uuid.NewV7()
	actorID := uuid.NewV7()
	createdAt := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	svc := &fakeService{
		items: []public.Item{{
			ID:        itemID,
			TeamID:    teamID,
			Name:      "Admin Visible Item",
			CreatedBy: actorID,
			CreatedAt: createdAt,
		}},
		nextPageToken: "next-cursor-token",
	}
	h := transport.NewHandler(svc).AdminHandler()

	// Unauthenticated direct call fails closed.
	if _, err := h.ListItems(t.Context(), connect.NewRequest(&templateadminv1.ListItemsRequest{
		Limit:  15,
		Reason: "support inspection",
	})); err == nil {
		t.Fatal("expected unauthenticated ListItems to fail")
	}

	// Customer principal fails closed on staff RPC.
	customerCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:       authctx.PlaneCustomer,
		ActorID:     actorID,
		TeamID:      teamID,
		Permissions: public.DefaultOwnerPermissions(),
	})
	if _, err := h.ListItems(customerCtx, connect.NewRequest(&templateadminv1.ListItemsRequest{
		Limit:  15,
		Reason: "support inspection",
	})); err == nil {
		t.Fatal("expected customer principal on ListItems to fail")
	}

	// Staff principal succeeds and forwards team_id, query, limit, page_token, reason.
	staffCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:       authctx.PlaneStaff,
		ActorID:     uuid.NewV7(),
		Permissions: []authctx.Permission{authctx.StaffReadOnly},
	})
	resp, err := h.ListItems(staffCtx, connect.NewRequest(&templateadminv1.ListItemsRequest{
		TeamId:    teamID.String(),
		Query:     "Visible",
		Limit:     15,
		PageToken: "prev-cursor-token",
		Reason:    "support inspection",
	}))
	if err != nil {
		t.Fatalf("staff ListItems failed: %v", err)
	}
	wantIn := ports.AdminListItemsInput{
		TeamID:    teamID.String(),
		Query:     "Visible",
		Limit:     15,
		PageToken: "prev-cursor-token",
		Reason:    "support inspection",
	}
	if svc.gotAdminInput != wantIn {
		t.Fatalf("got forwarded input %+v, want %+v", svc.gotAdminInput, wantIn)
	}
	if resp.Msg.GetNextPageToken() != "next-cursor-token" {
		t.Fatalf("next_page_token = %q, want %q", resp.Msg.GetNextPageToken(), "next-cursor-token")
	}
	if len(resp.Msg.GetItems()) != 1 || resp.Msg.GetItems()[0].GetId() != itemID.String() || resp.Msg.GetItems()[0].GetName() != "Admin Visible Item" {
		t.Fatalf("unexpected ListItems response: %+v", resp.Msg)
	}
}
