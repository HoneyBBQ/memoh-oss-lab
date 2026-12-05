package transport_test

import (
	"context"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	templateadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1/templateadminv1connect"
	"github.com/felinics/memoh/v2/domains/_template/internal/ports"
	"github.com/felinics/memoh/v2/domains/_template/internal/transport"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/rpckit/rpckittest"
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
	h := transport.NewHandler(svc)
	srv := rpckittest.NewEdgeServer(
		t,
		func(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
			h.RegisterAdmin(reg, router)
		},
		rpckittest.WithPlane(commonv1.Plane_PLANE_STAFF),
		rpckittest.WithHeaderAuth(httpkit.HeaderAuthorization, map[string]authctx.AuthContext{
			"Bearer customer": authctxtest.Customer(actorID, teamID, public.DefaultOwnerPermissions()...),
			"Bearer staff":    authctxtest.Staff(uuid.NewV7(), string(authctx.StaffReadOnly), authctx.StaffReadOnly),
		}),
	)
	client := templateadminv1connect.NewTemplateServiceClient(srv.Client(), srv.URL())

	// Unauthenticated call fails closed.
	_, err := client.ListItems(t.Context(), connect.NewRequest(&templateadminv1.ListItemsRequest{
		Limit:  15,
		Reason: "support inspection",
	}))
	rpckittest.RequireCode(t, err, connect.CodeUnauthenticated, "")

	// Customer principal fails closed on staff RPC.
	custReq := connect.NewRequest(&templateadminv1.ListItemsRequest{
		Limit:  15,
		Reason: "support inspection",
	})
	custReq.Header().Set(httpkit.HeaderAuthorization, "Bearer customer")
	_, err = client.ListItems(t.Context(), custReq)
	rpckittest.RequireCode(t, err, connect.CodePermissionDenied, "")

	// Staff principal succeeds and forwards team_id, query, limit, page_token, reason.
	staffReq := connect.NewRequest(&templateadminv1.ListItemsRequest{
		TeamId:    teamID.String(),
		Query:     "Visible",
		Limit:     15,
		PageToken: "prev-cursor-token",
		Reason:    "support inspection",
	})
	staffReq.Header().Set(httpkit.HeaderAuthorization, "Bearer staff")
	rawResp, err := client.ListItems(t.Context(), staffReq)
	resp := rpckittest.Must(t, rawResp, err)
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
	if resp.GetNextPageToken() != "next-cursor-token" {
		t.Fatalf("next_page_token = %q, want %q", resp.GetNextPageToken(), "next-cursor-token")
	}
	if len(resp.GetItems()) != 1 || resp.GetItems()[0].GetId() != itemID.String() || resp.GetItems()[0].GetName() != "Admin Visible Item" {
		t.Fatalf("unexpected ListItems response: %+v", resp)
	}
}
