package transport

import (
	"context"
	"strings"

	"connectrpc.com/connect"

	iamauthzv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/authz/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/authz/v1/iamauthzv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
)

var _ iamauthzv1connect.AuthzServiceHandler = (*AuthzHandler)(nil)

// AuthzHandler serves :19090 H2C memoh.iam.authz.v1.AuthzService RPCs.
type AuthzHandler struct {
	svc AuthzService
}

// ResolveAccess verifies a bearer credential and optional team scope on the internal plane.
func (h *AuthzHandler) ResolveAccess(
	ctx context.Context,
	req *connect.Request[iamauthzv1.ResolveAccessRequest],
) (*connect.Response[iamauthzv1.ResolveAccessResponse], error) {
	var (
		teamID       public.TeamID
		teamSupplied bool
	)
	if rawTeamID := strings.TrimSpace(req.Msg.GetTeamId()); rawTeamID != "" {
		parsed, err := parseTeamIDParam(rawTeamID)
		if err != nil {
			return nil, err
		}
		teamID = parsed
		teamSupplied = true
	}
	res, err := h.svc.ResolveAccess(ctx, ports.ResolveAccessInput{
		BearerToken:         req.Msg.GetBearerToken(),
		CredentialKind:      req.Msg.GetCredentialKind(),
		TeamID:              teamID,
		TeamSupplied:        teamSupplied,
		RequiredPermissions: req.Msg.GetRequiredPermissions(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamauthzv1.ResolveAccessResponse{
		Valid:           res.Valid,
		Allowed:         res.Allowed,
		Plane:           string(res.Plane),
		CredentialKind:  string(res.CredentialKind),
		CredentialId:    res.CredentialID,
		ActorId:         res.ActorID,
		TeamId:          res.TeamID,
		UserStatus:      res.UserStatus,
		TeamStatus:      res.TeamStatus,
		Permissions:     res.Permissions,
		CacheTtlSeconds: res.CacheTTLSeconds,
	}), nil
}
