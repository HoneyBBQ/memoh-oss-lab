package transport

import (
	"context"
	"time"

	"connectrpc.com/connect"

	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam/public"
)

var _ iamv1connect.CredentialServiceHandler = (*CredentialHandler)(nil)

// CredentialHandler serves customer-plane CredentialService RPCs.
type CredentialHandler struct {
	svc CredentialService
}

// CreateTeamAPIKey issues a scoped key for the selected team.
func (h *CredentialHandler) CreateTeamAPIKey(ctx context.Context, req *connect.Request[iamv1.CreateTeamAPIKeyRequest]) (*connect.Response[iamv1.CreateTeamAPIKeyResponse], error) {
	actor, err := keyMutationActor(ctx)
	if err != nil {
		return nil, err
	}
	var expiry *time.Time
	if exp, ok, expErr := optionalExpiry(req.Msg.GetExpiresAt()); expErr != nil {
		return nil, expErr
	} else if ok {
		expiry = &exp
	}
	metadata := public.CreateCredentialInput{
		Name:        req.Msg.GetName(),
		Scopes:      req.Msg.GetScopes(),
		Environment: req.Msg.GetEnvironment(),
		ExpiresAt:   expiry,
	}
	out, err := h.svc.CreateTeamAPIKey(ctx, public.CreateTeamAPIKeyInput{
		TeamActor:             actor,
		CreateCredentialInput: metadata,
	})
	if err != nil {
		return nil, err
	}
	return sensitiveResponse(&iamv1.CreateTeamAPIKeyResponse{Key: toProtoTeamKey(out.Key), RawKey: out.Token}), nil
}

// ListTeamAPIKeys returns filtered, keyset-paginated team key metadata without raw credentials.
func (h *CredentialHandler) ListTeamAPIKeys(ctx context.Context, req *connect.Request[iamv1.ListTeamAPIKeysRequest]) (*connect.Response[iamv1.ListTeamAPIKeysResponse], error) {
	actor, err := teamActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.svc.ListTeamAPIKeys(ctx, public.ListTeamAPIKeysInput{
		TeamActor:   actor,
		Statuses:    req.Msg.GetStatuses(),
		Environment: req.Msg.GetEnvironment(),
		Query:       req.Msg.GetQuery(),
		Limit:       req.Msg.GetLimit(),
		PageToken:   req.Msg.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.ListTeamAPIKeysResponse{
		Items:         mapItems(out.Items, toProtoTeamKey),
		NextPageToken: out.NextPageToken,
	}), nil
}

// RotateTeamAPIKey issues a successor credential for a key in the selected team.
func (h *CredentialHandler) RotateTeamAPIKey(ctx context.Context, req *connect.Request[iamv1.RotateTeamAPIKeyRequest]) (*connect.Response[iamv1.RotateTeamAPIKeyResponse], error) {
	actor, err := keyMutationActor(ctx)
	if err != nil {
		return nil, err
	}
	rotation, err := rotationInput(req.Msg.GetKeyId(), "key_id", req.Msg.GraceSeconds != nil, req.Msg.GetGraceSeconds())
	if err != nil {
		return nil, err
	}
	out, err := h.svc.RotateTeamAPIKey(ctx, actor, rotation)
	if err != nil {
		return nil, err
	}
	return sensitiveResponse(&iamv1.RotateTeamAPIKeyResponse{Key: toProtoTeamKey(out.Key), RawKey: out.Token}), nil
}

// RevokeTeamAPIKey disables a key in the selected team.
func (h *CredentialHandler) RevokeTeamAPIKey(ctx context.Context, req *connect.Request[iamv1.RevokeTeamAPIKeyRequest]) (*connect.Response[iamv1.RevokeTeamAPIKeyResponse], error) {
	actor, err := keyMutationActor(ctx)
	if err != nil {
		return nil, err
	}
	id, err := parseID(req.Msg.GetKeyId(), "key_id")
	if err != nil {
		return nil, err
	}
	if err := h.svc.RevokeTeamAPIKey(ctx, actor, id); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.RevokeTeamAPIKeyResponse{}), nil
}

// CreatePersonalAccessToken issues an expiring token for the current user.
func (h *CredentialHandler) CreatePersonalAccessToken(ctx context.Context, req *connect.Request[iamv1.CreatePersonalAccessTokenRequest]) (*connect.Response[iamv1.CreatePersonalAccessTokenResponse], error) {
	var expiry *time.Time
	if exp, ok, expErr := optionalExpiry(req.Msg.GetExpiresAt()); expErr != nil {
		return nil, expErr
	} else if ok {
		expiry = &exp
	}
	scopedTeam, err := optionalTeamPtr(req.Msg.GetScopedTeamId())
	if err != nil {
		return nil, err
	}
	metadata := public.CreateCredentialInput{
		Name:        req.Msg.GetName(),
		Scopes:      req.Msg.GetScopes(),
		Environment: req.Msg.GetEnvironment(),
		ExpiresAt:   expiry,
	}
	out, err := h.svc.CreatePersonalAccessToken(ctx, public.CreatePersonalAccessTokenInput{
		UserID:                userActor(ctx),
		ScopedTeamID:          scopedTeam,
		CreateCredentialInput: metadata,
	})
	if err != nil {
		return nil, err
	}
	return sensitiveResponse(&iamv1.CreatePersonalAccessTokenResponse{Token: toProtoPAT(out.PAT), RawToken: out.Token}), nil
}

// ListPersonalAccessTokens returns filtered, keyset-paginated token metadata for the current user.
func (h *CredentialHandler) ListPersonalAccessTokens(ctx context.Context, req *connect.Request[iamv1.ListPersonalAccessTokensRequest]) (*connect.Response[iamv1.ListPersonalAccessTokensResponse], error) {
	scopedTeam, err := optionalTeamPtr(req.Msg.GetScopedTeamId())
	if err != nil {
		return nil, err
	}
	out, err := h.svc.ListPersonalAccessTokens(ctx, public.ListPersonalAccessTokensInput{
		UserID:       userActor(ctx),
		Statuses:     req.Msg.GetStatuses(),
		Environment:  req.Msg.GetEnvironment(),
		ScopedTeamID: scopedTeam,
		Query:        req.Msg.GetQuery(),
		Limit:        req.Msg.GetLimit(),
		PageToken:    req.Msg.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.ListPersonalAccessTokensResponse{
		Items:         mapItems(out.Items, toProtoPAT),
		NextPageToken: out.NextPageToken,
	}), nil
}

// RotatePersonalAccessToken issues a successor for a token owned by the current user.
func (h *CredentialHandler) RotatePersonalAccessToken(ctx context.Context, req *connect.Request[iamv1.RotatePersonalAccessTokenRequest]) (*connect.Response[iamv1.RotatePersonalAccessTokenResponse], error) {
	rotation, err := rotationInput(req.Msg.GetTokenId(), "token_id", req.Msg.GraceSeconds != nil, req.Msg.GetGraceSeconds())
	if err != nil {
		return nil, err
	}
	out, err := h.svc.RotatePersonalAccessToken(ctx, userActor(ctx), rotation)
	if err != nil {
		return nil, err
	}
	return sensitiveResponse(&iamv1.RotatePersonalAccessTokenResponse{Token: toProtoPAT(out.PAT), RawToken: out.Token}), nil
}

// RevokePersonalAccessToken disables a token owned by the current user.
func (h *CredentialHandler) RevokePersonalAccessToken(ctx context.Context, req *connect.Request[iamv1.RevokePersonalAccessTokenRequest]) (*connect.Response[iamv1.RevokePersonalAccessTokenResponse], error) {
	id, err := parseID(req.Msg.GetTokenId(), "token_id")
	if err != nil {
		return nil, err
	}
	if err := h.svc.RevokePersonalAccessToken(ctx, userActor(ctx), id); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.RevokePersonalAccessTokenResponse{}), nil
}
