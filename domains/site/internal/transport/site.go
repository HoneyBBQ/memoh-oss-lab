package transport

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"connectrpc.com/connect"

	sitev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1/sitev1connect"
	"github.com/felinics/memoh/v2/domains/site/internal/ports"
	sitepub "github.com/felinics/memoh/v2/domains/site/public"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const servicePublicName = "SiteService"

var _ sitev1connect.SiteServiceHandler = (*Handler)(nil)

// Handler exposes SiteService over ConnectRPC on the customer-facing plane.
type Handler struct {
	svc ports.MetaService
}

// NewHandler constructs a SiteService ConnectRPC handler backed by svc.
func NewHandler(svc ports.MetaService) *Handler {
	return &Handler{svc: svc}
}

// RegisterPublic mounts memoh.site.v1.SiteService onto reg and router.
func (h *Handler) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	sd := sitev1.File_memoh_site_v1_site_proto.Services().ByName(servicePublicName)
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return sitev1connect.NewSiteServiceHandler(h, opts...)
	})
}

// GetSiteMeta returns public deployment edition, optional cell identifier, capabilities, locales, and error tracking config.
func (h *Handler) GetSiteMeta(
	ctx context.Context,
	_ *connect.Request[sitev1.GetSiteMetaRequest],
) (*connect.Response[sitev1.GetSiteMetaResponse], error) {
	meta, err := h.svc.GetSiteMeta(ctx)
	if err != nil {
		return nil, err
	}
	resp := &sitev1.GetSiteMetaResponse{
		Edition: meta.Edition,
		CellId:  meta.CellID,
		Capabilities: &sitev1.SiteCapabilities{
			WaitlistEnabled:   meta.Capabilities.WaitlistEnabled,
			AuthMethods:       slices.Clone(meta.Capabilities.AuthMethods),
			Features:          slices.Clone(meta.Capabilities.Features),
			TenancyMode:       toProtoTenancyMode(meta.Capabilities.TenancyMode),
			AdmissionMode:     toProtoAdmissionMode(meta.Capabilities.AdmissionMode),
			NeedsInitialSetup: meta.Capabilities.NeedsInitialSetup,
		},
		DefaultLocale:    meta.DefaultLocale,
		SupportedLocales: slices.Clone(meta.SupportedLocales),
	}
	if meta.ErrorTracking != nil && strings.TrimSpace(meta.ErrorTracking.DSN) != "" {
		resp.ErrorTracking = &sitev1.ErrorTrackingConfig{
			Dsn:         meta.ErrorTracking.DSN,
			Environment: meta.ErrorTracking.Environment,
			Release:     meta.ErrorTracking.Release,
			SampleRate:  meta.ErrorTracking.SampleRate,
		}
	}
	return connect.NewResponse(resp), nil
}

func toProtoTenancyMode(mode sitepub.TenancyMode) sitev1.TenancyMode {
	switch mode {
	case sitepub.TenancyModeSingle:
		return sitev1.TenancyMode_TENANCY_MODE_SINGLE
	case sitepub.TenancyModeMulti:
		return sitev1.TenancyMode_TENANCY_MODE_MULTI
	default:
		return sitev1.TenancyMode_TENANCY_MODE_UNSPECIFIED
	}
}

func toProtoAdmissionMode(mode sitepub.AdmissionMode) sitev1.AdmissionMode {
	switch mode {
	case sitepub.AdmissionModeOpen:
		return sitev1.AdmissionMode_ADMISSION_MODE_OPEN
	case sitepub.AdmissionModeInviteOnly:
		return sitev1.AdmissionMode_ADMISSION_MODE_INVITE_ONLY
	case sitepub.AdmissionModeWaitlist:
		return sitev1.AdmissionMode_ADMISSION_MODE_WAITLIST
	default:
		return sitev1.AdmissionMode_ADMISSION_MODE_UNSPECIFIED
	}
}
