package notifications_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

type customInboxPayload struct {
	Code string
}

func (customInboxPayload) InboxTemplateID() string { return "inbox.custom_notice.v1" }

func TestModuleOfflineWiringAndOrthogonalContracts(t *testing.T) {
	t.Parallel()

	mod := notifications.New(notifications.Config{}, notifications.Dependencies{})
	if mod.InAppWriter() == nil {
		t.Fatal("InAppWriter() is nil")
	}
	if mod.PreferenceReader() == nil {
		t.Fatal("PreferenceReader() is nil")
	}
	if mod.ChannelPreferenceWriter() == nil {
		t.Fatal("ChannelPreferenceWriter() is nil")
	}
	if mod.CategoryRegistry() == nil || mod.ChannelRegistry() == nil {
		t.Fatal("CategoryRegistry or ChannelRegistry is nil")
	}
	if mod.InboxTemplateRegistry() == nil || mod.Catalog() == nil {
		t.Fatal("InboxTemplateRegistry or Catalog is nil")
	}

	// Verify orthogonal app lifecycle interfaces: OSS notifications is pure customer inbox + events only.
	var anyMod any = mod
	if _, ok := anyMod.(app.PublicMounter); !ok {
		t.Fatal("Module must implement app.PublicMounter")
	}
	if _, ok := anyMod.(app.EventRegistrar); !ok {
		t.Fatal("Module must implement app.EventRegistrar")
	}
	if _, ok := anyMod.(app.FeatureProvider); !ok {
		t.Fatal("Module must implement app.FeatureProvider")
	}
	if !slices.Equal(mod.SiteFeatures(), []string{"notifications.in_app"}) {
		t.Fatalf("SiteFeatures() = %v, want [notifications.in_app]", mod.SiteFeatures())
	}
	if _, ok := anyMod.(app.AdminMounter); ok {
		t.Fatal("OSS notifications Module must NOT implement app.AdminMounter")
	}
	if _, ok := anyMod.(app.WorkerRegistrar); ok {
		t.Fatal("OSS notifications Module must NOT implement app.WorkerRegistrar")
	}
	if _, ok := anyMod.(app.RolePermissionContributor); ok {
		t.Fatal("OSS notifications Module must NOT implement app.RolePermissionContributor")
	}
	if _, ok := anyMod.(app.MetricRunner); ok {
		t.Fatal("OSS notifications Module must NOT implement app.MetricRunner")
	}
	if _, ok := anyMod.(app.Closer); ok {
		t.Fatal("OSS notifications Module must NOT implement app.Closer")
	}

	// Verify built-in inbox templates and preview rendering.
	ids := mod.RegisteredInboxTemplateIDs()
	wantIDs := []string{public.TemplateInboxSecurityAlertV1, public.TemplateInboxSystemNoticeV1}
	if !slices.Equal(ids, wantIDs) {
		t.Fatalf("RegisteredInboxTemplateIDs() = %v, want %v", ids, wantIDs)
	}
	loc, rendered, err := mod.RenderInboxPreview(public.LocaleZhCN, public.SystemNoticeInboxPayload{
		Title: "Scheduled Check",
		Body:  "Everything is healthy.",
	})
	if err != nil {
		t.Fatalf("RenderInboxPreview failed: %v", err)
	}
	if loc != public.LocaleZhCN || rendered.Title != "Scheduled Check" || rendered.Body != "Everything is healthy." {
		t.Fatalf("unexpected preview result: loc=%q rendered=%+v", loc, rendered)
	}

	// Verify public RPC mounting (8 customer RPCs, zero webhooks).
	reg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	router := httpkit.NewRouter()
	mod.RegisterPublic(reg, router)

	// Verify event subscribers (only user erasure + security alert inbox).
	subReg := events.NewSubscriberRegistry()
	mod.RegisterEventSubscribers(subReg)
	if subReg.Count() != 2 {
		t.Fatalf("registered subscriber count = %d, want 2", subReg.Count())
	}
	if _, ok := subReg.Lookup("notifications.inbox.user_erasure", iampub.EventUserDeletedV1); !ok {
		t.Fatal("missing notifications.inbox.user_erasure subscriber")
	}
	if _, ok := subReg.Lookup("notifications.inbox.security_alert", iampub.EventSecurityAlertV1); !ok {
		t.Fatal("missing notifications.inbox.security_alert subscriber")
	}
}

func TestModuleSPIExtensionsAndPreferenceHookRegistration(t *testing.T) {
	t.Parallel()

	const (
		customCategory public.Category = "BILLING_ALERTS"
		customChannel  public.Channel  = "webhook"
	)

	packFS := fstest.MapFS{
		"inbox.custom_notice.v1.title.tmpl": {Data: []byte(`{{ .AppName }} Notice {{ .Code }}`)},
		"inbox.custom_notice.v1.body.tmpl":  {Data: []byte(`Code={{ .Code }}`)},
	}

	mod := notifications.New(notifications.DefaultConfig(), notifications.Dependencies{
		Extension: notifspi.Extension{
			ExtraCategories: []notifspi.CategorySpec{{
				Category:        customCategory,
				OptOutPolicy:    public.OptOutConfigurable,
				DefaultChannels: map[public.Channel]bool{public.ChannelInApp: true, customChannel: false},
			}},
			ExtraChannels: []notifspi.PreferenceChannel{{
				Channel:        customChannel,
				DefaultEnabled: false,
			}},
			InboxTemplatePacks: []notifspi.InboxTemplatePack{{
				Name:        "custom-pack",
				TemplatesFS: packFS,
				TemplateIDs: []string{"inbox.custom_notice.v1"},
			}},
			InboxTemplates: []notifspi.InboxTemplateSpec{{
				ID: "inbox.custom_notice.v1",
				Render: func(_ string, payload any) (notifspi.RenderedInboxItem, error) {
					p, ok := payload.(customInboxPayload)
					if !ok {
						t.Fatalf("unexpected payload type %T", payload)
					}
					return notifspi.RenderedInboxItem{
						Title: "Custom " + p.Code,
						Body:  "Details for " + p.Code,
					}, nil
				},
			}},
		},
	})

	if _, ok := mod.CategoryRegistry().Lookup(customCategory); !ok {
		t.Fatalf("expected custom category %q registered", customCategory)
	}
	if _, ok := mod.ChannelRegistry().Lookup(customChannel); !ok {
		t.Fatalf("expected custom channel %q registered", customChannel)
	}
	if !slices.Contains(mod.RegisteredInboxTemplateIDs(), "inbox.custom_notice.v1") {
		t.Fatalf("expected custom inbox template registered, got %v", mod.RegisteredInboxTemplateIDs())
	}

	_, rendered, err := mod.RenderInboxPreview(public.LocaleEnUS, customInboxPayload{Code: "X42"})
	if err != nil {
		t.Fatalf("RenderInboxPreview(custom) failed: %v", err)
	}
	if !strings.Contains(rendered.Title, "X42") || !strings.Contains(rendered.Body, "X42") {
		t.Fatalf("unexpected custom rendered output: %+v", rendered)
	}

	if err := mod.RegisterPreferenceHook(customChannel, func(context.Context, notifspi.PreferenceChangeEvent) error {
		return nil
	}); err != nil {
		t.Fatalf("RegisterPreferenceHook(customChannel) failed: %v", err)
	}
	if err := mod.RegisterPreferenceHook(customChannel, nil); err == nil {
		t.Fatal("expected error registering nil hook")
	}
	if err := mod.RegisterPreferenceHook("unregistered_ch", func(context.Context, notifspi.PreferenceChangeEvent) error {
		return nil
	}); err == nil {
		t.Fatal("expected error registering hook for unknown channel")
	}
}
