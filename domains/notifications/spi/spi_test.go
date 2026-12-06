package spi_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

type stubEmailProvider struct {
	id string
}

type stubFeedbackRecorder struct {
	received []notifspi.DeliveryFeedback
}

func (p stubEmailProvider) Send(_ context.Context, _ notifspi.OutboundEmail) (string, error) {
	return p.id, nil
}

func (r *stubFeedbackRecorder) RecordDeliveryFeedback(_ context.Context, fb notifspi.DeliveryFeedback) error {
	r.received = append(r.received, fb)
	return nil
}

func TestEmailProviderRegistry(t *testing.T) {
	t.Parallel()

	reg := notifspi.NewEmailProviderRegistry()
	if err := reg.Register("SMTP", func(_ context.Context, _ map[string]any) (notifspi.EmailProvider, error) {
		return stubEmailProvider{id: "smtp-1"}, nil
	}); err != nil {
		t.Fatalf("Register smtp failed: %v", err)
	}
	if err := reg.Register("webhook-provider", func(_ context.Context, _ map[string]any) (notifspi.EmailProvider, error) {
		return stubEmailProvider{id: "webhook-provider-1"}, nil
	}); err != nil {
		t.Fatalf("Register webhook-provider failed: %v", err)
	}
	if err := reg.Register("smtp", func(_ context.Context, _ map[string]any) (notifspi.EmailProvider, error) {
		return stubEmailProvider{}, nil
	}); !errors.Is(err, notifspi.ErrDuplicateEmailProvider) {
		t.Fatalf("expected ErrDuplicateEmailProvider, got %v", err)
	}
	if !slices.Equal(reg.Drivers(), []string{"smtp", "webhook-provider"}) {
		t.Fatalf("Drivers() = %v, want [smtp webhook-provider]", reg.Drivers())
	}
	if !reg.Has("SMTP") || reg.Has("postmark") {
		t.Fatal("unexpected Has result")
	}

	prov, err := reg.Build(t.Context(), "smtp", nil)
	if err != nil {
		t.Fatalf("Build smtp failed: %v", err)
	}
	msgID, err := prov.Send(t.Context(), notifspi.OutboundEmail{To: "user@example.com"})
	if err != nil || msgID != "smtp-1" {
		t.Fatalf("Send = (%q, %v), want (smtp-1, nil)", msgID, err)
	}
	if _, err := reg.Build(t.Context(), "unknown", nil); !errors.Is(err, notifspi.ErrUnknownEmailProvider) {
		t.Fatalf("expected ErrUnknownEmailProvider, got %v", err)
	}
}

func TestTemplateAndCategoryRegistries(t *testing.T) {
	t.Parallel()

	type demoPayload struct {
		Name string `json:"name"`
	}

	tplFS := fstest.MapFS{"en-US/demo.txt": {Data: []byte("hello")}}
	tplReg, err := notifspi.NewTemplateRegistry(
		notifspi.TemplateSpec{
			ID:      "demo.welcome.v1",
			Channel: notifspi.TemplateChannelEmail,
			FS:      tplFS,
			DecodeJSON: func(raw []byte) (any, error) {
				var p demoPayload
				return p, json.Unmarshal(raw, &p)
			},
			Render: func(_ string, payload any) (notifspi.RenderedTemplate, error) {
				p, ok := payload.(demoPayload)
				if !ok {
					return notifspi.RenderedTemplate{}, errors.New("invalid demo payload")
				}
				return notifspi.RenderedTemplate{Subject: "Welcome " + p.Name, TextBody: "Hi " + p.Name}, nil
			},
		},
		notifspi.TemplateSpec{
			ID:      "inbox.demo.v1",
			Channel: notifspi.TemplateChannelInbox,
			DecodeJSON: func(raw []byte) (any, error) {
				return string(raw), nil
			},
			Render: func(_ string, payload any) (notifspi.RenderedTemplate, error) {
				body, ok := payload.(string)
				if !ok {
					return notifspi.RenderedTemplate{}, errors.New("invalid inbox payload")
				}
				return notifspi.RenderedTemplate{Title: "Demo", TextBody: body}, nil
			},
		},
	)
	if err != nil {
		t.Fatalf("NewTemplateRegistry failed: %v", err)
	}
	if dupErr := tplReg.Register(notifspi.TemplateSpec{ID: "demo.welcome.v1", Channel: notifspi.TemplateChannelEmail, DecodeJSON: func([]byte) (any, error) { return struct{}{}, nil }, Render: func(string, any) (notifspi.RenderedTemplate, error) { return notifspi.RenderedTemplate{}, nil }}); !errors.Is(dupErr, notifspi.ErrDuplicateTemplate) {
		t.Fatalf("expected ErrDuplicateTemplate, got %v", dupErr)
	}
	spec, ok := tplReg.Lookup("demo.welcome.v1")
	if !ok {
		t.Fatal("expected demo.welcome.v1 to be registered")
	}
	decoded, err := spec.DecodeJSON([]byte(`{"name":"Ada"}`))
	if err != nil {
		t.Fatalf("DecodeJSON failed: %v", err)
	}
	rendered, err := spec.Render("en-US", decoded)
	if err != nil || rendered.Subject != "Welcome Ada" {
		t.Fatalf("Render = (%+v, %v)", rendered, err)
	}
	if emailSpecs := tplReg.List(notifspi.TemplateChannelEmail); len(emailSpecs) != 1 || emailSpecs[0].ID != "demo.welcome.v1" {
		t.Fatalf("List(EMAIL) = %+v", emailSpecs)
	}
	if allSpecs := tplReg.List(""); len(allSpecs) != 2 {
		t.Fatalf("List(all) len = %d, want 2", len(allSpecs))
	}

	catReg, err := notifspi.NewCategoryRegistry(
		notifspi.CategorySpec{Category: notifpub.CategorySecurity, Mandatory: true, DefaultEmailEnabled: true, DefaultInAppEnabled: true},
		notifspi.CategorySpec{Category: "custom_alerts", Mandatory: false, DefaultEmailEnabled: false, DefaultInAppEnabled: true},
	)
	if err != nil {
		t.Fatalf("NewCategoryRegistry failed: %v", err)
	}
	if !catReg.IsMandatory(notifpub.CategorySecurity) || catReg.IsMandatory("CUSTOM_ALERTS") {
		t.Fatal("unexpected IsMandatory results")
	}
	if !catReg.Valid("custom_alerts") || catReg.Valid("UNKNOWN") {
		t.Fatal("unexpected Valid results")
	}
}

func TestTemplatePackValidateAndMergeExtensions(t *testing.T) {
	t.Parallel()

	pack := notifspi.TemplatePack{
		Name:             "ext-pack",
		FS:               fstest.MapFS{"en-US/a.txt": {Data: []byte("ok")}},
		EmailTemplateIDs: []string{"ext.notice.v1"},
	}
	if err := pack.Validate(); err != nil {
		t.Fatalf("Validate valid pack failed: %v", err)
	}
	if err := (notifspi.TemplatePack{Name: "missing-fs"}).Validate(); !errors.Is(err, notifspi.ErrInvalidTemplatePack) {
		t.Fatalf("expected ErrInvalidTemplatePack for nil FS, got %v", err)
	}
	if err := (notifspi.TemplatePack{
		Name:             "catalog-only-with-ids",
		CatalogFS:        fstest.MapFS{"locales/en-US.json": {Data: []byte(`{"k":"v"}`)}},
		EmailTemplateIDs: []string{"ext.missing.v1"},
	}).Validate(); !errors.Is(err, notifspi.ErrInvalidTemplatePack) {
		t.Fatalf("expected ErrInvalidTemplatePack when EmailTemplateIDs declared without TemplatesFS/FS, got %v", err)
	}

	catalogOnlyPack := notifspi.TemplatePack{
		Name:       "catalog-only-pack",
		CatalogFS:  fstest.MapFS{"locales/en-US.json": {Data: []byte(`{"brand.tagline":"Hello"}`)}},
		CatalogDir: "locales",
	}
	if err := catalogOnlyPack.Validate(); err != nil {
		t.Fatalf("Validate catalog-only pack failed: %v", err)
	}

	compiledPack := notifspi.TemplatePack{
		Name:             "compiled-pack",
		TemplatesFS:      fstest.MapFS{"dist/ext.notice.v1.html.tmpl": {Data: []byte("<p>hi</p>")}},
		TemplatesDir:     "dist",
		CatalogFS:        fstest.MapFS{"locales/en-US.json": {Data: []byte(`{"ext.title":"Notice"}`)}},
		CatalogDir:       "locales",
		EmailTemplateIDs: []string{"ext.notice.v1"},
	}
	if err := compiledPack.Validate(); err != nil {
		t.Fatalf("Validate compiled pack failed: %v", err)
	}
	if compiledPack.EffectiveTemplatesFS() == nil {
		t.Fatal("expected non-nil EffectiveTemplatesFS")
	}

	auditor := authctx.NewDefaultAdminAuditor()
	ext := notifspi.MergeExtensions(
		notifspi.Extension{
			TemplatePacks: []notifspi.TemplatePack{pack},
			Brand: &notifspi.BrandConfig{
				AppName:     "Acme",
				LogoURL:     "https://acme.example.com/logo.png",
				LegalNotice: "Acme Corp.",
			},
			EmailProvider: stubEmailProvider{id: "first"},
			EmailProviderFactories: map[string]notifspi.EmailProviderFactory{
				"SMTP": func(context.Context, map[string]any) (notifspi.EmailProvider, error) {
					return stubEmailProvider{id: "smtp"}, nil
				},
			},
		},
		notifspi.Extension{
			TemplatePacks:   []notifspi.TemplatePack{compiledPack},
			ExtraCategories: []notifspi.CategorySpec{{Category: "EXT_NOTICE"}},
			Brand: &notifspi.BrandConfig{
				AddressLine: "123 Market St",
				FooterLinks: []notifspi.BrandLink{{Label: "Docs", URL: "https://docs.acme.example.com"}},
			},
			EmailProvider: stubEmailProvider{id: "second"},
			StaffAuditor:  auditor,
		},
	)
	if len(ext.TemplatePacks) != 2 || len(ext.ExtraCategories) != 1 || ext.StaffAuditor == nil || ext.Brand == nil {
		t.Fatalf("unexpected merged extension: %+v", ext)
	}
	if ext.Brand.AppName != "Acme" || ext.Brand.AddressLine != "123 Market St" || len(ext.Brand.FooterLinks) != 1 {
		t.Fatalf("unexpected merged extension brand: %+v", ext.Brand)
	}
	if id, _ := ext.EmailProvider.Send(t.Context(), notifspi.OutboundEmail{}); id != "second" {
		t.Fatalf("EmailProvider = %q, want second", id)
	}
	if _, ok := ext.EmailProviderFactories["smtp"]; !ok {
		t.Fatal("expected normalized smtp factory in merged extension")
	}
}

func TestBrandConfigNormalizeMergeAndValidate(t *testing.T) {
	t.Parallel()

	def := notifspi.DefaultBrandConfig().Normalize()
	if def.AppName != notifspi.DefaultBrandAppName {
		t.Fatalf("AppName = %q, want %q", def.AppName, notifspi.DefaultBrandAppName)
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("DefaultBrandConfig().Validate() failed: %v", err)
	}

	custom := def.Merge(notifspi.BrandConfig{
		AppName:     "Acme Workspace",
		LogoURL:     "https://acme.example.com/logo.png",
		AppURL:      "https://acme.example.com",
		Tagline:     "Self-hosted team workspace",
		LegalNotice: "Acme Inc.",
		AddressLine: "100 Main St",
		FooterLinks: []notifspi.BrandLink{
			{LabelKey: "footer.docs", Label: "Docs", URL: "https://docs.acme.example.com"},
		},
	}).Normalize()
	if custom.AppDomain != "acme.example.com" || custom.LogoWidth != 40 || custom.LogoHeight != 35 {
		t.Fatalf("unexpected normalized brand defaults: %+v", custom)
	}
	if err := custom.Validate(); err != nil {
		t.Fatalf("custom BrandConfig.Validate() failed: %v", err)
	}

	for _, bad := range []notifspi.BrandConfig{
		{AppName: "Bad\r\nName"},
		{LogoURL: "javascript:alert(1)"},
		{AppURL: "ftp://acme.example.com"},
		{LogoWidth: -1},
		{SupportEmail: "not-an-email"},
		{FooterLinks: []notifspi.BrandLink{{URL: "https://acme.example.com"}}},
		{FooterLinks: []notifspi.BrandLink{{Label: "Docs", URL: "javascript:void(0)"}}},
	} {
		if err := bad.Validate(); !errors.Is(err, notifspi.ErrInvalidBrandConfig) {
			t.Errorf("expected ErrInvalidBrandConfig for %+v, got %v", bad, err)
		}
	}
}

func TestDeliveryFeedbackRecorderContract(t *testing.T) {
	t.Parallel()

	var recorder notifspi.DeliveryFeedbackRecorder = &stubFeedbackRecorder{}
	at := time.Date(2026, 12, 3, 18, 0, 0, 0, time.UTC)
	fb := notifspi.DeliveryFeedback{
		Provider:          "webhook-provider",
		ProviderMessageID: "msg_123",
		RecipientEmail:    "user@example.com",
		Status:            notifpub.DeliveryBounced,
		HardBounce:        true,
		ErrorCode:         "hard_bounce",
		OccurredAt:        at,
	}
	if err := recorder.RecordDeliveryFeedback(t.Context(), fb); err != nil {
		t.Fatalf("RecordDeliveryFeedback failed: %v", err)
	}
	stub, _ := recorder.(*stubFeedbackRecorder)
	if len(stub.received) != 1 || stub.received[0] != fb {
		t.Fatalf("received feedback = %+v, want [%+v]", stub.received, fb)
	}
}
