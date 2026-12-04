package notifications_test

import (
	"context"
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

type stubCustomProvider struct {
	called bool
}

type customExtPayload struct {
	Note string `json:"note"`
}

func (p *stubCustomProvider) Send(_ context.Context, _ notifspi.OutboundEmail) (string, error) {
	p.called = true
	return "custom_msg_1", nil
}

func (customExtPayload) TemplateID() string { return "ext.notice.v1" }

func TestOfflineModuleWiringPlanesWorkersEventsAndPermissions(t *testing.T) {
	t.Parallel()

	cfg := notifications.DefaultConfig()
	mod := notifications.New(cfg, notifications.Dependencies{})
	if mod.CriticalDispatcher() == nil || mod.DefaultDispatcher() == nil || mod.InAppWriter() == nil || mod.DeliveryFeedbackRecorder() == nil {
		t.Fatal("expected non-nil CriticalDispatcher, DefaultDispatcher, InAppWriter, and DeliveryFeedbackRecorder")
	}

	// Verify kernel/app Container integration.
	container := app.NewContainer()
	container.Add(mod)

	pubReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	pubRouter := httpkit.NewRouter()
	adminReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF)
	adminRouter := httpkit.NewRouter()
	workerReg := jobs.NewRegistry()
	evReg := events.NewSubscriberRegistry()

	container.MountPublic(pubReg, pubRouter)
	container.MountAdmin(adminReg, adminRouter)
	container.RegisterWorkers(workerReg)
	container.RegisterEventSubscribers(evReg)

	for _, pair := range [][2]string{
		{"notifications.user_erasure", iampub.EventUserDeletedV1},
		{"notifications.user_created", iampub.EventUserCreatedV1},
		{"notifications.waitlist_approved", iampub.EventWaitlistApprovedV1},
		{"notifications.security_alert", iampub.EventSecurityAlertV1},
	} {
		if _, ok := evReg.Lookup(pair[0], pair[1]); !ok {
			t.Fatalf("expected subscriber %q for %q registered", pair[0], pair[1])
		}
	}

	if err := pubReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("pubReg.ValidateAllAnnotated failed: %v", err)
	}
	if err := adminReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("adminReg.ValidateAllAnnotated failed: %v", err)
	}
	if err := workerReg.Validate(10 * time.Minute); err != nil {
		t.Fatalf("workerReg.Validate failed: %v", err)
	}
	for _, q := range []string{notifpub.CriticalQueue, notifpub.DefaultQueue, jobs.QueueMaintenance} {
		if workerReg.Queues()[q] <= 0 {
			t.Fatalf("expected queue %q registered, got %+v", q, workerReg.Queues())
		}
	}
	if !slices.Contains(workerReg.PeriodicIDs(), "notifications.cleanup") {
		t.Fatalf("expected notifications.cleanup registered, got %v", workerReg.PeriodicIDs())
	}

	// Verify RolePermissions contribution.
	perms := container.RolePermissions()
	if !slices.Contains(perms.StaffRoles["OPS"], notifpub.PermStaffWrite) ||
		!slices.Contains(perms.StaffRoles["SUPERADMIN"], notifpub.PermStaffWrite) {
		t.Fatalf("expected OPS and SUPERADMIN to receive %q, got %+v", notifpub.PermStaffWrite, perms.StaffRoles)
	}

	// Offline wiring without secrets succeeds without panicking, and sealing fails closed.
	if _, prepErr := mod.CriticalDispatcher().PrepareCritical(t.Context(), notifpub.CriticalMessage{
		DedupKey:  "offline:otp:1",
		ToEmail:   "alice@example.com",
		Locale:    notifpub.LocaleEnUS,
		ExpiresAt: time.Now().UTC().Add(time.Minute),
		Payload:   notifpub.AuthOTPPayload{Code: crypto.NewBearer("123456"), ValidMinutes: 10},
	}); prepErr == nil {
		t.Fatal("expected PrepareCritical without configured keyring to fail closed")
	}

	if err := container.Close(); err != nil {
		t.Fatalf("container.Close failed: %v", err)
	}
}

func TestModuleExtensionSPIProviderTemplateAndCategory(t *testing.T) {
	t.Parallel()

	var factoryBuilt bool
	cfg := notifications.DefaultConfig()
	cfg.Provider = "acme_mail"
	cfg.ProviderConfig = map[string]any{"region": "us-east-1"}
	cfg.JobPayloadEncryptionKey = config.NewSecret("test-notifications-job-payload-key-0123")

	mod := notifications.New(cfg, notifications.Dependencies{
		Extension: notifspi.Extension{
			EmailProviderFactories: map[string]notifspi.EmailProviderFactory{
				"acme_mail": func(_ context.Context, raw map[string]any) (notifspi.EmailProvider, error) {
					if raw["region"] != "us-east-1" {
						t.Fatalf("unexpected rawConfig: %+v", raw)
					}
					factoryBuilt = true
					return &stubCustomProvider{}, nil
				},
			},
			ExtraCategories: []notifspi.CategorySpec{{
				Category:            notifpub.Category("CUSTOM_ALERT"),
				Mandatory:           false,
				DefaultEmailEnabled: true,
				DefaultInAppEnabled: true,
			}},
			Templates: []notifspi.TemplateSpec{{
				ID:      "ext.notice.v1",
				Channel: notifspi.TemplateChannelEmail,
				DecodeJSON: func(raw []byte) (any, error) {
					var p customExtPayload
					if err := json.Unmarshal(raw, &p); err != nil {
						return nil, err
					}
					return p, nil
				},
				Render: func(_ string, raw any) (notifspi.RenderedTemplate, error) {
					p, ok := raw.(customExtPayload)
					if !ok {
						return notifspi.RenderedTemplate{}, nil
					}
					return notifspi.RenderedTemplate{
						Subject:  "Notice: " + p.Note,
						TextBody: p.Note,
						HTMLBody: "<table><tr><td>" + p.Note + "</td></tr></table>",
					}, nil
				},
			}},
		},
	})
	if !factoryBuilt {
		t.Fatal("expected custom EmailProviderFactory to be invoked via EmailProviderRegistry")
	}

	// PrepareDefault validates BOTH the custom SPI category and custom SPI template end-to-end!
	item, err := mod.DefaultDispatcher().PrepareDefault(t.Context(), notifpub.DefaultEmailMessage{
		DedupKey: "ext:1",
		ToEmail:  "alice@example.com",
		Category: notifpub.Category("CUSTOM_ALERT"),
		Payload:  customExtPayload{Note: "Hello SPI"},
	})
	if err != nil {
		t.Fatalf("PrepareDefault with custom SPI extension failed: %v", err)
	}
	if item.Opts == nil || item.Opts.Queue != notifpub.DefaultQueue {
		t.Fatalf("unexpected BatchItem opts: %+v", item.Opts)
	}

	// Verify RegisteredTemplateIDs, Catalog, and RenderEmailPreview / RenderInboxPreview expose live renderer cleanly.
	ids := mod.RegisteredTemplateIDs()
	for _, want := range []string{
		notifpub.TemplateAuthOTPV1,
		notifpub.TemplateWaitlistJoinedV1,
		notifpub.TemplateWaitlistApprovedV1,
		"ext.notice.v1",
	} {
		if !slices.Contains(ids, want) {
			t.Fatalf("RegisteredTemplateIDs() missing %q: %v", want, ids)
		}
	}
	if mod.Catalog() == nil || mod.TemplateRegistry() == nil {
		t.Fatal("expected non-nil Catalog and TemplateRegistry")
	}
	preview, err := mod.RenderEmailPreview(notifpub.LocaleJaJP, notifpub.TemplateAuthOTPV1, notifpub.AuthOTPPayload{Code: crypto.NewBearer("123456"), ValidMinutes: 10}, "")
	if err != nil || !strings.Contains(preview.HTMLBody, "<!DOCTYPE html>") || !strings.Contains(preview.Subject, "123456") {
		t.Fatalf("RenderEmailPreview(ja-JP, auth.otp.v1) failed: %+v err=%v", preview, err)
	}
	inboxLoc, inboxPreview, err := mod.RenderInboxPreview(notifpub.LocaleZhHK, notifpub.SecurityAlertInboxPayload{
		AlertKind:     notifpub.SecurityAlertPasskeyAdded,
		OccurredAtUTC: "2026-12-03T12:00:00Z",
	})
	if err != nil || inboxLoc != notifpub.LocaleZhHK || inboxPreview.Title == "" {
		t.Fatalf("RenderInboxPreview(zh-HK) failed: loc=%q out=%+v err=%v", inboxLoc, inboxPreview, err)
	}
}

func TestModuleCloseUnregistersStateGauges(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	mod := notifications.New(notifications.DefaultConfig(), notifications.Dependencies{
		MeterProvider: mp,
	})
	if err := mod.SampleMetricsOnce(t.Context()); err != nil {
		t.Fatalf("SampleMetricsOnce failed: %v", err)
	}

	if err := mod.Close(); err != nil {
		t.Fatalf("Module.Close failed: %v", err)
	}
	if err := mod.Close(); err != nil {
		t.Fatalf("second Module.Close failed: %v", err)
	}
	var nilMod *notifications.Module
	if err := nilMod.Close(); err != nil {
		t.Fatalf("nil Module.Close failed: %v", err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect after Close failed: %v", err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "notifications.suppressions.active" || m.Name == "notifications.announcements.active" {
				t.Fatalf("unexpected state gauge %s after Module.Close", m.Name)
			}
		}
	}
}

func TestModuleDisableStateMetricsSkipsObservableGauges(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	mod := notifications.New(notifications.DefaultConfig(), notifications.Dependencies{
		MeterProvider:       mp,
		DisableStateMetrics: true,
	})
	t.Cleanup(func() { _ = mod.Close() })

	if err := mod.SampleMetricsOnce(t.Context()); err != nil {
		t.Fatalf("SampleMetricsOnce with DisableStateMetrics failed: %v", err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "notifications.suppressions.active" || m.Name == "notifications.announcements.active" {
				t.Fatalf("unexpected state gauge %s when DisableStateMetrics=true", m.Name)
			}
		}
	}
}
