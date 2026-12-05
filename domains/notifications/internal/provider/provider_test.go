package provider_test

import (
	"crypto/tls"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/domains/notifications/internal/notiftest"
	"github.com/felinics/memoh/v2/domains/notifications/internal/provider"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/telemetry/telemetrytest"
)

func TestSMTPProviderMultipartUnsubscribeAndRegistryFactory(t *testing.T) {
	t.Parallel()

	srv := notiftest.StartSMTPServer(t, notiftest.SMTPServerOptions{})

	reg := notifspi.NewEmailProviderRegistry()
	reg.MustRegister("smtp", provider.NewSMTPFactory(provider.SMTPOptions{
		Host:      srv.Host,
		Port:      srv.Port,
		TLSPolicy: provider.TLSPolicyNone,
		Timeout:   5 * time.Second,
	}))

	smtpProv, err := reg.Build(t.Context(), "smtp", nil)
	if err != nil {
		t.Fatalf("EmailProviderRegistry.Build(smtp) failed: %v", err)
	}

	// Critical auth email: NO List-Unsubscribe header.
	msgID1, err := smtpProv.Send(t.Context(), notifspi.OutboundEmail{
		From:     "Memoh Security <no-reply@auth.memoh.local>",
		To:       "alice@example.com",
		Subject:  "Your verification code",
		TextBody: "Code: 048291",
		HTMLBody: "<p>Code: <strong>048291</strong></p>",
	})
	if err != nil || msgID1 == "" {
		t.Fatalf("SMTP Send #1 failed: id=%q err=%v", msgID1, err)
	}

	// Operational digest email: MUST carry RFC 8058 List-Unsubscribe + List-Unsubscribe-Post.
	msgID2, err := smtpProv.Send(t.Context(), notifspi.OutboundEmail{
		From:           "Memoh Updates <updates@notify.memoh.local>",
		To:             "bob@example.com",
		Subject:        "Team invitation",
		TextBody:       "Join Acme",
		HTMLBody:       "<p>Join Acme</p>",
		UnsubscribeURL: "https://app.example.com/webhooks/v1/unsubscribe/tok_abc",
	})
	if err != nil || msgID2 == "" {
		t.Fatalf("SMTP Send #2 failed: id=%q err=%v", msgID2, err)
	}

	captured := srv.Messages()
	if len(captured) != 2 {
		t.Fatalf("captured %d SMTP messages, want 2", len(captured))
	}
	if !strings.Contains(captured[0], "multipart/alternative") || !strings.Contains(captured[0], "048291") {
		t.Fatalf("expected multipart/alternative containing OTP in message #1: %s", captured[0])
	}
	if strings.Contains(strings.ToLower(captured[0]), "list-unsubscribe") {
		t.Fatalf("critical_auth message MUST NOT carry List-Unsubscribe header: %s", captured[0])
	}
	if !strings.Contains(captured[1], "List-Unsubscribe: <https://app.example.com/webhooks/v1/unsubscribe/tok_abc>") ||
		!strings.Contains(captured[1], "List-Unsubscribe-Post: List-Unsubscribe=One-Click") {
		t.Fatalf("expected RFC 8058 unsubscribe headers in message #2: %s", captured[1])
	}
}

func TestSMTPProviderOTelClientSpanRedactsRecipientPII(t *testing.T) {
	t.Parallel()

	prov := telemetrytest.NewProviders(t)

	srv := notiftest.StartSMTPServer(t, notiftest.SMTPServerOptions{})
	smtpProv, err := provider.NewSMTPProvider(provider.SMTPOptions{
		Host:           srv.Host,
		Port:           srv.Port,
		TLSPolicy:      provider.TLSPolicyNone,
		Timeout:        5 * time.Second,
		TracerProvider: prov.TracerProvider,
	})
	if err != nil {
		t.Fatalf("NewSMTPProvider failed: %v", err)
	}

	ctx, parent := prov.TracerProvider.Tracer("test").Start(t.Context(), "parent")
	if _, sendErr := smtpProv.Send(ctx, notifspi.OutboundEmail{
		From:     "no-reply@auth.memoh.local",
		To:       "alice@example.com",
		Subject:  "OTP",
		TextBody: "123456",
		HTMLBody: "<p>123456</p>",
	}); sendErr != nil {
		t.Fatalf("SMTP Send failed: %v", sendErr)
	}
	parent.End()

	var foundSMTPSpan bool
	for _, sp := range prov.Spans() {
		if sp.Name == "notifications.smtp.send" {
			foundSMTPSpan = true
			if sp.SpanKind != trace.SpanKindClient {
				t.Fatalf("SMTP span kind = %v, want SpanKindClient", sp.SpanKind)
			}
			for _, attr := range sp.Attributes {
				if strings.Contains(attr.Value.String(), "alice@example.com") {
					t.Fatalf("PII leaked into SMTP span attribute %s=%s", attr.Key, attr.Value.String())
				}
			}
		}
	}
	if !foundSMTPSpan {
		t.Fatal("expected notifications.smtp.send client span to be exported")
	}
}

func TestSMTPProviderPQCTLSConfigAndPolicies(t *testing.T) {
	t.Parallel()

	p, err := provider.NewSMTPProvider(provider.SMTPOptions{
		Host:      "smtp.memoh.example",
		Port:      587,
		TLSPolicy: provider.TLSPolicyMandatory,
		Timeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPProvider failed: %v", err)
	}
	tlsCfg := p.TLSConfig()
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("SMTP MinVersion = %#x, want TLS 1.3 (%#x)", tlsCfg.MinVersion, tls.VersionTLS13)
	}
	if tlsCfg.ServerName != "smtp.memoh.example" {
		t.Fatalf("SMTP ServerName = %q, want %q", tlsCfg.ServerName, "smtp.memoh.example")
	}
	if tlsCfg.CurvePreferences != nil {
		t.Fatalf("SMTP CurvePreferences = %v, want nil (Go standard default curves)", tlsCfg.CurvePreferences)
	}

	// Verify AllowTLS12 override via factory raw config.
	factory := provider.NewSMTPFactory(provider.SMTPOptions{
		Host:      "legacy-mta.memoh.example",
		Port:      587,
		TLSPolicy: provider.TLSPolicyOpportunistic,
		Timeout:   5 * time.Second,
	})
	built, err := factory(t.Context(), map[string]any{
		"allow_tls12": true,
	})
	if err != nil {
		t.Fatalf("factory build failed: %v", err)
	}
	smtpBuilt, ok := built.(*provider.SMTPProvider)
	if !ok {
		t.Fatalf("expected *provider.SMTPProvider, got %T", built)
	}
	legacyTLS := smtpBuilt.TLSConfig()
	if legacyTLS.MinVersion != tls.VersionTLS12 {
		t.Fatalf("legacy SMTP MinVersion = %#x, want TLS 1.2 (%#x)", legacyTLS.MinVersion, tls.VersionTLS12)
	}
	if legacyTLS.ServerName != "legacy-mta.memoh.example" {
		t.Fatalf("legacy SMTP ServerName = %q, want %q", legacyTLS.ServerName, "legacy-mta.memoh.example")
	}
	if legacyTLS.CurvePreferences != nil {
		t.Fatalf("legacy SMTP CurvePreferences = %v, want nil (Go standard default curves)", legacyTLS.CurvePreferences)
	}

	// Mandatory TLS policy must reject a plaintext-only loopback SMTP peer without STARTTLS.
	srv := notiftest.StartSMTPServer(t, notiftest.SMTPServerOptions{})
	mandatoryProv, err := provider.NewSMTPProvider(provider.SMTPOptions{
		Host:      srv.Host,
		Port:      srv.Port,
		TLSPolicy: provider.TLSPolicyMandatory,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPProvider mandatory failed: %v", err)
	}
	if _, sendErr := mandatoryProv.Send(t.Context(), notifspi.OutboundEmail{
		From:     "no-reply@auth.memoh.local",
		To:       "alice@example.com",
		Subject:  "OTP",
		TextBody: "123456",
		HTMLBody: "<p>123456</p>",
	}); sendErr == nil {
		t.Fatal("expected mandatory TLS policy to reject plaintext SMTP server without STARTTLS")
	}
}

func TestSMTPProviderErrorClassificationCancelVsRetry(t *testing.T) {
	t.Parallel()

	// 1. Invalid From / To addresses must cancel immediately without burning River retries.
	okSrv := notiftest.StartSMTPServer(t, notiftest.SMTPServerOptions{})
	okProv, err := provider.NewSMTPProvider(provider.SMTPOptions{
		Host:      okSrv.Host,
		Port:      okSrv.Port,
		TLSPolicy: provider.TLSPolicyNone,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPProvider failed: %v", err)
	}
	if _, fromErr := okProv.Send(t.Context(), notifspi.OutboundEmail{
		From:     "not-a-valid-from-address",
		To:       "alice@example.com",
		Subject:  "Test",
		TextBody: "body",
		HTMLBody: "<p>body</p>",
	}); !jobs.IsCancel(fromErr) {
		t.Fatalf("invalid From error = %v, want jobs.Cancel", fromErr)
	}
	if _, toErr := okProv.Send(t.Context(), notifspi.OutboundEmail{
		From:     "no-reply@auth.memoh.local",
		To:       "not-a-valid-to-address",
		Subject:  "Test",
		TextBody: "body",
		HTMLBody: "<p>body</p>",
	}); !jobs.IsCancel(toErr) {
		t.Fatalf("invalid To error = %v, want jobs.Cancel", toErr)
	}

	// 2. Permanent SMTP 5xx (RCPT TO 550 and DATA 554) must cancel immediately.
	// 3. Temporary SMTP 4xx (RCPT TO 421, DATA 450) and mid-session TCP disconnect must remain retryable.
	cases := []struct {
		name       string
		opts       notiftest.SMTPServerOptions
		wantCancel bool
	}{
		{name: "permanent_550_rcpt", opts: notiftest.SMTPServerOptions{RCPTReply: "550 5.1.1 User unknown\r\n"}, wantCancel: true},
		{name: "permanent_554_data", opts: notiftest.SMTPServerOptions{DATAReply: "554 5.7.1 Message rejected\r\n"}, wantCancel: true},
		{name: "temporary_421_rcpt", opts: notiftest.SMTPServerOptions{RCPTReply: "421 4.7.0 Service temporarily unavailable\r\n"}, wantCancel: false},
		{name: "temporary_450_data", opts: notiftest.SMTPServerOptions{DATAReply: "450 4.2.0 Try again later\r\n"}, wantCancel: false},
		{name: "network_eof_mid_session", opts: notiftest.SMTPServerOptions{DropOnRCPT: true}, wantCancel: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := notiftest.StartSMTPServer(t, tc.opts)
			prov, newErr := provider.NewSMTPProvider(provider.SMTPOptions{
				Host:      srv.Host,
				Port:      srv.Port,
				TLSPolicy: provider.TLSPolicyNone,
				Timeout:   2 * time.Second,
			})
			if newErr != nil {
				t.Fatalf("NewSMTPProvider: %v", newErr)
			}
			_, sendErr := prov.Send(t.Context(), notifspi.OutboundEmail{
				From:     "no-reply@auth.memoh.local",
				To:       "alice@example.com",
				Subject:  "Test",
				TextBody: "body",
				HTMLBody: "<p>body</p>",
			})
			if sendErr == nil {
				t.Fatal("expected SMTP error, got nil")
			}
			if gotCancel := jobs.IsCancel(sendErr); gotCancel != tc.wantCancel {
				t.Fatalf("jobs.IsCancel(%v) = %v, want %v", sendErr, gotCancel, tc.wantCancel)
			}
		})
	}
}
