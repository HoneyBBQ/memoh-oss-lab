package provider_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/domains/notifications/internal/provider"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
)

func TestSMTPProviderMultipartUnsubscribeAndRegistryFactory(t *testing.T) {
	t.Parallel()

	host, port, messages := startLoopbackSMTPServer(t)

	reg := notifspi.NewEmailProviderRegistry()
	reg.MustRegister("smtp", provider.NewSMTPFactory(provider.SMTPOptions{
		Host:      host,
		Port:      port,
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

	captured := messages()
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

	spanExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExp))
	t.Cleanup(func() { _ = tp.Shutdown(context.WithoutCancel(t.Context())) })

	host, port, _ := startLoopbackSMTPServer(t)
	smtpProv, err := provider.NewSMTPProvider(provider.SMTPOptions{
		Host:           host,
		Port:           port,
		TLSPolicy:      provider.TLSPolicyNone,
		Timeout:        5 * time.Second,
		TracerProvider: tp,
	})
	if err != nil {
		t.Fatalf("NewSMTPProvider failed: %v", err)
	}

	ctx, parent := tp.Tracer("test").Start(t.Context(), "parent")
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
	for _, sp := range spanExp.GetSpans() {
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
	host, port, _ := startLoopbackSMTPServer(t)
	mandatoryProv, err := provider.NewSMTPProvider(provider.SMTPOptions{
		Host:      host,
		Port:      port,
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

func startLoopbackSMTPServer(t *testing.T) (string, int, func() []string) {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback SMTP: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	addrHost, addrPort, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split host:port: %v", err)
	}
	portNum, err := strconv.Atoi(addrPort)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	var (
		mu   sync.Mutex
		data []string
	)
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go handleSMTPConn(conn, &mu, &data)
		}
	}()

	return addrHost, portNum, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(data))
		copy(out, data)
		return out
	}
}

func handleSMTPConn(conn net.Conn, mu *sync.Mutex, data *[]string) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	_, _ = conn.Write([]byte("220 localhost ESMTP ready\r\n"))

	inData := false
	var cur strings.Builder

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if inData {
			if line == ".\r\n" || line == ".\n" {
				inData = false
				mu.Lock()
				*data = append(*data, cur.String())
				mu.Unlock()
				cur.Reset()
				_, _ = conn.Write([]byte("250 2.0.0 queued\r\n"))
				continue
			}
			if strings.HasPrefix(line, "..") {
				line = line[1:]
			}
			cur.WriteString(line)
			continue
		}

		upper := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			_, _ = conn.Write([]byte("250-localhost\r\n250 8BITMIME\r\n"))
		case strings.HasPrefix(upper, "MAIL FROM:"), strings.HasPrefix(upper, "RCPT TO:"), strings.HasPrefix(upper, "RSET"), strings.HasPrefix(upper, "NOOP"):
			_, _ = conn.Write([]byte("250 2.1.0 OK\r\n"))
		case upper == "DATA":
			inData = true
			_, _ = conn.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
		case strings.HasPrefix(upper, "QUIT"):
			_, _ = conn.Write([]byte("221 2.0.0 Bye\r\n"))
			return
		default:
			_, _ = conn.Write([]byte("250 OK\r\n"))
		}
	}
}
