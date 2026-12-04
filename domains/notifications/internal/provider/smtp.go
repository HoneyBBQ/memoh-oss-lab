// Package provider implements the standard OSS SMTP EmailProvider adapter backed by go-mail.
package provider

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wneessen/go-mail"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/domains/notifications/internal/templates"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

const (
	// TLSPolicyNone disables TLS during SMTP transport (local dev Mailpit).
	TLSPolicyNone = "none"
	// TLSPolicyOpportunistic uses STARTTLS when offered by the SMTP server.
	TLSPolicyOpportunistic = "opportunistic"
	// TLSPolicyMandatory requires STARTTLS or implicit TLS on every SMTP delivery.
	TLSPolicyMandatory = "mandatory"

	oneClickUnsubscribeValue = "List-Unsubscribe=One-Click"
	maxTCPPort               = 65535
	defaultSMTPTimeout       = 10 * time.Second
	notificationsScopeName   = "github.com/felinics/memoh/v2/domains/notifications"
	smtpSendSpanName         = "notifications.smtp.send"
	providerNameSMTP         = "smtp"
	smtpPermanentCodeMin     = 500
	smtpPermanentCodeMax     = 599
)

var _ notifspi.EmailProvider = (*SMTPProvider)(nil)

// SMTPOptions configures an SMTPProvider backed by github.com/wneessen/go-mail.
type SMTPOptions struct {
	Host       string
	Port       int
	Username   string
	Password   string
	TLSPolicy  string
	AllowTLS12 bool
	Timeout    time.Duration
	// TracerProvider optionally overrides the OpenTelemetry TracerProvider for SMTP client spans.
	TracerProvider trace.TracerProvider
}

// SMTPProvider delivers multipart/alternative emails over standard SMTP (including local Mailpit).
type SMTPProvider struct {
	opts       SMTPOptions
	clientOpts []mail.Option
	tracer     trace.Tracer
}

// NewSMTPProvider validates opts and returns an SMTPProvider implementing notifspi.EmailProvider.
func NewSMTPProvider(opts SMTPOptions) (*SMTPProvider, error) {
	opts.Host = strings.TrimSpace(opts.Host)
	if opts.Host == "" {
		return nil, errors.New("provider/smtp: host is required")
	}
	if opts.Port < 1 || opts.Port > maxTCPPort {
		return nil, errors.New("provider/smtp: port must be between 1 and 65535")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultSMTPTimeout
	}

	policy, err := parseSMTPTLSPolicy(opts.TLSPolicy)
	if err != nil {
		return nil, err
	}

	clientOpts := []mail.Option{
		mail.WithPort(opts.Port),
		mail.WithTimeout(opts.Timeout),
		mail.WithTLSPolicy(policy),
	}
	if strings.TrimSpace(opts.Username) != "" {
		clientOpts = append(clientOpts,
			mail.WithSMTPAuth(mail.SMTPAuthPlain),
			mail.WithUsername(opts.Username),
			mail.WithPassword(opts.Password),
		)
	}

	tp := opts.TracerProvider
	if tp == nil {
		tp = otel.GetTracerProvider()
	}
	return &SMTPProvider{
		opts:       opts,
		clientOpts: clientOpts,
		tracer:     tp.Tracer(notificationsScopeName),
	}, nil
}

// NewSMTPFactory constructs a notifspi.EmailProviderFactory that applies optional rawConfig overrides onto defaults.
func NewSMTPFactory(defaults SMTPOptions) notifspi.EmailProviderFactory {
	return func(_ context.Context, rawConfig map[string]any) (notifspi.EmailProvider, error) {
		opts, err := mergeRawSMTPConfig(defaults, rawConfig)
		if err != nil {
			return nil, err
		}
		return NewSMTPProvider(opts)
	}
}

// Name returns the canonical provider name for telemetry attributes.
func (p *SMTPProvider) Name() string { return providerNameSMTP }

// TLSConfig returns a fresh outbound TLS configuration using Go's default hybrid PQC curves while preserving ServerName and MinVersion policy.
func (p *SMTPProvider) TLSConfig() *tls.Config {
	return kcrypto.OutboundTLSConfig(kcrypto.TLSOptions{
		ServerName: p.opts.Host,
		AllowTLS12: p.opts.AllowTLS12,
	})
}

// Send builds an RFC 5322 / RFC 2046 multipart/alternative email and delivers it via go-mail.
func (p *SMTPProvider) Send(ctx context.Context, email notifspi.OutboundEmail) (string, error) {
	ctx, span := p.tracer.Start(
		ctx,
		smtpSendSpanName,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			semconv.NetworkProtocolName("smtp"),
			semconv.ServerAddress(p.opts.Host),
			semconv.ServerPort(p.opts.Port),
		),
	)
	defer span.End()

	msg := mail.NewMsg()
	if err := msg.From(templates.SanitizeHeader(email.From)); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "invalid sender address")
		return "", jobs.Cancel(fmt.Errorf("provider/smtp: invalid From address: %w", err))
	}
	if err := msg.To(templates.SanitizeHeader(email.To)); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "invalid recipient address")
		return "", jobs.Cancel(fmt.Errorf("provider/smtp: invalid To address: %w", err))
	}
	msg.Subject(templates.SanitizeHeader(email.Subject))
	msg.SetMessageID()
	msg.SetDate()
	msg.SetBodyString(mail.TypeTextPlain, email.TextBody)
	msg.AddAlternativeString(mail.TypeTextHTML, email.HTMLBody)

	if unsub := templates.SanitizeHeader(email.UnsubscribeURL); unsub != "" {
		msg.SetGenHeaderPreformatted(mail.HeaderListUnsubscribe, "<"+unsub+">")
		msg.SetGenHeaderPreformatted(mail.HeaderListUnsubscribePost, oneClickUnsubscribeValue)
	}

	opts := append(slices.Clone(p.clientOpts), mail.WithTLSConfig(p.TLSConfig()))
	client, err := mail.NewClient(p.opts.Host, opts...)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "create smtp client failed")
		return "", fmt.Errorf("provider/smtp: create go-mail client: %w", err)
	}

	if err := client.DialAndSendWithContext(ctx, msg); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "smtp send failed")
		return "", classifySMTPSendError(err)
	}
	return strings.Trim(msg.GetMessageID(), "<>"), nil
}

func classifySMTPSendError(err error) error {
	wrapped := fmt.Errorf("provider/smtp: dial and send: %w", err)
	if sendErr, ok := errors.AsType[*mail.SendError](err); ok && !sendErr.IsTemp() {
		code := sendErr.ErrorCode()
		if code >= smtpPermanentCodeMin && code <= smtpPermanentCodeMax {
			return jobs.Cancel(wrapped)
		}
	}
	return wrapped
}

func parseSMTPTLSPolicy(raw string) (mail.TLSPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", TLSPolicyNone:
		return mail.NoTLS, nil
	case TLSPolicyOpportunistic:
		return mail.TLSOpportunistic, nil
	case TLSPolicyMandatory:
		return mail.TLSMandatory, nil
	default:
		return mail.NoTLS, fmt.Errorf("provider/smtp: unsupported tls_policy %q", raw)
	}
}

func mergeRawSMTPConfig(base SMTPOptions, raw map[string]any) (SMTPOptions, error) {
	opts := base
	if len(raw) == 0 {
		return opts, nil
	}
	if v, ok := raw["host"].(string); ok && strings.TrimSpace(v) != "" {
		opts.Host = v
	}
	if v, ok := raw["username"].(string); ok {
		opts.Username = v
	}
	if v, ok := raw["password"].(string); ok {
		opts.Password = v
	}
	if v, ok := raw["tls_policy"].(string); ok && strings.TrimSpace(v) != "" {
		opts.TLSPolicy = v
	}
	if v, ok := raw["allow_tls12"].(bool); ok {
		opts.AllowTLS12 = v
	}
	if portVal, exists := raw["port"]; exists {
		p, err := parsePortValue(portVal)
		if err != nil {
			return SMTPOptions{}, err
		}
		opts.Port = p
	}
	if timeoutVal, exists := raw["timeout"]; exists {
		d, err := parseDurationValue(timeoutVal)
		if err != nil {
			return SMTPOptions{}, err
		}
		opts.Timeout = d
	}
	return opts, nil
}

func parsePortValue(v any) (int, error) {
	switch n := v.(type) {
	case int:
		return n, nil
	case int64:
		return int(n), nil
	case float64:
		return int(n), nil
	case string:
		return strconv.Atoi(strings.TrimSpace(n))
	default:
		return 0, fmt.Errorf("provider/smtp: invalid port value %T", v)
	}
}

func parseDurationValue(v any) (time.Duration, error) {
	switch d := v.(type) {
	case time.Duration:
		return d, nil
	case string:
		return time.ParseDuration(strings.TrimSpace(d))
	default:
		return 0, fmt.Errorf("provider/smtp: invalid timeout value %T", v)
	}
}
