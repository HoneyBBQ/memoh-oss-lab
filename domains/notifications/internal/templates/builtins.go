package templates

import (
	"fmt"
	"strings"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
)

var securityAlertSummaryKeys = map[public.SecurityAlertKind]string{
	public.SecurityAlertEmailChangeCollision: "security_alert.summary.email_change_collision",
	public.SecurityAlertEmailChangeRequested: "security_alert.summary.email_change_requested",
	public.SecurityAlertEmailChanged:         "security_alert.summary.email_changed",
	public.SecurityAlertOAuthLinked:          "security_alert.summary.oauth_linked",
	public.SecurityAlertOAuthUnlinked:        "security_alert.summary.oauth_unlinked",
	public.SecurityAlertPasskeyAdded:         "security_alert.summary.passkey_added",
	public.SecurityAlertPasskeyRemoved:       "security_alert.summary.passkey_removed",
	public.SecurityAlertTOTPEnabled:          "security_alert.summary.totp_enabled",
	public.SecurityAlertTOTPDisabled:         "security_alert.summary.totp_disabled",
}

func (e *Engine) registerBuiltinSpecs() error {
	specs := []notifspi.InboxTemplateSpec{
		e.specSecurityAlertInbox(),
		e.specSystemNoticeInbox(),
	}
	for _, spec := range specs {
		if err := e.registry.Register(spec); err != nil {
			return fmt.Errorf("templates: register builtin inbox spec %q: %w", spec.ID, err)
		}
	}
	return nil
}

func (e *Engine) specSecurityAlertInbox() notifspi.InboxTemplateSpec {
	return notifspi.InboxTemplateSpec{
		ID:         public.TemplateInboxSecurityAlertV1,
		DecodeJSON: notifspi.JSONDecoder[public.SecurityAlertInboxPayload](),
		Render: func(locale string, raw any) (notifspi.RenderedInboxItem, error) {
			p, ok := unwrapTyped[public.SecurityAlertInboxPayload](raw)
			if !ok {
				return notifspi.RenderedInboxItem{}, fmt.Errorf("templates: expected SecurityAlertInboxPayload, got %T", raw)
			}
			loc := e.resolveCompiledLocale(locale)
			data, err := e.buildSecurityAlertData(loc, p)
			if err != nil {
				return notifspi.RenderedInboxItem{}, err
			}
			return e.executeInbox(loc, public.TemplateInboxSecurityAlertV1, data)
		},
	}
}

func (e *Engine) specSystemNoticeInbox() notifspi.InboxTemplateSpec {
	return notifspi.InboxTemplateSpec{
		ID:         public.TemplateInboxSystemNoticeV1,
		DecodeJSON: notifspi.JSONDecoder[public.SystemNoticeInboxPayload](),
		Render: func(locale string, raw any) (notifspi.RenderedInboxItem, error) {
			p, ok := unwrapTyped[public.SystemNoticeInboxPayload](raw)
			if !ok {
				return notifspi.RenderedInboxItem{}, fmt.Errorf("templates: expected SystemNoticeInboxPayload, got %T", raw)
			}
			return e.executeInbox(e.resolveCompiledLocale(locale), public.TemplateInboxSystemNoticeV1, map[string]any{
				"Title": SanitizeLine(p.Title),
				"Body":  strings.TrimSpace(p.Body),
			})
		},
	}
}

func (e *Engine) buildSecurityAlertData(locale string, p public.SecurityAlertInboxPayload) (map[string]any, error) {
	summaryKey, ok := securityAlertSummaryKeys[p.AlertKind]
	if !ok {
		return nil, fmt.Errorf("templates: unsupported security alert kind %q", p.AlertKind)
	}
	cleanProvider := DefangDisplayText(p.Provider)
	cleanTarget := SanitizeLine(p.NewEmailMasked)
	cleanOccurred := SanitizeLine(p.OccurredAtUTC)
	summary := e.catalog.T(
		locale,
		summaryKey,
		"provider", nonEmptyOrFallback(cleanProvider, "OAuth"),
		"new_email", nonEmptyOrFallback(cleanTarget, "***"),
	)
	return map[string]any{
		"AlertKind":      string(p.AlertKind),
		"Provider":       cleanProvider,
		"NewEmailMasked": cleanTarget,
		"EventSummary":   summary,
		"OccurredAtUTC":  cleanOccurred,
	}, nil
}

func (e *Engine) smokeRenderAll() error {
	samples := []public.InboxTemplatePayload{
		public.SecurityAlertInboxPayload{
			AlertKind:     public.SecurityAlertPasskeyAdded,
			OccurredAtUTC: "2026-12-01T05:00:00Z",
		},
		public.SystemNoticeInboxPayload{
			Title: "System Update",
			Body:  "Maintenance completed.",
		},
	}
	for _, loc := range e.compiledLocales {
		for _, sample := range samples {
			_, out, err := e.renderForResolvedLocale(loc, sample)
			if err != nil {
				return fmt.Errorf("templates: smoke render (%s, %s): %w", loc, sample.InboxTemplateID(), err)
			}
			if out.Title == "" || out.Body == "" {
				return fmt.Errorf("templates: smoke render produced empty output (%s, %s)", loc, sample.InboxTemplateID())
			}
		}
	}
	return nil
}

func unwrapTyped[T any](raw any) (T, bool) {
	if v, ok := raw.(T); ok {
		return v, true
	}
	if ptr, ok := raw.(*T); ok && ptr != nil {
		return *ptr, true
	}
	var zero T
	return zero, false
}

func nonEmptyOrFallback(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
