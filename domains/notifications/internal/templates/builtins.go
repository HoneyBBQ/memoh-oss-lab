package templates

import (
	"encoding/json/v2"
	"fmt"
	"strings"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
)

const (
	fieldActionURL      = "ActionURL"
	fieldUnsubscribeURL = "UnsubscribeURL"

	keySecurityAlertLabelEvent = "email.security_alert.label_event"
	keySecurityAlertLabelTime  = "email.security_alert.label_time"
	keyBreakGlassLabelOperator = "email.break_glass.label_operator"
	keyBreakGlassLabelReason   = "email.break_glass.label_reason"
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

func (r *Renderer) registerBuiltinSpecs() error {
	emailSpecs := []notifspi.TemplateSpec{
		r.specAuthOTP(),
		r.specEmailChange(),
		r.specSecurityAlertEmail(),
		r.specBreakGlass(),
		r.specTeamInvited(),
		r.specOperationalNotice(),
		r.specWaitlistJoined(),
		r.specWaitlistApproved(),
	}
	for _, spec := range emailSpecs {
		r.wrappedEmailIDs[spec.ID] = struct{}{}
		if err := r.registry.Register(spec); err != nil {
			return fmt.Errorf("templates: register builtin email spec %q: %w", spec.ID, err)
		}
	}

	inboxSpecs := []notifspi.TemplateSpec{
		r.specSecurityAlertInbox(),
		r.specSystemNoticeInbox(),
	}
	for _, spec := range inboxSpecs {
		if err := r.registry.Register(spec); err != nil {
			return fmt.Errorf("templates: register builtin inbox spec %q: %w", spec.ID, err)
		}
	}
	return nil
}

func (r *Renderer) specAuthOTP() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateAuthOTPV1,
		Channel:    notifspi.TemplateChannelEmail,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.AuthOTPPayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, _, _, ok := unwrapEmailPayload[public.AuthOTPPayload](raw, r.frontendBaseURL)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected AuthOTPPayload, got %T", raw)
			}
			return r.execute(r.resolveCompiledLocale(locale), public.TemplateAuthOTPV1, map[string]any{
				"Code":         SanitizeHeader(p.Code.Reveal()),
				"ValidMinutes": p.ValidMinutes,
			})
		},
	}
}

func (r *Renderer) specEmailChange() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateAuthEmailChangeV1,
		Channel:    notifspi.TemplateChannelEmail,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.EmailChangeConfirmPayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, _, _, ok := unwrapEmailPayload[public.EmailChangeConfirmPayload](raw, r.frontendBaseURL)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected EmailChangeConfirmPayload, got %T", raw)
			}
			return r.execute(r.resolveCompiledLocale(locale), public.TemplateAuthEmailChangeV1, map[string]any{
				"VerifyCode":     SanitizeHeader(p.VerifyCode.Reveal()),
				"NewEmailMasked": SanitizeHeader(p.NewEmailMasked),
				"ValidMinutes":   p.ValidMinutes,
				"CancelURL":      SanitizeHeader(p.CancelURL.Reveal()),
			})
		},
	}
}

func (r *Renderer) specSecurityAlertEmail() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateSecurityAlertV1,
		Channel:    notifspi.TemplateChannelEmail,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.SecurityAlertPayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, _, _, ok := unwrapEmailPayload[public.SecurityAlertPayload](raw, r.frontendBaseURL)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected SecurityAlertPayload, got %T", raw)
			}
			loc := r.resolveCompiledLocale(locale)
			data, err := r.buildSecurityAlertData(loc, p.AlertKind, p.Provider, p.NewEmailMasked, p.OccurredAtUTC, p.CancelURL.Reveal())
			if err != nil {
				return notifspi.RenderedTemplate{}, err
			}
			return r.execute(loc, public.TemplateSecurityAlertV1, data)
		},
	}
}

func (r *Renderer) specBreakGlass() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateSecurityBreakGlassV1,
		Channel:    notifspi.TemplateChannelEmail,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.BreakGlassAlertPayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, _, _, ok := unwrapEmailPayload[public.BreakGlassAlertPayload](raw, r.frontendBaseURL)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected BreakGlassAlertPayload, got %T", raw)
			}
			loc := r.resolveCompiledLocale(locale)
			operatorID := SanitizeHeader(p.OperatorID)
			reason := SanitizeHeader(p.Reason)
			return r.execute(loc, public.TemplateSecurityBreakGlassV1, map[string]any{
				"OperatorID": operatorID,
				"Reason":     reason,
				"DetailRows": []detailRow{
					{Label: r.catalog.T(loc, keyBreakGlassLabelOperator), Value: operatorID},
					{Label: r.catalog.T(loc, keyBreakGlassLabelReason), Value: reason},
				},
			})
		},
	}
}

func (r *Renderer) specTeamInvited() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateTeamInvitedV1,
		Channel:    notifspi.TemplateChannelEmail,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.TeamInvitedPayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, baseURL, unsubURL, ok := unwrapEmailPayload[public.TeamInvitedPayload](raw, r.frontendBaseURL)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected TeamInvitedPayload, got %T", raw)
			}
			base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
			return r.execute(r.resolveCompiledLocale(locale), public.TemplateTeamInvitedV1, map[string]any{
				"TeamName":          DefangDisplayText(p.TeamName),
				"InviterName":       DefangDisplayText(p.InviterName),
				fieldActionURL:      buildActionURL(base, p.ActionPath.Reveal()),
				fieldUnsubscribeURL: strings.TrimSpace(unsubURL),
			})
		},
	}
}

func (r *Renderer) specOperationalNotice() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateOperationalNoticeV1,
		Channel:    notifspi.TemplateChannelEmail,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.OperationalNoticePayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, baseURL, unsubURL, ok := unwrapEmailPayload[public.OperationalNoticePayload](raw, r.frontendBaseURL)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected OperationalNoticePayload, got %T", raw)
			}
			safeHTML, err := RenderSafeMarkdown(p.MarkdownBody)
			if err != nil {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: render operational markdown: %w", err)
			}
			base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
			return r.execute(r.resolveCompiledLocale(locale), public.TemplateOperationalNoticeV1, map[string]any{
				"Title":             SanitizeHeader(p.Title),
				"SafeBodyHTML":      safeHTML,
				"MarkdownBody":      strings.TrimSpace(p.MarkdownBody),
				fieldActionURL:      buildActionURL(base, p.ActionPath),
				"ActionLabel":       SanitizeHeader(p.ActionLabel),
				fieldUnsubscribeURL: strings.TrimSpace(unsubURL),
			})
		},
	}
}

func (r *Renderer) specWaitlistJoined() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateWaitlistJoinedV1,
		Channel:    notifspi.TemplateChannelEmail,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.WaitlistJoinedPayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, baseURL, unsubURL, ok := unwrapEmailPayload[public.WaitlistJoinedPayload](raw, r.frontendBaseURL)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected WaitlistJoinedPayload, got %T", raw)
			}
			base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
			actionURL := buildActionURL(base, p.ActionPath)
			if actionURL == "" {
				actionURL = r.brand.AppURL
			}
			return r.execute(r.resolveCompiledLocale(locale), public.TemplateWaitlistJoinedV1, map[string]any{
				fieldActionURL:      actionURL,
				fieldUnsubscribeURL: strings.TrimSpace(unsubURL),
			})
		},
	}
}

func (r *Renderer) specWaitlistApproved() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateWaitlistApprovedV1,
		Channel:    notifspi.TemplateChannelEmail,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.WaitlistApprovedPayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, baseURL, unsubURL, ok := unwrapEmailPayload[public.WaitlistApprovedPayload](raw, r.frontendBaseURL)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected WaitlistApprovedPayload, got %T", raw)
			}
			base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
			return r.execute(r.resolveCompiledLocale(locale), public.TemplateWaitlistApprovedV1, map[string]any{
				fieldActionURL:      buildActionURL(base, p.ActionPath),
				fieldUnsubscribeURL: strings.TrimSpace(unsubURL),
			})
		},
	}
}

func (r *Renderer) specSecurityAlertInbox() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateInboxSecurityAlertV1,
		Channel:    notifspi.TemplateChannelInbox,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.SecurityAlertInboxPayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, ok := unwrapTyped[public.SecurityAlertInboxPayload](raw)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected SecurityAlertInboxPayload, got %T", raw)
			}
			loc := r.resolveCompiledLocale(locale)
			data, err := r.buildSecurityAlertData(loc, p.AlertKind, p.Provider, p.NewEmailMasked, p.OccurredAtUTC, "")
			if err != nil {
				return notifspi.RenderedTemplate{}, err
			}
			return r.executeInbox(loc, public.TemplateInboxSecurityAlertV1, data)
		},
	}
}

func (r *Renderer) specSystemNoticeInbox() notifspi.TemplateSpec {
	return notifspi.TemplateSpec{
		ID:         public.TemplateInboxSystemNoticeV1,
		Channel:    notifspi.TemplateChannelInbox,
		FS:         embeddedDist,
		DecodeJSON: decodeTypedJSON[public.SystemNoticeInboxPayload],
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, ok := unwrapTyped[public.SystemNoticeInboxPayload](raw)
			if !ok {
				return notifspi.RenderedTemplate{}, fmt.Errorf("templates: expected SystemNoticeInboxPayload, got %T", raw)
			}
			return r.executeInbox(r.resolveCompiledLocale(locale), public.TemplateInboxSystemNoticeV1, map[string]any{
				"Title": SanitizeHeader(p.Title),
				"Body":  strings.TrimSpace(p.Body),
			})
		},
	}
}

func (r *Renderer) buildSecurityAlertData(
	locale string,
	kind public.SecurityAlertKind,
	provider, newEmailMasked, occurredAtUTC, cancelURL string,
) (map[string]any, error) {
	summaryKey, ok := securityAlertSummaryKeys[kind]
	if !ok {
		return nil, fmt.Errorf("templates: unsupported security alert kind %q", kind)
	}
	cleanProvider := DefangDisplayText(provider)
	cleanEmail := SanitizeHeader(newEmailMasked)
	cleanOccurred := SanitizeHeader(occurredAtUTC)
	summary := r.catalog.T(
		locale,
		summaryKey,
		"provider", nonEmptyOrFallback(cleanProvider, "OAuth"),
		"new_email", nonEmptyOrFallback(cleanEmail, "***"),
	)
	return map[string]any{
		"AlertKind":      string(kind),
		"Provider":       cleanProvider,
		"NewEmailMasked": cleanEmail,
		"EventSummary":   summary,
		"OccurredAtUTC":  cleanOccurred,
		"CancelURL":      SanitizeHeader(cancelURL),
		"DetailRows": []detailRow{
			{Label: r.catalog.T(locale, keySecurityAlertLabelEvent), Value: summary},
			{Label: r.catalog.T(locale, keySecurityAlertLabelTime), Value: cleanOccurred},
		},
	}, nil
}

func (r *Renderer) smokeRenderAll() error {
	for _, loc := range r.compiledLocales {
		if err := r.smokeRenderLocale(loc); err != nil {
			return err
		}
	}
	return nil
}

func (r *Renderer) smokeRenderLocale(loc string) error {
	emailSamples := []public.EmailPayload{
		public.AuthOTPPayload{Code: kcrypto.NewBearer("048291"), ValidMinutes: 10},
		public.EmailChangeConfirmPayload{VerifyCode: kcrypto.NewBearer("918273"), NewEmailMasked: "n***@example.com", ValidMinutes: 15, CancelURL: kcrypto.NewBearer("https://app.example.com/cancel")},
		public.SecurityAlertPayload{AlertKind: public.SecurityAlertPasskeyAdded, OccurredAtUTC: "2026-12-01T05:00:00Z", CancelURL: kcrypto.NewBearer("https://app.example.com/cancel")},
		public.BreakGlassAlertPayload{OperatorID: "staff_0195", Reason: "Emergency failover"},
		public.TeamInvitedPayload{TeamName: "Acme Labs", InviterName: "Alice", ActionPath: kcrypto.NewBearer("/teams/invites/inv_123")},
		public.OperationalNoticePayload{Title: "Maintenance Notice", MarkdownBody: "Routine **maintenance**.", ActionPath: "/status"},
		public.WaitlistJoinedPayload{ActionPath: "/about"},
		public.WaitlistApprovedPayload{ActionPath: "/login"},
	}
	for _, ep := range emailSamples {
		out, err := r.renderEmailForResolvedLocale(loc, ep.TemplateID(), ep, "https://app.example.com", "https://api.example.com/webhooks/v1/unsubscribe/smoke")
		if err != nil {
			return fmt.Errorf("templates: smoke render (%s, %s): %w", loc, ep.TemplateID(), err)
		}
		if out.Subject == "" || out.TextBody == "" || out.HTMLBody == "" {
			return fmt.Errorf("templates: smoke render produced empty output (%s, %s)", loc, ep.TemplateID())
		}
	}

	inboxSamples := []public.InboxPayload{
		public.SecurityAlertInboxPayload{AlertKind: public.SecurityAlertPasskeyAdded, OccurredAtUTC: "2026-12-01T05:00:00Z"},
		public.SystemNoticeInboxPayload{Title: "System Update", Body: "Maintenance completed."},
	}
	for _, ip := range inboxSamples {
		_, out, err := r.renderInboxForResolvedLocale(loc, ip)
		if err != nil {
			return fmt.Errorf("templates: smoke render (%s, %s): %w", loc, ip.InboxTemplateID(), err)
		}
		if out.Title == "" || out.TextBody == "" {
			return fmt.Errorf("templates: smoke render produced empty output (%s, %s)", loc, ip.InboxTemplateID())
		}
	}
	return nil
}

func decodeTypedJSON[T any](raw []byte) (any, error) {
	var v T
	if err := json.Unmarshal(raw, &v, json.WithUnmarshalers(kcrypto.BearerUnmarshaler())); err != nil {
		return nil, err
	}
	return v, nil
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

func unwrapEmailPayload[T any](raw any, fallbackBaseURL string) (T, string, string, bool) {
	if in, ok := raw.(emailRenderInput); ok {
		v, okCast := unwrapTyped[T](in.payload)
		baseURL := in.frontendBaseURL
		if baseURL == "" {
			baseURL = fallbackBaseURL
		}
		return v, baseURL, in.unsubscribeURL, okCast
	}
	v, ok := unwrapTyped[T](raw)
	return v, fallbackBaseURL, "", ok
}

func nonEmptyOrFallback(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
