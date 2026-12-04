package templates

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

type customInvoicePayload struct {
	InvoiceNo string `json:"invoice_no"`
}

func (customInvoicePayload) TemplateID() string { return "custom.invoice.v1" }

func TestEmbeddedCatalogCompletenessAcrossFourLocales(t *testing.T) {
	t.Parallel()

	renderer, err := NewRenderer(Options{FrontendBaseURL: "https://app.example.com"})
	if err != nil {
		t.Fatalf("NewRenderer failed: %v", err)
	}
	if err := renderer.Catalog().VerifyCompleteness(
		i18n.LocaleEnUS,
		i18n.LocaleZhCN,
		i18n.LocaleZhHK,
		i18n.LocaleJaJP,
	); err != nil {
		t.Fatalf("VerifyCompleteness failed: %v", err)
	}
}

func TestAllTemplatesRenderAcrossAllFourLocalesWithinSizeBudget(t *testing.T) {
	t.Parallel()

	renderer, err := NewRenderer(Options{FrontendBaseURL: "https://app.example.com"})
	if err != nil {
		t.Fatalf("NewRenderer failed: %v", err)
	}

	payloads := []public.EmailPayload{
		public.AuthOTPPayload{Code: kcrypto.NewBearer("048291"), ValidMinutes: 10},
		public.EmailChangeConfirmPayload{VerifyCode: kcrypto.NewBearer("918273"), NewEmailMasked: "n***@example.com", ValidMinutes: 15, CancelURL: kcrypto.NewBearer("https://app.example.com/cancel")},
		public.SecurityAlertPayload{AlertKind: public.SecurityAlertPasskeyAdded, OccurredAtUTC: "2026-12-01T05:00:00Z", CancelURL: kcrypto.NewBearer("https://app.example.com/cancel")},
		public.BreakGlassAlertPayload{OperatorID: "staff_0195", Reason: "Emergency failover"},
		public.TeamInvitedPayload{
			TeamName:    "Acme Labs",
			InviterName: "Alice",
			ActionPath:  kcrypto.NewBearer("/teams/invites/inv_123"),
		},
		public.OperationalNoticePayload{
			Title:        "Scheduled PostgreSQL Maintenance",
			MarkdownBody: "We will perform **scheduled maintenance**:\n\n- Zero data loss\n- Read-only window `< 2m`\n- Status at [Status Page](https://status.example.com)",
			ActionPath:   "/settings/status",
		},
		public.WaitlistJoinedPayload{ActionPath: "/about"},
		public.WaitlistApprovedPayload{ActionPath: "/login"},
	}

	renderedCount := 0
	for _, loc := range AllLocales() {
		for _, p := range payloads {
			out, renderErr := renderer.RenderEmail(loc, p.TemplateID(), p, "https://app.example.com", "https://api.example.com/webhooks/v1/unsubscribe/tok123")
			if renderErr != nil {
				t.Fatalf("RenderEmail(%s, %s) failed: %v", loc, p.TemplateID(), renderErr)
			}
			assertCleanRenderedOutput(t, loc, p.TemplateID(), out)
			renderedCount++
		}
	}

	wantTotal := len(AllLocales()) * len(AllTemplateIDs())
	if renderedCount != wantTotal {
		t.Fatalf("rendered %d combinations, want %d (AllTemplates x AllLocales)", renderedCount, wantTotal)
	}

	// Verify inbox templates across all 4 locales and all 9 SecurityAlertKind variants.
	allKinds := []public.SecurityAlertKind{
		public.SecurityAlertEmailChangeCollision,
		public.SecurityAlertEmailChangeRequested,
		public.SecurityAlertEmailChanged,
		public.SecurityAlertOAuthLinked,
		public.SecurityAlertOAuthUnlinked,
		public.SecurityAlertPasskeyAdded,
		public.SecurityAlertPasskeyRemoved,
		public.SecurityAlertTOTPEnabled,
		public.SecurityAlertTOTPDisabled,
	}
	for _, loc := range AllLocales() {
		for _, kind := range allKinds {
			resolvedLoc, inboxOut, inboxErr := renderer.RenderInbox(loc, public.SecurityAlertInboxPayload{
				AlertKind:      kind,
				Provider:       "github",
				NewEmailMasked: "n***@example.com",
				OccurredAtUTC:  "2026-12-01T05:00:00Z",
			})
			if inboxErr != nil || resolvedLoc != loc || inboxOut.Title == "" || inboxOut.TextBody == "" {
				t.Fatalf("RenderInbox(%s, %s) failed: loc=%q out=%+v err=%v", loc, kind, resolvedLoc, inboxOut, inboxErr)
			}
		}
		_, sysOut, sysErr := renderer.RenderInbox(loc, public.SystemNoticeInboxPayload{
			Title: "System Notice",
			Body:  "All systems nominal.",
		})
		if sysErr != nil || sysOut.Title != "System Notice" || sysOut.TextBody != "All systems nominal." {
			t.Fatalf("RenderInbox(%s, system_notice) failed: %+v err=%v", loc, sysOut, sysErr)
		}
	}

	// Verify iam.waitlist_approved.v1 has ZERO legacy waitlist-pass image and renders authentic 4-locale copy.
	waitExpectations := map[string]string{
		i18n.LocaleEnUS: "Sign in to Memoh",
		i18n.LocaleZhCN: "登录 Memoh",
		i18n.LocaleZhHK: "登入 Memoh",
		i18n.LocaleJaJP: "Memoh にログイン",
	}
	for loc, wantCTA := range waitExpectations {
		waitOut, wErr := renderer.RenderEmail(loc, public.TemplateWaitlistApprovedV1, public.WaitlistApprovedPayload{ActionPath: "/login"}, "https://app.example.com", "")
		if wErr != nil || !strings.Contains(waitOut.HTMLBody, wantCTA) {
			t.Fatalf("unexpected %s waitlist_approved render: want CTA %q, got %+v err=%v", loc, wantCTA, waitOut, wErr)
		}
		if strings.Contains(waitOut.HTMLBody, "waitlist-pass") || strings.Contains(waitOut.HTMLBody, "<img") {
			t.Fatalf("waitlist_approved (%s) MUST NOT embed waitlist-pass or unexpected images:\n%s", loc, waitOut.HTMLBody)
		}
	}

	// Verify operational.notice.v1 localized default CTA fallback across locales.
	opsExpectations := map[string]string{
		i18n.LocaleEnUS: "View Details",
		i18n.LocaleZhCN: "查看详情",
		i18n.LocaleZhHK: "查看詳情",
		i18n.LocaleJaJP: "詳細を見る",
	}
	for loc, wantCTA := range opsExpectations {
		opsOut, oErr := renderer.RenderEmail(loc, public.TemplateOperationalNoticeV1, public.OperationalNoticePayload{
			Title: "Notice", MarkdownBody: "Body", ActionPath: "/status",
		}, "https://app.example.com", "")
		if oErr != nil || !strings.Contains(opsOut.HTMLBody, wantCTA) || !strings.Contains(opsOut.TextBody, wantCTA) {
			t.Fatalf("expected %s default CTA %q, got %+v err=%v", loc, wantCTA, opsOut, oErr)
		}
	}

	// Verify team.invited.v1 renders RFC 8058 unsubscribe footer when UnsubscribeURL is supplied.
	invOut, err := renderer.RenderEmail(i18n.LocaleEnUS, public.TemplateTeamInvitedV1, public.TeamInvitedPayload{
		TeamName: "Core", InviterName: "Bob", ActionPath: kcrypto.NewBearer("/teams/invites/abc"),
	}, "https://app.example.com", "https://api.example.com/webhooks/v1/unsubscribe/tok_xyz")
	if err != nil {
		t.Fatalf("RenderEmail(team.invited.v1): %v", err)
	}
	if !strings.Contains(invOut.HTMLBody, "https://api.example.com/webhooks/v1/unsubscribe/tok_xyz") ||
		!strings.Contains(invOut.TextBody, "https://api.example.com/webhooks/v1/unsubscribe/tok_xyz") {
		t.Fatalf("expected RFC 8058 unsubscribe URL in team.invited.v1 HTML and text bodies")
	}

	// Verify plain-text integration contract patterns remain intact across en-US and zh-CN.
	otpEn, _ := renderer.RenderEmail(i18n.LocaleEnUS, public.TemplateAuthOTPV1, public.AuthOTPPayload{Code: kcrypto.NewBearer("048291"), ValidMinutes: 10}, "https://app.example.com", "")
	otpZh, _ := renderer.RenderEmail(i18n.LocaleZhCN, public.TemplateAuthOTPV1, public.AuthOTPPayload{Code: kcrypto.NewBearer("048291"), ValidMinutes: 10}, "https://app.example.com", "")
	chgEn, _ := renderer.RenderEmail(i18n.LocaleEnUS, public.TemplateAuthEmailChangeV1, public.EmailChangeConfirmPayload{VerifyCode: kcrypto.NewBearer("918273"), NewEmailMasked: "n***@example.com", ValidMinutes: 15}, "https://app.example.com", "")
	chgZh, _ := renderer.RenderEmail(i18n.LocaleZhCN, public.TemplateAuthEmailChangeV1, public.EmailChangeConfirmPayload{VerifyCode: kcrypto.NewBearer("918273"), NewEmailMasked: "n***@example.com", ValidMinutes: 15}, "https://app.example.com", "")
	waitZh, _ := renderer.RenderEmail(i18n.LocaleZhCN, public.TemplateWaitlistApprovedV1, public.WaitlistApprovedPayload{ActionPath: "/login"}, "https://app.example.com", "")
	invZh, _ := renderer.RenderEmail(i18n.LocaleZhCN, public.TemplateTeamInvitedV1, public.TeamInvitedPayload{TeamName: "Acme", InviterName: "Alice", ActionPath: kcrypto.NewBearer("/teams/invites/abc")}, "https://app.example.com", "")
	for _, check := range []struct {
		name string
		got  string
		want string
	}{
		{"en_otp", otpEn.TextBody, "Your verification code is: 048291"},
		{"zh_otp", otpZh.TextBody, "您的验证码为：048291"},
		{"en_email_change", chgEn.TextBody, "Verification code: 918273"},
		{"zh_email_change", chgZh.TextBody, "确认验证码：918273"},
		{"zh_waitlist", waitZh.TextBody, "访问申请已通过"},
		{"zh_invite", invZh.TextBody, "邀请您加入团队"},
	} {
		if !strings.Contains(check.got, check.want) {
			t.Errorf("[%s] expected %q in plain-text body, got:\n%s", check.name, check.want, check.got)
		}
	}
}

func TestBrandConfigAndLocaleOverrideDir(t *testing.T) {
	t.Parallel()

	localeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(localeDir, "en-US.json"), []byte(`{
		"email": {
			"auth_otp": {
				"lead": "Custom operator OTP lead text."
			}
		},
		"brand": {
			"tagline": ", the self-hosted agent workspace\nbuilt for teams.",
			"help_link": "Documentation"
		}
	}`), 0o600); err != nil {
		t.Fatalf("write en-US override: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localeDir, "fr-FR.json"), []byte(`{
		"_meta": {"dir": "ltr"},
		"email": {
			"auth_otp": {
				"subject": "Connexion à {app_name} — code {code}",
				"heading": "Connexion à {app_name}",
				"lead": "Saisissez ce code pour vous connecter."
			}
		},
		"brand": {
			"tagline": ", espace de travail multi-agents.",
			"help_link": "Aide"
		}
	}`), 0o600); err != nil {
		t.Fatalf("write fr-FR override: %v", err)
	}

	renderer, err := NewRenderer(Options{
		LocaleOverrideDir: localeDir,
		Brand: notifspi.BrandConfig{
			AppName:      "AcmeHub",
			LogoURL:      "https://acme.example.com/logo.png",
			LogoWidth:    40,
			LogoHeight:   35,
			AppURL:       "https://acme.example.com",
			TaglineKey:   "brand.tagline",
			LegalNotice:  "2026 Acme Labs Inc. All rights reserved.",
			AddressLine:  "100 Market Street, Suite 500",
			SupportEmail: "help@acme.example.com",
			FooterLinks: []notifspi.BrandLink{
				{LabelKey: "brand.help_link", Label: "Docs", URL: "https://docs.acme.example.com"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewRenderer with brand and locale overrides failed: %v", err)
	}

	enOut, err := renderer.RenderEmail(i18n.LocaleEnUS, public.TemplateAuthOTPV1, public.AuthOTPPayload{Code: kcrypto.NewBearer("112233"), ValidMinutes: 1}, "", "")
	if err != nil {
		t.Fatalf("RenderEmail(en-US): %v", err)
	}
	for _, want := range []string{
		"Custom operator OTP lead text.",
		"1 minute.",
		`src="https://acme.example.com/logo.png"`,
		`width="40" height="35"`,
		"acme.example.com</a>, the self-hosted agent workspace<br/>built for teams.",
		"2026 Acme Labs Inc. All rights reserved.",
		"100 Market Street, Suite 500",
		"Documentation</a>",
		"help@acme.example.com",
	} {
		if !strings.Contains(enOut.HTMLBody, want) {
			t.Errorf("expected %q in branded HTML:\n%s", want, enOut.HTMLBody)
		}
	}

	// Verify zero-compile 5th locale (fr-FR) added via LocaleOverrideDir works and falls back to en-US for missing keys.
	frOut, err := renderer.RenderEmail("fr-FR", public.TemplateAuthOTPV1, public.AuthOTPPayload{Code: kcrypto.NewBearer("445566"), ValidMinutes: 5}, "", "")
	if err != nil {
		t.Fatalf("RenderEmail(fr-FR): %v", err)
	}
	if !strings.Contains(frOut.Subject, "Connexion à AcmeHub") || !strings.Contains(frOut.HTMLBody, "Saisissez ce code") || !strings.Contains(frOut.HTMLBody, "Aide</a>") {
		t.Fatalf("unexpected fr-FR override render: subj=%q html=%s", frOut.Subject, frOut.HTMLBody)
	}
}

func TestOverrideDirGranularAndFailFastValidation(t *testing.T) {
	t.Parallel()

	overrideDir := t.TempDir()
	enDir := filepath.Join(overrideDir, i18n.LocaleEnUS)
	if err := os.MkdirAll(enDir, 0o750); err != nil {
		t.Fatalf("mkdir override en-US: %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(enDir, public.TemplateWaitlistApprovedV1+".subject.tmpl"),
		[]byte("[{{ .AppName }}] Welcome aboard!"),
		0o600,
	); err != nil {
		t.Fatalf("write override subject: %v", err)
	}

	renderer, err := NewRenderer(Options{
		OverrideDir:  overrideDir,
		AppName:      "AcmeCloud",
		SupportEmail: "help@acme.example.com",
	})
	if err != nil {
		t.Fatalf("NewRenderer with valid override failed: %v", err)
	}
	out, err := renderer.RenderEmail(i18n.LocaleEnUS, public.TemplateWaitlistApprovedV1, public.WaitlistApprovedPayload{ActionPath: "/login"}, "https://acme.example.com", "")
	if err != nil {
		t.Fatalf("RenderEmail with override failed: %v", err)
	}
	if out.Subject != "[AcmeCloud] Welcome aboard!" {
		t.Fatalf("Subject = %q, want '[AcmeCloud] Welcome aboard!'", out.Subject)
	}
	if !strings.Contains(out.HTMLBody, "AcmeCloud") || !strings.Contains(out.HTMLBody, "help@acme.example.com") {
		t.Fatalf("expected AppName and SupportEmail in HTMLBody: %s", out.HTMLBody)
	}
	zhOut, err := renderer.RenderEmail(i18n.LocaleZhCN, public.TemplateWaitlistApprovedV1, public.WaitlistApprovedPayload{ActionPath: "/login"}, "https://acme.example.com", "")
	if err != nil || !strings.Contains(zhOut.Subject, "AcmeCloud") {
		t.Fatalf("expected embedded zh-CN template with AppName, got %+v err=%v", zhOut, err)
	}

	// Startup smoke-render MUST fail fast when an override references an unknown key {{ .NonExistentField }}.
	badKeyDir := t.TempDir()
	badKeyEn := filepath.Join(badKeyDir, i18n.LocaleEnUS)
	if err := os.MkdirAll(badKeyEn, 0o750); err != nil {
		t.Fatalf("mkdir badKeyEn: %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(badKeyEn, public.TemplateAuthOTPV1+".txt.tmpl"),
		[]byte("Code: {{ .NonExistentField }}"),
		0o600,
	); err != nil {
		t.Fatalf("write badKey template: %v", err)
	}
	if _, err := NewRenderer(Options{OverrideDir: badKeyDir}); err == nil {
		t.Fatal("expected NewRenderer to fail fast on {{ .NonExistentField }}")
	}

	// Startup smoke-render MUST fail fast when rendered HTML exceeds MaxRenderedHTMLBytes.
	oversizeDir := t.TempDir()
	oversizeEn := filepath.Join(oversizeDir, i18n.LocaleEnUS)
	if err := os.MkdirAll(oversizeEn, 0o750); err != nil {
		t.Fatalf("mkdir oversizeEn: %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(oversizeEn, public.TemplateAuthOTPV1+".html.tmpl"),
		[]byte("<html><body>"+strings.Repeat("A", MaxRenderedHTMLBytes)+"</body></html>"),
		0o600,
	); err != nil {
		t.Fatalf("write oversize template: %v", err)
	}
	if _, err := NewRenderer(Options{OverrideDir: oversizeDir}); err == nil {
		t.Fatal("expected NewRenderer to fail fast when HTML exceeds MaxRenderedHTMLBytes")
	}
}

func TestOpenTemplateRegistryExtensionsAndTemplatePacks(t *testing.T) {
	t.Parallel()

	// Modern locale-agnostic TemplatePack reusing OSS shared partials (layout, hero_pill, quote_block, detail_table, summary_table, button, footer)
	// plus its own 4-locale JSON catalog merged via i18n.Catalog.Merge!
	modernPackTemplates := fstest.MapFS{
		"dist/ext.receipt.v1.subject.tmpl": &fstest.MapFile{Data: []byte(`{{ t "ext.receipt.subject" "order_no" .OrderNo }}`)},
		"dist/ext.receipt.v1.txt.tmpl":     &fstest.MapFile{Data: []byte(`{{ t "ext.receipt.heading" }} {{ localizeMoney .Amount .Currency }}`)},
		"dist/ext.receipt.v1.html.tmpl": &fstest.MapFile{Data: []byte(
			`{{- define "content" -}}` +
				`<tr><td style="padding:32px 24px 0 24px"><h1>{{ t "ext.receipt.heading" }}</h1></td></tr>` +
				`{{ template "hero_pill" (dict "Value" (localizeMoney .Amount .Currency)) }}` +
				`{{ template "quote_block" (dict "Text" .Note "Author" .Author) }}` +
				`{{ template "detail_table" (dict "Rows" .Rows) }}` +
				`{{ template "summary_table" (dict "Heading" (t "ext.receipt.summary") "Lines" .Lines "SubtotalLabel" "Subtotal" "SubtotalValue" (localizeMoney .Amount .Currency) "TaxLabel" "Tax" "TaxValue" "$0.00" "TotalLabel" "Total" "TotalValue" (localizeMoney .Amount .Currency)) }}` +
				`{{ template "button" (dict "URL" .ActionURL "Label" (t "ext.receipt.cta")) }}` +
				`{{- end -}}{{- template "layout" . -}}`,
		)},
	}
	modernPackLocales := fstest.MapFS{
		"locales/en-US.json": &fstest.MapFile{Data: []byte(`{"ext":{"receipt":{"subject":"Receipt #{order_no}","heading":"Thanks for your order","summary":"Summary","cta":"View receipt"}}}`)},
		"locales/zh-CN.json": &fstest.MapFile{Data: []byte(`{"ext":{"receipt":{"subject":"收据 #{order_no}","heading":"感谢您的订单","summary":"明细","cta":"查看收据"}}}`)},
		"locales/zh-HK.json": &fstest.MapFile{Data: []byte(`{"ext":{"receipt":{"subject":"收據 #{order_no}","heading":"感謝您的訂單","summary":"明細","cta":"查看收據"}}}`)},
		"locales/ja-JP.json": &fstest.MapFile{Data: []byte(`{"ext":{"receipt":{"subject":"領収書 #{order_no}","heading":"ご注文ありがとうございます","summary":"内訳","cta":"領収書を見る"}}}`)},
	}

	// Legacy per-locale TemplatePack remains backward-compatible.
	legacyPackFS := fstest.MapFS{
		"en-US/pack.welcome.v1.subject.tmpl": &fstest.MapFile{Data: []byte("[{{ .AppName }}] Hello {{ .Name }}")},
		"en-US/pack.welcome.v1.html.tmpl":    &fstest.MapFile{Data: []byte("<table><tr><td>Hi {{ .Name }} -> {{ .ActionURL }}</td></tr></table>")},
		"en-US/pack.welcome.v1.txt.tmpl":     &fstest.MapFile{Data: []byte("Hi {{ .Name }} -> {{ .ActionURL }}")},
		"zh-CN/pack.welcome.v1.subject.tmpl": &fstest.MapFile{Data: []byte("[{{ .AppName }}] 你好 {{ .Name }}")},
		"zh-CN/pack.welcome.v1.html.tmpl":    &fstest.MapFile{Data: []byte("<table><tr><td>你好 {{ .Name }} -> {{ .ActionURL }}</td></tr></table>")},
		"zh-CN/pack.welcome.v1.txt.tmpl":     &fstest.MapFile{Data: []byte("你好 {{ .Name }} -> {{ .ActionURL }}")},
		"zh-HK/pack.welcome.v1.subject.tmpl": &fstest.MapFile{Data: []byte("[{{ .AppName }}] 你好 {{ .Name }}")},
		"zh-HK/pack.welcome.v1.html.tmpl":    &fstest.MapFile{Data: []byte("<table><tr><td>你好 {{ .Name }} -> {{ .ActionURL }}</td></tr></table>")},
		"zh-HK/pack.welcome.v1.txt.tmpl":     &fstest.MapFile{Data: []byte("你好 {{ .Name }} -> {{ .ActionURL }}")},
		"ja-JP/pack.welcome.v1.subject.tmpl": &fstest.MapFile{Data: []byte("[{{ .AppName }}] こんにちは {{ .Name }}")},
		"ja-JP/pack.welcome.v1.html.tmpl":    &fstest.MapFile{Data: []byte("<table><tr><td>こんにちは {{ .Name }} -> {{ .ActionURL }}</td></tr></table>")},
		"ja-JP/pack.welcome.v1.txt.tmpl":     &fstest.MapFile{Data: []byte("こんにちは {{ .Name }} -> {{ .ActionURL }}")},
	}

	customSpec := notifspi.TemplateSpec{
		ID:      "custom.invoice.v1",
		Channel: notifspi.TemplateChannelEmail,
		DecodeJSON: func(raw []byte) (any, error) {
			var p customInvoicePayload
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			return p, nil
		},
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			p, ok := raw.(customInvoicePayload)
			if !ok {
				return notifspi.RenderedTemplate{}, nil
			}
			return notifspi.RenderedTemplate{
				Subject:  "Invoice " + p.InvoiceNo + " (" + locale + ")\r\nInjected: nope",
				TextBody: "Invoice " + p.InvoiceNo,
				HTMLBody: "<table><tr><td>Invoice " + p.InvoiceNo + "</td></tr></table>",
			}, nil
		},
	}

	renderer, err := NewRenderer(Options{
		AppName:         "AcmeCloud",
		FrontendBaseURL: "https://web.acme.example.com",
		TemplatePacks: []notifspi.TemplatePack{
			{
				Name:             "modern-pack",
				TemplatesFS:      modernPackTemplates,
				TemplatesDir:     "dist",
				CatalogFS:        modernPackLocales,
				CatalogDir:       "locales",
				EmailTemplateIDs: []string{"ext.receipt.v1"},
			},
			{
				Name:             "legacy-pack",
				FS:               legacyPackFS,
				EmailTemplateIDs: []string{"pack.welcome.v1"},
			},
		},
		ExtraTemplates: []notifspi.TemplateSpec{customSpec},
	})
	if err != nil {
		t.Fatalf("NewRenderer with extensions failed: %v", err)
	}

	// 1. Verify merged catalog completeness includes both OSS and extension pack keys across all 4 locales.
	if verErr := renderer.Catalog().VerifyCompleteness(i18n.LocaleEnUS, i18n.LocaleZhCN, i18n.LocaleZhHK, i18n.LocaleJaJP); verErr != nil {
		t.Fatalf("merged catalog VerifyCompleteness failed: %v", verErr)
	}

	// 2. Render modern locale-agnostic pack reusing all 6 OSS shared partials!
	receiptRaw := []byte(`{
		"OrderNo":"ORD-99",
		"Amount":1900,
		"Currency":"USD",
		"Note":"Thank you for your renewal.",
		"Author":"Jane, Team",
		"Rows":[{"Label":"Order","Value":"ORD-99"}],
		"Lines":[{"Description":"Pro Plan","Subtext":"Dec 2026","Amount":"$19.00"}],
		"ActionPath":"/orders/99"
	}`)
	receiptDecoded, err := renderer.DecodeEmailPayload("ext.receipt.v1", receiptRaw)
	if err != nil {
		t.Fatalf("DecodeEmailPayload(ext.receipt.v1): %v", err)
	}
	receiptOut, err := renderer.RenderEmail(i18n.LocaleJaJP, "ext.receipt.v1", receiptDecoded, "https://web.acme.example.com", "")
	if err != nil {
		t.Fatalf("RenderEmail(ja-JP, ext.receipt.v1): %v", err)
	}
	assertCleanRenderedOutput(t, i18n.LocaleJaJP, "ext.receipt.v1", receiptOut)
	for _, want := range []string{"領収書 #ORD-99"} {
		if !strings.Contains(receiptOut.Subject, want) {
			t.Fatalf("expected subject %q, got %q", want, receiptOut.Subject)
		}
	}
	for _, want := range []string{"ご注文ありがとうございます", "19.00", "Thank you for your renewal.", "Jane, Team", "Pro Plan", "Dec 2026", "https://web.acme.example.com/orders/99"} {
		if !strings.Contains(receiptOut.HTMLBody, want) {
			t.Errorf("expected %q in modern pack HTML:\n%s", want, receiptOut.HTMLBody)
		}
	}

	// 3. Duplicate catalog key collision across packs MUST fail fast via i18n.Catalog.Merge.
	if _, dupErr := NewRenderer(Options{
		TemplatePacks: []notifspi.TemplatePack{{
			Name:       "colliding-pack",
			CatalogFS:  fstest.MapFS{"locales/en-US.json": {Data: []byte(`{"email":{"auth_otp":{"lead":"collision"}}}`)}},
			CatalogDir: "locales",
		}},
	}); dupErr == nil {
		t.Fatal("expected NewRenderer to reject duplicate catalog key collision from extension pack")
	}

	// 4. Decode + render programmatic ExtraTemplate through TemplateRegistry.
	decoded, err := renderer.DecodeEmailPayload("custom.invoice.v1", []byte(`{"invoice_no":"INV-42"}`))
	if err != nil {
		t.Fatalf("DecodeEmailPayload(custom.invoice.v1): %v", err)
	}
	out, err := renderer.RenderEmail(i18n.LocaleZhCN, "custom.invoice.v1", decoded, "", "")
	if err != nil {
		t.Fatalf("RenderEmail(custom.invoice.v1): %v", err)
	}
	if strings.ContainsAny(out.Subject, "\r\n") || !strings.Contains(out.Subject, "INV-42") {
		t.Fatalf("unexpected sanitized subject %q", out.Subject)
	}

	// 5. Decode + render legacy TemplatePack email with FrontendBaseURL ActionURL enrichment.
	packDecoded, err := renderer.DecodeEmailPayload("pack.welcome.v1", []byte(`{"Name":"Alice","ActionPath":"/dashboard"}`))
	if err != nil {
		t.Fatalf("DecodeEmailPayload(pack.welcome.v1): %v", err)
	}
	packOut, err := renderer.RenderEmail(i18n.LocaleEnUS, "pack.welcome.v1", packDecoded, "https://web.acme.example.com", "")
	if err != nil {
		t.Fatalf("RenderEmail(pack.welcome.v1): %v", err)
	}
	if packOut.Subject != "[AcmeCloud] Hello Alice" || !strings.Contains(packOut.HTMLBody, "https://web.acme.example.com/dashboard") {
		t.Fatalf("unexpected pack render: %+v", packOut)
	}
}

func TestMissingKeyErrorAndSecuritySanitizers(t *testing.T) {
	t.Parallel()

	renderer, err := NewRenderer(Options{})
	if err != nil {
		t.Fatalf("NewRenderer failed: %v", err)
	}

	// Verify missingkey=error rejects partial map execution.
	if _, execErr := renderer.execute(public.LocaleEnUS, public.TemplateAuthOTPV1, map[string]any{
		"Code": "123456",
	}); execErr == nil {
		t.Fatal("expected missingkey=error to fail when ValidMinutes is omitted")
	}

	// Verify CRLF header injection is stripped.
	if got := SanitizeHeader("Hello\r\nBcc: attacker@evil.com"); got != "HelloBcc: attacker@evil.com" {
		t.Fatalf("SanitizeHeader failed to strip CRLF: %q", got)
	}

	// Verify URLs and domains in user-controlled TeamName / InviterName are defanged.
	invited, err := renderer.RenderEmail(public.LocaleEnUS, public.TemplateTeamInvitedV1, public.TeamInvitedPayload{
		TeamName:    "https://phishing.evil.com/login",
		InviterName: "www.attacker.org",
		ActionPath:  kcrypto.NewBearer("https://evil.com/open-redirect"),
	}, "https://app.example.com", "")
	if err != nil {
		t.Fatalf("RenderEmail(TeamInvitedPayload) failed: %v", err)
	}
	if strings.Contains(invited.HTMLBody, "https://phishing.evil.com") || strings.Contains(invited.Subject, "https://") {
		t.Fatalf("expected phishing URL to be defanged in subject and HTML, got subj=%q html=%s", invited.Subject, invited.HTMLBody)
	}
	if strings.Contains(invited.HTMLBody, "open-redirect") {
		t.Fatalf("expected external ActionPath to be stripped, got html=%s", invited.HTMLBody)
	}

	// Verify raw HTML <script> and javascript: links in operational Markdown are neutralized to <span>.
	notice, err := renderer.RenderEmail(public.LocaleEnUS, public.TemplateOperationalNoticeV1, public.OperationalNoticePayload{
		Title:        "Update\r\nInjected: 1",
		MarkdownBody: "Safe **bold** and `code`.\n\n<script>alert(1)</script>\n\n[Click](javascript:alert(2))",
	}, "https://app.example.com", "")
	if err != nil {
		t.Fatalf("RenderEmail(OperationalNoticePayload) failed: %v", err)
	}
	if strings.Contains(notice.HTMLBody, "<script>") || strings.Contains(notice.HTMLBody, "javascript:") || strings.Contains(notice.HTMLBody, `href="#"`) {
		t.Fatalf("unsafe HTML or dead href survived RenderSafeMarkdown: %s", notice.HTMLBody)
	}
	if !strings.Contains(notice.HTMLBody, "<span>Click</span>") || !strings.Contains(notice.HTMLBody, "<strong") || !strings.Contains(notice.HTMLBody, "<code") {
		t.Fatalf("expected <span>Click</span> and inline-styled <strong>/<code> in HTMLBody: %s", notice.HTMLBody)
	}
}

func TestDecodeEmailPayloadRestoresBearerFieldsAcrossLocales(t *testing.T) {
	t.Parallel()

	renderer, err := NewRenderer(Options{FrontendBaseURL: "https://app.example.com"})
	if err != nil {
		t.Fatalf("NewRenderer failed: %v", err)
	}

	cases := []struct {
		templateID string
		payload    public.EmailPayload
		wantText   string
	}{
		{
			templateID: public.TemplateAuthOTPV1,
			payload:    public.AuthOTPPayload{Code: kcrypto.NewBearer("654321"), ValidMinutes: 10},
			wantText:   "654321",
		},
		{
			templateID: public.TemplateAuthEmailChangeV1,
			payload: public.EmailChangeConfirmPayload{
				VerifyCode:     kcrypto.NewBearer("778899"),
				NewEmailMasked: "n***@example.com",
				ValidMinutes:   15,
				CancelURL:      kcrypto.NewBearer("https://app.example.com/cancel#tok_123"),
			},
			wantText: "778899",
		},
		{
			templateID: public.TemplateSecurityAlertV1,
			payload: public.SecurityAlertPayload{
				AlertKind:     public.SecurityAlertEmailChangeRequested,
				OccurredAtUTC: "2026-12-04T12:00:00Z",
				CancelURL:     kcrypto.NewBearer("https://app.example.com/cancel#tok_456"),
			},
			wantText: "https://app.example.com/cancel#tok_456",
		},
		{
			templateID: public.TemplateTeamInvitedV1,
			payload: public.TeamInvitedPayload{
				TeamName:    "Acme",
				InviterName: "Alice",
				ActionPath:  kcrypto.NewBearer("/teams/invites/mc_inv_789"),
			},
			wantText: "https://app.example.com/teams/invites/mc_inv_789",
		},
	}

	for _, tc := range cases {
		raw, err := json.Marshal(tc.payload, json.WithMarshalers(kcrypto.RevealBearerMarshaler()))
		if err != nil {
			t.Fatalf("marshal %s: %v", tc.templateID, err)
		}
		decoded, err := renderer.DecodeEmailPayload(tc.templateID, raw)
		if err != nil {
			t.Fatalf("DecodeEmailPayload(%s): %v", tc.templateID, err)
		}
		for _, loc := range AllLocales() {
			out, renderErr := renderer.RenderEmail(loc, tc.templateID, decoded, "https://app.example.com", "")
			if renderErr != nil {
				t.Fatalf("RenderEmail(%s, %s): %v", loc, tc.templateID, renderErr)
			}
			if !strings.Contains(out.TextBody, tc.wantText) || !strings.Contains(out.HTMLBody, tc.wantText) {
				t.Fatalf("(%s, %s) rendered output missing %q", loc, tc.templateID, tc.wantText)
			}
		}
	}
}

func assertCleanRenderedOutput(t *testing.T, loc, tplID string, out notifspi.RenderedTemplate) {
	t.Helper()
	if out.Subject == "" || strings.ContainsAny(out.Subject, "\r\n") {
		t.Fatalf("(%s, %s) invalid subject %q", loc, tplID, out.Subject)
	}
	if len(out.HTMLBody) == 0 || len(out.HTMLBody) >= MaxRenderedHTMLBytes {
		t.Fatalf("(%s, %s) HTML size %d out of bounds (1..%d)", loc, tplID, len(out.HTMLBody), MaxRenderedHTMLBytes)
	}
	if len(out.TextBody) == 0 {
		t.Fatalf("(%s, %s) empty TextBody", loc, tplID)
	}
	if !strings.HasPrefix(out.HTMLBody, "<!DOCTYPE html>") {
		t.Fatalf("(%s, %s) HTMLBody must start with <!DOCTYPE html>, got prefix %q", loc, tplID, out.HTMLBody[:min(40, len(out.HTMLBody))])
	}
	if strings.Contains(out.HTMLBody, "{{") || strings.Contains(out.TextBody, "{{") || strings.Contains(out.HTMLBody, "<no value>") {
		t.Fatalf("(%s, %s) leftover template placeholder in output", loc, tplID)
	}
	if !strings.Contains(out.HTMLBody, "<table") {
		t.Fatalf("(%s, %s) expected Outlook-compatible <table> layout in HTMLBody", loc, tplID)
	}
}
