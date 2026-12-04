package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/domains/notifications"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

const (
	galleryFromAddr       = "gallery@dev.memoh.local"
	galleryFromHeader     = "Memoh Gallery <gallery@dev.memoh.local>"
	galleryToAddr         = "gallery@dev.memoh.local"
	galleryUnsubURL       = "http://127.0.0.1:18080/webhooks/v1/unsubscribe/devsim-gallery-token"
	galleryAuditWaitLimit = 10 * time.Second
)

var (
	errMissingSamplePayload    = errors.New("devsim: missing sample payload for registered template")
	errHTMLScoreBelowThreshold = errors.New("devsim: one or more email templates scored below min-html-score")

	galleryLocales = []string{
		notifpub.LocaleEnUS,
		notifpub.LocaleZhCN,
		notifpub.LocaleZhHK,
		notifpub.LocaleJaJP,
	}
)

type samplePayloadEntry struct {
	emailPayload notifpub.EmailPayload
	inboxPayload notifpub.InboxPayload
}

type renderedEmailItem struct {
	templateID string
	locale     string
	subject    string
	textBody   string
	htmlBody   string
	htmlBytes  int
}

type renderedInboxItem struct {
	templateID string
	locale     string
	title      string
	textBody   string
}

type galleryWarningSummary struct {
	Slug        string  `json:"slug"`
	Title       string  `json:"title"`
	Category    string  `json:"category"`
	Supported   float64 `json:"supported"`
	Unsupported float64 `json:"unsupported"`
	URL         string  `json:"url,omitzero"`
}

type galleryEmailAuditResult struct {
	TemplateID       string                  `json:"template_id"`
	Locale           string                  `json:"locale"`
	MessageID        string                  `json:"message_id"`
	Subject          string                  `json:"subject"`
	HTMLBytes        int                     `json:"html_bytes"`
	HTMLScore        float64                 `json:"html_score"`
	PartialScore     float64                 `json:"partial_score"`
	UnsupportedScore float64                 `json:"unsupported_score"`
	LinkCheckErrors  int                     `json:"link_check_errors"`
	LinkCount        int                     `json:"link_count"`
	Warnings         []galleryWarningSummary `json:"warnings,omitzero"`
	Passed           bool                    `json:"passed"`
}

type galleryInboxResult struct {
	TemplateID string `json:"template_id"`
	Locale     string `json:"locale"`
	Title      string `json:"title"`
}

type galleryAuditReport struct {
	RunID        string                    `json:"run_id"`
	MinHTMLScore float64                   `json:"min_html_score"`
	EmailCount   int                       `json:"email_count"`
	InboxCount   int                       `json:"inbox_count"`
	FailedCount  int                       `json:"failed_count"`
	Passed       bool                      `json:"passed"`
	Emails       []galleryEmailAuditResult `json:"emails"`
	Inbox        []galleryInboxResult      `json:"inbox"`
}

func ossSamplePayloads() map[string]samplePayloadEntry {
	out := ossEmailSamplePayloads()
	maps.Copy(out, ossInboxSamplePayloads())
	return out
}

func ossEmailSamplePayloads() map[string]samplePayloadEntry {
	return map[string]samplePayloadEntry{
		notifpub.TemplateAuthOTPV1: {
			emailPayload: notifpub.AuthOTPPayload{
				Code:         crypto.NewBearer("482910"),
				ValidMinutes: 10,
			},
		},
		notifpub.TemplateAuthEmailChangeV1: {
			emailPayload: notifpub.EmailChangeConfirmPayload{
				VerifyCode:     crypto.NewBearer("739104"),
				NewEmailMasked: "n***@dev.memoh.ai",
				ValidMinutes:   15,
				CancelURL:      crypto.NewBearer("http://127.0.0.1:18080/auth/email-change/cancel/devsim-token"),
			},
		},
		notifpub.TemplateSecurityAlertV1: {
			emailPayload: notifpub.SecurityAlertPayload{
				AlertKind:     notifpub.SecurityAlertPasskeyAdded,
				OccurredAtUTC: "2026-12-01T09:30:00Z",
				CancelURL:     crypto.NewBearer("http://127.0.0.1:3000/settings/security"),
			},
		},
		notifpub.TemplateSecurityBreakGlassV1: {
			emailPayload: notifpub.BreakGlassAlertPayload{
				OperatorID: "staff_01900000000070008000000000000020",
				Reason:     "Emergency recovery drill for primary cluster failover",
			},
		},
		notifpub.TemplateTeamInvitedV1: {
			emailPayload: notifpub.TeamInvitedPayload{
				TeamName:    "Memoh Dev Team",
				InviterName: "Founder Dev",
				ActionPath:  crypto.NewBearer("/teams/invites/devsim-invite-token"),
			},
		},
		notifpub.TemplateOperationalNoticeV1: {
			emailPayload: notifpub.OperationalNoticePayload{
				Title:        "Scheduled Maintenance Window",
				MarkdownBody: "Planned database maintenance starts **Sunday 02:00 UTC**.\n\n- Estimated duration: 15 minutes\n- Zero data loss expected",
				ActionPath:   "/status",
				ActionLabel:  "View Status",
			},
		},
		notifpub.TemplateWaitlistJoinedV1: {
			emailPayload: notifpub.WaitlistJoinedPayload{
				ActionPath: "/docs/getting-started",
			},
		},
		notifpub.TemplateWaitlistApprovedV1: {
			emailPayload: notifpub.WaitlistApprovedPayload{
				ActionPath: "/login?welcome=1",
			},
		},
	}
}

func ossInboxSamplePayloads() map[string]samplePayloadEntry {
	return map[string]samplePayloadEntry{
		notifpub.TemplateInboxSecurityAlertV1: {
			inboxPayload: notifpub.SecurityAlertInboxPayload{
				AlertKind:     notifpub.SecurityAlertTOTPEnabled,
				OccurredAtUTC: "2026-12-01T09:30:00Z",
			},
		},
		notifpub.TemplateInboxSystemNoticeV1: {
			inboxPayload: notifpub.SystemNoticeInboxPayload{
				Title: "Workspace Provisioned",
				Body:  "Your self-hosted Memoh 2.0 developer workspace is ready.",
			},
		},
	}
}

func newNotificationsModule(cfgPath string) *notifications.Module {
	notifCfg := defaultDevNotificationsConfig()
	if trimmed := strings.TrimSpace(cfgPath); trimmed != "" {
		if _, statErr := os.Stat(trimmed); statErr == nil {
			if loaded, loadErr := config.Load(bootstrap.DefaultAllInOneConfig(), []string{trimmed}, ""); loadErr == nil {
				notifCfg = loaded.Notifications
			}
		}
	}
	return notifications.New(notifCfg, notifications.Dependencies{})
}

func defaultDevNotificationsConfig() notifications.Config {
	cfg := notifications.DefaultConfig()
	cfg.SuppressionPepper = config.NewSecret("devsim-notifications-suppression-pepper")
	cfg.UnsubscribeSecret = config.NewSecret("devsim-notifications-unsubscribe-secret")
	cfg.JobPayloadEncryptionKey = config.NewSecret("devsim-notifications-job-payload-key")
	cfg.SMTP.TLSPolicy = notifications.SMTPTLSNone
	return cfg
}

func renderAllOSSGallery(mod *notifications.Module) ([]renderedEmailItem, []renderedInboxItem, error) {
	samples := ossSamplePayloads()
	registered := mod.RegisteredTemplateIDs()
	if len(registered) == 0 {
		return nil, nil, errors.New("devsim: notifications module returned no registered templates")
	}

	var (
		emails []renderedEmailItem
		inbox  []renderedInboxItem
	)
	for _, id := range registered {
		sample, ok := samples[id]
		if !ok {
			return nil, nil, fmt.Errorf("%w: %q", errMissingSamplePayload, id)
		}
		if err := renderTemplateAcrossLocales(mod, id, sample, &emails, &inbox); err != nil {
			return nil, nil, err
		}
	}
	return emails, inbox, nil
}

func renderTemplateAcrossLocales(
	mod *notifications.Module,
	templateID string,
	sample samplePayloadEntry,
	emails *[]renderedEmailItem,
	inbox *[]renderedInboxItem,
) error {
	for _, loc := range galleryLocales {
		switch {
		case sample.emailPayload != nil:
			out, err := mod.RenderEmailPreview(loc, templateID, sample.emailPayload, galleryUnsubURL)
			if err != nil {
				return fmt.Errorf("render email (%s, %s): %w", templateID, loc, err)
			}
			*emails = append(*emails, renderedEmailItem{
				templateID: templateID,
				locale:     loc,
				subject:    out.Subject,
				textBody:   out.TextBody,
				htmlBody:   out.HTMLBody,
				htmlBytes:  len(out.HTMLBody),
			})
		case sample.inboxPayload != nil:
			_, out, err := mod.RenderInboxPreview(loc, sample.inboxPayload)
			if err != nil {
				return fmt.Errorf("render inbox (%s, %s): %w", templateID, loc, err)
			}
			*inbox = append(*inbox, renderedInboxItem{
				templateID: templateID,
				locale:     loc,
				title:      out.Title,
				textBody:   out.TextBody,
			})
		default:
			return fmt.Errorf("%w: empty sample entry for %q", errMissingSamplePayload, templateID)
		}
	}
	return nil
}

func runEmailGallery(
	ctx context.Context,
	opts simOptions,
	mp *mailpitClient,
) (galleryAuditReport, error) {
	//nolint:contextcheck // notifications.New constructs synchronous embedded templates without accepting a request context.
	mod := newNotificationsModule(opts.cfgPath)
	defer func() { _ = mod.Close() }()

	emails, inboxItems, err := renderAllOSSGallery(mod)
	if err != nil {
		return galleryAuditReport{}, err
	}

	runID := "gal-" + strings.ReplaceAll(uuid.NewV4().String(), "-", "")[:10]
	for _, item := range emails {
		if err := deliverGalleryEmailSMTP(opts.smtpAddr, runID, item); err != nil {
			return galleryAuditReport{}, fmt.Errorf("smtp deliver (%s, %s): %w", item.templateID, item.locale, err)
		}
	}

	return auditRenderedGallery(ctx, mp, runID, emails, inboxItems, opts.minHTMLScore, opts.checkLinks)
}

func auditRenderedGallery(
	ctx context.Context,
	mp *mailpitClient,
	runID string,
	emails []renderedEmailItem,
	inboxItems []renderedInboxItem,
	minHTMLScore float64,
	checkLinks bool,
) (galleryAuditReport, error) {
	report := galleryAuditReport{
		RunID:        runID,
		MinHTMLScore: minHTMLScore,
		EmailCount:   len(emails),
		InboxCount:   len(inboxItems),
		Passed:       true,
		Emails:       make([]galleryEmailAuditResult, 0, len(emails)),
		Inbox:        make([]galleryInboxResult, 0, len(inboxItems)),
	}
	for _, in := range inboxItems {
		report.Inbox = append(report.Inbox, galleryInboxResult{
			TemplateID: in.templateID,
			Locale:     in.locale,
			Title:      in.title,
		})
	}

	for _, item := range emails {
		res, err := auditSingleEmail(ctx, mp, runID, item, minHTMLScore, checkLinks)
		if err != nil {
			return report, err
		}
		if !res.Passed {
			report.FailedCount++
			report.Passed = false
		}
		report.Emails = append(report.Emails, res)
	}

	if !report.Passed {
		return report, fmt.Errorf("%w: %d/%d email(s) below %.1f", errHTMLScoreBelowThreshold, report.FailedCount, report.EmailCount, minHTMLScore)
	}
	return report, nil
}

func auditSingleEmail(
	ctx context.Context,
	mp *mailpitClient,
	runID string,
	item renderedEmailItem,
	minHTMLScore float64,
	checkLinks bool,
) (galleryEmailAuditResult, error) {
	marker := gallerySubjectMarker(runID, item.templateID, item.locale)
	msg, err := mp.waitForMessage(ctx, galleryAuditWaitLimit, func(m mailpitMessageSummary) bool {
		return strings.Contains(m.Subject, marker)
	})
	if err != nil {
		return galleryEmailAuditResult{}, fmt.Errorf("find mailpit message %s: %w", marker, err)
	}

	htmlRes, err := mp.htmlCheck(ctx, msg.ID)
	if err != nil {
		return galleryEmailAuditResult{}, fmt.Errorf("html-check (%s, %s): %w", item.templateID, item.locale, err)
	}
	var linkRes mailpitLinkCheckResponse
	if checkLinks {
		linkRes, err = mp.linkCheck(ctx, msg.ID)
		if err != nil {
			return galleryEmailAuditResult{}, fmt.Errorf("link-check (%s, %s): %w", item.templateID, item.locale, err)
		}
	}

	warnings := make([]galleryWarningSummary, 0, len(htmlRes.Warnings))
	for _, w := range htmlRes.Warnings {
		warnings = append(warnings, galleryWarningSummary{
			Slug:        w.Slug,
			Title:       w.Title,
			Category:    w.Category,
			Supported:   w.Score.Supported,
			Unsupported: w.Score.Unsupported,
			URL:         w.URL,
		})
	}
	passed := htmlRes.Total.Supported >= minHTMLScore
	return galleryEmailAuditResult{
		TemplateID:       item.templateID,
		Locale:           item.locale,
		MessageID:        msg.ID,
		Subject:          item.subject,
		HTMLBytes:        item.htmlBytes,
		HTMLScore:        htmlRes.Total.Supported,
		PartialScore:     htmlRes.Total.Partial,
		UnsupportedScore: htmlRes.Total.Unsupported,
		LinkCheckErrors:  linkRes.Errors,
		LinkCount:        len(linkRes.Links),
		Warnings:         warnings,
		Passed:           passed,
	}, nil
}

func gallerySubjectMarker(runID, templateID, locale string) string {
	return fmt.Sprintf("[%s][%s][%s]", runID, templateID, locale)
}

func deliverGalleryEmailSMTP(smtpAddr, runID string, item renderedEmailItem) error {
	raw, err := buildMultipartGalleryMessage(runID, item)
	if err != nil {
		return err
	}
	return smtp.SendMail(smtpAddr, nil, galleryFromAddr, []string{galleryToAddr}, raw)
}

func buildMultipartGalleryMessage(runID string, item renderedEmailItem) ([]byte, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	marker := gallerySubjectMarker(runID, item.templateID, item.locale)
	fullSubject := marker + " " + item.subject
	encodedSubject := mime.QEncoding.Encode("utf-8", fullSubject)

	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\n", galleryFromHeader)
	fmt.Fprintf(&msg, "To: %s\r\n", galleryToAddr)
	fmt.Fprintf(&msg, "Subject: %s\r\n", encodedSubject)
	fmt.Fprintf(&msg, "X-Tags: devsim,email-gallery,%s,%s\r\n", item.templateID, item.locale)
	fmt.Fprintf(&msg, "X-Memoh-Gallery-Run: %s\r\n", runID)
	fmt.Fprintf(&msg, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&msg, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", mw.Boundary())

	if err := writeQPPart(mw, "text/plain; charset=UTF-8", item.textBody); err != nil {
		return nil, err
	}
	if err := writeQPPart(mw, "text/html; charset=UTF-8", item.htmlBody); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	msg.Write(body.Bytes())
	return msg.Bytes(), nil
}

func writeQPPart(mw *multipart.Writer, contentType, content string) error {
	hdr := make(textproto.MIMEHeader)
	hdr.Set("Content-Type", contentType)
	hdr.Set("Content-Transfer-Encoding", "quoted-printable")
	part, err := mw.CreatePart(hdr)
	if err != nil {
		return err
	}
	qp := quotedprintable.NewWriter(part)
	if _, err := qp.Write([]byte(content)); err != nil {
		return err
	}
	return qp.Close()
}
