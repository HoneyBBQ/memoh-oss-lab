package simlib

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
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

const (
	// GalleryFromAddr is the SMTP envelope sender used for email gallery audits.
	GalleryFromAddr = "gallery@dev.memoh.local"
	// GalleryDefaultFromHeader is the default From header used by OSS email gallery audits.
	GalleryDefaultFromHeader = "Memoh Gallery <gallery@dev.memoh.local>"
	// GalleryToAddr is the SMTP recipient address used for email gallery audits.
	GalleryToAddr = "gallery@dev.memoh.local"
	// GalleryTeamName is the sample team display name used in rendered gallery payloads.
	GalleryTeamName = "Memoh Dev Team"
	// GalleryUnsubURL is the sample unsubscribe URL passed when rendering preview emails.
	GalleryUnsubURL = "http://127.0.0.1:18080/webhooks/v1/unsubscribe/devsim-gallery-token"
	// GalleryAuditWaitLimit is the per-message Mailpit polling timeout during gallery audits.
	GalleryAuditWaitLimit = 10 * time.Second
)

var (
	// ErrMissingSamplePayload is returned when a registered notification template lacks a devsim sample payload.
	ErrMissingSamplePayload = errors.New("devsim: missing sample payload for registered template")
	// ErrHTMLScoreBelowThreshold is returned when any audited email falls below min-html-score.
	ErrHTMLScoreBelowThreshold = errors.New("devsim: one or more email templates scored below min-html-score")

	// GalleryLocales lists all locales rendered for every notification template in gallery audits.
	GalleryLocales = []string{
		notifpub.LocaleEnUS,
		notifpub.LocaleZhCN,
		notifpub.LocaleZhHK,
		notifpub.LocaleJaJP,
	}
)

// SamplePayloadEntry provides either an email or an inbox sample payload for a registered template ID.
type SamplePayloadEntry struct {
	// EmailPayload holds a typed email preview payload when rendering email templates.
	EmailPayload notifpub.EmailPayload
	// InboxPayload holds a typed inbox preview payload when rendering inbox templates.
	InboxPayload notifpub.InboxPayload
}

// RenderedEmailItem holds a rendered email preview ready for SMTP delivery and Mailpit HTML auditing.
type RenderedEmailItem struct {
	// TemplateID is the notification template identifier.
	TemplateID string
	// Locale is the BCP-47 locale rendered.
	Locale string
	// Subject is the rendered email subject.
	Subject string
	// TextBody is the rendered plain-text body.
	TextBody string
	// HTMLBody is the rendered HTML body.
	HTMLBody string
	// HTMLBytes is the byte size of HTMLBody.
	HTMLBytes int
}

// RenderedInboxItem holds a rendered inbox notification preview.
type RenderedInboxItem struct {
	// TemplateID is the notification template identifier.
	TemplateID string
	// Locale is the BCP-47 locale rendered.
	Locale string
	// Title is the rendered inbox title.
	Title string
	// TextBody is the rendered inbox plain-text body.
	TextBody string
}

// GalleryWarningSummary captures a condensed Mailpit caniemail HTML warning.
type GalleryWarningSummary struct {
	// Slug is the caniemail feature slug.
	Slug string `json:"slug"`
	// Title is the caniemail feature display title.
	Title string `json:"title"`
	// Category classifies the warning feature.
	Category string `json:"category"`
	// Supported is the percentage of supporting email clients.
	Supported float64 `json:"supported"`
	// Unsupported is the percentage of non-supporting email clients.
	Unsupported float64 `json:"unsupported"`
	// URL links to feature compatibility documentation.
	URL string `json:"url,omitzero"`
}

// GalleryEmailAuditResult records Mailpit HTML and optional link check scores for one rendered email.
type GalleryEmailAuditResult struct {
	// TemplateID is the audited notification template identifier.
	TemplateID string `json:"template_id"`
	// Locale is the audited locale.
	Locale string `json:"locale"`
	// MessageID is the Mailpit message identifier.
	MessageID string `json:"message_id"`
	// Subject is the rendered subject line.
	Subject string `json:"subject"`
	// HTMLBytes is the rendered HTML payload size in bytes.
	HTMLBytes int `json:"html_bytes"`
	// HTMLScore is the Mailpit caniemail supported percentage.
	HTMLScore float64 `json:"html_score"`
	// PartialScore is the Mailpit caniemail partially supported percentage.
	PartialScore float64 `json:"partial_score"`
	// UnsupportedScore is the Mailpit caniemail unsupported percentage.
	UnsupportedScore float64 `json:"unsupported_score"`
	// LinkCheckErrors is the broken link count when link checking is enabled.
	LinkCheckErrors int `json:"link_check_errors"`
	// LinkCount is the total number of checked links when link checking is enabled.
	LinkCount int `json:"link_count"`
	// Warnings lists per-feature caniemail warnings.
	Warnings []GalleryWarningSummary `json:"warnings,omitzero"`
	// Passed reports whether HTMLScore met or exceeded MinHTMLScore.
	Passed bool `json:"passed"`
}

// GalleryInboxResult summarizes a rendered inbox notification entry in the audit report.
type GalleryInboxResult struct {
	// TemplateID is the notification template identifier.
	TemplateID string `json:"template_id"`
	// Locale is the rendered locale.
	Locale string `json:"locale"`
	// Title is the rendered notification title.
	Title string `json:"title"`
}

// GalleryAuditReport summarizes a complete template rendering and Mailpit HTML compatibility audit.
type GalleryAuditReport struct {
	// RunID uniquely tags messages from one gallery audit run.
	RunID string `json:"run_id"`
	// MinHTMLScore is the required minimum Mailpit caniemail support score.
	MinHTMLScore float64 `json:"min_html_score"`
	// EmailCount is the total number of audited email renderings.
	EmailCount int `json:"email_count"`
	// InboxCount is the total number of rendered inbox previews.
	InboxCount int `json:"inbox_count"`
	// FailedCount is the number of emails scoring below MinHTMLScore.
	FailedCount int `json:"failed_count"`
	// Passed reports whether every audited email met MinHTMLScore.
	Passed bool `json:"passed"`
	// Emails holds per-email audit results.
	Emails []GalleryEmailAuditResult `json:"emails"`
	// Inbox holds rendered inbox preview summaries.
	Inbox []GalleryInboxResult `json:"inbox"`
}

// OSSSamplePayloads returns sample payloads for all core OSS email and inbox notification templates.
func OSSSamplePayloads(workspaceReadyBody string) map[string]SamplePayloadEntry {
	out := OSSEmailSamplePayloads()
	maps.Copy(out, OSSInboxSamplePayloads(workspaceReadyBody))
	return out
}

// OSSEmailSamplePayloads returns sample payloads for core OSS email templates.
func OSSEmailSamplePayloads() map[string]SamplePayloadEntry {
	return map[string]SamplePayloadEntry{
		notifpub.TemplateAuthOTPV1: {
			EmailPayload: notifpub.AuthOTPPayload{
				Code:         crypto.NewBearer("482910"),
				ValidMinutes: 10,
			},
		},
		notifpub.TemplateAuthEmailChangeV1: {
			EmailPayload: notifpub.EmailChangeConfirmPayload{
				VerifyCode:     crypto.NewBearer("739104"),
				NewEmailMasked: "n***@dev.memoh.ai",
				ValidMinutes:   15,
				CancelURL:      crypto.NewBearer("http://127.0.0.1:18080/auth/email-change/cancel/devsim-token"),
			},
		},
		notifpub.TemplateSecurityAlertV1: {
			EmailPayload: notifpub.SecurityAlertPayload{
				AlertKind:     notifpub.SecurityAlertPasskeyAdded,
				OccurredAtUTC: "2026-12-01T09:30:00Z",
				CancelURL:     crypto.NewBearer("http://127.0.0.1:3000/settings/security"),
			},
		},
		notifpub.TemplateSecurityBreakGlassV1: {
			EmailPayload: notifpub.BreakGlassAlertPayload{
				OperatorID: "staff_01900000000070008000000000000020",
				Reason:     "Emergency recovery drill for primary cluster failover",
			},
		},
		notifpub.TemplateTeamInvitedV1: {
			EmailPayload: notifpub.TeamInvitedPayload{
				TeamName:    GalleryTeamName,
				InviterName: "Founder Dev",
				ActionPath:  crypto.NewBearer("/teams/invites/devsim-invite-token"),
			},
		},
		notifpub.TemplateOperationalNoticeV1: {
			EmailPayload: notifpub.OperationalNoticePayload{
				Title:        "Scheduled Maintenance Window",
				MarkdownBody: "Planned database maintenance starts **Sunday 02:00 UTC**.\n\n- Estimated duration: 15 minutes\n- Zero data loss expected",
				ActionPath:   "/status",
				ActionLabel:  "View Status",
			},
		},
		notifpub.TemplateWaitlistJoinedV1: {
			EmailPayload: notifpub.WaitlistJoinedPayload{
				ActionPath: "/docs/getting-started",
			},
		},
		notifpub.TemplateWaitlistApprovedV1: {
			EmailPayload: notifpub.WaitlistApprovedPayload{
				ActionPath: "/login?welcome=1",
			},
		},
	}
}

// OSSInboxSamplePayloads returns sample payloads for core OSS inbox templates.
func OSSInboxSamplePayloads(workspaceReadyBody string) map[string]SamplePayloadEntry {
	if workspaceReadyBody == "" {
		workspaceReadyBody = "Your self-hosted Memoh 2.0 developer workspace is ready."
	}
	return map[string]SamplePayloadEntry{
		notifpub.TemplateInboxSecurityAlertV1: {
			InboxPayload: notifpub.SecurityAlertInboxPayload{
				AlertKind:     notifpub.SecurityAlertTOTPEnabled,
				OccurredAtUTC: "2026-12-01T09:30:00Z",
			},
		},
		notifpub.TemplateInboxSystemNoticeV1: {
			InboxPayload: notifpub.SystemNoticeInboxPayload{
				Title: "Workspace Provisioned",
				Body:  workspaceReadyBody,
			},
		},
	}
}

// DefaultDevNotificationsConfig returns an offline-safe development notifications configuration for preview rendering.
func DefaultDevNotificationsConfig() notifications.Config {
	cfg := notifications.DefaultConfig()
	cfg.SuppressionPepper = config.NewSecret("devsim-notifications-suppression-pepper")
	cfg.UnsubscribeSecret = config.NewSecret("devsim-notifications-unsubscribe-secret")
	cfg.JobPayloadEncryptionKey = config.NewSecret("devsim-notifications-job-payload-key")
	cfg.SMTP.TLSPolicy = notifications.SMTPTLSNone
	return cfg
}

// RenderGallery renders every template registered on mod across all GalleryLocales using samples.
func RenderGallery(
	mod *notifications.Module,
	samples map[string]SamplePayloadEntry,
) ([]RenderedEmailItem, []RenderedInboxItem, error) {
	registered := mod.RegisteredTemplateIDs()
	if len(registered) == 0 {
		return nil, nil, errors.New("devsim: notifications module returned no registered templates")
	}

	var (
		emails []RenderedEmailItem
		inbox  []RenderedInboxItem
	)
	for _, id := range registered {
		sample, ok := samples[id]
		if !ok {
			return nil, nil, fmt.Errorf("%w: %q", ErrMissingSamplePayload, id)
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
	sample SamplePayloadEntry,
	emails *[]RenderedEmailItem,
	inbox *[]RenderedInboxItem,
) error {
	for _, loc := range GalleryLocales {
		switch {
		case sample.EmailPayload != nil:
			out, err := mod.RenderEmailPreview(loc, templateID, sample.EmailPayload, GalleryUnsubURL)
			if err != nil {
				return fmt.Errorf("render email (%s, %s): %w", templateID, loc, err)
			}
			*emails = append(*emails, RenderedEmailItem{
				TemplateID: templateID,
				Locale:     loc,
				Subject:    out.Subject,
				TextBody:   out.TextBody,
				HTMLBody:   out.HTMLBody,
				HTMLBytes:  len(out.HTMLBody),
			})
		case sample.InboxPayload != nil:
			_, out, err := mod.RenderInboxPreview(loc, sample.InboxPayload)
			if err != nil {
				return fmt.Errorf("render inbox (%s, %s): %w", templateID, loc, err)
			}
			*inbox = append(*inbox, RenderedInboxItem{
				TemplateID: templateID,
				Locale:     loc,
				Title:      out.Title,
				TextBody:   out.TextBody,
			})
		default:
			return fmt.Errorf("%w: empty sample entry for %q", ErrMissingSamplePayload, templateID)
		}
	}
	return nil
}

// DeliverAndAuditGallery sends rendered emails via SMTP to Mailpit and runs HTML/link audits against every message.
func DeliverAndAuditGallery(
	ctx context.Context,
	mp *MailpitClient,
	smtpAddr, fromHeader string,
	emails []RenderedEmailItem,
	inboxItems []RenderedInboxItem,
	minHTMLScore float64,
	checkLinks bool,
) (GalleryAuditReport, error) {
	if fromHeader == "" {
		fromHeader = GalleryDefaultFromHeader
	}
	runID := "gal-" + strings.ReplaceAll(uuid.NewV4().String(), "-", "")[:10]
	for _, item := range emails {
		if err := DeliverGalleryEmailSMTP(smtpAddr, fromHeader, runID, item); err != nil {
			return GalleryAuditReport{}, fmt.Errorf("smtp deliver (%s, %s): %w", item.TemplateID, item.Locale, err)
		}
	}
	return AuditRenderedGallery(ctx, mp, runID, emails, inboxItems, minHTMLScore, checkLinks)
}

// AuditRenderedGallery polls Mailpit for each rendered email in runID and evaluates HTML/link quality scores.
func AuditRenderedGallery(
	ctx context.Context,
	mp *MailpitClient,
	runID string,
	emails []RenderedEmailItem,
	inboxItems []RenderedInboxItem,
	minHTMLScore float64,
	checkLinks bool,
) (GalleryAuditReport, error) {
	report := GalleryAuditReport{
		RunID:        runID,
		MinHTMLScore: minHTMLScore,
		EmailCount:   len(emails),
		InboxCount:   len(inboxItems),
		Passed:       true,
		Emails:       make([]GalleryEmailAuditResult, 0, len(emails)),
		Inbox:        make([]GalleryInboxResult, 0, len(inboxItems)),
	}
	for _, in := range inboxItems {
		report.Inbox = append(report.Inbox, GalleryInboxResult{
			TemplateID: in.TemplateID,
			Locale:     in.Locale,
			Title:      in.Title,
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
		return report, fmt.Errorf("%w: %d/%d email(s) below %.1f", ErrHTMLScoreBelowThreshold, report.FailedCount, report.EmailCount, minHTMLScore)
	}
	return report, nil
}

func auditSingleEmail(
	ctx context.Context,
	mp *MailpitClient,
	runID string,
	item RenderedEmailItem,
	minHTMLScore float64,
	checkLinks bool,
) (GalleryEmailAuditResult, error) {
	marker := GallerySubjectMarker(runID, item.TemplateID, item.Locale)
	msg, err := mp.WaitForMessage(ctx, GalleryAuditWaitLimit, func(m MailpitMessageSummary) bool {
		return strings.Contains(m.Subject, marker)
	})
	if err != nil {
		return GalleryEmailAuditResult{}, fmt.Errorf("find mailpit message %s: %w", marker, err)
	}

	htmlRes, err := mp.HTMLCheck(ctx, msg.ID)
	if err != nil {
		return GalleryEmailAuditResult{}, fmt.Errorf("html-check (%s, %s): %w", item.TemplateID, item.Locale, err)
	}
	var linkRes MailpitLinkCheckResponse
	if checkLinks {
		linkRes, err = mp.LinkCheck(ctx, msg.ID)
		if err != nil {
			return GalleryEmailAuditResult{}, fmt.Errorf("link-check (%s, %s): %w", item.TemplateID, item.Locale, err)
		}
	}

	warnings := make([]GalleryWarningSummary, 0, len(htmlRes.Warnings))
	for _, w := range htmlRes.Warnings {
		warnings = append(warnings, GalleryWarningSummary{
			Slug:        w.Slug,
			Title:       w.Title,
			Category:    w.Category,
			Supported:   w.Score.Supported,
			Unsupported: w.Score.Unsupported,
			URL:         w.URL,
		})
	}
	return GalleryEmailAuditResult{
		TemplateID:       item.TemplateID,
		Locale:           item.Locale,
		MessageID:        msg.ID,
		Subject:          item.Subject,
		HTMLBytes:        item.HTMLBytes,
		HTMLScore:        htmlRes.Total.Supported,
		PartialScore:     htmlRes.Total.Partial,
		UnsupportedScore: htmlRes.Total.Unsupported,
		LinkCheckErrors:  linkRes.Errors,
		LinkCount:        len(linkRes.Links),
		Warnings:         warnings,
		Passed:           htmlRes.Total.Supported >= minHTMLScore,
	}, nil
}

// GallerySubjectMarker formats the deterministic subject tag used to match delivered gallery emails in Mailpit.
func GallerySubjectMarker(runID, templateID, locale string) string {
	return fmt.Sprintf("[%s][%s][%s]", runID, templateID, locale)
}

// DeliverGalleryEmailSMTP builds a multipart MIME message and delivers it via unauthenticated local SMTP.
func DeliverGalleryEmailSMTP(smtpAddr, fromHeader, runID string, item RenderedEmailItem) error {
	raw, err := BuildMultipartGalleryMessage(fromHeader, runID, item)
	if err != nil {
		return err
	}
	return smtp.SendMail(smtpAddr, nil, GalleryFromAddr, []string{GalleryToAddr}, raw)
}

// BuildMultipartGalleryMessage encodes a rendered gallery email as a multipart/alternative MIME document.
func BuildMultipartGalleryMessage(fromHeader, runID string, item RenderedEmailItem) ([]byte, error) {
	if fromHeader == "" {
		fromHeader = GalleryDefaultFromHeader
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	marker := GallerySubjectMarker(runID, item.TemplateID, item.Locale)
	encodedSubject := mime.QEncoding.Encode("utf-8", marker+" "+item.Subject)

	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\n", fromHeader)
	fmt.Fprintf(&msg, "To: %s\r\n", GalleryToAddr)
	fmt.Fprintf(&msg, "Subject: %s\r\n", encodedSubject)
	fmt.Fprintf(&msg, "X-Tags: devsim,email-gallery,%s,%s\r\n", item.TemplateID, item.Locale)
	fmt.Fprintf(&msg, "X-Memoh-Gallery-Run: %s\r\n", runID)
	fmt.Fprintf(&msg, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&msg, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", mw.Boundary())

	if err := writeQPPart(mw, "text/plain; charset=UTF-8", item.TextBody); err != nil {
		return nil, err
	}
	if err := writeQPPart(mw, "text/html; charset=UTF-8", item.HTMLBody); err != nil {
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
