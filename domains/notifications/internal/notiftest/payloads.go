package notiftest

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

const testMaterialLen = 32

// TestPepper returns a deterministic 32-byte suppression HMAC pepper for unit tests.
func TestPepper() []byte {
	return bytes.Repeat([]byte("p"), testMaterialLen)
}

// TestUnsubscribeSecret returns a deterministic 32-byte unsubscribe HMAC key for unit tests.
func TestUnsubscribeSecret() []byte {
	return bytes.Repeat([]byte("u"), testMaterialLen)
}

// TestKeyring constructs a deterministic v1 AEAD keyring for sealing job payloads in unit tests.
func TestKeyring(tb testing.TB) *kcrypto.Keyring {
	tb.Helper()
	kr, err := kcrypto.NewKeyringFromSecret("v1", strings.Repeat("k", testMaterialLen), nil)
	if err != nil {
		tb.Fatalf("NewKeyringFromSecret: %v", err)
	}
	return kr
}

// SealEmailPayload encrypts (toEmail, payloadJSON) bound to (templateID, dedupKey) AAD.
func SealEmailPayload(
	tb testing.TB,
	kr *kcrypto.Keyring,
	templateID, dedupKey, toEmail string,
	payloadJSON []byte,
) jobs.Sealed[ports.SealedEmailPayload] {
	tb.Helper()
	env, err := jobs.Seal(kr, ports.SealedEmailPayload{
		ToEmail:     toEmail,
		PayloadJSON: payloadJSON,
	}, templateID+"\x00"+dedupKey)
	if err != nil {
		tb.Fatalf("jobs.Seal: %v", err)
	}
	return env
}

// MustDefaultArgs type-asserts raw as ports.DefaultEmailJobArgs or fails the test.
func MustDefaultArgs(tb testing.TB, raw jobs.JobArgs) ports.DefaultEmailJobArgs {
	tb.Helper()
	args, ok := raw.(ports.DefaultEmailJobArgs)
	if !ok {
		tb.Fatalf("expected DefaultEmailJobArgs, got %T", raw)
	}
	return args
}

// TestOTPPayload builds a valid AuthOTPPayload with sensible defaults for empty arguments.
func TestOTPPayload(code string, validMinutes int) public.AuthOTPPayload {
	if code == "" {
		code = "123456"
	}
	if validMinutes <= 0 {
		validMinutes = 10
	}
	return public.AuthOTPPayload{
		Code:         kcrypto.NewBearer(code),
		ValidMinutes: validMinutes,
	}
}

// TestTeamInvitedPayload builds a valid TeamInvitedPayload with sensible defaults.
func TestTeamInvitedPayload(teamName, inviterName, actionPath string) public.TeamInvitedPayload {
	if teamName == "" {
		teamName = "Acme"
	}
	if inviterName == "" {
		inviterName = "Bob"
	}
	if actionPath == "" {
		actionPath = "/teams/invites/inv_1"
	}
	return public.TeamInvitedPayload{
		TeamName:    teamName,
		InviterName: inviterName,
		ActionPath:  kcrypto.NewBearer(actionPath),
	}
}

// TestOperationalNoticePayload builds a valid OperationalNoticePayload with optional CTA fields.
func TestOperationalNoticePayload(title, markdownBody, actionPath, actionLabel string) public.OperationalNoticePayload {
	if title == "" {
		title = "Planned Maintenance"
	}
	if markdownBody == "" {
		markdownBody = "Scheduled maintenance window."
	}
	return public.OperationalNoticePayload{
		Title:        title,
		MarkdownBody: markdownBody,
		ActionPath:   actionPath,
		ActionLabel:  actionLabel,
	}
}

// TestAnnouncementLocales returns a single-locale en-US announcement copy map.
func TestAnnouncementLocales(title, body string) map[string]public.LocalizedText {
	return map[string]public.LocalizedText{
		i18n.LocaleEnUS: {Title: title, Body: body},
	}
}

// TestAnnouncement builds an enabled en-US Announcement fixture with a new typed ID.
func TestAnnouncement(severity public.Severity, title, body string, startsAt, endsAt, createdAt time.Time) public.Announcement {
	return public.Announcement{
		ID:        public.NewAnnouncementID(),
		Severity:  severity,
		Locales:   TestAnnouncementLocales(title, body),
		StartsAt:  startsAt,
		EndsAt:    endsAt,
		Enabled:   true,
		CreatedAt: createdAt,
	}
}

// TestCreateAnnouncementInput builds a valid CreateAnnouncementInput for staff banner tests.
func TestCreateAnnouncementInput(
	staffActorID uuid.UUID,
	severity public.Severity,
	title, body string,
	startsAt, endsAt time.Time,
	reason string,
) public.CreateAnnouncementInput {
	return public.CreateAnnouncementInput{
		StaffActorID: staffActorID,
		Severity:     severity,
		Locales:      TestAnnouncementLocales(title, body),
		StartsAt:     startsAt,
		EndsAt:       endsAt,
		AuditReason:  reason,
	}
}
