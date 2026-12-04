package public

import (
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

// Supported versioned precompiled email and inbox template identifiers, locales, and alert kinds.
const (
	// TemplateAuthOTPV1 renders the 6-digit login or verification OTP email template.
	TemplateAuthOTPV1 = "auth.otp.v1"
	// TemplateAuthEmailChangeV1 renders the email-change verification confirmation template.
	TemplateAuthEmailChangeV1 = "auth.email_change.v1"
	// TemplateSecurityAlertV1 renders the high-priority account security alert email template.
	TemplateSecurityAlertV1 = "security.alert.v1"
	// TemplateSecurityBreakGlassV1 renders the staff break-glass self-approval alert email template.
	TemplateSecurityBreakGlassV1 = "security.break_glass.v1"
	// TemplateTeamInvitedV1 renders the team membership invitation email template.
	TemplateTeamInvitedV1 = "team.invited.v1"
	// TemplateOperationalNoticeV1 renders a staff-authored CommonMark operational notice email.
	TemplateOperationalNoticeV1 = "operational.notice.v1"
	// TemplateWaitlistJoinedV1 renders the waitlist registration confirmation email template.
	TemplateWaitlistJoinedV1 = "iam.waitlist_joined.v1"
	// TemplateWaitlistApprovedV1 renders the waitlist admission approval email template.
	TemplateWaitlistApprovedV1 = "iam.waitlist_approved.v1"

	// TemplateInboxSecurityAlertV1 renders the localized security alert personal inbox template.
	TemplateInboxSecurityAlertV1 = "inbox.security_alert.v1"
	// TemplateInboxSystemNoticeV1 renders the localized system notice personal inbox template.
	TemplateInboxSystemNoticeV1 = "inbox.system_notice.v1"

	// LocaleEnUS identifies US English template localization and canonical fallback.
	LocaleEnUS = i18n.LocaleEnUS
	// LocaleZhCN identifies Simplified Chinese template localization.
	LocaleZhCN = i18n.LocaleZhCN
	// LocaleZhHK identifies Traditional Chinese (Hong Kong) template localization.
	LocaleZhHK = i18n.LocaleZhHK
	// LocaleJaJP identifies Japanese template localization.
	LocaleJaJP = i18n.LocaleJaJP

	// SecurityAlertEmailChangeCollision warns when another account attempted to claim the user's email.
	SecurityAlertEmailChangeCollision SecurityAlertKind = "email_change_collision"
	// SecurityAlertEmailChangeRequested confirms an in-flight email address change request.
	SecurityAlertEmailChangeRequested SecurityAlertKind = "email_change_requested"
	// SecurityAlertEmailChanged confirms completion of an account email address change.
	SecurityAlertEmailChanged SecurityAlertKind = "email_changed"
	// SecurityAlertOAuthLinked notifies that an external OAuth provider was linked.
	SecurityAlertOAuthLinked SecurityAlertKind = "oauth_linked"
	// SecurityAlertOAuthUnlinked notifies that an external OAuth provider was unlinked.
	SecurityAlertOAuthUnlinked SecurityAlertKind = "oauth_unlinked"
	// SecurityAlertPasskeyAdded notifies that a WebAuthn passkey was added.
	SecurityAlertPasskeyAdded SecurityAlertKind = "passkey_added"
	// SecurityAlertPasskeyRemoved notifies that a WebAuthn passkey was removed.
	SecurityAlertPasskeyRemoved SecurityAlertKind = "passkey_removed"
	// SecurityAlertTOTPEnabled notifies that TOTP two-factor authentication was enabled.
	SecurityAlertTOTPEnabled SecurityAlertKind = "totp_enabled"
	// SecurityAlertTOTPDisabled notifies that TOTP two-factor authentication was disabled.
	SecurityAlertTOTPDisabled SecurityAlertKind = "totp_disabled"
)

// SecurityAlertKind identifies a localized, strongly-typed account security alert variant.
type SecurityAlertKind string

// EmailPayload is an open-set interface for strongly-typed email template payloads
// registered through notifications/spi.TemplateRegistry.
type EmailPayload interface {
	// TemplateID returns the registered template identifier for this email payload.
	TemplateID() string
}

// CriticalPayload aliases EmailPayload for critical email templates dispatched on CriticalQueue.
type CriticalPayload = EmailPayload

// AuthOTPPayload renders a 6-digit login or verification OTP ("auth.otp.v1").
type AuthOTPPayload struct {
	// Code is the one-time passcode digits presented to the recipient.
	Code crypto.Bearer `json:"code"`
	// ValidMinutes states the OTP expiration window shown in copy.
	ValidMinutes int `json:"valid_minutes"`
}

// EmailChangeConfirmPayload renders an email-change confirmation challenge ("auth.email_change.v1").
type EmailChangeConfirmPayload struct {
	// VerifyCode is the one-time verification code sent to confirm ownership.
	VerifyCode crypto.Bearer `json:"verify_code"`
	// NewEmailMasked shows a redacted preview of the target replacement email.
	NewEmailMasked string `json:"new_email_masked"`
	// ValidMinutes states how many minutes VerifyCode remains valid.
	ValidMinutes int `json:"valid_minutes"`
	// CancelURL provides an optional cancellation link for unexpected change requests.
	CancelURL crypto.Bearer `json:"cancel_url,omitzero"`
}

// SecurityAlertPayload renders a high-priority account/credential security alert ("security.alert.v1").
type SecurityAlertPayload struct {
	// AlertKind classifies the security event variant for localization.
	AlertKind SecurityAlertKind `json:"alert_kind"`
	// Provider names the OAuth provider for link/unlink alerts.
	Provider string `json:"provider,omitempty"`
	// NewEmailMasked holds the masked target email for email-change alerts.
	NewEmailMasked string `json:"new_email_masked,omitempty"`
	// OccurredAtUTC holds the UTC timestamp string rendered into the alert template.
	OccurredAtUTC string `json:"occurred_at_utc"`
	// CancelURL provides an optional cancellation link when applicable.
	CancelURL crypto.Bearer `json:"cancel_url,omitzero"`
}

// BreakGlassAlertPayload renders a staff break-glass emergency self-approval alert ("security.break_glass.v1").
type BreakGlassAlertPayload struct {
	// OperatorID identifies the staff operator invoking break-glass access.
	OperatorID string `json:"operator_id"`
	// Reason carries the audit justification logged for emergency access.
	Reason string `json:"reason"`
}

// DefaultPayload aliases EmailPayload for standard transactional or operational email templates
// dispatched on DefaultQueue.
type DefaultPayload = EmailPayload

// TeamInvitedPayload renders a team membership invitation ("team.invited.v1").
type TeamInvitedPayload struct {
	// TeamName is the invited team display name.
	TeamName string `json:"team_name"`
	// InviterName is the inviting member display name.
	InviterName string `json:"inviter_name"`
	// ActionPath is the relative invitation acceptance path.
	ActionPath crypto.Bearer `json:"action_path"`
}

// OperationalNoticePayload renders a staff-authored CommonMark operational notice ("operational.notice.v1").
type OperationalNoticePayload struct {
	// Title is the email subject/headline of the notice.
	Title string `json:"title"`
	// MarkdownBody holds the sanitized CommonMark body rendered into email HTML/text.
	MarkdownBody string `json:"markdown_body"`
	// ActionPath is an optional relative CTA path appended to the notice.
	ActionPath string `json:"action_path,omitzero"`
	// ActionLabel is the button label paired with ActionPath.
	ActionLabel string `json:"action_label,omitzero"`
}

// WaitlistJoinedPayload renders a waitlist registration confirmation notification ("iam.waitlist_joined.v1").
type WaitlistJoinedPayload struct {
	// ActionPath is an optional relative destination path for the learn-more button.
	ActionPath string `json:"action_path,omitzero"`
}

// WaitlistApprovedPayload renders a waitlist approval notification ("iam.waitlist_approved.v1").
type WaitlistApprovedPayload struct {
	// ActionPath is the relative signup continuation path for the approved applicant.
	ActionPath string `json:"action_path"`
}

// InboxPayload is an open-set interface for write-time localized personal inbox template payloads
// registered through notifications/spi.TemplateRegistry.
type InboxPayload interface {
	// InboxTemplateID returns the registered personal inbox template identifier.
	InboxTemplateID() string
}

// SecurityAlertInboxPayload renders a localized security alert personal inbox item ("inbox.security_alert.v1").
type SecurityAlertInboxPayload struct {
	// AlertKind classifies the security event variant for localization.
	AlertKind SecurityAlertKind `json:"alert_kind"`
	// Provider names the OAuth provider for link/unlink alerts.
	Provider string `json:"provider,omitempty"`
	// NewEmailMasked holds the masked target email for email-change alerts.
	NewEmailMasked string `json:"new_email_masked,omitempty"`
	// OccurredAtUTC holds the UTC timestamp string rendered into the inbox message.
	OccurredAtUTC string `json:"occurred_at_utc"`
}

// SystemNoticeInboxPayload renders a localized system notice personal inbox item ("inbox.system_notice.v1").
type SystemNoticeInboxPayload struct {
	// Title is the rendered headline shown in the inbox item.
	Title string `json:"title"`
	// Body is the rendered message text shown in the inbox item.
	Body string `json:"body"`
}

// TemplateID returns "auth.otp.v1".
func (AuthOTPPayload) TemplateID() string { return TemplateAuthOTPV1 }

// TemplateID returns "auth.email_change.v1".
func (EmailChangeConfirmPayload) TemplateID() string { return TemplateAuthEmailChangeV1 }

// TemplateID returns "security.alert.v1".
func (SecurityAlertPayload) TemplateID() string { return TemplateSecurityAlertV1 }

// TemplateID returns "security.break_glass.v1".
func (BreakGlassAlertPayload) TemplateID() string { return TemplateSecurityBreakGlassV1 }

// TemplateID returns "team.invited.v1".
func (TeamInvitedPayload) TemplateID() string { return TemplateTeamInvitedV1 }

// TemplateID returns "operational.notice.v1".
func (OperationalNoticePayload) TemplateID() string { return TemplateOperationalNoticeV1 }

// TemplateID returns "iam.waitlist_joined.v1".
func (WaitlistJoinedPayload) TemplateID() string { return TemplateWaitlistJoinedV1 }

// TemplateID returns "iam.waitlist_approved.v1".
func (WaitlistApprovedPayload) TemplateID() string { return TemplateWaitlistApprovedV1 }

// InboxTemplateID returns "inbox.security_alert.v1".
func (SecurityAlertInboxPayload) InboxTemplateID() string { return TemplateInboxSecurityAlertV1 }

// InboxTemplateID returns "inbox.system_notice.v1".
func (SystemNoticeInboxPayload) InboxTemplateID() string { return TemplateInboxSystemNoticeV1 }
