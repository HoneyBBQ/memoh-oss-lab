package public

import (
	"time"
	"uuid"
)

// Supported customer admission and login outcome modes.
const (
	// AdmissionOpen allows anyone with a verified email to sign up and create an account.
	AdmissionOpen AdmissionMode = "OPEN"
	// AdmissionWaitlist holds new signups in a staff-reviewed waitlist until approved.
	AdmissionWaitlist AdmissionMode = "WAITLIST"
	// AdmissionInviteOnly restricts new signups to callers presenting a valid team invitation.
	AdmissionInviteOnly AdmissionMode = "INVITE_ONLY"

	// LoginAuthenticated indicates full authentication succeeded and a session was issued.
	LoginAuthenticated LoginOutcome = "AUTHENTICATED"
	// LoginWaitlistRequired indicates new signup is blocked behind waitlist admission.
	LoginWaitlistRequired LoginOutcome = "WAITLIST_REQUIRED"
	// LoginInviteRequired indicates new signup requires an invitation token.
	LoginInviteRequired LoginOutcome = "INVITE_REQUIRED"
	// LoginMFARequired indicates primary authentication succeeded and second-factor step-up is required.
	LoginMFARequired LoginOutcome = "MFA_REQUIRED"
)

// AdmissionMode controls admission of new customer identities, not existing users.
type AdmissionMode string

// SendEmailOTPInput requests a login challenge. ClientIP must come from trusted request metadata.
type SendEmailOTPInput struct {
	// Email is the target email address for OTP delivery.
	Email string
	// InvitationToken is an optional pending invitation token evaluated during admission checks.
	InvitationToken string
	// ClientIP is the caller IP used for rate limiting and audit logging.
	ClientIP string
	// Locale is the preferred BCP-47 locale for the OTP email.
	Locale string
}

// SendEmailOTPResult is identical in shape whether or not the email was sent.
type SendEmailOTPResult struct {
	// ChallengeID identifies the created OTP challenge for verification submission.
	ChallengeID uuid.UUID
	// ExpiresAt records when the OTP challenge expires in UTC.
	ExpiresAt time.Time
}

// VerifyEmailOTPInput verifies ownership of the email bound to the challenge.
type VerifyEmailOTPInput struct {
	// ChallengeID identifies the OTP challenge being verified.
	ChallengeID uuid.UUID
	// Email is the email address bound to the challenge.
	Email string
	// UserDisplayName optionally sets the display name when provisioning a new user.
	UserDisplayName string
	// TeamDisplayName optionally sets the initial team name when provisioning a new user.
	TeamDisplayName string
	// Code is the one-time passcode submitted by the user.
	Code string
	// InvitationToken is an optional pending invitation token applied upon signup.
	InvitationToken string
	// ClientIP is the caller IP recorded on the resulting session.
	ClientIP string
	// UserAgent is the caller User-Agent recorded on the resulting session.
	UserAgent string
}

// LoginOutcome is the typed decision after proving email ownership.
type LoginOutcome string

// LoginResult carries the session bearer token once, for the caller's cookie issuance only.
type LoginResult struct {
	// Outcome classifies the authentication result.
	Outcome LoginOutcome
	// User holds the authenticated user record when known.
	User User
	// Membership holds the active team membership when resolved.
	Membership *Membership
	// Teams lists all active memberships belonging to User.
	Teams []Membership
	// Session holds persisted metadata for the newly created session.
	Session Session
	// SessionToken is the raw bearer token issued once for cookie/header transport.
	SessionToken string `json:"-"`
	// MFATicket is the short-lived step-up challenge token issued when Outcome is LoginMFARequired.
	MFATicket string `json:"-"`
	// MFAMethods lists available second-factor methods when Outcome is LoginMFARequired.
	MFAMethods []string
}

// SubmitWaitlistInput requests admission without creating an identity.
type SubmitWaitlistInput struct {
	// Email is the applicant email address.
	Email string
	// DisplayName is the applicant preferred name.
	DisplayName string
	// UseCaseNote captures the applicant stated use case.
	UseCaseNote string
	// ClientIP is the caller IP used for rate limiting.
	ClientIP string
	// Locale is the applicant preferred BCP-47 locale.
	Locale string
}

// UpdateMyProfileInput updates the authenticated user's mutable profile fields.
type UpdateMyProfileInput struct {
	// UserID identifies the user being updated.
	UserID UserID
	// DisplayName updates the user display name when non-nil.
	DisplayName *string
	// Locale updates the user preferred locale when non-nil.
	Locale *string
}

// ListWaitlistInput selects a bounded staff page. Empty status/statuses select all entries.
type ListWaitlistInput struct {
	// Status filters waitlist entries by a single review state when non-empty.
	Status WaitlistStatus
	// Statuses filters waitlist entries by one or more review states when non-empty.
	Statuses []WaitlistStatus
	// Query optionally filters waitlist entries by email or display-name substring.
	Query string
	// CreatedFrom optionally restricts results to entries created at or after this UTC instant.
	CreatedFrom *time.Time
	// CreatedTo optionally restricts results to entries created strictly before this UTC instant.
	CreatedTo *time.Time
	// Limit caps the number of returned rows.
	Limit int32
	// Offset skips the leading Offset rows for legacy offset pagination.
	Offset int32
	// PageToken carries an opaque keyset pagination cursor from a previous ListWaitlistResult.
	PageToken string
	// Reason records the mandatory staff audit justification for listing waitlist entries.
	Reason string
}

// ListWaitlistResult carries a keyset-paginated page of waitlist entries.
type ListWaitlistResult struct {
	// Items holds the returned waitlist entries for the current page.
	Items []WaitlistEntry
	// NextPageToken carries the opaque cursor for fetching the next page, or empty when complete.
	NextPageToken string
}

// ListTeamMembersInput selects a filtered, keyset-paginated page of team members.
type ListTeamMembersInput struct {
	// TeamActor identifies the target team and acting user.
	TeamActor
	// Roles optionally filters members by one or more role names.
	Roles []Role
	// Query optionally filters members by display name or email substring.
	Query string
	// Limit caps the number of returned rows.
	Limit int32
	// PageToken carries an opaque keyset pagination cursor.
	PageToken string
}

// ListTeamMembersResult carries a keyset-paginated page of team members.
type ListTeamMembersResult struct {
	// Items holds the returned team members for the current page.
	Items []TeamMember
	// NextPageToken carries the opaque cursor for fetching the next page, or empty when complete.
	NextPageToken string
}

// ListTeamInvitationsInput selects a filtered, keyset-paginated page of team invitations.
type ListTeamInvitationsInput struct {
	// TeamActor identifies the target team and acting user.
	TeamActor
	// Statuses optionally filters invitations by one or more lifecycle statuses.
	Statuses []InvitationStatus
	// Query optionally filters invitations by invitee email substring.
	Query string
	// Limit caps the number of returned rows.
	Limit int32
	// PageToken carries an opaque keyset pagination cursor.
	PageToken string
}

// ListTeamInvitationsResult carries a keyset-paginated page of team invitations.
type ListTeamInvitationsResult struct {
	// Items holds the returned team invitations for the current page.
	Items []TeamInvitation
	// NextPageToken carries the opaque cursor for fetching the next page, or empty when complete.
	NextPageToken string
}

// ListTeamAPIKeysInput selects a filtered, keyset-paginated page of team API keys.
type ListTeamAPIKeysInput struct {
	// TeamActor identifies the target team and acting user.
	TeamActor
	// Statuses optionally filters keys by lifecycle status (for example active, revoked, expired).
	Statuses []string
	// Environment optionally filters keys by environment label.
	Environment string
	// Query optionally filters keys by name or key prefix substring.
	Query string
	// Limit caps the number of returned rows.
	Limit int32
	// PageToken carries an opaque keyset pagination cursor.
	PageToken string
}

// ListTeamAPIKeysResult carries a keyset-paginated page of team API keys.
type ListTeamAPIKeysResult struct {
	// Items holds the returned team API keys for the current page.
	Items []TeamAPIKey
	// NextPageToken carries the opaque cursor for fetching the next page, or empty when complete.
	NextPageToken string
}

// ListPersonalAccessTokensInput selects a filtered, keyset-paginated page of user PATs.
type ListPersonalAccessTokensInput struct {
	// UserID identifies the owning user.
	UserID UserID
	// Statuses optionally filters tokens by lifecycle status (for example active, revoked, expired).
	Statuses []string
	// Environment optionally filters tokens by environment label.
	Environment string
	// ScopedTeamID optionally filters tokens restricted to a single team.
	ScopedTeamID *TeamID
	// Query optionally filters tokens by name or token prefix substring.
	Query string
	// Limit caps the number of returned rows.
	Limit int32
	// PageToken carries an opaque keyset pagination cursor.
	PageToken string
}

// ListPersonalAccessTokensResult carries a keyset-paginated page of user PATs.
type ListPersonalAccessTokensResult struct {
	// Items holds the returned personal access tokens for the current page.
	Items []PersonalAccessToken
	// NextPageToken carries the opaque cursor for fetching the next page, or empty when complete.
	NextPageToken string
}

// DecideWaitlistInput records a staff decision; StaffID must be from the authenticated staff principal.
type DecideWaitlistInput struct {
	// EntryID identifies the waitlist entry being decided.
	EntryID uuid.UUID
	// StaffID identifies the deciding staff member.
	StaffID uuid.UUID
	// Approved records whether admission is granted (true) or rejected (false).
	Approved bool
	// Reason records the audit rationale for the decision.
	Reason string
}

// SessionView identifies the current session without exposing a bearer credential.
type SessionView struct {
	// Session holds the underlying persisted session metadata.
	Session
	// Current reports whether this session matches the caller's active credential.
	Current bool
}

// CreateTeamInput allocates a team for the authenticated user.
type CreateTeamInput struct {
	// OwnerID identifies the initial OWNER user.
	OwnerID UserID
	// Slug is the unique URL-safe identifier for the new team.
	Slug string
	// DisplayName is the human-readable team name.
	DisplayName string
}

// UpdateTeamInput updates mutable profile fields on an existing team.
type UpdateTeamInput struct {
	// TeamActor identifies the target team and acting user.
	TeamActor
	// DisplayName updates the team display name when non-nil.
	DisplayName *string
	// Slug updates the URL-safe team slug when non-nil.
	Slug *string
}

// InspectInvitationInput carries an opaque invitation token and client IP for public preview.
type InspectInvitationInput struct {
	// Token is the raw invitation token presented by the invitee.
	Token string
	// ClientIP is the sanitized caller IP used for rate limiting.
	ClientIP string
}

// InvitationPreview exposes unauthenticated invitation metadata without leaking raw invitee PII.
type InvitationPreview struct {
	// TeamName is the display name of the inviting team.
	TeamName string
	// TeamSlug is the URL-safe slug of the inviting team.
	TeamSlug string
	// Role is the team role granted upon acceptance.
	Role Role
	// MaskedEmail is the privacy-masked invitee email address.
	MaskedEmail string
	// Status is the effective invitation status (PENDING, ACCEPTED, REVOKED, or EXPIRED).
	Status InvitationStatus
	// ExpiresAt records when the invitation expires in UTC.
	ExpiresAt time.Time
}

// TeamActor identifies a team and the authenticated user, not an asserted role.
type TeamActor struct {
	// TeamID identifies the target team.
	TeamID TeamID
	// ActorID identifies the authenticated acting user.
	ActorID UserID
}

// TeamMemberInput selects a member within a team for a membership mutation.
type TeamMemberInput struct {
	// TeamActor identifies the target team and acting user.
	TeamActor
	// UserID identifies the subject member.
	UserID UserID
}

// UpdateMemberRoleInput selects a non-owner role.
type UpdateMemberRoleInput struct {
	// TeamMemberInput selects the team, acting user, and target member.
	TeamMemberInput
	// Role is the new non-owner role to assign.
	Role Role
}

// CreateInvitationInput requests an email-bound invitation with a non-owner role.
type CreateInvitationInput struct {
	// TeamActor identifies the team and inviting user.
	TeamActor
	// Email is the invitee email address.
	Email string
	// Role is the role granted if the invitation is accepted.
	Role Role
	// Locale is the preferred BCP-47 locale for the invitation email.
	Locale string
}

// RevokeInvitationInput selects an invitation in a team the actor manages.
type RevokeInvitationInput struct {
	// TeamActor identifies the team and acting user.
	TeamActor
	// InvitationID identifies the invitation to revoke.
	InvitationID uuid.UUID
}

// ResendInvitationInput selects a pending invitation in a team the actor manages to rotate and re-dispatch.
type ResendInvitationInput struct {
	// TeamActor identifies the team and acting user.
	TeamActor
	// InvitationID identifies the pending invitation to resend.
	InvitationID uuid.UUID
	// Locale optionally overrides the preferred BCP-47 locale when the invitee is not yet registered.
	Locale string
}

// RespondInvitationInput uses the authenticated user's verified email to match an invitation.
type RespondInvitationInput struct {
	// UserID identifies the responding authenticated user.
	UserID UserID
	// Token is the raw invitation token being accepted or declined.
	Token string
}

// Valid reports whether m is a supported admission mode.
func (m AdmissionMode) Valid() bool {
	return m == AdmissionOpen || m == AdmissionWaitlist || m == AdmissionInviteOnly
}
