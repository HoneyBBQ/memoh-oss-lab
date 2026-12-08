package public

import (
	"time"
	"uuid"
)

// Supported customer admission, tenancy topology, invitation delivery, and login outcome modes.
const (
	// AdmissionOpen allows anyone with a verified email to sign up and create an account.
	AdmissionOpen AdmissionMode = "OPEN"
	// AdmissionWaitlist holds new signups in a staff-reviewed waitlist until approved.
	AdmissionWaitlist AdmissionMode = "WAITLIST"
	// AdmissionInviteOnly restricts new signups to callers presenting a valid team invitation.
	AdmissionInviteOnly AdmissionMode = "INVITE_ONLY"

	// TenancyModeSingle operates the deployment as a single shared default workspace.
	TenancyModeSingle TenancyMode = "single_tenant"
	// TenancyModeMulti allows users to create and belong to multiple isolated tenant teams.
	TenancyModeMulti TenancyMode = "multi_tenant"

	// InvitationDeliveryModeEmail indicates the invitation link was enqueued for outbound email delivery.
	InvitationDeliveryModeEmail InvitationDeliveryMode = "EMAIL"
	// InvitationDeliveryModeManualLink indicates no outbound mailer is configured and the caller must share ManualInvitePath directly.
	InvitationDeliveryModeManualLink InvitationDeliveryMode = "MANUAL_LINK"

	// LoginAuthenticated indicates full authentication succeeded and a session was issued.
	LoginAuthenticated LoginOutcome = "AUTHENTICATED"
	// LoginWaitlistRequired indicates new signup is blocked behind waitlist admission.
	LoginWaitlistRequired LoginOutcome = "WAITLIST_REQUIRED"
	// LoginInviteRequired indicates new signup requires an invitation token.
	LoginInviteRequired LoginOutcome = "INVITE_REQUIRED"
	// LoginMFARequired indicates primary authentication succeeded and second-factor step-up is required.
	LoginMFARequired LoginOutcome = "MFA_REQUIRED"

	// DefaultWaitlistCooldownHours is the default waitlist rejection cooldown (7 days)
	// applied when rejecting an entry without an explicit CooldownHours override.
	DefaultWaitlistCooldownHours int32 = 7 * 24
	// MaxWaitlistCooldownHours is the maximum explicit waitlist rejection cooldown (365 days);
	// set Permanent on DecideWaitlistInput for indefinite blocks.
	MaxWaitlistCooldownHours int32 = 365 * 24
)

// AdmissionMode controls admission of new customer identities, not existing users.
type AdmissionMode string

// AdmissionSettings reports the effective customer admission mode, its provenance, and any persisted override.
type AdmissionSettings struct {
	// EffectiveMode is the active admission mode enforced for new signups.
	EffectiveMode AdmissionMode
	// ConfiguredMode is the startup deployment default from configuration.
	ConfiguredMode AdmissionMode
	// OverrideMode holds the persisted database override when Overridden is true.
	OverrideMode *AdmissionMode
	// Overridden reports whether a persisted database override is currently active.
	Overridden bool
	// UpdatedByStaffID identifies the staff actor who last updated the persisted settings row.
	UpdatedByStaffID *uuid.UUID
	// UpdatedAt records when the persisted settings row was last modified in UTC.
	UpdatedAt time.Time
}

// UpdateAdmissionSettingsInput requests persisting or clearing the runtime customer admission mode override.
type UpdateAdmissionSettingsInput struct {
	// StaffID identifies the authenticated staff actor performing the mutation.
	StaffID uuid.UUID
	// AdmissionMode specifies the target override mode when ClearOverride is false.
	AdmissionMode AdmissionMode
	// ClearOverride clears any persisted override so admission reverts to the configured default.
	ClearOverride bool
	// Reason records the mandatory staff audit justification.
	Reason string
}

// TenancyMode controls whether the deployment runs as a single shared workspace or multi-tenant teams.
type TenancyMode string

// InvitationDeliveryMode reports how an invitation link was delivered to the invitee.
type InvitationDeliveryMode string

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

// ListWaitlistInput selects a bounded staff page. Empty statuses select all entries.
type ListWaitlistInput struct {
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
	// PageToken carries an opaque keyset pagination cursor from a previous ListWaitlistResult.
	PageToken string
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
	// CooldownHours optionally overrides the rejection cooldown in hours (0 allows immediate re-application;
	// nil applies DefaultWaitlistCooldownHours when Approved and Permanent are both false).
	CooldownHours *int32
	// Permanent permanently blocks the email from re-submitting to the waitlist when Approved is false.
	Permanent bool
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

// RegisterWithPasswordInput requests customer signup using a local email and password.
type RegisterWithPasswordInput struct {
	// Email is the caller email address used as the account login identifier.
	Email string
	// Password is the raw plaintext password submitted for Argon2id hashing.
	Password string `json:"-"`
	// DisplayName optionally sets the user human-readable display name.
	DisplayName string
	// TeamDisplayName optionally sets the initial team display name in multi-tenant mode.
	TeamDisplayName string
	// InvitationToken is an optional pending team invitation token applied during signup.
	InvitationToken string
	// Locale is the caller preferred BCP-47 locale tag.
	Locale string
	// Client holds sanitized client IP and User-Agent metadata for rate limiting and session issuance.
	Client LoginClient
}

// LoginWithPasswordInput requests customer authentication using a local email and password.
type LoginWithPasswordInput struct {
	// Email is the account email address being authenticated.
	Email string
	// Password is the raw plaintext password submitted for verification.
	Password string `json:"-"`
	// Client holds sanitized client IP and User-Agent metadata for rate limiting and session issuance.
	Client LoginClient
}

// ChangePasswordInput sets or rotates the authenticated customer's local password.
type ChangePasswordInput struct {
	// Actor identifies the authenticated customer user and active browser session.
	Actor SessionActor
	// CurrentPassword is the user existing password when rotating an already-configured password.
	CurrentPassword string `json:"-"`
	// NewPassword is the new raw plaintext password to hash and store.
	NewPassword string `json:"-"`
	// RevokeOtherSessions revokes all other active browser sessions for the user when true.
	RevokeOtherSessions bool
}

// IssuedInvitation pairs a created or resent team invitation with its delivery mode and optional one-time manual path.
type IssuedInvitation struct {
	// Invitation holds the persisted team invitation metadata.
	Invitation TeamInvitation
	// DeliveryMode reports whether the invitation was emailed or returned as a one-time manual link.
	DeliveryMode InvitationDeliveryMode
	// ManualInvitePath holds the one-time relative invite acceptance path only when DeliveryMode is InvitationDeliveryModeManualLink.
	ManualInvitePath string `json:"-"`
}

// Valid reports whether m is a supported admission mode.
func (m AdmissionMode) Valid() bool {
	return m == AdmissionOpen || m == AdmissionWaitlist || m == AdmissionInviteOnly
}

// Valid reports whether m is a supported tenancy mode.
func (m TenancyMode) Valid() bool {
	return m == TenancyModeSingle || m == TenancyModeMulti
}

// Valid reports whether m is a supported invitation delivery mode.
func (m InvitationDeliveryMode) Valid() bool {
	return m == InvitationDeliveryModeEmail || m == InvitationDeliveryModeManualLink
}
