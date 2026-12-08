// Package ports defines transport- and storage-agnostic repository, cache,
// WebAuthn, and job contracts for the IAM domain.
package ports

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

// AuthSecurityEvent is an append-only event with masked network and user agent context.
type AuthSecurityEvent struct {
	ID                  uuid.UUID
	OccurredAt          time.Time
	ActorType           string
	ActorID             *uuid.UUID
	ImpersonatorStaffID *uuid.UUID
	ContextTeamID       *uuid.UUID
	Action              string
	TargetType          string
	TargetID            string
	Outcome             string
	IPMasked            string
	UserAgentSummary    string
	Reason              string
	RequestID           string
	TraceID             string
	Metadata            jsontext.Value
}

// AdminGetUserInput selects a single customer identity by mutually exclusive user_id or email.
type AdminGetUserInput struct {
	UserID *public.UserID
	Email  string
}

// ResolveAccessInput configures an internal :9090 bearer verification check.
type ResolveAccessInput struct {
	BearerToken         string
	CredentialKind      string
	TeamID              public.TeamID
	TeamSupplied        bool
	RequiredPermissions []string
}

// ResolveAccessResult carries the verified principal and team authorization decision for an internal gateway.
type ResolveAccessResult struct {
	Valid           bool
	Allowed         bool
	Plane           authctx.Plane
	CredentialKind  authctx.CredentialKind
	CredentialID    string
	ActorID         string
	TeamID          string
	UserStatus      string
	TeamStatus      string
	Permissions     []string
	CacheTTLSeconds int32
}

// WaitlistDecision captures the staff decision and its audit reason.
type WaitlistDecision struct {
	EntryID        uuid.UUID
	StaffID        uuid.UUID
	Approved       bool
	Reason         string
	CooldownUntil  *time.Time
	PermanentBlock bool
	At             time.Time
}

// CredentialRotation holds only the newly minted material and the predecessor grace schedule.
// Ownership, scopes, environment and expiry are inherited from the predecessor in SQL.
type CredentialRotation struct {
	NewID       uuid.UUID
	Prefix      string
	TokenSHA256 []byte
	At          time.Time
	GraceEndsAt time.Time
}

// ResolvedUserCredential carries a candidate session or PAT joined with user status and optional team context.
type ResolvedUserCredential struct {
	ID           uuid.UUID
	UserID       public.UserID
	UserStatus   public.UserStatus
	Scopes       []string
	ScopedTeamID *public.TeamID
	ExpiresAt    time.Time
	GraceEndsAt  *time.Time
	LastUsedAt   *time.Time
	RevokedAt    *time.Time
	TeamStatus   public.TeamStatus
	TeamRole     public.Role
}

// ResolvedTeamAPIKey carries a candidate Team API key joined with its owning team's status.
type ResolvedTeamAPIKey struct {
	Key        public.TeamAPIKey
	TeamStatus public.TeamStatus
}

// Passkey stores the verifier data separately from customer-facing metadata.
type Passkey struct {
	public.Passkey
	UserID          public.UserID
	CredentialID    []byte
	PublicKey       []byte
	AttestationType string
	AAGUID          []byte
	SignCount       int64
	Transports      []string
}

// WebAuthnChallenge holds the persisted state of a single ceremony.
type WebAuthnChallenge struct {
	ID             uuid.UUID
	Purpose        string
	UserID         *uuid.UUID
	MFAChallengeID *uuid.UUID
	SessionJSON    []byte
	ExpiresAt      time.Time
	ConsumedAt     *time.Time
	CreatedAt      time.Time
}

// TOTPFactor contains the encrypted authenticator secret and replay state.
type TOTPFactor struct {
	UserID           public.UserID
	SecretCiphertext []byte
	Issuer           string
	AccountName      string
	VerifiedAt       *time.Time
	LastUsedStep     int64
	UpdatedAt        time.Time
}

// UserPassword holds a customer's Argon2id PHC password hash and last update timestamp.
type UserPassword struct {
	UserID       public.UserID
	PasswordHash string `json:"-"`
	UpdatedAt    time.Time
}

// InstanceState holds the immutable single-tenant bootstrap singleton record.
type InstanceState struct {
	DefaultTeamID public.TeamID
	InitializedAt time.Time
}

// IAMSettings holds the persisted runtime IAM settings singleton record from public.iam_settings.
type IAMSettings struct {
	AdmissionMode    *public.AdmissionMode
	Revision         int64
	UpdatedByStaffID *uuid.UUID
	UpdatedAt        time.Time
}

// RecoveryCode contains only the verifier for an unused recovery code.
type RecoveryCode struct {
	ID   uuid.UUID
	HMAC []byte
}

// OAuthState records a short-lived, browser-bound authorization attempt.
type OAuthState struct {
	ID                                  uuid.UUID
	Plane, Provider, Intent             string
	StateSHA256, BrowserBindingSHA256   []byte
	Verifier, Nonce                     string
	InitiatorUserID, InitiatorSessionID *uuid.UUID
	InviteToken, ReturnTo, Locale       string
	ExpiresAt                           time.Time
}

// OAuthIdentity binds a provider subject to its owning customer.
type OAuthIdentity struct {
	public.OAuthIdentity
	UserID        public.UserID
	Subject       string
	EmailVerified bool
}

// PendingOAuthLink stores an auto-linked OAuth identity deferred until MFA verification completes.
type PendingOAuthLink struct {
	UserID        public.UserID `json:"user_id"`
	Provider      string        `json:"provider"`
	Subject       string        `json:"subject"`
	ProviderEmail string        `json:"provider_email"`
	EmailVerified bool          `json:"email_verified"`
}

// StaffSession holds workforce session metadata without the raw credential.
type StaffSession struct {
	ID, StaffID         uuid.UUID
	IsBreakGlass        bool
	IPMasked, UserAgent string
	ExpiresAt           time.Time
}

// ErasedCredentials carries deleted token digests for post-commit cache eviction.
type ErasedCredentials struct {
	Sessions [][]byte
	PATs     [][]byte
}

// BreakGlassAccount contains the pre-hashed credential for an offline operator.
type BreakGlassAccount struct {
	Email, DisplayName string
	TokenDigest        [sha256.Size]byte
}

// StateMetricsSnapshot captures live IAM waitlist and team lifecycle counts for background OTel gauges.
type StateMetricsSnapshot struct {
	WaitlistByStatus        map[public.WaitlistStatus]int64
	OldestWaitingAgeSeconds float64
	TeamsByStatus           map[public.TeamStatus]int64
}

// ListUsersFilter narrows keyset-paginated admin user queries.
type ListUsersFilter struct {
	Statuses    []string
	QueryLike   string
	QueryID     *uuid.UUID
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	CursorTs    *time.Time
	CursorID    *uuid.UUID
	Limit       int32
}

// ListTeamsFilter narrows keyset-paginated admin team queries.
type ListTeamsFilter struct {
	Statuses    []string
	QueryLike   string
	QueryID     *uuid.UUID
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	CursorTs    *time.Time
	CursorID    *uuid.UUID
	Limit       int32
}

// ListWaitlistFilter narrows keyset-paginated admin waitlist queries.
type ListWaitlistFilter struct {
	Statuses    []string
	QueryLike   string
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	CursorTs    *time.Time
	CursorID    *uuid.UUID
	Limit       int32
}

// ListAuthSecurityEventsFilter narrows keyset-paginated staff queries on iam_auth_security_events.
type ListAuthSecurityEventsFilter struct {
	ActorType     string
	ActorID       *uuid.UUID
	ContextTeamID *uuid.UUID
	Actions       []string
	Outcomes      []string
	TargetType    string
	TargetIDs     []string
	RequestID     string
	TraceID       string
	OccurredFrom  *time.Time
	OccurredTo    *time.Time
	CursorTs      *time.Time
	CursorID      *uuid.UUID
	Limit         int32
}

// ListStaffUsersFilter narrows keyset-paginated staff directory queries.
type ListStaffUsersFilter struct {
	Statuses  []string
	Roles     []string
	QueryLike string
	QueryID   *uuid.UUID
	CursorTs  *time.Time
	CursorID  *uuid.UUID
	Limit     int32
}

// ListTeamMembersFilter narrows keyset-paginated team member queries.
type ListTeamMembersFilter struct {
	TeamID       public.TeamID
	Roles        []string
	QueryLike    string
	CursorTs     *time.Time
	CursorUserID *uuid.UUID
	Limit        int32
}

// ListTeamInvitationsFilter narrows keyset-paginated team invitation queries.
type ListTeamInvitationsFilter struct {
	TeamID    public.TeamID
	Statuses  []string
	Now       time.Time
	QueryLike string
	CursorTs  *time.Time
	CursorID  *uuid.UUID
	Limit     int32
}

// ListUserMembershipsAdminFilter narrows keyset-paginated staff queries for a user's team memberships.
type ListUserMembershipsAdminFilter struct {
	UserID       public.UserID
	Statuses     []string
	CursorTs     *time.Time
	CursorTeamID *uuid.UUID
	Limit        int32
}

// ListTeamAPIKeysFilter narrows keyset-paginated team API key queries.
type ListTeamAPIKeysFilter struct {
	TeamID      public.TeamID
	Statuses    []string
	Now         time.Time
	Environment string
	QueryLike   string
	CursorTs    *time.Time
	CursorID    *uuid.UUID
	Limit       int32
}

// ListPATsFilter narrows keyset-paginated personal access token queries.
type ListPATsFilter struct {
	UserID       public.UserID
	Statuses     []string
	Now          time.Time
	Environment  string
	ScopedTeamID *uuid.UUID
	QueryLike    string
	CursorTs     *time.Time
	CursorID     *uuid.UUID
	Limit        int32
}

// AdminListUsersInput is the service-level input for memoh.iam.admin.v1.AccountService.ListUsers.
type AdminListUsersInput struct {
	Statuses    []string
	Query       string
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	Limit       int32
	Cursor      string
}

// AdminListUsersResult returns one keyset-paginated page of users.
type AdminListUsersResult struct {
	Users      []public.User
	NextCursor string
}

// AdminListTeamsInput is the service-level input for memoh.iam.admin.v1.TeamService.ListTeams.
type AdminListTeamsInput struct {
	Statuses    []string
	Query       string
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	Limit       int32
	Cursor      string
}

// AdminListTeamsResult returns one keyset-paginated page of teams.
type AdminListTeamsResult struct {
	Teams      []public.Team
	NextCursor string
}

// AdminListTeamMembersInput is the service-level input for memoh.iam.admin.v1.TeamService.ListTeamMembers.
type AdminListTeamMembersInput struct {
	TeamID    public.TeamID
	Roles     []public.Role
	Query     string
	Limit     int32
	PageToken string
}

// AdminListTeamMembersResult returns one keyset-paginated page of team members on the staff plane.
type AdminListTeamMembersResult struct {
	Items         []public.TeamMember
	NextPageToken string
}

// AdminListUserTeamsInput is the service-level input for memoh.iam.admin.v1.AccountService.ListUserTeams.
type AdminListUserTeamsInput struct {
	UserID    public.UserID
	Statuses  []string
	Limit     int32
	PageToken string
}

// AdminListUserTeamsResult returns one keyset-paginated page of a user's team memberships on the staff plane.
type AdminListUserTeamsResult struct {
	Items         []public.Membership
	NextPageToken string
}

// AdminListAuthSecurityEventsInput is the service-level input for memoh.iam.admin.v1.AuthService.ListAuthSecurityEvents.
type AdminListAuthSecurityEventsInput struct {
	ActorType     string
	ActorID       *uuid.UUID
	ContextTeamID *uuid.UUID
	Actions       []string
	Outcomes      []string
	TargetType    string
	TargetID      string
	RequestID     string
	TraceID       string
	OccurredFrom  *time.Time
	OccurredTo    *time.Time
	Limit         int32
	Cursor        string
}

// AdminListAuthSecurityEventsResult returns one keyset-paginated page of auth security events.
type AdminListAuthSecurityEventsResult struct {
	Events     []AuthSecurityEvent
	NextCursor string
}

// AdminListStaffUsersInput is the service-level input for memoh.iam.admin.v1.StaffService.ListStaffUsers.
type AdminListStaffUsersInput struct {
	Statuses []string
	Roles    []string
	Query    string
	Limit    int32
	Cursor   string
}

// AdminListStaffUsersResult returns one keyset-paginated page of staff users.
type AdminListStaffUsersResult struct {
	StaffUsers []public.StaffUser
	NextCursor string
}

// AdminCreateStaffUserInput is the service-level input for memoh.iam.admin.v1.StaffService.CreateStaffUser.
type AdminCreateStaffUserInput struct {
	Email       string
	DisplayName string
	Role        string
	OIDCIssuer  string
	OIDCSubject string
	Reason      string
}
