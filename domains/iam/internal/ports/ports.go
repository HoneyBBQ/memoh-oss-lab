package ports

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
)

// UserCoreRepository persists the core User aggregate root and customer erasure operations.
type UserCoreRepository interface {
	InsertUser(ctx context.Context, tx db.Tx, user public.User) (public.User, error)
	GetUserByID(ctx context.Context, r db.GlobalReader, id public.UserID) (public.User, error)
	ListUsersByIDs(ctx context.Context, r db.GlobalReader, ids []public.UserID) ([]public.User, error)
	GetUserByNormalizedEmail(ctx context.Context, r db.GlobalReader, normalizedEmail string) (public.User, error)
	ListUsers(ctx context.Context, r db.GlobalReader, filter ListUsersFilter) ([]public.User, error)
	UpdateUserProfile(ctx context.Context, exec db.GlobalExec, id public.UserID, displayName, locale string, updatedAt time.Time) (public.User, error)
	UpdateUserStatus(ctx context.Context, exec db.GlobalExec, id public.UserID, status public.UserStatus, updatedAt time.Time) (public.User, error)
	LockCustomer(ctx context.Context, tx db.WriteTx, id public.UserID) (public.User, error)
	TombstoneCustomer(ctx context.Context, tx db.GlobalTx, user public.User, at time.Time) error
	EraseCustomerCredentials(ctx context.Context, tx db.GlobalTx, userID public.UserID) (ErasedCredentials, error)
}

// SecurityEventRepository appends and queries immutable IAM authentication security events.
type SecurityEventRepository interface {
	InsertAuthSecurityEvent(ctx context.Context, exec db.GlobalExec, event AuthSecurityEvent) error
	ListAuthSecurityEvents(ctx context.Context, r db.GlobalReader, filter ListAuthSecurityEventsFilter) ([]AuthSecurityEvent, error)
}

// PasskeyRepository persists WebAuthn passkey credentials for customers.
type PasskeyRepository interface {
	ListPasskeys(ctx context.Context, tx db.GlobalTx, userID public.UserID) ([]Passkey, error)
	InsertPasskey(ctx context.Context, tx db.GlobalTx, key Passkey) (public.Passkey, error)
	FindPasskeyOwner(ctx context.Context, tx db.GlobalTx, credID []byte) (public.UserID, error)
	UsePasskey(ctx context.Context, tx db.GlobalTx, key Passkey, at time.Time) error
	RenamePasskey(ctx context.Context, tx db.GlobalTx, userID public.UserID, id uuid.UUID, nickname string) (public.Passkey, error)
	DeletePasskey(ctx context.Context, tx db.GlobalTx, userID public.UserID, id uuid.UUID) error
}

// MFARepository persists TOTP factors, MFA status summaries, and recovery codes.
type MFARepository interface {
	GetMFAStatus(ctx context.Context, tx db.GlobalTx, userID public.UserID) (public.MFAStatus, error)
	GetTOTPFactor(ctx context.Context, tx db.GlobalTx, userID public.UserID) (TOTPFactor, error)
	UpsertPendingTOTP(ctx context.Context, tx db.GlobalTx, factor TOTPFactor) error
	RecordTOTPStep(ctx context.Context, tx db.GlobalTx, userID public.UserID, step int64, at time.Time) error
	DeleteTOTP(ctx context.Context, tx db.GlobalTx, userID public.UserID) (bool, error)
	ListUnusedRecoveryCodes(ctx context.Context, tx db.GlobalTx, userID public.UserID) ([]RecoveryCode, error)
	DeleteRecoveryCodes(ctx context.Context, tx db.GlobalTx, userID public.UserID, all bool) error
	InsertRecoveryCode(ctx context.Context, tx db.GlobalTx, userID public.UserID, code RecoveryCode, at time.Time) error
	UseRecoveryCode(ctx context.Context, tx db.GlobalTx, id uuid.UUID, at time.Time) error
}

// PasswordRepository persists customer Argon2id password hashes in public.iam_user_passwords.
type PasswordRepository interface {
	GetUserPasswordHash(ctx context.Context, tx db.GlobalTx, userID public.UserID) (UserPassword, bool, error)
	HasUserPassword(ctx context.Context, tx db.GlobalTx, userID public.UserID) (bool, error)
	UpsertUserPassword(ctx context.Context, tx db.WriteTx, userID public.UserID, passwordHash string, updatedAt time.Time) error
	DeleteUserPassword(ctx context.Context, tx db.WriteTx, userID public.UserID) error
}

// InstanceStateRepository persists the single-tenant bootstrap singleton in public.iam_instance_state.
type InstanceStateRepository interface {
	LockInstanceBootstrap(ctx context.Context, tx db.WriteTx) error
	GetInstanceState(ctx context.Context, r db.GlobalReader) (InstanceState, bool, error)
	InsertInstanceState(ctx context.Context, tx db.WriteTx, defaultTeamID public.TeamID, initializedAt time.Time) (InstanceState, error)
}

// SettingsRepository persists the runtime IAM settings singleton in public.iam_settings.
type SettingsRepository interface {
	GetIAMSettings(ctx context.Context, r db.GlobalReader) (IAMSettings, bool, error)
	UpsertIAMSettingsAdmissionMode(ctx context.Context, tx db.WriteTx, mode *public.AdmissionMode, staffID *uuid.UUID, updatedAt time.Time) (IAMSettings, error)
}

// TeamCoreRepository persists the Team aggregate root and team-level advisory locks.
type TeamCoreRepository interface {
	InsertTeam(ctx context.Context, tx db.Tx, team public.Team) (public.Team, error)
	GetTeamByID(ctx context.Context, r db.Reader, id public.TeamID) (public.Team, error)
	GetTeamByIDGlobal(ctx context.Context, r db.GlobalReader, id public.TeamID) (public.Team, error)
	ListTeamsByIDs(ctx context.Context, r db.GlobalReader, ids []public.TeamID) ([]public.Team, error)
	SearchTeamsAdmin(ctx context.Context, r db.GlobalReader, filter ListTeamsFilter) ([]public.Team, error)
	GetTeamForUpdate(ctx context.Context, tx db.Tx, teamID public.TeamID) (public.Team, error)
	UpdateTeamStatus(ctx context.Context, tx db.Tx, teamID public.TeamID, status public.TeamStatus, deleteAfter *time.Time, at time.Time) (public.Team, error)
	UpdateTeamProfile(ctx context.Context, tx db.Tx, teamID public.TeamID, displayName, slug string, at time.Time) (public.Team, error)
	LockTeamOwner(ctx context.Context, tx db.WriteTx, ownerID public.UserID) error
	LockTeamLifecycle(ctx context.Context, tx db.WriteTx, teamID public.TeamID) error
}

// TeamMemberRepository persists team memberships and actor-scoped membership queries.
type TeamMemberRepository interface {
	InsertTeamMember(ctx context.Context, tx db.Tx, member public.TeamMember) (public.TeamMember, error)
	GetTeamMember(ctx context.Context, r db.Reader, teamID public.TeamID, userID public.UserID) (public.TeamMember, error)
	ListTeamMembers(ctx context.Context, r db.Reader, teamID public.TeamID) ([]public.TeamMember, error)
	ListTeamMembersPaginated(ctx context.Context, r db.Reader, filter ListTeamMembersFilter) ([]public.TeamMember, error)
	ListTeamMembersPaginatedGlobal(ctx context.Context, r db.GlobalReader, filter ListTeamMembersFilter) ([]public.TeamMember, error)
	ListTeamMembersGlobal(ctx context.Context, r db.GlobalReader, teamID public.TeamID) ([]public.TeamMember, error)
	CountTeamMembersByRole(ctx context.Context, r db.Reader, teamID public.TeamID, role public.Role) (int64, error)
	UpdateTeamMemberRole(ctx context.Context, tx db.Tx, teamID public.TeamID, userID public.UserID, role public.Role) (public.TeamMember, error)
	DeleteTeamMember(ctx context.Context, tx db.Tx, teamID public.TeamID, userID public.UserID) (public.TeamMember, error)
	ListUserMemberships(ctx context.Context, r db.GlobalReader, userID public.UserID, statuses []string) ([]public.Membership, error)
	ListUserMembershipsAdminPaginated(ctx context.Context, r db.GlobalReader, filter ListUserMembershipsAdminFilter) ([]public.Membership, error)
	ListOwnedActiveTeamIDsInTx(ctx context.Context, r db.Reader, userID public.UserID, ownerRoles []string) ([]public.TeamID, error)
}

// TeamPurgeRepository scans overdue pending-deletion teams and revokes team credentials on purge.
type TeamPurgeRepository interface {
	ListExpiredPendingDeletionTeams(ctx context.Context, r db.GlobalReader, now time.Time, cursor *TeamPurgeCursor, limit int32) ([]ExpiredPendingDeletionTeam, error)
	RevokeTeamCredentialsForDeletion(ctx context.Context, tx db.Tx, teamID public.TeamID, at time.Time) ([][]byte, error)
}

// InvitationRepository persists the TeamInvitation aggregate root.
type InvitationRepository interface {
	DiscoverTeamInvitationByHash(ctx context.Context, tx db.GlobalTx, digest []byte) (public.TeamInvitation, error)
	HasActivePendingTeamInvitation(ctx context.Context, r db.Reader, teamID public.TeamID, normalizedEmail string, now time.Time) (bool, error)
	InsertTeamInvitation(ctx context.Context, tx db.Tx, invite public.TeamInvitation, digest []byte) (public.TeamInvitation, error)
	GetTeamInvitationForUpdate(ctx context.Context, tx db.Tx, teamID public.TeamID, digest []byte) (public.TeamInvitation, error)
	GetTeamInvitationByIDForUpdate(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID) (public.TeamInvitation, error)
	RotatePendingTeamInvitation(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID, newDigest []byte, newExpiresAt time.Time) (public.TeamInvitation, error)
	RespondTeamInvitation(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID, userID public.UserID, at time.Time, accept bool) (public.TeamInvitation, error)
	RevokeTeamInvitation(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID) (public.TeamInvitation, error)
	ListTeamInvitations(ctx context.Context, r db.Reader, filter ListTeamInvitationsFilter) ([]public.TeamInvitation, error)
}

// WaitlistRepository persists admission waitlist entries and email advisory locks.
type WaitlistRepository interface {
	LockAdmissionEmail(ctx context.Context, tx db.WriteTx, email string) error
	GetWaitlistEntryByID(ctx context.Context, r db.GlobalReader, id uuid.UUID) (public.WaitlistEntry, error)
	GetWaitlistEntryByEmail(ctx context.Context, r db.GlobalReader, normalizedEmail string) (public.WaitlistEntry, error)
	GetWaitlistEntryByEmailForUpdate(ctx context.Context, tx db.GlobalTx, normalizedEmail string) (public.WaitlistEntry, error)
	GetWaitlistEntryByEmailForUpdateInTeam(ctx context.Context, tx db.Tx, normalizedEmail string) (public.WaitlistEntry, error)
	UpsertWaitlistEntry(ctx context.Context, exec db.GlobalExec, entry public.WaitlistEntry, at time.Time) (bool, error)
	DecideWaitlistEntry(ctx context.Context, tx db.GlobalTx, decision WaitlistDecision) (public.WaitlistEntry, error)
	ListWaitlistEntries(ctx context.Context, r db.GlobalReader, filter ListWaitlistFilter) ([]public.WaitlistEntry, error)
	ConvertWaitlistEntry(ctx context.Context, exec db.GlobalExec, normalizedEmail string, at time.Time) (bool, error)
}

// SessionRepository persists customer browser sessions and step-up verification state.
type SessionRepository interface {
	CreateSession(ctx context.Context, exec db.GlobalExec, session public.Session, digest []byte) (public.Session, error)
	ResolveSession(ctx context.Context, r db.GlobalReader, digest []byte) (ResolvedUserCredential, error)
	ResolveSessionWithTeam(ctx context.Context, r db.Reader, teamID public.TeamID, digest []byte) (ResolvedUserCredential, error)
	GetSessionByID(ctx context.Context, r db.GlobalReader, userID public.UserID, id uuid.UUID) (public.Session, error)
	ListSessions(ctx context.Context, r db.GlobalReader, userID public.UserID, at time.Time) ([]public.Session, error)
	RevokeSession(ctx context.Context, exec db.GlobalExec, userID public.UserID, id uuid.UUID, at time.Time) ([]byte, error)
	RevokeOtherSessions(ctx context.Context, exec db.GlobalExec, userID public.UserID, keepID uuid.UUID, at time.Time) ([][]byte, error)
	TouchSession(ctx context.Context, exec db.GlobalExec, userID public.UserID, id uuid.UUID, at, cutoff time.Time) (bool, error)
	LockCustomerSession(ctx context.Context, tx db.GlobalTx, id uuid.UUID) (public.Session, error)
	VerifySessionStepUp(ctx context.Context, tx db.GlobalTx, id uuid.UUID, aal string, at time.Time) error
	ClearOtherSessionsStepUp(ctx context.Context, tx db.GlobalTx, userID public.UserID, keepID uuid.UUID) error
	RotateSessionDigest(ctx context.Context, tx db.GlobalTx, id uuid.UUID, digest []byte) ([]byte, error)
}

// TeamAPIKeyRepository persists team-owned machine API keys.
type TeamAPIKeyRepository interface {
	GetTeamAPIKeyByHash(ctx context.Context, tx db.GlobalTx, digest []byte) (public.TeamAPIKey, error)
	ResolveTeamAPIKey(ctx context.Context, r db.Reader, teamID public.TeamID, digest []byte) (ResolvedTeamAPIKey, error)
	ListTeamAPIKeys(ctx context.Context, r db.Reader, filter ListTeamAPIKeysFilter) ([]public.TeamAPIKey, error)
	CreateTeamAPIKey(ctx context.Context, tx db.Tx, key public.TeamAPIKey, digest []byte) (public.TeamAPIKey, error)
	GetTeamAPIKeyForUpdate(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID) (public.TeamAPIKey, error)
	RotateTeamAPIKey(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID, actorID public.UserID, rot CredentialRotation) (public.TeamAPIKey, []byte, error)
	RevokeTeamAPIKey(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID, at time.Time) ([]byte, error)
	TouchTeamAPIKey(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID, at, cutoff time.Time) (bool, error)
}

// PATRepository persists user-owned Personal Access Tokens.
type PATRepository interface {
	ResolvePAT(ctx context.Context, r db.GlobalReader, digest []byte) (ResolvedUserCredential, error)
	ResolvePATWithTeam(ctx context.Context, r db.Reader, teamID public.TeamID, digest []byte) (ResolvedUserCredential, error)
	ListPATs(ctx context.Context, r db.GlobalReader, filter ListPATsFilter) ([]public.PersonalAccessToken, error)
	CreatePAT(ctx context.Context, exec db.GlobalExec, pat public.PersonalAccessToken, digest []byte) (public.PersonalAccessToken, error)
	GetPATForUpdate(ctx context.Context, tx db.GlobalTx, userID public.UserID, id uuid.UUID) (public.PersonalAccessToken, error)
	RotatePAT(ctx context.Context, tx db.GlobalTx, userID public.UserID, id uuid.UUID, rot CredentialRotation) (public.PersonalAccessToken, []byte, error)
	RevokePAT(ctx context.Context, exec db.GlobalExec, userID public.UserID, id uuid.UUID, at time.Time) ([]byte, error)
	TouchPAT(ctx context.Context, exec db.GlobalExec, userID public.UserID, id uuid.UUID, at, cutoff time.Time) (bool, error)
}

// OTPRepository persists login and step-up email OTP challenges.
type OTPRepository interface {
	CreateOTPChallenge(ctx context.Context, exec db.GlobalExec, challenge domain.OTPChallengeRecord) error
	GetOTPChallengeForUpdate(ctx context.Context, tx db.WriteTx, id uuid.UUID) (domain.OTPChallengeRecord, error)
	AttemptOrConsumeOTPChallenge(ctx context.Context, tx db.WriteTx, id uuid.UUID, at time.Time, consume bool) (bool, error)
	LockStepUpOTP(ctx context.Context, tx db.GlobalTx, id uuid.UUID) (domain.OTPChallengeRecord, error)
}

// WebAuthnChallengeRepository persists ephemeral WebAuthn ceremony state.
type WebAuthnChallengeRepository interface {
	CreateWebAuthnChallenge(ctx context.Context, tx db.GlobalTx, challenge WebAuthnChallenge) error
	LockWebAuthnChallenge(ctx context.Context, tx db.GlobalTx, id uuid.UUID, purpose string) (WebAuthnChallenge, error)
	ConsumeWebAuthnChallenge(ctx context.Context, tx db.GlobalTx, id uuid.UUID, at time.Time) error
}

// MFAChallengeRepository persists pending second-factor authentication challenges.
type MFAChallengeRepository interface {
	CreateMFAChallenge(ctx context.Context, tx db.GlobalTx, challenge domain.MFAChallengeRecord, digest []byte) error
	LockMFAChallenge(ctx context.Context, tx db.GlobalTx, digest []byte) (domain.MFAChallengeRecord, error)
	AttemptOrConsumeMFAChallenge(ctx context.Context, tx db.GlobalTx, id uuid.UUID, at time.Time, consume bool) error
}

// EmailChangeRepository persists customer mailbox change ceremonies.
type EmailChangeRepository interface {
	InsertEmailChange(ctx context.Context, tx db.GlobalTx, change domain.EmailChangeRecord) error
	GetPendingEmailChangeByUser(ctx context.Context, r db.GlobalReader, userID public.UserID, now time.Time) (public.PendingEmailChange, bool, error)
	LockEmailChange(ctx context.Context, tx db.GlobalTx, userID public.UserID, id uuid.UUID) (domain.EmailChangeRecord, error)
	FindEmailChangeByCancelDigest(ctx context.Context, tx db.GlobalTx, digest []byte) (uuid.UUID, public.UserID, error)
	IncrementEmailChangeAttempts(ctx context.Context, tx db.GlobalTx, id uuid.UUID) error
	CompleteEmailChange(ctx context.Context, tx db.GlobalTx, change domain.EmailChangeRecord, at time.Time) error
	CancelEmailChange(ctx context.Context, tx db.GlobalTx, change domain.EmailChangeRecord, at time.Time) ([][]byte, error)
	AbortPendingEmailChanges(ctx context.Context, tx db.GlobalTx, userID public.UserID) ([]uuid.UUID, error)
}

// OAuthRepository persists OAuth/OIDC ceremony states and linked external identities.
type OAuthRepository interface {
	CreateOAuthState(ctx context.Context, tx db.GlobalTx, state OAuthState) error
	LockOAuthState(ctx context.Context, tx db.GlobalTx, digest []byte, plane, provider string, now time.Time) (OAuthState, error)
	ConsumeOAuthState(ctx context.Context, tx db.GlobalTx, id uuid.UUID, now time.Time) error
	LockOAuthSubject(ctx context.Context, tx db.WriteTx, provider, subject string) error
	FindOAuthIdentity(ctx context.Context, r db.GlobalReader, provider, subject string) (OAuthIdentity, error)
	CreateOAuthIdentity(ctx context.Context, exec db.GlobalExec, identity OAuthIdentity) error
	ListOAuthIdentities(ctx context.Context, tx db.GlobalTx, userID public.UserID) ([]public.OAuthIdentity, error)
	HasOAuthIdentity(ctx context.Context, tx db.GlobalTx, userID public.UserID) (bool, error)
	RecordOAuthUse(ctx context.Context, exec db.GlobalExec, id uuid.UUID, userID public.UserID, now time.Time) error
	DeleteOAuthIdentities(ctx context.Context, tx db.GlobalTx, userID public.UserID, provider string) ([]uuid.UUID, error)
}

// StaffRepository persists workforce staff accounts, governance locks, and isolated staff sessions.
type StaffRepository interface {
	UpsertStaffUser(ctx context.Context, tx db.GlobalTx, user public.StaffUser, issuer, subject string, now time.Time) (public.StaffUser, error)
	InsertStaffUser(ctx context.Context, tx db.GlobalTx, user public.StaffUser, issuer, subject string) (public.StaffUser, error)
	LockStaffGovernance(ctx context.Context, tx db.GlobalTx) error
	LockStaffUserByID(ctx context.Context, tx db.GlobalTx, staffID uuid.UUID) (public.StaffUser, error)
	CountActiveStaffByRole(ctx context.Context, tx db.GlobalTx, role string) (int64, error)
	CreateStaffSession(ctx context.Context, tx db.GlobalTx, session StaffSession, digest []byte) error
	ResolveStaffSession(ctx context.Context, r db.GlobalReader, digest []byte, now time.Time) (uuid.UUID, uuid.UUID, string, error)
	GetLiveStaffUser(ctx context.Context, r db.GlobalReader, staffID, sessionID uuid.UUID, now time.Time) (public.StaffUser, error)
	GetStaffUserByID(ctx context.Context, r db.GlobalReader, staffID uuid.UUID) (public.StaffUser, error)
	ListStaffUsersByIDs(ctx context.Context, r db.GlobalReader, staffIDs []uuid.UUID) ([]public.StaffUser, error)
	ListStaffUsers(ctx context.Context, r db.GlobalReader, filter ListStaffUsersFilter) ([]public.StaffUser, error)
	UpdateStaffUserStatus(ctx context.Context, tx db.GlobalTx, staffID uuid.UUID, status string, at time.Time) (public.StaffUser, error)
	UpdateStaffUserRole(ctx context.Context, tx db.GlobalTx, staffID uuid.UUID, role string, at time.Time) (public.StaffUser, error)
	RevokeAllStaffSessions(ctx context.Context, tx db.GlobalTx, staffID uuid.UUID, at time.Time) ([][]byte, error)
	RevokeStaffSession(ctx context.Context, tx db.GlobalTx, staffID, sessionID uuid.UUID, now time.Time) error
}

// DeviceAuthRepository persists RFC 8628 CLI device authorization grants.
type DeviceAuthRepository interface {
	CreateDeviceAuthorization(ctx context.Context, tx db.GlobalTx, dev domain.DeviceAuthorizationRecord) error
	GetPendingDeviceAuthorization(ctx context.Context, tx db.GlobalTx, userCode string, lock bool, now time.Time) (domain.DeviceAuthorizationRecord, error)
	LockDeviceAuthorization(ctx context.Context, tx db.GlobalTx, digest []byte) (domain.DeviceAuthorizationRecord, error)
	ApproveDeviceAuthorization(ctx context.Context, tx db.GlobalTx, id uuid.UUID, userID public.UserID, teamID *public.TeamID, now time.Time) error
	DenyDeviceAuthorization(ctx context.Context, tx db.GlobalTx, id uuid.UUID) error
	RecordDevicePoll(ctx context.Context, tx db.GlobalTx, id uuid.UUID, at time.Time, intervalDelta int32) error
	ConsumeDeviceAuthorization(ctx context.Context, tx db.GlobalTx, id uuid.UUID, at time.Time) error
}

// MaintenanceRepository purges expired ephemeral IAM operational artifacts in bounded batches.
type MaintenanceRepository interface {
	PurgeExpiredOperationalStateBatch(ctx context.Context, exec db.GlobalExec, before time.Time, batchLimit int32) (int64, error)
}

// StateMetricsReader samples IAM waitlist and team counts on a global read handle.
type StateMetricsReader interface {
	SampleStateMetrics(ctx context.Context, r db.GlobalReader) (StateMetricsSnapshot, error)
}

// PendingOAuthLinkStore holds an OAuth identity link deferred until an active MFA challenge succeeds.
type PendingOAuthLinkStore interface {
	Save(ctx context.Context, ticketDigest []byte, link PendingOAuthLink, ttl time.Duration) error
	Load(ctx context.Context, ticketDigest []byte) (PendingOAuthLink, bool, error)
	Delete(ctx context.Context, ticketDigest []byte)
}

// WebAuthnRegistrationResult carries verified attestation output from a passkey registration ceremony.
type WebAuthnRegistrationResult struct {
	CredentialID    []byte
	PublicKey       []byte
	COSEAlgorithm   string
	AttestationType string
	AAGUID          []byte
	SignCount       int64
	Transports      []string
	BackupEligible  bool
	BackupState     bool
}

// WebAuthnAssertionResult carries verified assertion output from a passkey login, MFA, or step-up ceremony.
type WebAuthnAssertionResult struct {
	CredentialID    []byte
	AssertedCounter uint32
	NewSignCount    int64
	BackupState     bool
}

// WebAuthnProvider isolates go-webauthn protocol handling behind a narrow port (Rule E).
type WebAuthnProvider interface {
	BeginRegistration(user public.User, keys []Passkey, browserSessionID *uuid.UUID) (optionsJSON string, stateJSON []byte, err error)
	FinishRegistration(user public.User, keys []Passkey, stateJSON []byte, expectedBrowserSessionID *uuid.UUID, rawResponseJSON string) (WebAuthnRegistrationResult, error)
	BeginDiscoverableLogin() (optionsJSON string, stateJSON []byte, err error)
	ParseAssertionRawID(rawResponseJSON string) ([]byte, error)
	FinishDiscoverableLogin(user public.User, keys []Passkey, stateJSON []byte, rawResponseJSON string) (WebAuthnAssertionResult, error)
	BeginUserLogin(user public.User, keys []Passkey, browserSessionID *uuid.UUID) (optionsJSON string, stateJSON []byte, err error)
	FinishUserLogin(user public.User, keys []Passkey, stateJSON []byte, expectedBrowserSessionID *uuid.UUID, rawResponseJSON string) (WebAuthnAssertionResult, error)
}

// Repositories bundles the narrow persistence ports implemented by internal/store.
type Repositories struct {
	Users              UserCoreRepository
	SecurityEvents     SecurityEventRepository
	Passkeys           PasskeyRepository
	MFA                MFARepository
	Passwords          PasswordRepository
	InstanceState      InstanceStateRepository
	Settings           SettingsRepository
	Teams              TeamCoreRepository
	TeamMembers        TeamMemberRepository
	TeamPurge          TeamPurgeRepository
	Invitations        InvitationRepository
	Waitlist           WaitlistRepository
	Sessions           SessionRepository
	TeamAPIKeys        TeamAPIKeyRepository
	PATs               PATRepository
	OTP                OTPRepository
	WebAuthnChallenges WebAuthnChallengeRepository
	MFAChallenges      MFAChallengeRepository
	EmailChanges       EmailChangeRepository
	OAuth              OAuthRepository
	Staff              StaffRepository
	DeviceAuth         DeviceAuthRepository
	Maintenance        MaintenanceRepository
	StateMetrics       StateMetricsReader
}
