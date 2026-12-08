package iamtest

import (
	"context"
	"math"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/kernel/db"
)

const (
	errMsgNotFound    = "not found"
	defaultTestLocale = "en-US"
)

var _ ports.StateMetricsReader = (*StateMetricsRepo)(nil)

// StateMetricsRepo is an in-memory StateMetricsReader returning a configured snapshot.
type StateMetricsRepo struct {
	Snapshot ports.StateMetricsSnapshot
	Err      error
}

// MemStore aggregates thread-safe in-memory implementations of every narrow IAM repository port.
type MemStore struct {
	Users              *UserRepo
	SecurityEvents     *SecurityEventRepo
	Passkeys           *PasskeyRepo
	MFA                *MFARepo
	Passwords          *PasswordRepo
	InstanceState      *InstanceStateRepo
	Settings           *SettingsRepo
	Teams              *TeamRepo
	Invitations        *InvitationRepo
	Waitlist           *WaitlistRepo
	Sessions           *SessionRepo
	TeamAPIKeys        *TeamAPIKeyRepo
	PATs               *PATRepo
	OTP                *OTPRepo
	WebAuthnChallenges *WebAuthnChallengeRepo
	MFAChallenges      *MFAChallengeRepo
	EmailChanges       *EmailChangeRepo
	OAuth              *OAuthRepo
	Staff              *StaffRepo
	DeviceAuth         *DeviceAuthRepo
	Maintenance        *MaintenanceRepo
	StateMetrics       *StateMetricsRepo
}

// NewMemStore initializes a complete MemStore with zero nil-interface fields.
func NewMemStore() *MemStore {
	passkeys := NewPasskeyRepo()
	passwords := NewPasswordRepo()
	mfa := NewMFARepo(passkeys)
	mfa.SetPasswordRepo(passwords)
	return &MemStore{
		Users:              NewUserRepo(),
		SecurityEvents:     NewSecurityEventRepo(),
		Passkeys:           passkeys,
		MFA:                mfa,
		Passwords:          passwords,
		InstanceState:      NewInstanceStateRepo(),
		Settings:           NewSettingsRepo(),
		Teams:              NewTeamRepo(),
		Invitations:        NewInvitationRepo(),
		Waitlist:           NewWaitlistRepo(),
		Sessions:           NewSessionRepo(),
		TeamAPIKeys:        NewTeamAPIKeyRepo(),
		PATs:               NewPATRepo(),
		OTP:                NewOTPRepo(),
		WebAuthnChallenges: NewWebAuthnChallengeRepo(),
		MFAChallenges:      NewMFAChallengeRepo(),
		EmailChanges:       NewEmailChangeRepo(),
		OAuth:              NewOAuthRepo(),
		Staff:              NewStaffRepo(),
		DeviceAuth:         NewDeviceAuthRepo(),
		Maintenance:        NewMaintenanceRepo(),
		StateMetrics:       &StateMetricsRepo{},
	}
}

func (r *StateMetricsRepo) SampleStateMetrics(context.Context, db.GlobalReader) (ports.StateMetricsSnapshot, error) {
	if r.Err != nil {
		return ports.StateMetricsSnapshot{}, r.Err
	}
	return r.Snapshot, nil
}

// Repositories returns a ports.Repositories bundle backed by this MemStore.
func (s *MemStore) Repositories() ports.Repositories {
	return ports.Repositories{
		Users:              s.Users,
		SecurityEvents:     s.SecurityEvents,
		Passkeys:           s.Passkeys,
		MFA:                s.MFA,
		Passwords:          s.Passwords,
		InstanceState:      s.InstanceState,
		Settings:           s.Settings,
		Teams:              s.Teams,
		TeamMembers:        s.Teams,
		TeamPurge:          s.Teams,
		Invitations:        s.Invitations,
		Waitlist:           s.Waitlist,
		Sessions:           s.Sessions,
		TeamAPIKeys:        s.TeamAPIKeys,
		PATs:               s.PATs,
		OTP:                s.OTP,
		WebAuthnChallenges: s.WebAuthnChallenges,
		MFAChallenges:      s.MFAChallenges,
		EmailChanges:       s.EmailChanges,
		OAuth:              s.OAuth,
		Staff:              s.Staff,
		DeviceAuth:         s.DeviceAuth,
		Maintenance:        s.Maintenance,
		StateMetrics:       s.StateMetrics,
	}
}

func int32Len(n int) int32 {
	if n <= 0 {
		return 0
	}
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	// #nosec G115 -- n is explicitly bounded to [1, math.MaxInt32].
	return int32(n)
}
