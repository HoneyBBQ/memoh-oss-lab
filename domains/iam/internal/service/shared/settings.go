package shared

import (
	"strings"
	"time"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/config"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
)

const (
	defaultPersonalTeamName     = "Personal Team"
	defaultPasskeyNickname      = "Passkey"
	defaultCLIClientName        = "Memoh CLI"
	defaultWaitlistCooldown     = 7 * 24 * time.Hour
	defaultInvitationTTL        = 7 * 24 * time.Hour
	defaultEmailChangeTTL       = 20 * time.Minute
	defaultFactorChallengeTTL   = 5 * time.Minute
	defaultFirstFactorWindow    = 15 * time.Minute
	defaultFactorAlertTTL       = 24 * time.Hour
	defaultOAuthStateTTL        = 10 * time.Minute
	defaultDeviceLifetime       = 10 * time.Minute
	defaultDevicePollInterval   = 5
	defaultLoginPath            = "/login"
	defaultTeamInvitePathPrefix = "/teams/invites/"
	defaultPublicIPRateLimit    = 30
	defaultPublicEmailRateLimit = 5
	defaultAuthActionRateLimit  = 10
	defaultInviteRateLimit      = 30
	defaultPATRotationGrace     = 5 * time.Minute
	defaultPATMaxRotationGrace  = 24 * time.Hour
)

// RateLimitSettings holds bounded rate-limit thresholds per IAM bucket class.
type RateLimitSettings struct {
	PublicPerIP    int64
	PublicPerEmail int64
	AuthAction     int64
	Invite         int64
}

// CustomerSettings holds immutable customer authentication and lifecycle parameters
// mapped from the domain root Config.
type CustomerSettings struct {
	PublicBaseURL           string
	AdmissionMode           public.AdmissionMode
	OTPPepper               config.Secret
	OTPTTL                  time.Duration
	OTPMaxAttempts          int32
	SessionTTL              time.Duration
	TeamDeletionGrace       time.Duration
	PATDefaultTTL           time.Duration
	PATMaxTTL               time.Duration
	PATRotationGrace        time.Duration
	PATRotationGraceSet     bool
	PATMaxRotationGrace     time.Duration
	TOTPIssuer              string
	TOTPKeyring             *kcrypto.Keyring
	LegacyTOTPKeys          []config.Secret
	StepUpWindow            time.Duration
	DefaultPersonalTeamName string
	DefaultPasskeyNickname  string
	WaitlistCooldown        time.Duration
	InvitationTTL           time.Duration
	EmailChangeTTL          time.Duration
	FactorChallengeTTL      time.Duration
	FirstFactorWindow       time.Duration
	FactorAlertTTL          time.Duration
	LoginPath               string
	TeamInvitePathPrefix    string
	EmailChangeCancelPath   string
	MaxTeamsPerUser         int
}

// FederationSettings holds immutable OAuth/OIDC, workforce, and RFC 8628 CLI device-flow parameters.
type FederationSettings struct {
	StaffSessionTTL    time.Duration
	StaffGroupRoles    map[string]string
	BreakGlassEnabled  bool
	BreakGlassAccounts []ports.BreakGlassAccount
	StateTTL           time.Duration
	DefaultClientName  string
	DeviceLifetime     time.Duration
	DevicePollInterval int32
}

func (s RateLimitSettings) PublicIPOrDefault() int64 {
	if s.PublicPerIP > 0 {
		return s.PublicPerIP
	}
	return defaultPublicIPRateLimit
}

func (s RateLimitSettings) PublicEmailOrDefault() int64 {
	if s.PublicPerEmail > 0 {
		return s.PublicPerEmail
	}
	return defaultPublicEmailRateLimit
}

func (s RateLimitSettings) AuthActionOrDefault() int64 {
	if s.AuthAction > 0 {
		return s.AuthAction
	}
	return defaultAuthActionRateLimit
}

func (s RateLimitSettings) InviteOrDefault() int64 {
	if s.Invite > 0 {
		return s.Invite
	}
	return defaultInviteRateLimit
}

func (s CustomerSettings) PersonalTeamNameOrDefault() string {
	if v := strings.TrimSpace(s.DefaultPersonalTeamName); v != "" {
		return v
	}
	return defaultPersonalTeamName
}

func (s CustomerSettings) PasskeyNicknameOrDefault() string {
	if v := strings.TrimSpace(s.DefaultPasskeyNickname); v != "" {
		return v
	}
	return defaultPasskeyNickname
}

func (s CustomerSettings) WaitlistCooldownOrDefault() time.Duration {
	if s.WaitlistCooldown > 0 {
		return s.WaitlistCooldown
	}
	return defaultWaitlistCooldown
}

func (s CustomerSettings) InvitationTTLOrDefault() time.Duration {
	if s.InvitationTTL > 0 {
		return s.InvitationTTL
	}
	return defaultInvitationTTL
}

func (s CustomerSettings) EmailChangeTTLOrDefault() time.Duration {
	if s.EmailChangeTTL > 0 {
		return s.EmailChangeTTL
	}
	return defaultEmailChangeTTL
}

func (s CustomerSettings) FactorChallengeTTLOrDefault() time.Duration {
	if s.FactorChallengeTTL > 0 {
		return s.FactorChallengeTTL
	}
	return defaultFactorChallengeTTL
}

func (s CustomerSettings) FirstFactorWindowOrDefault() time.Duration {
	if s.FirstFactorWindow > 0 {
		return s.FirstFactorWindow
	}
	return defaultFirstFactorWindow
}

func (s CustomerSettings) FactorAlertTTLOrDefault() time.Duration {
	if s.FactorAlertTTL > 0 {
		return s.FactorAlertTTL
	}
	return defaultFactorAlertTTL
}

func (s CustomerSettings) LoginPathOrDefault() string {
	if v := strings.TrimSpace(s.LoginPath); v != "" {
		return v
	}
	return defaultLoginPath
}

func (s CustomerSettings) TeamInvitePathPrefixOrDefault() string {
	if v := strings.TrimSpace(s.TeamInvitePathPrefix); v != "" {
		return v
	}
	return defaultTeamInvitePathPrefix
}

func (s CustomerSettings) EmailChangeCancelPathOrDefault() string {
	if v := strings.TrimSpace(s.EmailChangeCancelPath); v != "" {
		return v
	}
	return public.EmailChangeCancelPath
}

// PATRotationGraceOrDefault preserves an explicit 0 grace window (P1-10) when PATRotationGraceSet is true.
func (s CustomerSettings) PATRotationGraceOrDefault() time.Duration {
	if s.PATRotationGraceSet {
		return s.PATRotationGrace
	}
	if s.PATRotationGrace > 0 {
		return s.PATRotationGrace
	}
	return defaultPATRotationGrace
}

func (s CustomerSettings) PATMaxRotationGraceOrDefault() time.Duration {
	if s.PATMaxRotationGrace > 0 {
		return s.PATMaxRotationGrace
	}
	return defaultPATMaxRotationGrace
}

// ExposeLegacyTOTPKeys exposes configured legacy raw TOTP secret materials for read-only fallback decryption.
func (s CustomerSettings) ExposeLegacyTOTPKeys() []string {
	if len(s.LegacyTOTPKeys) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.LegacyTOTPKeys))
	for _, secret := range s.LegacyTOTPKeys {
		if raw := secret.ExposeSecret(); raw != "" {
			out = append(out, raw)
		}
	}
	return out
}

func (s FederationSettings) StateTTLOrDefault() time.Duration {
	if s.StateTTL > 0 {
		return s.StateTTL
	}
	return defaultOAuthStateTTL
}

func (s FederationSettings) DeviceLifetimeOrDefault() time.Duration {
	if s.DeviceLifetime > 0 {
		return s.DeviceLifetime
	}
	return defaultDeviceLifetime
}

func (s FederationSettings) DevicePollIntervalOrDefault() int32 {
	if s.DevicePollInterval > 0 {
		return s.DevicePollInterval
	}
	return defaultDevicePollInterval
}

func (s FederationSettings) DefaultCLIClientNameOrDefault() string {
	if v := strings.TrimSpace(s.DefaultClientName); v != "" {
		return v
	}
	return defaultCLIClientName
}
