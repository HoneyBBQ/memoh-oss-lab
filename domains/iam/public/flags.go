package public

import "github.com/felinics/memoh/v2/kernel/flags"

const (
	// FlagRegistrationMode is the deployment-wide hot admission gate controlling signup mode (OPEN / INVITE_ONLY / WAITLIST).
	FlagRegistrationMode = "iam.registration.mode"
	// FlagTeamCreationPaused is a global kill switch that pauses new team creation.
	FlagTeamCreationPaused = "iam.team_creation.paused"
)

// FlagDefinitions returns all compile-time registered IAM feature flag definitions.
func FlagDefinitions() []flags.Definition {
	defaultMode := string(AdmissionOpen)
	return []flags.Definition{
		{
			Key:                FlagRegistrationMode,
			Kind:               flags.KindAdmissionGate,
			Scope:              flags.ScopeGlobal,
			DefaultEnabled:     true,
			DefaultStringValue: &defaultMode,
			DefaultRolloutPt:   flags.MaxRolloutBasisPoints,
			ClientVisible:      true,
			Description:        "Controls user registration admission mode (OPEN, INVITE_ONLY, WAITLIST).",
		},
		{
			Key:              FlagTeamCreationPaused,
			Kind:             flags.KindKillSwitch,
			Scope:            flags.ScopeGlobal,
			DefaultEnabled:   false,
			DefaultRolloutPt: flags.MaxRolloutBasisPoints,
			ClientVisible:    true,
			Description:      "Emergency kill switch pausing new team creation.",
		},
	}
}
