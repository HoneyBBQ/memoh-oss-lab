package public

import "github.com/felinics/memoh/v2/kernel/flags"

const (
	// FlagTeamCreationPaused is a global kill switch that pauses new team creation.
	FlagTeamCreationPaused = "iam.team_creation.paused"
)

// FlagDefinitions returns all compile-time registered IAM feature flag definitions.
func FlagDefinitions() []flags.Definition {
	return []flags.Definition{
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
