package public

// Stable machine-readable error codes owned by the IAM domain.
const (
	CodeInvalidInput         = "iam.invalid_input"
	CodeEmailTaken           = "iam.email_taken"
	CodeTeamSlugTaken        = "iam.team_slug_taken"
	CodeTeamNotFound         = "iam.team_not_found"
	CodeUserNotFound         = "iam.user_not_found"
	CodeMemberAlreadyExists  = "iam.member_already_exists"
	CodeFreeTeamLimitReached = "iam.free_team_limit_reached"
	CodeRegistrationDisabled = "iam.registration_disabled"
	CodeStoreFailed          = "iam.store_failed"
)
