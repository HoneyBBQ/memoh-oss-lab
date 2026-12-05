package main

import (
	"fmt"
	"io"
	"uuid"

	"github.com/felinics/memoh/v2/cmd/seed/seedlib"
)

type seedCounts = seedlib.CoreCounts

type seedURLs struct {
	PublicAPI   string `json:"public_api"`
	AdminAPI    string `json:"admin_api"`
	InternalRPC string `json:"internal_rpc"`
	Pprof       string `json:"pprof,omitzero"`
	Mailpit     string `json:"mailpit"`
	S3Console   string `json:"s3_console"`
	MockOIDC    string `json:"mock_oidc"`
	Grafana     string `json:"grafana"`
}

type seedCredentials struct {
	CustomerSessionCookie string `json:"customer_session_cookie"`
	CustomerSessionToken  string `json:"customer_session_token"`
	PersonalAccessToken   string `json:"personal_access_token"`
	TeamAPIKey            string `json:"team_api_key"`
	SuperadminStaffToken  string `json:"superadmin_staff_token"`
	OpsStaffToken         string `json:"ops_staff_token,omitzero"`
	ReadOnlyStaffToken    string `json:"readonly_staff_token,omitzero"`
}

type seedReport struct {
	Profile           string          `json:"profile"`
	Env               string          `json:"env"`
	FounderUserID     string          `json:"founder_user_id"`
	FounderUserUUID   uuid.UUID       `json:"founder_user_uuid"`
	FounderEmail      string          `json:"founder_email"`
	DevTeamID         string          `json:"dev_team_id"`
	DevTeamUUID       uuid.UUID       `json:"dev_team_uuid"`
	DevTeamSlug       string          `json:"dev_team_slug"`
	SuperadminStaffID uuid.UUID       `json:"superadmin_staff_id"`
	SuperadminEmail   string          `json:"superadmin_email"`
	SuperadminRole    string          `json:"superadmin_role"`
	CredentialEnv     string          `json:"credential_env"`
	URLs              seedURLs        `json:"urls"`
	Credentials       seedCredentials `json:"credentials"`
	Counts            seedCounts      `json:"counts"`
}

func writeCheatSheet(w io.Writer, report seedReport) error {
	headerLines := []string{
		fmt.Sprintf("Profile:       %s (env=%s)", report.Profile, report.Env),
		"Public API:    " + report.URLs.PublicAPI,
		"Admin API:     " + report.URLs.AdminAPI,
		"Internal RPC:  " + report.URLs.InternalRPC,
	}
	if report.URLs.Pprof != "" {
		headerLines = append(headerLines, "Pprof:         "+report.URLs.Pprof)
	}
	headerLines = append(headerLines,
		"Mailpit UI:    "+report.URLs.Mailpit,
		"S3 Console:    "+report.URLs.S3Console,
		"Mock OIDC:     "+report.URLs.MockOIDC,
		"Grafana LGTM:  "+report.URLs.Grafana+" (with obs profile)",
	)

	credLines := []string{
		"Customer Cookie (HTTP):  Cookie: " + report.Credentials.CustomerSessionCookie,
		"Personal Access Token:   Authorization: Bearer " + report.Credentials.PersonalAccessToken,
		"Team API Key:            Authorization: Bearer " + report.Credentials.TeamAPIKey,
		"Team Header:             X-Memoh-Team-ID: " + report.DevTeamID,
		"Superadmin Staff Bearer: Authorization: Bearer " + report.Credentials.SuperadminStaffToken,
	}
	if report.Credentials.OpsStaffToken != "" {
		credLines = append(credLines, "Ops Staff Bearer:        Authorization: Bearer "+report.Credentials.OpsStaffToken)
	}
	if report.Credentials.ReadOnlyStaffToken != "" {
		credLines = append(credLines, "ReadOnly Staff Bearer:   Authorization: Bearer "+report.Credentials.ReadOnlyStaffToken)
	}

	return seedlib.WriteCheatSheet(w, seedlib.CheatSheetSpec{
		Title:  "=== Memoh OSS Dev Seed Cheat Sheet ===",
		Footer: "======================================",
		Sections: []seedlib.CheatSheetSection{
			{Lines: headerLines},
			{
				Header: "--- Seeded Identities ---",
				Lines: []string{
					fmt.Sprintf("Founder User:  %s  (%s / %s)", report.FounderEmail, report.FounderUserID, report.FounderUserUUID),
					fmt.Sprintf("Primary Team:  %s  (%s / %s)", report.DevTeamSlug, report.DevTeamID, report.DevTeamUUID),
					fmt.Sprintf("Superadmin:    %s  (%s, role=%s)", report.SuperadminEmail, report.SuperadminStaffID, report.SuperadminRole),
				},
			},
			{
				Header: "--- Real DB-Hashed Dev Credentials ---",
				Lines:  credLines,
			},
		},
	})
}
