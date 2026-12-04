package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"strings"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
)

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

type seedCounts struct {
	Users           int `json:"users"`
	Teams           int `json:"teams"`
	Invitations     int `json:"invitations"`
	WaitlistEntries int `json:"waitlist_entries"`
	StaffUsers      int `json:"staff_users"`
	TeamAPIKeys     int `json:"team_api_keys"`
	PATs            int `json:"personal_access_tokens"`
	SecurityEvents  int `json:"auth_security_events"`
	InboxItems      int `json:"inbox_items"`
	Announcements   int `json:"announcements"`
	Preferences     int `json:"preferences"`
	Deliveries      int `json:"deliveries"`
	Suppressions    int `json:"suppressions"`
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

func writeJSONReport(w io.Writer, report seedReport) error {
	raw, err := json.Marshal(report, jsontext.WithIndent("  "))
	if err != nil {
		return fmt.Errorf("marshal seed json report: %w", err)
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}

func writeCheatSheet(w io.Writer, report seedReport) error {
	var sb strings.Builder
	sb.WriteString("\n=== Memoh OSS Dev Seed Cheat Sheet ===\n")
	fmt.Fprintf(&sb, "Profile:       %s (env=%s)\n", report.Profile, report.Env)
	fmt.Fprintf(&sb, "Public API:    %s\n", report.URLs.PublicAPI)
	fmt.Fprintf(&sb, "Admin API:     %s\n", report.URLs.AdminAPI)
	fmt.Fprintf(&sb, "Internal RPC:  %s\n", report.URLs.InternalRPC)
	if report.URLs.Pprof != "" {
		fmt.Fprintf(&sb, "Pprof:         %s\n", report.URLs.Pprof)
	}
	fmt.Fprintf(&sb, "Mailpit UI:    %s\n", report.URLs.Mailpit)
	fmt.Fprintf(&sb, "S3 Console:    %s\n", report.URLs.S3Console)
	fmt.Fprintf(&sb, "Mock OIDC:     %s\n", report.URLs.MockOIDC)
	fmt.Fprintf(&sb, "Grafana LGTM:  %s (with obs profile)\n", report.URLs.Grafana)
	sb.WriteString("\n--- Seeded Identities ---\n")
	fmt.Fprintf(&sb, "Founder User:  %s  (%s / %s)\n", report.FounderEmail, report.FounderUserID, report.FounderUserUUID)
	fmt.Fprintf(&sb, "Primary Team:  %s  (%s / %s)\n", report.DevTeamSlug, report.DevTeamID, report.DevTeamUUID)
	fmt.Fprintf(&sb, "Superadmin:    %s  (%s, role=%s)\n", report.SuperadminEmail, report.SuperadminStaffID, report.SuperadminRole)
	sb.WriteString("\n--- Real DB-Hashed Dev Credentials ---\n")
	fmt.Fprintf(&sb, "Customer Cookie (HTTP):  Cookie: %s\n", report.Credentials.CustomerSessionCookie)
	fmt.Fprintf(&sb, "Personal Access Token:   Authorization: Bearer %s\n", report.Credentials.PersonalAccessToken)
	fmt.Fprintf(&sb, "Team API Key:            Authorization: Bearer %s\n", report.Credentials.TeamAPIKey)
	fmt.Fprintf(&sb, "Team Header:             X-Memoh-Team-ID: %s\n", report.DevTeamID)
	fmt.Fprintf(&sb, "Superadmin Staff Bearer: Authorization: Bearer %s\n", report.Credentials.SuperadminStaffToken)
	if report.Credentials.OpsStaffToken != "" {
		fmt.Fprintf(&sb, "Ops Staff Bearer:        Authorization: Bearer %s\n", report.Credentials.OpsStaffToken)
	}
	if report.Credentials.ReadOnlyStaffToken != "" {
		fmt.Fprintf(&sb, "ReadOnly Staff Bearer:   Authorization: Bearer %s\n", report.Credentials.ReadOnlyStaffToken)
	}
	sb.WriteString("======================================\n")
	_, err := io.WriteString(w, sb.String())
	return err
}

func formatSeedIDs(userID, teamID uuid.UUID) (string, string) {
	return iampub.UserIDFromUUID(userID).String(), iampub.TeamIDFromUUID(teamID).String()
}
