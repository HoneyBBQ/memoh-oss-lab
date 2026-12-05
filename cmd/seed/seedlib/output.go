package seedlib

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"strings"
)

// CoreCounts holds the shared OSS fixture row counts embedded in seed reports.
type CoreCounts struct {
	// Users is the number of seeded IAM users.
	Users int `json:"users"`
	// Teams is the number of seeded IAM teams.
	Teams int `json:"teams"`
	// Invitations is the number of seeded team invitations.
	Invitations int `json:"invitations"`
	// WaitlistEntries is the number of seeded waitlist entries.
	WaitlistEntries int `json:"waitlist_entries"`
	// StaffUsers is the number of seeded staff users.
	StaffUsers int `json:"staff_users"`
	// TeamAPIKeys is the number of seeded team API keys.
	TeamAPIKeys int `json:"team_api_keys"`
	// PATs is the number of seeded personal access tokens.
	PATs int `json:"personal_access_tokens"`
	// SecurityEvents is the number of seeded IAM security events.
	SecurityEvents int `json:"auth_security_events"`
	// InboxItems is the number of seeded notification inbox items.
	InboxItems int `json:"inbox_items"`
	// Announcements is the number of seeded system announcements.
	Announcements int `json:"announcements"`
	// Preferences is the number of seeded notification preferences.
	Preferences int `json:"preferences"`
	// Deliveries is the number of seeded notification delivery logs.
	Deliveries int `json:"deliveries"`
	// Suppressions is the number of seeded email suppression entries.
	Suppressions int `json:"suppressions"`
}

// CheatSheetSection groups a header title and pre-formatted lines for human-readable seed output.
type CheatSheetSection struct {
	// Header is the optional section heading (written with a leading blank line when non-empty).
	Header string
	// Lines holds the section lines written verbatim with trailing newlines.
	Lines []string
}

// CheatSheetSpec defines the banner, sections, and closing rule of a seed cheat sheet.
type CheatSheetSpec struct {
	// Title is the opening banner line.
	Title string
	// Sections holds ordered sections rendered after Title.
	Sections []CheatSheetSection
	// Footer is the closing separator line.
	Footer string
}

// NewCoreCounts builds CoreCounts from IAM and Notifications seeding summaries.
func NewCoreCounts(iamRes IAMSummary, notifRes NotificationsSummary) CoreCounts {
	return CoreCounts{
		Users:           iamRes.Users,
		Teams:           iamRes.Teams,
		Invitations:     iamRes.Invitations,
		WaitlistEntries: iamRes.WaitlistEntries,
		StaffUsers:      iamRes.StaffUsers,
		TeamAPIKeys:     iamRes.TeamAPIKeys,
		PATs:            iamRes.PATs,
		SecurityEvents:  iamRes.SecurityEvents,
		InboxItems:      notifRes.InboxItems,
		Announcements:   notifRes.Announcements,
		Preferences:     notifRes.Preferences,
		Deliveries:      notifRes.Deliveries,
		Suppressions:    notifRes.Suppressions,
	}
}

// WriteJSONReport marshals report as indented JSON followed by a trailing newline.
func WriteJSONReport(w io.Writer, report any) error {
	raw, err := json.Marshal(report, jsontext.WithIndent("  "))
	if err != nil {
		return fmt.Errorf("marshal seed json report: %w", err)
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}

// WriteCheatSheet formats and writes a human-readable seed credential cheat sheet.
func WriteCheatSheet(w io.Writer, spec CheatSheetSpec) error {
	var sb strings.Builder
	sb.WriteByte('\n')
	sb.WriteString(spec.Title)
	sb.WriteByte('\n')
	for _, sec := range spec.Sections {
		if len(sec.Lines) == 0 {
			continue
		}
		if sec.Header != "" {
			sb.WriteByte('\n')
			sb.WriteString(sec.Header)
			sb.WriteByte('\n')
		}
		for _, line := range sec.Lines {
			sb.WriteString(line)
			sb.WriteByte('\n')
		}
	}
	sb.WriteString(spec.Footer)
	sb.WriteByte('\n')
	_, err := io.WriteString(w, sb.String())
	return err
}
