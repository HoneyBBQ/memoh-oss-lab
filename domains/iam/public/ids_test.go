package public_test

import (
	"errors"
	"strings"
	"testing"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
)

func TestStaffIDLifecycleAndFormatting(t *testing.T) {
	t.Parallel()

	staffID := iampub.NewStaffID()
	wire := staffID.String()
	if !strings.HasPrefix(wire, "stf_") {
		t.Fatalf("StaffID string = %q, want stf_ prefix", wire)
	}
	parsed, err := iampub.ParseStaffID(wire)
	if err != nil {
		t.Fatalf("ParseStaffID(%q): %v", wire, err)
	}
	if parsed != staffID || iampub.StaffIDFromUUID(staffID.UUID()) != staffID {
		t.Fatalf("StaffID round-trip mismatch: got %v, want %v", parsed, staffID)
	}
	if _, err := iampub.ParseStaffID(iampub.NewUserID().String()); err == nil {
		t.Fatal("expected ParseStaffID to reject usr_ prefix")
	}
	if _, err := iampub.ParseStaffID(iampub.NewTeamID().String()); err == nil {
		t.Fatal("expected ParseStaffID to reject tm_ prefix")
	}

	if got := iampub.FormatTeamID(uuid.Nil()); got != "" {
		t.Fatalf("FormatTeamID(Nil) = %q, want empty string", got)
	}
	if got := iampub.FormatUserID(uuid.Nil()); got != "" {
		t.Fatalf("FormatUserID(Nil) = %q, want empty string", got)
	}
	if got := iampub.FormatStaffID(uuid.Nil()); got != "" {
		t.Fatalf("FormatStaffID(Nil) = %q, want empty string", got)
	}

	raw := uuid.NewV7()
	if got := iampub.FormatTeamID(raw); got != iampub.TeamIDFromUUID(raw).String() || !strings.HasPrefix(got, "tm_") {
		t.Fatalf("FormatTeamID = %q", got)
	}
	if got := iampub.FormatUserID(raw); got != iampub.UserIDFromUUID(raw).String() || !strings.HasPrefix(got, "usr_") {
		t.Fatalf("FormatUserID = %q", got)
	}
	if got := iampub.FormatStaffID(raw); got != iampub.StaffIDFromUUID(raw).String() || !strings.HasPrefix(got, "stf_") {
		t.Fatalf("FormatStaffID = %q", got)
	}
}

func TestParseTypedOrBareUUIDHelpers(t *testing.T) {
	t.Parallel()

	rawTeam := uuid.NewV7()
	rawUser := uuid.NewV7()
	rawStaff := uuid.NewV7()

	teamWire := iampub.FormatTeamID(rawTeam)
	userWire := iampub.FormatUserID(rawUser)
	staffWire := iampub.FormatStaffID(rawStaff)

	cases := []struct {
		name  string
		parse func(string) (uuid.UUID, error)
		good  []struct {
			in   string
			want uuid.UUID
		}
		bad []string
	}{
		{
			name:  "ParseTeamUUID",
			parse: iampub.ParseTeamUUID,
			good: []struct {
				in   string
				want uuid.UUID
			}{
				{in: teamWire, want: rawTeam},
				{in: "  " + teamWire + "  ", want: rawTeam},
				{in: rawTeam.String(), want: rawTeam},
				{in: " " + rawTeam.String() + " ", want: rawTeam},
			},
			bad: []string{
				"",
				"   ",
				userWire,
				staffWire,
				uuid.Nil().String(),
				"tm_00000000000000000000000000",
				"tm_short",
				"not-a-uuid",
			},
		},
		{
			name:  "ParseUserUUID",
			parse: iampub.ParseUserUUID,
			good: []struct {
				in   string
				want uuid.UUID
			}{
				{in: userWire, want: rawUser},
				{in: "  " + userWire + "  ", want: rawUser},
				{in: rawUser.String(), want: rawUser},
			},
			bad: []string{
				"",
				"   ",
				teamWire,
				staffWire,
				uuid.Nil().String(),
				"usr_00000000000000000000000000",
				"usr_bad",
				"not-a-uuid",
			},
		},
		{
			name:  "ParseStaffUUID",
			parse: iampub.ParseStaffUUID,
			good: []struct {
				in   string
				want uuid.UUID
			}{
				{in: staffWire, want: rawStaff},
				{in: "  " + staffWire + "  ", want: rawStaff},
				{in: rawStaff.String(), want: rawStaff},
			},
			bad: []string{
				"",
				"   ",
				teamWire,
				userWire,
				uuid.Nil().String(),
				"stf_00000000000000000000000000",
				"stf_bad",
				"not-a-uuid",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, g := range tc.good {
				got, err := tc.parse(g.in)
				if err != nil {
					t.Fatalf("%s(%q) unexpected error: %v", tc.name, g.in, err)
				}
				if got != g.want {
					t.Fatalf("%s(%q) = %s, want %s", tc.name, g.in, got, g.want)
				}
			}
			for _, b := range tc.bad {
				got, err := tc.parse(b)
				if err == nil {
					t.Fatalf("%s(%q) = %s, want error", tc.name, b, got)
				}
				ae, ok := errors.AsType[*apperr.Error](err)
				if !ok || ae.Kind != apperr.KindInvalidInput || ae.Code != iampub.CodeInvalidInput {
					t.Fatalf("%s(%q) err = %v, want KindInvalidInput/%s", tc.name, b, err, iampub.CodeInvalidInput)
				}
				if got != uuid.Nil() {
					t.Fatalf("%s(%q) returned non-nil uuid %s on error", tc.name, b, got)
				}
			}
		})
	}
}
