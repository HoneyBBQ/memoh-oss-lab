package domain_test

import (
	"errors"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/_template/internal/domain"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
)

func TestNewItemAndInvariants(t *testing.T) {
	t.Parallel()

	teamID := uuid.NewV7()
	actorID := uuid.NewV7()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	item, err := domain.NewItem(teamID, actorID, "  Starter Item  ", now)
	if err != nil {
		t.Fatalf("NewItem valid input failed: %v", err)
	}
	if item.ID.IsZero() || item.Name != "Starter Item" || item.TeamID != teamID || item.CreatedBy != actorID || !item.CreatedAt.Equal(now) {
		t.Fatalf("unexpected Item: %+v", item)
	}
	pub := item.ToPublic()
	if pub.ID != item.ID || pub.Name != item.Name || pub.TeamID != item.TeamID {
		t.Fatalf("unexpected ToPublic conversion: %+v", pub)
	}

	cases := []struct {
		name    string
		teamID  uuid.UUID
		actorID uuid.UUID
		rawName string
	}{
		{name: "nil_team", teamID: uuid.Nil(), actorID: actorID, rawName: "Valid"},
		{name: "nil_actor", teamID: teamID, actorID: uuid.Nil(), rawName: "Valid"},
		{name: "blank_name", teamID: teamID, actorID: actorID, rawName: "   "},
		{name: "too_long_name", teamID: teamID, actorID: actorID, rawName: strings.Repeat("a", domain.MaxItemNameLen+1)},
		{name: "control_char_name", teamID: teamID, actorID: actorID, rawName: "bad\nname"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := domain.NewItem(tc.teamID, tc.actorID, tc.rawName, now)
			if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Code != public.CodeInvalidInput {
				t.Fatalf("expected %s, got %v", public.CodeInvalidInput, err)
			}
		})
	}
}

func TestCheckTeamQuota(t *testing.T) {
	t.Parallel()

	if err := domain.CheckTeamQuota(9, 10); err != nil {
		t.Fatalf("CheckTeamQuota(9, 10) unexpected error: %v", err)
	}
	err := domain.CheckTeamQuota(10, 10)
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Code != public.CodeQuotaExceeded {
		t.Fatalf("CheckTeamQuota(10, 10) expected %s, got %v", public.CodeQuotaExceeded, err)
	}
}
