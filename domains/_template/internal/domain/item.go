// Package domain defines pure domain entities, invariants, and validation rules for the template domain.
package domain

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"

	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
)

// MaxItemNameLen is the maximum allowed rune length for an Item name.
const MaxItemNameLen = 120

// Item is the pure domain aggregate for a team-scoped template resource.
type Item struct {
	ID        public.ItemID
	TeamID    uuid.UUID
	Name      string
	CreatedBy uuid.UUID
	CreatedAt time.Time
}

// NewItem validates invariants and constructs a new team-scoped Item aggregate.
func NewItem(teamID, actorID uuid.UUID, rawName string, now time.Time) (Item, error) {
	if teamID == uuid.Nil() || actorID == uuid.Nil() {
		return Item{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "team_id and actor_id are required")
	}
	name, err := ValidateItemName(rawName)
	if err != nil {
		return Item{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return Item{
		ID:        public.NewItemID(),
		TeamID:    teamID,
		Name:      name,
		CreatedBy: actorID,
		CreatedAt: now.UTC(),
	}, nil
}

// ValidateItemName normalizes and validates an Item display name against domain invariants.
func ValidateItemName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "name is required")
	}
	if utf8.RuneCountInString(name) > MaxItemNameLen {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "name exceeds maximum length")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "name must not contain control characters")
		}
	}
	return name, nil
}

// CheckTeamQuota enforces the per-team item count ceiling before persisting a new Item.
func CheckTeamQuota(existingCount int64, maxItems int) error {
	if maxItems > 0 && existingCount >= int64(maxItems) {
		return apperr.New(apperr.KindResourceExhausted, public.CodeQuotaExceeded, "team item limit reached")
	}
	return nil
}

// ToPublic converts the domain aggregate into its immutable public DTO representation.
func (i Item) ToPublic() public.Item {
	return public.Item{
		ID:        i.ID,
		TeamID:    i.TeamID,
		Name:      i.Name,
		CreatedBy: i.CreatedBy,
		CreatedAt: i.CreatedAt,
	}
}
