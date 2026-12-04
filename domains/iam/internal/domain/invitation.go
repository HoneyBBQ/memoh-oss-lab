package domain

import (
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/public"
)

// Invitation is the aggregate root governing team invitation issuance, eligibility, acceptance, decline, and revocation.
type Invitation struct {
	Record public.TeamInvitation
}

// NewInvitation creates a pending email-bound team invitation for an ordinary role.
func NewInvitation(
	id uuid.UUID,
	teamID public.TeamID,
	rawEmail string,
	role public.Role,
	invitedBy public.UserID,
	ttl time.Duration,
	now time.Time,
) (*Invitation, error) {
	if id == uuid.Nil() || teamID.IsZero() || invitedBy.IsZero() {
		return nil, Invalid("invitation id, team_id, and invited_by are required")
	}
	email, err := NormalizeIdentityEmail(rawEmail)
	if err != nil {
		return nil, err
	}
	if !OrdinaryRole(role) {
		return nil, Invalid("role must be ADMIN or MEMBER")
	}
	if ttl <= 0 {
		return nil, Invalid("positive invitation ttl is required")
	}
	ts := now.UTC()
	return &Invitation{
		Record: public.TeamInvitation{
			ID:              id,
			TeamID:          teamID,
			EmailNormalized: email,
			Role:            role,
			InvitedByUserID: invitedBy,
			Status:          public.InvitationPending,
			ExpiresAt:       ts.Add(ttl),
			CreatedAt:       ts,
		},
	}, nil
}

// RehydrateInvitation reconstructs an Invitation aggregate from persistence.
func RehydrateInvitation(record public.TeamInvitation) *Invitation {
	return &Invitation{Record: record}
}

// IsEligible reports whether the invitation can be redeemed by the normalized email at now.
func (inv *Invitation) IsEligible(normalizedEmail string, now time.Time) bool {
	return normalizedEmail != "" &&
		inv.Record.EmailNormalized == normalizedEmail &&
		inv.Record.Status == public.InvitationPending &&
		inv.Record.ExpiresAt.After(now.UTC()) &&
		OrdinaryRole(inv.Record.Role)
}

// EffectiveStatus returns EXPIRED when a PENDING invitation has reached or passed its expiration deadline.
func (inv *Invitation) EffectiveStatus(now time.Time) public.InvitationStatus {
	if inv.Record.Status == public.InvitationPending && !inv.Record.ExpiresAt.After(now.UTC()) {
		return public.InvitationExpired
	}
	return inv.Record.Status
}

// Accept transitions a pending invitation to ACCEPTED if eligible for actor and email at now.
func (inv *Invitation) Accept(actor public.UserID, normalizedEmail string, now time.Time) error {
	if actor.IsZero() || !inv.IsEligible(normalizedEmail, now) {
		return InvitationUnavailable()
	}
	ts := now.UTC()
	inv.Record.Status = public.InvitationAccepted
	inv.Record.AcceptedByUserID = &actor
	inv.Record.AcceptedAt = &ts
	return nil
}

// Decline declines a pending invitation without granting team membership.
func (inv *Invitation) Decline(actor public.UserID, normalizedEmail string, now time.Time) error {
	if actor.IsZero() || !inv.IsEligible(normalizedEmail, now) {
		return InvitationUnavailable()
	}
	inv.Record.Status = public.InvitationRevoked
	return nil
}
