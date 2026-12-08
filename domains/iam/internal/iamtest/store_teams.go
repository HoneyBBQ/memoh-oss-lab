package iamtest

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
)

var (
	_ ports.TeamCoreRepository      = (*TeamRepo)(nil)
	_ ports.TeamMemberRepository    = (*TeamRepo)(nil)
	_ ports.TeamPurgeRepository     = (*TeamRepo)(nil)
	_ ports.InvitationRepository    = (*InvitationRepo)(nil)
	_ ports.WaitlistRepository      = (*WaitlistRepo)(nil)
	_ ports.InstanceStateRepository = (*InstanceStateRepo)(nil)
)

// TeamRepo is a thread-safe in-memory implementation of TeamCoreRepository, TeamMemberRepository, and TeamPurgeRepository.
type TeamRepo struct {
	mu                sync.Mutex
	teams             map[public.TeamID]public.Team
	order             []public.TeamID
	members           map[public.TeamID][]public.TeamMember
	lastMembersFilter ports.ListTeamMembersFilter
	lastListByIDs     []public.TeamID
	listByIDsCalls    int
}

// InvitationRepo is a thread-safe in-memory InvitationRepository.
type InvitationRepo struct {
	mu      sync.Mutex
	items   []public.TeamInvitation
	digests map[uuid.UUID][]byte
}

// WaitlistRepo is a thread-safe in-memory WaitlistRepository.
type WaitlistRepo struct {
	mu          sync.Mutex
	entries     []public.WaitlistEntry
	decideCalls int
}

// InstanceStateRepo is a thread-safe in-memory InstanceStateRepository.
type InstanceStateRepo struct {
	mu              sync.Mutex
	state           *ports.InstanceState
	getCalls        int
	lockCalls       int
	OnLockBootstrap func()
}

// NewTeamRepo constructs an initialized TeamRepo.
func NewTeamRepo() *TeamRepo {
	return &TeamRepo{
		teams:   make(map[public.TeamID]public.Team),
		members: make(map[public.TeamID][]public.TeamMember),
	}
}

// NewInvitationRepo constructs an initialized InvitationRepo.
func NewInvitationRepo() *InvitationRepo {
	return &InvitationRepo{digests: make(map[uuid.UUID][]byte)}
}

// NewWaitlistRepo constructs an initialized WaitlistRepo.
func NewWaitlistRepo() *WaitlistRepo {
	return &WaitlistRepo{}
}

// NewInstanceStateRepo constructs an initialized InstanceStateRepo.
func NewInstanceStateRepo() *InstanceStateRepo {
	return &InstanceStateRepo{}
}

func (r *TeamRepo) SeedTeam(team public.Team) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.teams[team.ID]; !exists {
		r.order = append(r.order, team.ID)
	}
	r.teams[team.ID] = team
}

func (r *TeamRepo) SeedMember(member public.TeamMember) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if member.UserStatus == "" {
		member.UserStatus = public.UserActive
	}
	r.members[member.TeamID] = append(r.members[member.TeamID], member)
}

func (r *TeamRepo) LastMembersFilter() ports.ListTeamMembersFilter {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastMembersFilter
}

func (r *TeamRepo) LastListByIDs() []public.TeamID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]public.TeamID(nil), r.lastListByIDs...)
}

func (r *TeamRepo) ListByIDsCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.listByIDsCalls
}

func (r *TeamRepo) InsertTeam(_ context.Context, _ db.Tx, team public.Team) (public.Team, error) {
	r.SeedTeam(team)
	return team, nil
}

func (r *TeamRepo) GetTeamByID(_ context.Context, _ db.Reader, id public.TeamID) (public.Team, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	team, ok := r.teams[id]
	if !ok {
		return public.Team{}, apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, errMsgNotFound)
	}
	return team, nil
}

func (r *TeamRepo) GetTeamByIDGlobal(ctx context.Context, _ db.GlobalReader, id public.TeamID) (public.Team, error) {
	return r.GetTeamByID(ctx, nil, id)
}

func (r *TeamRepo) ListTeamsByIDs(_ context.Context, _ db.GlobalReader, ids []public.TeamID) ([]public.Team, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.listByIDsCalls++
	r.lastListByIDs = append([]public.TeamID(nil), ids...)
	out := make([]public.Team, 0, len(ids))
	for _, id := range ids {
		if team, ok := r.teams[id]; ok {
			out = append(out, team)
		}
	}
	return out, nil
}

func (r *TeamRepo) SearchTeamsAdmin(_ context.Context, _ db.GlobalReader, filter ports.ListTeamsFilter) ([]public.Team, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []public.Team
	for _, id := range r.order {
		team := r.teams[id]
		if filter.CursorTs != nil && !team.UpdatedAt.Before(*filter.CursorTs) {
			continue
		}
		out = append(out, team)
		if filter.Limit > 0 && int32Len(len(out)) >= filter.Limit {
			break
		}
	}
	return out, nil
}

func (r *TeamRepo) GetTeamForUpdate(ctx context.Context, tx db.Tx, teamID public.TeamID) (public.Team, error) {
	return r.GetTeamByID(ctx, tx, teamID)
}

func (r *TeamRepo) UpdateTeamStatus(_ context.Context, _ db.Tx, teamID public.TeamID, status public.TeamStatus, deleteAfter *time.Time, at time.Time) (public.Team, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	team := r.teams[teamID]
	team.Status = status
	team.DeleteAfter = deleteAfter
	team.UpdatedAt = at
	r.teams[teamID] = team
	return team, nil
}

func (r *TeamRepo) UpdateTeamProfile(_ context.Context, _ db.Tx, teamID public.TeamID, displayName, slug string, at time.Time) (public.Team, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	team, ok := r.teams[teamID]
	if !ok {
		return public.Team{}, apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, errMsgNotFound)
	}
	team.DisplayName = displayName
	team.Slug = slug
	team.UpdatedAt = at
	r.teams[teamID] = team
	return team, nil
}

func (r *TeamRepo) LockTeamOwner(context.Context, db.WriteTx, public.UserID) error { return nil }
func (r *TeamRepo) LockTeamLifecycle(context.Context, db.WriteTx, public.TeamID) error {
	return nil
}

func (r *TeamRepo) InsertTeamMember(_ context.Context, _ db.Tx, member public.TeamMember) (public.TeamMember, error) {
	r.SeedMember(member)
	return member, nil
}

func (r *TeamRepo) GetTeamMember(_ context.Context, _ db.Reader, teamID public.TeamID, userID public.UserID) (public.TeamMember, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.members[teamID] {
		if m.UserID == userID {
			return m, nil
		}
	}
	return public.TeamMember{}, apperr.New(apperr.KindNotFound, public.CodeMemberNotFound, errMsgNotFound)
}

func (r *TeamRepo) ListTeamMembers(_ context.Context, _ db.Reader, teamID public.TeamID) ([]public.TeamMember, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]public.TeamMember(nil), r.members[teamID]...), nil
}

func (r *TeamRepo) ListTeamMembersPaginated(_ context.Context, _ db.Reader, filter ports.ListTeamMembersFilter) ([]public.TeamMember, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastMembersFilter = filter
	var out []public.TeamMember
	for _, m := range r.members[filter.TeamID] {
		if filter.CursorTs != nil && !m.JoinedAt.After(*filter.CursorTs) &&
			(!m.JoinedAt.Equal(*filter.CursorTs) || m.UserID.UUID().String() <= filter.CursorUserID.String()) {
			continue
		}
		out = append(out, m)
		if filter.Limit > 0 && int32Len(len(out)) >= filter.Limit {
			break
		}
	}
	return out, nil
}

func (r *TeamRepo) ListTeamMembersPaginatedGlobal(ctx context.Context, _ db.GlobalReader, filter ports.ListTeamMembersFilter) ([]public.TeamMember, error) {
	return r.ListTeamMembersPaginated(ctx, nil, filter)
}

func (r *TeamRepo) ListTeamMembersGlobal(ctx context.Context, _ db.GlobalReader, teamID public.TeamID) ([]public.TeamMember, error) {
	return r.ListTeamMembers(ctx, nil, teamID)
}

func (r *TeamRepo) CountTeamMembersByRole(_ context.Context, _ db.Reader, teamID public.TeamID, role public.Role) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var count int64
	for _, m := range r.members[teamID] {
		if m.Role == role {
			count++
		}
	}
	return count, nil
}

func (r *TeamRepo) UpdateTeamMemberRole(_ context.Context, _ db.Tx, teamID public.TeamID, userID public.UserID, role public.Role) (public.TeamMember, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, m := range r.members[teamID] {
		if m.UserID == userID {
			r.members[teamID][i].Role = role
			return r.members[teamID][i], nil
		}
	}
	return public.TeamMember{}, apperr.New(apperr.KindNotFound, public.CodeMemberNotFound, errMsgNotFound)
}

func (r *TeamRepo) DeleteTeamMember(_ context.Context, _ db.Tx, teamID public.TeamID, userID public.UserID) (public.TeamMember, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.members[teamID]
	for i, m := range list {
		if m.UserID == userID {
			r.members[teamID] = append(list[:i], list[i+1:]...)
			return m, nil
		}
	}
	return public.TeamMember{}, apperr.New(apperr.KindNotFound, public.CodeMemberNotFound, errMsgNotFound)
}

func (r *TeamRepo) ListUserMemberships(_ context.Context, _ db.GlobalReader, userID public.UserID, statuses []string) ([]public.Membership, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []public.Membership
	for _, tid := range r.order {
		team := r.teams[tid]
		if len(statuses) > 0 && !slices.Contains(statuses, string(team.Status)) {
			continue
		}
		for _, m := range r.members[tid] {
			if m.UserID == userID {
				out = append(out, public.Membership{Team: team, Member: m})
			}
		}
	}
	return out, nil
}

func (r *TeamRepo) ListUserMembershipsAdminPaginated(_ context.Context, _ db.GlobalReader, filter ports.ListUserMembershipsAdminFilter) ([]public.Membership, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []public.Membership
	for _, tid := range r.order {
		team := r.teams[tid]
		if len(filter.Statuses) > 0 && !slices.Contains(filter.Statuses, string(team.Status)) {
			continue
		}
		for _, m := range r.members[tid] {
			if m.UserID == filter.UserID {
				out = append(out, public.Membership{Team: team, Member: m})
			}
		}
	}
	sortMembershipsByJoinedAt(out)
	return sliceMembershipsAfterCursor(out, filter.CursorTs, filter.CursorTeamID, filter.Limit), nil
}

func sortMembershipsByJoinedAt(items []public.Membership) {
	slices.SortFunc(items, func(a, b public.Membership) int {
		if cmp := a.Member.JoinedAt.Compare(b.Member.JoinedAt); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Team.ID.UUID().String(), b.Team.ID.UUID().String())
	})
}

func sliceMembershipsAfterCursor(items []public.Membership, cursorTS *time.Time, cursorTeamID *uuid.UUID, limit int32) []public.Membership {
	var paged []public.Membership
	for _, item := range items {
		if cursorTS != nil && cursorTeamID != nil &&
			(item.Member.JoinedAt.Before(*cursorTS) ||
				(item.Member.JoinedAt.Equal(*cursorTS) && item.Team.ID.UUID().String() <= cursorTeamID.String())) {
			continue
		}
		paged = append(paged, item)
		if limit > 0 && int32Len(len(paged)) >= limit {
			break
		}
	}
	return paged
}

func (r *TeamRepo) ListOwnedActiveTeamIDsInTx(_ context.Context, _ db.Reader, userID public.UserID, ownerRoles []string) ([]public.TeamID, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []public.TeamID
	for _, tid := range r.order {
		team := r.teams[tid]
		if team.Status == public.TeamDeleted {
			continue
		}
		for _, m := range r.members[tid] {
			if m.UserID == userID && slices.Contains(ownerRoles, string(m.Role)) {
				out = append(out, tid)
			}
		}
	}
	return out, nil
}

func (r *TeamRepo) ListExpiredPendingDeletionTeams(_ context.Context, _ db.GlobalReader, now time.Time, _ *ports.TeamPurgeCursor, limit int32) ([]ports.ExpiredPendingDeletionTeam, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []ports.ExpiredPendingDeletionTeam
	for _, tid := range r.order {
		team := r.teams[tid]
		if team.Status == public.TeamPendingDeletion && team.DeleteAfter != nil && !team.DeleteAfter.After(now) {
			out = append(out, ports.ExpiredPendingDeletionTeam{TeamID: team.ID, DeleteAfter: *team.DeleteAfter})
			if limit > 0 && int32Len(len(out)) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (r *TeamRepo) RevokeTeamCredentialsForDeletion(context.Context, db.Tx, public.TeamID, time.Time) ([][]byte, error) {
	return nil, nil
}

func (r *InvitationRepo) Digest(id uuid.UUID) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.digests[id]...)
}

func (r *InvitationRepo) DiscoverTeamInvitationByHash(_ context.Context, _ db.GlobalTx, digest []byte) (public.TeamInvitation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, inv := range r.items {
		if bytes.Equal(r.digests[inv.ID], digest) {
			return inv, nil
		}
	}
	return public.TeamInvitation{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, errMsgNotFound)
}

func (r *InvitationRepo) HasActivePendingTeamInvitation(_ context.Context, _ db.Reader, teamID public.TeamID, normalizedEmail string, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, inv := range r.items {
		if inv.TeamID == teamID && strings.EqualFold(inv.EmailNormalized, normalizedEmail) &&
			inv.Status == public.InvitationPending && inv.ExpiresAt.After(now) {
			return true, nil
		}
	}
	return false, nil
}

func (r *InvitationRepo) InsertTeamInvitation(_ context.Context, _ db.Tx, invite public.TeamInvitation, digest []byte) (public.TeamInvitation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = append(r.items, invite)
	r.digests[invite.ID] = append([]byte(nil), digest...)
	return invite, nil
}

func (r *InvitationRepo) GetTeamInvitationForUpdate(_ context.Context, _ db.Tx, teamID public.TeamID, digest []byte) (public.TeamInvitation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, inv := range r.items {
		if inv.TeamID == teamID && bytes.Equal(r.digests[inv.ID], digest) {
			return inv, nil
		}
	}
	return public.TeamInvitation{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, errMsgNotFound)
}

func (r *InvitationRepo) GetTeamInvitationByIDForUpdate(_ context.Context, _ db.Tx, teamID public.TeamID, id uuid.UUID) (public.TeamInvitation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, inv := range r.items {
		if inv.TeamID == teamID && inv.ID == id {
			return inv, nil
		}
	}
	return public.TeamInvitation{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, errMsgNotFound)
}

func (r *InvitationRepo) RotatePendingTeamInvitation(_ context.Context, _ db.Tx, teamID public.TeamID, id uuid.UUID, newDigest []byte, newExpiresAt time.Time) (public.TeamInvitation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, inv := range r.items {
		if inv.TeamID == teamID && inv.ID == id && inv.Status == public.InvitationPending {
			inv.ExpiresAt = newExpiresAt
			r.items[i] = inv
			r.digests[id] = append([]byte(nil), newDigest...)
			return inv, nil
		}
	}
	return public.TeamInvitation{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, errMsgNotFound)
}

func (r *InvitationRepo) RespondTeamInvitation(_ context.Context, _ db.Tx, teamID public.TeamID, id uuid.UUID, userID public.UserID, at time.Time, accept bool) (public.TeamInvitation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, inv := range r.items {
		if inv.TeamID == teamID && inv.ID == id && inv.Status == public.InvitationPending {
			if accept {
				inv.Status = public.InvitationAccepted
				inv.AcceptedByUserID = &userID
				inv.AcceptedAt = &at
			} else {
				inv.Status = public.InvitationRevoked
			}
			r.items[i] = inv
			return inv, nil
		}
	}
	return public.TeamInvitation{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, errMsgNotFound)
}

func (r *InvitationRepo) RevokeTeamInvitation(_ context.Context, _ db.Tx, teamID public.TeamID, id uuid.UUID) (public.TeamInvitation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, inv := range r.items {
		if inv.TeamID == teamID && inv.ID == id && inv.Status == public.InvitationPending {
			inv.Status = public.InvitationRevoked
			r.items[i] = inv
			return inv, nil
		}
	}
	return public.TeamInvitation{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, errMsgNotFound)
}

func (r *InvitationRepo) ListTeamInvitations(_ context.Context, _ db.Reader, filter ports.ListTeamInvitationsFilter) ([]public.TeamInvitation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []public.TeamInvitation
	for _, inv := range r.items {
		if matchesInvitationFilter(inv, filter) {
			out = append(out, inv)
		}
	}
	if filter.Limit > 0 && int32Len(len(out)) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

func matchesInvitationFilter(inv public.TeamInvitation, filter ports.ListTeamInvitationsFilter) bool {
	if inv.TeamID != filter.TeamID {
		return false
	}
	effStatus := inv.Status
	if effStatus == public.InvitationPending && !filter.Now.IsZero() && !inv.ExpiresAt.After(filter.Now) {
		effStatus = public.InvitationExpired
	}
	if len(filter.Statuses) > 0 && !slices.Contains(filter.Statuses, string(effStatus)) {
		return false
	}
	if filter.QueryLike != "" && !strings.Contains(strings.ToLower(inv.EmailNormalized), strings.ToLower(filter.QueryLike)) {
		return false
	}
	if filter.CursorTs != nil && filter.CursorID != nil &&
		(inv.CreatedAt.After(*filter.CursorTs) || (inv.CreatedAt.Equal(*filter.CursorTs) && inv.ID.String() >= filter.CursorID.String())) {
		return false
	}
	return true
}

func (r *WaitlistRepo) Seed(entries ...public.WaitlistEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, entries...)
}

func (r *WaitlistRepo) DecideCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.decideCalls
}

func (r *WaitlistRepo) LockAdmissionEmail(context.Context, db.WriteTx, string) error { return nil }

func (r *WaitlistRepo) GetWaitlistEntryByID(_ context.Context, _ db.GlobalReader, id uuid.UUID) (public.WaitlistEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.entries {
		if e.ID == id {
			return e, nil
		}
	}
	return public.WaitlistEntry{}, apperr.New(apperr.KindNotFound, public.CodeWaitlistNotFound, errMsgNotFound)
}

func (r *WaitlistRepo) GetWaitlistEntryByEmail(_ context.Context, _ db.GlobalReader, normalizedEmail string) (public.WaitlistEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.entries {
		if e.EmailNormalized == normalizedEmail {
			return e, nil
		}
	}
	return public.WaitlistEntry{}, apperr.New(apperr.KindNotFound, public.CodeWaitlistNotFound, errMsgNotFound)
}

func (r *WaitlistRepo) GetWaitlistEntryByEmailForUpdate(ctx context.Context, _ db.GlobalTx, normalizedEmail string) (public.WaitlistEntry, error) {
	return r.GetWaitlistEntryByEmail(ctx, nil, normalizedEmail)
}

func (r *WaitlistRepo) GetWaitlistEntryByEmailForUpdateInTeam(ctx context.Context, _ db.Tx, normalizedEmail string) (public.WaitlistEntry, error) {
	return r.GetWaitlistEntryByEmail(ctx, nil, normalizedEmail)
}

func (r *WaitlistRepo) UpsertWaitlistEntry(_ context.Context, _ db.GlobalExec, entry public.WaitlistEntry, at time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, existing := range r.entries {
		if existing.EmailNormalized == entry.EmailNormalized {
			switch existing.Status {
			case public.WaitlistWaiting:
			case public.WaitlistRejected:
				if existing.PermanentBlock || (existing.CooldownUntil != nil && existing.CooldownUntil.After(at)) {
					return false, nil
				}
			default:
				return false, nil
			}
			existing.DisplayName = entry.DisplayName
			existing.UseCaseNote = entry.UseCaseNote
			if entry.Locale != "" {
				existing.Locale = entry.Locale
			}
			existing.Status = public.WaitlistWaiting
			existing.CooldownUntil = nil
			existing.PermanentBlock = false
			existing.DecidedByStaffID = nil
			existing.DecisionReason = ""
			existing.UpdatedAt = at
			r.entries[i] = existing
			return true, nil
		}
	}
	r.entries = append(r.entries, entry)
	return true, nil
}

func (r *WaitlistRepo) DecideWaitlistEntry(_ context.Context, _ db.GlobalTx, d ports.WaitlistDecision) (public.WaitlistEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.decideCalls++
	status, cooldown, permanent := public.WaitlistRejected, d.CooldownUntil, d.PermanentBlock
	if d.Approved {
		status, cooldown, permanent = public.WaitlistApproved, nil, false
	}
	if permanent {
		cooldown = nil
	}
	for i, e := range r.entries {
		if e.ID == d.EntryID {
			if e.Status == public.WaitlistConverted || (e.Status == status && status != public.WaitlistRejected) {
				return public.WaitlistEntry{}, apperr.New(apperr.KindPrecondition, public.CodeWaitlistNotDecidable, "waitlist entry cannot receive this decision")
			}
			e.Status = status
			e.DecisionReason = d.Reason
			e.DecidedByStaffID = &d.StaffID
			e.CooldownUntil = cooldown
			e.PermanentBlock = permanent
			e.UpdatedAt = d.At
			r.entries[i] = e
			return e, nil
		}
	}
	return public.WaitlistEntry{
		ID:               d.EntryID,
		EmailNormalized:  "applicant@example.com",
		Locale:           defaultTestLocale,
		Status:           status,
		DecidedByStaffID: &d.StaffID,
		DecisionReason:   d.Reason,
		CooldownUntil:    cooldown,
		PermanentBlock:   permanent,
		UpdatedAt:        d.At,
	}, nil
}

func (r *WaitlistRepo) ListWaitlistEntries(_ context.Context, _ db.GlobalReader, filter ports.ListWaitlistFilter) ([]public.WaitlistEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []public.WaitlistEntry
	for _, e := range r.entries {
		if filter.CursorTs != nil && !e.CreatedAt.Before(*filter.CursorTs) {
			continue
		}
		out = append(out, e)
		if filter.Limit > 0 && int32Len(len(out)) >= filter.Limit {
			break
		}
	}
	return out, nil
}

func (r *WaitlistRepo) ConvertWaitlistEntry(_ context.Context, _ db.GlobalExec, normalizedEmail string, at time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, e := range r.entries {
		if e.EmailNormalized == normalizedEmail && e.Status != public.WaitlistConverted {
			e.Status = public.WaitlistConverted
			e.CooldownUntil = nil
			e.PermanentBlock = false
			e.UpdatedAt = at
			r.entries[i] = e
			return true, nil
		}
	}
	return false, nil
}

func (r *InstanceStateRepo) Seed(state ports.InstanceState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := state
	r.state = &cp
}

func (r *InstanceStateRepo) State() (ports.InstanceState, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == nil {
		return ports.InstanceState{}, false
	}
	return *r.state, true
}

func (r *InstanceStateRepo) GetCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.getCalls
}

func (r *InstanceStateRepo) LockCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lockCalls
}

func (r *InstanceStateRepo) LockInstanceBootstrap(_ context.Context, _ db.WriteTx) error {
	r.mu.Lock()
	r.lockCalls++
	hook := r.OnLockBootstrap
	r.mu.Unlock()
	if hook != nil {
		hook()
	}
	return nil
}

func (r *InstanceStateRepo) GetInstanceState(_ context.Context, _ db.GlobalReader) (ports.InstanceState, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.getCalls++
	if r.state == nil {
		return ports.InstanceState{}, false, nil
	}
	return *r.state, true, nil
}

func (r *InstanceStateRepo) InsertInstanceState(_ context.Context, _ db.WriteTx, defaultTeamID public.TeamID, initializedAt time.Time) (ports.InstanceState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != nil {
		return ports.InstanceState{}, apperr.New(apperr.KindConflict, public.CodeInitialSetupAlreadyDone, "instance has already completed initial setup")
	}
	st := ports.InstanceState{
		DefaultTeamID: defaultTeamID,
		InitializedAt: initializedAt,
	}
	r.state = &st
	return st, nil
}
