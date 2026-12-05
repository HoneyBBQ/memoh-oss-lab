package iamtest

import (
	"context"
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
	_ ports.OAuthRepository = (*OAuthRepo)(nil)
	_ ports.StaffRepository = (*StaffRepo)(nil)
)

// OAuthRepo is a thread-safe in-memory OAuthRepository.
type OAuthRepo struct {
	mu           sync.Mutex
	states       map[[32]byte]ports.OAuthState
	links        []ports.OAuthIdentity
	createdCount int
}

// StaffRepo is a thread-safe in-memory StaffRepository.
type StaffRepo struct {
	mu                    sync.Mutex
	users                 map[uuid.UUID]public.StaffUser
	order                 []uuid.UUID
	oidcByKey             map[string]uuid.UUID
	sessions              map[[32]byte]ports.StaffSession
	lockedGov             int
	sessionCreateCount    int
	revokedByUser         map[uuid.UUID]int
	defaultRevokedDigests [][]byte
	lastListByIDs         []uuid.UUID
	listByIDsCalls        int
}

// NewOAuthRepo constructs an initialized OAuthRepo.
func NewOAuthRepo() *OAuthRepo {
	return &OAuthRepo{states: make(map[[32]byte]ports.OAuthState)}
}

// NewStaffRepo constructs an initialized StaffRepo.
func NewStaffRepo() *StaffRepo {
	return &StaffRepo{
		users:                 make(map[uuid.UUID]public.StaffUser),
		oidcByKey:             make(map[string]uuid.UUID),
		sessions:              make(map[[32]byte]ports.StaffSession),
		revokedByUser:         make(map[uuid.UUID]int),
		defaultRevokedDigests: [][]byte{{1}, {2}},
	}
}

func (r *OAuthRepo) Links() []ports.OAuthIdentity {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ports.OAuthIdentity(nil), r.links...)
}

func (r *OAuthRepo) CreatedCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.createdCount
}

func (r *OAuthRepo) CreateOAuthState(_ context.Context, _ db.GlobalTx, state ports.OAuthState) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states[[32]byte(state.StateSHA256)] = state
	return nil
}

func (r *OAuthRepo) LockOAuthState(_ context.Context, _ db.GlobalTx, digest []byte, plane, provider string, _ time.Time) (ports.OAuthState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.states[[32]byte(digest)]
	if !ok || s.Plane != plane || s.Provider != provider {
		return ports.OAuthState{}, apperr.New(apperr.KindNotFound, public.CodeOAuthInvalidState, "invalid state")
	}
	return s, nil
}

func (r *OAuthRepo) ConsumeOAuthState(_ context.Context, _ db.GlobalTx, id uuid.UUID, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, s := range r.states {
		if s.ID == id {
			delete(r.states, k)
		}
	}
	return nil
}

func (r *OAuthRepo) LockOAuthSubject(context.Context, db.WriteTx, string, string) error { return nil }

func (r *OAuthRepo) FindOAuthIdentity(_ context.Context, _ db.GlobalReader, provider, subject string) (ports.OAuthIdentity, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.links {
		if l.Provider == provider && l.Subject == subject {
			return l, nil
		}
	}
	return ports.OAuthIdentity{}, apperr.New(apperr.KindNotFound, public.CodeOAuthIdentityNotFound, errMsgNotFound)
}

func (r *OAuthRepo) CreateOAuthIdentity(_ context.Context, _ db.GlobalExec, identity ports.OAuthIdentity) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.links = append(r.links, identity)
	r.createdCount++
	return nil
}

func (r *OAuthRepo) ListOAuthIdentities(_ context.Context, _ db.GlobalTx, userID public.UserID) ([]public.OAuthIdentity, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []public.OAuthIdentity
	for _, l := range r.links {
		if l.UserID == userID {
			out = append(out, l.OAuthIdentity)
		}
	}
	return out, nil
}

func (r *OAuthRepo) HasOAuthIdentity(_ context.Context, _ db.GlobalTx, userID public.UserID) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.links {
		if l.UserID == userID {
			return true, nil
		}
	}
	return false, nil
}

func (r *OAuthRepo) RecordOAuthUse(_ context.Context, _ db.GlobalExec, id uuid.UUID, userID public.UserID, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.links {
		if r.links[i].ID == id && r.links[i].UserID == userID {
			r.links[i].LastUsedAt = &now
		}
	}
	return nil
}

func (r *OAuthRepo) DeleteOAuthIdentities(_ context.Context, _ db.GlobalTx, userID public.UserID, provider string) ([]uuid.UUID, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var kept []ports.OAuthIdentity
	var deleted []uuid.UUID
	for _, l := range r.links {
		if l.UserID == userID && l.Provider == provider {
			deleted = append(deleted, l.ID)
		} else {
			kept = append(kept, l)
		}
	}
	r.links = kept
	return deleted, nil
}

func (r *StaffRepo) Seed(users ...public.StaffUser) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range users {
		if _, exists := r.users[u.ID]; !exists {
			r.order = append(r.order, u.ID)
		}
		r.users[u.ID] = u
	}
}

func (r *StaffRepo) LockedGovCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lockedGov
}

func (r *StaffRepo) SessionCreateCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessionCreateCount
}

func (r *StaffRepo) RevokedCalls(staffID uuid.UUID) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revokedByUser[staffID]
}

func (r *StaffRepo) LastListByIDs() []uuid.UUID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]uuid.UUID(nil), r.lastListByIDs...)
}

func (r *StaffRepo) ListByIDsCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.listByIDsCalls
}

func (r *StaffRepo) UpsertStaffUser(_ context.Context, _ db.GlobalTx, user public.StaffUser, issuer, subject string, _ time.Time) (public.StaffUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.users[user.ID]; !exists {
		r.order = append(r.order, user.ID)
	}
	r.users[user.ID] = user
	if issuer != "" || subject != "" {
		r.oidcByKey[issuer+"\x00"+subject] = user.ID
	}
	return user, nil
}

func (r *StaffRepo) InsertStaffUser(_ context.Context, _ db.GlobalTx, user public.StaffUser, issuer, subject string) (public.StaffUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.users {
		if strings.EqualFold(existing.Email, user.Email) {
			return public.StaffUser{}, apperr.New(apperr.KindConflict, public.CodeStaffIdentityConflict, "staff email is already in use")
		}
	}
	key := issuer + "\x00" + subject
	if _, dup := r.oidcByKey[key]; dup {
		return public.StaffUser{}, apperr.New(apperr.KindConflict, public.CodeStaffIdentityConflict, "staff OIDC identity is already in use")
	}
	r.order = append(r.order, user.ID)
	r.users[user.ID] = user
	r.oidcByKey[key] = user.ID
	return user, nil
}

func (r *StaffRepo) LockStaffGovernance(context.Context, db.GlobalTx) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lockedGov++
	return nil
}

func (r *StaffRepo) LockStaffUserByID(_ context.Context, _ db.GlobalTx, staffID uuid.UUID) (public.StaffUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[staffID]
	if !ok {
		return public.StaffUser{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "staff user not found")
	}
	return u, nil
}

func (r *StaffRepo) CountActiveStaffByRole(_ context.Context, _ db.GlobalTx, role string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var n int64
	for _, u := range r.users {
		if u.Role == role && u.Status == public.StaffStatusActive {
			n++
		}
	}
	return n, nil
}

func (r *StaffRepo) CreateStaffSession(_ context.Context, _ db.GlobalTx, session ports.StaffSession, digest []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessionCreateCount++
	r.sessions[[32]byte(digest)] = session
	return nil
}

func (r *StaffRepo) ResolveStaffSession(_ context.Context, _ db.GlobalReader, digest []byte, now time.Time) (uuid.UUID, uuid.UUID, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess, ok := r.sessions[[32]byte(digest)]
	if !ok || !sess.ExpiresAt.After(now) {
		return uuid.Nil(), uuid.Nil(), "", apperr.New(apperr.KindNotFound, public.CodeSessionNotFound, errMsgNotFound)
	}
	u, ok := r.users[sess.StaffID]
	if !ok || u.Status != public.StaffStatusActive {
		return uuid.Nil(), uuid.Nil(), "", apperr.New(apperr.KindNotFound, public.CodeSessionNotFound, errMsgNotFound)
	}
	return sess.ID, sess.StaffID, u.Role, nil
}

func (r *StaffRepo) GetLiveStaffUser(_ context.Context, _ db.GlobalReader, staffID, _ uuid.UUID, _ time.Time) (public.StaffUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[staffID]
	if !ok || u.Status != public.StaffStatusActive {
		return public.StaffUser{}, apperr.New(apperr.KindNotFound, public.CodeSessionNotFound, errMsgNotFound)
	}
	return u, nil
}

func (r *StaffRepo) GetStaffUserByID(_ context.Context, _ db.GlobalReader, staffID uuid.UUID) (public.StaffUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[staffID]
	if !ok {
		return public.StaffUser{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "staff user not found")
	}
	return u, nil
}

func (r *StaffRepo) ListStaffUsersByIDs(_ context.Context, _ db.GlobalReader, staffIDs []uuid.UUID) ([]public.StaffUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.listByIDsCalls++
	r.lastListByIDs = append([]uuid.UUID(nil), staffIDs...)
	out := make([]public.StaffUser, 0, len(staffIDs))
	for _, id := range staffIDs {
		if u, ok := r.users[id]; ok {
			out = append(out, u)
		}
	}
	return out, nil
}

func (r *StaffRepo) ListStaffUsers(_ context.Context, _ db.GlobalReader, filter ports.ListStaffUsersFilter) ([]public.StaffUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []public.StaffUser
	for _, id := range r.order {
		u := r.users[id]
		if filter.CursorTs != nil && !u.CreatedAt.Before(*filter.CursorTs) {
			continue
		}
		out = append(out, u)
		if filter.Limit > 0 && int32Len(len(out)) >= filter.Limit {
			break
		}
	}
	return out, nil
}

func (r *StaffRepo) UpdateStaffUserStatus(_ context.Context, _ db.GlobalTx, staffID uuid.UUID, status string, at time.Time) (public.StaffUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[staffID]
	if !ok {
		return public.StaffUser{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "staff user not found")
	}
	u.Status = status
	u.UpdatedAt = at
	r.users[staffID] = u
	return u, nil
}

func (r *StaffRepo) UpdateStaffUserRole(_ context.Context, _ db.GlobalTx, staffID uuid.UUID, role string, at time.Time) (public.StaffUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[staffID]
	if !ok {
		return public.StaffUser{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "staff user not found")
	}
	u.Role = role
	u.UpdatedAt = at
	r.users[staffID] = u
	return u, nil
}

func (r *StaffRepo) RevokeAllStaffSessions(_ context.Context, _ db.GlobalTx, staffID uuid.UUID, _ time.Time) ([][]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revokedByUser[staffID]++
	var revoked [][]byte
	for digest, sess := range r.sessions {
		if sess.StaffID == staffID {
			delete(r.sessions, digest)
			revoked = append(revoked, append([]byte(nil), digest[:]...))
		}
	}
	if len(revoked) == 0 {
		return r.defaultRevokedDigests, nil
	}
	return revoked, nil
}

func (r *StaffRepo) RevokeStaffSession(_ context.Context, _ db.GlobalTx, staffID, sessionID uuid.UUID, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for digest, sess := range r.sessions {
		if sess.StaffID == staffID && sess.ID == sessionID {
			delete(r.sessions, digest)
		}
	}
	return nil
}
