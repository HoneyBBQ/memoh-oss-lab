package iamtest

import (
	"bytes"
	"context"
	"sync"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
)

var (
	_ ports.OTPRepository               = (*OTPRepo)(nil)
	_ ports.WebAuthnChallengeRepository = (*WebAuthnChallengeRepo)(nil)
	_ ports.MFAChallengeRepository      = (*MFAChallengeRepo)(nil)
	_ ports.EmailChangeRepository       = (*EmailChangeRepo)(nil)
	_ ports.DeviceAuthRepository        = (*DeviceAuthRepo)(nil)
	_ ports.MaintenanceRepository       = (*MaintenanceRepo)(nil)
)

// OTPRepo is a thread-safe in-memory OTPRepository.
type OTPRepo struct {
	mu    sync.Mutex
	items map[uuid.UUID]domain.OTPChallengeRecord
}

// WebAuthnChallengeRepo is a thread-safe in-memory WebAuthnChallengeRepository.
type WebAuthnChallengeRepo struct {
	mu       sync.Mutex
	items    map[uuid.UUID]ports.WebAuthnChallenge
	fallback *ports.WebAuthnChallenge
}

// MFAChallengeRepo is a thread-safe in-memory MFAChallengeRepository.
type MFAChallengeRepo struct {
	mu          sync.Mutex
	byDigest    map[[32]byte]domain.MFAChallengeRecord
	createCount int
}

// EmailChangeRepo is a thread-safe in-memory EmailChangeRepository.
type EmailChangeRepo struct {
	mu         sync.Mutex
	changes    map[uuid.UUID]domain.EmailChangeRecord
	abortedIDs []uuid.UUID
	abortCalls int
}

// DeviceAuthRepo is a thread-safe in-memory DeviceAuthRepository.
type DeviceAuthRepo struct {
	mu    sync.Mutex
	items map[uuid.UUID]domain.DeviceAuthorizationRecord
}

// MaintenanceRepo is a thread-safe in-memory MaintenanceRepository.
type MaintenanceRepo struct {
	mu          sync.Mutex
	returnCount int64
	lastLimit   int32
}

// NewOTPRepo constructs an initialized OTPRepo.
func NewOTPRepo() *OTPRepo {
	return &OTPRepo{items: make(map[uuid.UUID]domain.OTPChallengeRecord)}
}

// NewWebAuthnChallengeRepo constructs an initialized WebAuthnChallengeRepo.
func NewWebAuthnChallengeRepo() *WebAuthnChallengeRepo {
	return &WebAuthnChallengeRepo{items: make(map[uuid.UUID]ports.WebAuthnChallenge)}
}

// NewMFAChallengeRepo constructs an initialized MFAChallengeRepo.
func NewMFAChallengeRepo() *MFAChallengeRepo {
	return &MFAChallengeRepo{byDigest: make(map[[32]byte]domain.MFAChallengeRecord)}
}

// NewEmailChangeRepo constructs an initialized EmailChangeRepo.
func NewEmailChangeRepo() *EmailChangeRepo {
	return &EmailChangeRepo{changes: make(map[uuid.UUID]domain.EmailChangeRecord)}
}

// NewDeviceAuthRepo constructs an initialized DeviceAuthRepo.
func NewDeviceAuthRepo() *DeviceAuthRepo {
	return &DeviceAuthRepo{items: make(map[uuid.UUID]domain.DeviceAuthorizationRecord)}
}

// NewMaintenanceRepo constructs an initialized MaintenanceRepo.
func NewMaintenanceRepo() *MaintenanceRepo {
	return &MaintenanceRepo{}
}

func (r *OTPRepo) CreateOTPChallenge(_ context.Context, _ db.GlobalExec, challenge domain.OTPChallengeRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items[challenge.ID] = challenge
	return nil
}

func (r *OTPRepo) GetOTPChallengeForUpdate(_ context.Context, _ db.WriteTx, id uuid.UUID) (domain.OTPChallengeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.items[id]
	if !ok {
		return domain.OTPChallengeRecord{}, apperr.New(apperr.KindNotFound, public.CodeOTPInvalid, errMsgNotFound)
	}
	return c, nil
}

func (r *OTPRepo) AttemptOrConsumeOTPChallenge(_ context.Context, _ db.WriteTx, id uuid.UUID, at time.Time, consume bool) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.items[id]
	if !ok {
		return false, nil
	}
	if consume {
		c.ConsumedAt = &at
	} else {
		c.Attempts++
	}
	r.items[id] = c
	return true, nil
}

func (r *OTPRepo) LockStepUpOTP(ctx context.Context, tx db.GlobalTx, id uuid.UUID) (domain.OTPChallengeRecord, error) {
	return r.GetOTPChallengeForUpdate(ctx, tx, id)
}

func (r *WebAuthnChallengeRepo) Seed(challenge ports.WebAuthnChallenge) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items[challenge.ID] = challenge
}

func (r *WebAuthnChallengeRepo) SetFallback(challenge ports.WebAuthnChallenge) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fallback = &challenge
}

func (r *WebAuthnChallengeRepo) CreateWebAuthnChallenge(_ context.Context, _ db.GlobalTx, challenge ports.WebAuthnChallenge) error {
	r.Seed(challenge)
	return nil
}

func (r *WebAuthnChallengeRepo) LockWebAuthnChallenge(_ context.Context, _ db.GlobalTx, id uuid.UUID, purpose string) (ports.WebAuthnChallenge, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.items[id]; ok {
		return c, nil
	}
	if r.fallback != nil {
		c := *r.fallback
		c.ID = id
		if c.Purpose == "" {
			c.Purpose = purpose
		}
		if len(c.SessionJSON) == 0 {
			c.SessionJSON = []byte("{}")
		}
		return c, nil
	}
	return ports.WebAuthnChallenge{}, apperr.New(apperr.KindNotFound, public.CodePasskeyInvalid, errMsgNotFound)
}

func (r *WebAuthnChallengeRepo) ConsumeWebAuthnChallenge(_ context.Context, _ db.GlobalTx, id uuid.UUID, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.items[id]; ok {
		c.ConsumedAt = &at
		r.items[id] = c
	}
	return nil
}

func (r *MFAChallengeRepo) CreateCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.createCount
}

func (r *MFAChallengeRepo) CreateMFAChallenge(_ context.Context, _ db.GlobalTx, challenge domain.MFAChallengeRecord, digest []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.createCount++
	r.byDigest[[32]byte(digest)] = challenge
	return nil
}

func (r *MFAChallengeRepo) LockMFAChallenge(_ context.Context, _ db.GlobalTx, digest []byte) (domain.MFAChallengeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.byDigest[[32]byte(digest)]
	if !ok {
		return domain.MFAChallengeRecord{}, apperr.New(apperr.KindUnauthenticated, public.CodeMFAInvalid, "invalid")
	}
	return c, nil
}

func (r *MFAChallengeRepo) AttemptOrConsumeMFAChallenge(_ context.Context, _ db.GlobalTx, id uuid.UUID, at time.Time, consume bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, c := range r.byDigest {
		if c.ID == id {
			if consume {
				c.ConsumedAt = &at
			} else {
				c.Attempts++
			}
			r.byDigest[k] = c
		}
	}
	return nil
}

func (r *EmailChangeRepo) SetAbortedIDs(ids ...uuid.UUID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.abortedIDs = append([]uuid.UUID(nil), ids...)
}

func (r *EmailChangeRepo) AbortCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.abortCalls
}

func (r *EmailChangeRepo) InsertEmailChange(_ context.Context, _ db.GlobalTx, change domain.EmailChangeRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.changes[change.RequestID] = change
	return nil
}

func (r *EmailChangeRepo) GetPendingEmailChangeByUser(_ context.Context, _ db.GlobalReader, userID public.UserID, now time.Time) (public.PendingEmailChange, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.changes {
		if c.UserID == userID && c.Status == domain.EmailChangeStatusPending && c.ExpiresAt.After(now) {
			return public.PendingEmailChange{
				RequestID:               c.RequestID,
				NewEmail:                c.NewEmail,
				RequiresOldEmailConfirm: c.RequiresOldEmailConfirmation,
				ExpiresAt:               c.ExpiresAt,
				CreatedAt:               c.CreatedAt,
			}, true, nil
		}
	}
	return public.PendingEmailChange{}, false, nil
}

func (r *EmailChangeRepo) LockEmailChange(_ context.Context, _ db.GlobalTx, userID public.UserID, id uuid.UUID) (domain.EmailChangeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.changes[id]
	if !ok || c.UserID != userID {
		return domain.EmailChangeRecord{}, apperr.New(apperr.KindNotFound, public.CodeEmailChangeInvalid, errMsgNotFound)
	}
	return c, nil
}

func (r *EmailChangeRepo) FindEmailChangeByCancelDigest(_ context.Context, _ db.GlobalTx, digest []byte) (uuid.UUID, public.UserID, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.changes {
		if bytes.Equal(c.CancelDigest, digest) {
			return c.RequestID, c.UserID, nil
		}
	}
	return uuid.Nil(), public.UserID{}, apperr.New(apperr.KindNotFound, public.CodeEmailChangeInvalid, errMsgNotFound)
}

func (r *EmailChangeRepo) IncrementEmailChangeAttempts(_ context.Context, _ db.GlobalTx, id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.changes[id]; ok {
		c.Attempts++
		r.changes[id] = c
	}
	return nil
}

func (r *EmailChangeRepo) CompleteEmailChange(_ context.Context, _ db.GlobalTx, change domain.EmailChangeRecord, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	change.Status = domain.EmailChangeStatusCompleted
	r.changes[change.RequestID] = change
	return nil
}

func (r *EmailChangeRepo) CancelEmailChange(_ context.Context, _ db.GlobalTx, change domain.EmailChangeRecord, _ time.Time) ([][]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change.Status = domain.EmailChangeStatusCanceled
	r.changes[change.RequestID] = change
	return nil, nil
}

func (r *EmailChangeRepo) AbortPendingEmailChanges(_ context.Context, _ db.GlobalTx, userID public.UserID) ([]uuid.UUID, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.abortCalls++
	if len(r.abortedIDs) > 0 {
		return append([]uuid.UUID(nil), r.abortedIDs...), nil
	}
	var aborted []uuid.UUID
	for id, c := range r.changes {
		if c.UserID == userID && c.Status == domain.EmailChangeStatusPending {
			delete(r.changes, id)
			aborted = append(aborted, id)
		}
	}
	return aborted, nil
}

func (r *DeviceAuthRepo) CreateDeviceAuthorization(_ context.Context, _ db.GlobalTx, dev domain.DeviceAuthorizationRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items[dev.ID] = dev
	return nil
}

func (r *DeviceAuthRepo) GetPendingDeviceAuthorization(_ context.Context, _ db.GlobalTx, userCode string, _ bool, now time.Time) (domain.DeviceAuthorizationRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, dev := range r.items {
		if dev.UserCode == userCode && dev.Status == domain.DeviceStatusPending && dev.ExpiresAt.After(now) {
			return dev, nil
		}
	}
	return domain.DeviceAuthorizationRecord{}, apperr.New(apperr.KindNotFound, public.CodeDeviceExpiredToken, errMsgNotFound)
}

func (r *DeviceAuthRepo) LockDeviceAuthorization(_ context.Context, _ db.GlobalTx, digest []byte) (domain.DeviceAuthorizationRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, dev := range r.items {
		if bytes.Equal(dev.DeviceCodeSHA256, digest) {
			return dev, nil
		}
	}
	return domain.DeviceAuthorizationRecord{}, apperr.New(apperr.KindNotFound, public.CodeDeviceExpiredToken, errMsgNotFound)
}

func (r *DeviceAuthRepo) ApproveDeviceAuthorization(_ context.Context, _ db.GlobalTx, id uuid.UUID, userID public.UserID, teamID *public.TeamID, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if dev, ok := r.items[id]; ok {
		dev.Status = domain.DeviceStatusApproved
		dev.ApprovedBy = new(userID.UUID())
		dev.ScopedTeamID = teamID
		r.items[id] = dev
	}
	return nil
}

func (r *DeviceAuthRepo) DenyDeviceAuthorization(_ context.Context, _ db.GlobalTx, id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if dev, ok := r.items[id]; ok {
		dev.Status = domain.DeviceStatusDenied
		r.items[id] = dev
	}
	return nil
}

func (r *DeviceAuthRepo) RecordDevicePoll(_ context.Context, _ db.GlobalTx, id uuid.UUID, at time.Time, intervalDelta int32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if dev, ok := r.items[id]; ok {
		dev.LastPolledAt = &at
		dev.Interval += intervalDelta
		r.items[id] = dev
	}
	return nil
}

func (r *DeviceAuthRepo) ConsumeDeviceAuthorization(_ context.Context, _ db.GlobalTx, id uuid.UUID, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if dev, ok := r.items[id]; ok {
		dev.Status = domain.DeviceStatusConsumed
		r.items[id] = dev
	}
	return nil
}

func (r *MaintenanceRepo) SetReturnCount(n int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.returnCount = n
}

func (r *MaintenanceRepo) LastLimit() int32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastLimit
}

func (r *MaintenanceRepo) PurgeExpiredOperationalStateBatch(_ context.Context, _ db.GlobalExec, _ time.Time, batchLimit int32) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastLimit = batchLimit
	return r.returnCount, nil
}
