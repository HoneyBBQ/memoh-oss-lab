package iamtest

import (
	"context"
	"sync"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
)

var _ ports.SettingsRepository = (*SettingsRepo)(nil)

// SettingsRepo is a thread-safe in-memory SettingsRepository for unit tests.
type SettingsRepo struct {
	mu       sync.RWMutex
	settings *ports.IAMSettings
	getCalls int
	GetErr   error
	SaveErr  error
}

// NewSettingsRepo constructs an initialized empty SettingsRepo.
func NewSettingsRepo() *SettingsRepo {
	return &SettingsRepo{}
}

// Seed installs a persisted IAMSettings snapshot for tests.
func (r *SettingsRepo) Seed(st ports.IAMSettings) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := cloneIAMSettings(st)
	if cp.Revision <= 0 {
		var prev int64
		if r.settings != nil {
			prev = r.settings.Revision
		}
		cp.Revision = prev + 1
	}
	r.settings = &cp
}

// State returns the current persisted IAMSettings row, if any.
func (r *SettingsRepo) State() (ports.IAMSettings, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.settings == nil {
		return ports.IAMSettings{}, false
	}
	return cloneIAMSettings(*r.settings), true
}

// GetCalls reports how many times GetIAMSettings was invoked.
func (r *SettingsRepo) GetCalls() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.getCalls
}

// GetIAMSettings returns the seeded/persisted settings row if present.
func (r *SettingsRepo) GetIAMSettings(_ context.Context, _ db.GlobalReader) (ports.IAMSettings, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.getCalls++
	if r.GetErr != nil {
		return ports.IAMSettings{}, false, r.GetErr
	}
	if r.settings == nil {
		return ports.IAMSettings{}, false, nil
	}
	return cloneIAMSettings(*r.settings), true, nil
}

// UpsertIAMSettingsAdmissionMode updates the in-memory settings singleton.
func (r *SettingsRepo) UpsertIAMSettingsAdmissionMode(
	_ context.Context,
	_ db.WriteTx,
	mode *public.AdmissionMode,
	staffID *uuid.UUID,
	updatedAt time.Time,
) (ports.IAMSettings, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.SaveErr != nil {
		return ports.IAMSettings{}, r.SaveErr
	}
	var prev int64
	if r.settings != nil {
		prev = r.settings.Revision
	}
	st := ports.IAMSettings{
		Revision:  prev + 1,
		UpdatedAt: updatedAt.UTC(),
	}
	if mode != nil {
		st.AdmissionMode = new(*mode)
	}
	if staffID != nil {
		st.UpdatedByStaffID = new(*staffID)
	}
	r.settings = &st
	return cloneIAMSettings(st), nil
}

func cloneIAMSettings(in ports.IAMSettings) ports.IAMSettings {
	cp := in
	if in.AdmissionMode != nil {
		cp.AdmissionMode = new(*in.AdmissionMode)
	}
	if in.UpdatedByStaffID != nil {
		cp.UpdatedByStaffID = new(*in.UpdatedByStaffID)
	}
	return cp
}
