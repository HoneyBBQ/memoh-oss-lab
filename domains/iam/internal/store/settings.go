package store

import (
	"context"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

// GetIAMSettings reads the runtime IAM settings singleton row, returning (zero, false, nil) when unpersisted.
func (s *Store) GetIAMSettings(ctx context.Context, r db.GlobalReader) (ports.IAMSettings, bool, error) {
	row, err := s.q.GetIAMSettings(ctx, raw.UnwrapGlobalReader(r))
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.IAMSettings{}, false, nil
	}
	if err != nil {
		return ports.IAMSettings{}, false, storeError(err, "failed to query iam settings")
	}
	return toDomainIAMSettings(row), true, nil
}

// UpsertIAMSettingsAdmissionMode inserts or updates the persisted admission_mode override (or NULL to revert to config).
func (s *Store) UpsertIAMSettingsAdmissionMode(
	ctx context.Context,
	tx db.WriteTx,
	mode *public.AdmissionMode,
	staffID *uuid.UUID,
	updatedAt time.Time,
) (ports.IAMSettings, error) {
	var rawMode *string
	if mode != nil {
		rawMode = new(string(*mode))
	}
	row, err := s.q.UpsertIAMSettingsAdmissionMode(ctx, raw.UnwrapWriteTx(tx), sqlcgen.UpsertIAMSettingsAdmissionModeParams{
		AdmissionMode:    rawMode,
		UpdatedByStaffID: staffID,
		UpdatedAt:        updatedAt.UTC(),
	})
	if err != nil {
		return ports.IAMSettings{}, storeError(err, "failed to persist iam admission settings")
	}
	return toDomainIAMSettings(row), nil
}

func toDomainIAMSettings(row sqlcgen.IamSetting) ports.IAMSettings {
	var mode *public.AdmissionMode
	if row.AdmissionMode != nil {
		m := public.AdmissionMode(*row.AdmissionMode)
		mode = &m
	}
	var staffID *uuid.UUID
	if row.UpdatedByStaffID != nil {
		staffID = new(*row.UpdatedByStaffID)
	}
	return ports.IAMSettings{
		AdmissionMode:    mode,
		Revision:         row.Revision,
		UpdatedByStaffID: staffID,
		UpdatedAt:        row.UpdatedAt.UTC(),
	}
}
