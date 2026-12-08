package admin

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

// GetAdmissionSettings reads the authoritative persisted runtime admission settings row on AdminReader
// and merges it with the startup configured default.
func (s *Service) GetAdmissionSettings(ctx context.Context) (public.AdmissionSettings, error) {
	if _, err := authctx.RequireStaff(ctx); err != nil {
		return public.AdmissionSettings{}, err
	}
	if err := s.requireAdminRead(); err != nil {
		return public.AdmissionSettings{}, err
	}
	if s.settingsRepo == nil {
		return public.AdmissionSettings{}, shared.NotConfigured("settings repository")
	}
	telemetry.RecordAdminReadTarget(ctx, shared.AuditTargetUpperIAMSettings, shared.AuditTargetIDAdmission, "")
	row, found, err := s.settingsRepo.GetIAMSettings(ctx, s.adminReader)
	if err != nil {
		return public.AdmissionSettings{}, err
	}
	return s.resolveAdmissionSettings(row, found), nil
}

// UpdateAdmissionSettings atomically persists or clears the runtime customer admission mode override
// inside an audited role_admin_rw global transaction, updates the local cache with the committed revision,
// and broadcasts invalidation to peer replicas.
func (s *Service) UpdateAdmissionSettings(ctx context.Context, in public.UpdateAdmissionSettingsInput) (public.AdmissionSettings, error) {
	ac, err := authctx.RequireStaff(ctx)
	if err != nil {
		return public.AdmissionSettings{}, err
	}
	if s.settingsRepo == nil {
		return public.AdmissionSettings{}, shared.NotConfigured("settings repository")
	}
	staffID, reason, override, err := parseAdmissionUpdateInput(ac.ActorID, in)
	if err != nil {
		return public.AdmissionSettings{}, err
	}
	auditMeta := buildAdmissionAuditMeta(s.configuredAdmissionMode(), override, in.ClearOverride)

	var (
		savedRow ports.IAMSettings
		resolved public.AdmissionSettings
	)
	err = s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffAdmissionSettingsUpdate,
		TargetType: shared.AuditTargetUpperIAMSettings,
		TargetID:   shared.AuditTargetIDAdmission,
		Reason:     reason,
		Metadata:   auditMeta,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		saved, upsertErr := s.settingsRepo.UpsertIAMSettingsAdmissionMode(txCtx, tx, override, &staffID, now)
		if upsertErr != nil {
			return upsertErr
		}
		savedRow = saved
		resolved = s.resolveAdmissionSettings(saved, true)
		rawMeta, _ := json.Marshal(auditMeta)
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID:         uuid.NewV7(),
			OccurredAt: now,
			ActorType:  shared.SecurityActorStaff,
			ActorID:    new(staffID),
			Action:     shared.AuditStaffAdmissionSettingsUpdate,
			TargetType: shared.AuditTargetUpperIAMSettings,
			TargetID:   shared.AuditTargetIDAdmission,
			Outcome:    shared.SecurityOutcomeSuccess,
			Reason:     reason,
			Metadata:   jsontext.Value(rawMeta),
		})
	})
	if err != nil {
		return public.AdmissionSettings{}, err
	}

	if s.admission != nil {
		s.admission.ApplyCommitted(savedRow.AdmissionMode, savedRow.Revision)
		s.admission.PublishInvalidate(ctx)
	}
	return resolved, nil
}

func parseAdmissionUpdateInput(actorStaffID uuid.UUID, in public.UpdateAdmissionSettingsInput) (uuid.UUID, string, *public.AdmissionMode, error) {
	staffID := actorStaffID
	if in.StaffID != uuid.Nil() && in.StaffID != actorStaffID {
		return uuid.Nil(), "", nil, domain.FieldError("staff_id", apperr.ViolationNotAllowed, "staff_id must match authenticated staff actor")
	}
	if staffID == uuid.Nil() {
		return uuid.Nil(), "", nil, domain.FieldError("staff_id", apperr.ViolationRequired, "staff_id is required")
	}
	reason, err := authctx.RequireAuditReason(in.Reason)
	if err != nil {
		return uuid.Nil(), "", nil, err
	}
	if in.ClearOverride && in.AdmissionMode != "" {
		return uuid.Nil(), "", nil, domain.FieldError("admission_mode", apperr.ViolationConflict, "admission_mode must be unspecified when clear_override is true")
	}
	if !in.ClearOverride && !in.AdmissionMode.Valid() {
		return uuid.Nil(), "", nil, domain.FieldError("admission_mode", apperr.ViolationInvalidEnum, "admission_mode must be OPEN, INVITE_ONLY, or WAITLIST")
	}
	if in.ClearOverride {
		return staffID, reason, nil, nil
	}
	m := in.AdmissionMode
	return staffID, reason, &m, nil
}

func buildAdmissionAuditMeta(configured public.AdmissionMode, override *public.AdmissionMode, clearOverride bool) map[string]any {
	effective := configured
	if override != nil {
		effective = *override
	}
	meta := map[string]any{
		"configured_mode": string(configured),
		"effective_mode":  string(effective),
		"overridden":      override != nil,
		"clear_override":  clearOverride,
	}
	if override != nil {
		meta["override_mode"] = string(*override)
	}
	return meta
}

func (s *Service) configuredAdmissionMode() public.AdmissionMode {
	if s.admission != nil {
		return s.admission.ConfiguredMode()
	}
	if s.settings.AdmissionMode.Valid() {
		return s.settings.AdmissionMode
	}
	return public.AdmissionOpen
}

func (s *Service) resolveAdmissionSettings(row ports.IAMSettings, found bool) public.AdmissionSettings {
	if s.admission != nil {
		return s.admission.ResolveSettings(row, found)
	}
	configured := s.configuredAdmissionMode()
	out := public.AdmissionSettings{
		EffectiveMode:  configured,
		ConfiguredMode: configured,
	}
	if !found {
		return out
	}
	if row.AdmissionMode != nil && row.AdmissionMode.Valid() {
		m := *row.AdmissionMode
		out.EffectiveMode = m
		out.OverrideMode = &m
		out.Overridden = true
	}
	if row.UpdatedByStaffID != nil {
		out.UpdatedByStaffID = new(*row.UpdatedByStaffID)
	}
	out.UpdatedAt = row.UpdatedAt.UTC()
	return out
}
