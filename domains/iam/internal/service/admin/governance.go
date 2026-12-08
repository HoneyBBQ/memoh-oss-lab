package admin

import (
	"context"
	"strings"
	"time"
	"unicode"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

const (
	manualStaffOIDCIssuer = "manual"
	maxStaffDisplayName   = 255
)

type validatedStaffCreate struct {
	user        public.StaffUser
	oidcIssuer  string
	oidcSubject string
}

// ListStaffUsers returns a filtered, keyset-paginated page of workforce staff accounts.
func (s *Service) ListStaffUsers(ctx context.Context, in ports.AdminListStaffUsersInput) (ports.AdminListStaffUsersResult, error) {
	if err := s.requireAdminRead(); err != nil {
		return ports.AdminListStaffUsersResult{}, err
	}
	if s.staff == nil {
		return ports.AdminListStaffUsersResult{}, shared.NotConfigured("staff repository")
	}
	items, next, err := runAdminTimeUUIDList(ctx, s, adminTimeUUIDListSpec[public.StaffUser, ports.ListStaffUsersFilter]{
		limit:      in.Limit,
		cursor:     in.Cursor,
		targetType: shared.AuditTargetUpperStaffUser,
		buildFilter: func(page adminPageParams) (ports.ListStaffUsersFilter, error) {
			statuses, err := normalizeStaffStatuses(in.Statuses)
			if err != nil {
				return ports.ListStaffUsersFilter{}, err
			}
			roles, err := s.normalizeStaffRoles(in.Roles)
			if err != nil {
				return ports.ListStaffUsersFilter{}, err
			}
			trimmed := strings.TrimSpace(in.Query)
			return ports.ListStaffUsersFilter{
				Statuses:  statuses,
				Roles:     roles,
				QueryLike: pagination.EscapeLike(trimmed),
				QueryID:   parseOptionalUUID(trimmed, public.ParseStaffUUID),
				CursorTs:  page.cursorTs,
				CursorID:  page.cursorID,
				Limit:     page.limit,
			}, nil
		},
		fetch: func(readCtx context.Context, filter ports.ListStaffUsersFilter) ([]public.StaffUser, error) {
			return s.staff.ListStaffUsers(readCtx, s.adminReader, filter)
		},
		cursorOf: staffCreatedCursor,
	})
	return ports.AdminListStaffUsersResult{StaffUsers: items, NextCursor: next}, err
}

// CreateStaffUser provisions a workforce staff account under staff:governance:write with role-dominance checks.
func (s *Service) CreateStaffUser(ctx context.Context, in ports.AdminCreateStaffUserInput) (public.StaffUser, error) {
	ac, callerRank, err := s.requireStaffGovernance(ctx)
	if err != nil {
		return public.StaffUser{}, err
	}
	spec, err := s.validateCreateStaffInput(in, callerRank)
	if err != nil {
		return public.StaffUser{}, err
	}
	var created public.StaffUser
	err = s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserCreate,
		TargetType: shared.AuditTargetUpperStaffUser,
		TargetID:   public.FormatStaffID(spec.user.ID),
		Reason:     in.Reason,
		Metadata:   map[string]any{shared.AuditMetaRole: spec.user.Role},
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		if lockErr := s.staff.LockStaffGovernance(txCtx, tx); lockErr != nil {
			return lockErr
		}
		now := s.clock.Now()
		spec.user.CreatedAt = now
		spec.user.UpdatedAt = now
		var insErr error
		created, insErr = s.staff.InsertStaffUser(txCtx, tx, spec.user, spec.oidcIssuer, spec.oidcSubject)
		if insErr != nil {
			return insErr
		}
		return s.recordStaffGovernanceEvent(txCtx, tx, ac.ActorID, shared.AuditStaffUserCreate, created.ID, in.Reason, now)
	})
	return created, err
}

// UpdateStaffUserStatus activates or disables a workforce staff account under staff:governance:write,
// enforcing role dominance, self-disable protection, and last-active-SUPERADMIN conservation.
func (s *Service) UpdateStaffUserStatus(ctx context.Context, staffID uuid.UUID, rawStatus, reason string) (public.StaffUser, error) {
	ac, callerRank, err := s.requireStaffGovernance(ctx)
	if err != nil {
		return public.StaffUser{}, err
	}
	if staffID == uuid.Nil() {
		return public.StaffUser{}, domain.FieldError("staff_user_id", apperr.ViolationRequired, "staff_user_id is required")
	}
	status := strings.ToUpper(strings.TrimSpace(rawStatus))
	if status != public.StaffStatusActive && status != public.StaffStatusDisabled {
		return public.StaffUser{}, domain.FieldError("status", apperr.ViolationInvalidEnum, "status must be ACTIVE or DISABLED")
	}
	if status == public.StaffStatusDisabled && ac.ActorID == staffID {
		return public.StaffUser{}, apperr.New(apperr.KindPrecondition, public.CodeStaffSelfMutationForbidden, "cannot disable your own staff account")
	}
	var updated public.StaffUser
	err = s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserUpdateStatus,
		TargetType: shared.AuditTargetUpperStaffUser,
		TargetID:   public.FormatStaffID(staffID),
		Reason:     reason,
		Metadata:   map[string]any{shared.AuditMetaStatus: status},
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		var txErr error
		updated, txErr = s.updateStaffStatusTx(txCtx, tx, ac, callerRank, staffID, status, reason)
		return txErr
	})
	return updated, err
}

// UpdateStaffUserRole updates a workforce staff account's role under staff:governance:write,
// enforcing role dominance, self-demotion protection, and last-active-SUPERADMIN conservation.
func (s *Service) UpdateStaffUserRole(ctx context.Context, staffID uuid.UUID, rawRole, reason string) (public.StaffUser, error) {
	ac, callerRank, err := s.requireStaffGovernance(ctx)
	if err != nil {
		return public.StaffUser{}, err
	}
	if staffID == uuid.Nil() {
		return public.StaffUser{}, domain.FieldError("staff_user_id", apperr.ViolationRequired, "staff_user_id is required")
	}
	role, newRank, err := s.validateAssignableStaffRole(rawRole, callerRank)
	if err != nil {
		return public.StaffUser{}, err
	}
	var updated public.StaffUser
	err = s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserUpdateRole,
		TargetType: shared.AuditTargetUpperStaffUser,
		TargetID:   public.FormatStaffID(staffID),
		Reason:     reason,
		Metadata:   map[string]any{shared.AuditMetaRole: role},
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		var txErr error
		updated, txErr = s.updateStaffRoleTx(txCtx, tx, ac, callerRank, staffID, role, newRank, reason)
		return txErr
	})
	return updated, err
}

// RevokeStaffSessions revokes every live workforce session for staffID under staff:governance:write
// while enforcing role dominance against higher-ranked staff accounts.
func (s *Service) RevokeStaffSessions(ctx context.Context, staffID uuid.UUID, reason string) (int32, error) {
	ac, callerRank, err := s.requireStaffGovernance(ctx)
	if err != nil {
		return 0, err
	}
	if staffID == uuid.Nil() {
		return 0, domain.FieldError("staff_user_id", apperr.ViolationRequired, "staff_user_id is required")
	}
	var revoked int32
	err = s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffAccountRevokeSessions,
		TargetType: shared.AuditTargetUpperStaffUser,
		TargetID:   public.FormatStaffID(staffID),
		Reason:     reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		if lockErr := s.staff.LockStaffGovernance(txCtx, tx); lockErr != nil {
			return lockErr
		}
		target, lockErr := s.staff.LockStaffUserByID(txCtx, tx, staffID)
		if lockErr != nil {
			return lockErr
		}
		if _, domErr := s.checkStaffRoleDominance(target.Role, callerRank); domErr != nil {
			return domErr
		}
		now := s.clock.Now()
		digests, revErr := s.staff.RevokeAllStaffSessions(txCtx, tx, staffID, now)
		if revErr != nil {
			return revErr
		}
		revoked = clampCountInt32(len(digests))
		return s.recordStaffGovernanceEvent(txCtx, tx, ac.ActorID, shared.AuditStaffAccountRevokeSessions, staffID, reason, now)
	})
	return revoked, err
}

func (s *Service) requireStaffGovernance(ctx context.Context) (authctx.AuthContext, int, error) {
	if s.staff == nil {
		return authctx.AuthContext{}, 0, shared.NotConfigured("staff repository")
	}
	if err := authctx.AuthorizeStaff(ctx, public.PermStaffGovernanceWrite); err != nil {
		return authctx.AuthContext{}, 0, err
	}
	ac, _ := authctx.FromContext(ctx)
	rank, ok := s.policy.StaffRoleRank(ac.StaffRole)
	if !ok {
		return authctx.AuthContext{}, 0, apperr.New(apperr.KindPermissionDenied, public.CodeStaffRoleDominance, "caller staff role is not recognized")
	}
	return ac, rank, nil
}

func (s *Service) validateCreateStaffInput(in ports.AdminCreateStaffUserInput, callerRank int) (validatedStaffCreate, error) {
	email, err := domain.NormalizeIdentityEmail(in.Email)
	if err != nil {
		return validatedStaffCreate{}, err
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = email
	}
	if len(displayName) > maxStaffDisplayName || strings.ContainsFunc(displayName, unicode.IsControl) {
		return validatedStaffCreate{}, domain.FieldError("display_name", apperr.ViolationInvalidFormat, "valid display_name is required")
	}
	role, _, err := s.validateAssignableStaffRole(in.Role, callerRank)
	if err != nil {
		return validatedStaffCreate{}, err
	}
	issuer := strings.TrimSpace(in.OIDCIssuer)
	subject := strings.TrimSpace(in.OIDCSubject)
	if (issuer == "") != (subject == "") {
		missingField := "oidc_subject"
		if issuer == "" {
			missingField = "oidc_issuer"
		}
		return validatedStaffCreate{}, domain.FieldError(missingField, apperr.ViolationRequired, "oidc_issuer and oidc_subject must either both be set or both be omitted")
	}
	staffID := uuid.NewV7()
	if issuer == "" {
		issuer = manualStaffOIDCIssuer
		subject = staffID.String()
	}
	return validatedStaffCreate{
		user: public.StaffUser{
			ID:          staffID,
			Email:       email,
			DisplayName: displayName,
			Role:        role,
			Status:      public.StaffStatusActive,
		},
		oidcIssuer:  issuer,
		oidcSubject: subject,
	}, nil
}

func (s *Service) validateAssignableStaffRole(rawRole string, callerRank int) (string, int, error) {
	role := strings.ToUpper(strings.TrimSpace(rawRole))
	rank, ok := s.policy.StaffRoleRank(role)
	if !ok {
		return "", 0, domain.FieldError("role", apperr.ViolationInvalidEnum, "invalid staff role")
	}
	if rank > callerRank {
		return "", 0, apperr.New(apperr.KindPermissionDenied, public.CodeStaffRoleDominance, "cannot assign a staff role higher than your own")
	}
	return role, rank, nil
}

func (s *Service) checkStaffRoleDominance(targetRole string, callerRank int) (int, error) {
	targetRank, ok := s.policy.StaffRoleRank(targetRole)
	if !ok || targetRank > callerRank {
		return 0, apperr.New(apperr.KindPermissionDenied, public.CodeStaffRoleDominance, "cannot modify a staff account with a higher role")
	}
	return targetRank, nil
}

func (s *Service) ensureNotLastActiveSuperadmin(ctx context.Context, tx db.GlobalTx, msg string) error {
	activeCount, err := s.staff.CountActiveStaffByRole(ctx, tx, public.StaffSuperadmin)
	if err != nil {
		return err
	}
	if activeCount <= 1 {
		return apperr.New(apperr.KindPrecondition, public.CodeLastSuperadminProtected, msg)
	}
	return nil
}

func (s *Service) updateStaffStatusTx(
	txCtx context.Context,
	tx db.GlobalTx,
	ac authctx.AuthContext,
	callerRank int,
	staffID uuid.UUID,
	status, reason string,
) (public.StaffUser, error) {
	if err := s.staff.LockStaffGovernance(txCtx, tx); err != nil {
		return public.StaffUser{}, err
	}
	target, err := s.staff.LockStaffUserByID(txCtx, tx, staffID)
	if err != nil {
		return public.StaffUser{}, err
	}
	if _, domErr := s.checkStaffRoleDominance(target.Role, callerRank); domErr != nil {
		return public.StaffUser{}, domErr
	}
	if status == public.StaffStatusDisabled && target.Role == public.StaffSuperadmin && target.Status == public.StaffStatusActive {
		if guardErr := s.ensureNotLastActiveSuperadmin(txCtx, tx, "cannot disable the last active superadmin"); guardErr != nil {
			return public.StaffUser{}, guardErr
		}
	}
	now := s.clock.Now()
	updated, err := s.staff.UpdateStaffUserStatus(txCtx, tx, staffID, status, now)
	if err != nil {
		return public.StaffUser{}, err
	}
	if status == public.StaffStatusDisabled {
		if _, revErr := s.staff.RevokeAllStaffSessions(txCtx, tx, staffID, now); revErr != nil {
			return public.StaffUser{}, revErr
		}
	}
	if err := s.recordStaffGovernanceEvent(txCtx, tx, ac.ActorID, shared.AuditStaffUserUpdateStatus, staffID, reason, now); err != nil {
		return public.StaffUser{}, err
	}
	return updated, nil
}

func (s *Service) updateStaffRoleTx(
	txCtx context.Context,
	tx db.GlobalTx,
	ac authctx.AuthContext,
	callerRank int,
	staffID uuid.UUID,
	role string,
	newRank int,
	reason string,
) (public.StaffUser, error) {
	if err := s.staff.LockStaffGovernance(txCtx, tx); err != nil {
		return public.StaffUser{}, err
	}
	target, err := s.staff.LockStaffUserByID(txCtx, tx, staffID)
	if err != nil {
		return public.StaffUser{}, err
	}
	targetRank, domErr := s.checkStaffRoleDominance(target.Role, callerRank)
	if domErr != nil {
		return public.StaffUser{}, domErr
	}
	if ac.ActorID == staffID && (newRank < targetRank || (target.Role == public.StaffSuperadmin && role != public.StaffSuperadmin)) {
		return public.StaffUser{}, apperr.New(apperr.KindPrecondition, public.CodeStaffSelfMutationForbidden, "cannot demote your own staff account")
	}
	if target.Role == public.StaffSuperadmin && role != public.StaffSuperadmin && target.Status == public.StaffStatusActive {
		if guardErr := s.ensureNotLastActiveSuperadmin(txCtx, tx, "cannot demote the last active superadmin"); guardErr != nil {
			return public.StaffUser{}, guardErr
		}
	}
	now := s.clock.Now()
	updated, err := s.staff.UpdateStaffUserRole(txCtx, tx, staffID, role, now)
	if err != nil {
		return public.StaffUser{}, err
	}
	if err := s.recordStaffGovernanceEvent(txCtx, tx, ac.ActorID, shared.AuditStaffUserUpdateRole, staffID, reason, now); err != nil {
		return public.StaffUser{}, err
	}
	return updated, nil
}

func (s *Service) recordStaffGovernanceEvent(
	ctx context.Context,
	tx db.GlobalTx,
	actorID uuid.UUID,
	action string,
	targetStaffID uuid.UUID,
	reason string,
	now time.Time,
) error {
	return s.security.RecordEvent(ctx, tx, ports.AuthSecurityEvent{
		ID:         uuid.NewV7(),
		OccurredAt: now,
		ActorType:  shared.SecurityActorStaff,
		ActorID:    optionalActorUUID(actorID),
		Action:     action,
		TargetType: shared.AuditTargetUpperStaffUser,
		TargetID:   public.FormatStaffID(targetStaffID),
		Outcome:    shared.SecurityOutcomeSuccess,
		Reason:     strings.TrimSpace(reason),
	})
}

func (s *Service) normalizeStaffRoles(raw []string) ([]string, error) {
	return normalizeFilterList(raw, func(r string) (string, error) {
		v := strings.ToUpper(strings.TrimSpace(r))
		if !s.policy.ValidStaffRole(v) {
			return "", domain.FieldError("roles", apperr.ViolationInvalidEnum, "invalid staff role filter")
		}
		return v, nil
	})
}

func normalizeStaffStatuses(raw []string) ([]string, error) {
	return normalizeFilterList(raw, func(s string) (string, error) {
		v := strings.ToUpper(strings.TrimSpace(s))
		if v != public.StaffStatusActive && v != public.StaffStatusDisabled {
			return "", domain.FieldError("statuses", apperr.ViolationInvalidEnum, "invalid staff status filter")
		}
		return v, nil
	})
}

func staffCreatedCursor(u public.StaffUser) (time.Time, uuid.UUID) {
	return u.CreatedAt, u.ID
}
