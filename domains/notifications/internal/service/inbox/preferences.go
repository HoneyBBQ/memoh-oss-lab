package inbox

import (
	"context"
	"errors"
	"strings"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
)

// GetPreferences returns effective preferences across all configurable categories together with
// catalog metadata (mandatory flags, canonical supported channels, and inheritance state).
// Empty/nil scopeTeamID targets the user's global defaults.
func (s *Service) GetPreferences(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (public.PreferencesView, error) {
	if userID == uuid.Nil() {
		return public.PreferencesView{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_id is required")
	}
	normTeam := domain.NormalizeOptionalUUID(scopeTeamID)
	if err := s.verifyScopeTeamMembership(ctx, userID, normTeam); err != nil {
		return public.PreferencesView{}, err
	}

	var (
		globalPersisted []public.Preference
		scopePersisted  []public.Preference
	)
	if err := s.withActorTx(ctx, userID, func(txCtx context.Context, tx db.GlobalTx) error {
		var listErr error
		globalPersisted, scopePersisted, listErr = s.loadScopePreferencesTx(txCtx, tx, userID, normTeam)
		return listErr
	}); err != nil {
		return public.PreferencesView{}, err
	}

	agg, err := domain.NewUserPreferences(userID, normTeam, s.categories, globalPersisted, scopePersisted)
	if err != nil {
		return public.PreferencesView{}, err
	}
	return agg.View(), nil
}

// UpdatePreferences applies canonical channel patches or per-category resets to configurable categories
// while strictly rejecting mandatory categories, unknown/fabricated channel keys, oversized payloads,
// and unauthorized team scopes, and clearing stale UNSUBSCRIBE suppression when email is re-enabled.
func (s *Service) UpdatePreferences(
	ctx context.Context,
	userID uuid.UUID,
	scopeTeamID *uuid.UUID,
	patches []public.PreferencePatch,
) (public.PreferencesView, error) {
	if userID == uuid.Nil() {
		return public.PreferencesView{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_id is required")
	}
	normTeam := domain.NormalizeOptionalUUID(scopeTeamID)
	if err := s.verifyScopeTeamMembership(ctx, userID, normTeam); err != nil {
		return public.PreferencesView{}, err
	}

	// Pre-validate patch syntax, canonical channel allowlist, and category policy before doing any DB work.
	validatorAgg, err := domain.NewUserPreferences(userID, normTeam, s.categories, nil, nil)
	if err != nil {
		return public.PreferencesView{}, err
	}
	now := s.now()
	if _, valErr := validatorAgg.ApplyPatches(patches, now); valErr != nil {
		return public.PreferencesView{}, valErr
	}

	// Resolve recipient HMAC outside the actor transaction to avoid nested cross-domain transactions.
	clearUnsubHMAC, err := s.resolveReenableEmailHMAC(ctx, userID, patches)
	if err != nil {
		return public.PreferencesView{}, err
	}

	var (
		globalPersisted []public.Preference
		scopePersisted  []public.Preference
		unsubCleared    bool
	)
	if txErr := s.withActorTx(ctx, userID, func(txCtx context.Context, tx db.GlobalTx) error {
		var applyErr error
		globalPersisted, scopePersisted, unsubCleared, applyErr = s.applyAndReloadPreferencesTx(txCtx, tx, userID, normTeam, patches, clearUnsubHMAC, now)
		return applyErr
	}); txErr != nil {
		return public.PreferencesView{}, txErr
	}

	if unsubCleared {
		s.metrics.RecordSuppression(ctx, ports.SuppressionActionDeleted, string(public.SuppressionUnsubscribe))
	}

	effectiveAgg, err := domain.NewUserPreferences(userID, normTeam, s.categories, globalPersisted, scopePersisted)
	if err != nil {
		return public.PreferencesView{}, err
	}
	return effectiveAgg.View(), nil
}

// ResetPreferences removes all persisted preference overrides for (userID, scopeTeamID) so the scope
// cleanly inherits from global defaults (for team scope) or category defaults (for global scope).
func (s *Service) ResetPreferences(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (public.PreferencesView, error) {
	if userID == uuid.Nil() {
		return public.PreferencesView{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_id is required")
	}
	normTeam := domain.NormalizeOptionalUUID(scopeTeamID)
	if err := s.verifyScopeTeamMembership(ctx, userID, normTeam); err != nil {
		return public.PreferencesView{}, err
	}

	var (
		globalPersisted []public.Preference
		scopePersisted  []public.Preference
	)
	if txErr := s.withActorTx(ctx, userID, func(txCtx context.Context, tx db.GlobalTx) error {
		if _, delErr := s.store.DeleteScopePreferences(txCtx, tx, userID, domain.ScopeTeamUUID(normTeam)); delErr != nil {
			return delErr
		}
		var listErr error
		globalPersisted, scopePersisted, listErr = s.loadScopePreferencesTx(txCtx, tx, userID, normTeam)
		return listErr
	}); txErr != nil {
		return public.PreferencesView{}, txErr
	}

	effectiveAgg, err := domain.NewUserPreferences(userID, normTeam, s.categories, globalPersisted, scopePersisted)
	if err != nil {
		return public.PreferencesView{}, err
	}
	return effectiveAgg.View(), nil
}

func (s *Service) applyAndReloadPreferencesTx(
	ctx context.Context,
	tx db.GlobalTx,
	userID uuid.UUID,
	normTeam *uuid.UUID,
	patches []public.PreferencePatch,
	clearUnsubHMAC []byte,
	now time.Time,
) ([]public.Preference, []public.Preference, bool, error) {
	globalPersisted, scopePersisted, err := s.loadScopePreferencesTx(ctx, tx, userID, normTeam)
	if err != nil {
		return nil, nil, false, err
	}
	agg, err := domain.NewUserPreferences(userID, normTeam, s.categories, globalPersisted, scopePersisted)
	if err != nil {
		return nil, nil, false, err
	}
	plan, err := agg.ApplyPatches(patches, now)
	if err != nil {
		return nil, nil, false, err
	}
	scopeID := domain.ScopeTeamUUID(normTeam)
	for _, cat := range plan.Resets {
		if _, delErr := s.store.DeletePreference(ctx, tx, userID, scopeID, cat); delErr != nil {
			return nil, nil, false, delErr
		}
	}
	for _, pref := range plan.Upserts {
		if _, upErr := s.store.UpsertPreference(ctx, tx, userID, scopeID, pref.Category, pref.Channels, now); upErr != nil {
			return nil, nil, false, upErr
		}
	}
	var unsubCleared bool
	if len(clearUnsubHMAC) > 0 {
		unsubCleared, err = s.store.DeleteUnsubscribeSuppression(ctx, tx, clearUnsubHMAC)
		if err != nil {
			return nil, nil, false, err
		}
	}
	globalPersisted, scopePersisted, err = s.loadScopePreferencesTx(ctx, tx, userID, normTeam)
	return globalPersisted, scopePersisted, unsubCleared, err
}

func (s *Service) loadScopePreferencesTx(
	ctx context.Context,
	tx db.GlobalTx,
	userID uuid.UUID,
	normTeam *uuid.UUID,
) ([]public.Preference, []public.Preference, error) {
	globalRows, err := s.store.ListPreferences(ctx, tx, userID, uuid.Nil())
	if err != nil {
		return nil, nil, err
	}
	if normTeam == nil {
		return globalRows, globalRows, nil
	}
	teamRows, err := s.store.ListPreferences(ctx, tx, userID, *normTeam)
	if err != nil {
		return nil, nil, err
	}
	return globalRows, teamRows, nil
}

func (s *Service) verifyScopeTeamMembership(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) error {
	if scopeTeamID == nil || s.teams == nil {
		return nil
	}
	teamID := iampub.TeamIDFromUUID(*scopeTeamID)
	if checker, ok := s.teams.(ports.TeamMembershipChecker); ok {
		member, err := checker.IsTeamMember(ctx, teamID, iampub.UserIDFromUUID(userID))
		if err != nil {
			if isNotFoundError(err) {
				return apperr.New(apperr.KindPermissionDenied, authctx.CodeForbidden, "caller is not a member of scope_team_id")
			}
			return err
		}
		if !member {
			return apperr.New(apperr.KindPermissionDenied, authctx.CodeForbidden, "caller is not a member of scope_team_id")
		}
		return nil
	}

	summary, err := s.teams.GetTeamSummary(ctx, teamID)
	if err != nil {
		if isNotFoundError(err) {
			return apperr.New(apperr.KindPermissionDenied, authctx.CodeForbidden, "caller is not a member of scope_team_id")
		}
		return err
	}
	if summary.Team.Status == iampub.TeamDeleted {
		return apperr.New(apperr.KindPermissionDenied, authctx.CodeForbidden, "caller is not a member of scope_team_id")
	}
	if summary.PrimaryOwner.UUID() == userID {
		return nil
	}
	if ac, ok := authctx.FromContext(ctx); ok &&
		ac.Plane == authctx.PlaneCustomer &&
		ac.ActorID == userID &&
		ac.TeamID == *scopeTeamID {
		return nil
	}
	return apperr.New(apperr.KindPermissionDenied, authctx.CodeForbidden, "caller is not a member of scope_team_id")
}

func (s *Service) resolveReenableEmailHMAC(ctx context.Context, userID uuid.UUID, patches []public.PreferencePatch) ([]byte, error) {
	if !patchesEnableEmail(patches) || s.users == nil {
		return nil, nil
	}
	user, err := s.users.GetUserByIDGlobal(ctx, iampub.UserIDFromUUID(userID))
	if err != nil {
		if isNotFoundError(err) {
			return nil, nil
		}
		return nil, err
	}
	rawEmail := strings.TrimSpace(user.EmailNormalized)
	if rawEmail == "" {
		rawEmail = strings.TrimSpace(user.Email)
	}
	if domain.NormalizeEmail(rawEmail) == "" {
		return nil, nil
	}
	return domain.RecipientHMAC(s.opts.SuppressionPepper, rawEmail), nil
}

func patchesEnableEmail(patches []public.PreferencePatch) bool {
	for _, patch := range patches {
		if patch.ResetToDefault {
			continue
		}
		for k, v := range patch.Channels {
			if strings.EqualFold(strings.TrimSpace(k), public.ChannelEmail) && v {
				return true
			}
		}
	}
	return false
}

func isNotFoundError(err error) bool {
	ae, ok := errors.AsType[*apperr.Error](err)
	return ok && ae.Kind == apperr.KindNotFound
}
