package bootstrap

import (
	"context"
	"errors"
	"strings"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

var (
	_ IAMPort                          = (*liveIAMPort)(nil)
	_ IAMPort                          = (*iam.Module)(nil)
	_ authctx.AdminAuditor             = (*liveStaffAuditor)(nil)
	_ authctx.TxAdminAuditor           = (*liveStaffAuditor)(nil)
	_ authctx.StaffAuditCommitObserver = (*liveStaffAuditor)(nil)
)

type liveIAMPort struct {
	mod *iam.Module
}

type liveStaffAuditor struct {
	auditor authctx.AdminAuditor
}

func (r *liveIAMPort) GetTeamSummary(ctx context.Context, teamID iampub.TeamID) (iampub.TeamSummary, error) {
	if r.mod == nil {
		return iampub.TeamSummary{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetTeamSummary(ctx, teamID)
}

func (r *liveIAMPort) GetTeamByIDGlobal(ctx context.Context, teamID iampub.TeamID) (iampub.Team, error) {
	if r.mod == nil {
		return iampub.Team{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetTeamByIDGlobal(ctx, teamID)
}

func (r *liveIAMPort) ListTeamsByIDsGlobal(ctx context.Context, teamIDs []iampub.TeamID) (map[iampub.TeamID]iampub.Team, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.ListTeamsByIDsGlobal(ctx, teamIDs)
}

func (r *liveIAMPort) GetTeamPrimaryOwner(ctx context.Context, teamID iampub.TeamID) (iampub.UserID, error) {
	if r.mod == nil {
		return iampub.UserID{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetTeamPrimaryOwner(ctx, teamID)
}

func (r *liveIAMPort) ListOwnedActiveTeams(ctx context.Context, ownerUserID iampub.UserID) ([]iampub.Team, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.ListOwnedActiveTeams(ctx, ownerUserID)
}

func (r *liveIAMPort) GetUserByIDGlobal(ctx context.Context, userID iampub.UserID) (iampub.User, error) {
	if r.mod == nil {
		return iampub.User{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetUserByIDGlobal(ctx, userID)
}

func (r *liveIAMPort) ListUsersByIDsGlobal(ctx context.Context, userIDs []iampub.UserID) (map[iampub.UserID]iampub.User, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.ListUsersByIDsGlobal(ctx, userIDs)
}

func (r *liveIAMPort) GetStaffUserByIDGlobal(ctx context.Context, staffID uuid.UUID) (iampub.StaffUser, error) {
	if r.mod == nil {
		return iampub.StaffUser{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetStaffUserByIDGlobal(ctx, staffID)
}

func (r *liveIAMPort) ListStaffUsersByIDsGlobal(ctx context.Context, staffIDs []uuid.UUID) (map[uuid.UUID]iampub.StaffUser, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.ListStaffUsersByIDsGlobal(ctx, staffIDs)
}

func (r *liveIAMPort) SearchTeamsAdmin(ctx context.Context, query string, limit int32) ([]iampub.Team, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.SearchTeamsAdmin(ctx, query, limit)
}

func (r *liveIAMPort) GetWaitlistEntryByIDGlobal(ctx context.Context, entryID uuid.UUID) (iampub.WaitlistEntry, error) {
	if r.mod == nil {
		return iampub.WaitlistEntry{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetWaitlistEntryByIDGlobal(ctx, entryID)
}

func (r *liveIAMPort) TeamActiveChecker() iamspi.TeamActiveChecker {
	return r
}

func (r *liveIAMPort) IsTeamActiveTx(ctx context.Context, reader db.Reader, teamID iampub.TeamID) (bool, error) {
	if r.mod == nil {
		return false, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.TeamActiveChecker().IsTeamActiveTx(ctx, reader, teamID)
}

func (a *liveStaffAuditor) WithAdminAuditScope(ctx context.Context, in authctx.AdminAuditInput, fn func(context.Context) error) error {
	if a == nil || a.auditor == nil {
		return errors.New("bootstrap: staff auditor called before bootstrap completed")
	}
	return a.auditor.WithAdminAuditScope(ctx, in, fn)
}

func (a *liveStaffAuditor) RecordStaffAuditGlobalTx(ctx context.Context, tx db.GlobalTx, in authctx.AdminAuditInput) (authctx.AdminAuditReceipt, error) {
	if a == nil || a.auditor == nil {
		return authctx.AdminAuditReceipt{}, errors.New("bootstrap: staff auditor called before bootstrap completed")
	}
	if txAud, ok := a.auditor.(authctx.TxAdminAuditor); ok {
		return txAud.RecordStaffAuditGlobalTx(ctx, tx, in)
	}
	var receipt authctx.AdminAuditReceipt
	if err := a.auditor.WithAdminAuditScope(ctx, in, func(scopedCtx context.Context) error {
		receipt, _ = authctx.AdminAuditReceiptFromContext(scopedCtx)
		return nil
	}); err != nil {
		return authctx.AdminAuditReceipt{}, err
	}
	return receipt, nil
}

func (a *liveStaffAuditor) RecordStaffAuditFailureBestEffort(ctx context.Context, in authctx.AdminAuditInput, cause error) {
	if a == nil || a.auditor == nil {
		return
	}
	if txAud, ok := a.auditor.(authctx.TxAdminAuditor); ok {
		txAud.RecordStaffAuditFailureBestEffort(ctx, in, cause)
	}
}

func (a *liveStaffAuditor) RecordStaffAuditCommitted(ctx context.Context, receipt authctx.AdminAuditReceipt) {
	if a == nil || a.auditor == nil {
		return
	}
	if obs, ok := a.auditor.(authctx.StaffAuditCommitObserver); ok {
		obs.RecordStaffAuditCommitted(ctx, receipt)
	}
}

func resolveCoreExtension(ext Extension, rt CoreRuntime) Extension {
	if ext.BuildOverlay == nil {
		return ext
	}
	return mergeExtensions(ext, ext.BuildOverlay(rt))
}

func resolveStaffAuditor(ext Extension) authctx.AdminAuditor {
	if ext.IAM.StaffAuditor != nil {
		return ext.IAM.StaffAuditor
	}
	if ext.Notifications.StaffAuditor != nil {
		return ext.Notifications.StaffAuditor
	}
	return authctx.NewDefaultAdminAuditor()
}

func mergeExtensions(base, overlay Extension) Extension {
	merged := Extension{
		BuildOverlay:             overlay.BuildOverlay,
		IAM:                      iamspi.MergeExtensions(base.IAM, overlay.IAM),
		Notifications:            notifspi.MergeExtensions(base.Notifications, overlay.Notifications),
		Modules:                  mergeModules(base.Modules, overlay.Modules),
		SiteEdition:              base.SiteEdition,
		ConfigureSite:            chainUnaryFunc(base.ConfigureSite, overlay.ConfigureSite),
		RegisterFlags:            chainErrFunc(base.RegisterFlags, overlay.RegisterFlags),
		RegisterEventSubscribers: chainUnaryFunc(base.RegisterEventSubscribers, overlay.RegisterEventSubscribers),
		ExtraPublicMount:         chainMountFunc(base.ExtraPublicMount, overlay.ExtraPublicMount),
		ExtraAdminMount:          chainMountFunc(base.ExtraAdminMount, overlay.ExtraAdminMount),
		ExtraInternalMount:       chainMountFunc(base.ExtraInternalMount, overlay.ExtraInternalMount),
		ExtraWorkers:             chainUnaryFunc(base.ExtraWorkers, overlay.ExtraWorkers),
	}
	if edition := strings.TrimSpace(overlay.SiteEdition); edition != "" {
		merged.SiteEdition = edition
	}
	return merged
}

func mergeModules(base, overlay []any) []any {
	out := make([]any, 0, len(base)+len(overlay))
	for _, mod := range base {
		if mod != nil {
			out = append(out, mod)
		}
	}
	for _, mod := range overlay {
		if mod != nil {
			out = append(out, mod)
		}
	}
	return out
}

func chainUnaryFunc[T any](first, second func(T)) func(T) {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	return func(v T) {
		first(v)
		second(v)
	}
}

func chainErrFunc[T any](first, second func(T) error) func(T) error {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	return func(v T) error {
		return errors.Join(first(v), second(v))
	}
}

func chainMountFunc(
	first, second func(*rpckit.ServiceRegistrar, *httpkit.Router),
) func(*rpckit.ServiceRegistrar, *httpkit.Router) {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	return func(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
		first(reg, router)
		second(reg, router)
	}
}
