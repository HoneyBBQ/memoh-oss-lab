package admin

import (
	"context"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

// ListWaitlistEntries returns a filtered, keyset-paginated page of waitlist entries ordered by (created_at DESC, id DESC).
func (s *Service) ListWaitlistEntries(ctx context.Context, in public.ListWaitlistInput) (public.ListWaitlistResult, error) {
	if err := s.requireAdminRead(); err != nil {
		return public.ListWaitlistResult{}, err
	}
	if s.waitlist == nil {
		return public.ListWaitlistResult{}, shared.NotConfigured("waitlist repository")
	}
	items, next, err := runAdminTimeUUIDList(ctx, s, adminTimeUUIDListSpec[public.WaitlistEntry, ports.ListWaitlistFilter]{
		limit:      in.Limit,
		cursor:     in.PageToken,
		timeFrom:   in.CreatedFrom,
		timeTo:     in.CreatedTo,
		targetType: shared.AuditTargetUpperWaitlistEntry,
		buildFilter: func(page adminPageParams) (ports.ListWaitlistFilter, error) {
			statuses, err := normalizeWaitlistStatuses(in.Statuses)
			if err != nil {
				return ports.ListWaitlistFilter{}, err
			}
			return ports.ListWaitlistFilter{
				Statuses:    statuses,
				QueryLike:   pagination.EscapeLike(strings.TrimSpace(in.Query)),
				CreatedFrom: in.CreatedFrom,
				CreatedTo:   in.CreatedTo,
				CursorTs:    page.cursorTs,
				CursorID:    page.cursorID,
				Limit:       page.limit,
			}, nil
		},
		fetch: func(readCtx context.Context, filter ports.ListWaitlistFilter) ([]public.WaitlistEntry, error) {
			return s.waitlist.ListWaitlistEntries(readCtx, s.adminReader, filter)
		},
		cursorOf: waitlistCreatedCursor,
	})
	return public.ListWaitlistResult{Items: items, NextPageToken: next}, err
}

// DecideWaitlistEntry records an audited staff approval or rejection on AdminWriter
// and emits a zero-PII WaitlistApprovedV1 event on approval.
func (s *Service) DecideWaitlistEntry(ctx context.Context, in public.DecideWaitlistInput) (public.WaitlistEntry, error) {
	if s.waitlist == nil {
		return public.WaitlistEntry{}, shared.NotConfigured("waitlist repository")
	}
	if in.EntryID == uuid.Nil() || in.StaffID == uuid.Nil() {
		return public.WaitlistEntry{}, domain.Invalid("entry_id and staff_id are required")
	}
	reason, err := authctx.RequireAuditReason(in.Reason)
	if err != nil {
		return public.WaitlistEntry{}, err
	}
	if in.Approved && s.globalEvents == nil {
		return public.WaitlistEntry{}, shared.NotConfigured("waitlist event publisher")
	}
	action := shared.AuditStaffWaitlistReject
	if in.Approved {
		action = shared.AuditStaffWaitlistApprove
	}
	var entry public.WaitlistEntry
	err = s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     action,
		TargetType: shared.AuditTargetUpperWaitlistEntry,
		TargetID:   in.EntryID.String(),
		Reason:     reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		var decErr error
		entry, decErr = s.decideWaitlistEntryTx(txCtx, tx, in, reason, action)
		return decErr
	})
	return entry, err
}

// ListAuthSecurityEvents returns a filtered, keyset-paginated page of immutable auth security events.
func (s *Service) ListAuthSecurityEvents(ctx context.Context, in ports.AdminListAuthSecurityEventsInput) (ports.AdminListAuthSecurityEventsResult, error) {
	if err := s.requireAdminRead(); err != nil {
		return ports.AdminListAuthSecurityEventsResult{}, err
	}
	if s.securityEvents == nil {
		return ports.AdminListAuthSecurityEventsResult{}, shared.NotConfigured("security event repository")
	}
	targetTeamID := ""
	if in.ContextTeamID != nil && *in.ContextTeamID != uuid.Nil() {
		targetTeamID = in.ContextTeamID.String()
	}
	items, next, err := runAdminTimeUUIDList(ctx, s, adminTimeUUIDListSpec[ports.AuthSecurityEvent, ports.ListAuthSecurityEventsFilter]{
		limit:        in.Limit,
		cursor:       in.Cursor,
		timeFrom:     in.OccurredFrom,
		timeTo:       in.OccurredTo,
		targetType:   shared.AuditTargetUpperSecEvents,
		targetTeamID: targetTeamID,
		buildFilter: func(page adminPageParams) (ports.ListAuthSecurityEventsFilter, error) {
			return buildAuthSecurityEventsFilter(in, page)
		},
		fetch: func(readCtx context.Context, filter ports.ListAuthSecurityEventsFilter) ([]ports.AuthSecurityEvent, error) {
			return s.securityEvents.ListAuthSecurityEvents(readCtx, s.adminReader, filter)
		},
		cursorOf: securityEventOccurredCursor,
	})
	return ports.AdminListAuthSecurityEventsResult{Events: items, NextCursor: next}, err
}

func (s *Service) decideWaitlistEntryTx(
	txCtx context.Context,
	tx db.GlobalTx,
	in public.DecideWaitlistInput,
	reason, action string,
) (public.WaitlistEntry, error) {
	now := s.clock.Now()
	var cooldown *time.Time
	if !in.Approved {
		cooldown = new(now.Add(s.settings.WaitlistCooldownOrDefault()))
	}
	entry, err := s.waitlist.DecideWaitlistEntry(txCtx, tx, ports.WaitlistDecision{
		EntryID:       in.EntryID,
		StaffID:       in.StaffID,
		Approved:      in.Approved,
		Reason:        reason,
		CooldownUntil: cooldown,
		At:            now,
	})
	if err != nil {
		return public.WaitlistEntry{}, err
	}
	if in.Approved {
		if pubErr := s.globalEvents.PublishGlobalTx(txCtx, tx, events.Envelope{
			ID:      uuid.NewV7(),
			Source:  public.EventSource,
			Type:    public.EventWaitlistApprovedV1,
			Subject: entry.ID.String(),
			Time:    now,
			Data: public.WaitlistApprovedV1{
				EntryID:    entry.ID,
				Locale:     s.locale.Normalize(entry.Locale),
				ActionPath: s.settings.LoginPathOrDefault(),
				ApprovedAt: now,
			},
		}); pubErr != nil {
			return public.WaitlistEntry{}, pubErr
		}
	}
	if secErr := s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
		ID:         uuid.NewV7(),
		OccurredAt: now,
		ActorType:  shared.SecurityActorStaff,
		ActorID:    new(in.StaffID),
		Action:     action,
		TargetType: shared.AuditTargetUpperWaitlistEntry,
		TargetID:   entry.ID.String(),
		Outcome:    shared.SecurityOutcomeSuccess,
		Reason:     reason,
	}); secErr != nil {
		return public.WaitlistEntry{}, secErr
	}
	return entry, nil
}

func buildAuthSecurityEventsFilter(in ports.AdminListAuthSecurityEventsInput, page adminPageParams) (ports.ListAuthSecurityEventsFilter, error) {
	actorType, err := normalizeActorType(in.ActorType)
	if err != nil {
		return ports.ListAuthSecurityEventsFilter{}, err
	}
	actions, err := normalizeRequiredTrimmedList(in.Actions, "invalid action filter")
	if err != nil {
		return ports.ListAuthSecurityEventsFilter{}, err
	}
	outcomes, err := normalizeOutcomes(in.Outcomes)
	if err != nil {
		return ports.ListAuthSecurityEventsFilter{}, err
	}
	return ports.ListAuthSecurityEventsFilter{
		ActorType:     actorType,
		ActorID:       in.ActorID,
		ContextTeamID: in.ContextTeamID,
		Actions:       actions,
		Outcomes:      outcomes,
		TargetType:    strings.TrimSpace(in.TargetType),
		TargetIDs:     expandSecurityEventTargetIDs(in.TargetID),
		OccurredFrom:  in.OccurredFrom,
		OccurredTo:    in.OccurredTo,
		CursorTs:      page.cursorTs,
		CursorID:      page.cursorID,
		Limit:         page.limit,
	}, nil
}

func expandSecurityEventTargetIDs(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	out := []string{trimmed}
	add := func(v string) {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if id, err := public.ParseUserID(trimmed); err == nil {
		add(id.UUID().String())
		return out
	}
	if id, err := public.ParseTeamID(trimmed); err == nil {
		add(id.UUID().String())
		return out
	}
	if id, err := public.ParseStaffID(trimmed); err == nil {
		add(id.UUID().String())
		return out
	}
	if u, err := uuid.Parse(trimmed); err == nil && u != uuid.Nil() {
		add(u.String())
		add(public.UserIDFromUUID(u).String())
		add(public.TeamIDFromUUID(u).String())
		add(public.StaffIDFromUUID(u).String())
	}
	return out
}

func normalizeWaitlistStatuses(list []public.WaitlistStatus) ([]string, error) {
	return normalizeFilterList(list, func(s public.WaitlistStatus) (string, error) {
		v := strings.ToUpper(strings.TrimSpace(string(s)))
		switch public.WaitlistStatus(v) {
		case public.WaitlistWaiting, public.WaitlistApproved, public.WaitlistConverted, public.WaitlistRejected:
			return v, nil
		default:
			return "", domain.Invalid("invalid waitlist status filter")
		}
	})
}

func normalizeActorType(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", shared.SecurityActorCustomer, shared.SecurityActorStaff, shared.SecurityActorAnonymous:
		return v, nil
	default:
		return "", domain.Invalid("invalid actor_type filter")
	}
}

func normalizeOutcomes(raw []string) ([]string, error) {
	return normalizeFilterList(raw, func(o string) (string, error) {
		v := strings.ToLower(strings.TrimSpace(o))
		switch v {
		case shared.SecurityOutcomeSuccess, shared.SecurityOutcomeFailure, shared.SecurityOutcomeDenied:
			return v, nil
		default:
			return "", domain.Invalid("invalid outcome filter")
		}
	})
}

func waitlistCreatedCursor(e public.WaitlistEntry) (time.Time, uuid.UUID) {
	return e.CreatedAt, e.ID
}

func securityEventOccurredCursor(e ports.AuthSecurityEvent) (time.Time, uuid.UUID) {
	return e.OccurredAt, e.ID
}
