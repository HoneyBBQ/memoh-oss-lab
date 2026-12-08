package admin

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

type waitlistRejectionPolicy struct {
	permanent     bool
	cooldownHours int32
}

type waitlistDecisionTxInput struct {
	entryID        uuid.UUID
	staffID        uuid.UUID
	approved       bool
	reason         string
	action         string
	cooldownUntil  *time.Time
	permanentBlock bool
	secMeta        jsontext.Value
	now            time.Time
}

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
	ac, err := authctx.RequireStaff(ctx)
	if err != nil {
		return public.WaitlistEntry{}, err
	}
	if s.waitlist == nil {
		return public.WaitlistEntry{}, shared.NotConfigured("waitlist repository")
	}
	staffID, reason, policy, err := parseWaitlistDecisionInput(ac.ActorID, in)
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
	now := s.clock.Now()
	cooldown := computeWaitlistCooldown(now, in.Approved, policy)
	auditMeta, secMeta, err := buildWaitlistAuditMetadata(in.Approved, policy, cooldown)
	if err != nil {
		return public.WaitlistEntry{}, err
	}
	var entry public.WaitlistEntry
	err = s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     action,
		TargetType: shared.AuditTargetUpperWaitlistEntry,
		TargetID:   in.EntryID.String(),
		Reason:     reason,
		Metadata:   auditMeta,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		var decErr error
		entry, decErr = s.decideWaitlistEntryTx(txCtx, tx, waitlistDecisionTxInput{
			entryID:        in.EntryID,
			staffID:        staffID,
			approved:       in.Approved,
			reason:         reason,
			action:         action,
			cooldownUntil:  cooldown,
			permanentBlock: !in.Approved && policy.permanent,
			secMeta:        secMeta,
			now:            now,
		})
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
	in waitlistDecisionTxInput,
) (public.WaitlistEntry, error) {
	entry, err := s.waitlist.DecideWaitlistEntry(txCtx, tx, ports.WaitlistDecision{
		EntryID:        in.entryID,
		StaffID:        in.staffID,
		Approved:       in.approved,
		Reason:         in.reason,
		CooldownUntil:  in.cooldownUntil,
		PermanentBlock: in.permanentBlock,
		At:             in.now,
	})
	if err != nil {
		return public.WaitlistEntry{}, err
	}
	if in.approved {
		if pubErr := s.globalEvents.PublishGlobalTx(txCtx, tx, events.Envelope{
			ID:      uuid.NewV7(),
			Source:  public.EventSource,
			Type:    public.EventWaitlistApprovedV1,
			Subject: entry.ID.String(),
			Time:    in.now,
			Data: public.WaitlistApprovedV1{
				EntryID:    entry.ID,
				Locale:     s.locale.Normalize(entry.Locale),
				ActionPath: s.settings.LoginPathOrDefault(),
				ApprovedAt: in.now,
			},
		}); pubErr != nil {
			return public.WaitlistEntry{}, pubErr
		}
	}
	if secErr := s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
		ID:         uuid.NewV7(),
		OccurredAt: in.now,
		ActorType:  shared.SecurityActorStaff,
		ActorID:    new(in.staffID),
		Action:     in.action,
		TargetType: shared.AuditTargetUpperWaitlistEntry,
		TargetID:   entry.ID.String(),
		Outcome:    shared.SecurityOutcomeSuccess,
		Reason:     in.reason,
		Metadata:   in.secMeta,
	}); secErr != nil {
		return public.WaitlistEntry{}, secErr
	}
	return entry, nil
}

func parseWaitlistDecisionInput(actorStaffID uuid.UUID, in public.DecideWaitlistInput) (uuid.UUID, string, waitlistRejectionPolicy, error) {
	staffID := actorStaffID
	if in.StaffID != uuid.Nil() && in.StaffID != actorStaffID {
		return uuid.Nil(), "", waitlistRejectionPolicy{}, domain.FieldError("staff_id", apperr.ViolationNotAllowed, "staff_id must match authenticated staff actor")
	}
	v := apperr.NewValidator(public.CodeInvalidInput, "entry_id and staff_id are required")
	if in.EntryID == uuid.Nil() {
		v.Add("entry_id", apperr.ViolationRequired, "entry_id is required")
	}
	if staffID == uuid.Nil() {
		v.Add("staff_id", apperr.ViolationRequired, "staff_id is required")
	}
	if err := v.Err(); err != nil {
		return uuid.Nil(), "", waitlistRejectionPolicy{}, err
	}
	reason, err := authctx.RequireAuditReason(in.Reason)
	if err != nil {
		return uuid.Nil(), "", waitlistRejectionPolicy{}, err
	}
	policy, err := parseWaitlistRejectionPolicy(in)
	if err != nil {
		return uuid.Nil(), "", waitlistRejectionPolicy{}, err
	}
	return staffID, reason, policy, nil
}

func parseWaitlistRejectionPolicy(in public.DecideWaitlistInput) (waitlistRejectionPolicy, error) {
	if in.Approved {
		v := apperr.NewValidator(public.CodeInvalidInput, "cooldown_hours and permanent are only valid when rejecting a waitlist entry")
		if in.Permanent {
			v.Add("permanent", apperr.ViolationNotAllowed, "permanent is only valid when rejecting a waitlist entry")
		}
		if in.CooldownHours != nil {
			v.Add("cooldown_hours", apperr.ViolationNotAllowed, "cooldown_hours is only valid when rejecting a waitlist entry")
		}
		return waitlistRejectionPolicy{}, v.Err()
	}
	if in.Permanent {
		if in.CooldownHours != nil {
			return waitlistRejectionPolicy{}, domain.FieldError("cooldown_hours", apperr.ViolationConflict, "cooldown_hours must not be set when permanent is true")
		}
		return waitlistRejectionPolicy{permanent: true}, nil
	}
	if in.CooldownHours == nil {
		return waitlistRejectionPolicy{cooldownHours: public.DefaultWaitlistCooldownHours}, nil
	}
	hours := *in.CooldownHours
	if hours < 0 || hours > public.MaxWaitlistCooldownHours {
		return waitlistRejectionPolicy{}, domain.FieldErrorWithParams("cooldown_hours", apperr.ViolationOutOfRange, "cooldown_hours must be between 0 and 8760", map[string]string{
			"min": "0",
			"max": strconv.Itoa(int(public.MaxWaitlistCooldownHours)),
		})
	}
	return waitlistRejectionPolicy{cooldownHours: hours}, nil
}

func computeWaitlistCooldown(now time.Time, approved bool, policy waitlistRejectionPolicy) *time.Time {
	if approved || policy.permanent || policy.cooldownHours <= 0 {
		return nil
	}
	return new(now.Add(time.Duration(policy.cooldownHours) * time.Hour))
}

func buildWaitlistAuditMetadata(approved bool, policy waitlistRejectionPolicy, cooldown *time.Time) (map[string]any, jsontext.Value, error) {
	if approved {
		return nil, nil, nil
	}
	meta := map[string]any{
		"permanent": policy.permanent,
	}
	if !policy.permanent {
		meta["cooldown_hours"] = policy.cooldownHours
		if cooldown != nil {
			meta["cooldown_until"] = cooldown.UTC().Format(time.RFC3339)
		}
	}
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		return nil, nil, err
	}
	return meta, jsontext.Value(rawMeta), nil
}

func buildAuthSecurityEventsFilter(in ports.AdminListAuthSecurityEventsInput, page adminPageParams) (ports.ListAuthSecurityEventsFilter, error) {
	actorType, err := normalizeActorType(in.ActorType)
	if err != nil {
		return ports.ListAuthSecurityEventsFilter{}, err
	}
	actions, err := normalizeRequiredTrimmedList(in.Actions, "actions", "invalid action filter")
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
		RequestID:     strings.TrimSpace(in.RequestID),
		TraceID:       strings.TrimSpace(in.TraceID),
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
			return "", domain.FieldError("statuses", apperr.ViolationInvalidEnum, "invalid waitlist status filter")
		}
	})
}

func normalizeActorType(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", shared.SecurityActorCustomer, shared.SecurityActorStaff, shared.SecurityActorAnonymous:
		return v, nil
	default:
		return "", domain.FieldError("actor_type", apperr.ViolationInvalidEnum, "invalid actor_type filter")
	}
}

func normalizeOutcomes(raw []string) ([]string, error) {
	return normalizeFilterList(raw, func(o string) (string, error) {
		v := strings.ToLower(strings.TrimSpace(o))
		switch v {
		case shared.SecurityOutcomeSuccess, shared.SecurityOutcomeFailure, shared.SecurityOutcomeDenied:
			return v, nil
		default:
			return "", domain.FieldError("outcomes", apperr.ViolationInvalidEnum, "invalid outcome filter")
		}
	})
}

func waitlistCreatedCursor(e public.WaitlistEntry) (time.Time, uuid.UUID) {
	return e.CreatedAt, e.ID
}

func securityEventOccurredCursor(e ports.AuthSecurityEvent) (time.Time, uuid.UUID) {
	return e.OccurredAt, e.ID
}
