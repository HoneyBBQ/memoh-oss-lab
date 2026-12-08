package admin

import (
	"context"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type adminPageParams struct {
	cursorTs *time.Time
	cursorID *uuid.UUID
	limit    int32
}

type adminTimeUUIDListSpec[T, F any] struct {
	limit        int32
	cursor       string
	timeFrom     *time.Time
	timeTo       *time.Time
	targetType   string
	targetID     string
	targetTeamID string
	buildFilter  func(adminPageParams) (F, error)
	fetch        func(context.Context, F) ([]T, error)
	cursorOf     func(T) (time.Time, uuid.UUID)
}

type adminSearchFilter struct {
	statuses    []string
	queryLike   string
	queryID     *uuid.UUID
	createdFrom *time.Time
	createdTo   *time.Time
	cursorTs    *time.Time
	cursorID    *uuid.UUID
	limit       int32
}

type adminSearchListSpec[T any] struct {
	rawStatuses       []string
	normalizeStatuses func([]string) ([]string, error)
	rawQuery          string
	parseQueryID      func(string) (uuid.UUID, error)
	createdFrom       *time.Time
	createdTo         *time.Time
	cursor            string
	limit             int32
	targetType        string
	fetch             func(context.Context, adminSearchFilter) ([]T, error)
	cursorOf          func(T) (time.Time, uuid.UUID)
}

func runAdminSearchList[T any](ctx context.Context, s *Service, spec adminSearchListSpec[T]) ([]T, string, error) {
	return runAdminTimeUUIDList(ctx, s, adminTimeUUIDListSpec[T, adminSearchFilter]{
		limit:      spec.limit,
		cursor:     spec.cursor,
		timeFrom:   spec.createdFrom,
		timeTo:     spec.createdTo,
		targetType: spec.targetType,
		buildFilter: func(page adminPageParams) (adminSearchFilter, error) {
			statuses, err := spec.normalizeStatuses(spec.rawStatuses)
			if err != nil {
				return adminSearchFilter{}, err
			}
			trimmed := strings.TrimSpace(spec.rawQuery)
			return adminSearchFilter{
				statuses:    statuses,
				queryLike:   pagination.EscapeLike(trimmed),
				queryID:     parseOptionalUUID(trimmed, spec.parseQueryID),
				createdFrom: spec.createdFrom,
				createdTo:   spec.createdTo,
				cursorTs:    page.cursorTs,
				cursorID:    page.cursorID,
				limit:       page.limit,
			}, nil
		},
		fetch:    spec.fetch,
		cursorOf: spec.cursorOf,
	})
}

func runAdminTimeUUIDList[T, F any](ctx context.Context, s *Service, spec adminTimeUUIDListSpec[T, F]) ([]T, string, error) {
	if _, err := authctx.RequireStaff(ctx); err != nil {
		return nil, "", err
	}
	if err := s.requireAdminRead(); err != nil {
		return nil, "", err
	}
	limit, err := pagination.ValidateLimit(spec.limit, defaultAdminListLimit, maxAdminListLimit)
	if err != nil {
		return nil, "", err
	}
	if rangeErr := pagination.ValidateTimeRange(spec.timeFrom, spec.timeTo); rangeErr != nil {
		return nil, "", rangeErr
	}
	cursorTs, cursorID, err := decodeCursor(spec.cursor)
	if err != nil {
		return nil, "", err
	}
	filter, err := spec.buildFilter(adminPageParams{
		cursorTs: cursorTs,
		cursorID: cursorID,
		limit:    limit + 1,
	})
	if err != nil {
		return nil, "", err
	}
	targetID := spec.targetID
	if targetID == "" {
		targetID = shared.AuditTargetWildcard
	}
	telemetry.RecordAdminReadTarget(ctx, spec.targetType, targetID, spec.targetTeamID)
	rows, err := spec.fetch(ctx, filter)
	if err != nil {
		return nil, "", err
	}
	items, hasMore := pagination.TrimPage(rows, limit)
	var nextCursor string
	if hasMore && len(items) > 0 {
		ts, id := spec.cursorOf(items[len(items)-1])
		nextCursor = pagination.EncodeTimeUUID(ts, id)
	}
	return items, nextCursor, nil
}

func decodeCursor(token string) (*time.Time, *uuid.UUID, error) {
	return pagination.DecodeTimeUUID(token)
}

func normalizeFilterList[In any](raw []In, normalize func(In) (string, error)) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		v, err := normalize(item)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

func normalizeRequiredTrimmedList(raw []string, field, errMsg string) ([]string, error) {
	return normalizeFilterList(raw, func(item string) (string, error) {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			return "", domain.FieldError(field, apperr.ViolationRequired, errMsg)
		}
		return trimmed, nil
	})
}

func parseOptionalUUID(raw string, parse func(string) (uuid.UUID, error)) *uuid.UUID {
	if raw == "" {
		return nil
	}
	if id, err := parse(raw); err == nil && id != uuid.Nil() {
		return &id
	}
	return nil
}

func optionalActorUUID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil() {
		return nil
	}
	return &id
}

func clampCountInt32(n int) int32 {
	const maxCount = 1<<31 - 1
	if n <= 0 {
		return 0
	}
	if n > maxCount {
		return maxCount
	}
	// #nosec G115 -- n is bounded to [1, math.MaxInt32].
	return int32(n)
}
