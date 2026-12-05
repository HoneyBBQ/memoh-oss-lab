package admin

import (
	"context"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

type auditedPageParams struct {
	cursorTs *time.Time
	cursorID *uuid.UUID
	limit    int32
}

type auditedTimeUUIDListSpec[T, F any] struct {
	limit       int32
	cursor      string
	timeFrom    *time.Time
	timeTo      *time.Time
	action      string
	targetType  string
	reason      string
	buildFilter func(auditedPageParams) (F, error)
	fetch       func(context.Context, F) ([]T, error)
	cursorOf    func(T) (time.Time, uuid.UUID)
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

type auditedSearchListSpec[T any] struct {
	rawStatuses       []string
	normalizeStatuses func([]string) ([]string, error)
	rawQuery          string
	parseQueryID      func(string) (uuid.UUID, error)
	createdFrom       *time.Time
	createdTo         *time.Time
	cursor            string
	limit             int32
	action            string
	targetType        string
	reason            string
	fetch             func(context.Context, adminSearchFilter) ([]T, error)
	cursorOf          func(T) (time.Time, uuid.UUID)
}

func runAuditedSearchList[T any](ctx context.Context, s *Service, spec auditedSearchListSpec[T]) ([]T, string, error) {
	return runAuditedTimeUUIDList(ctx, s, auditedTimeUUIDListSpec[T, adminSearchFilter]{
		limit:      spec.limit,
		cursor:     spec.cursor,
		timeFrom:   spec.createdFrom,
		timeTo:     spec.createdTo,
		action:     spec.action,
		targetType: spec.targetType,
		reason:     spec.reason,
		buildFilter: func(page auditedPageParams) (adminSearchFilter, error) {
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

func runAuditedTimeUUIDList[T, F any](ctx context.Context, s *Service, spec auditedTimeUUIDListSpec[T, F]) ([]T, string, error) {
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
	filter, err := spec.buildFilter(auditedPageParams{
		cursorTs: cursorTs,
		cursorID: cursorID,
		limit:    limit + 1,
	})
	if err != nil {
		return nil, "", err
	}
	var rows []T
	err = shared.RunAudited(ctx, s.auditor, authctx.AdminAuditInput{
		Action:     spec.action,
		TargetType: spec.targetType,
		TargetID:   shared.AuditTargetWildcard,
		Reason:     spec.reason,
		Metadata:   map[string]any{shared.AuditMetaLimit: limit},
	}, func(auditCtx context.Context) error {
		var listErr error
		rows, listErr = spec.fetch(auditCtx, filter)
		return listErr
	})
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
	if strings.TrimSpace(token) == "" {
		return nil, nil, nil
	}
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

func normalizeNonEmptyTrimmed(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if trimmed := strings.TrimSpace(item); trimmed != "" && !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	return out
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
