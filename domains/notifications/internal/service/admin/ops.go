package admin

import (
	"context"
	"encoding/hex"
	"strings"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

// ListDeliveries lists keyset-paginated zero-PII notification delivery logs on AdminReader under WithAdminAuditScope.
func (s *Service) ListDeliveries(ctx context.Context, params public.ListDeliveriesParams) (public.DeliveryPage, error) {
	reader := s.readerHandle()
	if s.store == nil || reader == nil {
		return public.DeliveryPage{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "admin read-only database pool is not configured")
	}

	query, limit, err := s.buildDeliveriesQuery(params)
	if err != nil {
		return public.DeliveryPage{}, err
	}

	var rows []public.DeliveryRecord
	err = s.runAudited(ctx, authctx.AdminAuditInput{
		Action:     "notifications.deliveries.list",
		TargetType: auditTargetNotifDeliveries,
		TargetID:   auditTargetWildcard,
		Reason:     params.Reason,
		Metadata: map[string]any{
			"streams":      query.Streams,
			"statuses":     query.Statuses,
			"template_id":  query.TemplateID,
			"error_code":   query.ErrorCode,
			auditMetaLimit: limit,
		},
	}, func(scopedCtx context.Context) error {
		var listErr error
		rows, listErr = s.store.ListDeliveries(scopedCtx, reader, query)
		return listErr
	})
	if err != nil {
		return public.DeliveryPage{}, err
	}

	trimmed, hasMore := pagination.TrimPage(rows, limit)
	var nextToken string
	if hasMore && len(trimmed) > 0 {
		last := trimmed[len(trimmed)-1]
		nextToken = pagination.EncodeTimeUUID(last.CreatedAt, last.ID.UUID())
	}
	return public.DeliveryPage{
		Items:         trimmed,
		NextPageToken: nextToken,
	}, nil
}

// ListSuppressions lists keyset-paginated zero-PII recipient suppression records on AdminReader under WithAdminAuditScope.
func (s *Service) ListSuppressions(ctx context.Context, params public.ListSuppressionsParams) (public.SuppressionPage, error) {
	reader := s.readerHandle()
	if s.store == nil || reader == nil {
		return public.SuppressionPage{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "admin read-only database pool is not configured")
	}

	query, limit, err := s.buildSuppressionsQuery(params)
	if err != nil {
		return public.SuppressionPage{}, err
	}

	var rows []public.SuppressionRecord
	err = s.runAudited(ctx, authctx.AdminAuditInput{
		Action:     "notifications.suppressions.list",
		TargetType: auditTargetNotifSuppressions,
		TargetID:   auditTargetWildcard,
		Reason:     params.Reason,
		Metadata: map[string]any{
			"filtered":     len(query.RecipientHMAC) > 0,
			"reasons":      query.SuppressionReasons,
			auditMetaLimit: limit,
		},
	}, func(scopedCtx context.Context) error {
		var listErr error
		rows, listErr = s.store.ListSuppressions(scopedCtx, reader, query)
		return listErr
	})
	if err != nil {
		return public.SuppressionPage{}, err
	}

	trimmed, hasMore := pagination.TrimPage(rows, limit)
	var nextToken string
	if hasMore && len(trimmed) > 0 {
		last := trimmed[len(trimmed)-1]
		nextToken = pagination.EncodeTimeKey(last.CreatedAt, hex.EncodeToString(last.RecipientHMAC))
	}
	return public.SuppressionPage{
		Items:         trimmed,
		NextPageToken: nextToken,
	}, nil
}

// DeleteSuppression removes an email suppression entry by email or raw HMAC hex under fail-closed WithAdminAuditScope.
func (s *Service) DeleteSuppression(ctx context.Context, rawEmail, rawHMACHex, reason string) (bool, error) {
	writer := s.writerHandle()
	if s.store == nil || writer == nil {
		return false, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	hmacBytes, targetID, err := s.resolveSuppressionTarget(rawEmail, rawHMACHex)
	if err != nil {
		return false, err
	}

	var deleted bool
	err = s.runAudited(ctx, authctx.AdminAuditInput{
		Action:     "notifications.suppression.delete",
		TargetType: auditTargetNotifSuppressions,
		TargetID:   targetID,
		Reason:     reason,
	}, func(scopedCtx context.Context) error {
		return writer.WithinGlobalTx(scopedCtx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
			var delErr error
			deleted, delErr = s.store.DeleteSuppression(txCtx, tx, hmacBytes)
			return delErr
		})
	})
	if err != nil {
		return false, err
	}
	if deleted {
		s.metrics.RecordSuppression(ctx, ports.SuppressionActionDeleted, "staff_delete")
	}
	return deleted, nil
}

func (s *Service) buildDeliveriesQuery(params public.ListDeliveriesParams) (ports.DeliveriesListQuery, int32, error) {
	streams, err := domain.NormalizeStreamFilter(params.Streams, params.Stream)
	if err != nil {
		return ports.DeliveriesListQuery{}, 0, err
	}
	statuses, err := domain.NormalizeDeliveryStatusFilter(params.Statuses, params.Status)
	if err != nil {
		return ports.DeliveriesListQuery{}, 0, err
	}
	if rangeErr := pagination.ValidateTimeRange(params.CreatedFrom, params.CreatedTo); rangeErr != nil {
		return ports.DeliveriesListQuery{}, 0, rangeErr
	}
	recipientHMAC, err := s.optionalRecipientHMAC(params.RecipientEmail, params.RecipientHMAC)
	if err != nil {
		return ports.DeliveriesListQuery{}, 0, err
	}
	cursorTS, cursorID, err := pagination.DecodeTimeUUID(params.PageToken)
	if err != nil {
		return ports.DeliveriesListQuery{}, 0, err
	}
	limit, err := pagination.ValidateLimit(params.Limit, s.opts.DefaultPageSize, s.opts.MaxPageSize)
	if err != nil {
		return ports.DeliveriesListQuery{}, 0, err
	}

	return ports.DeliveriesListQuery{
		Streams:       streams,
		Statuses:      statuses,
		RecipientHMAC: recipientHMAC,
		TemplateID:    strings.TrimSpace(params.TemplateID),
		ErrorCode:     strings.TrimSpace(params.ErrorCode),
		CreatedFrom:   params.CreatedFrom,
		CreatedTo:     params.CreatedTo,
		CursorTS:      cursorTS,
		CursorID:      cursorID,
		PageLimit:     limit + 1,
	}, limit, nil
}

func (s *Service) buildSuppressionsQuery(params public.ListSuppressionsParams) (ports.SuppressionsListQuery, int32, error) {
	recipientHMAC, err := s.optionalRecipientHMAC(params.RecipientEmail, nil)
	if err != nil {
		return ports.SuppressionsListQuery{}, 0, err
	}
	reasons, err := domain.NormalizeSuppressionReasonFilter(params.SuppressionReasons)
	if err != nil {
		return ports.SuppressionsListQuery{}, 0, err
	}
	if rangeErr := pagination.ValidateTimeRange(params.CreatedFrom, params.CreatedTo); rangeErr != nil {
		return ports.SuppressionsListQuery{}, 0, rangeErr
	}
	cursorTS, cursorKey, err := pagination.DecodeTimeKey(params.PageToken)
	if err != nil {
		return ports.SuppressionsListQuery{}, 0, err
	}
	var cursorHMAC []byte
	if cursorTS != nil {
		decoded, hexErr := hex.DecodeString(cursorKey)
		if hexErr != nil || len(decoded) == 0 {
			return ports.SuppressionsListQuery{}, 0, apperr.New(apperr.KindInvalidInput, pagination.CodeInvalidPageToken, "invalid page token")
		}
		cursorHMAC = decoded
	}
	limit, err := pagination.ValidateLimit(params.Limit, defaultSuppressionsPageSize, maxSuppressionsPageSize)
	if err != nil {
		return ports.SuppressionsListQuery{}, 0, err
	}

	return ports.SuppressionsListQuery{
		RecipientHMAC:       recipientHMAC,
		SuppressionReasons:  reasons,
		CreatedFrom:         params.CreatedFrom,
		CreatedTo:           params.CreatedTo,
		CursorTS:            cursorTS,
		CursorRecipientHMAC: cursorHMAC,
		PageLimit:           limit + 1,
	}, limit, nil
}

func (s *Service) optionalRecipientHMAC(rawEmail string, precomputed []byte) ([]byte, error) {
	if len(precomputed) > 0 {
		return precomputed, nil
	}
	if strings.TrimSpace(rawEmail) == "" {
		return []byte{}, nil
	}
	norm := domain.NormalizeEmail(rawEmail)
	if norm == "" {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid recipient_email filter")
	}
	return domain.RecipientHMAC(s.opts.SuppressionPepper, norm), nil
}

func (s *Service) resolveSuppressionTarget(rawEmail, rawHMACHex string) ([]byte, string, error) {
	switch {
	case strings.TrimSpace(rawEmail) != "":
		norm := domain.NormalizeEmail(rawEmail)
		if norm == "" {
			return nil, "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid recipient_email")
		}
		hmacBytes := domain.RecipientHMAC(s.opts.SuppressionPepper, norm)
		return hmacBytes, hex.EncodeToString(hmacBytes), nil
	case strings.TrimSpace(rawHMACHex) != "":
		trimmed := strings.TrimSpace(rawHMACHex)
		decoded, err := hex.DecodeString(trimmed)
		if err != nil || len(decoded) == 0 {
			return nil, "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid recipient_hmac_hex")
		}
		return decoded, strings.ToLower(trimmed), nil
	default:
		return nil, "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "recipient_email or recipient_hmac_hex is required")
	}
}
