package auditlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type store interface {
	Create(ctx context.Context, entry AuditLog) error
	List(ctx context.Context, params pagination.Params, filter ListFilter) ([]AuditLog, int64, error)
}

// Service records redacted audit entries and serves paginated audit log queries.
type Service struct {
	store store
}

func NewService(s store) *Service {
	return &Service{store: s}
}

// Record sanitizes metadata and persists a new audit log entry.
func (s *Service) Record(ctx context.Context, entry Entry) error {
	record, err := buildAuditLog(entry)
	if err != nil {
		return err
	}
	return s.store.Create(ctx, record)
}

// RecordInTx sanitizes metadata and persists a new audit log entry inside an existing transaction.
func (s *Service) RecordInTx(ctx context.Context, tx *gorm.DB, entry Entry) error {
	if tx == nil {
		return errors.New("audit log transaction is required")
	}
	record, err := buildAuditLog(entry)
	if err != nil {
		return err
	}
	return NewRepository(tx).Create(ctx, record)
}

func buildAuditLog(entry Entry) (AuditLog, error) {
	action := strings.TrimSpace(entry.Action)
	resourceType := strings.TrimSpace(entry.ResourceType)
	if action == "" || len(action) > 120 {
		return AuditLog{}, apperror.BadRequest("Action audit log tidak valid.")
	}
	if resourceType == "" || len(resourceType) > 80 {
		return AuditLog{}, apperror.BadRequest("Resource type audit log tidak valid.")
	}

	id, err := uuid.NewV7()
	if err != nil {
		return AuditLog{}, fmt.Errorf("generate audit log ID: %w", err)
	}

	sanitized := RedactMetadata(entry.Metadata)
	metaBytes, err := json.Marshal(sanitized)
	if err != nil {
		return AuditLog{}, fmt.Errorf("marshal audit metadata: %w", err)
	}

	var ipPtr *string
	ip := strings.TrimSpace(entry.IPAddress)
	if ip != "" {
		if len(ip) > 45 {
			ip = ip[:45]
		}
		ipPtr = &ip
	}

	return AuditLog{
		ID:           id,
		ActorID:      entry.ActorID,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   entry.ResourceID,
		Metadata:     json.RawMessage(metaBytes),
		IPAddress:    ipPtr,
		CreatedAt:    time.Now().UTC(),
	}, nil
}

// List returns paginated audit log entries matching the supplied filter.
func (s *Service) List(ctx context.Context, params pagination.Params, filter ListFilter) ([]Response, int64, error) {
	filter.Action = strings.TrimSpace(filter.Action)
	filter.ResourceType = strings.TrimSpace(filter.ResourceType)

	rows, total, err := s.store.List(ctx, params, filter)
	if err != nil {
		return nil, 0, err
	}

	items := make([]Response, 0, len(rows))
	for _, row := range rows {
		meta := row.Metadata
		if len(meta) == 0 {
			meta = json.RawMessage(`{}`)
		}
		items = append(items, Response{
			ID:           row.ID,
			ActorID:      row.ActorID,
			Action:       row.Action,
			ResourceType: row.ResourceType,
			ResourceID:   row.ResourceID,
			Metadata:     meta,
			IPAddress:    row.IPAddress,
			CreatedAt:    row.CreatedAt,
		})
	}
	return items, total, nil
}
