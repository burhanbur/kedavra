package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type store interface {
	Create(ctx context.Context, item Asset) (Asset, error)
	GetByID(ctx context.Context, id uuid.UUID) (Asset, error)
	GetByIDForUpdate(ctx context.Context, id uuid.UUID) (Asset, error)
	List(ctx context.Context, params pagination.Params, filter ListFilter) ([]Asset, int64, error)
	Update(ctx context.Context, item Asset) (Asset, error)
	Delete(ctx context.Context, id uuid.UUID) error
	ExpireActiveVerifications(ctx context.Context, assetID uuid.UUID) error
	DeactivateGreyBoxProfiles(ctx context.Context, assetID uuid.UUID) error
	WithinTx(ctx context.Context, fn func(txStore store, tx *gorm.DB) error) error
}

type auditRecorder interface {
	RecordInTx(ctx context.Context, tx *gorm.DB, entry auditlog.Entry) error
}

type Service struct {
	store store
	audit auditRecorder
}

func NewService(s store, audit auditRecorder) *Service {
	return &Service{store: s, audit: audit}
}

func (s *Service) List(ctx context.Context, params pagination.Params, filter ListFilter) ([]Response, int64, error) {
	filter.Environment = strings.ToLower(strings.TrimSpace(filter.Environment))
	filter.AppStack = strings.ToLower(strings.TrimSpace(filter.AppStack))
	filter.VerificationStatus = strings.ToLower(strings.TrimSpace(filter.VerificationStatus))
	if filter.Environment != "" && !isOneOf(filter.Environment, "production", "staging", "development", "lab") {
		return nil, 0, apperror.BadRequest("Filter environment tidak valid.")
	}
	if filter.AppStack != "" && !isOneOf(filter.AppStack, "laravel", "go_fiber", "react", "wordpress", "ojs", "codeigniter3", "express", "other") {
		return nil, 0, apperror.BadRequest("Filter app_stack tidak valid.")
	}
	if filter.VerificationStatus != "" && !isOneOf(filter.VerificationStatus, "unverified", "pending", "verified", "failed") {
		return nil, 0, apperror.BadRequest("Filter verification_status tidak valid.")
	}

	rows, total, err := s.store.List(ctx, params, filter)
	if err != nil {
		return nil, 0, err
	}
	items := make([]Response, 0, len(rows))
	for _, row := range rows {
		items = append(items, toResponse(row))
	}
	return items, total, nil
}

func (s *Service) Get(ctx context.Context, rawID string) (Response, error) {
	id, err := parseID(rawID)
	if err != nil {
		return Response{}, err
	}
	item, err := s.store.GetByID(ctx, id)
	if err != nil {
		return Response{}, mapStoreError(err)
	}
	return toResponse(item), nil
}

func (s *Service) Create(ctx context.Context, req CreateRequest, actorID uuid.UUID, ipAddress string) (Response, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return Response{}, apperror.BadRequest("Nama website wajib diisi.")
	}
	baseURL, hostname, err := NormalizeBaseURL(req.BaseURL)
	if err != nil {
		return Response{}, apperror.BadRequest(err.Error())
	}
	tags, err := NormalizeTags(req.Tags)
	if err != nil {
		return Response{}, apperror.BadRequest(err.Error())
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return Response{}, fmt.Errorf("marshal tags: %w", err)
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Response{}, fmt.Errorf("generate asset ID: %w", err)
	}

	now := time.Now().UTC()
	var notes *string
	if req.Notes != nil {
		trimmed := strings.TrimSpace(*req.Notes)
		if trimmed != "" {
			notes = &trimmed
		}
	}

	var created Asset
	if err := s.store.WithinTx(ctx, func(txStore store, tx *gorm.DB) error {
		var createErr error
		created, createErr = txStore.Create(ctx, Asset{
			ID:                 id,
			Name:               name,
			BaseURL:            baseURL,
			Hostname:           hostname,
			Environment:        req.Environment,
			AppStack:           req.AppStack,
			ProxyType:          req.ProxyType,
			Criticality:        req.Criticality,
			VerificationStatus: VerificationUnverified,
			OwnerID:            actorID,
			Tags:               json.RawMessage(tagsJSON),
			Notes:              notes,
			CreatedAt:          now,
			UpdatedAt:          now,
		})
		if createErr != nil {
			return createErr
		}
		return s.recordAuditInTx(ctx, tx, actorID, "asset.created", created.ID, ipAddress, map[string]any{
			"environment":         created.Environment,
			"app_stack":           created.AppStack,
			"proxy_type":          created.ProxyType,
			"severity":            created.Criticality,
			"verification_status": created.VerificationStatus,
		})
	}); err != nil {
		return Response{}, mapStoreError(err)
	}
	return toResponse(created), nil
}

func (s *Service) Update(ctx context.Context, rawID string, req UpdateRequest, actorID uuid.UUID, ipAddress string) (Response, error) {
	id, err := parseID(rawID)
	if err != nil {
		return Response{}, err
	}
	var updated Asset
	if err := s.store.WithinTx(ctx, func(txStore store, tx *gorm.DB) error {
		existing, txErr := txStore.GetByIDForUpdate(ctx, id)
		if txErr != nil {
			return txErr
		}

		prevStatus := existing.VerificationStatus
		resetVerification := false

		if req.Name != nil {
			name := strings.TrimSpace(*req.Name)
			if name == "" {
				return apperror.BadRequest("Nama website tidak boleh kosong.")
			}
			existing.Name = name
		}
		if req.BaseURL != nil {
			baseURL, hostname, urlErr := NormalizeBaseURL(*req.BaseURL)
			if urlErr != nil {
				return apperror.BadRequest(urlErr.Error())
			}
			if baseURL != existing.BaseURL || hostname != existing.Hostname {
				existing.BaseURL = baseURL
				existing.Hostname = hostname
				resetVerification = true
			}
		}
		if req.Environment != nil && *req.Environment != existing.Environment {
			existing.Environment = *req.Environment
			resetVerification = true
		}
		if req.AppStack != nil {
			existing.AppStack = *req.AppStack
		}
		if req.ProxyType != nil {
			existing.ProxyType = *req.ProxyType
		}
		if req.Criticality != nil {
			existing.Criticality = *req.Criticality
		}
		if req.Tags != nil {
			tags, tagErr := NormalizeTags(*req.Tags)
			if tagErr != nil {
				return apperror.BadRequest(tagErr.Error())
			}
			tagsJSON, mErr := json.Marshal(tags)
			if mErr != nil {
				return fmt.Errorf("marshal tags: %w", mErr)
			}
			existing.Tags = json.RawMessage(tagsJSON)
		}
		if req.Notes.Set {
			if req.Notes.Value == nil {
				existing.Notes = nil
			} else {
				if utf8.RuneCountInString(*req.Notes.Value) > maxNotesLength {
					return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", map[string][]string{
						"notes": {fmt.Sprintf("notes maksimal %d karakter.", maxNotesLength)},
					})
				}
				trimmed := strings.TrimSpace(*req.Notes.Value)
				if trimmed == "" {
					existing.Notes = nil
				} else {
					existing.Notes = &trimmed
				}
			}
		}

		// Changing target URL, hostname, or environment invalidates prior domain ownership verification.
		if resetVerification {
			existing.VerificationStatus = VerificationUnverified
			existing.VerifiedAt = nil
			existing.ActiveScanApprovedBy = nil
			existing.ActiveScanApprovedAt = nil
			if txErr := txStore.ExpireActiveVerifications(ctx, existing.ID); txErr != nil {
				return txErr
			}
			if txErr := txStore.DeactivateGreyBoxProfiles(ctx, existing.ID); txErr != nil {
				return txErr
			}
		}
		existing.UpdatedAt = time.Now().UTC()

		updated, txErr = txStore.Update(ctx, existing)
		if txErr != nil {
			return txErr
		}
		return s.recordAuditInTx(ctx, tx, actorID, "asset.updated", updated.ID, ipAddress, map[string]any{
			"environment":     updated.Environment,
			"app_stack":       updated.AppStack,
			"proxy_type":      updated.ProxyType,
			"previous_status": prevStatus,
			"new_status":      updated.VerificationStatus,
		})
	}); err != nil {
		return Response{}, mapStoreError(err)
	}
	return toResponse(updated), nil
}

func (s *Service) Delete(ctx context.Context, rawID string, actorID uuid.UUID, ipAddress string) error {
	id, err := parseID(rawID)
	if err != nil {
		return err
	}
	err = s.store.WithinTx(ctx, func(txStore store, tx *gorm.DB) error {
		existing, txErr := txStore.GetByID(ctx, id)
		if txErr != nil {
			return txErr
		}
		if txErr := txStore.Delete(ctx, id); txErr != nil {
			return txErr
		}
		return s.recordAuditInTx(ctx, tx, actorID, "asset.deleted", id, ipAddress, map[string]any{
			"environment": existing.Environment,
			"app_stack":   existing.AppStack,
		})
	})
	return mapStoreError(err)
}

func (s *Service) recordAuditInTx(ctx context.Context, tx *gorm.DB, actorID uuid.UUID, action string, resourceID uuid.UUID, ip string, meta map[string]any) error {
	if s.audit == nil {
		return nil
	}
	var actorPtr *uuid.UUID
	if actorID != uuid.Nil {
		actorPtr = &actorID
	}
	return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
		ActorID:      actorPtr,
		Action:       action,
		ResourceType: "asset",
		ResourceID:   &resourceID,
		Metadata:     meta,
		IPAddress:    ip,
	})
}

func parseID(raw string) (uuid.UUID, error) {
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err != nil {
		return uuid.Nil, apperror.BadRequest("ID asset harus berupa UUID valid.")
	}
	return id, nil
}

func mapStoreError(err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return apperror.New(http.StatusNotFound, apperror.CodeNotFound, "Asset tidak ditemukan.", nil)
	case errors.Is(err, ErrConflict):
		return apperror.New(http.StatusConflict, apperror.CodeConflict, "Website dengan hostname dan environment tersebut sudah terdaftar.", nil)
	default:
		return err
	}
}

func isOneOf(value string, allowed ...string) bool {
	for _, item := range allowed {
		if value == item {
			return true
		}
	}
	return false
}

func (s *Service) ApproveActiveScan(ctx context.Context, rawID string, actorID uuid.UUID, ipAddress string) (Response, error) {
	id, err := parseID(rawID)
	if err != nil {
		return Response{}, err
	}
	var updated Asset
	err = s.store.WithinTx(ctx, func(txStore store, tx *gorm.DB) error {
		existing, txErr := txStore.GetByIDForUpdate(ctx, id)
		if txErr != nil {
			return txErr
		}
		if existing.VerificationStatus != "verified" && !strings.EqualFold(existing.Environment, "lab") {
			return apperror.BadRequest("Website harus terverifikasi kepemilikannya sebelum menyetujui scan aktif.")
		}
		now := time.Now().UTC()
		existing.ActiveScanApprovedBy = &actorID
		existing.ActiveScanApprovedAt = &now
		existing.UpdatedAt = now
		updated, txErr = txStore.Update(ctx, existing)
		if txErr != nil {
			return txErr
		}
		return s.recordAuditInTx(ctx, tx, actorID, "asset.active_scan_approved", updated.ID, ipAddress, map[string]any{
			"environment": updated.Environment,
			"is_approved": true,
		})
	})
	if err != nil {
		return Response{}, mapStoreError(err)
	}
	return toResponse(updated), nil
}

func (s *Service) RevokeActiveScan(ctx context.Context, rawID string, actorID uuid.UUID, ipAddress string) (Response, error) {
	id, err := parseID(rawID)
	if err != nil {
		return Response{}, err
	}
	var updated Asset
	err = s.store.WithinTx(ctx, func(txStore store, tx *gorm.DB) error {
		existing, txErr := txStore.GetByIDForUpdate(ctx, id)
		if txErr != nil {
			return txErr
		}
		existing.ActiveScanApprovedBy = nil
		existing.ActiveScanApprovedAt = nil
		existing.UpdatedAt = time.Now().UTC()
		updated, txErr = txStore.Update(ctx, existing)
		if txErr != nil {
			return txErr
		}
		return s.recordAuditInTx(ctx, tx, actorID, "asset.active_scan_revoked", updated.ID, ipAddress, map[string]any{
			"environment": updated.Environment,
			"is_approved": false,
		})
	})
	if err != nil {
		return Response{}, mapStoreError(err)
	}
	return toResponse(updated), nil
}
