package assessment

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type auditRecorder interface {
	RecordInTx(ctx context.Context, tx *gorm.DB, entry auditlog.Entry) error
}

type CreateAssessmentInput struct {
	Mode         string  `json:"mode" validate:"omitempty,oneof=black_box grey_box white_box"`
	Framework    string  `json:"framework" validate:"omitempty,eq=owasp-2025"`
	ScanRunID    *string `json:"scan_run_id" validate:"omitempty,uuid"`
	SummaryNotes *string `json:"summary_notes" validate:"omitempty,max=2000"`
}

type UpdateAssessmentInput struct {
	Mode         *string `json:"mode" validate:"omitempty,oneof=black_box grey_box white_box"`
	Status       *string `json:"status" validate:"omitempty,oneof=draft in_progress completed"`
	SummaryNotes *string `json:"summary_notes" validate:"omitempty,max=2000"`
}

type UpdateItemInput struct {
	Status      string  `json:"status" validate:"required,oneof=not_started pass fail not_applicable"`
	Notes       *string `json:"notes" validate:"omitempty,max=2000"`
	EvidenceURL *string `json:"evidence_url" validate:"omitempty,max=512"`
}

type PromoteResult struct {
	Item      ItemWithTemplate `json:"item"`
	FindingID uuid.UUID        `json:"finding_id"`
	Created   bool             `json:"created"`
}

type Service struct {
	repo  *Repository
	audit auditRecorder
}

func NewService(repo *Repository, audit auditRecorder) *Service {
	return &Service{repo: repo, audit: audit}
}

func (s *Service) ListTemplates(ctx context.Context, framework string) ([]ChecklistTemplate, error) {
	fw := strings.TrimSpace(framework)
	if fw == "" {
		fw = FrameworkOWASP2025
	}
	if fw != FrameworkOWASP2025 {
		return nil, apperror.BadRequest("Framework checklist tidak didukung.")
	}
	rows, err := s.repo.ListTemplates(ctx, fw)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	return rows, nil
}

func (s *Service) ListByAsset(ctx context.Context, assetIDStr string) ([]AssessmentSummaryResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDStr))
	if err != nil {
		return nil, apperror.BadRequest("ID aset tidak valid.")
	}
	if err := s.repo.EnsureAssetExists(ctx, assetID); err != nil {
		if errors.Is(err, ErrAssetMissing) {
			return nil, apperror.NotFound("Aset tidak ditemukan.")
		}
		return nil, apperror.Internal(err)
	}
	rows, err := s.repo.ListByAsset(ctx, assetID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	return rows, nil
}

func (s *Service) Create(ctx context.Context, assetIDStr string, req CreateAssessmentInput, actorID uuid.UUID, ipAddress string) (AssessmentDetailResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDStr))
	if err != nil {
		return AssessmentDetailResponse{}, apperror.BadRequest("ID aset tidak valid.")
	}
	if err := s.repo.EnsureAssetExists(ctx, assetID); err != nil {
		if errors.Is(err, ErrAssetMissing) {
			return AssessmentDetailResponse{}, apperror.NotFound("Aset tidak ditemukan.")
		}
		return AssessmentDetailResponse{}, apperror.Internal(err)
	}

	var scanRunID *uuid.UUID
	if req.ScanRunID != nil && strings.TrimSpace(*req.ScanRunID) != "" {
		parsed, err := uuid.Parse(strings.TrimSpace(*req.ScanRunID))
		if err != nil {
			return AssessmentDetailResponse{}, apperror.BadRequest("ID scan tidak valid.")
		}
		if err := s.repo.EnsureScanBelongsToAsset(ctx, assetID, parsed); err != nil {
			if errors.Is(err, ErrScanMismatch) {
				return AssessmentDetailResponse{}, apperror.BadRequest("Scan run tidak cocok dengan aset ini.")
			}
			return AssessmentDetailResponse{}, apperror.Internal(err)
		}
		scanRunID = &parsed
	}

	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = "black_box"
	}
	fw := strings.TrimSpace(req.Framework)
	if fw == "" {
		fw = FrameworkOWASP2025
	}
	templates, err := s.repo.ListTemplates(ctx, fw)
	if err != nil {
		return AssessmentDetailResponse{}, apperror.Internal(err)
	}
	if len(templates) == 0 {
		return AssessmentDetailResponse{}, apperror.BadRequest("Template checklist belum tersedia; jalankan seed-checklists terlebih dahulu.")
	}

	id, err := uuid.NewV7()
	if err != nil {
		return AssessmentDetailResponse{}, apperror.Internal(err)
	}
	now := time.Now().UTC()
	var notes *string
	if req.SummaryNotes != nil {
		trimmed := strings.TrimSpace(*req.SummaryNotes)
		if trimmed != "" {
			notes = &trimmed
		}
	}
	row := Assessment{
		ID:           id,
		AssetID:      assetID,
		ScanRunID:    scanRunID,
		Mode:         mode,
		Framework:    fw,
		Status:       StatusDraft,
		SummaryNotes: notes,
		CreatedBy:    &actorID,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		created, createErr := txRepo.CreateAssessmentWithItems(ctx, row, templates)
		if createErr != nil {
			return createErr
		}
		if s.audit != nil {
			resID := created.ID
			if auditErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      &actorID,
				Action:       "assessment.created",
				ResourceType: "assessment",
				ResourceID:   &resID,
				IPAddress:    ipAddress,
				Metadata: map[string]any{
					"mode":   created.Mode,
					"status": created.Status,
					"count":  len(templates),
				},
			}); auditErr != nil {
				return auditErr
			}
		}
		return nil
	})
	if err != nil {
		return AssessmentDetailResponse{}, apperror.Internal(err)
	}
	return s.GetDetail(ctx, id.String())
}

func (s *Service) GetDetail(ctx context.Context, idStr string) (AssessmentDetailResponse, error) {
	id, err := uuid.Parse(strings.TrimSpace(idStr))
	if err != nil {
		return AssessmentDetailResponse{}, apperror.BadRequest("ID assessment tidak valid.")
	}
	summary, err := s.repo.GetSummaryByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AssessmentDetailResponse{}, apperror.NotFound("Assessment tidak ditemukan.")
		}
		return AssessmentDetailResponse{}, apperror.Internal(err)
	}
	items, err := s.repo.ListItemsWithTemplates(ctx, id)
	if err != nil {
		return AssessmentDetailResponse{}, apperror.Internal(err)
	}
	cov, err := s.repo.ComputeOWASPCoverage(ctx, summary.AssetID, &summary.ID)
	if err != nil {
		return AssessmentDetailResponse{}, apperror.Internal(err)
	}
	return AssessmentDetailResponse{
		AssessmentSummaryResponse: summary,
		Items:                     items,
		Coverage:                  cov,
	}, nil
}

func (s *Service) Update(ctx context.Context, idStr string, req UpdateAssessmentInput, actorID uuid.UUID, ipAddress string) (AssessmentDetailResponse, error) {
	id, err := uuid.Parse(strings.TrimSpace(idStr))
	if err != nil {
		return AssessmentDetailResponse{}, apperror.BadRequest("ID assessment tidak valid.")
	}
	existing, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AssessmentDetailResponse{}, apperror.NotFound("Assessment tidak ditemukan.")
		}
		return AssessmentDetailResponse{}, apperror.Internal(err)
	}
	now := time.Now().UTC()
	updates := map[string]any{"updated_at": now}
	if req.Mode != nil {
		updates["mode"] = strings.TrimSpace(*req.Mode)
	}
	if req.SummaryNotes != nil {
		trimmed := strings.TrimSpace(*req.SummaryNotes)
		if trimmed == "" {
			updates["summary_notes"] = nil
		} else {
			updates["summary_notes"] = trimmed
		}
	}
	newStatus := existing.Status
	if req.Status != nil {
		newStatus = strings.TrimSpace(*req.Status)
		updates["status"] = newStatus
		if newStatus == StatusCompleted {
			updates["completed_by"] = actorID
			updates["completed_at"] = now
		} else {
			updates["completed_by"] = nil
			updates["completed_at"] = nil
		}
	}

	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		if err := txRepo.UpdateAssessment(ctx, id, updates); err != nil {
			return err
		}
		if s.audit != nil {
			resID := id
			if err := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      &actorID,
				Action:       "assessment.updated",
				ResourceType: "assessment",
				ResourceID:   &resID,
				IPAddress:    ipAddress,
				Metadata: map[string]any{
					"previous_status": existing.Status,
					"new_status":      newStatus,
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return AssessmentDetailResponse{}, apperror.Internal(err)
	}
	return s.GetDetail(ctx, id.String())
}

func (s *Service) Delete(ctx context.Context, idStr string, actorID uuid.UUID, ipAddress string) error {
	id, err := uuid.Parse(strings.TrimSpace(idStr))
	if err != nil {
		return apperror.BadRequest("ID assessment tidak valid.")
	}
	existing, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return apperror.NotFound("Assessment tidak ditemukan.")
		}
		return apperror.Internal(err)
	}
	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		if err := txRepo.DeleteAssessment(ctx, id); err != nil {
			return err
		}
		if s.audit != nil {
			resID := id
			if err := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      &actorID,
				Action:       "assessment.deleted",
				ResourceType: "assessment",
				ResourceID:   &resID,
				IPAddress:    ipAddress,
				Metadata: map[string]any{
					"status": existing.Status,
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return apperror.Internal(err)
	}
	return nil
}

func (s *Service) UpdateItem(ctx context.Context, assessmentIDStr, itemIDStr string, req UpdateItemInput, actorID uuid.UUID, ipAddress string) (ItemWithTemplate, error) {
	assessmentID, err := uuid.Parse(strings.TrimSpace(assessmentIDStr))
	if err != nil {
		return ItemWithTemplate{}, apperror.BadRequest("ID assessment tidak valid.")
	}
	itemID, err := uuid.Parse(strings.TrimSpace(itemIDStr))
	if err != nil {
		return ItemWithTemplate{}, apperror.BadRequest("ID item checklist tidak valid.")
	}
	var evidenceURL any
	if req.EvidenceURL != nil {
		trimmed := strings.TrimSpace(*req.EvidenceURL)
		if trimmed == "" {
			evidenceURL = nil
		} else {
			parsed, perr := url.ParseRequestURI(trimmed)
			if perr != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
				return ItemWithTemplate{}, apperror.BadRequest("URL bukti harus berupa http/https valid tanpa kredensial.")
			}
			evidenceURL = trimmed
		}
	}
	var notes any
	if req.Notes != nil {
		trimmed := strings.TrimSpace(*req.Notes)
		if trimmed == "" {
			notes = nil
		} else {
			notes = trimmed
		}
	}

	now := time.Now().UTC()
	var prevStatus string
	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		asmt, gerr := txRepo.GetByID(ctx, assessmentID)
		if gerr != nil {
			return gerr
		}
		item, _, ierr := txRepo.GetItemForUpdate(ctx, assessmentID, itemID)
		if ierr != nil {
			return ierr
		}
		prevStatus = item.Status
		updates := map[string]any{
			"status":     req.Status,
			"updated_at": now,
		}
		if req.Notes != nil {
			updates["notes"] = notes
		}
		if req.EvidenceURL != nil {
			updates["evidence_url"] = evidenceURL
		}
		if req.Status == ItemNotStarted {
			updates["checked_by"] = nil
			updates["checked_at"] = nil
		} else {
			updates["checked_by"] = actorID
			updates["checked_at"] = now
		}
		if err := txRepo.UpdateItem(ctx, itemID, updates); err != nil {
			return err
		}
		if asmt.Status == StatusDraft && req.Status != ItemNotStarted {
			if err := txRepo.UpdateAssessment(ctx, assessmentID, map[string]any{"status": StatusInProgress, "updated_at": now}); err != nil {
				return err
			}
		}
		if s.audit != nil {
			resID := itemID
			if err := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      &actorID,
				Action:       "assessment_item.updated",
				ResourceType: "assessment_item",
				ResourceID:   &resID,
				IPAddress:    ipAddress,
				Metadata: map[string]any{
					"previous_status": prevStatus,
					"new_status":      req.Status,
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ItemWithTemplate{}, apperror.NotFound("Assessment atau item checklist tidak ditemukan.")
		}
		return ItemWithTemplate{}, apperror.Internal(err)
	}
	items, err := s.repo.ListItemsWithTemplates(ctx, assessmentID)
	if err != nil {
		return ItemWithTemplate{}, apperror.Internal(err)
	}
	for _, it := range items {
		if it.ID == itemID {
			return it, nil
		}
	}
	return ItemWithTemplate{}, apperror.NotFound("Item checklist tidak ditemukan.")
}

func (s *Service) PromoteItem(ctx context.Context, assessmentIDStr, itemIDStr string, actorID uuid.UUID, ipAddress string) (PromoteResult, error) {
	assessmentID, err := uuid.Parse(strings.TrimSpace(assessmentIDStr))
	if err != nil {
		return PromoteResult{}, apperror.BadRequest("ID assessment tidak valid.")
	}
	itemID, err := uuid.Parse(strings.TrimSpace(itemIDStr))
	if err != nil {
		return PromoteResult{}, apperror.BadRequest("ID item checklist tidak valid.")
	}

	var findingID uuid.UUID
	var created bool
	now := time.Now().UTC()
	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		asmt, gerr := txRepo.GetByID(ctx, assessmentID)
		if gerr != nil {
			return gerr
		}
		item, tpl, ierr := txRepo.GetItemForUpdate(ctx, assessmentID, itemID)
		if ierr != nil {
			return ierr
		}
		if item.Status != ItemFail {
			return apperror.BadRequest("Hanya item berstatus 'fail' yang dapat dipromosikan menjadi temuan.")
		}
		fid, isNew, ferr := txRepo.UpsertManualFinding(ctx, asmt, tpl, item, now)
		if ferr != nil {
			return ferr
		}
		findingID = fid
		created = isNew
		if err := txRepo.UpdateItem(ctx, itemID, map[string]any{"linked_finding_id": fid, "updated_at": now}); err != nil {
			return err
		}
		if s.audit != nil {
			resID := fid
			if err := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      &actorID,
				Action:       "assessment_item.promoted",
				ResourceType: "finding",
				ResourceID:   &resID,
				IPAddress:    ipAddress,
				Metadata: map[string]any{
					"source":   "manual",
					"mode":     asmt.Mode,
					"severity": tpl.DefaultSeverity,
					"category": findingCategoryForOWASP(tpl.OWASPCategory),
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return PromoteResult{}, apperror.NotFound("Assessment atau item checklist tidak ditemukan.")
		}
		if _, ok := apperror.As(err); ok {
			return PromoteResult{}, err
		}
		return PromoteResult{}, apperror.Internal(err)
	}
	items, err := s.repo.ListItemsWithTemplates(ctx, assessmentID)
	if err != nil {
		return PromoteResult{}, apperror.Internal(err)
	}
	for _, it := range items {
		if it.ID == itemID {
			return PromoteResult{Item: it, FindingID: findingID, Created: created}, nil
		}
	}
	return PromoteResult{}, apperror.NotFound("Item checklist tidak ditemukan.")
}

func (s *Service) GetAssetCoverage(ctx context.Context, assetIDStr string) (OWASPCoverageSummary, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDStr))
	if err != nil {
		return OWASPCoverageSummary{}, apperror.BadRequest("ID aset tidak valid.")
	}
	if err := s.repo.EnsureAssetExists(ctx, assetID); err != nil {
		if errors.Is(err, ErrAssetMissing) {
			return OWASPCoverageSummary{}, apperror.NotFound("Aset tidak ditemukan.")
		}
		return OWASPCoverageSummary{}, apperror.Internal(err)
	}
	cov, err := s.repo.ComputeOWASPCoverage(ctx, assetID, nil)
	if err != nil {
		return OWASPCoverageSummary{}, apperror.Internal(err)
	}
	return cov, nil
}
