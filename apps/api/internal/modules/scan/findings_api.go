package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type FindingFilter struct {
	AssetID       *uuid.UUID
	Status        string
	Severity      string
	Category      string
	Source        string
	DetectionMode string
	OWASPCategory string
	RuleCode      string
	Search        string
}

type UpdateFindingStatusRequest struct {
	Status string `json:"status" validate:"required,oneof=open in_progress resolved accepted_risk false_positive"`
}

type FindingAssetSummary struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Hostname  string    `json:"hostname"`
	AppStack  string    `json:"app_stack"`
	ProxyType string    `json:"proxy_type"`
}

type FindingOccurrenceResponse struct {
	ID               uuid.UUID       `json:"id"`
	ScanRunID        uuid.UUID       `json:"scan_run_id"`
	CheckKey         string          `json:"check_key"`
	EvidenceRedacted json.RawMessage `json:"evidence_redacted"`
	DetectedAt       time.Time       `json:"detected_at"`
}

type FindingResponse struct {
	ID               uuid.UUID                   `json:"id"`
	AssetID          uuid.UUID                   `json:"asset_id"`
	RuleCode         string                      `json:"rule_code"`
	Category         string                      `json:"category"`
	Severity         string                      `json:"severity"`
	Status           string                      `json:"status"`
	Source           string                      `json:"source"`
	DetectionMode    string                      `json:"detection_mode"`
	Title            string                      `json:"title"`
	SummaryPlain     string                      `json:"summary_plain"`
	ImpactPlain      string                      `json:"impact_plain"`
	RemediationSteps string                      `json:"remediation_steps"`
	OWASPCategory    *string                     `json:"owasp_category"`
	CWEID            *string                     `json:"cwe_id"`
	AffectedURL      *string                     `json:"affected_url"`
	OccurrenceCount  int                         `json:"occurrence_count"`
	FirstSeenAt      time.Time                   `json:"first_seen_at"`
	LastSeenAt       time.Time                   `json:"last_seen_at"`
	ResolvedAt       *time.Time                  `json:"resolved_at"`
	AssignedTo       *uuid.UUID                  `json:"assigned_to"`
	CreatedAt        time.Time                   `json:"created_at"`
	UpdatedAt        time.Time                   `json:"updated_at"`
	Asset            *FindingAssetSummary        `json:"asset,omitempty"`
	Playbook         *PlaybookResolution         `json:"playbook,omitempty"`
	Occurrences      []FindingOccurrenceResponse `json:"occurrences,omitempty"`
}

var allowedFindingTransitions = map[string]map[string]bool{
	FindingStatusOpen: {
		FindingStatusInProgress:    true,
		FindingStatusResolved:      true,
		FindingStatusAcceptedRisk:  true,
		FindingStatusFalsePositive: true,
	},
	FindingStatusInProgress: {
		FindingStatusOpen:          true,
		FindingStatusResolved:      true,
		FindingStatusAcceptedRisk:  true,
		FindingStatusFalsePositive: true,
	},
	FindingStatusResolved: {
		FindingStatusOpen:       true,
		FindingStatusInProgress: true,
	},
	FindingStatusAcceptedRisk: {
		FindingStatusOpen:       true,
		FindingStatusInProgress: true,
		FindingStatusResolved:   true,
	},
	FindingStatusFalsePositive: {
		FindingStatusOpen:       true,
		FindingStatusInProgress: true,
	},
}

// ValidateFindingStatusTransition verifies allowed lifecycle transitions for finding triage.
func ValidateFindingStatusTransition(from, to string) error {
	if from == to {
		return nil
	}
	nextSet, ok := allowedFindingTransitions[from]
	if !ok || !nextSet[to] {
		return fmt.Errorf("perubahan status dari '%s' ke '%s' tidak diizinkan", from, to)
	}
	return nil
}

func (r *Repository) ListFindings(ctx context.Context, filter FindingFilter, params pagination.Params) ([]Finding, int64, error) {
	q := r.db.WithContext(ctx).Model(&Finding{})
	if filter.AssetID != nil {
		q = q.Where("asset_id = ?", *filter.AssetID)
	}
	if filter.Status != "" {
		q = q.Where("status = ?", filter.Status)
	}
	if filter.Severity != "" {
		q = q.Where("severity = ?", filter.Severity)
	}
	if filter.Category != "" {
		q = q.Where("category = ?", filter.Category)
	}
	if filter.Source != "" {
		q = q.Where("source = ?", filter.Source)
	}
	if filter.DetectionMode != "" {
		q = q.Where("detection_mode = ?", filter.DetectionMode)
	}
	if filter.OWASPCategory != "" {
		q = q.Where("owasp_category = ?", filter.OWASPCategory)
	}
	if filter.RuleCode != "" {
		q = q.Where("rule_code = ?", strings.ToUpper(filter.RuleCode))
	}
	if filter.Search != "" {
		like := "%" + strings.TrimSpace(filter.Search) + "%"
		q = q.Where("(title ILIKE ? OR rule_code ILIKE ?)", like, like)
	}

	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count findings: %w", err)
	}
	var rows []Finding
	if err := q.Order("last_seen_at DESC, id DESC").
		Limit(params.PerPage).
		Offset(params.Offset()).
		Find(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("list findings: %w", err)
	}
	return rows, total, nil
}

func (r *Repository) GetFindingByID(ctx context.Context, id uuid.UUID) (Finding, error) {
	var row Finding
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Finding{}, ErrNotFound
		}
		return Finding{}, fmt.Errorf("get finding: %w", err)
	}
	return row, nil
}

func (r *Repository) GetFindingForUpdate(ctx context.Context, id uuid.UUID) (Finding, error) {
	var row Finding
	if err := r.db.WithContext(ctx).
		Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("id = ?", id).
		First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Finding{}, ErrNotFound
		}
		return Finding{}, fmt.Errorf("lock finding: %w", err)
	}
	return row, nil
}

func (r *Repository) ListFindingOccurrences(ctx context.Context, findingID uuid.UUID, limit int) ([]FindingOccurrence, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var rows []FindingOccurrence
	if err := r.db.WithContext(ctx).
		Where("finding_id = ?", findingID).
		Order("detected_at DESC, id DESC").
		Limit(limit).
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list finding occurrences: %w", err)
	}
	return rows, nil
}

func (r *Repository) GetFindingAssetSummary(ctx context.Context, assetID uuid.UUID) (FindingAssetSummary, error) {
	var row struct {
		ID        uuid.UUID
		Name      string
		Hostname  string
		AppStack  string
		ProxyType string
	}
	if err := r.db.WithContext(ctx).
		Table("assets").
		Select("id, name, hostname, app_stack::text AS app_stack, proxy_type::text AS proxy_type").
		Where("id = ? AND deleted_at IS NULL", assetID).
		First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return FindingAssetSummary{}, ErrNotFound
		}
		return FindingAssetSummary{}, fmt.Errorf("get asset summary for finding: %w", err)
	}
	return FindingAssetSummary{
		ID:        row.ID,
		Name:      row.Name,
		Hostname:  row.Hostname,
		AppStack:  row.AppStack,
		ProxyType: row.ProxyType,
	}, nil
}

func (s *Service) ListFindings(ctx context.Context, filter FindingFilter, params pagination.Params) ([]FindingResponse, int64, error) {
	if filter.AssetID != nil {
		if _, err := s.repo.GetAssetTarget(ctx, *filter.AssetID); err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil, 0, apperror.NotFound("Website tidak ditemukan.")
			}
			return nil, 0, apperror.Internal(err)
		}
	}
	rows, total, err := s.repo.ListFindings(ctx, filter, params)
	if err != nil {
		return nil, 0, apperror.Internal(err)
	}
	out := make([]FindingResponse, 0, len(rows))
	for _, row := range rows {
		out = append(out, toFindingResponse(row))
	}
	return out, total, nil
}

func (s *Service) GetFinding(ctx context.Context, rawID string) (FindingResponse, error) {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		return FindingResponse{}, apperror.BadRequest("ID temuan tidak valid.")
	}
	finding, err := s.repo.GetFindingByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return FindingResponse{}, apperror.NotFound("Temuan tidak ditemukan.")
		}
		return FindingResponse{}, apperror.Internal(err)
	}
	occs, err := s.repo.ListFindingOccurrences(ctx, finding.ID, 20)
	if err != nil {
		return FindingResponse{}, apperror.Internal(err)
	}
	resp := toFindingResponse(finding)
	resp.Occurrences = make([]FindingOccurrenceResponse, 0, len(occs))
	for _, o := range occs {
		ev := o.EvidenceRedacted
		if len(ev) == 0 {
			ev = json.RawMessage(`{}`)
		}
		resp.Occurrences = append(resp.Occurrences, FindingOccurrenceResponse{
			ID:               o.ID,
			ScanRunID:        o.ScanRunID,
			CheckKey:         o.CheckKey,
			EvidenceRedacted: ev,
			DetectedAt:       o.DetectedAt,
		})
	}
	appStack, proxyType := "other", "none"
	if assetSummary, aErr := s.repo.GetFindingAssetSummary(ctx, finding.AssetID); aErr == nil {
		resp.Asset = &assetSummary
		appStack = assetSummary.AppStack
		proxyType = assetSummary.ProxyType
	}
	pb := ResolvePlaybook(finding.RuleCode, appStack, proxyType, finding.Title, finding.SummaryPlain, finding.ImpactPlain, finding.RemediationSteps)
	resp.Playbook = &pb
	return resp, nil
}

func (s *Service) UpdateFindingStatus(ctx context.Context, rawID string, req UpdateFindingStatusRequest, actorID uuid.UUID, ip string) (FindingResponse, error) {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		return FindingResponse{}, apperror.BadRequest("ID temuan tidak valid.")
	}
	var updated Finding
	txErr := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		locked, lErr := txRepo.GetFindingForUpdate(ctx, id)
		if lErr != nil {
			return lErr
		}
		if tErr := ValidateFindingStatusTransition(locked.Status, req.Status); tErr != nil {
			return apperror.New(http.StatusConflict, apperror.CodeConflict, tErr.Error(), nil)
		}
		if locked.Status == req.Status {
			updated = locked
			return nil
		}
		prevStatus := locked.Status
		now := s.now()
		updates := map[string]any{
			"status":     req.Status,
			"updated_at": now,
		}
		if req.Status == FindingStatusResolved {
			updates["resolved_at"] = now
		} else if prevStatus == FindingStatusResolved {
			updates["resolved_at"] = nil
		}
		if err := txRepo.db.WithContext(ctx).Model(&Finding{}).Where("id = ?", locked.ID).Updates(updates).Error; err != nil {
			return fmt.Errorf("update finding status: %w", err)
		}
		reloaded, rErr := txRepo.GetFindingByID(ctx, locked.ID)
		if rErr != nil {
			return rErr
		}
		updated = reloaded
		fid := locked.ID
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "finding.status_updated",
			ResourceType: "finding",
			ResourceID:   &fid,
			IPAddress:    ip,
			Metadata: map[string]any{
				"previous_status": prevStatus,
				"new_status":      req.Status,
				"severity":        locked.Severity,
				"category":        locked.Category,
			},
		})
	})
	if txErr != nil {
		if errors.Is(txErr, ErrNotFound) {
			return FindingResponse{}, apperror.NotFound("Temuan tidak ditemukan.")
		}
		var appErr *apperror.Error
		if errors.As(txErr, &appErr) {
			return FindingResponse{}, appErr
		}
		return FindingResponse{}, apperror.Internal(txErr)
	}
	return toFindingResponse(updated), nil
}

func (s *Service) RescanFinding(ctx context.Context, rawID string, actorID uuid.UUID, ip string) (RunResponse, error) {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		return RunResponse{}, apperror.BadRequest("ID temuan tidak valid.")
	}
	finding, err := s.repo.GetFindingByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return RunResponse{}, apperror.NotFound("Temuan tidak ditemukan.")
		}
		return RunResponse{}, apperror.Internal(err)
	}
	return s.Trigger(ctx, finding.AssetID.String(), TriggerScanRequest{Profile: ProfileSafe, Mode: ModeBlackBox}, actorID, ip)
}

func toFindingResponse(f Finding) FindingResponse {
	return FindingResponse{
		ID:               f.ID,
		AssetID:          f.AssetID,
		RuleCode:         f.RuleCode,
		Category:         f.Category,
		Severity:         f.Severity,
		Status:           f.Status,
		Source:           f.Source,
		DetectionMode:    f.DetectionMode,
		Title:            f.Title,
		SummaryPlain:     f.SummaryPlain,
		ImpactPlain:      f.ImpactPlain,
		RemediationSteps: f.RemediationSteps,
		OWASPCategory:    f.OWASPCategory,
		CWEID:            f.CWEID,
		AffectedURL:      f.AffectedURL,
		OccurrenceCount:  f.OccurrenceCount,
		FirstSeenAt:      f.FirstSeenAt,
		LastSeenAt:       f.LastSeenAt,
		ResolvedAt:       f.ResolvedAt,
		AssignedTo:       f.AssignedTo,
		CreatedAt:        f.CreatedAt,
		UpdatedAt:        f.UpdatedAt,
	}
}

func (h *Handler) ListFindings(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	filter, err := parseFindingFilter(c, false)
	if err != nil {
		return err
	}
	items, total, err := h.service.ListFindings(c.UserContext(), filter, params)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar temuan berhasil diambil.", items, params.Meta(total))
}

func (h *Handler) ListAssetFindings(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	filter, err := parseFindingFilter(c, true)
	if err != nil {
		return err
	}
	items, total, err := h.service.ListFindings(c.UserContext(), filter, params)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar temuan website berhasil diambil.", items, params.Meta(total))
}

func (h *Handler) GetFinding(c *fiber.Ctx) error {
	item, err := h.service.GetFinding(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Detail temuan berhasil diambil.", item, nil)
}

func (h *Handler) UpdateFindingStatus(c *fiber.Ctx) error {
	var req UpdateFindingStatusRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	item, err := h.service.UpdateFindingStatus(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Status temuan berhasil diperbarui.", item, nil)
}

func (h *Handler) RescanFinding(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	run, err := h.service.RescanFinding(c.UserContext(), c.Params("id"), actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusAccepted, "Re-scan verifikasi berhasil dimasukkan ke antrean.", run, nil)
}

func parseFindingFilter(c *fiber.Ctx, assetFromParam bool) (FindingFilter, error) {
	var f FindingFilter
	rawAsset := strings.TrimSpace(c.Query("asset_id"))
	if assetFromParam {
		rawAsset = strings.TrimSpace(c.Params("id"))
	}
	if rawAsset != "" {
		parsed, err := uuid.Parse(rawAsset)
		if err != nil {
			return f, apperror.BadRequest("asset_id harus berupa UUID valid.")
		}
		f.AssetID = &parsed
	}
	if v := strings.TrimSpace(c.Query("status")); v != "" {
		if !oneOf(v, FindingStatusOpen, FindingStatusInProgress, FindingStatusResolved, FindingStatusAcceptedRisk, FindingStatusFalsePositive) {
			return f, apperror.BadRequest("Filter status tidak valid.")
		}
		f.Status = v
	}
	if v := strings.TrimSpace(c.Query("severity")); v != "" {
		if !oneOf(v, SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo) {
			return f, apperror.BadRequest("Filter severity tidak valid.")
		}
		f.Severity = v
	}
	if v := strings.TrimSpace(c.Query("category")); v != "" {
		if !oneOf(v, "access_control", "config", "supply_chain", "tls", "headers", "exposure", "auth", "integrity", "error_handling", "secret_leak", "log_anomaly", "judol", "cloaking", "redirect", "defacement", "vuln") {
			return f, apperror.BadRequest("Filter category tidak valid.")
		}
		f.Category = v
	}
	if v := strings.TrimSpace(c.Query("source")); v != "" {
		if !oneOf(v, SourceAutomated, SourceManual) {
			return f, apperror.BadRequest("Filter source tidak valid.")
		}
		f.Source = v
	}
	mode := strings.TrimSpace(c.Query("detection_mode"))
	if mode == "" {
		mode = strings.TrimSpace(c.Query("mode"))
	}
	if mode != "" {
		if !oneOf(mode, ModeBlackBox, ModeGreyBox, ModeWhiteBox) {
			return f, apperror.BadRequest("Filter detection_mode tidak valid.")
		}
		f.DetectionMode = mode
	}
	if v := strings.TrimSpace(c.Query("owasp_category")); v != "" {
		if !oneOf(v, "A01:2025", "A02:2025", "A03:2025", "A04:2025", "A05:2025", "A06:2025", "A07:2025", "A08:2025", "A09:2025", "A10:2025") {
			return f, apperror.BadRequest("Filter owasp_category tidak valid.")
		}
		f.OWASPCategory = v
	}
	f.RuleCode = strings.TrimSpace(c.Query("rule_code"))
	f.Search = strings.TrimSpace(c.Query("search"))
	return f, nil
}

func oneOf(val string, allowed ...string) bool {
	for _, a := range allowed {
		if val == a {
			return true
		}
	}
	return false
}
