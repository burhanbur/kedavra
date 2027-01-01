package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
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

var (
	sha256HexPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dnsLabelPattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	numericTLDPattern = regexp.MustCompile(`^[0-9]+$`)
)

type CreateBaselineRequest struct {
	PagePath          string   `json:"page_path" validate:"omitempty,max=512"`
	ContentHash       string   `json:"content_hash" validate:"required,len=64"`
	Title             *string  `json:"title" validate:"omitempty,max=255"`
	ExternalDomains   []string `json:"external_domains" validate:"omitempty,max=50"`
	ScriptSources     []string `json:"script_sources" validate:"omitempty,max=50"`
	OutboundLinkCount int      `json:"outbound_link_count" validate:"min=0,max=100000"`
	Approve           bool     `json:"approve"`
}

type BaselineResponse struct {
	ID                uuid.UUID       `json:"id"`
	AssetID           uuid.UUID       `json:"asset_id"`
	PagePath          string          `json:"page_path"`
	ContentHash       string          `json:"content_hash"`
	Title             *string         `json:"title"`
	ExternalDomains   json.RawMessage `json:"external_domains"`
	ScriptSources     json.RawMessage `json:"script_sources"`
	OutboundLinkCount int             `json:"outbound_link_count"`
	IsApproved        bool            `json:"is_approved"`
	ApprovedBy        *uuid.UUID      `json:"approved_by"`
	ApprovedAt        *time.Time      `json:"approved_at"`
	CreatedAt         time.Time       `json:"created_at"`
}

func (r *Repository) ListPageBaselines(ctx context.Context, assetID uuid.UUID, pagePath string, isApproved *bool, params pagination.Params) ([]PageBaseline, int64, error) {
	q := r.db.WithContext(ctx).Model(&PageBaseline{}).Where("asset_id = ?", assetID)
	if pagePath != "" {
		q = q.Where("page_path = ?", pagePath)
	}
	if isApproved != nil {
		q = q.Where("is_approved = ?", *isApproved)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count page baselines: %w", err)
	}
	var rows []PageBaseline
	if err := q.Order("is_approved DESC, created_at DESC, id DESC").
		Limit(params.PerPage).
		Offset(params.Offset()).
		Find(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("list page baselines: %w", err)
	}
	return rows, total, nil
}

func (r *Repository) approvePageBaselineInTx(ctx context.Context, assetID, baselineID, approverID uuid.UUID, now time.Time) (PageBaseline, error) {
	var target PageBaseline
	if err := r.db.WithContext(ctx).
		Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("id = ? AND asset_id = ?", baselineID, assetID).
		First(&target).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return PageBaseline{}, ErrNotFound
		}
		return PageBaseline{}, fmt.Errorf("load baseline for approval: %w", err)
	}
	if err := r.db.WithContext(ctx).
		Model(&PageBaseline{}).
		Where("asset_id = ? AND page_path = ? AND is_approved = TRUE AND id <> ?", assetID, target.PagePath, baselineID).
		Updates(map[string]any{"is_approved": false}).Error; err != nil {
		return PageBaseline{}, fmt.Errorf("unapprove prior baseline: %w", err)
	}
	if err := r.db.WithContext(ctx).
		Model(&PageBaseline{}).
		Where("id = ? AND asset_id = ?", baselineID, assetID).
		Updates(map[string]any{
			"is_approved": true,
			"approved_by": approverID,
			"approved_at": now.UTC(),
		}).Error; err != nil {
		return PageBaseline{}, fmt.Errorf("approve baseline: %w", err)
	}
	var updated PageBaseline
	if err := r.db.WithContext(ctx).Where("id = ? AND asset_id = ?", baselineID, assetID).First(&updated).Error; err != nil {
		return PageBaseline{}, fmt.Errorf("reload approved baseline: %w", err)
	}
	return updated, nil
}

func validateBaselinePagePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/", nil
	}
	if strings.ContainsAny(p, "?#\r\n\t ") || strings.Contains(p, "://") {
		return "", fmt.Errorf("page_path tidak boleh mengandung query, fragment, spasi, atau skema URL")
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("page_path harus diawali '/'")
	}
	if len(p) > 512 {
		return "", fmt.Errorf("page_path maksimal 512 karakter")
	}
	parsed, err := url.ParseRequestURI(p)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("page_path harus berupa escaped path yang valid tanpa query atau fragment")
	}
	if parsed.EscapedPath() != p {
		return "", fmt.Errorf("page_path harus berupa escaped path yang valid")
	}
	return p, nil
}

func validateExternalHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" || strings.ContainsAny(h, "/?#:@*\\ \t\r\n") {
		return "", fmt.Errorf("external_domains harus berupa hostname yang valid")
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return "", fmt.Errorf("external_domains harus berupa hostname yang valid")
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("external_domains harus berupa domain lengkap yang valid")
	}
	for _, lbl := range labels {
		if !dnsLabelPattern.MatchString(lbl) {
			return "", fmt.Errorf("external_domains mengandung label hostname tidak valid")
		}
	}
	if numericTLDPattern.MatchString(labels[len(labels)-1]) {
		return "", fmt.Errorf("external_domains harus berupa hostname, bukan angka/IP")
	}
	return h, nil
}

func (s *Service) ListBaselines(ctx context.Context, rawAssetID, pagePath string, isApproved *bool, params pagination.Params) ([]BaselineResponse, int64, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(rawAssetID))
	if err != nil {
		return nil, 0, apperror.BadRequest("ID website tidak valid.")
	}
	validatedPath := ""
	if strings.TrimSpace(pagePath) != "" {
		var pErr error
		validatedPath, pErr = validateBaselinePagePath(pagePath)
		if pErr != nil {
			return nil, 0, apperror.BadRequest(pErr.Error())
		}
	}
	if _, err := s.repo.GetAssetTarget(ctx, assetID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, 0, apperror.NotFound("Website tidak ditemukan.")
		}
		return nil, 0, apperror.Internal(err)
	}
	rows, total, err := s.repo.ListPageBaselines(ctx, assetID, validatedPath, isApproved, params)
	if err != nil {
		return nil, 0, apperror.Internal(err)
	}
	out := make([]BaselineResponse, 0, len(rows))
	for _, b := range rows {
		out = append(out, toBaselineResponse(b))
	}
	return out, total, nil
}

func (s *Service) CreateBaseline(ctx context.Context, rawAssetID string, req CreateBaselineRequest, actorID uuid.UUID, ip string) (BaselineResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(rawAssetID))
	if err != nil {
		return BaselineResponse{}, apperror.BadRequest("ID website tidak valid.")
	}
	hash := strings.ToLower(strings.TrimSpace(req.ContentHash))
	if !sha256HexPattern.MatchString(hash) {
		return BaselineResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "content_hash harus berupa SHA-256 hex 64 karakter.", nil)
	}
	if _, err := s.repo.GetAssetTarget(ctx, assetID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return BaselineResponse{}, apperror.NotFound("Website tidak ditemukan.")
		}
		return BaselineResponse{}, apperror.Internal(err)
	}

	pagePath, pErr := validateBaselinePagePath(req.PagePath)
	if pErr != nil {
		return BaselineResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, pErr.Error(), nil)
	}
	domSet := make(map[string]struct{}, len(req.ExternalDomains))
	for _, d := range req.ExternalDomains {
		host, hErr := validateExternalHostname(d)
		if hErr != nil {
			return BaselineResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, hErr.Error(), nil)
		}
		domSet[host] = struct{}{}
	}
	scrSet := make(map[string]struct{}, len(req.ScriptSources))
	for _, sc := range req.ScriptSources {
		if safeOrigin := redactResourceOrigin(sc); safeOrigin != "" {
			scrSet[safeOrigin] = struct{}{}
		}
	}
	domJSON, _ := json.Marshal(sortedLimitedKeys(domSet, 50))
	scrJSON, _ := json.Marshal(sortedLimitedKeys(scrSet, 50))

	var titlePtr *string
	if req.Title != nil {
		trimmed := sanitizePlainText(*req.Title, 255)
		if trimmed != "" {
			titlePtr = &trimmed
		}
	}

	id, idErr := uuid.NewV7()
	if idErr != nil {
		return BaselineResponse{}, apperror.Internal(idErr)
	}
	now := s.now()

	var saved PageBaseline
	txErr := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		created, cErr := txRepo.CreatePageBaseline(ctx, PageBaseline{
			ID:                id,
			AssetID:           assetID,
			PagePath:          pagePath,
			ContentHash:       hash,
			Title:             titlePtr,
			ExternalDomains:   domJSON,
			ScriptSources:     scrJSON,
			OutboundLinkCount: req.OutboundLinkCount,
			IsApproved:        false,
			CreatedAt:         now,
		})
		if cErr != nil {
			return cErr
		}
		action := "baseline.created"
		if req.Approve {
			created, cErr = txRepo.approvePageBaselineInTx(ctx, assetID, created.ID, actorID, now)
			if cErr != nil {
				return cErr
			}
			action = "baseline.approved"
		}
		saved = created
		bid := saved.ID
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       action,
			ResourceType: "page_baseline",
			ResourceID:   &bid,
			IPAddress:    ip,
			Metadata: map[string]any{
				"is_approved": saved.IsApproved,
			},
		})
	})
	if txErr != nil {
		return BaselineResponse{}, apperror.Internal(txErr)
	}
	return toBaselineResponse(saved), nil
}

func (s *Service) ApproveBaseline(ctx context.Context, rawAssetID, rawBaselineID string, actorID uuid.UUID, ip string) (BaselineResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(rawAssetID))
	if err != nil {
		return BaselineResponse{}, apperror.BadRequest("ID website tidak valid.")
	}
	baselineID, err := uuid.Parse(strings.TrimSpace(rawBaselineID))
	if err != nil {
		return BaselineResponse{}, apperror.BadRequest("ID baseline tidak valid.")
	}
	var updated PageBaseline
	txErr := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		row, aErr := txRepo.approvePageBaselineInTx(ctx, assetID, baselineID, actorID, s.now())
		if aErr != nil {
			return aErr
		}
		updated = row
		bid := row.ID
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "baseline.approved",
			ResourceType: "page_baseline",
			ResourceID:   &bid,
			IPAddress:    ip,
			Metadata: map[string]any{
				"is_approved": true,
			},
		})
	})
	if txErr != nil {
		if errors.Is(txErr, ErrNotFound) {
			return BaselineResponse{}, apperror.NotFound("Baseline tidak ditemukan untuk website ini.")
		}
		return BaselineResponse{}, apperror.Internal(txErr)
	}
	return toBaselineResponse(updated), nil
}

func toBaselineResponse(b PageBaseline) BaselineResponse {
	doms := b.ExternalDomains
	if len(doms) == 0 {
		doms = json.RawMessage(`[]`)
	}
	scrs := b.ScriptSources
	if len(scrs) == 0 {
		scrs = json.RawMessage(`[]`)
	}
	return BaselineResponse{
		ID:                b.ID,
		AssetID:           b.AssetID,
		PagePath:          b.PagePath,
		ContentHash:       b.ContentHash,
		Title:             b.Title,
		ExternalDomains:   doms,
		ScriptSources:     scrs,
		OutboundLinkCount: b.OutboundLinkCount,
		IsApproved:        b.IsApproved,
		ApprovedBy:        b.ApprovedBy,
		ApprovedAt:        b.ApprovedAt,
		CreatedAt:         b.CreatedAt,
	}
}

func (h *Handler) ListBaselines(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	var isApproved *bool
	if raw := strings.TrimSpace(c.Query("is_approved")); raw != "" {
		switch strings.ToLower(raw) {
		case "true":
			v := true
			isApproved = &v
		case "false":
			v := false
			isApproved = &v
		default:
			return apperror.BadRequest("Filter is_approved harus true atau false.")
		}
	}
	items, total, err := h.service.ListBaselines(c.UserContext(), c.Params("id"), c.Query("page_path"), isApproved, params)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Riwayat baseline berhasil diambil.", items, params.Meta(total))
}

func (h *Handler) CreateBaseline(c *fiber.Ctx) error {
	var req CreateBaselineRequest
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
	item, err := h.service.CreateBaseline(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Baseline berhasil disimpan.", item, nil)
}

func (h *Handler) ApproveBaseline(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	item, err := h.service.ApproveBaseline(c.UserContext(), c.Params("id"), c.Params("baselineId"), actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Baseline berhasil disetujui.", item, nil)
}
