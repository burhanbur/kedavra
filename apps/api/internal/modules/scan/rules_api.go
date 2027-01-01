package scan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"regexp/syntax"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type KeywordRuleFilter struct {
	Category  string
	MatchType string
	IsActive  *bool
	Search    string
}

type CreateKeywordRuleRequest struct {
	Keyword   string `json:"keyword" validate:"required,min=2,max=150"`
	MatchType string `json:"match_type" validate:"required,oneof=substring word regex"`
	Category  string `json:"category" validate:"required,oneof=judol slot togel spam phishing"`
	Weight    int    `json:"weight" validate:"required,min=1,max=100"`
	IsActive  *bool  `json:"is_active"`
}

type UpdateKeywordRuleRequest struct {
	Keyword   *string `json:"keyword" validate:"omitempty,min=2,max=150"`
	MatchType *string `json:"match_type" validate:"omitempty,oneof=substring word regex"`
	Category  *string `json:"category" validate:"omitempty,oneof=judol slot togel spam phishing"`
	Weight    *int    `json:"weight" validate:"omitempty,min=1,max=100"`
	IsActive  *bool   `json:"is_active"`
}

type KeywordRuleResponse struct {
	ID        uuid.UUID  `json:"id"`
	Keyword   string     `json:"keyword"`
	MatchType string     `json:"match_type"`
	Category  string     `json:"category"`
	Weight    int        `json:"weight"`
	IsActive  bool       `json:"is_active"`
	CreatedBy *uuid.UUID `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// ValidateSafeKeywordRegex rejects invalid syntax, nested quantifiers (ReDoS risk across engines),
// overly long patterns, and overly broad match-everything regexes.
func ValidateSafeKeywordRegex(pattern string) error {
	p := strings.TrimSpace(pattern)
	if len(p) < 2 || len(p) > maxKeywordRegexLen {
		return fmt.Errorf("pola regex harus berukuran 2-%d karakter", maxKeywordRegexLen)
	}
	parsed, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return fmt.Errorf("pola regex tidak valid")
	}
	if hasNestedQuantifier(parsed, false) {
		return fmt.Errorf("pola regex mengandung quantifier bertingkat yang berisiko ReDoS")
	}
	compiled, err := regexp.Compile(p)
	if err != nil {
		return fmt.Errorf("pola regex gagal dikompilasi")
	}
	if compiled.MatchString("") && compiled.MatchString("abc123") {
		return fmt.Errorf("pola regex terlalu luas karena cocok dengan teks kosong")
	}
	return nil
}

func hasNestedQuantifier(node *syntax.Regexp, inRepeat bool) bool {
	if node == nil {
		return false
	}
	isRepeat := node.Op == syntax.OpStar || node.Op == syntax.OpPlus || (node.Op == syntax.OpRepeat && (node.Max < 0 || node.Max > 1))
	if isRepeat && inRepeat {
		return true
	}
	nextInRepeat := inRepeat || isRepeat
	for _, sub := range node.Sub {
		if hasNestedQuantifier(sub, nextInRepeat) {
			return true
		}
	}
	return false
}

func (r *Repository) ListKeywordRules(ctx context.Context, filter KeywordRuleFilter, params pagination.Params) ([]KeywordRule, int64, error) {
	q := r.db.WithContext(ctx).Model(&KeywordRule{})
	if filter.Category != "" {
		q = q.Where("category = ?", filter.Category)
	}
	if filter.MatchType != "" {
		q = q.Where("match_type = ?", filter.MatchType)
	}
	if filter.IsActive != nil {
		q = q.Where("is_active = ?", *filter.IsActive)
	}
	if filter.Search != "" {
		q = q.Where("keyword ILIKE ?", "%"+strings.TrimSpace(filter.Search)+"%")
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count keyword rules: %w", err)
	}
	var rows []KeywordRule
	if err := q.Order("weight DESC, keyword ASC, id DESC").
		Limit(params.PerPage).
		Offset(params.Offset()).
		Find(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("list keyword rules: %w", err)
	}
	return rows, total, nil
}

func (r *Repository) GetKeywordRuleByID(ctx context.Context, id uuid.UUID) (KeywordRule, error) {
	var row KeywordRule
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return KeywordRule{}, ErrNotFound
		}
		return KeywordRule{}, fmt.Errorf("get keyword rule: %w", err)
	}
	return row, nil
}

func (r *Repository) GetKeywordRuleForUpdate(ctx context.Context, id uuid.UUID) (KeywordRule, error) {
	var row KeywordRule
	if err := r.db.WithContext(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", id).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return KeywordRule{}, ErrNotFound
		}
		return KeywordRule{}, fmt.Errorf("lock keyword rule: %w", err)
	}
	return row, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (s *Service) ListKeywordRules(ctx context.Context, filter KeywordRuleFilter, params pagination.Params) ([]KeywordRuleResponse, int64, error) {
	rows, total, err := s.repo.ListKeywordRules(ctx, filter, params)
	if err != nil {
		return nil, 0, apperror.Internal(err)
	}
	out := make([]KeywordRuleResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, toKeywordRuleResponse(r))
	}
	return out, total, nil
}

func (s *Service) GetKeywordRule(ctx context.Context, rawID string) (KeywordRuleResponse, error) {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		return KeywordRuleResponse{}, apperror.BadRequest("ID aturan keyword tidak valid.")
	}
	row, err := s.repo.GetKeywordRuleByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return KeywordRuleResponse{}, apperror.NotFound("Aturan keyword tidak ditemukan.")
		}
		return KeywordRuleResponse{}, apperror.Internal(err)
	}
	return toKeywordRuleResponse(row), nil
}

func normalizeKeywordRuleValue(raw, matchType string) string {
	trimmed := strings.TrimSpace(raw)
	if matchType == MatchRegex {
		return trimmed
	}
	return strings.ToLower(trimmed)
}

func (s *Service) CreateKeywordRule(ctx context.Context, req CreateKeywordRuleRequest, actorID uuid.UUID, ip string) (KeywordRuleResponse, error) {
	keyword := normalizeKeywordRuleValue(req.Keyword, req.MatchType)
	if len(keyword) < 2 {
		return KeywordRuleResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Keyword minimal 2 karakter.", nil)
	}
	if req.MatchType == MatchRegex {
		if rErr := ValidateSafeKeywordRegex(keyword); rErr != nil {
			return KeywordRuleResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, rErr.Error(), nil)
		}
	}
	isActive := true
	if req.IsActive != nil {
		isActive = *req.IsActive
	}
	id, idErr := uuid.NewV7()
	if idErr != nil {
		return KeywordRuleResponse{}, apperror.Internal(idErr)
	}
	now := s.now()
	var created KeywordRule
	txErr := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		row := KeywordRule{
			ID:        id,
			Keyword:   keyword,
			MatchType: req.MatchType,
			Category:  req.Category,
			Weight:    req.Weight,
			IsActive:  isActive,
			CreatedBy: &actorID,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := txRepo.db.WithContext(ctx).Create(&row).Error; err != nil {
			if isUniqueViolation(err) {
				return apperror.New(http.StatusConflict, apperror.CodeConflict, "Aturan keyword dengan kombinasi tersebut sudah ada.", nil)
			}
			return fmt.Errorf("create keyword rule: %w", err)
		}
		created = row
		rid := row.ID
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "keyword_rule.created",
			ResourceType: "keyword_rule",
			ResourceID:   &rid,
			IPAddress:    ip,
			Metadata: map[string]any{
				"is_active": row.IsActive,
			},
		})
	})
	if txErr != nil {
		var appErr *apperror.Error
		if errors.As(txErr, &appErr) {
			return KeywordRuleResponse{}, appErr
		}
		return KeywordRuleResponse{}, apperror.Internal(txErr)
	}
	return toKeywordRuleResponse(created), nil
}

func (s *Service) UpdateKeywordRule(ctx context.Context, rawID string, req UpdateKeywordRuleRequest, actorID uuid.UUID, ip string) (KeywordRuleResponse, error) {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		return KeywordRuleResponse{}, apperror.BadRequest("ID aturan keyword tidak valid.")
	}
	var updated KeywordRule
	txErr := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		locked, lErr := txRepo.GetKeywordRuleForUpdate(ctx, id)
		if lErr != nil {
			return lErr
		}
		if req.Keyword != nil {
			locked.Keyword = *req.Keyword
		}
		if req.MatchType != nil {
			locked.MatchType = *req.MatchType
		}
		locked.Keyword = normalizeKeywordRuleValue(locked.Keyword, locked.MatchType)
		if req.Category != nil {
			locked.Category = *req.Category
		}
		if req.Weight != nil {
			locked.Weight = *req.Weight
		}
		if req.IsActive != nil {
			locked.IsActive = *req.IsActive
		}
		if len(locked.Keyword) < 2 {
			return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Keyword minimal 2 karakter.", nil)
		}
		if locked.MatchType == MatchRegex {
			if rErr := ValidateSafeKeywordRegex(locked.Keyword); rErr != nil {
				return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, rErr.Error(), nil)
			}
		}
		locked.UpdatedAt = s.now()
		if err := txRepo.db.WithContext(ctx).Model(&KeywordRule{}).Where("id = ?", locked.ID).Updates(map[string]any{
			"keyword":    locked.Keyword,
			"match_type": locked.MatchType,
			"category":   locked.Category,
			"weight":     locked.Weight,
			"is_active":  locked.IsActive,
			"updated_at": locked.UpdatedAt,
		}).Error; err != nil {
			if isUniqueViolation(err) {
				return apperror.New(http.StatusConflict, apperror.CodeConflict, "Aturan keyword dengan kombinasi tersebut sudah ada.", nil)
			}
			return fmt.Errorf("update keyword rule: %w", err)
		}
		updated = locked
		rid := locked.ID
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "keyword_rule.updated",
			ResourceType: "keyword_rule",
			ResourceID:   &rid,
			IPAddress:    ip,
			Metadata: map[string]any{
				"is_active": locked.IsActive,
			},
		})
	})
	if txErr != nil {
		if errors.Is(txErr, ErrNotFound) {
			return KeywordRuleResponse{}, apperror.NotFound("Aturan keyword tidak ditemukan.")
		}
		var appErr *apperror.Error
		if errors.As(txErr, &appErr) {
			return KeywordRuleResponse{}, appErr
		}
		return KeywordRuleResponse{}, apperror.Internal(txErr)
	}
	return toKeywordRuleResponse(updated), nil
}

func (s *Service) DeleteKeywordRule(ctx context.Context, rawID string, actorID uuid.UUID, ip string) error {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		return apperror.BadRequest("ID aturan keyword tidak valid.")
	}
	txErr := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		locked, lErr := txRepo.GetKeywordRuleForUpdate(ctx, id)
		if lErr != nil {
			return lErr
		}
		if err := txRepo.db.WithContext(ctx).Delete(&KeywordRule{}, "id = ?", locked.ID).Error; err != nil {
			return fmt.Errorf("delete keyword rule: %w", err)
		}
		rid := locked.ID
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "keyword_rule.deleted",
			ResourceType: "keyword_rule",
			ResourceID:   &rid,
			IPAddress:    ip,
			Metadata: map[string]any{
				"is_active": false,
			},
		})
	})
	if txErr != nil {
		if errors.Is(txErr, ErrNotFound) {
			return apperror.NotFound("Aturan keyword tidak ditemukan.")
		}
		return apperror.Internal(txErr)
	}
	return nil
}

func toKeywordRuleResponse(r KeywordRule) KeywordRuleResponse {
	return KeywordRuleResponse{
		ID:        r.ID,
		Keyword:   r.Keyword,
		MatchType: r.MatchType,
		Category:  r.Category,
		Weight:    r.Weight,
		IsActive:  r.IsActive,
		CreatedBy: r.CreatedBy,
		CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt,
	}
}

func (h *Handler) ListKeywordRules(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	filter := KeywordRuleFilter{Search: strings.TrimSpace(c.Query("search"))}
	if v := strings.TrimSpace(c.Query("category")); v != "" {
		if !oneOf(v, KeywordCategoryJudol, KeywordCategorySlot, KeywordCategoryTogel, KeywordCategorySpam, KeywordCategoryPhishing) {
			return apperror.BadRequest("Filter category tidak valid.")
		}
		filter.Category = v
	}
	if v := strings.TrimSpace(c.Query("match_type")); v != "" {
		if !oneOf(v, MatchSubstring, MatchWord, MatchRegex) {
			return apperror.BadRequest("Filter match_type tidak valid.")
		}
		filter.MatchType = v
	}
	if v := strings.TrimSpace(c.Query("is_active")); v != "" {
		switch strings.ToLower(v) {
		case "true":
			b := true
			filter.IsActive = &b
		case "false":
			b := false
			filter.IsActive = &b
		default:
			return apperror.BadRequest("Filter is_active harus true atau false.")
		}
	}
	items, total, err := h.service.ListKeywordRules(c.UserContext(), filter, params)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar aturan keyword berhasil diambil.", items, params.Meta(total))
}

func (h *Handler) GetKeywordRule(c *fiber.Ctx) error {
	item, err := h.service.GetKeywordRule(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Detail aturan keyword berhasil diambil.", item, nil)
}

func (h *Handler) CreateKeywordRule(c *fiber.Ctx) error {
	var req CreateKeywordRuleRequest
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
	item, err := h.service.CreateKeywordRule(c.UserContext(), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Aturan keyword berhasil dibuat.", item, nil)
}

func (h *Handler) UpdateKeywordRule(c *fiber.Ctx) error {
	var req UpdateKeywordRuleRequest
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
	item, err := h.service.UpdateKeywordRule(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Aturan keyword berhasil diperbarui.", item, nil)
}

func (h *Handler) DeleteKeywordRule(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	if err := h.service.DeleteKeywordRule(c.UserContext(), c.Params("id"), actorID, c.IP()); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Aturan keyword berhasil dihapus.", nil, nil)
}
