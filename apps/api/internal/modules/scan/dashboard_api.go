package scan

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type DashboardAssetRow struct {
	ID                   uuid.UUID  `json:"id"`
	Name                 string     `json:"name"`
	Hostname             string     `json:"hostname"`
	VerificationStatus   string     `json:"verification_status"`
	HealthScore          *int       `json:"health_score"`
	LastScanAt           *time.Time `json:"last_scan_at"`
	OpenCriticalCount    int64      `json:"open_critical_count"`
	OpenHighCount        int64      `json:"open_high_count"`
	HasJudolIndicator    bool       `json:"has_judol_indicator"`
	HasCloakingIndicator bool       `json:"has_cloaking_indicator"`
}

type DashboardSummaryResponse struct {
	TotalAssets            int64               `json:"total_assets"`
	TotalOpenFindings      int64               `json:"total_open_findings"`
	OpenCriticalCount      int64               `json:"open_critical_count"`
	OpenHighCount          int64               `json:"open_high_count"`
	OpenJudolCloakingCount int64               `json:"open_judol_cloaking_count"`
	Assets                 []DashboardAssetRow `json:"assets"`
}

func (r *Repository) GetDashboardSummary(ctx context.Context, params pagination.Params) (DashboardSummaryResponse, int64, error) {
	var out DashboardSummaryResponse
	if err := r.db.WithContext(ctx).
		Raw("SELECT COUNT(*) FROM assets WHERE deleted_at IS NULL").
		Scan(&out.TotalAssets).Error; err != nil {
		return DashboardSummaryResponse{}, 0, fmt.Errorf("count dashboard assets: %w", err)
	}

	var globals struct {
		TotalOpen     int64
		OpenCritical  int64
		OpenHigh      int64
		JudolCloaking int64
	}
	if err := r.db.WithContext(ctx).Raw(`
		SELECT
			COUNT(*) AS total_open,
			COUNT(*) FILTER (WHERE f.severity = 'critical') AS open_critical,
			COUNT(*) FILTER (WHERE f.severity = 'high') AS open_high,
			COUNT(*) FILTER (WHERE f.category IN ('judol', 'cloaking', 'redirect', 'defacement')) AS judol_cloaking
		FROM findings f
		JOIN assets a ON a.id = f.asset_id AND a.deleted_at IS NULL
		WHERE f.status = 'open'`).Scan(&globals).Error; err != nil {
		return DashboardSummaryResponse{}, 0, fmt.Errorf("aggregate dashboard findings: %w", err)
	}
	out.TotalOpenFindings = globals.TotalOpen
	out.OpenCriticalCount = globals.OpenCritical
	out.OpenHighCount = globals.OpenHigh
	out.OpenJudolCloakingCount = globals.JudolCloaking

	rows := make([]DashboardAssetRow, 0)
	if err := r.db.WithContext(ctx).Raw(`
		SELECT
			a.id,
			a.name,
			a.hostname,
			a.verification_status::text AS verification_status,
			a.health_score,
			a.last_scan_at,
			COALESCE(agg.open_critical_count, 0) AS open_critical_count,
			COALESCE(agg.open_high_count, 0) AS open_high_count,
			COALESCE(agg.has_judol_indicator, false) AS has_judol_indicator,
			COALESCE(agg.has_cloaking_indicator, false) AS has_cloaking_indicator
		FROM assets a
		LEFT JOIN (
			SELECT
				f.asset_id,
				COUNT(*) FILTER (WHERE f.severity = 'critical') AS open_critical_count,
				COUNT(*) FILTER (WHERE f.severity = 'high') AS open_high_count,
				BOOL_OR(f.category IN ('judol', 'redirect')) AS has_judol_indicator,
				BOOL_OR(f.category IN ('cloaking', 'defacement')) AS has_cloaking_indicator
			FROM findings f
			WHERE f.status = 'open'
			GROUP BY f.asset_id
		) agg ON agg.asset_id = a.id
		WHERE a.deleted_at IS NULL
		ORDER BY
			COALESCE(agg.open_critical_count, 0) DESC,
			COALESCE(agg.open_high_count, 0) DESC,
			a.name ASC,
			a.id ASC
		LIMIT ? OFFSET ?`, params.PerPage, params.Offset()).Scan(&rows).Error; err != nil {
		return DashboardSummaryResponse{}, 0, fmt.Errorf("list dashboard assets: %w", err)
	}
	out.Assets = rows
	return out, out.TotalAssets, nil
}

func (s *Service) GetDashboardSummary(ctx context.Context, params pagination.Params) (DashboardSummaryResponse, int64, error) {
	summary, total, err := s.repo.GetDashboardSummary(ctx, params)
	if err != nil {
		return DashboardSummaryResponse{}, 0, apperror.Internal(err)
	}
	return summary, total, nil
}

func (h *Handler) GetDashboardSummary(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	summary, total, err := h.service.GetDashboardSummary(c.UserContext(), params)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Ringkasan dashboard berhasil diambil.", summary, params.Meta(total))
}
