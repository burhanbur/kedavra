package scan

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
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

type DashboardTrendsFilter struct {
	Days        int
	Environment string
	AppStack    string
	AssetID     *uuid.UUID
}

type DashboardHealthPoint struct {
	Date           string `json:"date"`
	AvgHealthScore int    `json:"avg_health_score"`
	CompletedScans int64  `json:"completed_scans"`
	CriticalCount  int64  `json:"critical_count"`
	HighCount      int64  `json:"high_count"`
	MediumCount    int64  `json:"medium_count"`
}

type DashboardCountItem struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

type DashboardRiskAssetRow struct {
	ID                uuid.UUID  `json:"id"`
	Name              string     `json:"name"`
	Hostname          string     `json:"hostname"`
	Environment       string     `json:"environment"`
	AppStack          string     `json:"app_stack"`
	HealthScore       *int       `json:"health_score"`
	LastScanAt        *time.Time `json:"last_scan_at"`
	OpenCriticalCount int64      `json:"open_critical_count"`
	OpenHighCount     int64      `json:"open_high_count"`
	OpenTotalCount    int64      `json:"open_total_count"`
}

type DashboardAlertItem struct {
	ID           uuid.UUID  `json:"id"`
	ChannelName  string     `json:"channel_name"`
	ChannelType  string     `json:"channel_type"`
	AssetID      uuid.UUID  `json:"asset_id"`
	AssetName    string     `json:"asset_name"`
	ScanRunID    uuid.UUID  `json:"scan_run_id"`
	Status       string     `json:"status"`
	AttemptCount int        `json:"attempt_count"`
	LastError    *string    `json:"last_error"`
	SentAt       *time.Time `json:"sent_at"`
	CreatedAt    time.Time  `json:"created_at"`
}

// DashboardFindingTrendPoint aggregates open findings whose last_seen_at falls
// in one UTC calendar day bucket, broken down by severity and category.
type DashboardFindingTrendPoint struct {
	Date          string               `json:"date"`
	Total         int64                `json:"total"`
	CriticalCount int64                `json:"critical_count"`
	HighCount     int64                `json:"high_count"`
	MediumCount   int64                `json:"medium_count"`
	LowCount      int64                `json:"low_count"`
	InfoCount     int64                `json:"info_count"`
	ByCategory    []DashboardCountItem `json:"by_category"`
}

type DashboardTrendsResponse struct {
	Days               int                          `json:"days"`
	Environment        string                       `json:"environment"`
	AppStack           string                       `json:"app_stack"`
	AlertsAccessible   bool                         `json:"alerts_accessible"`
	HealthTrend        []DashboardHealthPoint       `json:"health_trend"`
	FindingsTrend      []DashboardFindingTrendPoint `json:"findings_trend"`
	FindingsBySeverity []DashboardCountItem         `json:"findings_by_severity"`
	FindingsByCategory []DashboardCountItem         `json:"findings_by_category"`
	RiskiestAssets     []DashboardRiskAssetRow      `json:"riskiest_assets"`
	RecentAlerts       []DashboardAlertItem         `json:"recent_alerts"`
}

var allowedTrendEnvironments = map[string]bool{
	"production":  true,
	"staging":     true,
	"development": true,
	"lab":         true,
}

var allowedTrendStacks = map[string]bool{
	"laravel":      true,
	"go_fiber":     true,
	"react":        true,
	"wordpress":    true,
	"ojs":          true,
	"codeigniter3": true,
	"express":      true,
	"other":        true,
}

func parseDashboardTrendsFilter(daysRaw, envRaw, stackRaw, assetIDRaw string) (DashboardTrendsFilter, error) {
	days := 30
	if trimmed := strings.TrimSpace(daysRaw); trimmed != "" {
		v, err := strconv.Atoi(trimmed)
		if err != nil || (v != 7 && v != 14 && v != 30 && v != 90) {
			return DashboardTrendsFilter{}, fmt.Errorf("parameter days harus bernilai 7, 14, 30, atau 90")
		}
		days = v
	}
	env := strings.ToLower(strings.TrimSpace(envRaw))
	if env != "" && !allowedTrendEnvironments[env] {
		return DashboardTrendsFilter{}, fmt.Errorf("parameter environment tidak valid")
	}
	stack := strings.ToLower(strings.TrimSpace(stackRaw))
	if stack != "" && !allowedTrendStacks[stack] {
		return DashboardTrendsFilter{}, fmt.Errorf("parameter app_stack tidak valid")
	}
	var assetID *uuid.UUID
	if trimmed := strings.TrimSpace(assetIDRaw); trimmed != "" {
		parsed, err := uuid.Parse(trimmed)
		if err != nil {
			return DashboardTrendsFilter{}, fmt.Errorf("parameter asset_id harus berupa UUID valid")
		}
		assetID = &parsed
	}
	return DashboardTrendsFilter{
		Days:        days,
		Environment: env,
		AppStack:    stack,
		AssetID:     assetID,
	}, nil
}

func buildTrendAssetPredicate(filter DashboardTrendsFilter) (string, []any) {
	clauses := []string{"a.deleted_at IS NULL"}
	args := make([]any, 0, 3)
	if filter.Environment != "" {
		clauses = append(clauses, "a.environment = ?")
		args = append(args, filter.Environment)
	}
	if filter.AppStack != "" {
		clauses = append(clauses, "a.app_stack = ?")
		args = append(args, filter.AppStack)
	}
	if filter.AssetID != nil {
		clauses = append(clauses, "a.id = ?")
		args = append(args, *filter.AssetID)
	}
	return strings.Join(clauses, " AND "), args
}

func (r *Repository) GetDashboardTrends(ctx context.Context, filter DashboardTrendsFilter, includeAlerts bool, now time.Time) (DashboardTrendsResponse, error) {
	cutoff := now.UTC().AddDate(0, 0, -filter.Days)
	assetWhere, assetArgs := buildTrendAssetPredicate(filter)

	out := DashboardTrendsResponse{
		Days:               filter.Days,
		Environment:        filter.Environment,
		AppStack:           filter.AppStack,
		AlertsAccessible:   includeAlerts,
		HealthTrend:        make([]DashboardHealthPoint, 0),
		FindingsTrend:      make([]DashboardFindingTrendPoint, 0),
		FindingsBySeverity: make([]DashboardCountItem, 0),
		FindingsByCategory: make([]DashboardCountItem, 0),
		RiskiestAssets:     make([]DashboardRiskAssetRow, 0),
		RecentAlerts:       make([]DashboardAlertItem, 0),
	}

	trendArgs := append([]any{cutoff}, assetArgs...)
	trendSQL := fmt.Sprintf(`
		SELECT
			TO_CHAR(sr.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS date,
			ROUND(AVG(sr.health_score))::int AS avg_health_score,
			COUNT(*) AS completed_scans,
			COALESCE(SUM(sr.critical_count), 0) AS critical_count,
			COALESCE(SUM(sr.high_count), 0) AS high_count,
			COALESCE(SUM(sr.medium_count), 0) AS medium_count
		FROM scan_runs sr
		JOIN assets a ON a.id = sr.asset_id
		WHERE sr.status = 'completed'
		  AND sr.health_score IS NOT NULL
		  AND sr.created_at >= ?
		  AND %s
		GROUP BY TO_CHAR(sr.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')
		ORDER BY date ASC`, assetWhere)
	if err := r.db.WithContext(ctx).Raw(trendSQL, trendArgs...).Scan(&out.HealthTrend).Error; err != nil {
		return DashboardTrendsResponse{}, fmt.Errorf("aggregate health trend: %w", err)
	}

	findingArgs := append([]any{cutoff}, assetArgs...)
	// Time-bucketed historical aggregation of open findings (by UTC day of last_seen_at) per severity and category.
	var bucketRows []struct {
		Date     string `gorm:"column:date"`
		Severity string `gorm:"column:severity"`
		Category string `gorm:"column:category"`
		Count    int64  `gorm:"column:count"`
	}
	bucketSQL := fmt.Sprintf(`
		SELECT
			TO_CHAR(f.last_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS date,
			f.severity::text AS severity,
			f.category::text AS category,
			COUNT(*) AS count
		FROM findings f
		JOIN assets a ON a.id = f.asset_id
		WHERE f.status = 'open'
		  AND f.last_seen_at >= ?
		  AND %s
		GROUP BY TO_CHAR(f.last_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD'), f.severity, f.category
		ORDER BY date ASC, f.category ASC`, assetWhere)
	if err := r.db.WithContext(ctx).Raw(bucketSQL, findingArgs...).Scan(&bucketRows).Error; err != nil {
		return DashboardTrendsResponse{}, fmt.Errorf("aggregate findings trend buckets: %w", err)
	}
	var bucketIndex = make(map[string]int)
	catTotals := make(map[string]map[string]int64)
	for _, br := range bucketRows {
		idx, exists := bucketIndex[br.Date]
		if !exists {
			idx = len(out.FindingsTrend)
			bucketIndex[br.Date] = idx
			out.FindingsTrend = append(out.FindingsTrend, DashboardFindingTrendPoint{
				Date:       br.Date,
				ByCategory: make([]DashboardCountItem, 0),
			})
			catTotals[br.Date] = make(map[string]int64)
		}
		pt := &out.FindingsTrend[idx]
		pt.Total += br.Count
		switch br.Severity {
		case "critical":
			pt.CriticalCount += br.Count
		case "high":
			pt.HighCount += br.Count
		case "medium":
			pt.MediumCount += br.Count
		case "low":
			pt.LowCount += br.Count
		default:
			pt.InfoCount += br.Count
		}
		catTotals[br.Date][br.Category] += br.Count
	}
	for i := range out.FindingsTrend {
		d := out.FindingsTrend[i].Date
		for cat, cnt := range catTotals[d] {
			out.FindingsTrend[i].ByCategory = append(out.FindingsTrend[i].ByCategory, DashboardCountItem{
				Key:   cat,
				Count: cnt,
			})
		}
		sort.Slice(out.FindingsTrend[i].ByCategory, func(a, b int) bool {
			ca := out.FindingsTrend[i].ByCategory[a]
			cb := out.FindingsTrend[i].ByCategory[b]
			if ca.Count != cb.Count {
				return ca.Count > cb.Count
			}
			return ca.Key < cb.Key
		})
	}

	sevSQL := fmt.Sprintf(`
		SELECT f.severity::text AS key, COUNT(*) AS count
		FROM findings f
		JOIN assets a ON a.id = f.asset_id
		WHERE f.status = 'open'
		  AND f.last_seen_at >= ?
		  AND %s
		GROUP BY f.severity
		ORDER BY CASE f.severity::text
			WHEN 'critical' THEN 1
			WHEN 'high' THEN 2
			WHEN 'medium' THEN 3
			WHEN 'low' THEN 4
			ELSE 5
		END`, assetWhere)
	if err := r.db.WithContext(ctx).Raw(sevSQL, findingArgs...).Scan(&out.FindingsBySeverity).Error; err != nil {
		return DashboardTrendsResponse{}, fmt.Errorf("aggregate findings by severity: %w", err)
	}

	catSQL := fmt.Sprintf(`
		SELECT f.category::text AS key, COUNT(*) AS count
		FROM findings f
		JOIN assets a ON a.id = f.asset_id
		WHERE f.status = 'open'
		  AND f.last_seen_at >= ?
		  AND %s
		GROUP BY f.category
		ORDER BY count DESC, key ASC`, assetWhere)
	if err := r.db.WithContext(ctx).Raw(catSQL, findingArgs...).Scan(&out.FindingsByCategory).Error; err != nil {
		return DashboardTrendsResponse{}, fmt.Errorf("aggregate findings by category: %w", err)
	}

	riskSQL := fmt.Sprintf(`
		SELECT
			a.id,
			a.name,
			a.hostname,
			a.environment::text AS environment,
			a.app_stack::text AS app_stack,
			a.health_score,
			a.last_scan_at,
			COALESCE(agg.open_critical_count, 0) AS open_critical_count,
			COALESCE(agg.open_high_count, 0) AS open_high_count,
			COALESCE(agg.open_total_count, 0) AS open_total_count
		FROM assets a
		LEFT JOIN (
			SELECT
				f.asset_id,
				COUNT(*) FILTER (WHERE f.severity = 'critical') AS open_critical_count,
				COUNT(*) FILTER (WHERE f.severity = 'high') AS open_high_count,
				COUNT(*) AS open_total_count
			FROM findings f
			WHERE f.status = 'open'
			  AND f.last_seen_at >= ?
			GROUP BY f.asset_id
		) agg ON agg.asset_id = a.id
		WHERE %s
		ORDER BY
			COALESCE(agg.open_critical_count, 0) DESC,
			COALESCE(agg.open_high_count, 0) DESC,
			COALESCE(a.health_score, -1) ASC,
			a.name ASC,
			a.id ASC
		LIMIT 10`, assetWhere)
	if err := r.db.WithContext(ctx).Raw(riskSQL, findingArgs...).Scan(&out.RiskiestAssets).Error; err != nil {
		return DashboardTrendsResponse{}, fmt.Errorf("list riskiest assets: %w", err)
	}

	if includeAlerts {
		alertArgs := append([]any{cutoff}, assetArgs...)
		alertSQL := fmt.Sprintf(`
			SELECT
				d.id,
				c.name AS channel_name,
				c.channel_type::text AS channel_type,
				a.id AS asset_id,
				a.name AS asset_name,
				d.scan_run_id,
				d.status::text AS status,
				d.attempt_count,
				d.last_error,
				d.sent_at,
				d.created_at
			FROM notification_deliveries d
			JOIN notification_channels c ON c.id = d.channel_id
			JOIN scan_runs sr ON sr.id = d.scan_run_id
			JOIN assets a ON a.id = sr.asset_id
			WHERE d.created_at >= ?
			  AND %s
			ORDER BY d.created_at DESC
			LIMIT 10`, assetWhere)
		if err := r.db.WithContext(ctx).Raw(alertSQL, alertArgs...).Scan(&out.RecentAlerts).Error; err != nil {
			return DashboardTrendsResponse{}, fmt.Errorf("list recent alerts: %w", err)
		}
	}

	return out, nil
}

func (s *Service) GetDashboardTrends(ctx context.Context, filter DashboardTrendsFilter, actorID uuid.UUID) (DashboardTrendsResponse, error) {
	includeAlerts := false
	if s.alertPermissionCheck != nil {
		allowed, err := s.alertPermissionCheck(ctx, actorID)
		if err != nil {
			return DashboardTrendsResponse{}, apperror.Internal(err)
		}
		includeAlerts = allowed
	}
	res, err := s.repo.GetDashboardTrends(ctx, filter, includeAlerts, s.now())
	if err != nil {
		return DashboardTrendsResponse{}, apperror.Internal(err)
	}
	return res, nil
}

func (h *Handler) GetDashboardTrends(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	filter, err := parseDashboardTrendsFilter(
		c.Query("days"),
		c.Query("environment"),
		c.Query("app_stack"),
		c.Query("asset_id"),
	)
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	trends, err := h.service.GetDashboardTrends(c.UserContext(), filter, actorID)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Tren keamanan dashboard berhasil diambil.", trends, nil)
}
