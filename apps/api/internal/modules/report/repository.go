package report

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

var ErrNotFound = errors.New("record not found")

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) WithinTx(ctx context.Context, fn func(txRepo *Repository, tx *gorm.DB) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(&Repository{db: tx}, tx)
	})
}

func (r *Repository) GetAsset(ctx context.Context, assetID uuid.UUID) (AssetInfo, error) {
	var row AssetInfo
	tx := r.db.WithContext(ctx).
		Table("assets").
		Select("id, name, base_url, environment, app_stack, proxy_type, health_score").
		Where("id = ? AND deleted_at IS NULL", assetID).
		Limit(1).
		Scan(&row)
	if tx.Error != nil {
		return AssetInfo{}, tx.Error
	}
	if row.ID == uuid.Nil {
		return AssetInfo{}, ErrNotFound
	}
	return row, nil
}

func (r *Repository) ScanRunBelongsToAsset(ctx context.Context, assetID, scanRunID uuid.UUID) (bool, *int, error) {
	var row struct {
		ID          uuid.UUID `gorm:"column:id"`
		HealthScore *int      `gorm:"column:health_score"`
	}
	tx := r.db.WithContext(ctx).
		Table("scan_runs").
		Select("id, health_score").
		Where("id = ? AND asset_id = ?", scanRunID, assetID).
		Limit(1).
		Scan(&row)
	if tx.Error != nil {
		return false, nil, tx.Error
	}
	if row.ID == uuid.Nil {
		return false, nil, nil
	}
	return true, row.HealthScore, nil
}

func (r *Repository) ListFindings(ctx context.Context, assetID uuid.UUID) ([]FindingRow, error) {
	var rows []FindingRow
	err := r.db.WithContext(ctx).
		Table("findings").
		Select("id, rule_code, category, severity, status, detection_mode, owasp_category, title, summary_plain, impact_plain, remediation_steps, affected_url").
		Where("asset_id = ?", assetID).
		Order("CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, created_at DESC").
		Scan(&rows).Error
	return rows, err
}

func (r *Repository) GetLatestExecutiveSummary(ctx context.Context, assetID uuid.UUID, scanRunID *uuid.UUID) (string, error) {
	var row struct {
		SummaryPlain string `gorm:"column:summary_plain"`
	}
	q := r.db.WithContext(ctx).
		Table("ai_analyses aa").
		Select("aa.summary_plain").
		Joins("JOIN scan_runs sr ON sr.id = aa.scan_run_id").
		Where("sr.asset_id = ? AND aa.kind = 'executive_summary' AND aa.status = 'completed' AND aa.summary_plain IS NOT NULL AND btrim(aa.summary_plain) <> ''", assetID)
	if scanRunID != nil {
		q = q.Where("aa.scan_run_id = ?", *scanRunID)
	}
	tx := q.Order("COALESCE(aa.finished_at, aa.created_at) DESC").Limit(1).Scan(&row)
	if tx.Error != nil {
		return "", tx.Error
	}
	return row.SummaryPlain, nil
}

func (r *Repository) Create(ctx context.Context, rec Report) error {
	return r.db.WithContext(ctx).Omit("GeneratorName").Create(&rec).Error
}

func (r *Repository) ListByAsset(ctx context.Context, assetID uuid.UUID) ([]Report, error) {
	var rows []Report
	err := r.db.WithContext(ctx).
		Table("reports rp").
		Select("rp.id, rp.asset_id, rp.scan_run_id, rp.format, rp.title, rp.storage_key, rp.score_snapshot, rp.summary_snapshot, rp.generated_by, u.name AS generator_name, rp.created_at").
		Joins("LEFT JOIN users u ON u.id = rp.generated_by").
		Where("rp.asset_id = ?", assetID).
		Order("rp.created_at DESC").
		Scan(&rows).Error
	return rows, err
}

func (r *Repository) Get(ctx context.Context, assetID, reportID uuid.UUID) (Report, error) {
	var row Report
	tx := r.db.WithContext(ctx).
		Table("reports rp").
		Select("rp.id, rp.asset_id, rp.scan_run_id, rp.format, rp.title, rp.storage_key, rp.score_snapshot, rp.summary_snapshot, rp.generated_by, u.name AS generator_name, rp.created_at").
		Joins("LEFT JOIN users u ON u.id = rp.generated_by").
		Where("rp.id = ? AND rp.asset_id = ?", reportID, assetID).
		Limit(1).
		Scan(&row)
	if tx.Error != nil {
		return Report{}, tx.Error
	}
	if row.ID == uuid.Nil {
		return Report{}, ErrNotFound
	}
	return row, nil
}
