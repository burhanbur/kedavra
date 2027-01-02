package dependency

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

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

func (r *Repository) AssetExists(ctx context.Context, assetID uuid.UUID) (bool, error) {
	var cnt int64
	if err := r.db.WithContext(ctx).Table("assets").Where("id = ? AND deleted_at IS NULL", assetID).Count(&cnt).Error; err != nil {
		return false, err
	}
	return cnt > 0, nil
}

func (r *Repository) CreateScan(ctx context.Context, rec DependencyScan) error {
	return r.db.WithContext(ctx).Omit("UploaderName").Create(&rec).Error
}

func (r *Repository) ListScans(ctx context.Context, assetID uuid.UUID) ([]DependencyScan, error) {
	var rows []DependencyScan
	err := r.db.WithContext(ctx).
		Table("dependency_scans ds").
		Select("ds.id, ds.asset_id, ds.ecosystem, ds.manifest_name, ds.manifest_hash, ds.status, ds.total_packages, ds.vulnerable_count, ds.error_message, ds.uploaded_by, u.name AS uploader_name, ds.created_at, ds.finished_at").
		Joins("LEFT JOIN users u ON u.id = ds.uploaded_by").
		Where("ds.asset_id = ?", assetID).
		Order("ds.created_at DESC").
		Scan(&rows).Error
	return rows, err
}

func (r *Repository) GetScan(ctx context.Context, assetID, scanID uuid.UUID) (DependencyScan, error) {
	var row DependencyScan
	err := r.db.WithContext(ctx).
		Table("dependency_scans ds").
		Select("ds.id, ds.asset_id, ds.ecosystem, ds.manifest_name, ds.manifest_hash, ds.status, ds.total_packages, ds.vulnerable_count, ds.error_message, ds.uploaded_by, u.name AS uploader_name, ds.created_at, ds.finished_at").
		Joins("LEFT JOIN users u ON u.id = ds.uploaded_by").
		Where("ds.id = ? AND ds.asset_id = ?", scanID, assetID).
		Limit(1).
		Scan(&row).Error
	return row, err
}

func (r *Repository) UpsertSupplyChainFinding(ctx context.Context, assetID uuid.UUID, pkg Package, vuln Vulnerability, now time.Time) error {
	fpSum := sha256.Sum256([]byte("osv|" + pkg.Ecosystem + "|" + pkg.Name + "|" + pkg.Version + "|" + vuln.ID))
	fp := hex.EncodeToString(fpSum[:])

	ruleCode := "osv:" + vuln.ID
	if len(ruleCode) > 100 {
		ruleCode = ruleCode[:100]
	}
	title := fmt.Sprintf("Dependency rentan: %s@%s (%s)", pkg.Name, pkg.Version, vuln.ID)
	if len([]rune(title)) > 255 {
		title = string([]rune(title)[:255])
	}
	impact := "Komponen pihak ketiga yang rentan dapat membuka celah supply chain (OWASP A03:2025) bila tidak segera diperbarui."
	remediation := fmt.Sprintf("Perbarui paket %s dari versi %s ke versi aman yang sudah menambal %s, lalu unggah ulang manifest untuk verifikasi.", pkg.Name, pkg.Version, vuln.ID)
	evBytes, _ := json.Marshal(map[string]any{
		"ecosystem": pkg.Ecosystem,
		"package":   pkg.Name,
		"version":   pkg.Version,
		"vuln_id":   vuln.ID,
	})
	_ = evBytes // kept in finding location/title for Phase 3 lockfile audit without needing scan_runs FK

	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	return r.db.WithContext(ctx).Exec(`
		INSERT INTO findings (
			id, asset_id, fingerprint, rule_code, category, severity, status, source, detection_mode,
			owasp_category, title, summary_plain, impact_plain, remediation_steps,
			first_seen_at, last_seen_at, occurrence_count, created_at, updated_at
		)
		VALUES (?, ?, ?, ?, 'supply_chain', ?::severity_level, 'open', 'automated', 'white_box',
			'A03:2025', ?, ?, ?, ?,
			?, ?, 1, ?, ?)
		ON CONFLICT (asset_id, fingerprint) DO UPDATE SET
			last_seen_at = GREATEST(findings.last_seen_at, EXCLUDED.last_seen_at),
			detection_mode = CASE WHEN EXCLUDED.last_seen_at >= findings.last_seen_at THEN EXCLUDED.detection_mode ELSE findings.detection_mode END,
			updated_at = EXCLUDED.updated_at
	`, id, assetID, fp, ruleCode, vuln.Severity, title, vuln.Summary, impact, remediation, now, now, now, now).Error
}
