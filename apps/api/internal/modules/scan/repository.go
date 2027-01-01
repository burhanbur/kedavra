package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrNotFound             = errors.New("scan record not found")
	ErrScanRunAssetMismatch = errors.New("scan run does not belong to finding asset")
	ErrActiveScanExists     = errors.New("active scan already exists for asset")
	ErrScanNotCancellable   = errors.New("scan run is no longer cancellable")
)

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) WithinTx(ctx context.Context, fn func(txRepo *Repository) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(NewRepository(tx))
	})
}

func (r *Repository) CreateScanRun(ctx context.Context, run ScanRun) (ScanRun, error) {
	if err := r.db.WithContext(ctx).Create(&run).Error; err != nil {
		return ScanRun{}, fmt.Errorf("create scan run: %w", err)
	}
	return run, nil
}

func (r *Repository) GetScanRunByID(ctx context.Context, id uuid.UUID) (ScanRun, error) {
	var run ScanRun
	err := r.db.WithContext(ctx).Where("id = ?", id).First(&run).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ScanRun{}, ErrNotFound
	}
	if err != nil {
		return ScanRun{}, fmt.Errorf("get scan run: %w", err)
	}
	return run, nil
}

func (r *Repository) UpdateScanRun(ctx context.Context, run ScanRun) error {
	result := r.db.WithContext(ctx).Model(&ScanRun{}).
		Where("id = ? AND status IN ?", run.ID, []string{RunStatusQueued, RunStatusRunning}).
		Updates(map[string]any{
			"status":         run.Status,
			"resolved_ip":    run.ResolvedIP,
			"health_score":   run.HealthScore,
			"critical_count": run.CriticalCount,
			"high_count":     run.HighCount,
			"medium_count":   run.MediumCount,
			"low_count":      run.LowCount,
			"info_count":     run.InfoCount,
			"error_message":  run.ErrorMessage,
			"started_at":     run.StartedAt,
			"finished_at":    run.FinishedAt,
		})
	if result.Error != nil {
		return fmt.Errorf("update scan run: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) UpsertScanCheck(ctx context.Context, check ScanCheck) (ScanCheck, error) {
	if len(check.Details) == 0 {
		check.Details = json.RawMessage(`{}`)
	}
	if err := r.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "scan_run_id"}, {Name: "check_key"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"status",
			"duration_ms",
			"summary",
			"details",
		}),
	}).Create(&check).Error; err != nil {
		return ScanCheck{}, fmt.Errorf("upsert scan check: %w", err)
	}
	var out ScanCheck
	if err := r.db.WithContext(ctx).
		Where("scan_run_id = ? AND check_key = ?", check.ScanRunID, check.CheckKey).
		First(&out).Error; err != nil {
		return ScanCheck{}, fmt.Errorf("reload scan check: %w", err)
	}
	return out, nil
}

// UpsertFindingInput supplies a deduplicated finding candidate and its redacted occurrence evidence.
type UpsertFindingInput struct {
	AssetID          uuid.UUID
	ScanRunID        uuid.UUID
	CheckKey         string
	RuleCode         string
	Category         string
	Severity         string
	Source           string
	DetectionMode    string
	Title            string
	SummaryPlain     string
	ImpactPlain      string
	RemediationSteps string
	OWASPCategory    *string
	CWEID            *string
	AffectedURL      *string
	Location         string
	EvidenceRedacted json.RawMessage
	DetectedAt       time.Time
}

// UpsertFindingAndOccurrence deduplicates findings by (asset_id, fingerprint) and links
// one finding_occurrences row per (finding_id, scan_run_id). Retrying the same scan_run_id
// is idempotent and does not inflate occurrence_count; triaged finding statuses are preserved.
func (r *Repository) UpsertFindingAndOccurrence(ctx context.Context, input UpsertFindingInput) (Finding, bool, error) {
	var canonical Finding
	var createdNewFinding bool

	err := r.WithinTx(ctx, func(txRepo *Repository) error {
		var innerErr error
		canonical, createdNewFinding, innerErr = txRepo.upsertFindingAndOccurrence(ctx, input)
		return innerErr
	})
	if err != nil {
		return Finding{}, false, err
	}
	return canonical, createdNewFinding, nil
}

func (r *Repository) upsertFindingAndOccurrence(ctx context.Context, input UpsertFindingInput) (Finding, bool, error) {
	txRepo := r
	var canonical Finding
	var createdNewFinding bool
	err := func() error {
		now := input.DetectedAt.UTC()
		if now.IsZero() {
			now = time.Now().UTC()
		}
		source := input.Source
		if source == "" {
			source = SourceAutomated
		}
		mode := input.DetectionMode
		if mode == "" {
			mode = ModeBlackBox
		}
		evidence := input.EvidenceRedacted
		if len(evidence) == 0 {
			evidence = json.RawMessage(`{}`)
		}
		var run ScanRun
		if err := txRepo.db.WithContext(ctx).
			Select("id, asset_id").
			Where("id = ?", input.ScanRunID).
			First(&run).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("load scan run for finding: %w", err)
		}
		if run.AssetID != input.AssetID {
			return ErrScanRunAssetMismatch
		}

		fp := FindingFingerprint(input.AssetID, input.RuleCode, input.Location)

		newFindingID, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("generate finding ID: %w", err)
		}
		candidate := Finding{
			ID:               newFindingID,
			AssetID:          input.AssetID,
			Fingerprint:      fp,
			RuleCode:         input.RuleCode,
			Category:         input.Category,
			Severity:         input.Severity,
			Status:           FindingStatusOpen,
			Source:           source,
			DetectionMode:    mode,
			Title:            input.Title,
			SummaryPlain:     input.SummaryPlain,
			ImpactPlain:      input.ImpactPlain,
			RemediationSteps: input.RemediationSteps,
			OWASPCategory:    input.OWASPCategory,
			CWEID:            input.CWEID,
			AffectedURL:      input.AffectedURL,
			OccurrenceCount:  1,
			FirstSeenAt:      now,
			LastSeenAt:       now,
			CreatedAt:        now,
			UpdatedAt:        now,
		}

		res := txRepo.db.WithContext(ctx).
			Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "asset_id"}, {Name: "fingerprint"}},
				DoNothing: true,
			}).
			Create(&candidate)
		if res.Error != nil {
			return fmt.Errorf("insert finding: %w", res.Error)
		}
		createdNewFinding = res.RowsAffected == 1

		if err := txRepo.db.WithContext(ctx).
			Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("asset_id = ? AND fingerprint = ?", input.AssetID, fp).
			First(&canonical).Error; err != nil {
			return fmt.Errorf("load canonical finding: %w", err)
		}

		occID, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("generate occurrence ID: %w", err)
		}
		occ := FindingOccurrence{
			ID:               occID,
			FindingID:        canonical.ID,
			ScanRunID:        input.ScanRunID,
			CheckKey:         input.CheckKey,
			EvidenceRedacted: evidence,
			DetectedAt:       now,
		}
		occRes := txRepo.db.WithContext(ctx).
			Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "finding_id"}, {Name: "scan_run_id"}},
				DoNothing: true,
			}).
			Create(&occ)
		if occRes.Error != nil {
			return fmt.Errorf("insert finding occurrence: %w", occRes.Error)
		}

		if !createdNewFinding {
			if occRes.RowsAffected == 0 {
				// Duplicate occurrence retry for the same (finding_id, scan_run_id): strict no-op.
				return nil
			}
			updates := map[string]any{
				"occurrence_count": gorm.Expr("occurrence_count + 1"),
				"updated_at":       time.Now().UTC(),
			}
			if now.After(canonical.LastSeenAt) {
				updates["last_seen_at"] = now
				updates["detection_mode"] = mode
			}
			if err := txRepo.db.WithContext(ctx).
				Model(&Finding{}).
				Where("id = ?", canonical.ID).
				Updates(updates).Error; err != nil {
				return fmt.Errorf("update deduplicated finding: %w", err)
			}
			if err := txRepo.db.WithContext(ctx).
				Where("id = ?", canonical.ID).
				First(&canonical).Error; err != nil {
				return fmt.Errorf("reload deduplicated finding: %w", err)
			}
		}
		return nil
	}()
	if err != nil {
		return Finding{}, false, err
	}
	return canonical, createdNewFinding, nil
}

func (r *Repository) ListFindingsByAsset(ctx context.Context, assetID uuid.UUID) ([]Finding, error) {
	var rows []Finding
	if err := r.db.WithContext(ctx).
		Where("asset_id = ?", assetID).
		Order("last_seen_at DESC, id DESC").
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	return rows, nil
}

func (r *Repository) CreatePageBaseline(ctx context.Context, baseline PageBaseline) (PageBaseline, error) {
	if len(baseline.ExternalDomains) == 0 {
		baseline.ExternalDomains = json.RawMessage(`[]`)
	}
	if len(baseline.ScriptSources) == 0 {
		baseline.ScriptSources = json.RawMessage(`[]`)
	}
	if baseline.PagePath == "" {
		baseline.PagePath = "/"
	}
	if err := r.db.WithContext(ctx).Create(&baseline).Error; err != nil {
		return PageBaseline{}, fmt.Errorf("create page baseline: %w", err)
	}
	return baseline, nil
}

// ApprovePageBaseline atomically unapproves any existing active baseline for the same
// (asset_id, page_path) and marks targetID as the sole approved baseline.
func (r *Repository) ApprovePageBaseline(ctx context.Context, assetID, baselineID, approverID uuid.UUID, now time.Time) (PageBaseline, error) {
	var updated PageBaseline
	err := r.WithinTx(ctx, func(txRepo *Repository) error {
		var target PageBaseline
		if err := txRepo.db.WithContext(ctx).
			Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND asset_id = ?", baselineID, assetID).
			First(&target).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("load baseline for approval: %w", err)
		}

		if err := txRepo.db.WithContext(ctx).
			Model(&PageBaseline{}).
			Where("asset_id = ? AND page_path = ? AND is_approved = TRUE AND id <> ?", assetID, target.PagePath, baselineID).
			Updates(map[string]any{
				"is_approved": false,
			}).Error; err != nil {
			return fmt.Errorf("unapprove prior baseline: %w", err)
		}

		if err := txRepo.db.WithContext(ctx).
			Model(&PageBaseline{}).
			Where("id = ? AND asset_id = ?", baselineID, assetID).
			Updates(map[string]any{
				"is_approved": true,
				"approved_by": approverID,
				"approved_at": now.UTC(),
			}).Error; err != nil {
			return fmt.Errorf("approve baseline: %w", err)
		}

		return txRepo.db.WithContext(ctx).
			Where("id = ? AND asset_id = ?", baselineID, assetID).
			First(&updated).Error
	})
	if err != nil {
		return PageBaseline{}, err
	}
	return updated, nil
}

func (r *Repository) GetApprovedPageBaseline(ctx context.Context, assetID uuid.UUID, pagePath string) (PageBaseline, error) {
	if pagePath == "" {
		pagePath = "/"
	}
	var row PageBaseline
	if err := r.db.WithContext(ctx).
		Where("asset_id = ? AND page_path = ? AND is_approved = TRUE", assetID, pagePath).
		First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return PageBaseline{}, ErrNotFound
		}
		return PageBaseline{}, fmt.Errorf("get approved page baseline: %w", err)
	}
	return row, nil
}

func (r *Repository) ListActiveKeywordRules(ctx context.Context) ([]KeywordRule, error) {
	var rows []KeywordRule
	if err := r.db.WithContext(ctx).
		Where("is_active = TRUE").
		Order("weight DESC, keyword ASC").
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list active keyword rules: %w", err)
	}
	return rows, nil
}

// SeedDefaultKeywordRules idempotently inserts DefaultKeywordRules and returns the total row count.
func (r *Repository) SeedDefaultKeywordRules(ctx context.Context) (int64, error) {
	now := time.Now().UTC()
	defaults := DefaultKeywordRules()
	rows := make([]KeywordRule, 0, len(defaults))
	for _, def := range defaults {
		id, err := uuid.NewV7()
		if err != nil {
			return 0, fmt.Errorf("generate keyword rule ID: %w", err)
		}
		rows = append(rows, KeywordRule{
			ID:        id,
			Keyword:   def.Keyword,
			MatchType: def.MatchType,
			Category:  def.Category,
			Weight:    def.Weight,
			IsActive:  true,
			CreatedAt: now,
			UpdatedAt: now,
		})
	}
	if err := r.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "keyword"}, {Name: "match_type"}, {Name: "category"}},
			DoNothing: true,
		}).
		Create(&rows).Error; err != nil {
		return 0, fmt.Errorf("seed keyword rules: %w", err)
	}
	var total int64
	if err := r.db.WithContext(ctx).Model(&KeywordRule{}).Count(&total).Error; err != nil {
		return 0, fmt.Errorf("count keyword rules: %w", err)
	}
	return total, nil
}

func (r *Repository) WithinTxWithDB(ctx context.Context, fn func(txRepo *Repository, tx *gorm.DB) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(NewRepository(tx), tx)
	})
}

func (r *Repository) GetAssetTarget(ctx context.Context, assetID uuid.UUID) (AssetTarget, error) {
	return r.getAssetTarget(ctx, assetID, false)
}

func (r *Repository) GetAssetForUpdate(ctx context.Context, assetID uuid.UUID) (AssetTarget, error) {
	return r.getAssetTarget(ctx, assetID, true)
}

func (r *Repository) getAssetTarget(ctx context.Context, assetID uuid.UUID, forUpdate bool) (AssetTarget, error) {
	var row AssetTarget
	q := r.db.WithContext(ctx).
		Table("assets").
		Select("id, base_url, hostname, environment, verification_status, active_scan_approved_by, active_scan_approved_at").
		Where("id = ? AND deleted_at IS NULL", assetID)
	if forUpdate {
		q = q.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := q.Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return AssetTarget{}, ErrNotFound
	}
	if err != nil {
		return AssetTarget{}, fmt.Errorf("load asset target: %w", err)
	}
	return row, nil
}

func (r *Repository) GetScanRunForUpdate(ctx context.Context, id uuid.UUID) (ScanRun, error) {
	var run ScanRun
	err := r.db.WithContext(ctx).
		Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("id = ?", id).
		First(&run).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ScanRun{}, ErrNotFound
	}
	if err != nil {
		return ScanRun{}, fmt.Errorf("lock scan run: %w", err)
	}
	return run, nil
}

func (r *Repository) HasActiveScanForAsset(ctx context.Context, assetID uuid.UUID) (bool, error) {
	var count int64
	if err := r.db.WithContext(ctx).
		Model(&ScanRun{}).
		Where("asset_id = ? AND status IN ?", assetID, []string{RunStatusQueued, RunStatusRunning}).
		Count(&count).Error; err != nil {
		return false, fmt.Errorf("count active scans: %w", err)
	}
	return count > 0, nil
}

func (r *Repository) ListScanRunsByAsset(ctx context.Context, assetID uuid.UUID, params pagination.Params) ([]ScanRun, int64, error) {
	q := r.db.WithContext(ctx).Model(&ScanRun{}).Where("asset_id = ?", assetID)
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count scan runs: %w", err)
	}
	var rows []ScanRun
	if err := q.Order("created_at DESC, id DESC").Limit(params.PerPage).Offset(params.Offset()).Find(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("list scan runs: %w", err)
	}
	return rows, total, nil
}

func (r *Repository) ListScanChecksByRun(ctx context.Context, runID uuid.UUID) ([]ScanCheck, error) {
	var rows []ScanCheck
	if err := r.db.WithContext(ctx).
		Where("scan_run_id = ?", runID).
		Order("created_at ASC, check_key ASC").
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list scan checks: %w", err)
	}
	return rows, nil
}

// MarkScanRunFailed transitions only non-terminal runs (queued/running) to failed,
// never overwriting completed, cancelled, or already-failed states.
func (r *Repository) MarkScanRunFailed(ctx context.Context, id uuid.UUID, message string, finishedAt time.Time) error {
	return r.db.WithContext(ctx).Model(&ScanRun{}).
		Where("id = ? AND status IN ?", id, []string{RunStatusQueued, RunStatusRunning}).
		Updates(map[string]any{
			"status":        RunStatusFailed,
			"error_message": message,
			"finished_at":   finishedAt,
		}).Error
}

func (r *Repository) MarkScanRunCancelled(ctx context.Context, id uuid.UUID, message string, finishedAt time.Time) error {
	res := r.db.WithContext(ctx).Model(&ScanRun{}).
		Where("id = ? AND status IN ?", id, []string{RunStatusQueued, RunStatusRunning}).
		Updates(map[string]any{
			"status":        RunStatusCancelled,
			"error_message": message,
			"finished_at":   finishedAt,
		})
	if res.Error != nil {
		return fmt.Errorf("cancel scan run: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrScanNotCancellable
	}
	return nil
}

func (r *Repository) ResolveMissingFindingsForChecks(ctx context.Context, assetID uuid.UUID, completedCheckKeys []string, seenFindingIDs []uuid.UUID, now time.Time) error {
	if len(completedCheckKeys) == 0 {
		return nil
	}
	sub := r.db.WithContext(ctx).
		Table("finding_occurrences").
		Select("finding_id").
		Where("check_key IN ?", completedCheckKeys)

	q := r.db.WithContext(ctx).
		Model(&Finding{}).
		Where("asset_id = ? AND source = ? AND status IN ? AND id IN (?)",
			assetID, SourceAutomated, []string{FindingStatusOpen, FindingStatusInProgress}, sub)
	if len(seenFindingIDs) > 0 {
		q = q.Where("id NOT IN ?", seenFindingIDs)
	}
	if err := q.Updates(map[string]any{
		"status":      FindingStatusResolved,
		"resolved_at": now,
		"updated_at":  now,
	}).Error; err != nil {
		return fmt.Errorf("resolve missing findings: %w", err)
	}
	return nil
}

func (r *Repository) CountActiveFindingsBySeverity(ctx context.Context, assetID uuid.UUID) (SeverityCounts, error) {
	type bucket struct {
		Severity string
		Total    int
	}
	var rows []bucket
	if err := r.db.WithContext(ctx).
		Model(&Finding{}).
		Select("severity, count(*) AS total").
		Where("asset_id = ? AND status IN ?", assetID, []string{FindingStatusOpen, FindingStatusInProgress}).
		Group("severity").
		Scan(&rows).Error; err != nil {
		return SeverityCounts{}, fmt.Errorf("count active findings by severity: %w", err)
	}
	var out SeverityCounts
	for _, row := range rows {
		switch row.Severity {
		case SeverityCritical:
			out.Critical = row.Total
		case SeverityHigh:
			out.High = row.Total
		case SeverityMedium:
			out.Medium = row.Total
		case SeverityLow:
			out.Low = row.Total
		case SeverityInfo:
			out.Info = row.Total
		}
	}
	return out, nil
}

func (r *Repository) UpdateAssetHealth(ctx context.Context, assetID uuid.UUID, score int, scannedAt time.Time) error {
	return r.db.WithContext(ctx).
		Table("assets").
		Where("id = ? AND deleted_at IS NULL", assetID).
		Updates(map[string]any{
			"health_score": score,
			"last_scan_at": scannedAt,
			"updated_at":   scannedAt,
		}).Error
}
