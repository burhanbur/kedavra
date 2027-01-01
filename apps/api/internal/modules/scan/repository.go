package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrNotFound             = errors.New("scan record not found")
	ErrScanRunAssetMismatch = errors.New("scan run does not belong to finding asset")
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
	result := r.db.WithContext(ctx).Model(&ScanRun{}).Where("id = ?", run.ID).Updates(map[string]any{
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
	})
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
