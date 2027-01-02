package assessment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrNotFound     = errors.New("assessment resource not found")
	ErrAssetMissing = errors.New("asset not found")
	ErrScanMismatch = errors.New("scan run does not belong to asset")
)

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository { return &Repository{db: db} }

func (r *Repository) WithinTxWithDB(ctx context.Context, fn func(txRepo *Repository, tx *gorm.DB) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(NewRepository(tx), tx)
	})
}

func (r *Repository) ListTemplates(ctx context.Context, framework string) ([]ChecklistTemplate, error) {
	if framework == "" {
		framework = FrameworkOWASP2025
	}
	var rows []ChecklistTemplate
	if err := r.db.WithContext(ctx).
		Where("framework = ? AND is_active = true", framework).
		Order("sort_order ASC, item_code ASC").
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list checklist templates: %w", err)
	}
	return rows, nil
}

func (r *Repository) EnsureAssetExists(ctx context.Context, assetID uuid.UUID) error {
	var count int64
	if err := r.db.WithContext(ctx).Raw(`SELECT count(*) FROM assets WHERE id = ? AND deleted_at IS NULL`, assetID).Scan(&count).Error; err != nil {
		return fmt.Errorf("check asset: %w", err)
	}
	if count == 0 {
		return ErrAssetMissing
	}
	return nil
}

func (r *Repository) EnsureScanBelongsToAsset(ctx context.Context, assetID, scanRunID uuid.UUID) error {
	var count int64
	if err := r.db.WithContext(ctx).Raw(`SELECT count(*) FROM scan_runs WHERE id = ? AND asset_id = ?`, scanRunID, assetID).Scan(&count).Error; err != nil {
		return fmt.Errorf("check scan run: %w", err)
	}
	if count == 0 {
		return ErrScanMismatch
	}
	return nil
}

func (r *Repository) CreateAssessmentWithItems(ctx context.Context, row Assessment, templates []ChecklistTemplate) (Assessment, error) {
	if err := r.db.WithContext(ctx).Create(&row).Error; err != nil {
		return Assessment{}, fmt.Errorf("create assessment: %w", err)
	}
	now := row.CreatedAt
	for _, tpl := range templates {
		itemID, err := uuid.NewV7()
		if err != nil {
			return Assessment{}, fmt.Errorf("generate item id: %w", err)
		}
		item := AssessmentItem{
			ID:           itemID,
			AssessmentID: row.ID,
			TemplateID:   tpl.ID,
			Status:       ItemNotStarted,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := r.db.WithContext(ctx).Create(&item).Error; err != nil {
			return Assessment{}, fmt.Errorf("create assessment item: %w", err)
		}
	}
	return row, nil
}

func (r *Repository) ListByAsset(ctx context.Context, assetID uuid.UUID) ([]AssessmentSummaryResponse, error) {
	var rows []AssessmentSummaryResponse
	if err := r.db.WithContext(ctx).Raw(`
		SELECT
			a.id, a.asset_id, a.scan_run_id, a.mode::text AS mode, a.framework,
			a.status::text AS status, a.summary_notes, a.created_by, a.completed_by,
			a.completed_at, a.created_at, a.updated_at,
			COUNT(ai.id)::int AS total_items,
			COUNT(ai.id) FILTER (WHERE ai.status = 'not_started')::int AS not_started_count,
			COUNT(ai.id) FILTER (WHERE ai.status = 'pass')::int AS pass_count,
			COUNT(ai.id) FILTER (WHERE ai.status = 'fail')::int AS fail_count,
			COUNT(ai.id) FILTER (WHERE ai.status = 'not_applicable')::int AS na_count
		FROM assessments a
		LEFT JOIN assessment_items ai ON ai.assessment_id = a.id
		WHERE a.asset_id = ?
		GROUP BY a.id
		ORDER BY a.created_at DESC, a.id DESC`, assetID).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("list assessments by asset: %w", err)
	}
	if rows == nil {
		rows = []AssessmentSummaryResponse{}
	}
	return rows, nil
}

func (r *Repository) GetByID(ctx context.Context, id uuid.UUID) (Assessment, error) {
	var row Assessment
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Assessment{}, ErrNotFound
		}
		return Assessment{}, fmt.Errorf("get assessment: %w", err)
	}
	return row, nil
}

func (r *Repository) GetSummaryByID(ctx context.Context, id uuid.UUID) (AssessmentSummaryResponse, error) {
	var rows []AssessmentSummaryResponse
	if err := r.db.WithContext(ctx).Raw(`
		SELECT
			a.id, a.asset_id, a.scan_run_id, a.mode::text AS mode, a.framework,
			a.status::text AS status, a.summary_notes, a.created_by, a.completed_by,
			a.completed_at, a.created_at, a.updated_at,
			COUNT(ai.id)::int AS total_items,
			COUNT(ai.id) FILTER (WHERE ai.status = 'not_started')::int AS not_started_count,
			COUNT(ai.id) FILTER (WHERE ai.status = 'pass')::int AS pass_count,
			COUNT(ai.id) FILTER (WHERE ai.status = 'fail')::int AS fail_count,
			COUNT(ai.id) FILTER (WHERE ai.status = 'not_applicable')::int AS na_count
		FROM assessments a
		LEFT JOIN assessment_items ai ON ai.assessment_id = a.id
		WHERE a.id = ?
		GROUP BY a.id`, id).Scan(&rows).Error; err != nil {
		return AssessmentSummaryResponse{}, fmt.Errorf("get assessment summary: %w", err)
	}
	if len(rows) == 0 {
		return AssessmentSummaryResponse{}, ErrNotFound
	}
	return rows[0], nil
}

func (r *Repository) ListItemsWithTemplates(ctx context.Context, assessmentID uuid.UUID) ([]ItemWithTemplate, error) {
	var items []ItemWithTemplate
	if err := r.db.WithContext(ctx).Raw(`
		SELECT
			ai.id, ai.assessment_id, ai.template_id,
			ct.item_code, ct.owasp_category, ct.mode::text AS mode,
			ct.title, ct.question_plain, ct.how_to_verify, ct.remediation_hint,
			ct.default_severity::text AS default_severity, ct.sort_order,
			ai.status::text AS status, ai.notes, ai.evidence_url,
			ai.linked_finding_id, ai.checked_by, ai.checked_at, ai.updated_at
		FROM assessment_items ai
		JOIN checklist_templates ct ON ct.id = ai.template_id
		WHERE ai.assessment_id = ?
		ORDER BY ct.sort_order ASC, ct.item_code ASC`, assessmentID).Scan(&items).Error; err != nil {
		return nil, fmt.Errorf("list assessment items: %w", err)
	}
	if items == nil {
		items = []ItemWithTemplate{}
	}
	return items, nil
}

func (r *Repository) UpdateAssessment(ctx context.Context, id uuid.UUID, updates map[string]any) error {
	res := r.db.WithContext(ctx).Model(&Assessment{}).Where("id = ?", id).Updates(updates)
	if res.Error != nil {
		return fmt.Errorf("update assessment: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) DeleteAssessment(ctx context.Context, id uuid.UUID) error {
	res := r.db.WithContext(ctx).Where("id = ?", id).Delete(&Assessment{})
	if res.Error != nil {
		return fmt.Errorf("delete assessment: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) GetItemForUpdate(ctx context.Context, assessmentID, itemID uuid.UUID) (AssessmentItem, ChecklistTemplate, error) {
	var item AssessmentItem
	if err := r.db.WithContext(ctx).
		Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("id = ? AND assessment_id = ?", itemID, assessmentID).
		First(&item).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return AssessmentItem{}, ChecklistTemplate{}, ErrNotFound
		}
		return AssessmentItem{}, ChecklistTemplate{}, fmt.Errorf("get assessment item: %w", err)
	}
	var tpl ChecklistTemplate
	if err := r.db.WithContext(ctx).Where("id = ?", item.TemplateID).First(&tpl).Error; err != nil {
		return AssessmentItem{}, ChecklistTemplate{}, fmt.Errorf("get checklist template: %w", err)
	}
	return item, tpl, nil
}

func (r *Repository) UpdateItem(ctx context.Context, itemID uuid.UUID, updates map[string]any) error {
	if err := r.db.WithContext(ctx).Model(&AssessmentItem{}).Where("id = ?", itemID).Updates(updates).Error; err != nil {
		return fmt.Errorf("update assessment item: %w", err)
	}
	return nil
}

// UpsertManualFinding inserts (or reuses by asset_id+fingerprint) a manual finding promoted from a failed checklist item.
func (r *Repository) UpsertManualFinding(ctx context.Context, asmt Assessment, tpl ChecklistTemplate, item AssessmentItem, now time.Time) (uuid.UUID, bool, error) {
	if item.LinkedFindingID != nil {
		var count int64
		if err := r.db.WithContext(ctx).Raw(`SELECT count(*) FROM findings WHERE id = ? AND asset_id = ?`, *item.LinkedFindingID, asmt.AssetID).Scan(&count).Error; err != nil {
			return uuid.Nil, false, fmt.Errorf("check linked finding: %w", err)
		}
		if count > 0 {
			return *item.LinkedFindingID, false, nil
		}
	}

	sum := sha256.Sum256([]byte(asmt.AssetID.String() + "|manual|" + tpl.ItemCode))
	fp := hex.EncodeToString(sum[:])

	var existingRow struct {
		ID uuid.UUID
	}
	if err := r.db.WithContext(ctx).Raw(`SELECT id FROM findings WHERE asset_id = ? AND fingerprint = ?`, asmt.AssetID, fp).Scan(&existingRow).Error; err != nil {
		return uuid.Nil, false, fmt.Errorf("lookup manual finding: %w", err)
	}
	if existingRow.ID != uuid.Nil {
		return existingRow.ID, false, nil
	}

	findingID, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("generate finding id: %w", err)
	}
	summary := tpl.QuestionPlain
	if item.Notes != nil && *item.Notes != "" {
		summary = summary + " Catatan pemeriksaan manual: " + *item.Notes
	}
	impact := "Kontrol keamanan kategori " + tpl.OWASPCategory + " belum terpenuhi berdasarkan verifikasi manual terpandu."
	category := findingCategoryForOWASP(tpl.OWASPCategory)

	var insertedRow struct {
		ID uuid.UUID
	}
	if err := r.db.WithContext(ctx).Raw(`
		INSERT INTO findings (
			id, asset_id, fingerprint, rule_code, category, severity, status, source, detection_mode,
			title, summary_plain, impact_plain, remediation_steps, owasp_category, affected_url,
			occurrence_count, first_seen_at, last_seen_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?::finding_category, ?::severity_level, 'open'::finding_status, 'manual'::finding_source, ?::assessment_mode,
			?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
		ON CONFLICT (asset_id, fingerprint) DO NOTHING
		RETURNING id`,
		findingID, asmt.AssetID, fp, "owasp_manual_"+tpl.ItemCode, category, tpl.DefaultSeverity, asmt.Mode,
		tpl.Title, summary, impact, tpl.RemediationHint, tpl.OWASPCategory, item.EvidenceURL,
		now, now, now, now,
	).Scan(&insertedRow).Error; err != nil {
		return uuid.Nil, false, fmt.Errorf("insert manual finding: %w", err)
	}
	if insertedRow.ID != uuid.Nil {
		return insertedRow.ID, true, nil
	}
	// Concurrent promotion inserted the same (asset_id, fingerprint); reuse its finding id.
	var conflictRow struct {
		ID uuid.UUID
	}
	if err := r.db.WithContext(ctx).Raw(`SELECT id FROM findings WHERE asset_id = ? AND fingerprint = ?`, asmt.AssetID, fp).Scan(&conflictRow).Error; err != nil {
		return uuid.Nil, false, fmt.Errorf("lookup conflicting manual finding: %w", err)
	}
	if conflictRow.ID == uuid.Nil {
		return uuid.Nil, false, fmt.Errorf("manual finding conflict could not be resolved")
	}
	return conflictRow.ID, false, nil
}

func (r *Repository) ComputeOWASPCoverage(ctx context.Context, assetID uuid.UUID, specificAssessmentID *uuid.UUID) (OWASPCoverageSummary, error) {
	var scanCount int64
	if err := r.db.WithContext(ctx).Raw(`SELECT count(*) FROM scan_runs WHERE asset_id = ? AND status = 'completed'`, assetID).Scan(&scanCount).Error; err != nil {
		return OWASPCoverageSummary{}, fmt.Errorf("count completed scans: %w", err)
	}

	var openRows []struct {
		OWASPCategory string
		Cnt           int
	}
	if err := r.db.WithContext(ctx).Raw(`
		SELECT COALESCE(owasp_category, '') AS owasp_category, COUNT(*)::int AS cnt
		FROM findings
		WHERE asset_id = ? AND status IN ('open', 'in_progress') AND owasp_category IS NOT NULL
		GROUP BY owasp_category`, assetID).Scan(&openRows).Error; err != nil {
		return OWASPCoverageSummary{}, fmt.Errorf("count open findings by owasp: %w", err)
	}
	openByCat := make(map[string]int, len(openRows))
	totalOpen := 0
	for _, row := range openRows {
		openByCat[row.OWASPCategory] += row.Cnt
		totalOpen += row.Cnt
	}

	var targetID uuid.UUID
	if specificAssessmentID != nil {
		targetID = *specificAssessmentID
	} else {
		var latestRow struct {
			ID uuid.UUID
		}
		if err := r.db.WithContext(ctx).Raw(`SELECT id FROM assessments WHERE asset_id = ? ORDER BY created_at DESC, id DESC LIMIT 1`, assetID).Scan(&latestRow).Error; err != nil {
			return OWASPCoverageSummary{}, fmt.Errorf("lookup latest assessment: %w", err)
		}
		targetID = latestRow.ID
	}

	type catCounts struct {
		total, pass, fail, na, notStarted int
	}
	itemByCat := make(map[string]catCounts)
	hasAssessment := targetID != uuid.Nil
	if hasAssessment {
		var rows []struct {
			OWASPCategory string
			Status        string
			Cnt           int
		}
		if err := r.db.WithContext(ctx).Raw(`
			SELECT ct.owasp_category, ai.status::text AS status, COUNT(*)::int AS cnt
			FROM assessment_items ai
			JOIN checklist_templates ct ON ct.id = ai.template_id
			WHERE ai.assessment_id = ?
			GROUP BY ct.owasp_category, ai.status`, targetID).Scan(&rows).Error; err != nil {
			return OWASPCoverageSummary{}, fmt.Errorf("count assessment items by owasp: %w", err)
		}
		for _, row := range rows {
			cc := itemByCat[row.OWASPCategory]
			cc.total += row.Cnt
			switch row.Status {
			case ItemPass:
				cc.pass += row.Cnt
			case ItemFail:
				cc.fail += row.Cnt
			case ItemNotApplicable:
				cc.na += row.Cnt
			case ItemNotStarted:
				cc.notStarted += row.Cnt
			}
			itemByCat[row.OWASPCategory] = cc
		}
	}

	hasScan := scanCount > 0
	latestCheckStatus := make(map[string]string)
	if hasScan {
		var checkRows []struct {
			CheckKey string
			Status   string
		}
		if err := r.db.WithContext(ctx).Raw(`
			SELECT DISTINCT ON (sc.check_key) sc.check_key, sc.status::text AS status
			FROM scan_checks sc
			JOIN scan_runs sr ON sr.id = sc.scan_run_id
			WHERE sr.asset_id = ? AND sr.status = 'completed'
			ORDER BY sc.check_key, COALESCE(sr.finished_at, sr.created_at) DESC, sc.created_at DESC, sc.id DESC`, assetID).Scan(&checkRows).Error; err != nil {
			return OWASPCoverageSummary{}, fmt.Errorf("load latest scan checks: %w", err)
		}
		for _, cr := range checkRows {
			latestCheckStatus[cr.CheckKey] = cr.Status
		}
	}
	categories := make([]OWASPCategoryCoverage, 0, len(owaspCategories))
	notStartedTotal := 0
	covered := 0
	needsFixCats := 0
	for _, cat := range owaspCategories {
		cc := itemByCat[cat.Code]
		openCnt := openByCat[cat.Code]
		notStartedTotal += cc.notStarted

		hasCompletedAutoCheck := false
		for _, key := range cat.AutoCheckKeys {
			switch latestCheckStatus[key] {
			case "passed", "warning", "failed":
				hasCompletedAutoCheck = true
			}
		}

		status := CoverageNotChecked
		switch {
		case openCnt > 0 || cc.fail > 0:
			status = CoverageNeedsFix
			needsFixCats++
			covered++
		case cc.total > 0 && cc.notStarted == 0 && (cc.pass > 0 || cc.na == cc.total):
			status = CoverageManualVerified
			covered++
		case hasCompletedAutoCheck:
			status = CoverageAutomated
			covered++
		}
		categories = append(categories, OWASPCategoryCoverage{
			Code:              cat.Code,
			Label:             cat.Label,
			CoverageStatus:    status,
			HasAutomatedCheck: cat.HasAutoChecks,
			OpenFindingsCount: openCnt,
			TotalItems:        cc.total,
			PassedItems:       cc.pass,
			FailedItems:       cc.fail,
			NAItems:           cc.na,
			NotStartedItems:   cc.notStarted,
		})
	}

	canClaim := hasScan && hasAssessment && totalOpen == 0 && needsFixCats == 0 && notStartedTotal == 0 && covered == len(owaspCategories)
	notice := "Pemeriksaan otomatis maupun checklist manual tidak pernah menjamin website 100% kebal. Tetap lakukan pemantauan rutin dan pembaruan keamanan."
	if !hasAssessment || notStartedTotal > 0 {
		notice = "Masih ada item checklist OWASP Top 10:2025 yang belum diperiksa. Jangan anggap aplikasi aman sebelum seluruh pemeriksaan selesai dan temuan ditangani."
	} else if totalOpen > 0 || needsFixCats > 0 {
		notice = "Masih ditemukan temuan terbuka atau item checklist berstatus gagal yang perlu diperbaiki terlebih dahulu."
	}

	return OWASPCoverageSummary{
		AssetID:             assetID,
		Framework:           FrameworkOWASP2025,
		HasCompletedScan:    hasScan,
		HasLatestAssessment: hasAssessment,
		OpenFindingsTotal:   totalOpen,
		NotStartedTotal:     notStartedTotal,
		CategoriesCovered:   covered,
		CategoriesTotal:     len(owaspCategories),
		CanClaimSecure:      canClaim,
		HonestNotice:        notice,
		Categories:          categories,
	}, nil
}
