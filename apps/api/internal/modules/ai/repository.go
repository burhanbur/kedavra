package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

var ErrNotFound = errors.New("ai analysis not found")

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository { return &Repository{db: db} }

func (r *Repository) WithinTxWithDB(ctx context.Context, fn func(txRepo *Repository, tx *gorm.DB) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(NewRepository(tx), tx)
	})
}

func (r *Repository) Create(ctx context.Context, row Analysis) (Analysis, error) {
	if len(row.StructuredOutput) == 0 {
		row.StructuredOutput = json.RawMessage(`{}`)
	}
	if err := r.db.WithContext(ctx).Create(&row).Error; err != nil {
		return Analysis{}, fmt.Errorf("create ai analysis: %w", err)
	}
	return row, nil
}

func (r *Repository) GetByID(ctx context.Context, id uuid.UUID) (Analysis, error) {
	var row Analysis
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Analysis{}, ErrNotFound
		}
		return Analysis{}, fmt.Errorf("get ai analysis: %w", err)
	}
	return row, nil
}

func (r *Repository) ListByFinding(ctx context.Context, findingID uuid.UUID) ([]Analysis, error) {
	var rows []Analysis
	if err := r.db.WithContext(ctx).
		Where("finding_id = ?", findingID).
		Order("created_at DESC, id DESC").
		Limit(20).
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list ai analyses by finding: %w", err)
	}
	return rows, nil
}

func (r *Repository) ListByScanRun(ctx context.Context, scanRunID uuid.UUID) ([]Analysis, error) {
	var rows []Analysis
	if err := r.db.WithContext(ctx).
		Where("scan_run_id = ?", scanRunID).
		Order("created_at DESC, id DESC").
		Limit(20).
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list ai analyses by scan run: %w", err)
	}
	return rows, nil
}

func (r *Repository) MarkRunning(ctx context.Context, id uuid.UUID) (bool, error) {
	res := r.db.WithContext(ctx).
		Model(&Analysis{}).
		Where("id = ? AND status IN ('queued', 'running')", id).
		Update("status", StatusRunning)
	if res.Error != nil {
		return false, fmt.Errorf("mark ai analysis running: %w", res.Error)
	}
	return res.RowsAffected > 0, nil
}

func (r *Repository) Complete(ctx context.Context, id uuid.UUID, updates map[string]any) error {
	if err := r.db.WithContext(ctx).
		Model(&Analysis{}).
		Where("id = ? AND status IN ('queued', 'running')", id).
		Updates(updates).Error; err != nil {
		return fmt.Errorf("complete ai analysis: %w", err)
	}
	return nil
}

func (r *Repository) MarkFailed(ctx context.Context, id uuid.UUID, message string, finishedAt time.Time) error {
	if err := r.db.WithContext(ctx).
		Model(&Analysis{}).
		Where("id = ? AND status IN ('queued', 'running')", id).
		Updates(map[string]any{
			"status":        StatusFailed,
			"error_message": message,
			"finished_at":   finishedAt.UTC(),
		}).Error; err != nil {
		return fmt.Errorf("mark ai analysis failed: %w", err)
	}
	return nil
}

type FindingPromptContext struct {
	ID            uuid.UUID
	RuleCode      string
	Category      string
	Severity      string
	Title         string
	SummaryPlain  string
	ImpactPlain   string
	AppStack      string
	ProxyType     string
	EvidenceJSON  string
	OWASPCategory string
}

func (r *Repository) LoadFindingContext(ctx context.Context, findingID uuid.UUID) (FindingPromptContext, error) {
	var row struct {
		ID            uuid.UUID
		RuleCode      string
		Category      string
		Severity      string
		Title         string
		SummaryPlain  string
		ImpactPlain   string
		OWASPCategory *string
		AppStack      string
		ProxyType     string
		Evidence      *string
	}
	if err := r.db.WithContext(ctx).Raw(`
		SELECT
			f.id, f.rule_code, f.category::text AS category, f.severity::text AS severity,
			f.title, f.summary_plain, f.impact_plain, f.owasp_category,
			a.app_stack::text AS app_stack, a.proxy_type::text AS proxy_type,
			(SELECT fo.evidence_redacted::text FROM finding_occurrences fo WHERE fo.finding_id = f.id ORDER BY fo.detected_at DESC LIMIT 1) AS evidence
		FROM findings f
		JOIN assets a ON a.id = f.asset_id AND a.deleted_at IS NULL
		WHERE f.id = ?`, findingID).Scan(&row).Error; err != nil {
		return FindingPromptContext{}, fmt.Errorf("load finding context for ai: %w", err)
	}
	if row.ID == uuid.Nil {
		return FindingPromptContext{}, ErrNotFound
	}
	owasp := ""
	if row.OWASPCategory != nil {
		owasp = *row.OWASPCategory
	}
	ev := "{}"
	if row.Evidence != nil {
		ev = *row.Evidence
	}
	return FindingPromptContext{
		ID: row.ID, RuleCode: row.RuleCode, Category: row.Category, Severity: row.Severity,
		Title: row.Title, SummaryPlain: row.SummaryPlain, ImpactPlain: row.ImpactPlain,
		AppStack: row.AppStack, ProxyType: row.ProxyType, EvidenceJSON: ev, OWASPCategory: owasp,
	}, nil
}

type ScanPromptContext struct {
	ID            uuid.UUID
	Profile       string
	Status        string
	CriticalCount int
	HighCount     int
	ChecksSummary string
}

func (r *Repository) LoadScanContext(ctx context.Context, scanRunID uuid.UUID) (ScanPromptContext, error) {
	var row struct {
		ID            uuid.UUID
		Profile       string
		Status        string
		CriticalCount int
		HighCount     int
		ChecksSummary *string
	}
	if err := r.db.WithContext(ctx).Raw(`
		SELECT
			sr.id, sr.profile::text AS profile, sr.status::text AS status,
			sr.critical_count, sr.high_count,
			(SELECT string_agg(sc.check_key || ':' || sc.status::text, ', ' ORDER BY sc.check_key) FROM scan_checks sc WHERE sc.scan_run_id = sr.id) AS checks_summary
		FROM scan_runs sr
		JOIN assets a ON a.id = sr.asset_id AND a.deleted_at IS NULL
		WHERE sr.id = ?`, scanRunID).Scan(&row).Error; err != nil {
		return ScanPromptContext{}, fmt.Errorf("load scan context for ai: %w", err)
	}
	if row.ID == uuid.Nil {
		return ScanPromptContext{}, ErrNotFound
	}
	cs := ""
	if row.ChecksSummary != nil {
		cs = *row.ChecksSummary
	}
	return ScanPromptContext{
		ID: row.ID, Profile: row.Profile, Status: row.Status,
		CriticalCount: row.CriticalCount, HighCount: row.HighCount, ChecksSummary: cs,
	}, nil
}
