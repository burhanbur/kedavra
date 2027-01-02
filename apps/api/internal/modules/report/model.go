package report

import (
	"encoding/json"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/assessment"
	"github.com/google/uuid"
)

const (
	FormatMarkdown = "markdown"
	FormatHTML     = "html"
	FormatPDF      = "pdf"

	DefaultReportStorageDir = "./storage/reports"
	MaxReportBytes          = 5 * 1024 * 1024
)

type Report struct {
	ID              uuid.UUID       `gorm:"column:id;primaryKey"`
	AssetID         uuid.UUID       `gorm:"column:asset_id"`
	ScanRunID       *uuid.UUID      `gorm:"column:scan_run_id"`
	Format          string          `gorm:"column:format"`
	Title           string          `gorm:"column:title"`
	StorageKey      string          `gorm:"column:storage_key"`
	ScoreSnapshot   *int            `gorm:"column:score_snapshot"`
	SummarySnapshot json.RawMessage `gorm:"column:summary_snapshot"`
	GeneratedBy     *uuid.UUID      `gorm:"column:generated_by"`
	GeneratorName   *string         `gorm:"column:generator_name;->"`
	CreatedAt       time.Time       `gorm:"column:created_at"`
}

func (Report) TableName() string { return "reports" }

// ReportResponse intentionally omits storage_key and disk paths.
type ReportResponse struct {
	ID              uuid.UUID       `json:"id"`
	AssetID         uuid.UUID       `json:"asset_id"`
	ScanRunID       *uuid.UUID      `json:"scan_run_id"`
	Format          string          `json:"format"`
	Title           string          `json:"title"`
	ScoreSnapshot   *int            `json:"score_snapshot"`
	SummarySnapshot json.RawMessage `json:"summary_snapshot"`
	GeneratedBy     *uuid.UUID      `json:"generated_by"`
	GeneratorName   string          `json:"generator_name"`
	CreatedAt       time.Time       `json:"created_at"`
}

type GenerateReportRequest struct {
	Format     string  `json:"format" validate:"required,oneof=markdown html pdf"`
	ScanRunID  *string `json:"scan_run_id"`
	Title      *string `json:"title" validate:"omitempty,max=255"`
	IncludeAI  bool    `json:"include_ai"`
}

type AssetInfo struct {
	ID          uuid.UUID `gorm:"column:id"`
	Name        string    `gorm:"column:name"`
	BaseURL     string    `gorm:"column:base_url"`
	Environment string    `gorm:"column:environment"`
	AppStack    string    `gorm:"column:app_stack"`
	ProxyType   string    `gorm:"column:proxy_type"`
	HealthScore *int      `gorm:"column:health_score"`
}

type FindingRow struct {
	ID               uuid.UUID `gorm:"column:id"`
	RuleCode         string    `gorm:"column:rule_code"`
	Category         string    `gorm:"column:category"`
	Severity         string    `gorm:"column:severity"`
	Status           string    `gorm:"column:status"`
	DetectionMode    string    `gorm:"column:detection_mode"`
	OWASPCategory    *string   `gorm:"column:owasp_category"`
	Title            string    `gorm:"column:title"`
	SummaryPlain     string    `gorm:"column:summary_plain"`
	ImpactPlain      string    `gorm:"column:impact_plain"`
	RemediationSteps string    `gorm:"column:remediation_steps"`
	AffectedURL      *string   `gorm:"column:affected_url"`
}

type ReportData struct {
	Title              string
	GeneratedAt        time.Time
	Asset              AssetInfo
	ScanRunID          *uuid.UUID
	Coverage           assessment.OWASPCoverageSummary
	Findings           []FindingRow
	AIExecutiveSummary string
	CanClaimSecure     bool
	HonestDisclaimer   string
	SeverityCounts     map[string]int
}

func toReportResponse(r Report) ReportResponse {
	genName := "Pengguna"
	if r.GeneratorName != nil && *r.GeneratorName != "" {
		genName = *r.GeneratorName
	}
	snap := r.SummarySnapshot
	if len(snap) == 0 {
		snap = json.RawMessage(`{}`)
	}
	return ReportResponse{
		ID:              r.ID,
		AssetID:         r.AssetID,
		ScanRunID:       r.ScanRunID,
		Format:          r.Format,
		Title:           r.Title,
		ScoreSnapshot:   r.ScoreSnapshot,
		SummarySnapshot: snap,
		GeneratedBy:     r.GeneratedBy,
		GeneratorName:   genName,
		CreatedAt:       r.CreatedAt,
	}
}
