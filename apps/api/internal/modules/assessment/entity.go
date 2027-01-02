package assessment

import "time"

import "github.com/google/uuid"

const (
	FrameworkOWASP2025 = "owasp-2025"

	StatusDraft      = "draft"
	StatusInProgress = "in_progress"
	StatusCompleted  = "completed"

	ItemNotStarted    = "not_started"
	ItemPass          = "pass"
	ItemFail          = "fail"
	ItemNotApplicable = "not_applicable"

	CoverageAutomated      = "automated"
	CoverageManualVerified = "manual_verified"
	CoverageNeedsFix       = "needs_fix"
	CoverageNotChecked     = "not_checked"
)

type ChecklistTemplate struct {
	ID              uuid.UUID `gorm:"type:uuid;primaryKey" json:"id"`
	Mode            string    `gorm:"type:assessment_mode;not null;default:'black_box'" json:"mode"`
	Framework       string    `gorm:"type:varchar(40);not null;default:'owasp-2025'" json:"framework"`
	ItemCode        string    `gorm:"type:varchar(30);not null" json:"item_code"`
	OWASPCategory   string    `gorm:"type:varchar(30);not null" json:"owasp_category"`
	Title           string    `gorm:"type:varchar(255);not null" json:"title"`
	QuestionPlain   string    `gorm:"type:text;not null" json:"question_plain"`
	HowToVerify     string    `gorm:"type:text;not null" json:"how_to_verify"`
	RemediationHint string    `gorm:"type:text;not null" json:"remediation_hint"`
	DefaultSeverity string    `gorm:"type:severity_level;not null;default:'medium'" json:"default_severity"`
	SortOrder       int       `gorm:"not null;default:0" json:"sort_order"`
	IsActive        bool      `gorm:"not null;default:true" json:"is_active"`
	CreatedAt       time.Time `gorm:"not null" json:"created_at"`
	UpdatedAt       time.Time `gorm:"not null" json:"updated_at"`
}

func (ChecklistTemplate) TableName() string { return "checklist_templates" }

type Assessment struct {
	ID           uuid.UUID  `gorm:"type:uuid;primaryKey" json:"id"`
	AssetID      uuid.UUID  `gorm:"type:uuid;not null" json:"asset_id"`
	ScanRunID    *uuid.UUID `gorm:"type:uuid" json:"scan_run_id"`
	Mode         string     `gorm:"type:assessment_mode;not null;default:'black_box'" json:"mode"`
	Framework    string     `gorm:"type:varchar(40);not null;default:'owasp-2025'" json:"framework"`
	Status       string     `gorm:"type:assessment_status;not null;default:'draft'" json:"status"`
	SummaryNotes *string    `gorm:"type:text" json:"summary_notes"`
	CreatedBy    *uuid.UUID `gorm:"type:uuid" json:"created_by"`
	CompletedBy  *uuid.UUID `gorm:"type:uuid" json:"completed_by"`
	CompletedAt  *time.Time `json:"completed_at"`
	CreatedAt    time.Time  `gorm:"not null" json:"created_at"`
	UpdatedAt    time.Time  `gorm:"not null" json:"updated_at"`
}

func (Assessment) TableName() string { return "assessments" }

type AssessmentItem struct {
	ID              uuid.UUID  `gorm:"type:uuid;primaryKey" json:"id"`
	AssessmentID    uuid.UUID  `gorm:"type:uuid;not null" json:"assessment_id"`
	TemplateID      uuid.UUID  `gorm:"type:uuid;not null" json:"template_id"`
	Status          string     `gorm:"type:owasp_check_status;not null;default:'not_started'" json:"status"`
	Notes           *string    `gorm:"type:text" json:"notes"`
	EvidenceURL     *string    `gorm:"type:varchar(512)" json:"evidence_url"`
	LinkedFindingID *uuid.UUID `gorm:"type:uuid" json:"linked_finding_id"`
	CheckedBy       *uuid.UUID `gorm:"type:uuid" json:"checked_by"`
	CheckedAt       *time.Time `json:"checked_at"`
	CreatedAt       time.Time  `gorm:"not null" json:"created_at"`
	UpdatedAt       time.Time  `gorm:"not null" json:"updated_at"`
}

func (AssessmentItem) TableName() string { return "assessment_items" }

type ItemWithTemplate struct {
	ID              uuid.UUID  `json:"id"`
	AssessmentID    uuid.UUID  `json:"assessment_id"`
	TemplateID      uuid.UUID  `json:"template_id"`
	ItemCode        string     `json:"item_code"`
	OWASPCategory   string     `json:"owasp_category"`
	Mode            string     `json:"mode"`
	Title           string     `json:"title"`
	QuestionPlain   string     `json:"question_plain"`
	HowToVerify     string     `json:"how_to_verify"`
	RemediationHint string     `json:"remediation_hint"`
	DefaultSeverity string     `json:"default_severity"`
	SortOrder       int        `json:"sort_order"`
	Status          string     `json:"status"`
	Notes           *string    `json:"notes"`
	EvidenceURL     *string    `json:"evidence_url"`
	LinkedFindingID *uuid.UUID `json:"linked_finding_id"`
	CheckedBy       *uuid.UUID `json:"checked_by"`
	CheckedAt       *time.Time `json:"checked_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type OWASPCategoryCoverage struct {
	Code              string `json:"code"`
	Label             string `json:"label"`
	CoverageStatus    string `json:"coverage_status"`
	HasAutomatedCheck bool   `json:"has_automated_check"`
	OpenFindingsCount int    `json:"open_findings_count"`
	TotalItems        int    `json:"total_items"`
	PassedItems       int    `json:"passed_items"`
	FailedItems       int    `json:"failed_items"`
	NAItems           int    `json:"na_items"`
	NotStartedItems   int    `json:"not_started_items"`
}

type OWASPCoverageSummary struct {
	AssetID             uuid.UUID               `json:"asset_id"`
	Framework           string                  `json:"framework"`
	HasCompletedScan    bool                    `json:"has_completed_scan"`
	HasLatestAssessment bool                    `json:"has_latest_assessment"`
	OpenFindingsTotal   int                     `json:"open_findings_total"`
	NotStartedTotal     int                     `json:"not_started_total"`
	CategoriesCovered   int                     `json:"categories_covered"`
	CategoriesTotal     int                     `json:"categories_total"`
	CanClaimSecure      bool                    `json:"can_claim_secure"`
	HonestNotice        string                  `json:"honest_notice"`
	Categories          []OWASPCategoryCoverage `json:"categories"`
}

type AssessmentSummaryResponse struct {
	Assessment
	TotalItems      int `json:"total_items"`
	NotStartedCount int `json:"not_started_count"`
	PassCount       int `json:"pass_count"`
	FailCount       int `json:"fail_count"`
	NACount         int `json:"na_count"`
}

type AssessmentDetailResponse struct {
	AssessmentSummaryResponse
	Items    []ItemWithTemplate   `json:"items"`
	Coverage OWASPCoverageSummary `json:"coverage"`
}

var owaspCategories = []struct {
	Code          string
	Label         string
	HasAutoChecks bool
	AutoCheckKeys []string
	FindingCat    string
}{
	{"A01:2025", "Broken Access Control & SSRF", true, []string{"cors_policy", "exposed_paths", "directory_listing"}, "access_control"},
	{"A02:2025", "Security Misconfiguration", true, []string{"security_headers", "exposed_paths", "directory_listing"}, "config"},
	{"A03:2025", "Software Supply Chain Failures", false, nil, "supply_chain"},
	{"A04:2025", "Cryptographic Failures", true, []string{"tls_cert", "security_headers", "cookie_flags", "mixed_content"}, "tls"},
	{"A05:2025", "Injection (SQLi, XSS, Cmd)", false, nil, "vuln"},
	{"A06:2025", "Insecure Design", false, nil, "config"},
	{"A07:2025", "Authentication Failures", true, []string{"cookie_flags"}, "auth"},
	{"A08:2025", "Software or Data Integrity Failures", true, []string{"sri_integrity", "baseline_diff"}, "integrity"},
	{"A09:2025", "Security Logging & Alerting Failures", false, nil, "log_anomaly"},
	{"A10:2025", "Mishandling of Exceptional Conditions", true, []string{"verbose_errors"}, "error_handling"},
}

func findingCategoryForOWASP(owasp string) string {
	for _, cat := range owaspCategories {
		if cat.Code == owasp {
			return cat.FindingCat
		}
	}
	return "config"
}
