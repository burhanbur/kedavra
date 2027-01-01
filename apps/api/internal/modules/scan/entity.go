package scan

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

const (
	ModeBlackBox = "black_box"
	ModeGreyBox  = "grey_box"
	ModeWhiteBox = "white_box"

	ProfilePassive  = "passive"
	ProfileSafe     = "safe"
	ProfileStandard = "standard"
	ProfileActive   = "active"

	RunStatusQueued    = "queued"
	RunStatusRunning   = "running"
	RunStatusCompleted = "completed"
	RunStatusFailed    = "failed"
	RunStatusCancelled = "cancelled"

	CheckStatusPassed  = "passed"
	CheckStatusWarning = "warning"
	CheckStatusFailed  = "failed"
	CheckStatusSkipped = "skipped"
	CheckStatusError   = "error"

	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"

	FindingStatusOpen          = "open"
	FindingStatusInProgress    = "in_progress"
	FindingStatusResolved      = "resolved"
	FindingStatusAcceptedRisk  = "accepted_risk"
	FindingStatusFalsePositive = "false_positive"

	SourceAutomated = "automated"
	SourceManual    = "manual"

	MatchSubstring = "substring"
	MatchWord      = "word"
	MatchRegex     = "regex"

	KeywordCategoryJudol    = "judol"
	KeywordCategorySlot     = "slot"
	KeywordCategoryTogel    = "togel"
	KeywordCategorySpam     = "spam"
	KeywordCategoryPhishing = "phishing"
)

type ScanRun struct {
	ID            uuid.UUID  `gorm:"type:uuid;primaryKey"`
	AssetID       uuid.UUID  `gorm:"type:uuid;not null"`
	ScheduleID    *uuid.UUID `gorm:"type:uuid"`
	Mode          string     `gorm:"type:assessment_mode;not null;default:'black_box'"`
	Profile       string     `gorm:"type:scan_profile;not null;default:'safe'"`
	Status        string     `gorm:"type:scan_run_status;not null;default:'queued'"`
	TargetURL     string     `gorm:"type:varchar(512);not null"`
	ResolvedIP    *string    `gorm:"type:varchar(45)"`
	HealthScore   *int
	CriticalCount int     `gorm:"not null;default:0"`
	HighCount     int     `gorm:"not null;default:0"`
	MediumCount   int     `gorm:"not null;default:0"`
	LowCount      int     `gorm:"not null;default:0"`
	InfoCount     int     `gorm:"not null;default:0"`
	ErrorMessage  *string `gorm:"type:text"`
	StartedAt     *time.Time
	FinishedAt    *time.Time
	CreatedBy     *uuid.UUID `gorm:"type:uuid"`
	CreatedAt     time.Time  `gorm:"not null"`
}

func (ScanRun) TableName() string { return "scan_runs" }

type ScanCheck struct {
	ID         uuid.UUID       `gorm:"type:uuid;primaryKey"`
	ScanRunID  uuid.UUID       `gorm:"type:uuid;not null"`
	CheckKey   string          `gorm:"type:varchar(80);not null"`
	Status     string          `gorm:"type:scan_check_status;not null"`
	DurationMs int             `gorm:"not null;default:0"`
	Summary    *string         `gorm:"type:text"`
	Details    json.RawMessage `gorm:"type:jsonb;not null;default:'{}'"`
	CreatedAt  time.Time       `gorm:"not null"`
}

func (ScanCheck) TableName() string { return "scan_checks" }

type Finding struct {
	ID               uuid.UUID `gorm:"type:uuid;primaryKey"`
	AssetID          uuid.UUID `gorm:"type:uuid;not null"`
	Fingerprint      string    `gorm:"type:varchar(64);not null"`
	RuleCode         string    `gorm:"type:varchar(100);not null"`
	Category         string    `gorm:"type:finding_category;not null"`
	Severity         string    `gorm:"type:severity_level;not null"`
	Status           string    `gorm:"type:finding_status;not null;default:'open'"`
	Source           string    `gorm:"type:finding_source;not null;default:'automated'"`
	DetectionMode    string    `gorm:"type:assessment_mode;not null;default:'black_box'"`
	Title            string    `gorm:"type:varchar(255);not null"`
	SummaryPlain     string    `gorm:"type:text;not null"`
	ImpactPlain      string    `gorm:"type:text;not null"`
	RemediationSteps string    `gorm:"type:text;not null"`
	OWASPCategory    *string   `gorm:"column:owasp_category;type:varchar(80)"`
	CWEID            *string   `gorm:"column:cwe_id;type:varchar(30)"`
	AffectedURL      *string   `gorm:"column:affected_url;type:varchar(512)"`
	OccurrenceCount  int       `gorm:"not null;default:1"`
	FirstSeenAt      time.Time `gorm:"not null"`
	LastSeenAt       time.Time `gorm:"not null"`
	ResolvedAt       *time.Time
	AssignedTo       *uuid.UUID `gorm:"type:uuid"`
	CreatedAt        time.Time  `gorm:"not null"`
	UpdatedAt        time.Time  `gorm:"not null"`
}

func (Finding) TableName() string { return "findings" }

// FindingOccurrence links a deduplicated finding to a specific scan run.
// EvidenceRedacted MUST pass through the redaction pipeline before persistence.
type FindingOccurrence struct {
	ID               uuid.UUID       `gorm:"type:uuid;primaryKey"`
	FindingID        uuid.UUID       `gorm:"type:uuid;not null"`
	ScanRunID        uuid.UUID       `gorm:"type:uuid;not null"`
	CheckKey         string          `gorm:"type:varchar(80);not null"`
	EvidenceRedacted json.RawMessage `gorm:"type:jsonb;not null;default:'{}'"`
	DetectedAt       time.Time       `gorm:"not null"`
}

func (FindingOccurrence) TableName() string { return "finding_occurrences" }

type PageBaseline struct {
	ID                uuid.UUID       `gorm:"type:uuid;primaryKey"`
	AssetID           uuid.UUID       `gorm:"type:uuid;not null"`
	PagePath          string          `gorm:"type:varchar(512);not null;default:'/'"`
	ContentHash       string          `gorm:"type:varchar(64);not null"`
	Title             *string         `gorm:"type:varchar(255)"`
	ExternalDomains   json.RawMessage `gorm:"type:jsonb;not null;default:'[]'"`
	ScriptSources     json.RawMessage `gorm:"type:jsonb;not null;default:'[]'"`
	OutboundLinkCount int             `gorm:"not null;default:0"`
	IsApproved        bool            `gorm:"not null;default:false"`
	ApprovedBy        *uuid.UUID      `gorm:"type:uuid"`
	ApprovedAt        *time.Time
	CreatedAt         time.Time `gorm:"not null"`
}

func (PageBaseline) TableName() string { return "page_baselines" }

type KeywordRule struct {
	ID        uuid.UUID  `gorm:"type:uuid;primaryKey"`
	Keyword   string     `gorm:"type:varchar(150);not null"`
	MatchType string     `gorm:"type:keyword_match_type;not null;default:'word'"`
	Category  string     `gorm:"type:keyword_category;not null;default:'judol'"`
	Weight    int        `gorm:"not null;default:10"`
	IsActive  bool       `gorm:"not null;default:true"`
	CreatedBy *uuid.UUID `gorm:"type:uuid"`
	CreatedAt time.Time  `gorm:"not null"`
	UpdatedAt time.Time  `gorm:"not null"`
}

func (KeywordRule) TableName() string { return "keyword_rules" }
