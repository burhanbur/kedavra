package ai

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

const (
	TaskAIAnalyze = "ai:analyze"

	KindFindingExplain     = "finding_explain"
	KindJudolSecondOpinion = "judol_second_opinion"
	KindExecutiveSummary   = "executive_summary"
	KindRemediationQA      = "remediation_qa"

	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusSkipped   = "skipped"
)

type Analysis struct {
	ID                    uuid.UUID       `gorm:"type:uuid;primaryKey"`
	Kind                  string          `gorm:"type:ai_analysis_kind;not null"`
	Status                string          `gorm:"type:ai_analysis_status;not null;default:'queued'"`
	FindingID             *uuid.UUID      `gorm:"type:uuid"`
	ScanRunID             *uuid.UUID      `gorm:"type:uuid"`
	ReportID              *uuid.UUID      `gorm:"type:uuid"`
	Provider              string          `gorm:"type:varchar(40);not null;default:'ollama'"`
	ModelName             string          `gorm:"type:varchar(120);not null"`
	PromptVersion         string          `gorm:"type:varchar(40);not null"`
	Verdict               *string         `gorm:"type:varchar(60)"`
	Confidence            *float64        `gorm:"type:numeric(4,3)"`
	SummaryPlain          *string         `gorm:"type:text"`
	RemediationSuggestion *string         `gorm:"type:text"`
	StructuredOutput      json.RawMessage `gorm:"type:jsonb;not null;default:'{}'"`
	InputTokens           *int
	OutputTokens          *int
	DurationMs            *int
	ErrorMessage          *string    `gorm:"type:text"`
	RequestedBy           *uuid.UUID `gorm:"type:uuid"`
	CreatedAt             time.Time  `gorm:"not null"`
	FinishedAt            *time.Time
}

func (Analysis) TableName() string { return "ai_analyses" }
