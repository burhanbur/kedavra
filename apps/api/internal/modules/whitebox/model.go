package whitebox

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

const (
	MaxZipCompressedBytes = 50 * 1024 * 1024
	MaxZipExtractedBytes  = 200 * 1024 * 1024
	MaxZipFiles           = 10000
	MaxSingleFileBytes    = 5 * 1024 * 1024
)

type AssetRepository struct {
	ID             uuid.UUID  `gorm:"column:id;primaryKey"`
	AssetID        uuid.UUID  `gorm:"column:asset_id"`
	Provider       string     `gorm:"column:provider"`
	RepoURL        string     `gorm:"column:repo_url"`
	DefaultBranch  string     `gorm:"column:default_branch"`
	TokenEncrypted *string    `gorm:"column:token_encrypted"`
	IsActive       bool       `gorm:"column:is_active"`
	LastSyncedAt   *time.Time `gorm:"column:last_synced_at"`
	CreatedBy      *uuid.UUID `gorm:"column:created_by"`
	CreatedAt      time.Time  `gorm:"column:created_at"`
	UpdatedAt      time.Time  `gorm:"column:updated_at"`
}

func (AssetRepository) TableName() string { return "asset_repositories" }

// RepositoryResponse intentionally omits token_encrypted and raw PATs.
type RepositoryResponse struct {
	ID            uuid.UUID  `json:"id"`
	AssetID       uuid.UUID  `json:"asset_id"`
	Provider      string     `json:"provider"`
	RepoURL       string     `json:"repo_url"`
	DefaultBranch string     `json:"default_branch"`
	HasToken      bool       `json:"has_token"`
	IsActive      bool       `json:"is_active"`
	LastSyncedAt  *time.Time `json:"last_synced_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

type WhiteboxArtifact struct {
	ID               uuid.UUID  `gorm:"column:id;primaryKey"`
	AssetID          uuid.UUID  `gorm:"column:asset_id"`
	RepositoryID     *uuid.UUID `gorm:"column:repository_id"`
	InputType        string     `gorm:"column:input_type"`
	OriginalName     string     `gorm:"column:original_name"`
	ContentHash      string     `gorm:"column:content_hash"`
	SizeBytes        int64      `gorm:"column:size_bytes"`
	IsClientRedacted bool       `gorm:"column:is_client_redacted"`
	StorageKey       *string    `gorm:"column:storage_key"`
	ExpiresAt        *time.Time `gorm:"column:expires_at"`
	PurgedAt         *time.Time `gorm:"column:purged_at"`
	UploadedBy       *uuid.UUID `gorm:"column:uploaded_by"`
	CreatedAt        time.Time  `gorm:"column:created_at"`
}

func (WhiteboxArtifact) TableName() string { return "whitebox_artifacts" }

type WhiteboxScan struct {
	ID            uuid.UUID       `gorm:"column:id;primaryKey" json:"id"`
	AssetID       uuid.UUID       `gorm:"column:asset_id" json:"asset_id"`
	ArtifactID    *uuid.UUID      `gorm:"column:artifact_id" json:"artifact_id"`
	RepositoryID  *uuid.UUID      `gorm:"column:repository_id" json:"repository_id"`
	CommitSHA     *string         `gorm:"column:commit_sha" json:"commit_sha"`
	InputType     string          `gorm:"column:input_type" json:"input_type"`
	Status        string          `gorm:"column:status" json:"status"`
	FindingsCount int             `gorm:"column:findings_count" json:"findings_count"`
	SummaryJSON   json.RawMessage `gorm:"column:summary_json" json:"summary_json"`
	ErrorMessage  *string         `gorm:"column:error_message" json:"error_message"`
	CreatedBy     *uuid.UUID      `gorm:"column:created_by" json:"created_by"`
	CreatedAt     time.Time       `gorm:"column:created_at" json:"created_at"`
	FinishedAt    *time.Time      `gorm:"column:finished_at" json:"finished_at"`
}

func (WhiteboxScan) TableName() string { return "whitebox_scans" }

type CreateRepositoryRequest struct {
	Provider      string `json:"provider" validate:"required,oneof=github gitlab gitea generic"`
	RepoURL       string `json:"repo_url" validate:"required,max=512"`
	DefaultBranch string `json:"default_branch" validate:"omitempty,max=120"`
	Token         string `json:"token" validate:"omitempty,max=512"`
}

func toRepoResponse(r AssetRepository) RepositoryResponse {
	return RepositoryResponse{
		ID:            r.ID,
		AssetID:       r.AssetID,
		Provider:      r.Provider,
		RepoURL:       r.RepoURL,
		DefaultBranch: r.DefaultBranch,
		HasToken:      r.TokenEncrypted != nil && *r.TokenEncrypted != "",
		IsActive:      r.IsActive,
		LastSyncedAt:  r.LastSyncedAt,
		CreatedAt:     r.CreatedAt,
	}
}
