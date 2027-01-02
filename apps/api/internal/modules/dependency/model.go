package dependency

import (
	"time"

	"github.com/google/uuid"
)

const (
	EcosystemNPM      = "npm"
	EcosystemComposer = "composer"
	EcosystemGo       = "go"
	EcosystemPip      = "pip"

	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"

	MaxManifestBytes    = 2 * 1024 * 1024
	MaxParsedPackages   = 2000
	DefaultOSVURL       = "https://api.osv.dev/v1/querybatch"
	DefaultOSVTimeout   = 15 * time.Second
	MaxOSVResponseBytes = 4 * 1024 * 1024
	osvBatchSize        = 100
)

type Package struct {
	Ecosystem string `json:"ecosystem"` // npm | composer | go | pip
	Name      string `json:"name"`
	Version   string `json:"version"`
}

type Vulnerability struct {
	ID       string
	Summary  string
	Severity string // critical | high | medium | low | info
}

type PackageVulns struct {
	Package Package
	Vulns   []Vulnerability
}

type DependencyScan struct {
	ID              uuid.UUID  `gorm:"column:id;primaryKey"`
	AssetID         uuid.UUID  `gorm:"column:asset_id"`
	Ecosystem       string     `gorm:"column:ecosystem"`
	ManifestName    string     `gorm:"column:manifest_name"`
	ManifestHash    string     `gorm:"column:manifest_hash"`
	Status          string     `gorm:"column:status"`
	TotalPackages   int        `gorm:"column:total_packages"`
	VulnerableCount int        `gorm:"column:vulnerable_count"`
	ErrorMessage    *string    `gorm:"column:error_message"`
	UploadedBy      *uuid.UUID `gorm:"column:uploaded_by"`
	UploaderName    *string    `gorm:"column:uploader_name;->"`
	CreatedAt       time.Time  `gorm:"column:created_at"`
	FinishedAt      *time.Time `gorm:"column:finished_at"`
}

func (DependencyScan) TableName() string { return "dependency_scans" }

type DependencyScanResponse struct {
	ID              uuid.UUID  `json:"id"`
	AssetID         uuid.UUID  `json:"asset_id"`
	Ecosystem       string     `json:"ecosystem"`
	ManifestName    string     `json:"manifest_name"`
	ManifestHash    string     `json:"manifest_hash"`
	Status          string     `json:"status"`
	TotalPackages   int        `json:"total_packages"`
	VulnerableCount int        `json:"vulnerable_count"`
	ErrorMessage    *string    `json:"error_message"`
	UploadedBy      *uuid.UUID `json:"uploaded_by"`
	UploaderName    string     `json:"uploader_name"`
	CreatedAt       time.Time  `json:"created_at"`
	FinishedAt      *time.Time `json:"finished_at"`
}

func toResponse(d DependencyScan) DependencyScanResponse {
	name := "Pengguna"
	if d.UploaderName != nil && *d.UploaderName != "" {
		name = *d.UploaderName
	}
	return DependencyScanResponse{
		ID:              d.ID,
		AssetID:         d.AssetID,
		Ecosystem:       d.Ecosystem,
		ManifestName:    d.ManifestName,
		ManifestHash:    d.ManifestHash,
		Status:          d.Status,
		TotalPackages:   d.TotalPackages,
		VulnerableCount: d.VulnerableCount,
		ErrorMessage:    d.ErrorMessage,
		UploadedBy:      d.UploadedBy,
		UploaderName:    name,
		CreatedAt:       d.CreatedAt,
		FinishedAt:      d.FinishedAt,
	}
}
