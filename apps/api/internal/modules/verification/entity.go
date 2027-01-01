package verification

import (
	"time"

	"github.com/google/uuid"
)

const (
	MethodDNSTXT        = "dns_txt"
	MethodHTTPWellKnown = "http_well_known"
	MethodMetaTag       = "meta_tag"

	StatusPending  = "pending"
	StatusVerified = "verified"
	StatusFailed   = "failed"
	StatusExpired  = "expired"
)

// AssetVerification maps to the asset_verifications table.
// Raw challenge tokens are never stored in the database; only their SHA-256 hex digest is persisted.
type AssetVerification struct {
	ID         uuid.UUID  `gorm:"type:uuid;primaryKey"`
	AssetID    uuid.UUID  `gorm:"type:uuid;not null"`
	Method     string     `gorm:"type:verification_method;not null"`
	TokenHash  string     `gorm:"type:varchar(64);not null"`
	Status     string     `gorm:"type:verification_record_status;not null;default:'pending'"`
	LastError  *string    `gorm:"type:text"`
	ExpiresAt  time.Time  `gorm:"not null"`
	VerifiedAt *time.Time `gorm:""`
	CreatedBy  *uuid.UUID `gorm:"type:uuid"`
	CreatedAt  time.Time  `gorm:"not null"`
}

func (AssetVerification) TableName() string {
	return "asset_verifications"
}

// AssetSnapshot contains the minimal asset fields needed to run and guard ownership checks.
type AssetSnapshot struct {
	ID                 uuid.UUID
	BaseURL            string
	Hostname           string
	Environment        string
	VerificationStatus string
	VerifiedAt         *time.Time
}
