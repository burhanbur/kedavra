package asset

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Asset maps to the assets table.
type Asset struct {
	ID                   uuid.UUID `gorm:"type:uuid;primaryKey"`
	Name                 string    `gorm:"type:varchar(150);not null"`
	BaseURL              string    `gorm:"type:varchar(512);not null"`
	Hostname             string    `gorm:"type:varchar(255);not null"`
	Environment          string    `gorm:"type:asset_environment;not null;default:'production'"`
	AppStack             string    `gorm:"type:app_stack;not null;default:'other'"`
	ProxyType            string    `gorm:"type:proxy_type;not null;default:'none'"`
	Criticality          string    `gorm:"type:criticality_level;not null;default:'medium'"`
	VerificationStatus   string    `gorm:"type:verification_status;not null;default:'unverified'"`
	VerifiedAt           *time.Time
	OwnerID              uuid.UUID  `gorm:"type:uuid;not null"`
	ActiveScanApprovedBy *uuid.UUID `gorm:"type:uuid"`
	ActiveScanApprovedAt *time.Time
	HealthScore          *int
	LastScanAt           *time.Time
	Tags                 json.RawMessage `gorm:"type:jsonb;not null;default:'[]'"`
	Notes                *string         `gorm:"type:text"`
	CreatedAt            time.Time       `gorm:"not null"`
	UpdatedAt            time.Time       `gorm:"not null"`
	DeletedAt            gorm.DeletedAt  `gorm:"index"`
}

func (Asset) TableName() string {
	return "assets"
}
