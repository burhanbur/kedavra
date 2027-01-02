package greybox

import (
	"time"

	"github.com/google/uuid"
)

const (
	AuthTypeBearerToken  = "bearer_token"
	AuthTypeCookie       = "cookie"
	AuthTypeCustomHeader = "custom_header"
)

type AuthProfile struct {
	ID              uuid.UUID  `gorm:"type:uuid;primaryKey"`
	AssetID         uuid.UUID  `gorm:"type:uuid;not null"`
	BoundOrigin     string     `gorm:"type:varchar(512);not null;default:''"`
	Name            string     `gorm:"type:varchar(120);not null"`
	AuthType        string     `gorm:"type:greybox_auth_type;not null"`
	SecretEncrypted string     `gorm:"type:text;not null"`
	RoleLabel       string     `gorm:"type:varchar(60);not null;default:'standard_user'"`
	IsActive        bool       `gorm:"not null;default:true"`
	ExpiresAt       time.Time  `gorm:"not null"`
	CreatedBy       *uuid.UUID `gorm:"type:uuid"`
	CreatedAt       time.Time  `gorm:"not null"`
	UpdatedAt       time.Time  `gorm:"not null"`
}

func (AuthProfile) TableName() string { return "greybox_auth_profiles" }

// AuthProfileResponse never exposes SecretEncrypted or plaintext secrets.
type AuthProfileResponse struct {
	ID               uuid.UUID  `json:"id"`
	AssetID          uuid.UUID  `json:"asset_id"`
	BoundOrigin      string     `json:"bound_origin"`
	Name             string     `json:"name"`
	AuthType         string     `json:"auth_type"`
	RoleLabel        string     `json:"role_label"`
	IsActive         bool       `json:"is_active"`
	ExpiresAt        time.Time  `json:"expires_at"`
	IsExpired        bool       `json:"is_expired"`
	SecretConfigured bool       `json:"secret_configured"`
	SecretMask       string     `json:"secret_mask"`
	CreatedBy        *uuid.UUID `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}
