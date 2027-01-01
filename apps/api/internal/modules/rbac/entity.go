package rbac

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

type Role struct {
	ID          uuid.UUID `gorm:"type:uuid;primaryKey"`
	Code        string    `gorm:"size:80;not null"`
	Name        string    `gorm:"size:120;not null"`
	Description *string
	IsSystem    bool `gorm:"not null"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
	DeletedAt   gorm.DeletedAt `gorm:"index"`
}

type Permission struct {
	ID          uuid.UUID `gorm:"type:uuid;primaryKey"`
	Code        string    `gorm:"size:120;not null"`
	Name        string    `gorm:"size:120;not null"`
	Description *string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}
