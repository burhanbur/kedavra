package auditlog

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// AuditLog maps to the audit_logs table.
type AuditLog struct {
	ID           uuid.UUID       `gorm:"type:uuid;primaryKey"`
	ActorID      *uuid.UUID      `gorm:"type:uuid"`
	Action       string          `gorm:"type:varchar(120);not null"`
	ResourceType string          `gorm:"type:varchar(80);not null"`
	ResourceID   *uuid.UUID      `gorm:"type:uuid"`
	Metadata     json.RawMessage `gorm:"type:jsonb;not null;default:'{}'"`
	IPAddress    *string         `gorm:"type:varchar(45)"`
	CreatedAt    time.Time       `gorm:"not null"`
}

func (AuditLog) TableName() string {
	return "audit_logs"
}
