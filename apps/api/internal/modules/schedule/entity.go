package schedule

import (
	"time"

	"github.com/google/uuid"
)

type ScanSchedule struct {
	ID        uuid.UUID  `gorm:"type:uuid;primaryKey" json:"id"`
	AssetID   uuid.UUID  `gorm:"type:uuid;not null" json:"asset_id"`
	CronExpr  string     `gorm:"type:varchar(100);not null" json:"cron_expr"`
	Profile   string     `gorm:"type:scan_profile;not null;default:'passive'" json:"profile"`
	IsEnabled bool       `gorm:"not null;default:true" json:"is_enabled"`
	NextRunAt *time.Time `gorm:"type:timestamptz" json:"next_run_at"`
	LastRunAt *time.Time `gorm:"type:timestamptz" json:"last_run_at"`
	CreatedBy *uuid.UUID `gorm:"type:uuid" json:"created_by"`
	CreatedAt time.Time  `gorm:"not null" json:"created_at"`
	UpdatedAt time.Time  `gorm:"not null" json:"updated_at"`
}

func (ScanSchedule) TableName() string { return "scan_schedules" }

type CreateScheduleRequest struct {
	CronExpr  string `json:"cron_expr" validate:"required,max=100"`
	Profile   string `json:"profile" validate:"required,oneof=passive safe standard"`
	IsEnabled *bool  `json:"is_enabled"`
}

type UpdateScheduleRequest struct {
	CronExpr  *string `json:"cron_expr" validate:"omitempty,max=100"`
	Profile   *string `json:"profile" validate:"omitempty,oneof=passive safe standard"`
	IsEnabled *bool   `json:"is_enabled"`
}

type DispatchSummary struct {
	Checked    int `json:"checked"`
	Dispatched int `json:"dispatched"`
	Skipped    int `json:"skipped"`
	Failed     int `json:"failed"`
}
