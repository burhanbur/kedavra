package notification

import (
	"time"

	"github.com/google/uuid"
)

const TaskNotificationDeliver = "notification:deliver"

type NotificationJobPayload struct {
	DeliveryID string `json:"delivery_id"`
}

type ChannelRecord struct {
	ID              uuid.UUID  `gorm:"type:uuid;primaryKey"`
	Name            string     `gorm:"type:varchar(120);not null"`
	ChannelType     string     `gorm:"type:notification_channel_type;not null"`
	ConfigEncrypted string     `gorm:"type:text;not null"`
	MinSeverity     string     `gorm:"type:notification_min_severity;not null"`
	IsActive        bool       `gorm:"not null"`
	CreatedBy       *uuid.UUID `gorm:"type:uuid"`
	CreatedAt       time.Time  `gorm:"not null"`
	UpdatedAt       time.Time  `gorm:"not null"`
}

func (ChannelRecord) TableName() string { return "notification_channels" }

type DeliveryRecord struct {
	ID           uuid.UUID  `gorm:"type:uuid;primaryKey" json:"id"`
	ChannelID    uuid.UUID  `gorm:"type:uuid;not null" json:"channel_id"`
	ScanRunID    uuid.UUID  `gorm:"type:uuid;not null" json:"scan_run_id"`
	Status       string     `gorm:"type:delivery_status;not null" json:"status"`
	AttemptCount int        `gorm:"not null" json:"attempt_count"`
	LastError    *string    `gorm:"type:text" json:"last_error"`
	SentAt       *time.Time `gorm:"type:timestamptz" json:"sent_at"`
	CreatedAt    time.Time  `gorm:"not null" json:"created_at"`
}

func (DeliveryRecord) TableName() string { return "notification_deliveries" }

// MaskedChannelResponse never exposes config_encrypted, tokens, passwords, or full webhook URLs.
type MaskedChannelResponse struct {
	ID          uuid.UUID      `json:"id"`
	Name        string         `json:"name"`
	ChannelType string         `json:"channel_type"`
	MinSeverity string         `json:"min_severity"`
	IsActive    bool           `json:"is_active"`
	Summary     map[string]any `json:"summary"`
	CreatedBy   *uuid.UUID     `json:"created_by"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

type ChannelConfig struct {
	// Telegram
	BotToken string `json:"bot_token,omitempty"`
	ChatID   string `json:"chat_id,omitempty"`

	// Email (SMTP)
	SMTPHost  string `json:"smtp_host,omitempty"`
	SMTPPort  int    `json:"smtp_port,omitempty"`
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
	FromEmail string `json:"from_email,omitempty"`
	ToEmail   string `json:"to_email,omitempty"`

	// Webhook
	URL          string `json:"url,omitempty"`
	SecretHeader string `json:"secret_header,omitempty"`
}

type CreateChannelRequest struct {
	Name        string        `json:"name" validate:"required,min=2,max=120"`
	ChannelType string        `json:"channel_type" validate:"required,oneof=telegram email webhook"`
	MinSeverity string        `json:"min_severity" validate:"required,oneof=critical high medium"`
	IsActive    *bool         `json:"is_active"`
	Config      ChannelConfig `json:"config"`
}

type UpdateChannelRequest struct {
	Name        *string        `json:"name" validate:"omitempty,min=2,max=120"`
	MinSeverity *string        `json:"min_severity" validate:"omitempty,oneof=critical high medium"`
	IsActive    *bool          `json:"is_active"`
	Config      *ChannelConfig `json:"config"`
}

type DeliveryResponse struct {
	ID           uuid.UUID  `json:"id"`
	ChannelID    uuid.UUID  `json:"channel_id"`
	ChannelName  string     `json:"channel_name"`
	ChannelType  string     `json:"channel_type"`
	ScanRunID    uuid.UUID  `json:"scan_run_id"`
	Status       string     `json:"status"`
	AttemptCount int        `json:"attempt_count"`
	LastError    *string    `json:"last_error"`
	SentAt       *time.Time `json:"sent_at"`
	CreatedAt    time.Time  `json:"created_at"`
}
