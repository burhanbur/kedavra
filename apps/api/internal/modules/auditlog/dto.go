package auditlog

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Entry is the domain input used by services to append an audit log record.
type Entry struct {
	ActorID      *uuid.UUID
	Action       string
	ResourceType string
	ResourceID   *uuid.UUID
	Metadata     map[string]any
	IPAddress    string
}

// ListFilter contains optional filters for listing audit logs.
type ListFilter struct {
	Action       string
	ResourceType string
	ResourceID   *uuid.UUID
	ActorID      *uuid.UUID
}

// Response is the serialized API payload for a single audit log row.
type Response struct {
	ID           uuid.UUID       `json:"id"`
	ActorID      *uuid.UUID      `json:"actor_id"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   *uuid.UUID      `json:"resource_id"`
	Metadata     json.RawMessage `json:"metadata"`
	IPAddress    *string         `json:"ip_address"`
	CreatedAt    time.Time       `json:"created_at"`
}
