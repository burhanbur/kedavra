package findingcollab

import (
	"time"

	"github.com/google/uuid"
)

const (
	MaxCommentRunes   = 4000
	MaxEvidenceBytes  = 2 * 1024 * 1024
	DefaultStorageDir = "./storage/finding-evidences"
)

// AllowedEvidenceMIMEs is the strict allowlist for PoC/evidence attachments.
var AllowedEvidenceMIMEs = []string{
	"image/png",
	"image/jpeg",
	"image/webp",
	"application/pdf",
	"text/plain",
}

type FindingComment struct {
	ID         uuid.UUID  `gorm:"column:id;primaryKey"`
	FindingID  uuid.UUID  `gorm:"column:finding_id"`
	AuthorID   *uuid.UUID `gorm:"column:author_id"`
	AuthorName *string    `gorm:"column:author_name;->"`
	Body       string     `gorm:"column:body"`
	CreatedAt  time.Time  `gorm:"column:created_at"`
	UpdatedAt  time.Time  `gorm:"column:updated_at"`
	DeletedAt  *time.Time `gorm:"column:deleted_at"`
}

func (FindingComment) TableName() string { return "finding_comments" }

type FindingEvidence struct {
	ID           uuid.UUID  `gorm:"column:id;primaryKey"`
	FindingID    uuid.UUID  `gorm:"column:finding_id"`
	StorageKey   string     `gorm:"column:storage_key"`
	OriginalName string     `gorm:"column:original_name"`
	MimeType     string     `gorm:"column:mime_type"`
	SizeBytes    int64      `gorm:"column:size_bytes"`
	UploadedBy   *uuid.UUID `gorm:"column:uploaded_by"`
	UploaderName *string    `gorm:"column:uploader_name;->"`
	CreatedAt    time.Time  `gorm:"column:created_at"`
}

func (FindingEvidence) TableName() string { return "finding_evidences" }

type CommentResponse struct {
	ID         uuid.UUID  `json:"id"`
	FindingID  uuid.UUID  `json:"finding_id"`
	AuthorID   *uuid.UUID `json:"author_id"`
	AuthorName string     `json:"author_name"`
	Body       string     `json:"body"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// EvidenceResponse intentionally omits storage_key and filesystem paths.
type EvidenceResponse struct {
	ID           uuid.UUID  `json:"id"`
	FindingID    uuid.UUID  `json:"finding_id"`
	OriginalName string     `json:"original_name"`
	MimeType     string     `json:"mime_type"`
	SizeBytes    int64      `json:"size_bytes"`
	UploadedBy   *uuid.UUID `json:"uploaded_by"`
	UploaderName string     `json:"uploader_name"`
	CreatedAt    time.Time  `json:"created_at"`
}

type CreateCommentRequest struct {
	Body string `json:"body" validate:"required,max=4000"`
}

type UpdateCommentRequest struct {
	Body string `json:"body" validate:"required,max=4000"`
}

func toCommentResponse(c FindingComment) CommentResponse {
	name := "Pengguna"
	if c.AuthorName != nil && *c.AuthorName != "" {
		name = *c.AuthorName
	}
	return CommentResponse{
		ID:         c.ID,
		FindingID:  c.FindingID,
		AuthorID:   c.AuthorID,
		AuthorName: name,
		Body:       c.Body,
		CreatedAt:  c.CreatedAt,
		UpdatedAt:  c.UpdatedAt,
	}
}

func toEvidenceResponse(e FindingEvidence) EvidenceResponse {
	name := "Pengguna"
	if e.UploaderName != nil && *e.UploaderName != "" {
		name = *e.UploaderName
	}
	return EvidenceResponse{
		ID:           e.ID,
		FindingID:    e.FindingID,
		OriginalName: e.OriginalName,
		MimeType:     e.MimeType,
		SizeBytes:    e.SizeBytes,
		UploadedBy:   e.UploadedBy,
		UploaderName: name,
		CreatedAt:    e.CreatedAt,
	}
}
