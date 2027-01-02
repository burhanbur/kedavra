package findingcollab

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

var ErrNotFound = errors.New("record not found")

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) WithinTx(ctx context.Context, fn func(txRepo *Repository, tx *gorm.DB) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(&Repository{db: tx}, tx)
	})
}

func (r *Repository) FindingExists(ctx context.Context, findingID uuid.UUID) (bool, error) {
	var cnt int64
	if err := r.db.WithContext(ctx).Table("findings").Where("id = ?", findingID).Count(&cnt).Error; err != nil {
		return false, err
	}
	return cnt > 0, nil
}

func (r *Repository) ListComments(ctx context.Context, findingID uuid.UUID) ([]FindingComment, error) {
	var rows []FindingComment
	err := r.db.WithContext(ctx).
		Table("finding_comments fc").
		Select("fc.id, fc.finding_id, fc.author_id, u.name AS author_name, fc.body, fc.created_at, fc.updated_at, fc.deleted_at").
		Joins("LEFT JOIN users u ON u.id = fc.author_id").
		Where("fc.finding_id = ? AND fc.deleted_at IS NULL", findingID).
		Order("fc.created_at ASC").
		Scan(&rows).Error
	return rows, err
}

func (r *Repository) GetComment(ctx context.Context, findingID, commentID uuid.UUID) (FindingComment, error) {
	var row FindingComment
	tx := r.db.WithContext(ctx).
		Table("finding_comments fc").
		Select("fc.id, fc.finding_id, fc.author_id, u.name AS author_name, fc.body, fc.created_at, fc.updated_at, fc.deleted_at").
		Joins("LEFT JOIN users u ON u.id = fc.author_id").
		Where("fc.id = ? AND fc.finding_id = ? AND fc.deleted_at IS NULL", commentID, findingID).
		Limit(1).
		Scan(&row)
	if tx.Error != nil {
		return FindingComment{}, tx.Error
	}
	if row.ID == uuid.Nil {
		return FindingComment{}, ErrNotFound
	}
	return row, nil
}

func (r *Repository) CreateComment(ctx context.Context, c FindingComment) error {
	return r.db.WithContext(ctx).Omit("AuthorName").Create(&c).Error
}

func (r *Repository) UpdateCommentBody(ctx context.Context, findingID, commentID uuid.UUID, body string, now time.Time) (int64, error) {
	res := r.db.WithContext(ctx).
		Model(&FindingComment{}).
		Where("id = ? AND finding_id = ? AND deleted_at IS NULL", commentID, findingID).
		Updates(map[string]any{"body": body, "updated_at": now})
	return res.RowsAffected, res.Error
}

func (r *Repository) SoftDeleteComment(ctx context.Context, findingID, commentID uuid.UUID, now time.Time) (int64, error) {
	res := r.db.WithContext(ctx).
		Model(&FindingComment{}).
		Where("id = ? AND finding_id = ? AND deleted_at IS NULL", commentID, findingID).
		Updates(map[string]any{"deleted_at": now, "updated_at": now})
	return res.RowsAffected, res.Error
}

func (r *Repository) ListEvidences(ctx context.Context, findingID uuid.UUID) ([]FindingEvidence, error) {
	var rows []FindingEvidence
	err := r.db.WithContext(ctx).
		Table("finding_evidences fe").
		Select("fe.id, fe.finding_id, fe.storage_key, fe.original_name, fe.mime_type, fe.size_bytes, fe.uploaded_by, u.name AS uploader_name, fe.created_at").
		Joins("LEFT JOIN users u ON u.id = fe.uploaded_by").
		Where("fe.finding_id = ?", findingID).
		Order("fe.created_at ASC").
		Scan(&rows).Error
	return rows, err
}

func (r *Repository) GetEvidence(ctx context.Context, findingID, evidenceID uuid.UUID) (FindingEvidence, error) {
	var row FindingEvidence
	tx := r.db.WithContext(ctx).
		Table("finding_evidences fe").
		Select("fe.id, fe.finding_id, fe.storage_key, fe.original_name, fe.mime_type, fe.size_bytes, fe.uploaded_by, u.name AS uploader_name, fe.created_at").
		Joins("LEFT JOIN users u ON u.id = fe.uploaded_by").
		Where("fe.id = ? AND fe.finding_id = ?", evidenceID, findingID).
		Limit(1).
		Scan(&row)
	if tx.Error != nil {
		return FindingEvidence{}, tx.Error
	}
	if row.ID == uuid.Nil {
		return FindingEvidence{}, ErrNotFound
	}
	return row, nil
}

func (r *Repository) CreateEvidence(ctx context.Context, e FindingEvidence) error {
	return r.db.WithContext(ctx).Omit("UploaderName").Create(&e).Error
}

func (r *Repository) DeleteEvidence(ctx context.Context, findingID, evidenceID uuid.UUID) (int64, error) {
	res := r.db.WithContext(ctx).
		Where("id = ? AND finding_id = ?", evidenceID, findingID).
		Delete(&FindingEvidence{})
	return res.RowsAffected, res.Error
}
