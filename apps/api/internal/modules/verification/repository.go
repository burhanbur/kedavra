package verification

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

var (
	ErrAssetNotFound        = errors.New("asset not found")
	ErrVerificationNotFound = errors.New("verification record not found")
)

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) WithinTx(ctx context.Context, fn func(txStore store, tx *gorm.DB) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(NewRepository(tx), tx)
	})
}

func (r *Repository) GetAssetByID(ctx context.Context, assetID uuid.UUID) (AssetSnapshot, error) {
	var row AssetSnapshot
	err := r.db.WithContext(ctx).
		Table("assets").
		Select("id, base_url, hostname, environment, verification_status, verified_at").
		Where("id = ? AND deleted_at IS NULL", assetID).
		Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return AssetSnapshot{}, ErrAssetNotFound
	}
	if err != nil {
		return AssetSnapshot{}, fmt.Errorf("get asset for verification: %w", err)
	}
	return row, nil
}

func (r *Repository) UpdateAssetStatus(ctx context.Context, assetID uuid.UUID, status string, verifiedAt *time.Time, updatedAt time.Time) error {
	result := r.db.WithContext(ctx).
		Table("assets").
		Where("id = ? AND deleted_at IS NULL", assetID).
		Updates(map[string]any{
			"verification_status": status,
			"verified_at":         verifiedAt,
			"updated_at":          updatedAt,
		})
	if result.Error != nil {
		return fmt.Errorf("update asset verification status: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrAssetNotFound
	}
	return nil
}

func (r *Repository) ListByAssetID(ctx context.Context, assetID uuid.UUID) ([]AssetVerification, error) {
	var rows []AssetVerification
	if err := r.db.WithContext(ctx).
		Where("asset_id = ?", assetID).
		Order("created_at DESC, id DESC").
		Limit(20).
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list asset verifications: %w", err)
	}
	return rows, nil
}

func (r *Repository) GetByID(ctx context.Context, assetID, verificationID uuid.UUID) (AssetVerification, error) {
	var row AssetVerification
	err := r.db.WithContext(ctx).
		Where("id = ? AND asset_id = ?", verificationID, assetID).
		First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return AssetVerification{}, ErrVerificationNotFound
	}
	if err != nil {
		return AssetVerification{}, fmt.Errorf("get asset verification: %w", err)
	}
	return row, nil
}

func (r *Repository) ExpirePendingForAsset(ctx context.Context, assetID uuid.UUID) error {
	if err := r.db.WithContext(ctx).
		Model(&AssetVerification{}).
		Where("asset_id = ? AND status = ?", assetID, StatusPending).
		Updates(map[string]any{
			"status":     StatusExpired,
			"last_error": "Digantikan oleh challenge verifikasi baru.",
		}).Error; err != nil {
		return fmt.Errorf("expire pending verifications: %w", err)
	}
	return nil
}

func (r *Repository) Create(ctx context.Context, item AssetVerification) (AssetVerification, error) {
	if err := r.db.WithContext(ctx).Create(&item).Error; err != nil {
		return AssetVerification{}, fmt.Errorf("create asset verification: %w", err)
	}
	return item, nil
}

func (r *Repository) Update(ctx context.Context, item AssetVerification) (AssetVerification, error) {
	result := r.db.WithContext(ctx).
		Model(&AssetVerification{}).
		Where("id = ? AND asset_id = ?", item.ID, item.AssetID).
		Updates(map[string]any{
			"status":      item.Status,
			"last_error":  item.LastError,
			"verified_at": item.VerifiedAt,
		})
	if result.Error != nil {
		return AssetVerification{}, fmt.Errorf("update asset verification: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return AssetVerification{}, ErrVerificationNotFound
	}
	return r.GetByID(ctx, item.AssetID, item.ID)
}
