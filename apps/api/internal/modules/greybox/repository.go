package greybox

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

var (
	ErrNotFound     = errors.New("greybox auth profile not found")
	ErrAssetMissing = errors.New("asset not found")
)

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository { return &Repository{db: db} }

func (r *Repository) WithinTxWithDB(ctx context.Context, fn func(txRepo *Repository, tx *gorm.DB) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(NewRepository(tx), tx)
	})
}

func (r *Repository) EnsureAssetExists(ctx context.Context, assetID uuid.UUID) error {
	var count int64
	if err := r.db.WithContext(ctx).Raw(`SELECT count(*) FROM assets WHERE id = ? AND deleted_at IS NULL`, assetID).Scan(&count).Error; err != nil {
		return fmt.Errorf("check asset: %w", err)
	}
	if count == 0 {
		return ErrAssetMissing
	}
	return nil
}

func (r *Repository) ListByAsset(ctx context.Context, assetID uuid.UUID) ([]AuthProfile, error) {
	var rows []AuthProfile
	if err := r.db.WithContext(ctx).
		Where("asset_id = ?", assetID).
		Order("created_at DESC, id DESC").
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list greybox profiles: %w", err)
	}
	return rows, nil
}

func (r *Repository) GetByAssetAndID(ctx context.Context, assetID, id uuid.UUID) (AuthProfile, error) {
	var row AuthProfile
	if err := r.db.WithContext(ctx).Where("id = ? AND asset_id = ?", id, assetID).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return AuthProfile{}, ErrNotFound
		}
		return AuthProfile{}, fmt.Errorf("get greybox profile: %w", err)
	}
	return row, nil
}

func (r *Repository) Create(ctx context.Context, row AuthProfile) (AuthProfile, error) {
	if err := r.db.WithContext(ctx).Create(&row).Error; err != nil {
		return AuthProfile{}, fmt.Errorf("create greybox profile: %w", err)
	}
	return row, nil
}

func (r *Repository) Update(ctx context.Context, assetID, id uuid.UUID, updates map[string]any) error {
	res := r.db.WithContext(ctx).Model(&AuthProfile{}).Where("id = ? AND asset_id = ?", id, assetID).Updates(updates)
	if res.Error != nil {
		return fmt.Errorf("update greybox profile: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) Delete(ctx context.Context, assetID, id uuid.UUID) error {
	res := r.db.WithContext(ctx).Where("id = ? AND asset_id = ?", id, assetID).Delete(&AuthProfile{})
	if res.Error != nil {
		return fmt.Errorf("delete greybox profile: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}
