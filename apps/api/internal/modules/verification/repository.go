package verification

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrAssetNotFound        = errors.New("asset not found")
	ErrVerificationNotFound = errors.New("verification record not found")
	ErrVerificationStale    = errors.New("verification record is no longer eligible for update")
	ErrTargetChanged        = errors.New("asset target changed during verification")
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
	return r.getAsset(ctx, assetID, false)
}

func (r *Repository) GetAssetForUpdate(ctx context.Context, assetID uuid.UUID) (AssetSnapshot, error) {
	return r.getAsset(ctx, assetID, true)
}

func (r *Repository) getAsset(ctx context.Context, assetID uuid.UUID, forUpdate bool) (AssetSnapshot, error) {
	var row AssetSnapshot
	query := r.db.WithContext(ctx).
		Table("assets").
		Select("id, base_url, hostname, environment, verification_status, verified_at").
		Where("id = ? AND deleted_at IS NULL", assetID)
	if forUpdate {
		query = query.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := query.Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return AssetSnapshot{}, ErrAssetNotFound
	}
	if err != nil {
		return AssetSnapshot{}, fmt.Errorf("get asset for verification: %w", err)
	}
	return row, nil
}

func (r *Repository) UpdateAssetStatusIfTargetMatches(
	ctx context.Context,
	assetID uuid.UUID,
	expectedBaseURL, expectedHostname, expectedEnv string,
	status string,
	verifiedAt *time.Time,
	updatedAt time.Time,
) error {
	query := r.db.WithContext(ctx).
		Table("assets").
		Where("id = ? AND deleted_at IS NULL", assetID)
	if expectedBaseURL != "" || expectedHostname != "" || expectedEnv != "" {
		query = query.Where("base_url = ? AND hostname = ? AND environment = ?", expectedBaseURL, expectedHostname, expectedEnv)
	}
	if status != StatusVerified {
		query = query.Where("verification_status <> ?", StatusVerified)
	}
	result := query.Updates(map[string]any{
		"verification_status": status,
		"verified_at":         verifiedAt,
		"updated_at":          updatedAt,
	})
	if result.Error != nil {
		return fmt.Errorf("update asset verification status: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		if status == StatusVerified {
			return ErrTargetChanged
		}
		return nil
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
	return r.getByID(ctx, assetID, verificationID, false)
}

func (r *Repository) GetByIDForUpdate(ctx context.Context, assetID, verificationID uuid.UUID) (AssetVerification, error) {
	return r.getByID(ctx, assetID, verificationID, true)
}

func (r *Repository) getByID(ctx context.Context, assetID, verificationID uuid.UUID, forUpdate bool) (AssetVerification, error) {
	var row AssetVerification
	query := r.db.WithContext(ctx).
		Where("id = ? AND asset_id = ?", verificationID, assetID)
	if forUpdate {
		query = query.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := query.First(&row).Error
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

func (r *Repository) UpdateIfActive(ctx context.Context, item AssetVerification) (AssetVerification, error) {
	result := r.db.WithContext(ctx).
		Model(&AssetVerification{}).
		Where("id = ? AND asset_id = ? AND status IN ?", item.ID, item.AssetID, []string{StatusPending, StatusFailed}).
		Updates(map[string]any{
			"status":      item.Status,
			"last_error":  item.LastError,
			"verified_at": item.VerifiedAt,
		})
	if result.Error != nil {
		return AssetVerification{}, fmt.Errorf("update asset verification: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return AssetVerification{}, ErrVerificationStale
	}
	return r.GetByID(ctx, item.AssetID, item.ID)
}
