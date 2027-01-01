package asset

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
)

var (
	ErrNotFound = errors.New("asset not found")
	ErrConflict = errors.New("asset hostname and environment already exist")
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

func (r *Repository) Create(ctx context.Context, item Asset) (Asset, error) {
	if err := r.db.WithContext(ctx).Create(&item).Error; err != nil {
		if isUniqueViolation(err) {
			return Asset{}, ErrConflict
		}
		return Asset{}, fmt.Errorf("create asset: %w", err)
	}
	return item, nil
}

func (r *Repository) GetByID(ctx context.Context, id uuid.UUID) (Asset, error) {
	var item Asset
	err := r.db.WithContext(ctx).Where("id = ?", id).First(&item).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Asset{}, ErrNotFound
	}
	if err != nil {
		return Asset{}, fmt.Errorf("get asset: %w", err)
	}
	return item, nil
}

func (r *Repository) List(ctx context.Context, params pagination.Params, filter ListFilter) ([]Asset, int64, error) {
	query := r.db.WithContext(ctx).Model(&Asset{})
	if search := strings.TrimSpace(filter.Search); search != "" {
		pattern := "%" + strings.ToLower(search) + "%"
		query = query.Where("lower(name) LIKE ? OR lower(hostname) LIKE ?", pattern, pattern)
	}
	if filter.Environment != "" {
		query = query.Where("environment = ?", filter.Environment)
	}
	if filter.AppStack != "" {
		query = query.Where("app_stack = ?", filter.AppStack)
	}
	if filter.VerificationStatus != "" {
		query = query.Where("verification_status = ?", filter.VerificationStatus)
	}

	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count assets: %w", err)
	}

	var items []Asset
	if err := query.
		Order("created_at DESC, id DESC").
		Limit(params.PerPage).
		Offset(params.Offset()).
		Find(&items).Error; err != nil {
		return nil, 0, fmt.Errorf("list assets: %w", err)
	}
	return items, total, nil
}

func (r *Repository) Update(ctx context.Context, item Asset) (Asset, error) {
	result := r.db.WithContext(ctx).Model(&Asset{}).
		Where("id = ?", item.ID).
		Updates(map[string]any{
			"name":                item.Name,
			"base_url":            item.BaseURL,
			"hostname":            item.Hostname,
			"environment":         item.Environment,
			"app_stack":           item.AppStack,
			"proxy_type":          item.ProxyType,
			"criticality":         item.Criticality,
			"verification_status": item.VerificationStatus,
			"verified_at":         item.VerifiedAt,
			"tags":                item.Tags,
			"notes":               item.Notes,
			"updated_at":          item.UpdatedAt,
		})
	if result.Error != nil {
		if isUniqueViolation(result.Error) {
			return Asset{}, ErrConflict
		}
		return Asset{}, fmt.Errorf("update asset: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return Asset{}, ErrNotFound
	}
	return r.GetByID(ctx, item.ID)
}

func (r *Repository) Delete(ctx context.Context, id uuid.UUID) error {
	result := r.db.WithContext(ctx).Where("id = ?", id).Delete(&Asset{})
	if result.Error != nil {
		return fmt.Errorf("delete asset: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
