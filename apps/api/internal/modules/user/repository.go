package user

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
	ErrNotFound        = errors.New("user not found")
	ErrConflict        = errors.New("user identifier already exists")
	ErrLastSystemAdmin = errors.New("last active system administrator")
)

const userIDCondition = "id = ?"

// Repository provides user persistence and authentication-safe lookups.
type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db}
}

// List returns a page of non-deleted users and the filtered total.
func (r *Repository) List(ctx context.Context, params pagination.Params, search string) ([]User, int64, error) {
	query := r.db.WithContext(ctx).Model(&User{})
	if search != "" {
		pattern := "%" + strings.ToLower(search) + "%"
		query = query.Where("lower(username) LIKE ? OR lower(email) LIKE ? OR lower(name) LIKE ?", pattern, pattern, pattern)
	}

	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count users: %w", err)
	}

	var users []User
	if err := query.
		Select("id", "username", "email", "name", "is_active", "created_at", "updated_at").
		Order("created_at DESC, id DESC").
		Limit(params.PerPage).
		Offset(params.Offset()).
		Find(&users).Error; err != nil {
		return nil, 0, fmt.Errorf("list users: %w", err)
	}
	return users, total, nil
}

// FindByLogin finds an active, non-deleted user by normalized username or email.
func (r *Repository) FindByLogin(ctx context.Context, login string) (User, error) {
	normalized := strings.ToLower(strings.TrimSpace(login))
	var result User
	err := r.db.WithContext(ctx).
		Select("id", "username", "email", "password_hash", "name", "is_active", "created_at", "updated_at", "deleted_at").
		Where("(lower(email) = ? OR lower(username) = ?) AND is_active = ?", normalized, normalized, true).
		First(&result).Error
	return mapResult(result, err)
}

// FindActiveByID finds the current active, non-deleted account state.
func (r *Repository) FindActiveByID(ctx context.Context, id string) (User, error) {
	parsedID, err := parseID(id)
	if err != nil {
		return User{}, err
	}

	var result User
	err = r.db.WithContext(ctx).
		Select("id", "username", "email", "name", "is_active", "created_at", "updated_at", "deleted_at").
		Where("id = ? AND is_active = ?", parsedID, true).
		First(&result).Error
	return mapResult(result, err)
}

// FindByID returns a non-deleted user for management operations.
func (r *Repository) FindByID(ctx context.Context, id string) (User, error) {
	parsedID, err := parseID(id)
	if err != nil {
		return User{}, err
	}
	var result User
	err = r.db.WithContext(ctx).
		Select("id", "username", "email", "name", "is_active", "created_at", "updated_at").
		First(&result, userIDCondition, parsedID).Error
	return mapResult(result, err)
}

// Create persists a new user.
func (r *Repository) Create(ctx context.Context, account *User) error {
	if err := r.db.WithContext(ctx).Create(account).Error; err != nil {
		return mapWriteError("create user", err)
	}
	return nil
}

// Update changes allowlisted account fields and returns current state.
func (r *Repository) Update(ctx context.Context, id string, updates map[string]any) (User, error) {
	parsedID, err := parseID(id)
	if err != nil {
		return User{}, err
	}

	disabling, _ := updates["is_active"].(bool)
	disabling = updates["is_active"] != nil && !disabling
	write := func(tx *gorm.DB) error {
		if disabling {
			if err := lockSystemAdmin(tx); err != nil {
				return err
			}
			allowed, err := canDisableUser(tx, parsedID)
			if err != nil {
				return err
			}
			if !allowed {
				return ErrLastSystemAdmin
			}
		}
		result := tx.Model(&User{}).Where(userIDCondition, parsedID).Updates(updates)
		if result.Error != nil {
			return mapWriteError("update user", result.Error)
		}
		if result.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	}
	if err := r.db.WithContext(ctx).Transaction(write); err != nil {
		return User{}, err
	}
	return r.FindByID(ctx, id)
}

// Delete soft-deletes and disables an account.
func (r *Repository) Delete(ctx context.Context, id string) (User, error) {
	parsedID, err := parseID(id)
	if err != nil {
		return User{}, err
	}

	account, err := r.FindByID(ctx, id)
	if err != nil {
		return User{}, err
	}
	if err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockSystemAdmin(tx); err != nil {
			return err
		}
		allowed, err := canDisableUser(tx, parsedID)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrLastSystemAdmin
		}
		if err := tx.Model(&User{}).Where(userIDCondition, parsedID).Update("is_active", false).Error; err != nil {
			return err
		}
		return tx.Delete(&User{}, userIDCondition, parsedID).Error
	}); err != nil {
		return User{}, fmt.Errorf("delete user: %w", err)
	}
	return account, nil
}

func lockSystemAdmin(tx *gorm.DB) error {
	if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtext('rbac:system-admin'))").Error; err != nil {
		return fmt.Errorf("lock system administrator state: %w", err)
	}
	return nil
}

func canDisableUser(tx *gorm.DB, userID uuid.UUID) (bool, error) {
	var hasSystemRole bool
	if err := tx.Raw(`SELECT EXISTS (
SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
WHERE ur.user_id = ? AND r.is_system = TRUE AND r.deleted_at IS NULL)`, userID).Scan(&hasSystemRole).Error; err != nil {
		return false, fmt.Errorf("check user system role: %w", err)
	}
	if !hasSystemRole {
		return true, nil
	}
	var activeSystemAdmins int64
	if err := tx.Raw(`SELECT count(DISTINCT u.id)
FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
WHERE u.deleted_at IS NULL AND u.is_active = TRUE AND r.deleted_at IS NULL AND r.is_system = TRUE`).Scan(&activeSystemAdmins).Error; err != nil {
		return false, fmt.Errorf("count active system administrators: %w", err)
	}
	return activeSystemAdmins > 1, nil
}

func parseID(id string) (uuid.UUID, error) {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return uuid.Nil, ErrNotFound
	}
	return parsed, nil
}

func mapResult(result User, err error) (User, error) {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("query user: %w", err)
	}
	return result, nil
}

func mapWriteError(operation string, err error) error {
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && postgresError.Code == "23505" {
		return ErrConflict
	}
	return fmt.Errorf("%s: %w", operation, err)
}
