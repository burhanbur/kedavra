package rbac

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
	ErrNotFound             = errors.New("RBAC resource not found")
	ErrConflict             = errors.New("RBAC resource conflict")
	ErrInvalidAssignment    = errors.New("invalid RBAC assignment")
	ErrLastSystemAdmin      = errors.New("last active system administrator")
	ErrSystemRoleAssignment = errors.New("system role assignment requires system administrator")
)

// Repository manages current permissions and RBAC assignments in PostgreSQL.
type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db}
}

// HasPermission reports whether an active user currently has a permission through an active role.
func (r *Repository) HasPermission(ctx context.Context, userID, permissionCode string) (bool, error) {
	parsedID, err := uuid.Parse(userID)
	if err != nil {
		return false, nil
	}

	var exists bool
	err = r.db.WithContext(ctx).Raw(`
SELECT EXISTS (
    SELECT 1
    FROM user_roles ur
    JOIN roles r ON r.id = ur.role_id AND r.deleted_at IS NULL
    JOIN role_permissions rp ON rp.role_id = r.id
    JOIN permissions p ON p.id = rp.permission_id
    JOIN users u ON u.id = ur.user_id AND u.deleted_at IS NULL AND u.is_active = TRUE
    WHERE ur.user_id = ? AND p.code = ?
)`, parsedID, permissionCode).Scan(&exists).Error
	if err != nil {
		return false, fmt.Errorf("check user permission: %w", err)
	}
	return exists, nil
}

// CanDisableUser prevents disabling or deleting the last active system administrator.
func (r *Repository) CanDisableUser(ctx context.Context, userID string) (bool, error) {
	parsedID, err := uuid.Parse(userID)
	if err != nil {
		return false, ErrNotFound
	}
	var hasSystemRole bool
	if err := r.db.WithContext(ctx).Raw(`SELECT EXISTS (
SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
WHERE ur.user_id = ? AND r.is_system = TRUE AND r.deleted_at IS NULL)`, parsedID).Scan(&hasSystemRole).Error; err != nil {
		return false, fmt.Errorf("check user system role: %w", err)
	}
	if !hasSystemRole {
		return true, nil
	}
	var activeSystemAdmins int64
	if err := r.db.WithContext(ctx).Raw(`SELECT count(DISTINCT u.id)
FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
WHERE u.deleted_at IS NULL AND u.is_active = TRUE AND r.deleted_at IS NULL AND r.is_system = TRUE`).Scan(&activeSystemAdmins).Error; err != nil {
		return false, fmt.Errorf("count active system administrators: %w", err)
	}
	return activeSystemAdmins > 1, nil
}

func (r *Repository) ListRoles(ctx context.Context, params pagination.Params, search string) ([]Role, int64, error) {
	query := r.db.WithContext(ctx).Model(&Role{})
	if search != "" {
		pattern := "%" + strings.ToLower(search) + "%"
		query = query.Where("lower(code) LIKE ? OR lower(name) LIKE ?", pattern, pattern)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count roles: %w", err)
	}
	var roles []Role
	if err := query.Order("is_system DESC, code ASC").Limit(params.PerPage).Offset(params.Offset()).Find(&roles).Error; err != nil {
		return nil, 0, fmt.Errorf("list roles: %w", err)
	}
	return roles, total, nil
}

func (r *Repository) FindRole(ctx context.Context, id string) (Role, error) {
	parsedID, err := uuid.Parse(id)
	if err != nil {
		return Role{}, ErrNotFound
	}
	var role Role
	if err := r.db.WithContext(ctx).First(&role, "id = ?", parsedID).Error; err != nil {
		return Role{}, mapReadError("find role", err)
	}
	return role, nil
}

func (r *Repository) CreateRole(ctx context.Context, role *Role) error {
	if err := r.db.WithContext(ctx).Create(role).Error; err != nil {
		return mapWriteError("create role", err)
	}
	return nil
}

func (r *Repository) UpdateRole(ctx context.Context, id string, updates map[string]any) (Role, error) {
	parsedID, err := uuid.Parse(id)
	if err != nil {
		return Role{}, ErrNotFound
	}
	result := r.db.WithContext(ctx).Model(&Role{}).Where("id = ? AND is_system = FALSE", parsedID).Updates(updates)
	if result.Error != nil {
		return Role{}, mapWriteError("update role", result.Error)
	}
	if result.RowsAffected == 0 {
		return Role{}, ErrNotFound
	}
	return r.FindRole(ctx, id)
}

func (r *Repository) DeleteRole(ctx context.Context, id uuid.UUID) error {
	result := r.db.WithContext(ctx).Where("id = ? AND is_system = FALSE", id).Delete(&Role{})
	if result.Error != nil {
		return mapWriteError("delete role", result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) ListPermissions(ctx context.Context, params pagination.Params, search string) ([]Permission, int64, error) {
	query := r.db.WithContext(ctx).Model(&Permission{})
	if search != "" {
		pattern := "%" + strings.ToLower(search) + "%"
		query = query.Where("lower(code) LIKE ? OR lower(name) LIKE ?", pattern, pattern)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count permissions: %w", err)
	}
	var permissions []Permission
	if err := query.Order("code ASC").Limit(params.PerPage).Offset(params.Offset()).Find(&permissions).Error; err != nil {
		return nil, 0, fmt.Errorf("list permissions: %w", err)
	}
	return permissions, total, nil
}

func (r *Repository) ListUserRoles(ctx context.Context, userID uuid.UUID) ([]Role, error) {
	var userCount int64
	if err := r.db.WithContext(ctx).Raw("SELECT count(*) FROM users WHERE id = ? AND deleted_at IS NULL", userID).Scan(&userCount).Error; err != nil {
		return nil, fmt.Errorf("validate assignment user: %w", err)
	}
	if userCount != 1 {
		return nil, ErrNotFound
	}
	var roles []Role
	if err := r.db.WithContext(ctx).
		Table("roles AS r").
		Select("r.*").
		Joins("JOIN user_roles ur ON ur.role_id = r.id").
		Where("ur.user_id = ? AND r.deleted_at IS NULL", userID).
		Order("r.is_system DESC, r.code ASC").
		Scan(&roles).Error; err != nil {
		return nil, fmt.Errorf("list user roles: %w", err)
	}
	return roles, nil
}

func (r *Repository) ListRolePermissions(ctx context.Context, roleID uuid.UUID) ([]Permission, error) {
	var roleCount int64
	if err := r.db.WithContext(ctx).Raw("SELECT count(*) FROM roles WHERE id = ? AND deleted_at IS NULL", roleID).Scan(&roleCount).Error; err != nil {
		return nil, fmt.Errorf("validate assignment role: %w", err)
	}
	if roleCount != 1 {
		return nil, ErrNotFound
	}
	var permissions []Permission
	if err := r.db.WithContext(ctx).
		Table("permissions AS p").
		Select("p.*").
		Joins("JOIN role_permissions rp ON rp.permission_id = p.id").
		Where("rp.role_id = ?", roleID).
		Order("p.code ASC").
		Scan(&permissions).Error; err != nil {
		return nil, fmt.Errorf("list role permissions: %w", err)
	}
	return permissions, nil
}

func (r *Repository) ReplaceUserRoles(ctx context.Context, userID uuid.UUID, roleIDs []uuid.UUID, actorID uuid.UUID) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtext('rbac:system-admin'))").Error; err != nil {
			return fmt.Errorf("lock system admin assignment: %w", err)
		}
		var userCount int64
		if err := tx.Raw("SELECT count(*) FROM users WHERE id = ? AND deleted_at IS NULL", userID).Scan(&userCount).Error; err != nil {
			return fmt.Errorf("validate assignment user: %w", err)
		}
		if userCount != 1 || !validIDs(tx, "roles", roleIDs, true) {
			return ErrInvalidAssignment
		}
		replacementHasSystem, err := includesSystemRole(tx, roleIDs)
		if err != nil {
			return err
		}
		if replacementHasSystem {
			actorIsSystem, err := userHasSystemRole(tx, actorID)
			if err != nil {
				return err
			}
			if !actorIsSystem {
				return ErrSystemRoleAssignment
			}
		}
		removesLast, err := removesLastSystemRole(tx, userID, replacementHasSystem)
		if err != nil {
			return err
		}
		if removesLast {
			return ErrLastSystemAdmin
		}
		if err := tx.Exec("DELETE FROM user_roles WHERE user_id = ?", userID).Error; err != nil {
			return fmt.Errorf("clear user roles: %w", err)
		}
		for _, roleID := range roleIDs {
			if err := tx.Exec("INSERT INTO user_roles (user_id, role_id, created_by) VALUES (?, ?, ?)", userID, roleID, actorID).Error; err != nil {
				return mapWriteError("assign user role", err)
			}
		}
		return nil
	})
}

func (r *Repository) ReplaceRolePermissions(ctx context.Context, roleID uuid.UUID, permissionIDs []uuid.UUID, actorID uuid.UUID) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var roleCount int64
		if err := tx.Raw("SELECT count(*) FROM roles WHERE id = ? AND deleted_at IS NULL AND is_system = FALSE", roleID).Scan(&roleCount).Error; err != nil {
			return fmt.Errorf("validate permission role: %w", err)
		}
		if roleCount != 1 || !validIDs(tx, "permissions", permissionIDs, false) {
			return ErrInvalidAssignment
		}
		if err := tx.Exec("DELETE FROM role_permissions WHERE role_id = ?", roleID).Error; err != nil {
			return fmt.Errorf("clear role permissions: %w", err)
		}
		for _, permissionID := range permissionIDs {
			if err := tx.Exec("INSERT INTO role_permissions (role_id, permission_id, created_by) VALUES (?, ?, ?)", roleID, permissionID, actorID).Error; err != nil {
				return mapWriteError("assign role permission", err)
			}
		}
		return nil
	})
}

func validIDs(tx *gorm.DB, table string, ids []uuid.UUID, softDelete bool) bool {
	if len(ids) == 0 {
		return true
	}
	query := "SELECT count(*) FROM " + table + " WHERE id IN ?"
	if softDelete {
		query += " AND deleted_at IS NULL"
	}
	var count int64
	return tx.Raw(query, ids).Scan(&count).Error == nil && count == int64(len(ids))
}

func includesSystemRole(tx *gorm.DB, roleIDs []uuid.UUID) (bool, error) {
	if len(roleIDs) == 0 {
		return false, nil
	}
	var exists bool
	if err := tx.Raw("SELECT EXISTS (SELECT 1 FROM roles WHERE id IN ? AND is_system = TRUE AND deleted_at IS NULL)", roleIDs).Scan(&exists).Error; err != nil {
		return false, fmt.Errorf("check replacement system role: %w", err)
	}
	return exists, nil
}

func userHasSystemRole(tx *gorm.DB, userID uuid.UUID) (bool, error) {
	var exists bool
	if err := tx.Raw(`SELECT EXISTS (
SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
JOIN users u ON u.id = ur.user_id
WHERE ur.user_id = ? AND r.is_system = TRUE AND r.deleted_at IS NULL
AND u.is_active = TRUE AND u.deleted_at IS NULL)`, userID).Scan(&exists).Error; err != nil {
		return false, fmt.Errorf("check actor system role: %w", err)
	}
	return exists, nil
}

func removesLastSystemRole(tx *gorm.DB, userID uuid.UUID, replacementHasSystem bool) (bool, error) {
	currentlySystem, err := userHasSystemRole(tx, userID)
	if err != nil {
		return false, err
	}
	if !currentlySystem || replacementHasSystem {
		return false, nil
	}
	var activeSystemAdmins int64
	if err := tx.Raw(`SELECT count(DISTINCT u.id)
FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
WHERE u.deleted_at IS NULL AND u.is_active = TRUE AND r.deleted_at IS NULL AND r.is_system = TRUE`).Scan(&activeSystemAdmins).Error; err != nil {
		return false, fmt.Errorf("count active system administrators: %w", err)
	}
	return activeSystemAdmins <= 1, nil
}

func mapReadError(operation string, err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotFound
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func mapWriteError(operation string, err error) error {
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "23505":
			return ErrConflict
		case "23503":
			return ErrInvalidAssignment
		}
	}
	return fmt.Errorf("%s: %w", operation, err)
}
