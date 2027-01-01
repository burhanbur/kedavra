package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/rbac"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/password"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const systemAdminRoleCode = "system-admin"

// SeedPermissions inserts or updates PermissionCatalog idempotently without modifying users.
func SeedPermissions(ctx context.Context, db *gorm.DB) (int, error) {
	var count int
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtext('bootstrap:permission-catalog'))").Error; err != nil {
			return fmt.Errorf("lock permission seed: %w", err)
		}
		ids, err := upsertPermissions(tx)
		if err != nil {
			return err
		}
		count = len(ids)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

type AdminInput struct {
	Username string
	Email    string
	Password string
	Name     string
}

// Admin creates or updates the controlled initial administrator and RBAC catalog.
func Admin(ctx context.Context, db *gorm.DB, input AdminInput) error {
	input.Username = strings.ToLower(strings.TrimSpace(input.Username))
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	input.Name = strings.TrimSpace(input.Name)
	if input.Username == "" || input.Email == "" || input.Name == "" || len(input.Password) < 8 || len(input.Password) > 128 {
		return fmt.Errorf("bootstrap admin input is incomplete or invalid")
	}

	hash, err := password.Hash(input.Password)
	if err != nil {
		return fmt.Errorf("hash bootstrap password: %w", err)
	}

	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtext('bootstrap:system-admin'))").Error; err != nil {
			return fmt.Errorf("lock administrator bootstrap: %w", err)
		}

		permissionIDs, err := upsertPermissions(tx)
		if err != nil {
			return err
		}
		role, err := ensureSystemRole(tx)
		if err != nil {
			return err
		}
		account, err := ensureAdminUser(tx, input, hash)
		if err != nil {
			return err
		}
		if err := assignPermissions(tx, role.ID, permissionIDs, account.ID); err != nil {
			return err
		}
		if err := tx.Table("user_roles").Clauses(clause.OnConflict{DoNothing: true}).Create(map[string]any{
			"user_id": account.ID, "role_id": role.ID, "created_by": account.ID,
		}).Error; err != nil {
			return fmt.Errorf("assign bootstrap role: %w", err)
		}
		return nil
	})
}

func upsertPermissions(tx *gorm.DB) ([]uuid.UUID, error) {
	ids := make([]uuid.UUID, 0, len(rbac.PermissionCatalog))
	for _, definition := range rbac.PermissionCatalog {
		var permission rbac.Permission
		err := tx.Where("code = ?", definition.Code).First(&permission).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			id, idErr := uuid.NewV7()
			if idErr != nil {
				return nil, fmt.Errorf("generate permission ID: %w", idErr)
			}
			description := definition.Description
			permission = rbac.Permission{ID: id, Code: definition.Code, Name: definition.Name, Description: &description}
			if createErr := tx.Create(&permission).Error; createErr != nil {
				return nil, fmt.Errorf("create permission %s: %w", definition.Code, createErr)
			}
		} else if err != nil {
			return nil, fmt.Errorf("find permission %s: %w", definition.Code, err)
		} else {
			description := definition.Description
			if updateErr := tx.Model(&permission).Updates(map[string]any{"name": definition.Name, "description": description}).Error; updateErr != nil {
				return nil, fmt.Errorf("update permission %s: %w", definition.Code, updateErr)
			}
		}
		ids = append(ids, permission.ID)
	}
	return ids, nil
}

func ensureSystemRole(tx *gorm.DB) (rbac.Role, error) {
	var role rbac.Role
	err := tx.Where("code = ?", systemAdminRoleCode).First(&role).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		id, idErr := uuid.NewV7()
		if idErr != nil {
			return rbac.Role{}, fmt.Errorf("generate system role ID: %w", idErr)
		}
		description := "Role sistem dengan seluruh permission aplikasi."
		role = rbac.Role{ID: id, Code: systemAdminRoleCode, Name: "System Administrator", Description: &description, IsSystem: true}
		if createErr := tx.Create(&role).Error; createErr != nil {
			return rbac.Role{}, fmt.Errorf("create system role: %w", createErr)
		}
		return role, nil
	}
	if err != nil {
		return rbac.Role{}, fmt.Errorf("find system role: %w", err)
	}
	if !role.IsSystem {
		return rbac.Role{}, fmt.Errorf("reserved role code %q is already used by a non-system role", systemAdminRoleCode)
	}
	return role, nil
}

func ensureAdminUser(tx *gorm.DB, input AdminInput, hash string) (user.User, error) {
	var matches []user.User
	if err := tx.Unscoped().Where("lower(email) = ? OR lower(username) = ?", input.Email, input.Username).Find(&matches).Error; err != nil {
		return user.User{}, fmt.Errorf("find bootstrap user: %w", err)
	}
	if len(matches) > 1 {
		return user.User{}, fmt.Errorf("bootstrap email and username belong to different users")
	}
	if len(matches) == 1 {
		account := matches[0]
		if account.DeletedAt.Valid {
			return user.User{}, fmt.Errorf("bootstrap user is soft-deleted; restore it explicitly before bootstrapping")
		}
		if err := tx.Model(&account).Updates(map[string]any{
			"username": input.Username, "email": input.Email, "name": input.Name,
			"password_hash": hash, "is_active": true,
		}).Error; err != nil {
			return user.User{}, mapBootstrapWriteError("update bootstrap user", err)
		}
		return account, nil
	}

	id, err := uuid.NewV7()
	if err != nil {
		return user.User{}, fmt.Errorf("generate bootstrap user ID: %w", err)
	}
	account := user.User{ID: id, Username: input.Username, Email: input.Email, PasswordHash: hash, Name: input.Name, IsActive: true}
	if err := tx.Create(&account).Error; err != nil {
		return user.User{}, mapBootstrapWriteError("create bootstrap user", err)
	}
	return account, nil
}

func assignPermissions(tx *gorm.DB, roleID uuid.UUID, permissionIDs []uuid.UUID, actorID uuid.UUID) error {
	for _, permissionID := range permissionIDs {
		if err := tx.Table("role_permissions").Clauses(clause.OnConflict{DoNothing: true}).Create(map[string]any{
			"role_id": roleID, "permission_id": permissionID, "created_by": actorID,
		}).Error; err != nil {
			return fmt.Errorf("assign system permission: %w", err)
		}
	}
	return nil
}

func mapBootstrapWriteError(operation string, err error) error {
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && postgresError.Code == "23505" {
		return fmt.Errorf("%s: username or email is already used", operation)
	}
	return fmt.Errorf("%s: %w", operation, err)
}
