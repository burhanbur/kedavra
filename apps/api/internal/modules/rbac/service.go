package rbac

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
)

const (
	CodeRoleConflict    = "ROLE_CONFLICT"
	CodeProtectedRole   = "PROTECTED_SYSTEM_ROLE"
	CodeLastSystemAdmin = "LAST_SYSTEM_ADMIN"
)

var roleCodePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]*$`)

type rbacStore interface {
	ListRoles(ctx context.Context, params pagination.Params, search string) ([]Role, int64, error)
	CreateRole(ctx context.Context, role *Role) error
	FindRole(ctx context.Context, id string) (Role, error)
	UpdateRole(ctx context.Context, id string, updates map[string]any) (Role, error)
	DeleteRole(ctx context.Context, id uuid.UUID) error
	ListPermissions(ctx context.Context, params pagination.Params, search string) ([]Permission, int64, error)
	ListUserRoles(ctx context.Context, userID uuid.UUID) ([]Role, error)
	ListRolePermissions(ctx context.Context, roleID uuid.UUID) ([]Permission, error)
	ReplaceUserRoles(ctx context.Context, userID uuid.UUID, roleIDs []uuid.UUID, actorID uuid.UUID) error
	ReplaceRolePermissions(ctx context.Context, roleID uuid.UUID, permissionIDs []uuid.UUID, actorID uuid.UUID) error
}

// Service applies role and permission assignment rules.
type Service struct {
	repository rbacStore
}

func NewService(repository rbacStore) *Service {
	return &Service{repository: repository}
}

func (s *Service) ListRoles(ctx context.Context, params pagination.Params, search string) ([]RoleResponse, int64, error) {
	roles, total, err := s.repository.ListRoles(ctx, params, strings.TrimSpace(search))
	if err != nil {
		return nil, 0, apperror.Internal(err)
	}
	result := make([]RoleResponse, 0, len(roles))
	for _, role := range roles {
		result = append(result, newRoleResponse(role))
	}
	return result, total, nil
}

func (s *Service) CreateRole(ctx context.Context, request CreateRoleRequest) (RoleResponse, error) {
	code := normalizeCode(request.Code)
	if !roleCodePattern.MatchString(code) {
		return RoleResponse{}, invalidRoleCode()
	}
	id, err := uuid.NewV7()
	if err != nil {
		return RoleResponse{}, apperror.Internal(fmt.Errorf("generate role ID: %w", err))
	}
	role := Role{ID: id, Code: code, Name: strings.TrimSpace(request.Name), Description: trimOptional(request.Description)}
	if err := s.repository.CreateRole(ctx, &role); err != nil {
		return RoleResponse{}, mapRoleError(err)
	}
	return newRoleResponse(role), nil
}

func (s *Service) UpdateRole(ctx context.Context, id string, request UpdateRoleRequest) (RoleResponse, error) {
	if request.Code == nil && request.Name == nil && request.Description == nil {
		return RoleResponse{}, validationError("Minimal satu field wajib diisi.")
	}
	role, err := s.repository.FindRole(ctx, id)
	if err != nil {
		return RoleResponse{}, mapRoleError(err)
	}
	if role.IsSystem {
		return RoleResponse{}, protectedRoleError()
	}

	updates := make(map[string]any)
	if request.Code != nil {
		code := normalizeCode(*request.Code)
		if !roleCodePattern.MatchString(code) {
			return RoleResponse{}, invalidRoleCode()
		}
		updates["code"] = code
	}
	if request.Name != nil {
		updates["name"] = strings.TrimSpace(*request.Name)
	}
	if request.Description != nil {
		updates["description"] = nullableText(*request.Description)
	}
	updated, err := s.repository.UpdateRole(ctx, id, updates)
	if err != nil {
		return RoleResponse{}, mapRoleError(err)
	}
	return newRoleResponse(updated), nil
}

func (s *Service) DeleteRole(ctx context.Context, id string) error {
	role, err := s.repository.FindRole(ctx, id)
	if err != nil {
		return mapRoleError(err)
	}
	if role.IsSystem {
		return protectedRoleError()
	}
	if err := s.repository.DeleteRole(ctx, role.ID); err != nil {
		return mapRoleError(err)
	}
	return nil
}

func (s *Service) ListPermissions(ctx context.Context, params pagination.Params, search string) ([]PermissionResponse, int64, error) {
	permissions, total, err := s.repository.ListPermissions(ctx, params, strings.TrimSpace(search))
	if err != nil {
		return nil, 0, apperror.Internal(err)
	}
	result := make([]PermissionResponse, 0, len(permissions))
	for _, permission := range permissions {
		result = append(result, newPermissionResponse(permission))
	}
	return result, total, nil
}

func (s *Service) ListUserRoles(ctx context.Context, userID string) ([]RoleResponse, error) {
	id, err := parseResourceID(userID)
	if err != nil {
		return nil, err
	}
	roles, err := s.repository.ListUserRoles(ctx, id)
	if err != nil {
		return nil, mapRoleError(err)
	}
	result := make([]RoleResponse, 0, len(roles))
	for _, role := range roles {
		result = append(result, newRoleResponse(role))
	}
	return result, nil
}

func (s *Service) ListRolePermissions(ctx context.Context, roleID string) ([]PermissionResponse, error) {
	id, err := parseResourceID(roleID)
	if err != nil {
		return nil, err
	}
	permissions, err := s.repository.ListRolePermissions(ctx, id)
	if err != nil {
		return nil, mapRoleError(err)
	}
	result := make([]PermissionResponse, 0, len(permissions))
	for _, permission := range permissions {
		result = append(result, newPermissionResponse(permission))
	}
	return result, nil
}

func (s *Service) AssignUserRoles(ctx context.Context, userID string, request AssignmentRequest, actorID string) error {
	userUUID, ids, actorUUID, err := parseAssignmentIDs(userID, request.IDs, actorID)
	if err != nil {
		return err
	}
	if err := s.repository.ReplaceUserRoles(ctx, userUUID, ids, actorUUID); err != nil {
		return mapRoleError(err)
	}
	return nil
}

func (s *Service) AssignRolePermissions(ctx context.Context, roleID string, request AssignmentRequest, actorID string) error {
	roleUUID, ids, actorUUID, err := parseAssignmentIDs(roleID, request.IDs, actorID)
	if err != nil {
		return err
	}
	role, err := s.repository.FindRole(ctx, roleID)
	if err != nil {
		return mapRoleError(err)
	}
	if role.IsSystem {
		return protectedRoleError()
	}
	if err := s.repository.ReplaceRolePermissions(ctx, roleUUID, ids, actorUUID); err != nil {
		return mapRoleError(err)
	}
	return nil
}

func parseResourceID(value string) (uuid.UUID, error) {
	id, err := uuid.Parse(value)
	if err != nil {
		return uuid.Nil, apperror.NotFound("Resource tidak ditemukan.")
	}
	return id, nil
}

func parseAssignmentIDs(target string, values []string, actor string) (uuid.UUID, []uuid.UUID, uuid.UUID, error) {
	targetID, err := parseResourceID(target)
	if err != nil {
		return uuid.Nil, nil, uuid.Nil, err
	}
	actorID, err := uuid.Parse(actor)
	if err != nil {
		return uuid.Nil, nil, uuid.Nil, apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi tidak valid.", nil)
	}
	ids := make([]uuid.UUID, 0, len(values))
	seen := make(map[uuid.UUID]struct{}, len(values))
	for _, value := range values {
		id, parseErr := uuid.Parse(value)
		if parseErr != nil {
			return uuid.Nil, nil, uuid.Nil, validationError("Semua ID assignment harus berupa UUID yang valid.")
		}
		if _, exists := seen[id]; !exists {
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	return targetID, ids, actorID, nil
}

func normalizeCode(value string) string { return strings.ToLower(strings.TrimSpace(value)) }
func nullableText(value string) any {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	return trimmed
}
func trimOptional(value *string) *string {
	if value == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*value)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}
func invalidRoleCode() error {
	return validationError("code role harus menggunakan huruf kecil dan karakter titik, garis bawah, atau tanda hubung.")
}
func validationError(message string) error {
	return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", map[string][]string{"request": {message}})
}
func protectedRoleError() error {
	return apperror.New(http.StatusConflict, CodeProtectedRole, "Role sistem tidak dapat diubah atau dihapus.", nil)
}
func mapRoleError(err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return apperror.NotFound("Resource RBAC tidak ditemukan.")
	case errors.Is(err, ErrConflict):
		return apperror.New(http.StatusConflict, CodeRoleConflict, "Kode atau nama role sudah digunakan.", nil)
	case errors.Is(err, ErrInvalidAssignment):
		return validationError("Terdapat resource assignment yang tidak valid atau tidak aktif.")
	case errors.Is(err, ErrLastSystemAdmin):
		return apperror.New(http.StatusConflict, CodeLastSystemAdmin, "Admin sistem aktif terakhir tidak dapat kehilangan role sistem.", nil)
	case errors.Is(err, ErrSystemRoleAssignment):
		return apperror.New(http.StatusForbidden, CodeProtectedRole, "Hanya admin sistem yang dapat menetapkan role sistem.", nil)
	default:
		return apperror.Internal(err)
	}
}
