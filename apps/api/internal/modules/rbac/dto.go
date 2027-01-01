package rbac

import "time"

type CreateRoleRequest struct {
	Code        string  `json:"code" validate:"required,min=2,max=80"`
	Name        string  `json:"name" validate:"required,min=2,max=120"`
	Description *string `json:"description" validate:"omitempty,max=1000"`
}

type UpdateRoleRequest struct {
	Code        *string `json:"code" validate:"omitempty,min=2,max=80"`
	Name        *string `json:"name" validate:"omitempty,min=2,max=120"`
	Description *string `json:"description" validate:"omitempty,max=1000"`
}

type AssignmentRequest struct {
	IDs []string `json:"ids" validate:"required,max=100"`
}

type RoleResponse struct {
	ID          string    `json:"id"`
	Code        string    `json:"code"`
	Name        string    `json:"name"`
	Description *string   `json:"description"`
	IsSystem    bool      `json:"is_system"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type PermissionResponse struct {
	ID          string    `json:"id"`
	Code        string    `json:"code"`
	Name        string    `json:"name"`
	Description *string   `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func newRoleResponse(role Role) RoleResponse {
	return RoleResponse{
		ID: role.ID.String(), Code: role.Code, Name: role.Name, Description: role.Description,
		IsSystem: role.IsSystem, CreatedAt: role.CreatedAt.UTC(), UpdatedAt: role.UpdatedAt.UTC(),
	}
}

func newPermissionResponse(permission Permission) PermissionResponse {
	return PermissionResponse{
		ID: permission.ID.String(), Code: permission.Code, Name: permission.Name,
		Description: permission.Description, CreatedAt: permission.CreatedAt.UTC(), UpdatedAt: permission.UpdatedAt.UTC(),
	}
}
