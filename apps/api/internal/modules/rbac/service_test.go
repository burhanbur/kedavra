package rbac

import (
	"context"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
)

type fakeStore struct {
	role                Role
	updated             bool
	permissionsAssigned bool
}

func (f *fakeStore) ListRoles(context.Context, pagination.Params, string) ([]Role, int64, error) {
	return nil, 0, nil
}
func (f *fakeStore) CreateRole(context.Context, *Role) error        { return nil }
func (f *fakeStore) FindRole(context.Context, string) (Role, error) { return f.role, nil }
func (f *fakeStore) UpdateRole(context.Context, string, map[string]any) (Role, error) {
	f.updated = true
	return f.role, nil
}
func (f *fakeStore) DeleteRole(context.Context, uuid.UUID) error { return nil }
func (f *fakeStore) ListPermissions(context.Context, pagination.Params, string) ([]Permission, int64, error) {
	return nil, 0, nil
}
func (f *fakeStore) ListUserRoles(context.Context, uuid.UUID) ([]Role, error) {
	return nil, nil
}
func (f *fakeStore) ListRolePermissions(context.Context, uuid.UUID) ([]Permission, error) {
	return nil, nil
}
func (f *fakeStore) ReplaceUserRoles(context.Context, uuid.UUID, []uuid.UUID, uuid.UUID) error {
	return nil
}
func (f *fakeStore) ReplaceRolePermissions(context.Context, uuid.UUID, []uuid.UUID, uuid.UUID) error {
	f.permissionsAssigned = true
	return nil
}

func TestUpdateRoleRejectsSystemRole(t *testing.T) {
	t.Parallel()
	store := &fakeStore{role: Role{ID: uuid.MustParse("01999999-9999-7999-8999-999999999999"), IsSystem: true}}
	service := NewService(store)
	name := "Changed"

	_, err := service.UpdateRole(context.Background(), store.role.ID.String(), UpdateRoleRequest{Name: &name})
	assertRBACCode(t, err, CodeProtectedRole)
	if store.updated {
		t.Fatal("system role was updated")
	}
}

func TestAssignRolePermissionsRejectsSystemRole(t *testing.T) {
	t.Parallel()
	store := &fakeStore{role: Role{ID: uuid.MustParse("01999999-9999-7999-8999-999999999999"), IsSystem: true}}
	service := NewService(store)
	actorID := "01988888-8888-7888-8888-888888888888"

	err := service.AssignRolePermissions(context.Background(), store.role.ID.String(), AssignmentRequest{IDs: []string{}}, actorID)
	assertRBACCode(t, err, CodeProtectedRole)
	if store.permissionsAssigned {
		t.Fatal("system role permissions were replaced")
	}
}

func assertRBACCode(t *testing.T, err error, code string) {
	t.Helper()
	appErr, ok := apperror.As(err)
	if !ok || appErr.Code != code {
		t.Fatalf("error = %v, want code %q", err, code)
	}
}
