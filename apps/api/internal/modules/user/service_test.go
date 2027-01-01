package user

import (
	"context"
	"errors"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
)

type fakeStore struct {
	account User
	updated bool
	deleted bool
}

func (f *fakeStore) List(context.Context, pagination.Params, string) ([]User, int64, error) {
	return []User{f.account}, 1, nil
}
func (f *fakeStore) FindByID(context.Context, string) (User, error) { return f.account, nil }
func (f *fakeStore) Create(context.Context, *User) error            { return nil }
func (f *fakeStore) Update(_ context.Context, _ string, _ map[string]any) (User, error) {
	f.updated = true
	return f.account, nil
}
func (f *fakeStore) Delete(context.Context, string) (User, error) {
	f.deleted = true
	return f.account, nil
}

type fakeRevoker struct{ err error }

func (f fakeRevoker) RevokeUserSessions(context.Context, string) error { return f.err }

type fakeGuard struct{ allowed bool }

func (f fakeGuard) CanDisableUser(context.Context, string) (bool, error) { return f.allowed, nil }

func TestUpdateRevokesBeforePasswordChange(t *testing.T) {
	t.Parallel()
	store := &fakeStore{account: User{ID: uuid.MustParse("01999999-9999-7999-8999-999999999999")}}
	password := "new-password"
	service := NewService(store, fakeRevoker{err: errors.New("redis unavailable")}, fakeGuard{allowed: true})

	_, err := service.Update(context.Background(), store.account.ID.String(), UpdateRequest{Password: &password})
	assertCode(t, err, apperror.CodeServiceUnavailable)
	if store.updated {
		t.Fatal("user was updated before sessions were revoked")
	}
}

func TestDeleteRejectsLastSystemAdmin(t *testing.T) {
	t.Parallel()
	store := &fakeStore{account: User{ID: uuid.MustParse("01999999-9999-7999-8999-999999999999")}}
	service := NewService(store, fakeRevoker{}, fakeGuard{allowed: false})

	err := service.Delete(context.Background(), store.account.ID.String())
	assertCode(t, err, "LAST_SYSTEM_ADMIN")
	if store.deleted {
		t.Fatal("last system administrator was deleted")
	}
}

func assertCode(t *testing.T, err error, code string) {
	t.Helper()
	appErr, ok := apperror.As(err)
	if !ok || appErr.Code != code {
		t.Fatalf("error = %v, want application code %q", err, code)
	}
}
