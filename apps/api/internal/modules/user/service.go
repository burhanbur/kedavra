package user

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/password"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
)

const CodeUserConflict = "USER_CONFLICT"

type sessionRevoker interface {
	RevokeUserSessions(ctx context.Context, userID string) error
}

type accountGuard interface {
	CanDisableUser(ctx context.Context, userID string) (bool, error)
}

type userStore interface {
	List(ctx context.Context, params pagination.Params, search string) ([]User, int64, error)
	FindByID(ctx context.Context, id string) (User, error)
	Create(ctx context.Context, account *User) error
	Update(ctx context.Context, id string, updates map[string]any) (User, error)
	Delete(ctx context.Context, id string) (User, error)
}

// Service applies user account management rules.
type Service struct {
	repository userStore
	sessions   sessionRevoker
	guard      accountGuard
}

func NewService(repository userStore, sessions sessionRevoker, guard accountGuard) *Service {
	return &Service{repository: repository, sessions: sessions, guard: guard}
}

func (s *Service) List(ctx context.Context, params pagination.Params, search string) ([]Response, int64, error) {
	accounts, total, err := s.repository.List(ctx, params, strings.TrimSpace(search))
	if err != nil {
		return nil, 0, apperror.Internal(err)
	}
	result := make([]Response, 0, len(accounts))
	for _, account := range accounts {
		result = append(result, newResponse(account))
	}
	return result, total, nil
}

func (s *Service) Get(ctx context.Context, id string) (Response, error) {
	account, err := s.repository.FindByID(ctx, id)
	if err != nil {
		return Response{}, mapServiceError(err)
	}
	return newResponse(account), nil
}

func (s *Service) Create(ctx context.Context, request CreateRequest) (Response, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return Response{}, apperror.Internal(fmt.Errorf("generate user ID: %w", err))
	}
	hash, err := password.Hash(request.Password)
	if err != nil {
		return Response{}, apperror.Internal(fmt.Errorf("hash user password: %w", err))
	}
	account := User{
		ID:           id,
		Username:     normalize(request.Username),
		Email:        normalize(request.Email),
		PasswordHash: hash,
		Name:         strings.TrimSpace(request.Name),
		IsActive:     *request.IsActive,
	}
	if err := s.repository.Create(ctx, &account); err != nil {
		return Response{}, mapServiceError(err)
	}
	return newResponse(account), nil
}

func (s *Service) Update(ctx context.Context, id string, request UpdateRequest) (Response, error) {
	if request.Username == nil && request.Email == nil && request.Password == nil && request.Name == nil && request.IsActive == nil {
		return Response{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", map[string][]string{"request": {"Minimal satu field wajib diisi."}})
	}

	updates := make(map[string]any)
	if request.Username != nil {
		updates["username"] = normalize(*request.Username)
	}
	if request.Email != nil {
		updates["email"] = normalize(*request.Email)
	}
	if request.Name != nil {
		updates["name"] = strings.TrimSpace(*request.Name)
	}
	revokeSessions := false
	if request.Password != nil {
		hash, err := password.Hash(*request.Password)
		if err != nil {
			return Response{}, apperror.Internal(fmt.Errorf("hash user password: %w", err))
		}
		updates["password_hash"] = hash
		revokeSessions = true
	}
	if request.IsActive != nil {
		updates["is_active"] = *request.IsActive
		revokeSessions = !*request.IsActive || revokeSessions
		if !*request.IsActive {
			if err := s.ensureMayDisable(ctx, id); err != nil {
				return Response{}, err
			}
		}
	}

	if revokeSessions {
		if err := s.sessions.RevokeUserSessions(ctx, id); err != nil {
			return Response{}, apperror.Wrap(err, http.StatusServiceUnavailable, apperror.CodeServiceUnavailable, "Sesi pengguna belum dapat dicabut. Data pengguna tidak diubah.")
		}
	}
	account, err := s.repository.Update(ctx, id, updates)
	if err != nil {
		return Response{}, mapServiceError(err)
	}
	return newResponse(account), nil
}

func (s *Service) Delete(ctx context.Context, id string) error {
	if _, err := s.repository.FindByID(ctx, id); err != nil {
		return mapServiceError(err)
	}
	if err := s.ensureMayDisable(ctx, id); err != nil {
		return err
	}
	if err := s.sessions.RevokeUserSessions(ctx, id); err != nil {
		return apperror.Wrap(err, http.StatusServiceUnavailable, apperror.CodeServiceUnavailable, "Sesi pengguna belum dapat dicabut. Pengguna tidak dihapus.")
	}
	if _, err := s.repository.Delete(ctx, id); err != nil {
		return mapServiceError(err)
	}
	return nil
}

func (s *Service) ensureMayDisable(ctx context.Context, id string) error {
	allowed, err := s.guard.CanDisableUser(ctx, id)
	if err != nil {
		return apperror.Internal(err)
	}
	if !allowed {
		return apperror.New(http.StatusConflict, "LAST_SYSTEM_ADMIN", "Admin sistem aktif terakhir tidak dapat dinonaktifkan atau dihapus.", nil)
	}
	return nil
}

func normalize(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func mapServiceError(err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return apperror.NotFound("Pengguna tidak ditemukan.")
	case errors.Is(err, ErrConflict):
		return apperror.New(http.StatusConflict, CodeUserConflict, "Username atau email sudah digunakan.", nil)
	case errors.Is(err, ErrLastSystemAdmin):
		return apperror.New(http.StatusConflict, "LAST_SYSTEM_ADMIN", "Admin sistem aktif terakhir tidak dapat dinonaktifkan atau dihapus.", nil)
	default:
		return apperror.Internal(err)
	}
}
