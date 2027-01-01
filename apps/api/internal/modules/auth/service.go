package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/password"
	platformtoken "github.com/bmafazi/kedavra/apps/api/internal/platform/token"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
)

const CodeInvalidCredentials = "INVALID_CREDENTIALS"

type userReader interface {
	FindByLogin(ctx context.Context, login string) (user.User, error)
	FindActiveByID(ctx context.Context, id string) (user.User, error)
}

type tokenManager interface {
	IssuePair(userID, sessionID string) (platformtoken.Pair, error)
	Verify(rawToken, expectedType string) (*platformtoken.Claims, error)
}

type sessionStore interface {
	Create(ctx context.Context, userID string, pair platformtoken.Pair) error
	Rotate(ctx context.Context, userID, sessionID, oldRefreshID string, pair platformtoken.Pair) error
	RevokeSession(ctx context.Context, userID, sessionID string) error
}

// Service coordinates authentication rules across PostgreSQL, JWT, and Redis.
type Service struct {
	users    userReader
	tokens   tokenManager
	sessions sessionStore
}

func NewService(users userReader, tokens tokenManager, sessions sessionStore) *Service {
	return &Service{users: users, tokens: tokens, sessions: sessions}
}

func (s *Service) Login(ctx context.Context, request LoginRequest) (LoginResponse, error) {
	account, err := s.users.FindByLogin(ctx, request.Login)
	if errors.Is(err, user.ErrNotFound) {
		return LoginResponse{}, invalidCredentials()
	}
	if err != nil {
		return LoginResponse{}, apperror.Internal(err)
	}

	matched, err := password.Verify(request.Password, account.PasswordHash)
	if err != nil {
		return LoginResponse{}, apperror.Internal(fmt.Errorf("verify password hash: %w", err))
	}
	if !matched {
		return LoginResponse{}, invalidCredentials()
	}

	sessionID, err := uuid.NewV7()
	if err != nil {
		return LoginResponse{}, apperror.Internal(fmt.Errorf("generate session ID: %w", err))
	}
	pair, err := s.tokens.IssuePair(account.ID.String(), sessionID.String())
	if err != nil {
		return LoginResponse{}, apperror.Internal(err)
	}
	if err := s.sessions.Create(ctx, account.ID.String(), pair); err != nil {
		return LoginResponse{}, serviceUnavailable(err)
	}
	return LoginResponse{Tokens: newTokenResponse(pair), User: newUserResponse(account)}, nil
}

func (s *Service) Refresh(ctx context.Context, rawRefreshToken string) (TokenResponse, error) {
	claims, err := s.tokens.Verify(rawRefreshToken, platformtoken.TypeRefresh)
	if err != nil {
		return TokenResponse{}, unauthorized()
	}
	if _, err := s.users.FindActiveByID(ctx, claims.Subject); err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return TokenResponse{}, unauthorized()
		}
		return TokenResponse{}, apperror.Internal(err)
	}

	pair, err := s.tokens.IssuePair(claims.Subject, claims.SessionID)
	if err != nil {
		return TokenResponse{}, apperror.Internal(err)
	}
	if err := s.sessions.Rotate(ctx, claims.Subject, claims.SessionID, claims.ID, pair); err != nil {
		if errors.Is(err, ErrInactiveSession) || errors.Is(err, ErrRefreshReused) {
			return TokenResponse{}, unauthorized()
		}
		return TokenResponse{}, serviceUnavailable(err)
	}
	return newTokenResponse(pair), nil
}

func (s *Service) Logout(ctx context.Context, userID, sessionID string) error {
	if err := s.sessions.RevokeSession(ctx, userID, sessionID); err != nil {
		return serviceUnavailable(err)
	}
	return nil
}

func invalidCredentials() error {
	return apperror.New(http.StatusUnauthorized, CodeInvalidCredentials, "Email/username atau password salah.", nil)
}

func unauthorized() error {
	return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi tidak valid atau sudah kedaluwarsa.", nil)
}

func serviceUnavailable(cause error) error {
	return apperror.Wrap(cause, http.StatusServiceUnavailable, apperror.CodeServiceUnavailable, "Layanan autentikasi sementara tidak tersedia.")
}
