package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auth"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	platformtoken "github.com/bmafazi/kedavra/apps/api/internal/platform/token"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/gofiber/fiber/v2"
)

type accessTokenVerifier interface {
	Verify(rawToken, expectedType string) (*platformtoken.Claims, error)
}

type activeSessionValidator interface {
	Validate(ctx context.Context, userID, sessionID, tokenID, tokenType string) error
}

type activeUserReader interface {
	FindActiveByID(ctx context.Context, id string) (user.User, error)
}

// Authenticate validates a Bearer JWT, Redis token/session state, and current user state.
func Authenticate(tokens accessTokenVerifier, sessions activeSessionValidator, users activeUserReader) fiber.Handler {
	return func(c *fiber.Ctx) error {
		rawToken, ok := bearerToken(c.Get(fiber.HeaderAuthorization))
		if !ok {
			return authenticationError()
		}

		claims, err := tokens.Verify(rawToken, platformtoken.TypeAccess)
		if err != nil {
			return authenticationError()
		}
		if err := sessions.Validate(c.UserContext(), claims.Subject, claims.SessionID, claims.ID, platformtoken.TypeAccess); err != nil {
			if errors.Is(err, auth.ErrInactiveSession) {
				return authenticationError()
			}
			return apperror.Wrap(err, http.StatusServiceUnavailable, apperror.CodeServiceUnavailable, "Layanan autentikasi sementara tidak tersedia.")
		}

		account, err := users.FindActiveByID(c.UserContext(), claims.Subject)
		if err != nil {
			if errors.Is(err, user.ErrNotFound) {
				return authenticationError()
			}
			return apperror.Internal(err)
		}
		httpprincipal.Set(c, httpprincipal.Principal{User: account, SessionID: claims.SessionID, TokenID: claims.ID})
		return c.Next()
	}
}

func bearerToken(header string) (string, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func authenticationError() error {
	return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
}
