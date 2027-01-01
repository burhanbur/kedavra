package middleware

import (
	"context"
	"net/http"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/gofiber/fiber/v2"
)

type permissionChecker interface {
	HasPermission(ctx context.Context, userID, permissionCode string) (bool, error)
}

// RequirePermission authorizes the current principal using current database assignments.
func RequirePermission(checker permissionChecker, permissionCode string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		identity, ok := httpprincipal.Get(c)
		if !ok {
			return authenticationError()
		}

		allowed, err := checker.HasPermission(c.UserContext(), identity.User.ID.String(), permissionCode)
		if err != nil {
			return apperror.Internal(err)
		}
		if !allowed {
			return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "Anda tidak memiliki izin untuk melakukan tindakan ini.", nil)
		}
		return c.Next()
	}
}
