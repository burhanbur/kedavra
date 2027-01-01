package middleware

import (
	"fmt"
	"log/slog"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
)

func Recovery(logger *slog.Logger) fiber.Handler {
	return func(c *fiber.Ctx) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				logger.Error("panic recovered",
					"request_id", response.RequestID(c),
					"panic", fmt.Sprint(recovered),
				)
				err = apperror.Internal(fmt.Errorf("panic recovered: %v", recovered))
			}
		}()
		return c.Next()
	}
}
