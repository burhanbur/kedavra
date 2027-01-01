package middleware

import (
	"log/slog"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
)

func AccessLog(logger *slog.Logger) fiber.Handler {
	return func(c *fiber.Ctx) error {
		startedAt := time.Now()
		err := c.Next()

		logger.Info("http request",
			"request_id", response.RequestID(c),
			"method", c.Method(),
			"path", c.Path(),
			"status", c.Response().StatusCode(),
			"latency_ms", time.Since(startedAt).Milliseconds(),
			"ip", c.IP(),
		)
		return err
	}
}
