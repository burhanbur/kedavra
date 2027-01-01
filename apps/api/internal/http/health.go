package http

import (
	"context"
	"net/http"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
)

type HealthChecker interface {
	Check(ctx context.Context) error
}

type HealthHandler struct {
	checks  map[string]HealthChecker
	timeout time.Duration
}

func NewHealthHandler(checks map[string]HealthChecker, timeout time.Duration) *HealthHandler {
	return &HealthHandler{checks: checks, timeout: timeout}
}

func (h *HealthHandler) Live(c *fiber.Ctx) error {
	return response.Success(c, http.StatusOK, "Layanan aktif.", fiber.Map{"status": "up"}, nil)
}

func (h *HealthHandler) Ready(c *fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c.UserContext(), h.timeout)
	defer cancel()

	for _, checker := range h.checks {
		if err := checker.Check(ctx); err != nil {
			return apperror.Wrap(err, http.StatusServiceUnavailable, apperror.CodeServiceUnavailable, "Layanan belum siap.")
		}
	}
	return response.Success(c, http.StatusOK, "Layanan siap menerima request.", fiber.Map{"status": "ready"}, nil)
}
