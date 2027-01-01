package http

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
)

type stubChecker struct {
	err error
}

func (s stubChecker) Check(context.Context) error {
	return s.err
}

func TestReadinessFailsWhenDependencyIsUnavailable(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := fiber.New(fiber.Config{ErrorHandler: ErrorHandler(logger)})
	handler := NewHealthHandler(map[string]HealthChecker{
		"redis": stubChecker{err: errors.New("unavailable")},
	}, time.Second)
	app.Get("/health/ready", handler.Ready)

	result, err := app.Test(httptest.NewRequest("GET", "/health/ready", nil))
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer result.Body.Close()

	if result.StatusCode != fiber.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", result.StatusCode, fiber.StatusServiceUnavailable)
	}

	var body response.Envelope
	if err := json.NewDecoder(result.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Error == nil || body.Error.Code != "SERVICE_UNAVAILABLE" {
		t.Fatalf("error = %#v, want SERVICE_UNAVAILABLE", body.Error)
	}
}
