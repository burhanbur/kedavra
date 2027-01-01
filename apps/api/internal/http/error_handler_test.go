package http

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
)

func TestNotFoundUsesUniformEnvelope(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := fiber.New(fiber.Config{ErrorHandler: ErrorHandler(logger)})

	request := httptest.NewRequest("GET", "/missing", nil)
	result, err := app.Test(request)
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer result.Body.Close()

	if result.StatusCode != fiber.StatusNotFound {
		t.Fatalf("status = %d, want %d", result.StatusCode, fiber.StatusNotFound)
	}

	var body response.Envelope
	if err := json.NewDecoder(result.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Success {
		t.Fatal("success = true, want false")
	}
	if body.Error == nil || body.Error.Code != "NOT_FOUND" {
		t.Fatalf("error = %#v, want NOT_FOUND", body.Error)
	}
}
