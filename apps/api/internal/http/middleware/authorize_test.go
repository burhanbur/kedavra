package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type fakePermissionChecker struct {
	allowed bool
	err     error
}

func (f fakePermissionChecker) HasPermission(context.Context, string, string) (bool, error) {
	return f.allowed, f.err
}

func TestRequirePermissionDeniesMissingPermission(t *testing.T) {
	t.Parallel()
	app := fiber.New(fiber.Config{ErrorHandler: func(c *fiber.Ctx, err error) error {
		return response.Failure(c, http.StatusForbidden, "Ditolak.", "FORBIDDEN", nil)
	}})
	app.Get("/protected", func(c *fiber.Ctx) error {
		httpprincipal.Set(c, httpprincipal.Principal{User: user.User{ID: uuid.MustParse("01999999-9999-7999-8999-999999999999")}})
		return c.Next()
	}, RequirePermission(fakePermissionChecker{allowed: false}, "users.read"), func(c *fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	})

	result, err := app.Test(httptest.NewRequest(http.MethodGet, "/protected", nil))
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer result.Body.Close()
	if result.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", result.StatusCode, http.StatusForbidden)
	}
	var envelope response.Envelope
	if err := json.NewDecoder(result.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if envelope.Success {
		t.Fatal("success = true, want false")
	}
}
